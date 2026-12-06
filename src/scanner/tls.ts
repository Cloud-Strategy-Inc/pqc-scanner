// TLS endpoint and certificate scanner. Connects to host:port and reports, as
// ordinary scanner findings (so they upload, map to controls and plan like code
// findings):
//
//   tls.protocol   each TLS version the server accepts (1.0 and 1.1 are weak,
//                  1.2 needs review, 1.3 is the target)
//   tls.group      key exchange: hybrid ML-KEM if the server accepts it when
//                  offered alone, otherwise the classical group it picks
//   tls.cipher     the negotiated cipher suite's symmetric cipher
//   tls.cert-key   the leaf certificate's public key
//   tls.cert-sig   each certificate's signature algorithm in the served chain
//
// The file is "tls://host:port" and line numbers count findings per endpoint.
// It only completes handshakes; it sends no application data. Certificates are
// read, not trusted: an invalid chain is still reported.
//
// Hybrid detection needs a client that can offer X25519MLKEM768: Node.js with
// OpenSSL 3.5+ (Node 22.20+/24.5+). Otherwise the group finding says so.

import { X509Certificate } from "node:crypto";
import tls, { type PeerCertificate } from "node:tls";
import { classifyAlgorithm, type FrameworkStatus } from "../crypto-classify";
import { recommend } from "./recommend";
import type { Finding, Framework, ScanResult } from "./scan";
import { statusOf } from "./scan";
import type { Primitive } from "./rules";
import { protocolRating } from "./tls-protocol";

const VERSIONS = ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"] as const;
type Version = (typeof VERSIONS)[number];
const HYBRID_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024";
const CLASSICAL_GROUPS = "X25519:P-256:P-384:P-521:X448";

export type Endpoint = { host: string; port: number };

/** "example.com", "example.com:8443", "[::1]:443" -> host and port (default 443). */
export function parseEndpoint(raw: string): Endpoint {
  const s = raw.trim().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  const v6 = /^\[([0-9a-fA-F:]+)\](?::(\d{1,5}))?$/.exec(s);
  const m = v6 ?? /^([A-Za-z0-9.-]{1,253})(?::(\d{1,5}))?$/.exec(s);
  if (!m) throw new Error(`not a host or host:port: ${raw}`);
  const port = m[2] ? Number(m[2]) : 443;
  if (port < 1 || port > 65535) throw new Error(`bad port in ${raw}`);
  return { host: m[1], port };
}

// --- Minimal DER reader: just enough to get a certificate's signatureAlgorithm --

function readTlv(buf: Buffer, off: number): { tag: number; start: number; end: number } {
  const tag = buf[off];
  let len = buf[off + 1];
  let start = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4) throw new Error("bad DER length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[start + i];
    start += n;
  }
  if (start + len > buf.length) throw new Error("truncated DER");
  return { tag, start, end: start + len };
}

function oidToString(b: Buffer): string {
  const parts = [Math.floor(b[0] / 40), b[0] % 40];
  let v = 0;
  for (let i = 1; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join(".");
}

/** Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature } -> the algorithm OID. */
export function signatureOid(der: Buffer): string | null {
  try {
    const cert = readTlv(der, 0);
    const tbs = readTlv(der, cert.start);
    const alg = readTlv(der, tbs.end);
    const oid = readTlv(der, alg.start);
    return oid.tag === 0x06 ? oidToString(der.subarray(oid.start, oid.end)) : null;
  } catch {
    return null;
  }
}

/** Signature algorithm OIDs -> names the classifier reads. */
export const SIG_OIDS: Record<string, { name: string; hash?: string }> = {
  "1.2.840.113549.1.1.4": { name: "MD5withRSA", hash: "MD5" },
  "1.2.840.113549.1.1.5": { name: "SHA1withRSA", hash: "SHA-1" },
  "1.2.840.113549.1.1.11": { name: "SHA256withRSA" },
  "1.2.840.113549.1.1.12": { name: "SHA384withRSA" },
  "1.2.840.113549.1.1.13": { name: "SHA512withRSA" },
  "1.2.840.113549.1.1.10": { name: "RSA-PSS" },
  "1.2.840.10045.4.1": { name: "SHA1withECDSA", hash: "SHA-1" },
  "1.2.840.10045.4.3.2": { name: "SHA256withECDSA" },
  "1.2.840.10045.4.3.3": { name: "SHA384withECDSA" },
  "1.2.840.10045.4.3.4": { name: "SHA512withECDSA" },
  "1.3.101.112": { name: "Ed25519" },
  "1.3.101.113": { name: "Ed448" },
  "2.16.840.1.101.3.4.3.17": { name: "ML-DSA-44" },
  "2.16.840.1.101.3.4.3.18": { name: "ML-DSA-65" },
  "2.16.840.1.101.3.4.3.19": { name: "ML-DSA-87" },
};

/** The leaf key as an algorithm name: "RSA-2048", "ECDSA-P256", "Ed25519", "ML-DSA-65". */
export function keyName(cert: X509Certificate): string {
  const k = cert.publicKey;
  const d = k.asymmetricKeyDetails ?? {};
  switch (k.asymmetricKeyType) {
    case "rsa":
    case "rsa-pss":
      return `RSA-${d.modulusLength ?? "?"}`;
    case "ec": {
      const c = String(d.namedCurve ?? "").toLowerCase();
      const label = c === "prime256v1" ? "P256" : c === "secp384r1" ? "P384" : c === "secp521r1" ? "P521" : c || "EC";
      return `ECDSA-${label}`;
    }
    case "ed25519":
      return "Ed25519";
    case "ed448":
      return "Ed448";
    case "dsa":
      return "DSA";
    default:
      return String(k.asymmetricKeyType ?? "unknown").toUpperCase();
  }
}

// --- Handshakes -----------------------------------------------------------------

type Handshake = {
  ok: boolean;
  error?: string;
  protocol?: string | null;
  cipher?: string;
  group?: string | null;
  chain?: X509Certificate[];
};

function handshake(ep: Endpoint, opts: tls.ConnectionOptions, timeoutMs: number): Promise<Handshake> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (h: Handshake, sock?: tls.TLSSocket) => {
      if (done) return;
      done = true;
      sock?.destroy();
      resolve(h);
    };
    let socket: tls.TLSSocket;
    try {
      socket = tls.connect({
        host: ep.host,
        port: ep.port,
        servername: /^[\d.:]+$/.test(ep.host) ? undefined : ep.host,
        rejectUnauthorized: false,
        ...opts,
      });
    } catch (e) {
      return finish({ ok: false, error: (e as Error).message });
    }
    socket.setTimeout(timeoutMs, () => finish({ ok: false, error: "timed out" }, socket));
    socket.once("error", (e) => finish({ ok: false, error: e.message }, socket));
    socket.once("secureConnect", () => {
      const chain: X509Certificate[] = [];
      try {
        let c: PeerCertificate | undefined = socket.getPeerCertificate(true) as PeerCertificate;
        const seen = new Set<string>();
        while (c && c.raw && !seen.has(c.fingerprint256) && chain.length < 10) {
          seen.add(c.fingerprint256);
          chain.push(new X509Certificate(c.raw));
          c = (c as PeerCertificate & { issuerCertificate?: PeerCertificate }).issuerCertificate;
        }
      } catch {
        /* no certificate details */
      }
      const info = socket.getEphemeralKeyInfo() as { name?: string } | null;
      finish(
        { ok: true, protocol: socket.getProtocol(), cipher: socket.getCipher()?.standardName, group: info?.name ?? null, chain },
        socket
      );
    });
  });
}

/** Whether this Node can offer a hybrid ML-KEM group at all. */
export async function clientSupportsHybrid(): Promise<boolean> {
  try {
    const ctx = tls.createSecureContext({ ecdhCurve: "X25519MLKEM768" });
    return !!ctx;
  } catch {
    return false;
  }
}

/** Cipher suite -> symmetric algorithm, e.g. TLS_AES_128_GCM_SHA256 -> AES-128-GCM. */
export function cipherAlgorithm(suite: string): string {
  const s = suite.toUpperCase();
  const aes = /AES_?(128|256)_?(GCM|CCM|CBC)?/.exec(s);
  if (aes) return `AES-${aes[1]}${aes[2] ? `-${aes[2]}` : ""}`;
  if (/CHACHA20/.test(s)) return "ChaCha20-Poly1305";
  if (/3DES|DES_EDE/.test(s)) return "3DES";
  if (/RC4/.test(s)) return "RC4";
  return suite;
}

// --- Findings -----------------------------------------------------------------------

type FindingExtra = { weak?: boolean; snippet: string; note?: string; status?: { cnsa: FrameworkStatus; nist: FrameworkStatus } };

function finding(
  ep: Endpoint,
  line: number,
  ruleId: string,
  algorithm: string,
  primitive: Primitive,
  framework: Framework,
  extra: FindingExtra
): Finding {
  const c = classifyAlgorithm(algorithm);
  const cnsa = extra.status?.cnsa ?? c.cnsa;
  const nist = extra.status?.nist ?? c.nist;
  const status = statusOf({ weak: extra.weak, quantumVulnerable: undefined }, { ruleId: c.ruleId, quantumVulnerable: c.quantumVulnerable, cnsa, nist }, framework);
  return {
    ruleId,
    language: "tls",
    file: `tls://${ep.host.includes(":") ? `[${ep.host}]` : ep.host}:${ep.port}`,
    line,
    column: 1,
    snippet: extra.snippet.slice(0, 160),
    algorithm,
    primitive,
    family: c.family,
    quantumVulnerable: c.quantumVulnerable,
    cnsa,
    nist,
    status,
    confidence: "high",
    note: [extra.note, c.note].filter(Boolean).join(" ") || null,
    recommendation:
      ruleId === "tls.protocol"
        ? status === "ok"
          ? null
          : "Require TLS 1.3 (post-quantum key exchange needs it) and disable TLS 1.0 and 1.1."
        : ruleId === "tls.group" && status === "vulnerable"
          ? "Enable hybrid key exchange (X25519MLKEM768) on this endpoint: OpenSSL 3.5+, BoringSSL, Go 1.24+, or a CDN/load balancer that offers it."
          : ruleId.startsWith("tls.cert") && status === "vulnerable"
            ? "Certificates follow the public PKI: plan for ML-DSA (or hybrid) certificates as CAs and browsers support them, and keep chains short. Track your CA's roadmap."
            : recommend({ status, primitive, family: c.family, algorithm, language: "javascript", framework })?.replace(/ Node\.js.*$/, "") ?? null,
  };
}


/** Scan one endpoint. Never throws; an unreachable endpoint is reported in `errors`. */
export async function scanEndpoint(
  ep: Endpoint,
  opts: { framework?: Framework; timeoutMs?: number } = {}
): Promise<{ findings: Finding[]; error: string | null; hybridProbe: "yes" | "no" | "unavailable" }> {
  const framework = opts.framework ?? "nist";
  const timeoutMs = opts.timeoutMs ?? 8000;
  const findings: Finding[] = [];
  let line = 0;
  const add = (ruleId: string, algorithm: string, primitive: Primitive, extra: FindingExtra) =>
    findings.push(finding(ep, ++line, ruleId, algorithm, primitive, framework, extra));

  // 1. Protocol versions, newest first. Old ones need OpenSSL's security level 0 to be offered at all.
  const accepted: Version[] = [];
  let best: Handshake | null = null;
  for (const v of VERSIONS) {
    const old = v === "TLSv1" || v === "TLSv1.1";
    const h = await handshake(ep, { minVersion: v, maxVersion: v, ...(old ? { ciphers: "DEFAULT@SECLEVEL=0" } : {}) }, timeoutMs);
    if (h.ok) {
      accepted.push(v);
      best ??= h;
    }
  }
  if (!best) {
    const h = await handshake(ep, {}, timeoutMs);
    return { findings, error: h.error ?? "no TLS handshake succeeded", hybridProbe: "unavailable" };
  }
  for (const v of accepted) {
    const name = v === "TLSv1" ? "TLS 1.0" : v.replace("TLSv", "TLS ");
    const s = protocolRating(name)!;
    add("tls.protocol", name, "unknown", { weak: s.weak, status: s, snippet: `accepts ${v}` });
  }

  // 2. Key exchange: hybrid offered alone, then classical only.
  let hybridProbe: "yes" | "no" | "unavailable" = "unavailable";
  if (accepted.includes("TLSv1.3") && (await clientSupportsHybrid())) {
    const h = await handshake(ep, { minVersion: "TLSv1.3", ecdhCurve: HYBRID_GROUPS }, timeoutMs);
    hybridProbe = h.ok ? "yes" : "no";
  }
  if (hybridProbe === "yes") {
    add("tls.group", "X25519MLKEM768", "kem", { snippet: "accepts hybrid ML-KEM key exchange when offered" });
  } else {
    const h = await handshake(ep, { ecdhCurve: CLASSICAL_GROUPS }, timeoutMs);
    const group = h.group ?? (h.ok ? "ECDHE" : "unknown");
    const name = group === "X25519" || group === "X448" ? group : /^(prime256v1|P-256)$/i.test(group) ? "ECDH-P256" : /^(secp384r1|P-384)$/i.test(group) ? "ECDH-P384" : /^(secp521r1|P-521)$/i.test(group) ? "ECDH-P521" : group;
    add("tls.group",
      name,
      "key-agree", {
        snippet: `negotiates ${group}${hybridProbe === "no" ? "; refused hybrid ML-KEM" : ""}`,
        note: hybridProbe === "unavailable" ? (accepted.includes("TLSv1.3") ? "This scanner's TLS library can't offer ML-KEM, so hybrid support wasn't tested." : "No TLS 1.3, so no post-quantum key exchange.") : undefined,
      });
  }

  // 3. Cipher suite of the best handshake.
  if (best.cipher) {
    const alg = cipherAlgorithm(best.cipher);
    const weak = alg === "3DES" || alg === "RC4";
    add("tls.cipher", alg, alg.startsWith("AES") && !/GCM|CCM/.test(alg) ? "block-cipher" : weak && alg === "RC4" ? "stream-cipher" : "ae", { weak, snippet: `cipher ${best.cipher} (${best.protocol})` });
  }

  // 4. Certificates: leaf key, then each certificate's signature.
  const chain = best.chain ?? [];
  if (chain[0]) {
    const leaf = chain[0];
    add("tls.cert-key", keyName(leaf), "signature", { snippet: `leaf key, ${leaf.subject.split("\n").find((x) => x.startsWith("CN=")) ?? "no CN"}, expires ${leaf.validTo}` });
  }
  chain.forEach((c, i) => {
    const oid = signatureOid(c.raw);
    const sig = oid ? SIG_OIDS[oid] : undefined;
    const name = sig?.name ?? (oid ? `OID ${oid}` : "unknown");
    const who = i === 0 ? "leaf" : c.issuer === c.subject ? "root" : `intermediate ${i}`;
    add("tls.cert-sig", name, "signature", { weak: !!sig?.hash, snippet: `${who} certificate signed with ${name}` });
  });

  return { findings, error: null, hybridProbe };
}

/** A short name for the scan: "TLS api.example.com +2". */
export function tlsScanName(endpoints: Endpoint[]): string {
  if (endpoints.length === 0) return "TLS";
  const first = endpoints[0];
  const label = first.port === 443 ? first.host : `${first.host}:${first.port}`;
  return `TLS ${label}${endpoints.length > 1 ? ` +${endpoints.length - 1}` : ""}`.slice(0, 100);
}

/** Scan several endpoints, one at a time. */
export async function scanEndpoints(
  endpoints: Endpoint[],
  opts: { framework?: Framework; timeoutMs?: number } = {}
): Promise<ScanResult & { errors: { endpoint: string; error: string }[] }> {
  const result: ScanResult & { errors: { endpoint: string; error: string }[] } = {
    kind: "tls",
    root: tlsScanName(endpoints),
    filesScanned: 0, filesSkipped: 0, findings: [], errors: [] };
  for (const ep of endpoints) {
    const r = await scanEndpoint(ep, opts);
    if (r.error) {
      result.filesSkipped++;
      result.errors.push({ endpoint: `${ep.host}:${ep.port}`, error: r.error });
    } else {
      result.filesScanned++;
      result.findings.push(...r.findings);
    }
  }
  return result;
}
