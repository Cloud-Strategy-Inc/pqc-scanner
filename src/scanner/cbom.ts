// Turns scanner findings into a CycloneDX 1.7 CBOM that Bulwark's inventory
// import accepts. One "algorithm" component per
// distinct algorithm and use, with every place it was found listed under
// evidence.occurrences. Field values follow bom-1.7.schema.json and
// cryptography-defs.schema.json (read 2026-12-05).
//
// Findings whose use the scanner couldn't tell (primitive "unknown", e.g. a
// KeyFactory.getInstance("RSA")) are folded into a component of the same
// family when there is one, so the import doesn't skip them. Otherwise they
// stay "unknown", and Bulwark's import lists them as skipped.

import { randomUUID } from "node:crypto";
import path from "node:path";
import type { Finding, ScanResult } from "./scan";

export const CBOM_SPEC_VERSION = "1.7";
export const SCANNER_NAME = "bulwark-scan";
declare const __VERSION__: string | undefined;
/** The package version in builds (build.mjs defines __VERSION__); "dev" when run from source. */
export const SCANNER_VERSION = typeof __VERSION__ === "string" ? __VERSION__ : "dev";
const MAX_OCCURRENCES = 200;

type Occurrence = { location: string; line: number; symbol: string; additionalContext: string };

type Group = {
  algorithm: string;
  primitive: Finding["primitive"];
  family: string | null;
  first: Finding;
  findings: Finding[];
};

/** EC families that a bare "ECC" key can belong to. */
const sameFamily = (a: string | null, b: string | null) => {
  if (!a || !b) return false;
  if (a === b) return true;
  const ec = ["ECC", "ECDSA", "ECDH"];
  return ec.includes(a) && ec.includes(b);
};

function slug(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "x";
}

export function groupFindings(findings: Finding[]): Group[] {
  const groups = new Map<string, Group>();
  for (const f of findings) {
    const key = `${f.algorithm}|${f.primitive}`;
    const g = groups.get(key);
    if (g) g.findings.push(f);
    else groups.set(key, { algorithm: f.algorithm, primitive: f.primitive, family: f.family, first: f, findings: [f] });
  }
  const list = [...groups.values()];
  const known = list.filter((g) => g.primitive !== "unknown");
  const out: Group[] = [...known];
  for (const g of list.filter((x) => x.primitive === "unknown")) {
    const target = known.find((k) => sameFamily(k.family, g.family) && k.first.quantumVulnerable === g.first.quantumVulnerable);
    if (target) target.findings.push(...g.findings);
    else out.push(g);
  }
  for (const g of out) g.findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  return out;
}

function parameterSet(algorithm: string): string | undefined {
  const m = /^(?:ML-KEM|ML-DSA|AES)-(\d+)/i.exec(algorithm);
  return m ? m[1] : undefined;
}

function mode(algorithm: string): string | undefined {
  const m = /^AES(?:-\d+)?-(GCM|CBC|CTR|CCM|ECB|CFB|OFB)$/i.exec(algorithm);
  return m ? m[1].toLowerCase() : undefined;
}

function cryptoFunctions(primitive: Finding["primitive"]): string[] | undefined {
  switch (primitive) {
    case "signature":
      return ["sign", "verify"];
    case "key-agree":
      return ["keygen", "keyderive"];
    case "kem":
      return ["keygen", "encapsulate", "decapsulate"];
    case "pke":
    case "ae":
    case "block-cipher":
    case "stream-cipher":
      return ["encrypt", "decrypt"];
    case "hash":
      return ["digest"];
    case "mac":
      return ["tag"];
    case "kdf":
      return ["keyderive"];
    default:
      return undefined;
  }
}

/** Build the CBOM document. `name` labels the scanned project. */
export function toCycloneDx(result: ScanResult, opts: { name?: string; timestamp?: Date; serial?: string } = {}) {
  const groups = groupFindings(result.findings).sort(
    (a, b) => a.algorithm.localeCompare(b.algorithm) || a.primitive.localeCompare(b.primitive)
  );
  const usedRefs = new Set<string>();
  const appRef = "application";

  const components = groups.map((g) => {
    let ref = `crypto/algorithm/${slug(g.algorithm)}@${g.primitive}`;
    for (let n = 2; usedRefs.has(ref); n++) ref = `crypto/algorithm/${slug(g.algorithm)}@${g.primitive}-${n}`;
    usedRefs.add(ref);

    const f = g.first;
    const occurrences: Occurrence[] = g.findings.slice(0, MAX_OCCURRENCES).map((x) => ({
      location: x.file,
      line: x.line,
      symbol: x.ruleId,
      additionalContext: x.snippet,
    }));
    const algorithmProperties: Record<string, unknown> = { primitive: g.primitive };
    if (f.cdxFamily) algorithmProperties.algorithmFamily = f.cdxFamily;
    const ps = parameterSet(g.algorithm);
    if (ps) algorithmProperties.parameterSetIdentifier = ps;
    if (f.curve) algorithmProperties.ellipticCurve = f.curve;
    const md = mode(g.algorithm);
    if (md) algorithmProperties.mode = md;
    const fns = cryptoFunctions(g.primitive);
    if (fns) algorithmProperties.cryptoFunctions = fns;

    const properties = [
      { name: "bulwark:status", value: f.status },
      { name: "bulwark:quantumVulnerable", value: String(f.quantumVulnerable) },
      { name: "bulwark:cnsa2", value: f.cnsa },
      { name: "bulwark:nistPqc", value: f.nist },
      { name: "bulwark:confidence", value: f.confidence },
      { name: "bulwark:occurrences", value: String(g.findings.length) },
    ];
    if (f.recommendation) properties.push({ name: "bulwark:recommendation", value: f.recommendation });

    const files = [...new Set(g.findings.map((x) => x.file))];
    return {
      type: "cryptographic-asset",
      "bom-ref": ref,
      name: g.algorithm,
      description: `Found ${g.findings.length} time(s) in ${files.length} file(s): ${files.slice(0, 5).join(", ")}${files.length > 5 ? ", ..." : ""}`,
      cryptoProperties: { assetType: "algorithm", algorithmProperties },
      evidence: { occurrences },
      properties,
    };
  });

  const projectName = opts.name ?? path.basename(result.root);
  return {
    bomFormat: "CycloneDX",
    specVersion: CBOM_SPEC_VERSION,
    serialNumber: opts.serial ?? `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: (opts.timestamp ?? new Date()).toISOString().replace(/\.\d{3}Z$/, "Z"),
      tools: { components: [{ type: "application", name: SCANNER_NAME, version: SCANNER_VERSION }] },
      component: { type: "application", "bom-ref": appRef, name: projectName },
    },
    components,
    dependencies: [{ ref: appRef, provides: components.map((c) => c["bom-ref"]) }],
  };
}
