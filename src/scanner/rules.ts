// Detection rules for the code scanner. Each rule matches a crypto API call or
// type (never a bare word), so UI strings and docs that mention "RSA" or
// "Curve25519" are not findings. Rules run on source with comments blanked out
// (see lexer.ts); string literals are kept so algorithm names can be read from
// getInstance("...") style calls.
//
// A rule's resolve() turns a match into one or more hits. Each hit names an
// algorithm the way Bulwark's classifier (../crypto-classify.ts) understands
// it, so the scanner and the inventory always agree on statuses.
//
// Every pattern is linear (no nested quantifiers) to stay safe on large or
// hostile input.

import type { Language } from "./lexer";

export type Primitive =
  | "kem"
  | "key-agree"
  | "pke"
  | "signature"
  | "ae"
  | "block-cipher"
  | "stream-cipher"
  | "key-wrap"
  | "hash"
  | "mac"
  | "kdf"
  | "unknown";

export type Confidence = "high" | "medium" | "low";

export type RuleHit = {
  /** Algorithm as the classifier reads it, e.g. "X25519", "ECDSA-P256", "SHA1withRSA". */
  algorithm: string;
  primitive: Primitive;
  confidence?: Confidence;
  /** Shown with the finding, e.g. how an algorithm was inferred. */
  note?: string;
  /** Classically broken (DES, RC4, ...) where the classifier has no rule. */
  weak?: boolean;
  /** Quantum-vulnerable where the classifier can't tell from the name alone. */
  quantumVulnerable?: true;
  /** CycloneDX 1.7 algorithmFamily (must be in cryptography-defs algorithmFamiliesEnum). */
  cdxFamily?: string;
  /** CycloneDX 1.7 ellipticCurve (must be in cryptography-defs ellipticCurvesEnum). */
  curve?: string;
};

export type RuleContext = {
  /** Original file text (with comments), for nearby-code hints. */
  raw: string;
  /** Offset of the match in the file. */
  index: number;
};

export type Rule = {
  id: string;
  langs: Language[];
  /** Must use the g flag. Matched against comment-stripped source. */
  pattern: RegExp;
  /** Only run the rule when the (comment-stripped) file matches this. */
  fileGate?: RegExp;
  resolve: (m: RegExpExecArray, ctx: RuleContext) => RuleHit[];
};

const JVM: Language[] = ["kotlin", "java"];
const SWIFT: Language[] = ["swift"];
const JS: Language[] = ["javascript"];
const GO: Language[] = ["go"];
const PY: Language[] = ["python"];
const CS: Language[] = ["csharp"];

const NODE_CRYPTO_GATE =
  /\brequire\s*\(\s*['"](?:node:)?crypto['"]\s*\)|\bfrom\s+['"](?:node:)?crypto['"]|\bimport\s*\(\s*['"](?:node:)?crypto['"]|\bcrypto\s*\.\s*(?:createSign|createHash|createCipheriv|generateKeyPair(?:Sync)?|createECDH|createDiffieHellman|sign|verify)\b/;

// --- Shared helpers ---------------------------------------------------------

const EC_CURVES: Record<string, { label: string; curve: string }> = {
  P256: { label: "P256", curve: "nist/P-256" },
  P384: { label: "P384", curve: "nist/P-384" },
  P521: { label: "P521", curve: "nist/P-521" },
  PRIME256V1: { label: "P256", curve: "nist/P-256" },
  SECP256R1: { label: "P256", curve: "nist/P-256" },
  SECP384R1: { label: "P384", curve: "nist/P-384" },
  SECP521R1: { label: "P521", curve: "nist/P-521" },
  SECP256K1: { label: "secp256k1", curve: "secg/secp256k1" },
};

function curveOf(name: string): { label: string; curve?: string } {
  const key = name.toUpperCase().replace(/[^A-Z0-9]/g, "");
  return EC_CURVES[key] ?? { label: name };
}

/** "SHA1" / "SHA-1" / "MD5" hash names that are classically broken. */
const WEAK_HASH = /^(SHA-?1|MD5|MD4|MD2)$/i;

function weakHashHit(hash: string): RuleHit[] {
  const h = hash.toUpperCase().replace(/^SHA(?!-)/, "SHA-");
  if (!WEAK_HASH.test(hash)) return [];
  return [{ algorithm: h === "SHA-1" ? "SHA-1" : h, primitive: "hash", cdxFamily: h === "SHA-1" ? "SHA-1" : h, weak: true }];
}

/** Hash name -> classifier form ("SHA-256" -> "SHA-256", "sha1" -> "SHA-1"). */
function hashName(raw: string): string {
  const s = raw.toUpperCase().replace(/[_\s]/g, "-");
  const m = /^SHA-?(1|224|256|384|512)$/.exec(s);
  if (m) return `SHA-${m[1]}`;
  const m3 = /^SHA3-?(224|256|384|512)$/.exec(s);
  if (m3) return `SHA3-${m3[1]}`;
  return s;
}

function hashFamily(h: string): string | undefined {
  if (/^SHA-1$/.test(h)) return "SHA-1";
  if (/^SHA-\d/.test(h)) return "SHA-2";
  if (/^SHA3-/.test(h)) return "SHA-3";
  if (/^MD5$/.test(h)) return "MD5";
  return undefined;
}

function hashHit(raw: string): RuleHit[] {
  const h = hashName(raw);
  if (WEAK_HASH.test(h)) return weakHashHit(h);
  return [{ algorithm: h, primitive: "hash", cdxFamily: hashFamily(h) }];
}

/**
 * Signature names in the "<hash>with<alg>" form used by JCA and others
 * ("SHA256withECDSA", "SHA1withRSA", "SHA256withRSA/PSS"). Also emits a weak
 * hash finding when the hash is SHA-1 or MD5.
 */
function hashWithAlg(name: string): RuleHit[] | null {
  const m = /^([A-Za-z0-9-]+?)with([A-Za-z0-9]+)/i.exec(name);
  if (!m) return null;
  const alg = m[2].toUpperCase();
  const family =
    alg === "RSA" || alg.startsWith("RSA") ? (/PSS/i.test(name) ? "RSASSA-PSS" : "RSASSA-PKCS1") :
    alg === "ECDSA" ? "ECDSA" :
    alg === "DSA" ? "DSA" :
    alg.startsWith("ED") ? "EdDSA" : undefined;
  return [{ algorithm: name, primitive: "signature", cdxFamily: family }, ...weakHashHit(m[1])];
}

/** Asymmetric algorithm names as JCA, Node and Android spell them. */
function asymmetric(name: string, fallback: Primitive): RuleHit[] {
  const u = name.toUpperCase().replace(/_/g, "-");
  if (/^RSA-?PSS$|^RSASSA-PSS$/.test(u)) return [{ algorithm: "RSA-PSS", primitive: "signature", cdxFamily: "RSASSA-PSS" }];
  if (/^RSA/.test(u)) return [{ algorithm: "RSA", primitive: fallback }];
  if (/^(EC|ECC)$/.test(u)) return [{ algorithm: "ECC", primitive: fallback }];
  if (/^ECDSA$/.test(u)) return [{ algorithm: "ECDSA", primitive: "signature", cdxFamily: "ECDSA" }];
  if (/^ECDH$/.test(u)) return [{ algorithm: "ECDH", primitive: "key-agree", cdxFamily: "ECDH" }];
  if (/^(DH|DIFFIEHELLMAN)$/.test(u)) return [{ algorithm: "DH", primitive: "key-agree", cdxFamily: "FFDH" }];
  if (/^DSA$/.test(u)) return [{ algorithm: "DSA", primitive: "signature", cdxFamily: "DSA" }];
  if (/^(X25519|XDH)$/.test(u)) return [{ algorithm: "X25519", primitive: "key-agree", cdxFamily: "ECDH", curve: "other/Curve25519" }];
  if (/^X448$/.test(u)) return [{ algorithm: "X448", primitive: "key-agree", cdxFamily: "ECDH", curve: "other/Curve448" }];
  if (/^(ED25519|EDDSA)$/.test(u)) return [{ algorithm: "Ed25519", primitive: "signature", cdxFamily: "EdDSA", curve: "other/Ed25519" }];
  if (/^ED448$/.test(u)) return [{ algorithm: "Ed448", primitive: "signature", cdxFamily: "EdDSA", curve: "other/Ed448" }];
  const kem = /^ML-?KEM(?:-?(512|768|1024))?$/.exec(u);
  if (kem) return [{ algorithm: kem[1] ? `ML-KEM-${kem[1]}` : "ML-KEM", primitive: "kem", cdxFamily: "ML-KEM" }];
  const dsa = /^ML-?DSA(?:-?(44|65|87))?$/.exec(u);
  if (dsa) return [{ algorithm: dsa[1] ? `ML-DSA-${dsa[1]}` : "ML-DSA", primitive: "signature", cdxFamily: "ML-DSA" }];
  if (/^SLH-?DSA/.test(u)) return [{ algorithm: name, primitive: "signature", cdxFamily: "SLH-DSA" }];
  return [{ algorithm: name, primitive: fallback }];
}

const WEAK_CIPHERS = /^(DES|DESEDE|3DES|TRIPLEDES|TDEA|RC2|RC4|ARCFOUR|BLOWFISH|BF|CAST5?|IDEA)$/i;

/** Symmetric cipher names: "AES/GCM/NoPadding", "AES_256/GCM/NoPadding", "aes-256-gcm", "des-ede3-cbc". */
function symmetric(name: string): RuleHit[] {
  const parts = name.split(/[/]/);
  const head = parts[0];
  const u = head.toUpperCase();
  if (/^RSA/.test(u)) {
    return [{ algorithm: "RSA", primitive: "pke", cdxFamily: /OAEP/i.test(name) ? "RSAES-OAEP" : "RSAES-PKCS1" }];
  }
  if (/^ECIES/.test(u)) return [{ algorithm: "ECIES", primitive: "pke", quantumVulnerable: true, cdxFamily: "ECIES" }];
  if (/^CHACHA20/.test(u)) return [{ algorithm: "ChaCha20-Poly1305", primitive: "ae", cdxFamily: "ChaCha20" }];

  // aes-256-gcm, AES_256, AES, AES256
  const aes = /^AES[-_]?(128|192|256)?(?:[-_]([A-Z0-9]+))?/.exec(u);
  if (aes) {
    const size = aes[1];
    const mode = (aes[2] ?? parts[1] ?? "").toUpperCase();
    const ae = mode === "GCM" || mode === "CCM" || mode === "SIV" || mode === "OCB";
    const label = ["AES", size, mode || undefined].filter(Boolean).join("-");
    return [{
      algorithm: label,
      primitive: mode === "KW" || mode === "WRAP" ? "key-wrap" : ae ? "ae" : "block-cipher",
      cdxFamily: "AES",
      note: size ? undefined : "Key size is not in the call; it comes from the key.",
    }];
  }
  const base = u.replace(/-.*/, "");
  if (WEAK_CIPHERS.test(base) || /^DES-EDE/.test(u)) {
    return [{
      algorithm: base === "DESEDE" || /^DES-EDE/.test(u) ? "3DES" : head,
      primitive: base === "RC4" || base === "ARCFOUR" ? "stream-cipher" : "block-cipher",
      weak: true,
    }];
  }
  return [{ algorithm: head, primitive: "unknown" }];
}

/**
 * For calls whose algorithm comes from the key at runtime (Node createSign,
 * crypto.sign): look at nearby code, comments included, for a hint.
 */
function inferSignatureFromContext(ctx: RuleContext, hash: string): RuleHit | null {
  const lineStart = ctx.raw.lastIndexOf("\n", ctx.index);
  let from = lineStart;
  for (let k = 0; k < 15 && from > 0; k++) from = ctx.raw.lastIndexOf("\n", from - 1);
  let to = ctx.index;
  for (let k = 0; k < 5 && to !== -1; k++) to = ctx.raw.indexOf("\n", to + 1);
  const window = ctx.raw.slice(Math.max(0, from), to === -1 ? undefined : to);
  const h = hash ? `-${hashName(hash)}` : "";
  const note = "Algorithm comes from the key at runtime; inferred from nearby code. Confirm.";
  if (/\bECDSA\b|\bES(256|384|512)\b|\.p8\b|_P8\b|prime256v1|secp256r1|\bP-256\b/i.test(window)) {
    return { algorithm: `ECDSA${h}`, primitive: "signature", confidence: "medium", note, cdxFamily: "ECDSA" };
  }
  if (/\bRSA\b|\b(RS|PS)(256|384|512)\b/.test(window)) {
    return { algorithm: `RSA${h}`, primitive: "signature", confidence: "medium", note, cdxFamily: "RSASSA-PKCS1" };
  }
  if (/\bEd25519\b/i.test(window)) {
    return { algorithm: "Ed25519", primitive: "signature", confidence: "medium", note, cdxFamily: "EdDSA" };
  }
  return null;
}

// --- Swift (CryptoKit, Security, CommonCrypto) -------------------------------

const SWIFT_RULES: Rule[] = [
  {
    id: "swift.cryptokit.curve25519-keyagreement",
    langs: SWIFT,
    pattern: /\bCurve25519\s*\.\s*KeyAgreement\b/g,
    resolve: () => [{ algorithm: "X25519", primitive: "key-agree", cdxFamily: "ECDH", curve: "other/Curve25519" }],
  },
  {
    id: "swift.cryptokit.curve25519-signing",
    langs: SWIFT,
    pattern: /\bCurve25519\s*\.\s*Signing\b/g,
    resolve: () => [{ algorithm: "Ed25519", primitive: "signature", cdxFamily: "EdDSA", curve: "other/Ed25519" }],
  },
  {
    id: "swift.cryptokit.nist-keyagreement",
    langs: SWIFT,
    pattern: /\b(P256|P384|P521)\s*\.\s*KeyAgreement\b/g,
    resolve: (m) => [{ algorithm: `ECDH-${m[1]}`, primitive: "key-agree", cdxFamily: "ECDH", curve: curveOf(m[1]).curve }],
  },
  {
    id: "swift.cryptokit.nist-signing",
    langs: SWIFT,
    pattern: /\b(P256|P384|P521)\s*\.\s*Signing\b/g,
    resolve: (m) => [{ algorithm: `ECDSA-${m[1]}`, primitive: "signature", cdxFamily: "ECDSA", curve: curveOf(m[1]).curve }],
  },
  {
    id: "swift.cryptokit.insecure-hash",
    langs: SWIFT,
    pattern: /\bInsecure\s*\.\s*(SHA1|MD5)\b/g,
    resolve: (m) => weakHashHit(m[1]),
  },
  {
    id: "swift.cryptokit.sha2",
    langs: SWIFT,
    pattern: /\bSHA(256|384|512)\s*(?:\.\s*hash\b|\(\s*\))/g,
    resolve: (m) => hashHit(`SHA-${m[1]}`),
  },
  {
    id: "swift.cryptokit.hkdf",
    langs: SWIFT,
    pattern: /\bHKDF\s*<\s*(?:Insecure\s*\.\s*)?(SHA\d+|MD5)\s*>/g,
    resolve: (m) => [{ algorithm: `HKDF-${hashName(m[1])}`, primitive: "kdf", cdxFamily: "HKDF" }, ...weakHashHit(m[1])],
  },
  {
    id: "swift.cryptokit.hkdf-derived-key",
    langs: SWIFT,
    pattern: /\.\s*hkdfDerivedSymmetricKey\s*\(\s*using\s*:\s*(?:Insecure\s*\.\s*)?(SHA\d+|MD5)\b/g,
    resolve: (m) => [{ algorithm: `HKDF-${hashName(m[1])}`, primitive: "kdf", cdxFamily: "HKDF" }, ...weakHashHit(m[1])],
  },
  {
    id: "swift.cryptokit.hmac",
    langs: SWIFT,
    pattern: /\bHMAC\s*<\s*(?:Insecure\s*\.\s*)?(SHA\d+|MD5)\s*>/g,
    resolve: (m) => [{ algorithm: `HMAC-${hashName(m[1])}`, primitive: "mac", cdxFamily: "HMAC" }],
  },
  {
    id: "swift.cryptokit.aes-gcm",
    langs: SWIFT,
    pattern: /\bAES\s*\.\s*GCM\b/g,
    resolve: () => [{
      algorithm: "AES-GCM",
      primitive: "ae",
      cdxFamily: "AES",
      note: "CryptoKit takes the AES key size from the SymmetricKey; confirm it is 256-bit.",
    }],
  },
  {
    id: "swift.cryptokit.aes-keywrap",
    langs: SWIFT,
    pattern: /\bAES\s*\.\s*KeyWrap\b/g,
    resolve: () => [{ algorithm: "AES-KW", primitive: "key-wrap", cdxFamily: "AES" }],
  },
  {
    id: "swift.cryptokit.chachapoly",
    langs: SWIFT,
    pattern: /\bChaChaPoly\s*\./g,
    resolve: () => [{ algorithm: "ChaCha20-Poly1305", primitive: "ae", cdxFamily: "ChaCha20" }],
  },
  {
    id: "swift.cryptokit.mlkem",
    langs: SWIFT,
    pattern: /\bMLKEM(768|1024)\s*\.\s*(?:PrivateKey|PublicKey|OneTimePrivateKey)\b/g,
    resolve: (m) => [{ algorithm: `ML-KEM-${m[1]}`, primitive: "kem", cdxFamily: "ML-KEM" }],
  },
  {
    id: "swift.cryptokit.mldsa",
    langs: SWIFT,
    pattern: /\bMLDSA(65|87)\s*\.\s*(?:PrivateKey|PublicKey)\b/g,
    resolve: (m) => [{ algorithm: `ML-DSA-${m[1]}`, primitive: "signature", cdxFamily: "ML-DSA" }],
  },
  {
    id: "swift.cryptokit.xwing",
    langs: SWIFT,
    pattern: /\bXWingMLKEM768X25519\b/g,
    resolve: () => [{ algorithm: "X25519MLKEM768", primitive: "kem", cdxFamily: "ML-KEM" }],
  },
  {
    id: "swift.security.key-type",
    langs: SWIFT,
    pattern: /\bkSecAttrKeyType(RSA|ECSECPrimeRandom|ECDSA|EC|DSA)\b/g,
    resolve: (m) => (m[1] === "RSA" ? [{ algorithm: "RSA", primitive: "unknown" }] :
      m[1] === "DSA" ? [{ algorithm: "DSA", primitive: "signature", cdxFamily: "DSA" }] :
      [{ algorithm: "ECC", primitive: "unknown" }]),
  },
  {
    id: "swift.security.seckey-algorithm",
    langs: SWIFT,
    pattern: /\.\s*(rsaSignature|rsaEncryption|ecdsaSignature|ecdhKeyExchange|eciesEncryption)(\w*)/g,
    resolve: (m) => {
      const rest = m[2];
      const sha = /SHA(1|224|256|384|512)/.exec(rest);
      const weak = sha && sha[1] === "1" ? weakHashHit("SHA1") : [];
      switch (m[1]) {
        case "rsaSignature":
          return [{ algorithm: "RSA", primitive: "signature", cdxFamily: /PSS/.test(rest) ? "RSASSA-PSS" : "RSASSA-PKCS1" }, ...weak];
        case "rsaEncryption":
          return [{ algorithm: "RSA", primitive: "pke", cdxFamily: /OAEP/.test(rest) ? "RSAES-OAEP" : "RSAES-PKCS1" }];
        case "ecdsaSignature":
          return [{ algorithm: "ECDSA", primitive: "signature", cdxFamily: "ECDSA" }, ...weak];
        case "ecdhKeyExchange":
          return [{ algorithm: "ECDH", primitive: "key-agree", cdxFamily: "ECDH" }];
        default:
          return [{ algorithm: "ECIES", primitive: "pke", quantumVulnerable: true, cdxFamily: "ECIES" }];
      }
    },
  },
  {
    id: "swift.commoncrypto.weak-hash",
    langs: SWIFT,
    pattern: /\bCC_(SHA1|MD5|MD4|MD2)\s*\(/g,
    resolve: (m) => weakHashHit(m[1]),
  },
  {
    id: "swift.commoncrypto.cipher",
    langs: SWIFT,
    pattern: /\bkCCAlgorithm(AES128|AES|DES|3DES|CAST|RC4|RC2|Blowfish)\b/g,
    resolve: (m) => (m[1].startsWith("AES") ? symmetric("AES") : symmetric(m[1] === "3DES" ? "DESede" : m[1])),
  },
];

// --- Kotlin / Java (JCA, Android, Bouncy Castle) ------------------------------

const getInstance = (cls: string) =>
  new RegExp(`\\b${cls}\\s*\\.\\s*getInstance\\s*\\(\\s*"([^"\\n]{1,80})"`, "g");

const JVM_RULES: Rule[] = [
  {
    id: "jvm.jca.keypairgenerator",
    langs: JVM,
    pattern: getInstance("KeyPairGenerator"),
    resolve: (m) => asymmetric(m[1], "unknown"),
  },
  {
    id: "jvm.jca.keyfactory",
    langs: JVM,
    pattern: getInstance("KeyFactory"),
    resolve: (m) => asymmetric(m[1], "unknown"),
  },
  {
    id: "jvm.jca.keyagreement",
    langs: JVM,
    pattern: getInstance("KeyAgreement"),
    resolve: (m) => asymmetric(m[1], "key-agree").map((h) => ({ ...h, primitive: h.primitive === "unknown" ? "key-agree" : h.primitive })),
  },
  {
    id: "jvm.jca.kem",
    langs: JVM,
    pattern: getInstance("KEM"),
    resolve: (m) => asymmetric(m[1], "kem"),
  },
  {
    id: "jvm.jca.signature",
    langs: JVM,
    pattern: getInstance("Signature"),
    resolve: (m) => hashWithAlg(m[1]) ?? asymmetric(m[1], "signature").map((h) => ({ ...h, primitive: "signature" as Primitive })),
  },
  {
    id: "jvm.jca.cipher",
    langs: JVM,
    pattern: getInstance("Cipher"),
    resolve: (m) => symmetric(m[1]),
  },
  {
    id: "jvm.jca.messagedigest",
    langs: JVM,
    pattern: getInstance("MessageDigest"),
    resolve: (m) => hashHit(m[1]),
  },
  {
    id: "jvm.jca.mac",
    langs: JVM,
    pattern: getInstance("Mac"),
    resolve: (m) => {
      const h = /^Hmac(.+)$/i.exec(m[1]);
      return [{ algorithm: h ? `HMAC-${hashName(h[1])}` : m[1], primitive: "mac", cdxFamily: h ? "HMAC" : undefined }];
    },
  },
  {
    id: "jvm.jca.secretkeyfactory",
    langs: JVM,
    pattern: getInstance("SecretKeyFactory"),
    resolve: (m) => {
      const p = /^PBKDF2WithHmac(.+)$/i.exec(m[1]);
      if (p) return [{ algorithm: `PBKDF2-${hashName(p[1])}`, primitive: "kdf", cdxFamily: "PBKDF2" }, ...weakHashHit(p[1])];
      return symmetric(m[1]);
    },
  },
  {
    id: "jvm.android.keyproperties",
    langs: JVM,
    pattern: /\bKeyProperties\s*\.\s*KEY_ALGORITHM_(RSA|EC|AES|3DES)\b/g,
    resolve: (m) => (m[1] === "RSA" ? [{ algorithm: "RSA", primitive: "unknown" }] :
      m[1] === "EC" ? [{ algorithm: "ECC", primitive: "unknown" }] :
      symmetric(m[1] === "3DES" ? "DESede" : "AES")),
  },
  {
    id: "jvm.androidx-security.scheme",
    langs: JVM,
    // Jetpack Security / Tink key schemes: AES256_GCM, AES256_SIV, AES256_GCM_HKDF_4KB, AES128_CTR_HMAC_SHA256 ...
    pattern: /\b(AES(?:128|256))_(GCM|SIV|CTR_HMAC_SHA256|EAX)\w*/g,
    resolve: (m) => [{
      algorithm: `AES-${m[1].slice(3)}-${m[2].startsWith("CTR") ? "CTR" : m[2]}`,
      primitive: m[2].startsWith("CTR") ? "block-cipher" : "ae",
      cdxFamily: "AES",
    }],
  },
  {
    id: "jvm.bouncycastle.x25519",
    langs: JVM,
    pattern: /\b(X25519|X448)(?:Agreement|PrivateKeyParameters|PublicKeyParameters|KeyPairGenerator)\b/g,
    resolve: (m) => asymmetric(m[1], "key-agree"),
  },
  {
    id: "jvm.bouncycastle.eddsa",
    langs: JVM,
    pattern: /\b(Ed25519|Ed448)(?:Signer|ctxSigner|phSigner|PrivateKeyParameters|PublicKeyParameters|KeyPairGenerator)\b/g,
    resolve: (m) => asymmetric(m[1], "signature"),
  },
  {
    id: "jvm.bouncycastle.ec",
    langs: JVM,
    pattern: /\b(ECDSASigner|ECDHBasicAgreement|ECDHCBasicAgreement|ECDHUBasicAgreement|ECMQVBasicAgreement)\b/g,
    resolve: (m) => (m[1] === "ECDSASigner" ? asymmetric("ECDSA", "signature") : asymmetric("ECDH", "key-agree")),
  },
  {
    id: "jvm.bouncycastle.rsa-dsa-dh",
    langs: JVM,
    pattern: /\b(RSAEngine|RSABlindedEngine|RSADigestSigner|PSSSigner|DSASigner|DHBasicAgreement)\b/g,
    resolve: (m) =>
      m[1] === "DSASigner" ? asymmetric("DSA", "signature") :
      m[1] === "DHBasicAgreement" ? asymmetric("DH", "key-agree") :
      m[1] === "PSSSigner" ? asymmetric("RSA-PSS", "signature") :
      m[1] === "RSADigestSigner" ? [{ algorithm: "RSA", primitive: "signature", cdxFamily: "RSASSA-PKCS1" }] :
      [{ algorithm: "RSA", primitive: "unknown" }],
  },
  {
    id: "jvm.bouncycastle.pqc-params",
    langs: JVM,
    pattern: /\b(?:MLKEMParameters|MLKEMParameterSpec)\s*\.\s*ml_kem_(512|768|1024)\b|\b(?:MLDSAParameters|MLDSAParameterSpec)\s*\.\s*ml_dsa_(44|65|87)\b/g,
    resolve: (m) => (m[1] ? asymmetric(`ML-KEM-${m[1]}`, "kem") : asymmetric(`ML-DSA-${m[2]}`, "signature")),
  },
];

// --- JavaScript / TypeScript (Node crypto, WebCrypto, common libraries) ------

const Q = "['\"`]";
const JS_RULES: Rule[] = [
  {
    id: "js.node.generate-keypair",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bgenerateKeyPair(?:Sync)?\\s*\\(\\s*${Q}([\\w-]{1,20})${Q}`, "g"),
    resolve: (m) => asymmetric(m[1], "unknown"),
  },
  {
    id: "js.node.ecdh",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bcreateECDH\\s*\\(\\s*${Q}([\\w-]{1,30})${Q}`, "g"),
    resolve: (m) => {
      const c = curveOf(m[1]);
      return [{ algorithm: `ECDH-${c.label}`, primitive: "key-agree", cdxFamily: "ECDH", curve: c.curve }];
    },
  },
  {
    id: "js.node.dh",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: /\b(?:createDiffieHellman|createDiffieHellmanGroup|getDiffieHellman)\s*\(/g,
    resolve: () => asymmetric("DH", "key-agree"),
  },
  {
    id: "js.node.create-sign",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\b(?:createSign|createVerify)\\s*\\(\\s*${Q}([\\w-]{1,40})${Q}`, "g"),
    resolve: (m, ctx) => {
      const name = m[1];
      const withAlg = hashWithAlg(name);
      if (withAlg) return withAlg;
      const u = name.toUpperCase();
      if (/^RSA-/.test(u)) return [{ algorithm: name, primitive: "signature", cdxFamily: "RSASSA-PKCS1" }, ...weakHashHit(u.slice(4))];
      if (/^ECDSA-WITH-/.test(u)) return [{ algorithm: `ECDSA-${u.slice(11)}`, primitive: "signature", cdxFamily: "ECDSA" }, ...weakHashHit(u.slice(11))];
      // The name is only a hash ("SHA256"): the key decides RSA, ECDSA or DSA.
      // createSign doesn't take ML-DSA keys, so every option is quantum-vulnerable.
      const hit = inferSignatureFromContext(ctx, name) ?? {
        algorithm: `RSA/ECDSA-${hashName(name)}`,
        primitive: "signature" as Primitive,
        confidence: "low" as Confidence,
        quantumVulnerable: true as const,
        note: "Algorithm comes from the key at runtime (RSA, ECDSA or DSA); all are quantum-vulnerable.",
      };
      return [{ ...hit, quantumVulnerable: true }, ...weakHashHit(name)];
    },
  },
  {
    id: "js.node.one-shot-sign",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bcrypto\\s*\\.\\s*(?:sign|verify)\\s*\\(\\s*(null|undefined|${Q}[\\w-]{1,20}${Q})`, "g"),
    resolve: (m, ctx) => {
      const hash = /^['"`]/.test(m[1]) ? m[1].slice(1, -1) : "";
      const hit = inferSignatureFromContext(ctx, hash);
      if (hit) return [hit, ...weakHashHit(hash)];
      return [{
        algorithm: hash ? `key-dependent signature (${hashName(hash)})` : "key-dependent signature",
        primitive: "signature",
        confidence: "low",
        note: "crypto.sign takes its algorithm from the key: RSA, ECDSA, Ed25519 (quantum-vulnerable) or ML-DSA (Node 24.7+). Check the key type.",
      }, ...weakHashHit(hash)];
    },
  },
  {
    id: "js.node.rsa-encrypt",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: /\b(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\s*\(/g,
    resolve: () => [{ algorithm: "RSA", primitive: "pke", cdxFamily: "RSAES-OAEP" }],
  },
  {
    id: "js.node.hash",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bcreateHash\\s*\\(\\s*${Q}([\\w-]{1,20})${Q}`, "g"),
    resolve: (m) => hashHit(m[1]),
  },
  {
    id: "js.node.hmac",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bcreateHmac\\s*\\(\\s*${Q}([\\w-]{1,20})${Q}`, "g"),
    resolve: (m) => [{ algorithm: `HMAC-${hashName(m[1])}`, primitive: "mac", cdxFamily: "HMAC" }],
  },
  {
    id: "js.node.cipher",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bcreate(?:Cipheriv|Decipheriv|Cipher|Decipher)\\s*\\(\\s*${Q}([\\w-]{1,30})${Q}`, "g"),
    resolve: (m) => symmetric(m[1]),
  },
  {
    id: "js.node.kdf",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: /\bcrypto\s*\.\s*(pbkdf2|pbkdf2Sync|scrypt|scryptSync|hkdf|hkdfSync)\s*\(/g,
    resolve: (m) => {
      const k = m[1].replace(/Sync$/, "");
      return [{ algorithm: k.toUpperCase(), primitive: "kdf", cdxFamily: k === "scrypt" ? "scrypt" : k.toUpperCase() }];
    },
  },
  {
    id: "js.webcrypto.algorithm",
    langs: JS,
    fileGate: /\bsubtle\b/,
    pattern: new RegExp(
      `\\bname\\s*:\\s*${Q}(RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|Ed25519|Ed448|X25519|X448|AES-GCM|AES-CBC|AES-CTR|AES-KW|HMAC|HKDF|PBKDF2|ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87))${Q}`,
      "g"
    ),
    resolve: (m) => {
      const n = m[1];
      if (n.startsWith("RSASSA")) return [{ algorithm: "RSA", primitive: "signature", cdxFamily: "RSASSA-PKCS1" }];
      if (n === "RSA-PSS") return asymmetric("RSA-PSS", "signature");
      if (n === "RSA-OAEP") return [{ algorithm: "RSA", primitive: "pke", cdxFamily: "RSAES-OAEP" }];
      if (n.startsWith("AES")) return symmetric(n);
      if (n === "HMAC") return [{ algorithm: "HMAC", primitive: "mac", cdxFamily: "HMAC" }];
      if (n === "HKDF" || n === "PBKDF2") return [{ algorithm: n, primitive: "kdf", cdxFamily: n }];
      return asymmetric(n, "unknown");
    },
  },
  {
    id: "js.jwt.algorithm",
    langs: JS,
    pattern: new RegExp(`\\b(?:algorithms?|alg)\\s*:\\s*\\[?\\s*${Q}((?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA|Ed25519|ML-DSA-(?:44|65|87))${Q}`, "g"),
    resolve: (m) => {
      const a = m[1];
      const bits = a.slice(2);
      if (a.startsWith("RS")) return [{ algorithm: `RSA-SHA-${bits}`, primitive: "signature", cdxFamily: "RSASSA-PKCS1" }];
      if (a.startsWith("PS")) return [{ algorithm: `RSA-PSS-SHA-${bits}`, primitive: "signature", cdxFamily: "RSASSA-PSS" }];
      if (a === "ES256K") return [{ algorithm: "ECDSA-secp256k1", primitive: "signature", cdxFamily: "ECDSA", curve: "secg/secp256k1" }];
      if (a.startsWith("ES")) {
        const curve = bits === "256" ? "P256" : bits === "384" ? "P384" : "P521";
        return [{ algorithm: `ECDSA-${curve}`, primitive: "signature", cdxFamily: "ECDSA", curve: curveOf(curve).curve }];
      }
      return asymmetric(a === "EdDSA" ? "Ed25519" : a, "signature");
    },
  },
  {
    id: "js.tweetnacl",
    langs: JS,
    pattern: /\bnacl\s*\.\s*(box|scalarMult|sign)\b/g,
    resolve: (m) => (m[1] === "sign" ? asymmetric("Ed25519", "signature") : asymmetric("X25519", "key-agree")),
  },
  {
    id: "js.noble-curves",
    langs: JS,
    pattern: new RegExp(`\\bfrom\\s+${Q}@noble/curves/(ed25519|ed448|secp256k1|p256|p384|p521|nist)(?:\\.js)?${Q}`, "g"),
    resolve: (m) => {
      const mod = m[1];
      if (mod === "ed25519") return [...asymmetric("Ed25519", "signature"), ...asymmetric("X25519", "key-agree")].map((h) => ({ ...h, confidence: "medium" as Confidence, note: "Module import; check which of its algorithms is used." }));
      if (mod === "ed448") return asymmetric("Ed448", "signature");
      if (mod === "secp256k1") return [{ algorithm: "ECDSA-secp256k1", primitive: "signature", cdxFamily: "ECDSA", curve: "secg/secp256k1" }];
      return [{ algorithm: "ECC", primitive: "unknown", confidence: "medium", note: "NIST curve module import; check whether it is used for ECDSA or ECDH." }];
    },
  },
  {
    id: "js.noble-post-quantum",
    langs: JS,
    pattern: new RegExp(`\\bfrom\\s+${Q}@noble/post-quantum/(ml-kem|ml-dsa|slh-dsa)(?:\\.js)?${Q}`, "g"),
    resolve: (m) => asymmetric(m[1] === "ml-kem" ? "ML-KEM" : m[1] === "ml-dsa" ? "ML-DSA" : "SLH-DSA", "unknown"),
  },
  {
    id: "js.node-forge.rsa",
    langs: JS,
    pattern: /\bforge\s*\.\s*pki\s*\.\s*rsa\b/g,
    resolve: () => [{ algorithm: "RSA", primitive: "unknown" }],
  },
  {
    id: "js.elliptic",
    langs: JS,
    pattern: new RegExp(`\\bnew\\s+(?:EC|elliptic\\s*\\.\\s*ec)\\s*\\(\\s*${Q}(\\w{1,20})${Q}`, "g"),
    resolve: (m) => {
      if (m[1] === "curve25519" || m[1] === "ed25519") return asymmetric(m[1] === "ed25519" ? "Ed25519" : "X25519", "unknown");
      return [{ algorithm: "ECC", primitive: "unknown", curve: curveOf(m[1]).curve, note: `Curve ${m[1]}; check whether it is used for ECDSA or ECDH.` }];
    },
  },
];


// --- Go (standard library, x/crypto) -------------------------------------------

const GO_RULES: Rule[] = [
  {
    id: "go.ecdh",
    langs: GO,
    pattern: /\becdh\s*\.\s*(X25519|P256|P384|P521)\s*\(\s*\)/g,
    resolve: (m) =>
      m[1] === "X25519"
        ? asymmetric("X25519", "key-agree")
        : [{ algorithm: `ECDH-${m[1]}`, primitive: "key-agree", cdxFamily: "ECDH", curve: curveOf(m[1]).curve }],
  },
  {
    id: "go.x-curve25519",
    langs: GO,
    pattern: /\bcurve25519\s*\.\s*(?:X25519|ScalarMult|ScalarBaseMult)\s*\(/g,
    resolve: () => asymmetric("X25519", "key-agree"),
  },
  {
    id: "go.ecdsa",
    langs: GO,
    pattern: /\becdsa\s*\.\s*(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\(/g,
    resolve: (m, ctx) => {
      const near = ctx.raw.slice(ctx.index, ctx.index + 200);
      const c = /elliptic\s*\.\s*(P224|P256|P384|P521)\s*\(/.exec(near);
      return [{ algorithm: c ? `ECDSA-${c[1]}` : "ECDSA", primitive: "signature", cdxFamily: "ECDSA", curve: c ? curveOf(c[1]).curve : undefined }];
    },
  },
  {
    id: "go.ed25519",
    langs: GO,
    pattern: /\bed25519\s*\.\s*(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\s*\(/g,
    resolve: () => asymmetric("Ed25519", "signature"),
  },
  {
    id: "go.rsa",
    langs: GO,
    pattern: /\brsa\s*\.\s*(GenerateKey|GenerateMultiPrimeKey|SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS|EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15)\s*\(/g,
    resolve: (m) => {
      const f = m[1];
      if (/^(Sign|Verify)PSS$/.test(f)) return [{ algorithm: "RSA-PSS", primitive: "signature", cdxFamily: "RSASSA-PSS" }];
      if (/PKCS1v15$/.test(f) && /^(Sign|Verify)/.test(f)) return [{ algorithm: "RSA", primitive: "signature", cdxFamily: "RSASSA-PKCS1" }];
      if (/OAEP$/.test(f)) return [{ algorithm: "RSA-OAEP", primitive: "pke", cdxFamily: "RSAES-OAEP" }];
      if (/PKCS1v15$/.test(f)) return [{ algorithm: "RSA", primitive: "pke", cdxFamily: "RSAES-PKCS1" }];
      return [{ algorithm: "RSA", primitive: "unknown" }];
    },
  },
  {
    id: "go.dsa",
    langs: GO,
    pattern: /\bdsa\s*\.\s*(?:GenerateKey|GenerateParameters|Sign)\s*\(/g,
    resolve: () => asymmetric("DSA", "signature"),
  },
  {
    id: "go.mlkem",
    langs: GO,
    pattern: /\bmlkem\s*\.\s*(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)(768|1024)\s*\(/g,
    resolve: (m) => asymmetric(`ML-KEM-${m[1]}`, "kem"),
  },
  {
    id: "go.mldsa",
    langs: GO,
    pattern: /\bmldsa\s*\.\s*MLDSA(44|65|87)\s*\(\s*\)/g,
    resolve: (m) => asymmetric(`ML-DSA-${m[1]}`, "signature"),
  },
  {
    id: "go.tls-curve",
    langs: GO,
    pattern: /\btls\s*\.\s*(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519|CurveP256|CurveP384|CurveP521)\b/g,
    resolve: (m) => {
      const g = m[1];
      if (/MLKEM/.test(g)) return [{ algorithm: g.replace(/^SecP(\d+)r1/, "SecP$1r1"), primitive: "kem", cdxFamily: "ML-KEM" }];
      if (g === "X25519") return asymmetric("X25519", "key-agree");
      const c = g.replace("Curve", "");
      return [{ algorithm: `ECDH-${c}`, primitive: "key-agree", cdxFamily: "ECDH", curve: curveOf(c).curve, note: "A TLS curve preference; listing only classical curves turns off post-quantum key exchange." }];
    },
  },
  {
    id: "go.hash",
    langs: GO,
    pattern: /\b(md5|sha1|sha256|sha512|sha3)\s*\.\s*(New|Sum|New224|Sum224|New256|Sum256|New384|Sum384|New512|Sum512)\s*\(/g,
    resolve: (m) => {
      const pkg = m[1];
      const size = /(\d+)$/.exec(m[2])?.[1];
      if (pkg === "md5") return hashHit("MD5");
      if (pkg === "sha1") return hashHit("SHA1");
      if (pkg === "sha3") return hashHit(`SHA3-${size ?? "256"}`);
      if (pkg === "sha256") return hashHit(size === "224" ? "SHA224" : "SHA256");
      return hashHit(size === "384" ? "SHA384" : size === "224" || size === "256" ? `SHA512/${size}` : "SHA512");
    },
  },
  {
    id: "go.hmac",
    langs: GO,
    pattern: /\bhmac\s*\.\s*New\s*\(\s*(md5|sha1|sha256|sha512)\s*\.\s*New(384)?\b/g,
    resolve: (m) => {
      const h = m[1] === "md5" ? "MD5" : m[1] === "sha1" ? "SHA-1" : m[1] === "sha256" ? "SHA-256" : m[2] ? "SHA-384" : "SHA-512";
      return [{ algorithm: `HMAC-${h}`, primitive: "mac", cdxFamily: "HMAC" }];
    },
  },
  {
    id: "go.cipher",
    langs: GO,
    pattern: /\b(aes|des|rc4|blowfish|chacha20poly1305)\s*\.\s*(NewCipher|NewTripleDESCipher|New|NewX)\s*\(/g,
    resolve: (m) => {
      if (m[1] === "aes") return [{ algorithm: "AES", primitive: "block-cipher", cdxFamily: "AES", note: "Key size comes from the key passed in (16 or 32 bytes)." }];
      if (m[1] === "chacha20poly1305") return [{ algorithm: "ChaCha20-Poly1305", primitive: "ae", cdxFamily: "ChaCha20" }];
      if (m[1] === "des") return symmetric(m[2] === "NewTripleDESCipher" ? "DESede" : "DES");
      return symmetric(m[1] === "rc4" ? "RC4" : "Blowfish");
    },
  },
  {
    id: "go.kdf",
    langs: GO,
    pattern: /\b(pbkdf2|hkdf|scrypt|argon2)\s*\.\s*(Key|New|Extract|Expand|IDKey)\s*\(/g,
    resolve: (m) => [{ algorithm: m[1] === "argon2" ? "Argon2" : m[1].toUpperCase(), primitive: "kdf", cdxFamily: m[1] === "scrypt" ? "scrypt" : m[1] === "argon2" ? "Argon2" : m[1].toUpperCase() }],
  },
];

// --- Python (cryptography, hashlib, PyCryptodome, liboqs) ------------------------

const PY_RULES: Rule[] = [
  {
    id: "py.cryptography.ec-curve",
    langs: PY,
    pattern: /\bec\s*\.\s*(SECP256R1|SECP384R1|SECP521R1|SECP256K1)\s*\(/g,
    resolve: (m) => [{ algorithm: "ECC", primitive: "unknown", curve: curveOf(m[1]).curve, note: `Curve ${m[1]}; ECDSA or ECDH per the surrounding call.` }],
  },
  {
    id: "py.cryptography.ec-use",
    langs: PY,
    pattern: /\bec\s*\.\s*(ECDSA|ECDH)\s*\(/g,
    resolve: (m) => asymmetric(m[1], m[1] === "ECDSA" ? "signature" : "key-agree"),
  },
  {
    id: "py.cryptography.rsa",
    langs: PY,
    pattern: /\brsa\s*\.\s*generate_private_key\s*\(/g,
    resolve: () => [{ algorithm: "RSA", primitive: "unknown" }],
  },
  {
    id: "py.cryptography.padding",
    langs: PY,
    pattern: /\bpadding\s*\.\s*(OAEP|PSS|PKCS1v15)\s*\(/g,
    resolve: (m) =>
      m[1] === "OAEP"
        ? [{ algorithm: "RSA-OAEP", primitive: "pke", cdxFamily: "RSAES-OAEP" }]
        : m[1] === "PSS"
          ? [{ algorithm: "RSA-PSS", primitive: "signature", cdxFamily: "RSASSA-PSS" }]
          : [{ algorithm: "RSA", primitive: "signature", cdxFamily: "RSASSA-PKCS1", note: "PKCS1v15 padding: a signature, or encryption if passed to encrypt()." }],
  },
  {
    id: "py.cryptography.curve25519-448",
    langs: PY,
    pattern: /\b(X25519|X448|Ed25519|Ed448)Private(?:Key)?\s*\.\s*(?:generate|from_private_bytes)\s*\(/g,
    resolve: (m) => asymmetric(m[1], m[1].startsWith("X") ? "key-agree" : "signature"),
  },
  {
    id: "py.cryptography.dsa-dh",
    langs: PY,
    pattern: /\b(dsa|dh)\s*\.\s*generate_(?:private_key|parameters)\s*\(/g,
    resolve: (m) => asymmetric(m[1] === "dsa" ? "DSA" : "DH", m[1] === "dsa" ? "signature" : "key-agree"),
  },
  {
    id: "py.cryptography.pqc",
    langs: PY,
    pattern: /\b(MLKEM(?:512|768|1024)|MLDSA(?:44|65|87))PrivateKey\s*\.\s*(?:generate|from_seed_bytes)\s*\(/g,
    resolve: (m) => asymmetric(m[1].replace(/^(MLKEM|MLDSA)/, (x) => (x === "MLKEM" ? "ML-KEM-" : "ML-DSA-")), "unknown"),
  },
  {
    id: "py.oqs",
    langs: PY,
    pattern: /\boqs\s*\.\s*(?:KeyEncapsulation|Signature)\s*\(\s*['"]([\w-]{1,30})['"]/g,
    resolve: (m) => asymmetric(m[1], "unknown"),
  },
  {
    id: "py.hashlib",
    langs: PY,
    pattern: /\bhashlib\s*\.\s*(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512)\s*\(/g,
    resolve: (m) => hashHit(m[1].replace("_", "-")),
  },
  {
    id: "py.hashlib-new",
    langs: PY,
    pattern: /\bhashlib\s*\.\s*new\s*\(\s*['"]([\w-]{1,20})['"]/g,
    resolve: (m) => hashHit(m[1]),
  },
  {
    id: "py.cryptography.hashes",
    langs: PY,
    pattern: /\bhashes\s*\.\s*(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\s*\(/g,
    resolve: (m) => hashHit(m[1].replace("_", "-")),
  },
  {
    id: "py.hmac",
    langs: PY,
    pattern: /\bhmac\s*\.\s*(?:new|digest)\s*\([^)\n]{0,120}?(?:hashlib\s*\.\s*|digestmod\s*=\s*['"]|['"])(md5|sha1|sha256|sha384|sha512)\b/g,
    resolve: (m) => [{ algorithm: `HMAC-${hashName(m[1])}`, primitive: "mac", cdxFamily: "HMAC" }],
  },
  {
    id: "py.cryptography.cipher",
    langs: PY,
    pattern: /\b(?:algorithms\s*\.\s*)?(AESGCM|AESCCM|AESSIV|AESOCB3|ChaCha20Poly1305)\s*\(|\balgorithms\s*\.\s*(AES|AES128|AES256|TripleDES|Blowfish|ARC4|CAST5|IDEA|SEED|Camellia)\s*\(/g,
    resolve: (m) => {
      if (m[1]) {
        if (m[1] === "ChaCha20Poly1305") return [{ algorithm: "ChaCha20-Poly1305", primitive: "ae", cdxFamily: "ChaCha20" }];
        const mode = m[1].slice(3).replace("OCB3", "OCB");
        return [{ algorithm: `AES-${mode}`, primitive: "ae", cdxFamily: "AES", note: "Key size comes from the key." }];
      }
      const a = m[2];
      if (a === "AES128" || a === "AES256") return symmetric(`AES-${a.slice(3)}`);
      if (a === "AES") return symmetric("AES");
      if (a === "TripleDES") return symmetric("DESede");
      if (a === "ARC4") return symmetric("RC4");
      if (a === "Blowfish" || a === "CAST5" || a === "IDEA") return symmetric(a.toUpperCase());
      return [{ algorithm: a, primitive: "block-cipher" }];
    },
  },
  {
    id: "py.pycryptodome",
    langs: PY,
    pattern: /\b(RSA|ECC|DSA|DES|DES3|ARC4|Blowfish|AES|PKCS1_OAEP|PKCS1_v1_5|pkcs1_15|DSS)\s*\.\s*(generate|new|import_key)\s*\(/g,
    fileGate: /\bfrom\s+Crypto(?:dome)?\b|\bimport\s+Crypto(?:dome)?\b/,
    resolve: (m, ctx) => {
      const k = m[1];
      if (k === "RSA" || k === "ECC" || k === "DSA") return asymmetric(k === "ECC" ? "EC" : k, k === "DSA" ? "signature" : "unknown");
      if (k === "PKCS1_OAEP") return [{ algorithm: "RSA-OAEP", primitive: "pke", cdxFamily: "RSAES-OAEP" }];
      if (k === "PKCS1_v1_5") return [{ algorithm: "RSA", primitive: "pke", cdxFamily: "RSAES-PKCS1" }];
      if (k === "pkcs1_15") return [{ algorithm: "RSA", primitive: "signature", cdxFamily: "RSASSA-PKCS1" }];
      if (k === "DSS") return [{ algorithm: "ECDSA/DSA", primitive: "signature", quantumVulnerable: true, confidence: "medium" }];
      if (k === "AES") {
        const near = ctx.raw.slice(ctx.index, ctx.index + 160);
        const mode = /AES\s*\.\s*MODE_([A-Z]+)/.exec(near)?.[1];
        return symmetric(mode ? `AES-${mode}` : "AES");
      }
      return symmetric(k === "DES3" ? "DESede" : k === "ARC4" ? "RC4" : k.toUpperCase());
    },
  },
  {
    id: "py.kdf",
    langs: PY,
    pattern: /\b(PBKDF2HMAC|HKDF|Scrypt|pbkdf2_hmac)\s*\(/g,
    resolve: (m) => {
      const k = m[1] === "pbkdf2_hmac" || m[1] === "PBKDF2HMAC" ? "PBKDF2" : m[1] === "Scrypt" ? "scrypt" : "HKDF";
      return [{ algorithm: k, primitive: "kdf", cdxFamily: k }];
    },
  },
];

// --- C# (.NET System.Security.Cryptography, Bouncy Castle) ----------------------

const CS_RULES: Rule[] = [
  {
    id: "cs.asymmetric",
    langs: CS,
    pattern: /\b(RSA|ECDsa|ECDiffieHellman|DSA)(?:Cng|OpenSsl)?\s*\.\s*Create\s*\(|\bnew\s+(RSACryptoServiceProvider|DSACryptoServiceProvider|RSACng|ECDsaCng|ECDiffieHellmanCng)\s*\(/g,
    resolve: (m, ctx) => {
      const k = (m[1] ?? m[2]).replace(/CryptoServiceProvider|Cng/, "");
      const near = ctx.raw.slice(ctx.index, ctx.index + 160);
      const c = /NamedCurves\s*\.\s*nist(P256|P384|P521)/.exec(near);
      if (k === "ECDsa") return [{ algorithm: c ? `ECDSA-P${c[1].slice(1)}` : "ECDSA", primitive: "signature", cdxFamily: "ECDSA", curve: c ? curveOf(c[1]).curve : undefined }];
      if (k === "ECDiffieHellman") return [{ algorithm: c ? `ECDH-P${c[1].slice(1)}` : "ECDH", primitive: "key-agree", cdxFamily: "ECDH", curve: c ? curveOf(c[1]).curve : undefined }];
      if (k === "DSA") return asymmetric("DSA", "signature");
      return [{ algorithm: "RSA", primitive: "unknown" }];
    },
  },
  {
    id: "cs.rsa-padding",
    langs: CS,
    pattern: /\bRSAEncryptionPadding\s*\.\s*(Oaep\w*|Pkcs1)\b|\bRSASignaturePadding\s*\.\s*(Pss|Pkcs1)\b/g,
    resolve: (m) =>
      m[1]
        ? [{ algorithm: /^Oaep/.test(m[1]) ? "RSA-OAEP" : "RSA", primitive: "pke", cdxFamily: /^Oaep/.test(m[1]) ? "RSAES-OAEP" : "RSAES-PKCS1" }]
        : [{ algorithm: m[2] === "Pss" ? "RSA-PSS" : "RSA", primitive: "signature", cdxFamily: m[2] === "Pss" ? "RSASSA-PSS" : "RSASSA-PKCS1" }],
  },
  {
    id: "cs.pqc",
    langs: CS,
    pattern: /\b(MLKem|MLDsa)Algorithm\s*\.\s*(MLKem|MLDsa)(\d{2,4})\b/g,
    resolve: (m) => asymmetric(`${m[1] === "MLKem" ? "ML-KEM" : "ML-DSA"}-${m[3]}`, "unknown"),
  },
  {
    id: "cs.hash",
    langs: CS,
    pattern: /\b(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)(?:Managed|CryptoServiceProvider|Cng)?\s*\.\s*(?:Create|HashData|TryHashData)\s*\(|\bnew\s+(MD5|SHA1|SHA256|SHA384|SHA512)(?:Managed|CryptoServiceProvider|Cng)\s*\(/g,
    resolve: (m) => hashHit((m[1] ?? m[3]).replace("_", "-")),
  },
  {
    id: "cs.hash-name",
    langs: CS,
    pattern: /\bHashAlgorithmName\s*\.\s*(MD5|SHA1)\b/g,
    resolve: (m) => hashHit(m[1]),
  },
  {
    id: "cs.hmac",
    langs: CS,
    pattern: /\b(?:new\s+)?HMAC(MD5|SHA1|SHA256|SHA384|SHA512)\s*(?:\(|\.\s*HashData\s*\()/g,
    resolve: (m) => [{ algorithm: `HMAC-${hashName(m[1])}`, primitive: "mac", cdxFamily: "HMAC" }],
  },
  {
    id: "cs.cipher",
    langs: CS,
    pattern: /\b(Aes|DES|TripleDES|RC2|Rijndael)(?:Managed|CryptoServiceProvider|Cng)?\s*\.\s*Create\s*\(|\bnew\s+(AesGcm|AesCcm|ChaCha20Poly1305|RijndaelManaged|DESCryptoServiceProvider|TripleDESCryptoServiceProvider|AesManaged)\s*\(/g,
    resolve: (m) => {
      const k = m[1] ?? m[2];
      if (k === "AesGcm") return [{ algorithm: "AES-GCM", primitive: "ae", cdxFamily: "AES", note: "Key size comes from the key." }];
      if (k === "AesCcm") return [{ algorithm: "AES-CCM", primitive: "ae", cdxFamily: "AES", note: "Key size comes from the key." }];
      if (k === "ChaCha20Poly1305") return [{ algorithm: "ChaCha20-Poly1305", primitive: "ae", cdxFamily: "ChaCha20" }];
      if (/^(Aes|AesManaged|Rijndael|RijndaelManaged)$/.test(k)) return symmetric("AES");
      if (/^TripleDES/.test(k)) return symmetric("DESede");
      if (/^DES/.test(k)) return symmetric("DES");
      return symmetric("RC2");
    },
  },
  {
    id: "cs.kdf",
    langs: CS,
    pattern: /\b(?:new\s+Rfc2898DeriveBytes|Rfc2898DeriveBytes\s*\.\s*Pbkdf2|HKDF\s*\.\s*(?:DeriveKey|Expand|Extract))\s*\(/g,
    resolve: (m) => (/HKDF/.test(m[0]) ? [{ algorithm: "HKDF", primitive: "kdf", cdxFamily: "HKDF" }] : [{ algorithm: "PBKDF2", primitive: "kdf", cdxFamily: "PBKDF2" }]),
  },
];

export const RULES: Rule[] = [...SWIFT_RULES, ...JVM_RULES, ...JS_RULES, ...GO_RULES, ...PY_RULES, ...CS_RULES];
