// Algorithm classifier for the cryptographic inventory. Pure and table-driven:
// every rule lives in RULES below so it can be reviewed and edited in one place.
//
// The statuses mirror the control targets of Bulwark's CNSA 2.0 and NIST PQC
// assessments. Where those targets and the original rule list disagreed
// (ML-DSA-44, SHA3), the assessment targets won.
//
// Anything that matches no rule is UNKNOWN. The classifier never guesses.

export type FrameworkStatus = "MEETS" | "TRANSITION" | "BELOW" | "UNKNOWN";
export type QuantumVulnerable = true | false | "unknown";
export type FrameworkKey = "cnsa" | "nist";

export const FRAMEWORK_STATUSES: FrameworkStatus[] = ["MEETS", "TRANSITION", "BELOW", "UNKNOWN"];

/** Bulwark assessment framework names to classifier keys. */
export const FRAMEWORK_KEYS: Record<string, FrameworkKey> = {
  "CNSA 2.0": "cnsa",
  "NIST PQC": "nist",
};

export type Classification = {
  /** The input after normalization, e.g. "MLKEM768". Empty for blank input. */
  normalized: string;
  /** Rule that matched, or null. */
  ruleId: string | null;
  family: string | null;
  quantumVulnerable: QuantumVulnerable;
  cnsa: FrameworkStatus;
  nist: FrameworkStatus;
  note: string | null;
};

type Rule = {
  id: string;
  family: string;
  /** Matched against the normalized string (upper case, letters and digits only). */
  match: RegExp;
  quantumVulnerable: QuantumVulnerable;
  cnsa: FrameworkStatus;
  nist: FrameworkStatus;
  note?: string;
};

// ---------------------------------------------------------------------------
// THE RULE TABLE. First match wins, so more specific rows come first.
// Inputs are normalized before matching: upper case, aliases applied, and
// everything but A-Z and 0-9 removed ("ML-KEM-768" -> "MLKEM768").
// ---------------------------------------------------------------------------
const CLASSICAL_KEX = "(X25519|X448|SECP\\d{3}R1|P\\d{3}|ECDHE?|ECC|RSA|FFDHE?\\d*|DHE?)";

export const RULES: Rule[] = [
  // Hybrid key establishment: a classical group combined with ML-KEM, in either order.
  {
    id: "hybrid-mlkem512",
    family: "Hybrid ML-KEM",
    match: new RegExp(`^(?=.*MLKEM512)(?=.*${CLASSICAL_KEX})`),
    quantumVulnerable: false,
    cnsa: "BELOW",
    nist: "TRANSITION",
    note: "Hybrid with ML-KEM-512: treated like ML-KEM-512 alone; flag for review.",
  },
  {
    id: "hybrid-mlkem",
    family: "Hybrid ML-KEM",
    match: new RegExp(`^(?=.*MLKEM(768|1024))(?=.*${CLASSICAL_KEX})`),
    quantumVulnerable: false,
    cnsa: "TRANSITION",
    nist: "MEETS",
    note: "Hybrid is an accepted end state in NIST PQC and a transition step in CNSA 2.0.",
  },

  // ML-KEM (FIPS 203)
  { id: "mlkem-1024", family: "ML-KEM", match: /^MLKEM1024$/, quantumVulnerable: false, cnsa: "MEETS", nist: "MEETS" },
  { id: "mlkem-768", family: "ML-KEM", match: /^MLKEM768$/, quantumVulnerable: false, cnsa: "BELOW", nist: "MEETS" },
  {
    id: "mlkem-512",
    family: "ML-KEM",
    match: /^MLKEM512$/,
    quantumVulnerable: false,
    cnsa: "BELOW",
    nist: "TRANSITION",
    note: "FIPS 203 approved, but below the NIST PQC target of ML-KEM-768 or higher; flag for review.",
  },
  {
    id: "mlkem-unsized",
    family: "ML-KEM",
    match: /^MLKEM$/,
    quantumVulnerable: false,
    cnsa: "UNKNOWN",
    nist: "UNKNOWN",
    note: "Parameter set missing; record ML-KEM-512, -768 or -1024.",
  },

  // ML-DSA (FIPS 204)
  { id: "mldsa-87", family: "ML-DSA", match: /^MLDSA87$/, quantumVulnerable: false, cnsa: "MEETS", nist: "MEETS" },
  { id: "mldsa-65", family: "ML-DSA", match: /^MLDSA65$/, quantumVulnerable: false, cnsa: "BELOW", nist: "MEETS" },
  {
    id: "mldsa-44",
    family: "ML-DSA",
    match: /^MLDSA44$/,
    quantumVulnerable: false,
    cnsa: "BELOW",
    nist: "TRANSITION",
    note: "FIPS 204 approved, but the NIST PQC seed target is ML-DSA-65 or ML-DSA-87.",
  },
  {
    id: "mldsa-unsized",
    family: "ML-DSA",
    match: /^MLDSA$/,
    quantumVulnerable: false,
    cnsa: "UNKNOWN",
    nist: "UNKNOWN",
    note: "Parameter set missing; record ML-DSA-44, -65 or -87.",
  },

  // SLH-DSA (FIPS 205), any parameter set. Not in the CNSA 2.0 suite.
  { id: "slhdsa", family: "SLH-DSA", match: /^SLHDSA/, quantumVulnerable: false, cnsa: "BELOW", nist: "MEETS" },

  // Stateful hash-based signatures (SP 800-208).
  {
    id: "lms-xmss",
    family: "LMS/XMSS",
    match: /^(LMS|HSS|XMSS|XMSSMT)(\d|$|SHA|SHAKE|H\d)/,
    quantumVulnerable: false,
    cnsa: "MEETS",
    nist: "MEETS",
    note: "For software and firmware signing.",
  },

  // AES
  { id: "aes-256", family: "AES", match: /^AES256/, quantumVulnerable: false, cnsa: "MEETS", nist: "MEETS" },
  {
    id: "aes-128-192",
    family: "AES",
    match: /^AES(128|192)/,
    quantumVulnerable: false,
    cnsa: "BELOW",
    nist: "MEETS",
    note: "AES-128 is the NIST PQC acceptable minimum; CNSA 2.0 requires AES-256.",
  },
  {
    id: "aes-unsized",
    family: "AES",
    match: /^AES($|GCM|CBC|CTR|CCM|XTS|ECB|KW)/,
    quantumVulnerable: false,
    cnsa: "UNKNOWN",
    nist: "UNKNOWN",
    note: "Key size missing; record AES-128, -192 or -256.",
  },

  // SHA-3 (FIPS 202). Must come before the SHA-2 rows.
  {
    id: "sha3-384-512",
    family: "SHA-3",
    match: /^SHA3(384|512)$/,
    quantumVulnerable: false,
    cnsa: "TRANSITION",
    nist: "MEETS",
    note: "CNSA 2.0 allows SHA3-384/512 only for internal hardware functions; review the use.",
  },
  { id: "sha3-256", family: "SHA-3", match: /^SHA3256$/, quantumVulnerable: false, cnsa: "BELOW", nist: "MEETS" },

  // SHA-2
  { id: "sha-384-512", family: "SHA-2", match: /^SHA(384|512)$/, quantumVulnerable: false, cnsa: "MEETS", nist: "MEETS" },
  { id: "sha-256", family: "SHA-2", match: /^SHA256$/, quantumVulnerable: false, cnsa: "BELOW", nist: "MEETS" },

  // Broken hashes
  {
    id: "sha1-md5",
    family: "SHA-1/MD5",
    match: /^(SHA1|MD5)$/,
    quantumVulnerable: false,
    cnsa: "BELOW",
    nist: "BELOW",
    note: "Classically broken; replace regardless of quantum risk.",
  },

  // Quantum-vulnerable public-key cryptography (Shor), any size.
  // Signature names written as "<hash>withRSA" or "<hash>withECDSA" match too.
  { id: "rsa", family: "RSA", match: /(^RSA|WITHRSA)/, quantumVulnerable: true, cnsa: "BELOW", nist: "BELOW" },
  { id: "ecdsa", family: "ECDSA", match: /(^ECDSA|WITHECDSA)/, quantumVulnerable: true, cnsa: "BELOW", nist: "BELOW" },
  { id: "ecdh", family: "ECDH", match: /^ECDHE?/, quantumVulnerable: true, cnsa: "BELOW", nist: "BELOW" },
  { id: "eddsa", family: "EdDSA", match: /^(EDDSA|ED25519|ED448)/, quantumVulnerable: true, cnsa: "BELOW", nist: "BELOW" },
  { id: "x25519", family: "X25519", match: /^X25519$/, quantumVulnerable: true, cnsa: "BELOW", nist: "BELOW" },
  { id: "x448", family: "X448", match: /^X448$/, quantumVulnerable: true, cnsa: "BELOW", nist: "BELOW" },
  { id: "dh", family: "DH", match: /^(DH|DHE|FFDH|FFDHE\d*|DIFFIEHELLMAN)$/, quantumVulnerable: true, cnsa: "BELOW", nist: "BELOW" },
  {
    id: "dsa",
    family: "DSA",
    match: /(^DSA$|^DSA\d|WITHDSA)/,
    quantumVulnerable: true,
    cnsa: "BELOW",
    nist: "BELOW",
    note: "Added beyond the original list: finite-field DSA is broken by Shor like DH.",
  },
  {
    id: "ecc-curve",
    family: "ECC",
    match: /^(P(256|384|521)|SECP(224|256|384|521)R1|BRAINPOOLP\d+R1|ECC\d*)$/,
    quantumVulnerable: true,
    cnsa: "BELOW",
    nist: "BELOW",
    note: "Elliptic-curve group; quantum-vulnerable for any ECDH or ECDSA use.",
  },
];

// Aliases applied (in order) after upper-casing and stripping separators.
const ALIASES: [RegExp, string][] = [
  [/CRYSTALS/g, ""],
  [/KYBER/g, "MLKEM"],
  [/DILITHIUM2/g, "MLDSA44"],
  [/DILITHIUM3/g, "MLDSA65"],
  [/DILITHIUM5/g, "MLDSA87"],
  [/DILITHIUM/g, "MLDSA"],
  [/SPHINCS(PLUS)?/g, "SLHDSA"],
  [/PRIME256V1/g, "P256"],
  [/CURVE25519/g, "X25519"],
  [/^SHA2(224|256|384|512)$/, "SHA$1"], // "SHA2-256" -> "SHA256"; "SHA3-256" stays "SHA3256"
];

/** Upper-case, strip separators, apply aliases. Pure. */
export function normalizeAlgorithm(input: string): string {
  let s = input.toUpperCase().replace(/[^A-Z0-9]/g, "");
  for (const [re, to] of ALIASES) s = s.replace(re, to);
  // SECP256R1 and P-256 are the same curve.
  s = s.replace(/^SECP(256|384|521)R1$/, "P$1");
  return s;
}

const MAX_INPUT = 200;

/** Classify one algorithm string as a person or tool would write it. Pure. */
export function classifyAlgorithm(input: string | null | undefined): Classification {
  const raw = (input ?? "").slice(0, MAX_INPUT).trim();
  const normalized = raw ? normalizeAlgorithm(raw) : "";
  if (!normalized) {
    return { normalized, ruleId: null, family: null, quantumVulnerable: "unknown", cnsa: "UNKNOWN", nist: "UNKNOWN", note: null };
  }
  const rule = RULES.find((r) => r.match.test(normalized));
  if (!rule) {
    return { normalized, ruleId: null, family: null, quantumVulnerable: "unknown", cnsa: "UNKNOWN", nist: "UNKNOWN", note: null };
  }
  return {
    normalized,
    ruleId: rule.id,
    family: rule.family,
    quantumVulnerable: rule.quantumVulnerable,
    cnsa: rule.cnsa,
    nist: rule.nist,
    note: rule.note ?? null,
  };
}

// --- Asset-level rollup -----------------------------------------------------

export type AlgorithmFields = {
  keyEstablishment?: string | null;
  signatureAlg?: string | null;
  symmetricAlg?: string | null;
  hashAlg?: string | null;
};

export const ALGORITHM_FIELDS = ["keyEstablishment", "signatureAlg", "symmetricAlg", "hashAlg"] as const;

/**
 * An asset's status in one framework, from its recorded algorithms:
 * BELOW if any recorded algorithm is BELOW; otherwise UNKNOWN if any is
 * UNKNOWN or none is recorded; otherwise TRANSITION if any is TRANSITION;
 * otherwise MEETS.
 */
export function assetFrameworkStatus(a: AlgorithmFields, fw: FrameworkKey): FrameworkStatus {
  const statuses = ALGORITHM_FIELDS.map((f) => a[f])
    .filter((v): v is string => typeof v === "string" && v.trim() !== "")
    .map((v) => classifyAlgorithm(v)[fw]);
  if (statuses.length === 0) return "UNKNOWN";
  if (statuses.includes("BELOW")) return "BELOW";
  if (statuses.includes("UNKNOWN")) return "UNKNOWN";
  if (statuses.includes("TRANSITION")) return "TRANSITION";
  return "MEETS";
}
