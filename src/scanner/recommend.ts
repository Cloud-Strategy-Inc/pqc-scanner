// Migration advice for scanner findings, per kind of use and per language.
// Targets follow ../crypto-classify.ts: NIST PQC wants ML-KEM-768+ and
// ML-DSA-65+; CNSA 2.0 wants ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384+.
//
// Platform APIs were checked on 2026-12-05:
//  - CryptoKit (iOS/macOS 26+): MLKEM768, MLKEM1024, MLDSA65, MLDSA87, and the
//    HPKE ciphersuite XWingMLKEM768X25519_SHA256_AES_GCM_256.
//    developer.apple.com/documentation/cryptokit/enhancing-your-app-s-privacy-and-security-with-quantum-secure-workflows
//  - Node.js 24.7+ (OpenSSL 3.5): generateKeyPair('ml-kem-768' | 'ml-dsa-65'),
//    crypto.encapsulate / decapsulate. nodejs.org/en/blog/release/v24.7.0
//  - JDK 24+: ML-KEM (JEP 496) and ML-DSA (JEP 497). Not on Android, where
//    Bouncy Castle (bcprov 1.79+) provides both.
// Checked on 2026-12-06:
//  - Go: crypto/mlkem (GenerateKey768/1024) and crypto/mldsa (GenerateKey with
//    MLDSA65()/MLDSA87(), Go 1.26+); crypto/tls offers X25519MLKEM768 by default.
//    pkg.go.dev/crypto/mldsa
//  - Python: pyca/cryptography 48+: MLKEM768PrivateKey / MLDSA65PrivateKey.
//    blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/
//  - .NET 10: System.Security.Cryptography.MLKem and MLDsa.
//    devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/

import type { Language } from "./lexer";
import type { Primitive } from "./rules";

export type FindingStatus = "vulnerable" | "weak" | "review" | "ok";

const KEX_API: Record<Language, string> = {
  swift:
    "CryptoKit on iOS/macOS 26+: HPKE with .XWingMLKEM768X25519_SHA256_AES_GCM_256 (hybrid), or MLKEM768 / MLKEM1024.",
  kotlin:
    "Bouncy Castle (bcprov 1.79+): KeyPairGenerator/KEM \"ML-KEM\" with MLKEMParameterSpec.ml_kem_768, combined with the existing X25519 secret (hybrid).",
  java:
    "JDK 24+: KeyPairGenerator.getInstance(\"ML-KEM\") with NamedParameterSpec.ML_KEM_768, and javax.crypto.KEM; on Android or older JDKs, Bouncy Castle (bcprov 1.79+).",
  javascript:
    "Node.js 24.7+: crypto.generateKeyPair('ml-kem-768') with crypto.encapsulate / decapsulate; elsewhere @noble/post-quantum (ml_kem768).",
  go: "Go: crypto/mlkem (mlkem.GenerateKey768 / GenerateKey1024, Encapsulate / Decapsulate); for TLS, crypto/tls negotiates X25519MLKEM768 by default (Go 1.24+), so don't pin CurvePreferences to classical curves.",
  python: "pyca/cryptography 48+: MLKEM768PrivateKey.generate(), public_key().encapsulate() / decapsulate(); combine with the existing X25519 secret for a hybrid.",
  csharp: ".NET 10: MLKem.GenerateKey(MLKemAlgorithm.MLKem768) with Encapsulate / Decapsulate (needs OpenSSL 3.5+ or a recent Windows).",
};

const SIG_API: Record<Language, string> = {
  swift: "CryptoKit on iOS/macOS 26+: MLDSA65 / MLDSA87 (optionally alongside the existing P256/P384 signature as a hybrid).",
  kotlin: "Bouncy Castle (bcprov 1.79+): Signature.getInstance(\"ML-DSA\") with MLDSAParameterSpec.ml_dsa_65.",
  java: "JDK 24+: Signature.getInstance(\"ML-DSA\") (JEP 497); on Android or older JDKs, Bouncy Castle (bcprov 1.79+).",
  javascript:
    "Node.js 24.7+: crypto.generateKeyPair('ml-dsa-65') and crypto.sign(null, data, key); elsewhere @noble/post-quantum (ml_dsa65).",
  go: "Go 1.26+: crypto/mldsa (mldsa.GenerateKey(mldsa.MLDSA65()) and PrivateKey.Sign).",
  python: "pyca/cryptography 48+: MLDSA65PrivateKey.generate() and sign(message).",
  csharp: ".NET 10: MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65) and SignData.",
};

const KEX =
  "Move to hybrid X25519 + ML-KEM-768 (NIST PQC) or ML-KEM-1024 (CNSA 2.0). Fix these first: traffic recorded today can be decrypted once a large quantum computer exists (harvest now, decrypt later).";
const SIG =
  "Move to ML-DSA-65 (NIST PQC) or ML-DSA-87 (CNSA 2.0); LMS/XMSS for firmware and software signing. Signatures can't be forged after the fact, so this usually comes after key exchange, unless signatures must stay valid for years. If a platform or partner fixes the algorithm (app stores, payment providers, CAs), track their post-quantum roadmap instead.";
const PKE = "Replace RSA/EC encryption of keys or data with ML-KEM (or hybrid) to agree a key, then AES-256-GCM.";
const UNKNOWN_USE =
  "Find out what this key is used for: signatures move to ML-DSA-65/87, key exchange or encryption to ML-KEM-768/1024 (or hybrid).";

/** Advice for one finding, or null when there is nothing to do. */
export function recommend(opts: {
  status: FindingStatus;
  primitive: Primitive;
  family: string | null;
  algorithm: string;
  language: Language;
  framework: "nist" | "cnsa";
}): string | null {
  const { status, primitive, family, algorithm, language, framework } = opts;

  if (status === "vulnerable") {
    if (primitive === "key-agree" || primitive === "kem") return `${KEX} ${KEX_API[language]}`;
    if (primitive === "signature") return `${SIG} ${SIG_API[language]}`;
    if (primitive === "pke") return `${PKE} ${KEX_API[language]}`;
    return UNKNOWN_USE;
  }

  if (status === "weak") {
    if (primitive === "hash") return "Classically broken: replace with SHA-256 or stronger (SHA-384 for CNSA 2.0), whatever the quantum timeline.";
    return "Classically broken: replace with AES-256-GCM, whatever the quantum timeline.";
  }

  if (status === "review") {
    if (family === "AES" && /^AES(-(GCM|KW|CBC|CTR|CCM))?$/i.test(algorithm)) {
      return "Confirm the key is 256-bit: CNSA 2.0 requires AES-256; NIST PQC accepts AES-128.";
    }
    if (family === "AES") return "Use AES-256 to meet CNSA 2.0.";
    if (family === "SHA-2" || family === "SHA-3") return "Use SHA-384 or SHA-512 to meet CNSA 2.0.";
    if (family === "ML-KEM") {
      return framework === "cnsa" ? "CNSA 2.0 requires ML-KEM-1024." : "Use ML-KEM-768 or ML-KEM-1024 (and record the parameter set).";
    }
    if (family === "ML-DSA") {
      return framework === "cnsa" ? "CNSA 2.0 requires ML-DSA-87." : "Use ML-DSA-65 or ML-DSA-87 (and record the parameter set).";
    }
    if (family === "Hybrid ML-KEM" && framework === "cnsa") return "CNSA 2.0's end state is ML-KEM-1024 alone; hybrid is a transition step.";
    return "The scanner can't tell the exact algorithm or strength from the code; check it by hand.";
  }

  return null;
}
