"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));

// src/action.ts
var import_node_child_process = require("node:child_process");
var import_node_fs2 = require("node:fs");
var import_node_os = require("node:os");
var import_node_path2 = __toESM(require("node:path"));

// src/scanner/scan.ts
var import_node_fs = require("node:fs");
var import_node_path = __toESM(require("node:path"));

// src/scanner/lexer.ts
var blank = (s) => s.replace(/[^\n]/g, " ");
function stripComments(src, lang, stringMask) {
  const markString = (start, end, open, close = 1) => {
    if (!stringMask) return;
    for (let k = start + open; k < end - close && k < stringMask.length; k++) stringMask[k] = 1;
  };
  const nestedBlocks = lang === "swift" || lang === "kotlin";
  const tripleQuotes = lang === "swift" || lang === "kotlin" || lang === "java" || lang === "python" || lang === "csharp";
  const singleQuoteStrings = lang === "javascript" || lang === "python";
  const backtickStrings = lang === "javascript" || lang === "go";
  const hashComments = lang === "python";
  const slashComments = lang !== "python";
  const verbatimStrings = lang === "csharp";
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    const next = src[i + 1];
    if (hashComments && c === "#") {
      let j = src.indexOf("\n", i);
      if (j === -1) j = n;
      out += blank(src.slice(i, j));
      i = j;
      continue;
    }
    if (verbatimStrings && c === "@" && next === '"') {
      let j = i + 2;
      while (j < n) {
        if (src[j] === '"' && src[j + 1] === '"') j += 2;
        else if (src[j] === '"') break;
        else j++;
      }
      j = Math.min(j + 1, n);
      out += src.slice(i, j);
      markString(i, j, 2);
      i = j;
      continue;
    }
    if (slashComments && c === "/" && next === "/") {
      let j = src.indexOf("\n", i);
      if (j === -1) j = n;
      out += blank(src.slice(i, j));
      i = j;
      continue;
    }
    if (slashComments && c === "/" && next === "*") {
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (src[j] === "*" && src[j + 1] === "/") {
          depth--;
          j += 2;
        } else if (nestedBlocks && src[j] === "/" && src[j + 1] === "*") {
          depth++;
          j += 2;
        } else {
          j++;
        }
      }
      out += blank(src.slice(i, j));
      i = j;
      continue;
    }
    if (tripleQuotes && (src.startsWith('"""', i) || lang === "python" && src.startsWith("'''", i))) {
      const q = src.slice(i, i + 3);
      const end = src.indexOf(q, i + 3);
      const j = end === -1 ? n : end + 3;
      out += src.slice(i, j);
      markString(i, j, 3, 3);
      i = j;
      continue;
    }
    if (!singleQuoteStrings && c === "'") {
      const m = /^'(?:\\u[0-9a-fA-F]{4}|\\.|[^'\\\n])'/.exec(src.slice(i, i + 9));
      if (m) {
        out += m[0];
        markString(i, i + m[0].length, 1);
        i += m[0].length;
        continue;
      }
    }
    if (c === '"' || singleQuoteStrings && c === "'" || backtickStrings && c === "`") {
      let j = i + 1;
      while (j < n && src[j] !== c) {
        if (src[j] === "\\" && !(lang === "go" && c === "`")) j++;
        else if (c !== "`" && src[j] === "\n") break;
        j++;
      }
      j = Math.min(j + 1, n);
      out += src.slice(i, j);
      markString(i, j, 1);
      i = j;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

// src/scanner/recommend.ts
var KEX_API = {
  swift: "CryptoKit on iOS/macOS 26+: HPKE with .XWingMLKEM768X25519_SHA256_AES_GCM_256 (hybrid), or MLKEM768 / MLKEM1024.",
  kotlin: 'Bouncy Castle (bcprov 1.79+): KeyPairGenerator/KEM "ML-KEM" with MLKEMParameterSpec.ml_kem_768, combined with the existing X25519 secret (hybrid).',
  java: 'JDK 24+: KeyPairGenerator.getInstance("ML-KEM") with NamedParameterSpec.ML_KEM_768, and javax.crypto.KEM; on Android or older JDKs, Bouncy Castle (bcprov 1.79+).',
  javascript: "Node.js 24.7+: crypto.generateKeyPair('ml-kem-768') with crypto.encapsulate / decapsulate; elsewhere @noble/post-quantum (ml_kem768).",
  go: "Go: crypto/mlkem (mlkem.GenerateKey768 / GenerateKey1024, Encapsulate / Decapsulate); for TLS, crypto/tls negotiates X25519MLKEM768 by default (Go 1.24+), so don't pin CurvePreferences to classical curves.",
  python: "pyca/cryptography 48+: MLKEM768PrivateKey.generate(), public_key().encapsulate() / decapsulate(); combine with the existing X25519 secret for a hybrid.",
  csharp: ".NET 10: MLKem.GenerateKey(MLKemAlgorithm.MLKem768) with Encapsulate / Decapsulate (needs OpenSSL 3.5+ or a recent Windows)."
};
var SIG_API = {
  swift: "CryptoKit on iOS/macOS 26+: MLDSA65 / MLDSA87 (optionally alongside the existing P256/P384 signature as a hybrid).",
  kotlin: 'Bouncy Castle (bcprov 1.79+): Signature.getInstance("ML-DSA") with MLDSAParameterSpec.ml_dsa_65.',
  java: 'JDK 24+: Signature.getInstance("ML-DSA") (JEP 497); on Android or older JDKs, Bouncy Castle (bcprov 1.79+).',
  javascript: "Node.js 24.7+: crypto.generateKeyPair('ml-dsa-65') and crypto.sign(null, data, key); elsewhere @noble/post-quantum (ml_dsa65).",
  go: "Go 1.26+: crypto/mldsa (mldsa.GenerateKey(mldsa.MLDSA65()) and PrivateKey.Sign).",
  python: "pyca/cryptography 48+: MLDSA65PrivateKey.generate() and sign(message).",
  csharp: ".NET 10: MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65) and SignData."
};
var KEX = "Move to hybrid X25519 + ML-KEM-768 (NIST PQC) or ML-KEM-1024 (CNSA 2.0). Fix these first: traffic recorded today can be decrypted once a large quantum computer exists (harvest now, decrypt later).";
var SIG = "Move to ML-DSA-65 (NIST PQC) or ML-DSA-87 (CNSA 2.0); LMS/XMSS for firmware and software signing. Signatures can't be forged after the fact, so this usually comes after key exchange, unless signatures must stay valid for years. If a platform or partner fixes the algorithm (app stores, payment providers, CAs), track their post-quantum roadmap instead.";
var PKE = "Replace RSA/EC encryption of keys or data with ML-KEM (or hybrid) to agree a key, then AES-256-GCM.";
var UNKNOWN_USE = "Find out what this key is used for: signatures move to ML-DSA-65/87, key exchange or encryption to ML-KEM-768/1024 (or hybrid).";
function recommend(opts) {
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

// src/scanner/rules.ts
var JVM = ["kotlin", "java"];
var SWIFT = ["swift"];
var JS = ["javascript"];
var GO = ["go"];
var PY = ["python"];
var CS = ["csharp"];
var NODE_CRYPTO_GATE = /\brequire\s*\(\s*['"](?:node:)?crypto['"]\s*\)|\bfrom\s+['"](?:node:)?crypto['"]|\bimport\s*\(\s*['"](?:node:)?crypto['"]|\bcrypto\s*\.\s*(?:createSign|createHash|createCipheriv|generateKeyPair(?:Sync)?|createECDH|createDiffieHellman|sign|verify)\b/;
var EC_CURVES = {
  P256: { label: "P256", curve: "nist/P-256" },
  P384: { label: "P384", curve: "nist/P-384" },
  P521: { label: "P521", curve: "nist/P-521" },
  PRIME256V1: { label: "P256", curve: "nist/P-256" },
  SECP256R1: { label: "P256", curve: "nist/P-256" },
  SECP384R1: { label: "P384", curve: "nist/P-384" },
  SECP521R1: { label: "P521", curve: "nist/P-521" },
  SECP256K1: { label: "secp256k1", curve: "secg/secp256k1" }
};
function curveOf(name) {
  const key = name.toUpperCase().replace(/[^A-Z0-9]/g, "");
  return EC_CURVES[key] ?? { label: name };
}
var WEAK_HASH = /^(SHA-?1|MD5|MD4|MD2)$/i;
function weakHashHit(hash) {
  const h = hash.toUpperCase().replace(/^SHA(?!-)/, "SHA-");
  if (!WEAK_HASH.test(hash)) return [];
  return [{ algorithm: h === "SHA-1" ? "SHA-1" : h, primitive: "hash", cdxFamily: h === "SHA-1" ? "SHA-1" : h, weak: true }];
}
function hashName(raw) {
  const s = raw.toUpperCase().replace(/[_\s]/g, "-");
  const m = /^SHA-?(1|224|256|384|512)$/.exec(s);
  if (m) return `SHA-${m[1]}`;
  const m3 = /^SHA3-?(224|256|384|512)$/.exec(s);
  if (m3) return `SHA3-${m3[1]}`;
  return s;
}
function hashFamily(h) {
  if (/^SHA-1$/.test(h)) return "SHA-1";
  if (/^SHA-\d/.test(h)) return "SHA-2";
  if (/^SHA3-/.test(h)) return "SHA-3";
  if (/^MD5$/.test(h)) return "MD5";
  return void 0;
}
function hashHit(raw) {
  const h = hashName(raw);
  if (WEAK_HASH.test(h)) return weakHashHit(h);
  return [{ algorithm: h, primitive: "hash", cdxFamily: hashFamily(h) }];
}
function hashWithAlg(name) {
  const m = /^([A-Za-z0-9-]+?)with([A-Za-z0-9]+)/i.exec(name);
  if (!m) return null;
  const alg = m[2].toUpperCase();
  const family = alg === "RSA" || alg.startsWith("RSA") ? /PSS/i.test(name) ? "RSASSA-PSS" : "RSASSA-PKCS1" : alg === "ECDSA" ? "ECDSA" : alg === "DSA" ? "DSA" : alg.startsWith("ED") ? "EdDSA" : void 0;
  return [{ algorithm: name, primitive: "signature", cdxFamily: family }, ...weakHashHit(m[1])];
}
function asymmetric(name, fallback) {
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
var WEAK_CIPHERS = /^(DES|DESEDE|3DES|TRIPLEDES|TDEA|RC2|RC4|ARCFOUR|BLOWFISH|BF|CAST5?|IDEA)$/i;
function symmetric(name) {
  const parts = name.split(/[/]/);
  const head = parts[0];
  const u = head.toUpperCase();
  if (/^RSA/.test(u)) {
    return [{ algorithm: "RSA", primitive: "pke", cdxFamily: /OAEP/i.test(name) ? "RSAES-OAEP" : "RSAES-PKCS1" }];
  }
  if (/^ECIES/.test(u)) return [{ algorithm: "ECIES", primitive: "pke", quantumVulnerable: true, cdxFamily: "ECIES" }];
  if (/^CHACHA20/.test(u)) return [{ algorithm: "ChaCha20-Poly1305", primitive: "ae", cdxFamily: "ChaCha20" }];
  const aes = /^AES[-_]?(128|192|256)?(?:[-_]([A-Z0-9]+))?/.exec(u);
  if (aes) {
    const size = aes[1];
    const mode = (aes[2] ?? parts[1] ?? "").toUpperCase();
    const ae = mode === "GCM" || mode === "CCM" || mode === "SIV" || mode === "OCB";
    const label = ["AES", size, mode || void 0].filter(Boolean).join("-");
    return [{
      algorithm: label,
      primitive: mode === "KW" || mode === "WRAP" ? "key-wrap" : ae ? "ae" : "block-cipher",
      cdxFamily: "AES",
      note: size ? void 0 : "Key size is not in the call; it comes from the key."
    }];
  }
  const base = u.replace(/-.*/, "");
  if (WEAK_CIPHERS.test(base) || /^DES-EDE/.test(u)) {
    return [{
      algorithm: base === "DESEDE" || /^DES-EDE/.test(u) ? "3DES" : head,
      primitive: base === "RC4" || base === "ARCFOUR" ? "stream-cipher" : "block-cipher",
      weak: true
    }];
  }
  return [{ algorithm: head, primitive: "unknown" }];
}
function inferSignatureFromContext(ctx, hash) {
  const lineStart = ctx.raw.lastIndexOf("\n", ctx.index);
  let from = lineStart;
  for (let k = 0; k < 15 && from > 0; k++) from = ctx.raw.lastIndexOf("\n", from - 1);
  let to = ctx.index;
  for (let k = 0; k < 5 && to !== -1; k++) to = ctx.raw.indexOf("\n", to + 1);
  const window = ctx.raw.slice(Math.max(0, from), to === -1 ? void 0 : to);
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
var SWIFT_RULES = [
  {
    id: "swift.cryptokit.curve25519-keyagreement",
    langs: SWIFT,
    pattern: /\bCurve25519\s*\.\s*KeyAgreement\b/g,
    resolve: () => [{ algorithm: "X25519", primitive: "key-agree", cdxFamily: "ECDH", curve: "other/Curve25519" }]
  },
  {
    id: "swift.cryptokit.curve25519-signing",
    langs: SWIFT,
    pattern: /\bCurve25519\s*\.\s*Signing\b/g,
    resolve: () => [{ algorithm: "Ed25519", primitive: "signature", cdxFamily: "EdDSA", curve: "other/Ed25519" }]
  },
  {
    id: "swift.cryptokit.nist-keyagreement",
    langs: SWIFT,
    pattern: /\b(P256|P384|P521)\s*\.\s*KeyAgreement\b/g,
    resolve: (m) => [{ algorithm: `ECDH-${m[1]}`, primitive: "key-agree", cdxFamily: "ECDH", curve: curveOf(m[1]).curve }]
  },
  {
    id: "swift.cryptokit.nist-signing",
    langs: SWIFT,
    pattern: /\b(P256|P384|P521)\s*\.\s*Signing\b/g,
    resolve: (m) => [{ algorithm: `ECDSA-${m[1]}`, primitive: "signature", cdxFamily: "ECDSA", curve: curveOf(m[1]).curve }]
  },
  {
    id: "swift.cryptokit.insecure-hash",
    langs: SWIFT,
    pattern: /\bInsecure\s*\.\s*(SHA1|MD5)\b/g,
    resolve: (m) => weakHashHit(m[1])
  },
  {
    id: "swift.cryptokit.sha2",
    langs: SWIFT,
    pattern: /\bSHA(256|384|512)\s*(?:\.\s*hash\b|\(\s*\))/g,
    resolve: (m) => hashHit(`SHA-${m[1]}`)
  },
  {
    id: "swift.cryptokit.hkdf",
    langs: SWIFT,
    pattern: /\bHKDF\s*<\s*(?:Insecure\s*\.\s*)?(SHA\d+|MD5)\s*>/g,
    resolve: (m) => [{ algorithm: `HKDF-${hashName(m[1])}`, primitive: "kdf", cdxFamily: "HKDF" }, ...weakHashHit(m[1])]
  },
  {
    id: "swift.cryptokit.hkdf-derived-key",
    langs: SWIFT,
    pattern: /\.\s*hkdfDerivedSymmetricKey\s*\(\s*using\s*:\s*(?:Insecure\s*\.\s*)?(SHA\d+|MD5)\b/g,
    resolve: (m) => [{ algorithm: `HKDF-${hashName(m[1])}`, primitive: "kdf", cdxFamily: "HKDF" }, ...weakHashHit(m[1])]
  },
  {
    id: "swift.cryptokit.hmac",
    langs: SWIFT,
    pattern: /\bHMAC\s*<\s*(?:Insecure\s*\.\s*)?(SHA\d+|MD5)\s*>/g,
    resolve: (m) => [{ algorithm: `HMAC-${hashName(m[1])}`, primitive: "mac", cdxFamily: "HMAC" }]
  },
  {
    id: "swift.cryptokit.aes-gcm",
    langs: SWIFT,
    pattern: /\bAES\s*\.\s*GCM\b/g,
    resolve: () => [{
      algorithm: "AES-GCM",
      primitive: "ae",
      cdxFamily: "AES",
      note: "CryptoKit takes the AES key size from the SymmetricKey; confirm it is 256-bit."
    }]
  },
  {
    id: "swift.cryptokit.aes-keywrap",
    langs: SWIFT,
    pattern: /\bAES\s*\.\s*KeyWrap\b/g,
    resolve: () => [{ algorithm: "AES-KW", primitive: "key-wrap", cdxFamily: "AES" }]
  },
  {
    id: "swift.cryptokit.chachapoly",
    langs: SWIFT,
    pattern: /\bChaChaPoly\s*\./g,
    resolve: () => [{ algorithm: "ChaCha20-Poly1305", primitive: "ae", cdxFamily: "ChaCha20" }]
  },
  {
    id: "swift.cryptokit.mlkem",
    langs: SWIFT,
    pattern: /\bMLKEM(768|1024)\s*\.\s*(?:PrivateKey|PublicKey|OneTimePrivateKey)\b/g,
    resolve: (m) => [{ algorithm: `ML-KEM-${m[1]}`, primitive: "kem", cdxFamily: "ML-KEM" }]
  },
  {
    id: "swift.cryptokit.mldsa",
    langs: SWIFT,
    pattern: /\bMLDSA(65|87)\s*\.\s*(?:PrivateKey|PublicKey)\b/g,
    resolve: (m) => [{ algorithm: `ML-DSA-${m[1]}`, primitive: "signature", cdxFamily: "ML-DSA" }]
  },
  {
    id: "swift.cryptokit.xwing",
    langs: SWIFT,
    pattern: /\bXWingMLKEM768X25519\b/g,
    resolve: () => [{ algorithm: "X25519MLKEM768", primitive: "kem", cdxFamily: "ML-KEM" }]
  },
  {
    id: "swift.security.key-type",
    langs: SWIFT,
    pattern: /\bkSecAttrKeyType(RSA|ECSECPrimeRandom|ECDSA|EC|DSA)\b/g,
    resolve: (m) => m[1] === "RSA" ? [{ algorithm: "RSA", primitive: "unknown" }] : m[1] === "DSA" ? [{ algorithm: "DSA", primitive: "signature", cdxFamily: "DSA" }] : [{ algorithm: "ECC", primitive: "unknown" }]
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
    }
  },
  {
    id: "swift.commoncrypto.weak-hash",
    langs: SWIFT,
    pattern: /\bCC_(SHA1|MD5|MD4|MD2)\s*\(/g,
    resolve: (m) => weakHashHit(m[1])
  },
  {
    id: "swift.commoncrypto.cipher",
    langs: SWIFT,
    pattern: /\bkCCAlgorithm(AES128|AES|DES|3DES|CAST|RC4|RC2|Blowfish)\b/g,
    resolve: (m) => m[1].startsWith("AES") ? symmetric("AES") : symmetric(m[1] === "3DES" ? "DESede" : m[1])
  }
];
var getInstance = (cls) => new RegExp(`\\b${cls}\\s*\\.\\s*getInstance\\s*\\(\\s*"([^"\\n]{1,80})"`, "g");
var JVM_RULES = [
  {
    id: "jvm.jca.keypairgenerator",
    langs: JVM,
    pattern: getInstance("KeyPairGenerator"),
    resolve: (m) => asymmetric(m[1], "unknown")
  },
  {
    id: "jvm.jca.keyfactory",
    langs: JVM,
    pattern: getInstance("KeyFactory"),
    resolve: (m) => asymmetric(m[1], "unknown")
  },
  {
    id: "jvm.jca.keyagreement",
    langs: JVM,
    pattern: getInstance("KeyAgreement"),
    resolve: (m) => asymmetric(m[1], "key-agree").map((h) => ({ ...h, primitive: h.primitive === "unknown" ? "key-agree" : h.primitive }))
  },
  {
    id: "jvm.jca.kem",
    langs: JVM,
    pattern: getInstance("KEM"),
    resolve: (m) => asymmetric(m[1], "kem")
  },
  {
    id: "jvm.jca.signature",
    langs: JVM,
    pattern: getInstance("Signature"),
    resolve: (m) => hashWithAlg(m[1]) ?? asymmetric(m[1], "signature").map((h) => ({ ...h, primitive: "signature" }))
  },
  {
    id: "jvm.jca.cipher",
    langs: JVM,
    pattern: getInstance("Cipher"),
    resolve: (m) => symmetric(m[1])
  },
  {
    id: "jvm.jca.messagedigest",
    langs: JVM,
    pattern: getInstance("MessageDigest"),
    resolve: (m) => hashHit(m[1])
  },
  {
    id: "jvm.jca.mac",
    langs: JVM,
    pattern: getInstance("Mac"),
    resolve: (m) => {
      const h = /^Hmac(.+)$/i.exec(m[1]);
      return [{ algorithm: h ? `HMAC-${hashName(h[1])}` : m[1], primitive: "mac", cdxFamily: h ? "HMAC" : void 0 }];
    }
  },
  {
    id: "jvm.jca.secretkeyfactory",
    langs: JVM,
    pattern: getInstance("SecretKeyFactory"),
    resolve: (m) => {
      const p = /^PBKDF2WithHmac(.+)$/i.exec(m[1]);
      if (p) return [{ algorithm: `PBKDF2-${hashName(p[1])}`, primitive: "kdf", cdxFamily: "PBKDF2" }, ...weakHashHit(p[1])];
      return symmetric(m[1]);
    }
  },
  {
    id: "jvm.android.keyproperties",
    langs: JVM,
    pattern: /\bKeyProperties\s*\.\s*KEY_ALGORITHM_(RSA|EC|AES|3DES)\b/g,
    resolve: (m) => m[1] === "RSA" ? [{ algorithm: "RSA", primitive: "unknown" }] : m[1] === "EC" ? [{ algorithm: "ECC", primitive: "unknown" }] : symmetric(m[1] === "3DES" ? "DESede" : "AES")
  },
  {
    id: "jvm.androidx-security.scheme",
    langs: JVM,
    // Jetpack Security / Tink key schemes: AES256_GCM, AES256_SIV, AES256_GCM_HKDF_4KB, AES128_CTR_HMAC_SHA256 ...
    pattern: /\b(AES(?:128|256))_(GCM|SIV|CTR_HMAC_SHA256|EAX)\w*/g,
    resolve: (m) => [{
      algorithm: `AES-${m[1].slice(3)}-${m[2].startsWith("CTR") ? "CTR" : m[2]}`,
      primitive: m[2].startsWith("CTR") ? "block-cipher" : "ae",
      cdxFamily: "AES"
    }]
  },
  {
    id: "jvm.bouncycastle.x25519",
    langs: JVM,
    pattern: /\b(X25519|X448)(?:Agreement|PrivateKeyParameters|PublicKeyParameters|KeyPairGenerator)\b/g,
    resolve: (m) => asymmetric(m[1], "key-agree")
  },
  {
    id: "jvm.bouncycastle.eddsa",
    langs: JVM,
    pattern: /\b(Ed25519|Ed448)(?:Signer|ctxSigner|phSigner|PrivateKeyParameters|PublicKeyParameters|KeyPairGenerator)\b/g,
    resolve: (m) => asymmetric(m[1], "signature")
  },
  {
    id: "jvm.bouncycastle.ec",
    langs: JVM,
    pattern: /\b(ECDSASigner|ECDHBasicAgreement|ECDHCBasicAgreement|ECDHUBasicAgreement|ECMQVBasicAgreement)\b/g,
    resolve: (m) => m[1] === "ECDSASigner" ? asymmetric("ECDSA", "signature") : asymmetric("ECDH", "key-agree")
  },
  {
    id: "jvm.bouncycastle.rsa-dsa-dh",
    langs: JVM,
    pattern: /\b(RSAEngine|RSABlindedEngine|RSADigestSigner|PSSSigner|DSASigner|DHBasicAgreement)\b/g,
    resolve: (m) => m[1] === "DSASigner" ? asymmetric("DSA", "signature") : m[1] === "DHBasicAgreement" ? asymmetric("DH", "key-agree") : m[1] === "PSSSigner" ? asymmetric("RSA-PSS", "signature") : m[1] === "RSADigestSigner" ? [{ algorithm: "RSA", primitive: "signature", cdxFamily: "RSASSA-PKCS1" }] : [{ algorithm: "RSA", primitive: "unknown" }]
  },
  {
    id: "jvm.bouncycastle.pqc-params",
    langs: JVM,
    pattern: /\b(?:MLKEMParameters|MLKEMParameterSpec)\s*\.\s*ml_kem_(512|768|1024)\b|\b(?:MLDSAParameters|MLDSAParameterSpec)\s*\.\s*ml_dsa_(44|65|87)\b/g,
    resolve: (m) => m[1] ? asymmetric(`ML-KEM-${m[1]}`, "kem") : asymmetric(`ML-DSA-${m[2]}`, "signature")
  }
];
var Q = "['\"`]";
var JS_RULES = [
  {
    id: "js.node.generate-keypair",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bgenerateKeyPair(?:Sync)?\\s*\\(\\s*${Q}([\\w-]{1,20})${Q}`, "g"),
    resolve: (m) => asymmetric(m[1], "unknown")
  },
  {
    id: "js.node.ecdh",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bcreateECDH\\s*\\(\\s*${Q}([\\w-]{1,30})${Q}`, "g"),
    resolve: (m) => {
      const c = curveOf(m[1]);
      return [{ algorithm: `ECDH-${c.label}`, primitive: "key-agree", cdxFamily: "ECDH", curve: c.curve }];
    }
  },
  {
    id: "js.node.dh",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: /\b(?:createDiffieHellman|createDiffieHellmanGroup|getDiffieHellman)\s*\(/g,
    resolve: () => asymmetric("DH", "key-agree")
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
      const hit = inferSignatureFromContext(ctx, name) ?? {
        algorithm: `RSA/ECDSA-${hashName(name)}`,
        primitive: "signature",
        confidence: "low",
        quantumVulnerable: true,
        note: "Algorithm comes from the key at runtime (RSA, ECDSA or DSA); all are quantum-vulnerable."
      };
      return [{ ...hit, quantumVulnerable: true }, ...weakHashHit(name)];
    }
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
        note: "crypto.sign takes its algorithm from the key: RSA, ECDSA, Ed25519 (quantum-vulnerable) or ML-DSA (Node 24.7+). Check the key type."
      }, ...weakHashHit(hash)];
    }
  },
  {
    id: "js.node.rsa-encrypt",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: /\b(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\s*\(/g,
    resolve: () => [{ algorithm: "RSA", primitive: "pke", cdxFamily: "RSAES-OAEP" }]
  },
  {
    id: "js.node.hash",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bcreateHash\\s*\\(\\s*${Q}([\\w-]{1,20})${Q}`, "g"),
    resolve: (m) => hashHit(m[1])
  },
  {
    id: "js.node.hmac",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bcreateHmac\\s*\\(\\s*${Q}([\\w-]{1,20})${Q}`, "g"),
    resolve: (m) => [{ algorithm: `HMAC-${hashName(m[1])}`, primitive: "mac", cdxFamily: "HMAC" }]
  },
  {
    id: "js.node.cipher",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: new RegExp(`\\bcreate(?:Cipheriv|Decipheriv|Cipher|Decipher)\\s*\\(\\s*${Q}([\\w-]{1,30})${Q}`, "g"),
    resolve: (m) => symmetric(m[1])
  },
  {
    id: "js.node.kdf",
    langs: JS,
    fileGate: NODE_CRYPTO_GATE,
    pattern: /\bcrypto\s*\.\s*(pbkdf2|pbkdf2Sync|scrypt|scryptSync|hkdf|hkdfSync)\s*\(/g,
    resolve: (m) => {
      const k = m[1].replace(/Sync$/, "");
      return [{ algorithm: k.toUpperCase(), primitive: "kdf", cdxFamily: k === "scrypt" ? "scrypt" : k.toUpperCase() }];
    }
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
    }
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
    }
  },
  {
    id: "js.tweetnacl",
    langs: JS,
    pattern: /\bnacl\s*\.\s*(box|scalarMult|sign)\b/g,
    resolve: (m) => m[1] === "sign" ? asymmetric("Ed25519", "signature") : asymmetric("X25519", "key-agree")
  },
  {
    id: "js.noble-curves",
    langs: JS,
    pattern: new RegExp(`\\bfrom\\s+${Q}@noble/curves/(ed25519|ed448|secp256k1|p256|p384|p521|nist)(?:\\.js)?${Q}`, "g"),
    resolve: (m) => {
      const mod = m[1];
      if (mod === "ed25519") return [...asymmetric("Ed25519", "signature"), ...asymmetric("X25519", "key-agree")].map((h) => ({ ...h, confidence: "medium", note: "Module import; check which of its algorithms is used." }));
      if (mod === "ed448") return asymmetric("Ed448", "signature");
      if (mod === "secp256k1") return [{ algorithm: "ECDSA-secp256k1", primitive: "signature", cdxFamily: "ECDSA", curve: "secg/secp256k1" }];
      return [{ algorithm: "ECC", primitive: "unknown", confidence: "medium", note: "NIST curve module import; check whether it is used for ECDSA or ECDH." }];
    }
  },
  {
    id: "js.noble-post-quantum",
    langs: JS,
    pattern: new RegExp(`\\bfrom\\s+${Q}@noble/post-quantum/(ml-kem|ml-dsa|slh-dsa)(?:\\.js)?${Q}`, "g"),
    resolve: (m) => asymmetric(m[1] === "ml-kem" ? "ML-KEM" : m[1] === "ml-dsa" ? "ML-DSA" : "SLH-DSA", "unknown")
  },
  {
    id: "js.node-forge.rsa",
    langs: JS,
    pattern: /\bforge\s*\.\s*pki\s*\.\s*rsa\b/g,
    resolve: () => [{ algorithm: "RSA", primitive: "unknown" }]
  },
  {
    id: "js.elliptic",
    langs: JS,
    pattern: new RegExp(`\\bnew\\s+(?:EC|elliptic\\s*\\.\\s*ec)\\s*\\(\\s*${Q}(\\w{1,20})${Q}`, "g"),
    resolve: (m) => {
      if (m[1] === "curve25519" || m[1] === "ed25519") return asymmetric(m[1] === "ed25519" ? "Ed25519" : "X25519", "unknown");
      return [{ algorithm: "ECC", primitive: "unknown", curve: curveOf(m[1]).curve, note: `Curve ${m[1]}; check whether it is used for ECDSA or ECDH.` }];
    }
  }
];
var GO_RULES = [
  {
    id: "go.ecdh",
    langs: GO,
    pattern: /\becdh\s*\.\s*(X25519|P256|P384|P521)\s*\(\s*\)/g,
    resolve: (m) => m[1] === "X25519" ? asymmetric("X25519", "key-agree") : [{ algorithm: `ECDH-${m[1]}`, primitive: "key-agree", cdxFamily: "ECDH", curve: curveOf(m[1]).curve }]
  },
  {
    id: "go.x-curve25519",
    langs: GO,
    pattern: /\bcurve25519\s*\.\s*(?:X25519|ScalarMult|ScalarBaseMult)\s*\(/g,
    resolve: () => asymmetric("X25519", "key-agree")
  },
  {
    id: "go.ecdsa",
    langs: GO,
    pattern: /\becdsa\s*\.\s*(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\s*\(/g,
    resolve: (m, ctx) => {
      const near = ctx.raw.slice(ctx.index, ctx.index + 200);
      const c = /elliptic\s*\.\s*(P224|P256|P384|P521)\s*\(/.exec(near);
      return [{ algorithm: c ? `ECDSA-${c[1]}` : "ECDSA", primitive: "signature", cdxFamily: "ECDSA", curve: c ? curveOf(c[1]).curve : void 0 }];
    }
  },
  {
    id: "go.ed25519",
    langs: GO,
    pattern: /\bed25519\s*\.\s*(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\s*\(/g,
    resolve: () => asymmetric("Ed25519", "signature")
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
    }
  },
  {
    id: "go.dsa",
    langs: GO,
    pattern: /\bdsa\s*\.\s*(?:GenerateKey|GenerateParameters|Sign)\s*\(/g,
    resolve: () => asymmetric("DSA", "signature")
  },
  {
    id: "go.mlkem",
    langs: GO,
    pattern: /\bmlkem\s*\.\s*(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)(768|1024)\s*\(/g,
    resolve: (m) => asymmetric(`ML-KEM-${m[1]}`, "kem")
  },
  {
    id: "go.mldsa",
    langs: GO,
    pattern: /\bmldsa\s*\.\s*MLDSA(44|65|87)\s*\(\s*\)/g,
    resolve: (m) => asymmetric(`ML-DSA-${m[1]}`, "signature")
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
    }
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
    }
  },
  {
    id: "go.hmac",
    langs: GO,
    pattern: /\bhmac\s*\.\s*New\s*\(\s*(md5|sha1|sha256|sha512)\s*\.\s*New(384)?\b/g,
    resolve: (m) => {
      const h = m[1] === "md5" ? "MD5" : m[1] === "sha1" ? "SHA-1" : m[1] === "sha256" ? "SHA-256" : m[2] ? "SHA-384" : "SHA-512";
      return [{ algorithm: `HMAC-${h}`, primitive: "mac", cdxFamily: "HMAC" }];
    }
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
    }
  },
  {
    id: "go.kdf",
    langs: GO,
    pattern: /\b(pbkdf2|hkdf|scrypt|argon2)\s*\.\s*(Key|New|Extract|Expand|IDKey)\s*\(/g,
    resolve: (m) => [{ algorithm: m[1] === "argon2" ? "Argon2" : m[1].toUpperCase(), primitive: "kdf", cdxFamily: m[1] === "scrypt" ? "scrypt" : m[1] === "argon2" ? "Argon2" : m[1].toUpperCase() }]
  }
];
var PY_RULES = [
  {
    id: "py.cryptography.ec-curve",
    langs: PY,
    pattern: /\bec\s*\.\s*(SECP256R1|SECP384R1|SECP521R1|SECP256K1)\s*\(/g,
    resolve: (m) => [{ algorithm: "ECC", primitive: "unknown", curve: curveOf(m[1]).curve, note: `Curve ${m[1]}; ECDSA or ECDH per the surrounding call.` }]
  },
  {
    id: "py.cryptography.ec-use",
    langs: PY,
    pattern: /\bec\s*\.\s*(ECDSA|ECDH)\s*\(/g,
    resolve: (m) => asymmetric(m[1], m[1] === "ECDSA" ? "signature" : "key-agree")
  },
  {
    id: "py.cryptography.rsa",
    langs: PY,
    pattern: /\brsa\s*\.\s*generate_private_key\s*\(/g,
    resolve: () => [{ algorithm: "RSA", primitive: "unknown" }]
  },
  {
    id: "py.cryptography.padding",
    langs: PY,
    pattern: /\bpadding\s*\.\s*(OAEP|PSS|PKCS1v15)\s*\(/g,
    resolve: (m) => m[1] === "OAEP" ? [{ algorithm: "RSA-OAEP", primitive: "pke", cdxFamily: "RSAES-OAEP" }] : m[1] === "PSS" ? [{ algorithm: "RSA-PSS", primitive: "signature", cdxFamily: "RSASSA-PSS" }] : [{ algorithm: "RSA", primitive: "signature", cdxFamily: "RSASSA-PKCS1", note: "PKCS1v15 padding: a signature, or encryption if passed to encrypt()." }]
  },
  {
    id: "py.cryptography.curve25519-448",
    langs: PY,
    pattern: /\b(X25519|X448|Ed25519|Ed448)Private(?:Key)?\s*\.\s*(?:generate|from_private_bytes)\s*\(/g,
    resolve: (m) => asymmetric(m[1], m[1].startsWith("X") ? "key-agree" : "signature")
  },
  {
    id: "py.cryptography.dsa-dh",
    langs: PY,
    pattern: /\b(dsa|dh)\s*\.\s*generate_(?:private_key|parameters)\s*\(/g,
    resolve: (m) => asymmetric(m[1] === "dsa" ? "DSA" : "DH", m[1] === "dsa" ? "signature" : "key-agree")
  },
  {
    id: "py.cryptography.pqc",
    langs: PY,
    pattern: /\b(MLKEM(?:512|768|1024)|MLDSA(?:44|65|87))PrivateKey\s*\.\s*(?:generate|from_seed_bytes)\s*\(/g,
    resolve: (m) => asymmetric(m[1].replace(/^(MLKEM|MLDSA)/, (x) => x === "MLKEM" ? "ML-KEM-" : "ML-DSA-"), "unknown")
  },
  {
    id: "py.oqs",
    langs: PY,
    pattern: /\boqs\s*\.\s*(?:KeyEncapsulation|Signature)\s*\(\s*['"]([\w-]{1,30})['"]/g,
    resolve: (m) => asymmetric(m[1], "unknown")
  },
  {
    id: "py.hashlib",
    langs: PY,
    pattern: /\bhashlib\s*\.\s*(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512)\s*\(/g,
    resolve: (m) => hashHit(m[1].replace("_", "-"))
  },
  {
    id: "py.hashlib-new",
    langs: PY,
    pattern: /\bhashlib\s*\.\s*new\s*\(\s*['"]([\w-]{1,20})['"]/g,
    resolve: (m) => hashHit(m[1])
  },
  {
    id: "py.cryptography.hashes",
    langs: PY,
    pattern: /\bhashes\s*\.\s*(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)\s*\(/g,
    resolve: (m) => hashHit(m[1].replace("_", "-"))
  },
  {
    id: "py.hmac",
    langs: PY,
    pattern: /\bhmac\s*\.\s*(?:new|digest)\s*\([^)\n]{0,120}?(?:hashlib\s*\.\s*|digestmod\s*=\s*['"]|['"])(md5|sha1|sha256|sha384|sha512)\b/g,
    resolve: (m) => [{ algorithm: `HMAC-${hashName(m[1])}`, primitive: "mac", cdxFamily: "HMAC" }]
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
    }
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
    }
  },
  {
    id: "py.kdf",
    langs: PY,
    pattern: /\b(PBKDF2HMAC|HKDF|Scrypt|pbkdf2_hmac)\s*\(/g,
    resolve: (m) => {
      const k = m[1] === "pbkdf2_hmac" || m[1] === "PBKDF2HMAC" ? "PBKDF2" : m[1] === "Scrypt" ? "scrypt" : "HKDF";
      return [{ algorithm: k, primitive: "kdf", cdxFamily: k }];
    }
  }
];
var CS_RULES = [
  {
    id: "cs.asymmetric",
    langs: CS,
    pattern: /\b(RSA|ECDsa|ECDiffieHellman|DSA)(?:Cng|OpenSsl)?\s*\.\s*Create\s*\(|\bnew\s+(RSACryptoServiceProvider|DSACryptoServiceProvider|RSACng|ECDsaCng|ECDiffieHellmanCng)\s*\(/g,
    resolve: (m, ctx) => {
      const k = (m[1] ?? m[2]).replace(/CryptoServiceProvider|Cng/, "");
      const near = ctx.raw.slice(ctx.index, ctx.index + 160);
      const c = /NamedCurves\s*\.\s*nist(P256|P384|P521)/.exec(near);
      if (k === "ECDsa") return [{ algorithm: c ? `ECDSA-P${c[1].slice(1)}` : "ECDSA", primitive: "signature", cdxFamily: "ECDSA", curve: c ? curveOf(c[1]).curve : void 0 }];
      if (k === "ECDiffieHellman") return [{ algorithm: c ? `ECDH-P${c[1].slice(1)}` : "ECDH", primitive: "key-agree", cdxFamily: "ECDH", curve: c ? curveOf(c[1]).curve : void 0 }];
      if (k === "DSA") return asymmetric("DSA", "signature");
      return [{ algorithm: "RSA", primitive: "unknown" }];
    }
  },
  {
    id: "cs.rsa-padding",
    langs: CS,
    pattern: /\bRSAEncryptionPadding\s*\.\s*(Oaep\w*|Pkcs1)\b|\bRSASignaturePadding\s*\.\s*(Pss|Pkcs1)\b/g,
    resolve: (m) => m[1] ? [{ algorithm: /^Oaep/.test(m[1]) ? "RSA-OAEP" : "RSA", primitive: "pke", cdxFamily: /^Oaep/.test(m[1]) ? "RSAES-OAEP" : "RSAES-PKCS1" }] : [{ algorithm: m[2] === "Pss" ? "RSA-PSS" : "RSA", primitive: "signature", cdxFamily: m[2] === "Pss" ? "RSASSA-PSS" : "RSASSA-PKCS1" }]
  },
  {
    id: "cs.pqc",
    langs: CS,
    pattern: /\b(MLKem|MLDsa)Algorithm\s*\.\s*(MLKem|MLDsa)(\d{2,4})\b/g,
    resolve: (m) => asymmetric(`${m[1] === "MLKem" ? "ML-KEM" : "ML-DSA"}-${m[3]}`, "unknown")
  },
  {
    id: "cs.hash",
    langs: CS,
    pattern: /\b(MD5|SHA1|SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)(?:Managed|CryptoServiceProvider|Cng)?\s*\.\s*(?:Create|HashData|TryHashData)\s*\(|\bnew\s+(MD5|SHA1|SHA256|SHA384|SHA512)(?:Managed|CryptoServiceProvider|Cng)\s*\(/g,
    resolve: (m) => hashHit((m[1] ?? m[3]).replace("_", "-"))
  },
  {
    id: "cs.hash-name",
    langs: CS,
    pattern: /\bHashAlgorithmName\s*\.\s*(MD5|SHA1)\b/g,
    resolve: (m) => hashHit(m[1])
  },
  {
    id: "cs.hmac",
    langs: CS,
    pattern: /\b(?:new\s+)?HMAC(MD5|SHA1|SHA256|SHA384|SHA512)\s*(?:\(|\.\s*HashData\s*\()/g,
    resolve: (m) => [{ algorithm: `HMAC-${hashName(m[1])}`, primitive: "mac", cdxFamily: "HMAC" }]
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
    }
  },
  {
    id: "cs.kdf",
    langs: CS,
    pattern: /\b(?:new\s+Rfc2898DeriveBytes|Rfc2898DeriveBytes\s*\.\s*Pbkdf2|HKDF\s*\.\s*(?:DeriveKey|Expand|Extract))\s*\(/g,
    resolve: (m) => /HKDF/.test(m[0]) ? [{ algorithm: "HKDF", primitive: "kdf", cdxFamily: "HKDF" }] : [{ algorithm: "PBKDF2", primitive: "kdf", cdxFamily: "PBKDF2" }]
  }
];
var RULES = [...SWIFT_RULES, ...JVM_RULES, ...JS_RULES, ...GO_RULES, ...PY_RULES, ...CS_RULES];

// src/crypto-classify.ts
var CLASSICAL_KEX = "(X25519|X448|SECP\\d{3}R1|P\\d{3}|ECDHE?|ECC|RSA|FFDHE?\\d*|DHE?)";
var RULES2 = [
  // Hybrid key establishment: a classical group combined with ML-KEM, in either order.
  {
    id: "hybrid-mlkem512",
    family: "Hybrid ML-KEM",
    match: new RegExp(`^(?=.*MLKEM512)(?=.*${CLASSICAL_KEX})`),
    quantumVulnerable: false,
    cnsa: "BELOW",
    nist: "TRANSITION",
    note: "Hybrid with ML-KEM-512: treated like ML-KEM-512 alone; flag for review."
  },
  {
    id: "hybrid-mlkem",
    family: "Hybrid ML-KEM",
    match: new RegExp(`^(?=.*MLKEM(768|1024))(?=.*${CLASSICAL_KEX})`),
    quantumVulnerable: false,
    cnsa: "TRANSITION",
    nist: "MEETS",
    note: "Hybrid is an accepted end state in NIST PQC and a transition step in CNSA 2.0."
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
    note: "FIPS 203 approved, but below the NIST PQC target of ML-KEM-768 or higher; flag for review."
  },
  {
    id: "mlkem-unsized",
    family: "ML-KEM",
    match: /^MLKEM$/,
    quantumVulnerable: false,
    cnsa: "UNKNOWN",
    nist: "UNKNOWN",
    note: "Parameter set missing; record ML-KEM-512, -768 or -1024."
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
    note: "FIPS 204 approved, but the NIST PQC seed target is ML-DSA-65 or ML-DSA-87."
  },
  {
    id: "mldsa-unsized",
    family: "ML-DSA",
    match: /^MLDSA$/,
    quantumVulnerable: false,
    cnsa: "UNKNOWN",
    nist: "UNKNOWN",
    note: "Parameter set missing; record ML-DSA-44, -65 or -87."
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
    note: "For software and firmware signing."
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
    note: "AES-128 is the NIST PQC acceptable minimum; CNSA 2.0 requires AES-256."
  },
  {
    id: "aes-unsized",
    family: "AES",
    match: /^AES($|GCM|CBC|CTR|CCM|XTS|ECB|KW)/,
    quantumVulnerable: false,
    cnsa: "UNKNOWN",
    nist: "UNKNOWN",
    note: "Key size missing; record AES-128, -192 or -256."
  },
  // SHA-3 (FIPS 202). Must come before the SHA-2 rows.
  {
    id: "sha3-384-512",
    family: "SHA-3",
    match: /^SHA3(384|512)$/,
    quantumVulnerable: false,
    cnsa: "TRANSITION",
    nist: "MEETS",
    note: "CNSA 2.0 allows SHA3-384/512 only for internal hardware functions; review the use."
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
    note: "Classically broken; replace regardless of quantum risk."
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
    note: "Added beyond the original list: finite-field DSA is broken by Shor like DH."
  },
  {
    id: "ecc-curve",
    family: "ECC",
    match: /^(P(256|384|521)|SECP(224|256|384|521)R1|BRAINPOOLP\d+R1|ECC\d*)$/,
    quantumVulnerable: true,
    cnsa: "BELOW",
    nist: "BELOW",
    note: "Elliptic-curve group; quantum-vulnerable for any ECDH or ECDSA use."
  }
];
var ALIASES = [
  [/CRYSTALS/g, ""],
  [/KYBER/g, "MLKEM"],
  [/DILITHIUM2/g, "MLDSA44"],
  [/DILITHIUM3/g, "MLDSA65"],
  [/DILITHIUM5/g, "MLDSA87"],
  [/DILITHIUM/g, "MLDSA"],
  [/SPHINCS(PLUS)?/g, "SLHDSA"],
  [/PRIME256V1/g, "P256"],
  [/CURVE25519/g, "X25519"],
  [/^SHA2(224|256|384|512)$/, "SHA$1"]
  // "SHA2-256" -> "SHA256"; "SHA3-256" stays "SHA3256"
];
function normalizeAlgorithm(input2) {
  let s = input2.toUpperCase().replace(/[^A-Z0-9]/g, "");
  for (const [re, to] of ALIASES) s = s.replace(re, to);
  s = s.replace(/^SECP(256|384|521)R1$/, "P$1");
  return s;
}
var MAX_INPUT = 200;
function classifyAlgorithm(input2) {
  const raw = (input2 ?? "").slice(0, MAX_INPUT).trim();
  const normalized = raw ? normalizeAlgorithm(raw) : "";
  if (!normalized) {
    return { normalized, ruleId: null, family: null, quantumVulnerable: "unknown", cnsa: "UNKNOWN", nist: "UNKNOWN", note: null };
  }
  const rule = RULES2.find((r) => r.match.test(normalized));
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
    note: rule.note ?? null
  };
}

// src/scanner/classify.ts
function classifyFinding(algorithm, primitive) {
  const c = classifyAlgorithm(algorithm);
  if (c.ruleId || primitive !== "mac" && primitive !== "kdf") return c;
  const m = /(SHA3-\d+|SHA-?\d+|MD5)$/i.exec(algorithm);
  if (!m) return c;
  const h = classifyAlgorithm(m[1]);
  if (!h.ruleId) return c;
  if (h.ruleId === "sha1-md5") {
    return { ...c, cnsa: "BELOW", nist: "TRANSITION", note: `Built on ${m[1]}: still secure inside ${primitive === "mac" ? "an HMAC" : "a KDF"}, but move to SHA-256 or stronger.` };
  }
  return { ...c, quantumVulnerable: false, cnsa: h.cnsa, nist: h.nist, note: `Strength follows ${m[1]}.` };
}

// src/scanner/scan.ts
var EXTENSIONS = {
  ".swift": "swift",
  ".kt": "kotlin",
  ".kts": "kotlin",
  ".java": "java",
  ".js": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".jsx": "javascript",
  ".ts": "javascript",
  ".mts": "javascript",
  ".cts": "javascript",
  ".tsx": "javascript",
  ".go": "go",
  ".py": "python",
  ".pyw": "python",
  ".cs": "csharp"
};
var DEFAULT_EXCLUDES = [
  "node_modules",
  ".git",
  ".next",
  "dist",
  "build",
  "out",
  "coverage",
  "Pods",
  "Carthage",
  "DerivedData",
  ".build",
  ".gradle",
  ".idea",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
  ".tox",
  "site-packages",
  "bin",
  "obj"
];
var DEFAULT_MAX_FILE_BYTES = 1024 * 1024;
var MAX_SNIPPET = 160;
function languageOf(file) {
  if (/\.min\.js$/i.test(file) || /\.d\.ts$/i.test(file)) return null;
  return EXTENSIONS[import_node_path.default.extname(file).toLowerCase()] ?? null;
}
function statusOf(hit, c, framework) {
  if (c.quantumVulnerable === true || hit.quantumVulnerable) return "vulnerable";
  if (hit.weak || c.ruleId === "sha1-md5") return "weak";
  return c[framework] === "MEETS" ? "ok" : "review";
}
function blankImports(code, lang) {
  if (lang === "javascript" || lang === "go") return code;
  const re = lang === "python" ? /^[ \t]*(?:import|from)[ \t][^\n]*/gm : lang === "csharp" ? /^[ \t]*using[ \t][^\n;(]*;/gm : /^[ \t]*import[ \t][^\n]*/gm;
  return code.replace(re, (s) => s.replace(/[^\n]/g, " "));
}
function scanSource(source, file, lang, framework = "nist") {
  const inString = new Uint8Array(source.length);
  const stripped = stripComments(source, lang, inString);
  const code = blankImports(stripped, lang);
  const lineStarts = [0];
  for (let i = 0; i < source.length; i++) if (source[i] === "\n") lineStarts.push(i + 1);
  const lineOf = (idx) => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = lo + hi + 1 >> 1;
      if (lineStarts[mid] <= idx) lo = mid;
      else hi = mid - 1;
    }
    return lo;
  };
  const findings = [];
  const seen = /* @__PURE__ */ new Set();
  for (const rule of RULES) {
    if (!rule.langs.includes(lang)) continue;
    if (rule.fileGate && !rule.fileGate.test(stripped)) continue;
    const re = new RegExp(rule.pattern.source, rule.pattern.flags);
    let m;
    while (m = re.exec(code)) {
      if (m[0] === "") {
        re.lastIndex++;
        continue;
      }
      if (inString[m.index]) continue;
      const li = lineOf(m.index);
      const lineEnd = source.indexOf("\n", lineStarts[li]);
      const lineText = source.slice(lineStarts[li], lineEnd === -1 ? void 0 : lineEnd);
      for (const hit of rule.resolve(m, { raw: source, index: m.index })) {
        const key = `${li}|${hit.algorithm}|${hit.primitive}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const c = classifyFinding(hit.algorithm, hit.primitive);
        const status = statusOf(hit, c, framework);
        findings.push({
          ruleId: rule.id,
          language: lang,
          file,
          line: li + 1,
          column: m.index - lineStarts[li] + 1,
          snippet: lineText.trim().slice(0, MAX_SNIPPET),
          algorithm: hit.algorithm,
          primitive: hit.primitive,
          family: c.family,
          quantumVulnerable: hit.quantumVulnerable ? true : c.quantumVulnerable,
          cnsa: c.cnsa,
          nist: c.nist,
          status,
          confidence: hit.confidence ?? "high",
          note: [hit.note, c.note].filter(Boolean).join(" ") || null,
          recommendation: recommend({ status, primitive: hit.primitive, family: c.family, algorithm: hit.algorithm, language: lang, framework }),
          cdxFamily: hit.cdxFamily,
          curve: hit.curve
        });
      }
    }
  }
  return findings.sort((a, b) => a.line - b.line || a.column - b.column);
}
function scanPath(target, opts = {}) {
  const framework = opts.framework ?? "nist";
  const maxBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const excludes = [...DEFAULT_EXCLUDES, ...opts.exclude ?? []].map((e) => e.replace(/\\/g, "/").replace(/\/+$/, ""));
  const root = import_node_path.default.resolve(target);
  const rootStat = (0, import_node_fs.lstatSync)(root);
  const base = rootStat.isDirectory() ? root : import_node_path.default.dirname(root);
  const result = { root, filesScanned: 0, filesSkipped: 0, findings: [] };
  const rel = (p) => import_node_path.default.relative(base, p).split(import_node_path.default.sep).join("/") || import_node_path.default.basename(p);
  const excluded = (relPath, name) => excludes.some((e) => e === name || relPath === e || relPath.startsWith(`${e}/`));
  const visitFile = (abs) => {
    const lang = languageOf(abs);
    if (!lang) return;
    let text;
    let fd = null;
    try {
      fd = (0, import_node_fs.openSync)(abs, import_node_fs.constants.O_RDONLY | (import_node_fs.constants.O_NOFOLLOW ?? 0));
      const st = (0, import_node_fs.fstatSync)(fd);
      const ls = (0, import_node_fs.lstatSync)(abs);
      const sameFile = ls.dev === st.dev && ls.ino === st.ino;
      if (!st.isFile() || ls.isSymbolicLink() || !sameFile || st.size > maxBytes) {
        result.filesSkipped++;
        return;
      }
      text = (0, import_node_fs.readFileSync)(fd, "utf8");
    } catch {
      result.filesSkipped++;
      return;
    } finally {
      if (fd !== null) (0, import_node_fs.closeSync)(fd);
    }
    if (text.length > maxBytes || text.includes("\0")) {
      result.filesSkipped++;
      return;
    }
    result.filesScanned++;
    result.findings.push(...scanSource(text, rel(abs), lang, framework));
  };
  if (!rootStat.isDirectory()) {
    if (rootStat.isFile()) visitFile(root);
    return result;
  }
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try {
      entries = (0, import_node_fs.readdirSync)(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      continue;
    }
    for (const e of entries.reverse()) {
      const abs = import_node_path.default.join(dir, e.name);
      const r = rel(abs);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!excluded(r, e.name)) stack.push(abs);
      } else if (e.isFile() && !excluded(r, e.name)) {
        visitFile(abs);
      }
    }
  }
  result.findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.column - b.column);
  return result;
}

// src/scanner/diff.ts
function findingKey(f) {
  return `${f.file}\0${f.algorithm}\0${f.primitive}\0${f.snippet.replace(/\s+/g, " ").trim()}`;
}
function newFindings(head, base) {
  const remaining = /* @__PURE__ */ new Map();
  for (const f of base) {
    const k = findingKey(f);
    remaining.set(k, (remaining.get(k) ?? 0) + 1);
  }
  const out = [];
  for (const f of head) {
    const k = findingKey(f);
    const n = remaining.get(k) ?? 0;
    if (n > 0) remaining.set(k, n - 1);
    else out.push(f);
  }
  return out;
}

// src/scanner/markdown.ts
var COMMENT_MARKER = "<!-- bulwark-scan -->";
var MAX_ROWS = 50;
var ORDER = ["vulnerable", "weak", "review", "ok"];
var LABEL = {
  vulnerable: "\u{1F534} Quantum-vulnerable",
  weak: "\u{1F534} Weak",
  review: "\u{1F7E1} Review",
  ok: "\u{1F7E2} OK"
};
function mdEscape(s) {
  return s.replace(/[\\`*_{}[\]()#+!|<>~]/g, (c) => `\\${c}`).replace(/@/g, "@\u200B").replace(/[\r\n]+/g, " ");
}
function location(f, blobBase) {
  const label = mdEscape(`${f.file}:${f.line}`);
  if (!blobBase) return label;
  const url = `${blobBase}/${f.file.split("/").map(encodeURIComponent).join("/")}#L${f.line}`;
  return `[${label}](${url})`;
}
function countByStatus(findings) {
  const c = { vulnerable: 0, weak: 0, review: 0, ok: 0 };
  for (const f of findings) c[f.status]++;
  return c;
}
function markdownReport(findings, opts) {
  const fw = opts.framework === "cnsa" ? "CNSA 2.0" : "NIST PQC";
  const shown = findings.filter((f) => f.status !== "ok");
  const c = countByStatus(findings);
  const lines = [COMMENT_MARKER, "### Bulwark crypto scan", ""];
  if (shown.length === 0) {
    lines.push(
      opts.isDiff ? `\u2705 This pull request adds no quantum-vulnerable, weak or unverified cryptography (${fw}).` : `\u2705 No quantum-vulnerable, weak or unverified cryptography found (${fw}).`
    );
  } else {
    lines.push(
      `${opts.isDiff ? "This pull request adds" : "Found"} **${c.vulnerable} quantum-vulnerable**, **${c.weak} weak** and **${c.review} to review** (${fw}).`,
      "",
      "| Status | Algorithm | Use | Where | Fix |",
      "| --- | --- | --- | --- | --- |"
    );
    const sorted = [...shown].sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status) || a.file.localeCompare(b.file) || a.line - b.line);
    for (const f of sorted.slice(0, MAX_ROWS)) {
      const conf = f.confidence === "high" ? "" : ` (${f.confidence} confidence)`;
      lines.push(
        `| ${LABEL[f.status]}${conf} | ${mdEscape(f.algorithm)} | ${mdEscape(f.primitive)} | ${location(f, opts.blobBase)} | ${mdEscape(f.recommendation ?? "")} |`
      );
    }
    if (sorted.length > MAX_ROWS) lines.push("", `\u2026and ${sorted.length - MAX_ROWS} more. See the job summary or run \`npx bulwark-scan\` locally.`);
  }
  if (opts.baselineNote) lines.push("", `_${mdEscape(opts.baselineNote)}_`);
  if (opts.totals) {
    const t = opts.totals;
    lines.push("", `<sub>Whole scan: ${t.vulnerable} quantum-vulnerable, ${t.weak} weak, ${t.review} to review, ${t.ok} OK.</sub>`);
  }
  return lines.join("\n") + "\n";
}

// src/action.ts
var LEVELS = ["vulnerable", "weak", "review"];
function input(name, fallback = "") {
  const v = process.env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`];
  return v === void 0 || v.trim() === "" ? fallback : v.trim();
}
var log = (msg) => process.stdout.write(`${msg}
`);
var warn = (msg) => process.stdout.write(`::warning::${msg.replace(/\r?\n/g, " ")}
`);
function setOutput(name, value) {
  const file = process.env.GITHUB_OUTPUT;
  if (file) (0, import_node_fs2.appendFileSync)(file, `${name}=${String(value).replace(/\r?\n/g, " ")}
`);
}
function summary(md) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (file) (0, import_node_fs2.appendFileSync)(file, md + "\n");
}
function git(cwd, args) {
  return (0, import_node_child_process.execFileSync)("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}
async function gh(token, method, url, body) {
  const res = await fetch(url, {
    method,
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "bulwark-scan-action",
      ...body ? { "Content-Type": "application/json" } : {}
    },
    body: body ? JSON.stringify(body) : void 0
  });
  if (!res.ok) throw new Error(`GitHub API ${method} ${new URL(url).pathname} returned ${res.status}`);
  return res.status === 204 ? null : res.json();
}
async function upsertComment(token, api, repo, pr, body, clean) {
  let existing;
  for (let page = 1; page <= 10 && !existing; page++) {
    const list = await gh(token, "GET", `${api}/repos/${repo}/issues/${pr}/comments?per_page=100&page=${page}`);
    existing = list.find((c) => c.user?.type === "Bot" && (c.body ?? "").startsWith(COMMENT_MARKER));
    if (list.length < 100) break;
  }
  if (existing) {
    await gh(token, "PATCH", `${api}/repos/${repo}/issues/comments/${existing.id}`, { body });
    log("Updated the pull request comment.");
  } else if (!clean) {
    await gh(token, "POST", `${api}/repos/${repo}/issues/${pr}/comments`, { body });
    log("Commented on the pull request.");
  } else {
    log("Nothing new to report; no comment posted.");
  }
}
function checkBulwarkUrl(raw) {
  const u = new URL(raw);
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
  if (u.protocol !== "https:" && !(local && u.protocol === "http:")) throw new Error("bulwark-url must be https");
  if (u.username || u.password) throw new Error("bulwark-url must not contain credentials");
  return u;
}
async function upload(result, opts) {
  const base = checkBulwarkUrl(opts.url);
  const target = new URL("/api/scans/ci", base);
  target.search = new URLSearchParams({ repository: opts.repo, ref: opts.ref, commit: opts.sha, framework: opts.framework }).toString();
  const payload = { root: opts.repo, filesScanned: result.filesScanned, filesSkipped: result.filesSkipped, findings: result.findings };
  const res = await fetch(target, {
    method: "POST",
    headers: { Authorization: `Bearer ${opts.token}`, "Content-Type": "application/json", "User-Agent": "bulwark-scan-action" },
    body: JSON.stringify(payload)
  });
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new Error(`Bulwark upload returned ${res.status}${body?.error ? `: ${body.error}` : ""}`);
  return body?.scanRunId ?? "";
}
async function run() {
  const workspace = import_node_path2.default.resolve(process.env.GITHUB_WORKSPACE ?? process.cwd());
  const rel = input("path", ".");
  const target = import_node_path2.default.resolve(workspace, rel);
  if (target !== workspace && !target.startsWith(workspace + import_node_path2.default.sep)) throw new Error("path must be inside the repository");
  const framework = input("framework", "nist") === "cnsa" ? "cnsa" : "nist";
  const exclude = input("exclude").split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
  const failOnRaw = input("fail-on", "none");
  if (failOnRaw !== "none" && !LEVELS.includes(failOnRaw)) throw new Error("fail-on must be none, vulnerable, weak or review");
  const failOn = failOnRaw === "none" ? null : failOnRaw;
  const commentOn = input("comment", "true") !== "false";
  const token = input("github-token");
  const uploadMode = input("upload", "auto");
  const bulwarkUrl = input("bulwark-url");
  const bulwarkToken = input("bulwark-token");
  const eventName = process.env.GITHUB_EVENT_NAME ?? "";
  const repo = process.env.GITHUB_REPOSITORY ?? "";
  const api = process.env.GITHUB_API_URL ?? "https://api.github.com";
  const server = process.env.GITHUB_SERVER_URL ?? "https://github.com";
  const event = process.env.GITHUB_EVENT_PATH ? JSON.parse((0, import_node_fs2.readFileSync)(process.env.GITHUB_EVENT_PATH, "utf8")) : {};
  const pr = eventName.startsWith("pull_request") ? event.pull_request : void 0;
  const sha = pr?.head.sha ?? process.env.GITHUB_SHA ?? "";
  log(`Scanning ${import_node_path2.default.relative(workspace, target) || "."} (${framework === "cnsa" ? "CNSA 2.0" : "NIST PQC"})`);
  const head = scanPath(target, { framework, exclude });
  const totals = countByStatus(head.findings);
  log(`${head.filesScanned} files: ${totals.vulnerable} quantum-vulnerable, ${totals.weak} weak, ${totals.review} to review, ${totals.ok} OK.`);
  let reported = head.findings;
  let baselineNote = null;
  if (pr) {
    const dir = (0, import_node_fs2.mkdtempSync)(import_node_path2.default.join((0, import_node_os.tmpdir)(), "bulwark-base-"));
    try {
      git(workspace, ["fetch", "--no-tags", "--depth=1", "origin", pr.base.sha]);
      git(workspace, ["worktree", "add", "--detach", dir, pr.base.sha]);
      const base = scanPath(import_node_path2.default.join(dir, import_node_path2.default.relative(workspace, target)), { framework, exclude });
      reported = newFindings(head.findings, base.findings);
      log(`New in this pull request: ${reported.length} finding(s).`);
    } catch (e) {
      baselineNote = "Couldn't scan the base commit, so this lists every finding, not only new ones.";
      warn(`${baselineNote} (${e.message.split("\n")[0]})`);
    } finally {
      try {
        git(workspace, ["worktree", "remove", "--force", dir]);
      } catch {
        (0, import_node_fs2.rmSync)(dir, { recursive: true, force: true });
      }
    }
  }
  const md = markdownReport(reported, {
    framework,
    isDiff: !!pr && !baselineNote,
    baselineNote,
    totals,
    blobBase: repo && sha ? `${server}/${repo}/blob/${sha}` : null
  });
  summary(md);
  const counts = countByStatus(reported);
  setOutput("new-findings", pr ? reported.length : 0);
  setOutput("vulnerable", counts.vulnerable);
  setOutput("weak", counts.weak);
  setOutput("review", counts.review);
  setOutput("ok", counts.ok);
  if (pr && commentOn) {
    if (!token) warn("No github-token; skipping the pull request comment.");
    else {
      try {
        await upsertComment(token, api, repo, pr.number, md, counts.vulnerable + counts.weak + counts.review === 0);
      } catch (e) {
        warn(`Couldn't comment on the pull request: ${e.message}`);
      }
    }
  }
  const defaultRef = event.repository?.default_branch ? `refs/heads/${event.repository.default_branch}` : null;
  const ref = process.env.GITHUB_REF ?? "";
  const wantUpload = uploadMode === "always" || uploadMode === "auto" && eventName === "push" && !!defaultRef && ref === defaultRef;
  if (wantUpload) {
    if (!bulwarkUrl || !bulwarkToken) {
      log("Upload skipped: set bulwark-url and bulwark-token to send scans to Bulwark.");
    } else {
      const id = await upload(head, { url: bulwarkUrl, token: bulwarkToken, repo, ref, sha, framework });
      setOutput("scan-run-id", id);
      log(`Uploaded to Bulwark (scan ${id}).`);
    }
  }
  if (failOn) {
    const hit = LEVELS.slice(0, LEVELS.indexOf(failOn) + 1);
    const bad = reported.filter((f) => hit.includes(f.status)).length;
    if (bad > 0) {
      process.stdout.write(`::error::${bad} finding(s) at or above "${failOn}"${pr ? " added by this pull request" : ""}.
`);
      process.exitCode = 1;
    }
  }
}
run().catch((e) => {
  process.stdout.write(`::error::bulwark-scan: ${e.message.replace(/\r?\n/g, " ")}
`);
  process.exitCode = 1;
});
