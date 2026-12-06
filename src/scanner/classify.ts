// Classify one finding's algorithm. Kept apart from scan.ts (which walks the
// file system) so the app can import it without pulling file access into the
// server bundle.

import { classifyAlgorithm, type Classification } from "../crypto-classify";
import type { Primitive } from "./rules";

/**
 * The classifier has no rows for MACs and KDFs. Their quantum strength is the
 * underlying hash's (Grover only halves it), so "HMAC-SHA-256" and
 * "HKDF-SHA-256" take SHA-256's statuses. A SHA-1 or MD5 inside an HMAC or KDF
 * isn't broken the way a bare SHA-1 digest is, so it goes to review, not weak.
 */
export function classifyFinding(algorithm: string, primitive: Primitive): Classification {
  const c = classifyAlgorithm(algorithm);
  if (c.ruleId || (primitive !== "mac" && primitive !== "kdf")) return c;
  const m = /(SHA3-\d+|SHA-?\d+|MD5)$/i.exec(algorithm);
  if (!m) return c;
  const h = classifyAlgorithm(m[1]);
  if (!h.ruleId) return c;
  if (h.ruleId === "sha1-md5") {
    return { ...c, cnsa: "BELOW", nist: "TRANSITION", note: `Built on ${m[1]}: still secure inside ${primitive === "mac" ? "an HMAC" : "a KDF"}, but move to SHA-256 or stronger.` };
  }
  return { ...c, quantumVulnerable: false, cnsa: h.cnsa, nist: h.nist, note: `Strength follows ${m[1]}.` };
}

