// TLS protocol version ratings, shared by the TLS scanner and scan upload
// (which re-derives them rather than trusting the uploaded file). Pure.
//
// TLS 1.3 is the target: hybrid / ML-KEM key exchange is defined for it only.
// TLS 1.2 still works but can't carry post-quantum key exchange, so it is a
// transition state. TLS 1.0 and 1.1 are deprecated (RFC 8996): weak.

import type { FrameworkStatus } from "../crypto-classify";

export type ProtocolRating = { cnsa: FrameworkStatus; nist: FrameworkStatus; weak: boolean };

export const PROTOCOL_RATINGS: Record<string, ProtocolRating> = {
  "TLS 1.3": { cnsa: "MEETS", nist: "MEETS", weak: false },
  "TLS 1.2": { cnsa: "TRANSITION", nist: "TRANSITION", weak: false },
  "TLS 1.1": { cnsa: "BELOW", nist: "BELOW", weak: true },
  "TLS 1.0": { cnsa: "BELOW", nist: "BELOW", weak: true },
};

/** "TLS 1.2" -> its rating; anything else -> null. */
export function protocolRating(name: string): ProtocolRating | null {
  return Object.prototype.hasOwnProperty.call(PROTOCOL_RATINGS, name) ? PROTOCOL_RATINGS[name] : null;
}
