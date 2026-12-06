// Which findings a change adds. A finding is matched to the baseline by file,
// algorithm, use and its code line (whitespace collapsed), not by line number,
// so code that only moves isn't reported again. Matching is one-to-one: a
// second copy of the same line counts as new.

import type { Finding } from "./scan";

type Keyed = Pick<Finding, "file" | "algorithm" | "primitive" | "snippet">;

export function findingKey(f: Keyed): string {
  return `${f.file}\u0000${f.algorithm}\u0000${f.primitive}\u0000${f.snippet.replace(/\s+/g, " ").trim()}`;
}

/** Findings in `head` with no counterpart in `base`. Keeps head's order. */
export function newFindings<T extends Keyed>(head: T[], base: Keyed[]): T[] {
  const remaining = new Map<string, number>();
  for (const f of base) {
    const k = findingKey(f);
    remaining.set(k, (remaining.get(k) ?? 0) + 1);
  }
  const out: T[] = [];
  for (const f of head) {
    const k = findingKey(f);
    const n = remaining.get(k) ?? 0;
    if (n > 0) remaining.set(k, n - 1);
    else out.push(f);
  }
  return out;
}

/** Read the scanner's --format json output (or a bare findings array) as a baseline. */
export function baselineFindings(doc: unknown): Keyed[] {
  const list = Array.isArray(doc) ? doc : (doc as { findings?: unknown })?.findings;
  if (!Array.isArray(list)) throw new Error("baseline is not bulwark-scan JSON (no findings array)");
  return list.filter(
    (f): f is Keyed =>
      typeof f === "object" && f !== null &&
      typeof f.file === "string" && typeof f.algorithm === "string" &&
      typeof f.primitive === "string" && typeof f.snippet === "string"
  );
}
