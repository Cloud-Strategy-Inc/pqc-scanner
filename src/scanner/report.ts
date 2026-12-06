// Plain-text report for the terminal: findings grouped by status, then by
// algorithm, with locations and one recommendation per group.

import { groupFindings } from "./cbom";
import type { FindingStatus } from "./recommend";
import type { Framework, ScanResult } from "./scan";

const ORDER: FindingStatus[] = ["vulnerable", "weak", "review", "ok"];
const HEADINGS: Record<FindingStatus, string> = {
  vulnerable: "QUANTUM-VULNERABLE (replace with post-quantum)",
  weak: "WEAK TODAY (classically broken)",
  review: "NEEDS REVIEW",
  ok: "OK",
};
const MAX_LOCATIONS = 8;

export function summarize(result: ScanResult): Record<FindingStatus, number> {
  const counts: Record<FindingStatus, number> = { vulnerable: 0, weak: 0, review: 0, ok: 0 };
  for (const f of result.findings) counts[f.status]++;
  return counts;
}

/**
 * Makes text from scanned files, servers or other input safe to print to a
 * terminal: every control character except newline and tab (C0, DEL and C1,
 * which covers ANSI escape sequences) becomes a visible \xNN escape.
 */
export function termSafe(text: string): string {
  return text.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`);
}

export function textReport(result: ScanResult, opts: { framework: Framework; showOk?: boolean }): string {
  const lines: string[] = [];
  const counts = summarize(result);
  const fw = opts.framework === "cnsa" ? "CNSA 2.0" : "NIST PQC";
  lines.push(result.kind === "tls" ? `Bulwark TLS scan: ${result.root}` : `Bulwark code scan: ${result.root}`);
  lines.push(
    result.kind === "tls"
      ? `${result.filesScanned} endpoints scanned${result.filesSkipped ? `, ${result.filesSkipped} unreachable` : ""}. Framework: ${fw}.`
      : `${result.filesScanned} files scanned${result.filesSkipped ? `, ${result.filesSkipped} skipped (too large, binary or unreadable)` : ""}. Framework: ${fw}.`
  );
  lines.push(
    `Findings: ${counts.vulnerable} quantum-vulnerable, ${counts.weak} weak, ${counts.review} to review, ${counts.ok} OK.`
  );

  for (const status of ORDER) {
    if (status === "ok" && !opts.showOk) continue;
    const groups = groupFindings(result.findings.filter((f) => f.status === status));
    if (groups.length === 0) continue;
    lines.push("", `== ${HEADINGS[status]} ==`);
    for (const g of groups) {
      const f = g.first;
      const conf = f.confidence === "high" ? "" : `, ${f.confidence} confidence`;
      lines.push("", `* ${g.algorithm} (${g.primitive}${f.family ? `, ${f.family}` : ""}${conf}): CNSA 2.0 ${f.cnsa}, NIST PQC ${f.nist}`);
      for (const x of g.findings.slice(0, MAX_LOCATIONS)) lines.push(`    ${x.file}:${x.line}  ${x.snippet}`);
      if (g.findings.length > MAX_LOCATIONS) lines.push(`    ... and ${g.findings.length - MAX_LOCATIONS} more`);
      if (f.note) lines.push(`    Note: ${f.note}`);
      if (f.recommendation) lines.push(`    Fix: ${f.recommendation}`);
    }
  }
  if (!opts.showOk && counts.ok) lines.push("", `(${counts.ok} OK findings hidden; use --all to list them.)`);
  return termSafe(lines.join("\n")) + "\n";
}
