// Markdown for a pull request comment or a CI job summary. Snippets of the
// scanned code are never included (they could hold anything, including text
// that renders as markup or mentions); each finding links to its line instead.

import type { FindingStatus } from "./recommend";
import type { Finding, Framework } from "./scan";

export const COMMENT_MARKER = "<!-- bulwark-scan -->";
const MAX_ROWS = 50;
const ORDER: FindingStatus[] = ["vulnerable", "weak", "review", "ok"];
const LABEL: Record<FindingStatus, string> = {
  vulnerable: "🔴 Quantum-vulnerable",
  weak: "🔴 Weak",
  review: "🟡 Review",
  ok: "🟢 OK",
};

/** Make text inert in a markdown table cell: no markup, links, mentions or HTML. */
export function mdEscape(s: string): string {
  return s
    .replace(/[\\`*_{}[\]()#+!|<>~]/g, (c) => `\\${c}`)
    .replace(/@/g, "@​")
    .replace(/[\r\n]+/g, " ");
}

export type MarkdownOpts = {
  framework: Framework;
  /** e.g. https://github.com/owner/repo/blob/<sha> ; file paths are appended. */
  blobBase?: string | null;
  /** True when `findings` are only the ones a PR adds. */
  isDiff: boolean;
  baselineNote?: string | null;
  totals?: Record<FindingStatus, number>;
};

function location(f: Finding, blobBase: string | null | undefined): string {
  const label = mdEscape(`${f.file}:${f.line}`);
  if (!blobBase) return label;
  const url = `${blobBase}/${f.file.split("/").map(encodeURIComponent).join("/")}#L${f.line}`;
  return `[${label}](${url})`;
}

export function countByStatus(findings: Finding[]): Record<FindingStatus, number> {
  const c: Record<FindingStatus, number> = { vulnerable: 0, weak: 0, review: 0, ok: 0 };
  for (const f of findings) c[f.status]++;
  return c;
}

export function markdownReport(findings: Finding[], opts: MarkdownOpts): string {
  const fw = opts.framework === "cnsa" ? "CNSA 2.0" : "NIST PQC";
  const shown = findings.filter((f) => f.status !== "ok");
  const c = countByStatus(findings);
  const lines: string[] = [COMMENT_MARKER, "### Bulwark crypto scan", ""];

  if (shown.length === 0) {
    lines.push(
      opts.isDiff
        ? `✅ This pull request adds no quantum-vulnerable, weak or unverified cryptography (${fw}).`
        : `✅ No quantum-vulnerable, weak or unverified cryptography found (${fw}).`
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
    if (sorted.length > MAX_ROWS) lines.push("", `…and ${sorted.length - MAX_ROWS} more. See the job summary or run \`npx bulwark-scan\` locally.`);
  }
  if (opts.baselineNote) lines.push("", `_${mdEscape(opts.baselineNote)}_`);
  if (opts.totals) {
    const t = opts.totals;
    lines.push("", `<sub>Whole scan: ${t.vulnerable} quantum-vulnerable, ${t.weak} weak, ${t.review} to review, ${t.ok} OK.</sub>`);
  }
  return lines.join("\n") + "\n";
}
