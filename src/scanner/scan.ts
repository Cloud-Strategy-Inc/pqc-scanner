// Scans source files for cryptography and classifies every use with Bulwark's
// classifier. Read-only: it never writes, runs or imports scanned code, and
// doesn't follow symbolic links.

import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import type { FrameworkStatus, QuantumVulnerable } from "../crypto-classify";
import { stripComments, type Language } from "./lexer";
import { recommend, type FindingStatus } from "./recommend";
import { RULES, type Confidence, type Primitive, type RuleHit } from "./rules";
import { classifyFinding } from "./classify";

export { classifyFinding };

export type Framework = "nist" | "cnsa";

export type Finding = {
  ruleId: string;
  /** Source language, or "tls" for an endpoint scan (tls.ts). */
  language: Language | "tls";
  /** Path relative to the scan root, with forward slashes. */
  file: string;
  line: number;
  column: number;
  /** The matched source line, trimmed and capped. */
  snippet: string;
  algorithm: string;
  primitive: Primitive;
  /** Classifier family, e.g. "X25519", "ECDSA", "AES". */
  family: string | null;
  quantumVulnerable: QuantumVulnerable;
  cnsa: FrameworkStatus;
  nist: FrameworkStatus;
  status: FindingStatus;
  confidence: Confidence;
  note: string | null;
  recommendation: string | null;
  cdxFamily?: string;
  curve?: string;
};

export type ScanOptions = {
  framework?: Framework;
  /** Directory names or relative path prefixes to skip, in addition to the defaults. */
  exclude?: string[];
  maxFileBytes?: number;
};

export type ScanResult = {
  /** "tls" for endpoint scans (bulwark-scan tls); absent for code scans. */
  kind?: "tls";
  root: string;
  filesScanned: number;
  filesSkipped: number;
  findings: Finding[];
};

const EXTENSIONS: Record<string, Language> = {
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
  ".cs": "csharp",
};

export const DEFAULT_EXCLUDES = [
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
  "obj",
];

const DEFAULT_MAX_FILE_BYTES = 1024 * 1024;
const MAX_SNIPPET = 160;

export function languageOf(file: string): Language | null {
  if (/\.min\.js$/i.test(file) || /\.d\.ts$/i.test(file)) return null;
  return EXTENSIONS[path.extname(file).toLowerCase()] ?? null;
}

/** Status from the classifier result in the chosen framework, plus rule overrides. */
export function statusOf(
  hit: Pick<RuleHit, "weak" | "quantumVulnerable">,
  c: { ruleId: string | null; quantumVulnerable: QuantumVulnerable; cnsa: FrameworkStatus; nist: FrameworkStatus },
  framework: Framework
): FindingStatus {
  if (c.quantumVulnerable === true || hit.quantumVulnerable) return "vulnerable";
  if (hit.weak || c.ruleId === "sha1-md5") return "weak";
  return c[framework] === "MEETS" ? "ok" : "review";
}

/** Blank import lines (Swift, Kotlin, Java, Python, C# using) so an import isn't a second finding. */
function blankImports(code: string, lang: Language): string {
  if (lang === "javascript" || lang === "go") return code;
  const re = lang === "python" ? /^[ \t]*(?:import|from)[ \t][^\n]*/gm : lang === "csharp" ? /^[ \t]*using[ \t][^\n;(]*;/gm : /^[ \t]*import[ \t][^\n]*/gm;
  return code.replace(re, (s) => s.replace(/[^\n]/g, " "));
}

/** Scan one file's text. Pure; `file` is only used for reporting. */
export function scanSource(source: string, file: string, lang: Language, framework: Framework = "nist"): Finding[] {
  const inString = new Uint8Array(source.length);
  const stripped = stripComments(source, lang, inString);
  const code = blankImports(stripped, lang);
  const lineStarts = [0];
  for (let i = 0; i < source.length; i++) if (source[i] === "\n") lineStarts.push(i + 1);
  const lineOf = (idx: number) => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid] <= idx) lo = mid;
      else hi = mid - 1;
    }
    return lo;
  };

  const findings: Finding[] = [];
  const seen = new Set<string>();
  for (const rule of RULES) {
    if (!rule.langs.includes(lang)) continue;
    // Gates see imports (e.g. "from Crypto.Cipher import AES"), not just code.
    if (rule.fileGate && !rule.fileGate.test(stripped)) continue;
    const re = new RegExp(rule.pattern.source, rule.pattern.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(code))) {
      if (m[0] === "") {
        re.lastIndex++;
        continue;
      }
      // An API call written inside a string or docstring isn't a use.
      if (inString[m.index]) continue;
      const li = lineOf(m.index);
      const lineEnd = source.indexOf("\n", lineStarts[li]);
      const lineText = source.slice(lineStarts[li], lineEnd === -1 ? undefined : lineEnd);
      for (const hit of rule.resolve(m, { raw: source, index: m.index })) {
        // One finding per algorithm per line, even if several rules match it.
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
          curve: hit.curve,
        });
      }
    }
  }
  return findings.sort((a, b) => a.line - b.line || a.column - b.column);
}

/** Walk a file or directory and scan every supported source file. */
export function scanPath(target: string, opts: ScanOptions = {}): ScanResult {
  const framework = opts.framework ?? "nist";
  const maxBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const excludes = [...DEFAULT_EXCLUDES, ...(opts.exclude ?? [])].map((e) => e.replace(/\\/g, "/").replace(/\/+$/, ""));
  const root = path.resolve(target);
  const rootStat = lstatSync(root);
  const base = rootStat.isDirectory() ? root : path.dirname(root);

  const result: ScanResult = { root, filesScanned: 0, filesSkipped: 0, findings: [] };
  const rel = (p: string) => path.relative(base, p).split(path.sep).join("/") || path.basename(p);
  const excluded = (relPath: string, name: string) =>
    excludes.some((e) => e === name || relPath === e || relPath.startsWith(`${e}/`));

  // Opens without following links (where the OS supports O_NOFOLLOW) and
  // checks type and size on the open descriptor, so a file swapped for a link
  // or grown after the directory listing is skipped, not read.
  const visitFile = (abs: string) => {
    const lang = languageOf(abs);
    if (!lang) return;
    let text: string;
    let fd: number | null = null;
    try {
      fd = openSync(abs, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      const st = fstatSync(fd);
      // Where O_NOFOLLOW doesn't exist (Windows), also require that the path is
      // not a link and still names the file that was opened.
      const ls = lstatSync(abs);
      const sameFile = ls.dev === st.dev && ls.ino === st.ino;
      if (!st.isFile() || ls.isSymbolicLink() || !sameFile || st.size > maxBytes) {
        result.filesSkipped++;
        return;
      }
      text = readFileSync(fd, "utf8");
    } catch {
      result.filesSkipped++;
      return;
    } finally {
      if (fd !== null) closeSync(fd);
    }
    if (text.length > maxBytes || text.includes("\u0000")) {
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
    const dir = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      continue; // unreadable directory
    }
    for (const e of entries.reverse()) {
      const abs = path.join(dir, e.name);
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
