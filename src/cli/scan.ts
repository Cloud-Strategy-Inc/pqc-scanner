// bulwark-scan: find quantum-vulnerable cryptography in Swift, Kotlin, Java,
// JS/TS, Go, Python and C# code. Run with `bulwark-scan <path>` (or `npm run scan --` in this repo); see --help.

import { readFileSync, writeFileSync } from "node:fs";
import { baselineFindings, newFindings } from "../scanner/diff";
import { markdownReport, countByStatus } from "../scanner/markdown";
import { toCycloneDx } from "../scanner/cbom";
import { textReport, summarize, termSafe } from "../scanner/report";
import { scanPath, type Framework } from "../scanner/scan";

let CMD = "npm run scan --";

const help = () => `Usage: ${CMD} <path> [options]

Scans Swift, Kotlin, Java, JavaScript/TypeScript, Go, Python and C# source for
cryptography, flags quantum-vulnerable algorithms and suggests post-quantum
replacements. For TLS endpoints and certificates, use ${CMD.startsWith("npm") ? "npm run scan:tls" : "bulwark-scan tls"}.

Options:
  --format text|json|cbom|markdown
                            Output format (default text). cbom is CycloneDX 1.7,
                            ready for Bulwark's inventory import; markdown suits
                            a pull request comment.
  --baseline <file>         An earlier --format json output. Report only the
                            findings that are new since then (matched by file,
                            algorithm and code line, so moved code isn't new).
                            --fail-on then applies to new findings only.
  --out <file>              Write the output to a file instead of stdout.
  --framework nist|cnsa     Target for "OK" vs "needs review" (default nist).
  --exclude <dir-or-path>   Skip a directory name or relative path (repeatable).
  --all                     Also list OK findings in the text report.
  --fail-on <level>         Exit 1 if any finding is at or above the level:
                            vulnerable, weak or review (default: never).
  --name <name>             Project name in the CBOM (default: folder name).
  -h, --help                Show this help.
`;

type Level = "vulnerable" | "weak" | "review";

function fail(msg: string): never {
  process.stderr.write(`bulwark-scan: ${termSafe(msg)}\n\n${help()}`);
  process.exit(2);
}

function parseArgs(argv: string[]) {
  const opts = {
    target: "",
    format: "text" as "text" | "json" | "cbom" | "markdown",
    baseline: "",
    out: "",
    framework: "nist" as Framework,
    exclude: [] as string[],
    all: false,
    failOn: null as Level | null,
    name: "",
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => {
      const v = argv[++i];
      if (v === undefined || v.startsWith("--")) fail(`${a} needs a value`);
      return v;
    };
    switch (a) {
      case "-h":
      case "--help":
        process.stdout.write(help());
        process.exit(0);
      case "--format": {
        const v = val();
        if (v !== "text" && v !== "json" && v !== "cbom" && v !== "markdown") fail(`unknown format "${v}"`);
        opts.format = v;
        break;
      }
      case "--baseline":
        opts.baseline = val();
        break;
      case "--out":
        opts.out = val();
        break;
      case "--framework": {
        const v = val();
        if (v !== "nist" && v !== "cnsa") fail(`unknown framework "${v}"`);
        opts.framework = v;
        break;
      }
      case "--exclude":
        opts.exclude.push(val());
        break;
      case "--all":
        opts.all = true;
        break;
      case "--fail-on": {
        const v = val();
        if (v !== "vulnerable" && v !== "weak" && v !== "review") fail(`unknown level "${v}"`);
        opts.failOn = v;
        break;
      }
      case "--name":
        opts.name = val();
        break;
      default:
        if (a.startsWith("-")) fail(`unknown option ${a}`);
        if (opts.target) fail("give one path to scan");
        opts.target = a;
    }
  }
  if (!opts.target) fail("give a path to scan");
  return opts;
}

/** Runs the code scanner CLI. `cmd` is how the help text names the command. */
export function runScan(argv: string[], cmd = CMD) {
  CMD = cmd;
  const opts = parseArgs(argv);
  let result;
  try {
    result = scanPath(opts.target, { framework: opts.framework, exclude: opts.exclude });
  } catch (e) {
    fail(`cannot read ${opts.target}: ${(e as Error).message}`);
  }

  const totals = countByStatus(result.findings);
  if (opts.baseline) {
    let base;
    try {
      base = baselineFindings(JSON.parse(readFileSync(opts.baseline, "utf8")));
    } catch (e) {
      fail(`cannot read baseline ${opts.baseline}: ${(e as Error).message}`);
    }
    result = { ...result, findings: newFindings(result.findings, base) };
  }

  const output =
    opts.format === "markdown"
      ? markdownReport(result.findings, { framework: opts.framework, isDiff: !!opts.baseline, totals })
      : opts.format === "cbom"
      ? JSON.stringify(toCycloneDx(result, { name: opts.name || undefined }), null, 2) + "\n"
      : opts.format === "json"
        ? JSON.stringify({ ...result, summary: summarize(result) }, null, 2) + "\n"
        : textReport(result, { framework: opts.framework, showOk: opts.all });

  if (opts.out) {
    writeFileSync(opts.out, output);
    const c = summarize(result);
    process.stderr.write(
      `Wrote ${opts.out}: ${c.vulnerable} quantum-vulnerable, ${c.weak} weak, ${c.review} to review, ${c.ok} OK.\n`
    );
  } else {
    process.stdout.write(output);
  }

  if (opts.failOn) {
    const levels: Level[] = ["vulnerable", "weak", "review"];
    const hit = levels.slice(0, levels.indexOf(opts.failOn) + 1);
    if (result.findings.some((f) => (hit as string[]).includes(f.status))) process.exit(1);
  }
}

