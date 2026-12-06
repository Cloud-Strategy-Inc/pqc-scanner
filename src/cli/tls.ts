// bulwark-scan for TLS endpoints: checks protocol versions, key exchange
// (hybrid ML-KEM or classical), cipher suite and certificate chain.
// Run with `bulwark-scan tls <host>` (or `npm run scan:tls --` in this repo); see --help.

import { readFileSync, writeFileSync } from "node:fs";
import { textReport, summarize, termSafe } from "../scanner/report";
import type { Framework } from "../scanner/scan";
import { parseEndpoint, scanEndpoints, type Endpoint } from "../scanner/tls";

let CMD = "npm run scan:tls --";

const help = () => `Usage: ${CMD} <host[:port]>... [options]

Connects to each TLS endpoint (default port 443) and reports the protocol
versions it accepts, whether it accepts hybrid post-quantum key exchange
(X25519MLKEM768), its cipher suite and its certificate chain. It completes
handshakes only and sends no application data. Certificates are read, not
trusted, so self-signed and expired chains are still reported.

Options:
  --file <file>             Read endpoints from a file, one per line (# comments).
  --format text|json        Output format (default text). json uploads to
                            Bulwark's Code scans page like a code scan.
  --out <file>              Write the output to a file instead of stdout.
  --framework nist|cnsa     Target for "OK" vs "needs review" (default nist).
  --timeout <seconds>       Per-handshake timeout (default 8).
  --all                     Also list OK findings in the text report.
  --fail-on <level>         Exit 1 if any finding is at or above the level:
                            vulnerable, weak or review (default: never).
  -h, --help                Show this help.

Hybrid detection needs Node.js with OpenSSL 3.5+ (Node 22.20+ or 24.5+).
`;

type Level = "vulnerable" | "weak" | "review";

function fail(msg: string): never {
  process.stderr.write(`bulwark-scan-tls: ${termSafe(msg)}\n\n${help()}`);
  process.exit(2);
}

function parseArgs(argv: string[]) {
  const opts = {
    targets: [] as string[],
    format: "text" as "text" | "json",
    out: "",
    framework: "nist" as Framework,
    timeoutMs: 8000,
    all: false,
    failOn: null as Level | null,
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
      case "--file": {
        const f = val();
        let text = "";
        try {
          text = readFileSync(f, "utf8");
        } catch (e) {
          fail(`cannot read ${f}: ${(e as Error).message}`);
        }
        for (const line of text.split(/\r?\n/)) {
          const t = line.replace(/#.*$/, "").trim();
          if (t) opts.targets.push(t);
        }
        break;
      }
      case "--format": {
        const v = val();
        if (v !== "text" && v !== "json") fail(`unknown format "${v}"`);
        opts.format = v;
        break;
      }
      case "--out":
        opts.out = val();
        break;
      case "--framework": {
        const v = val();
        if (v !== "nist" && v !== "cnsa") fail(`unknown framework "${v}"`);
        opts.framework = v;
        break;
      }
      case "--timeout": {
        const n = Number(val());
        if (!Number.isFinite(n) || n <= 0 || n > 120) fail("--timeout must be 1 to 120 seconds");
        opts.timeoutMs = n * 1000;
        break;
      }
      case "--all":
        opts.all = true;
        break;
      case "--fail-on": {
        const v = val();
        if (v !== "vulnerable" && v !== "weak" && v !== "review") fail(`unknown level "${v}"`);
        opts.failOn = v;
        break;
      }
      default:
        if (a.startsWith("-")) fail(`unknown option ${a}`);
        opts.targets.push(a);
    }
  }
  if (opts.targets.length === 0) fail("give at least one host");
  if (opts.targets.length > 200) fail("at most 200 endpoints per run");
  return opts;
}

/** Runs the TLS scanner CLI. `cmd` is how the help text names the command. */
export async function runTls(argv: string[], cmd = CMD) {
  CMD = cmd;
  const opts = parseArgs(argv);
  const endpoints: Endpoint[] = [];
  for (const t of opts.targets) {
    try {
      endpoints.push(parseEndpoint(t));
    } catch (e) {
      fail((e as Error).message);
    }
  }
  const result = await scanEndpoints(endpoints, { framework: opts.framework, timeoutMs: opts.timeoutMs });
  for (const e of result.errors) process.stderr.write(termSafe(`bulwark-scan-tls: ${e.endpoint}: ${e.error}`) + "\n");

  const { errors, ...scan } = result;
  const output =
    opts.format === "json"
      ? JSON.stringify({ ...scan, errors, summary: summarize(scan) }, null, 2) + "\n"
      : textReport(scan, { framework: opts.framework, showOk: opts.all });

  if (opts.out) {
    writeFileSync(opts.out, output);
    const c = summarize(scan);
    process.stderr.write(`Wrote ${opts.out}: ${c.vulnerable} quantum-vulnerable, ${c.weak} weak, ${c.review} to review, ${c.ok} OK.\n`);
  } else {
    process.stdout.write(output);
  }

  if (errors.length && scan.findings.length === 0) process.exit(2);
  if (opts.failOn) {
    const levels: Level[] = ["vulnerable", "weak", "review"];
    const hit = levels.slice(0, levels.indexOf(opts.failOn) + 1);
    if (scan.findings.some((f) => (hit as string[]).includes(f.status))) process.exit(1);
  }
}

