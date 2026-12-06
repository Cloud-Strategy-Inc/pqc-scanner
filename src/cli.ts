#!/usr/bin/env node
// bulwark-scan command line: `bulwark-scan <path>` scans source code,
// `bulwark-scan tls <host>` scans TLS endpoints. Bundled into dist/cli.cjs with
// no runtime dependencies (npm run build in this package).

import { runScan } from "./cli/scan";
import { runTls } from "./cli/tls";
import { SCANNER_VERSION as VERSION } from "./scanner/cbom";


const [first, ...rest] = process.argv.slice(2);
const MIN_NODE = 20;
if (Number(process.versions.node.split(".")[0]) < MIN_NODE) {
  process.stderr.write(`bulwark-scan: needs Node.js ${MIN_NODE} or later (this is ${process.versions.node}).\n`);
  process.exit(2);
}

if (first === "--version" || first === "-v" || first === "version") {
  process.stdout.write(`${VERSION}\n`);
} else if (first === "tls") {
  void runTls(rest, "bulwark-scan tls");
} else if (first === "code") {
  runScan(rest, "bulwark-scan");
} else {
  runScan(first === undefined ? [] : [first, ...rest], "bulwark-scan");
}
