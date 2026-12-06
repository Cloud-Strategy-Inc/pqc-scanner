// Builds the two bundles this package ships, each one file with no runtime
// dependencies: dist/cli.cjs (the bulwark-scan command) and dist/action.cjs
// (the GitHub Action in action.yml). Run with `npm run build`.
import { build } from "esbuild";
import { readFileSync } from "node:fs";
import path from "node:path";

const here = import.meta.dirname;
const outdir = process.argv[2] ? path.resolve(process.argv[2]) : path.join(here, "dist");
const { version } = JSON.parse(readFileSync(path.join(here, "package.json"), "utf8"));

const common = {
  bundle: true,
  platform: "node",
  target: "node20",
  format: "cjs",
  legalComments: "none",
  logLevel: "error",
  absWorkingDir: here,
  define: { __VERSION__: JSON.stringify(version) },
};

await build({ ...common, entryPoints: [path.join(here, "src/cli.ts")], outfile: path.join(outdir, "cli.cjs") });
await build({ ...common, entryPoints: [path.join(here, "src/action.ts")], outfile: path.join(outdir, "action.cjs") });
