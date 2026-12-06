// The publishable bulwark-scan package: its source stays self-contained (so it
// can live in its own public repository), the CLI bundle works on its own, and
// the npm tarball and action.yml hold only what they should.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const PKG = path.resolve(import.meta.dirname, "..");
const SRC = path.join(PKG, "src");
const CLI = path.join(PKG, "dist/cli.cjs");
const pkg = JSON.parse(readFileSync(path.join(PKG, "package.json"), "utf8"));

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = path.join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

test("source imports only node builtins and files inside the package", () => {
  for (const file of walk(SRC).filter((f) => f.endsWith(".ts"))) {
    const text = readFileSync(file, "utf8");
    for (const m of text.matchAll(/(?:from|import)\s+"([^"]+)"/g)) {
      const spec = m[1];
      if (spec.startsWith("node:")) continue;
      assert.ok(spec.startsWith("."), `${path.relative(PKG, file)} imports "${spec}" (only node: builtins allowed)`);
      const target = path.resolve(path.dirname(file), spec);
      assert.ok(target.startsWith(SRC + path.sep), `${path.relative(PKG, file)} imports "${spec}" from outside src/`);
    }
  }
});

function fixture(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "bulwark-pkg-"));
  writeFileSync(path.join(dir, "a.js"), `const crypto = require("crypto");\nconst k = crypto.generateKeyPairSync("x25519");\nconst h = crypto.createHash("sha256");\n`);
  writeFileSync(path.join(dir, "b.py"), `from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n`);
  return dir;
}

const run = (args: string[]) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });

test("CLI bundle: version, code scan, formats and exit codes", () => {
  assert.equal(run(["--version"]).stdout.trim(), pkg.version);
  const dir = fixture();
  try {
    const text = run([dir]);
    assert.equal(text.status, 0, text.stderr);
    assert.match(text.stdout, /QUANTUM-VULNERABLE/);
    assert.match(text.stdout, /X25519/);
    assert.match(text.stdout, /RSA/);

    const json = JSON.parse(run(["code", dir, "--format", "json"]).stdout);
    assert.equal(json.summary.vulnerable, 2);
    assert.ok(!JSON.stringify(json).includes(tmpdir() + path.sep + "x"), "no stray paths");

    const cbom = JSON.parse(run([dir, "--format", "cbom", "--name", "demo"]).stdout);
    assert.equal(cbom.bomFormat, "CycloneDX");
    assert.equal(cbom.metadata.tools.components[0].version, pkg.version);

    assert.equal(run([dir, "--fail-on", "vulnerable"]).status, 1);
    const bad = run([dir, "--format", "xml"]);
    assert.equal(bad.status, 2);
    assert.match(bad.stderr, /Usage: bulwark-scan <path>/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI bundle: text output escapes terminal control characters from scanned code", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "bulwark-pkg-"));
  try {
    writeFileSync(path.join(dir, "evil.js"), `const crypto = require("crypto");\nconst k = crypto.generateKeyPairSync("x25519"); // \u001b]0;pwned\u0007\u001b[2J\r\n`);
    const out = run([dir]);
    assert.equal(out.status, 0, out.stderr);
    assert.match(out.stdout, /X25519/);
    assert.doesNotMatch(out.stdout, /[\u001b\u0007\r]/);
    assert.match(out.stdout, /\\x1b\]0;pwned\\x07/);
    const bad = run([path.join(dir, "missing\u001b[31m")]);
    assert.equal(bad.status, 2);
    assert.doesNotMatch(bad.stderr, /\u001b/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI bundle: tls subcommand help and argument errors", () => {
  const help = run(["tls", "--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: bulwark-scan tls <host\[:port\]>/);
  assert.equal(run(["tls"]).status, 2);
});

test("the npm package ships only the CLI bundle and docs", () => {
  const out = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: PKG, encoding: "utf8" });
  const files = (JSON.parse(out)[0].files as { path: string }[]).map((f) => f.path).sort();
  const allowed = new Set(["package.json", "README.md", "LICENSE", "dist/cli.cjs"]);
  for (const f of files) assert.ok(allowed.has(f), `unexpected file in the npm package: ${f}`);
  assert.ok(files.includes("dist/cli.cjs"));
  assert.ok(files.includes("LICENSE"));
  assert.equal(pkg.license, "AGPL-3.0-only");
  assert.deepEqual(pkg.dependencies ?? {}, {}, "the package has no runtime dependencies");
});

test("action.yml declares exactly the inputs the action reads", () => {
  const yml = readFileSync(path.join(PKG, "action.yml"), "utf8");
  const declared = [...yml.slice(yml.indexOf("inputs:"), yml.indexOf("outputs:")).matchAll(/^  ([a-z-]+):$/gm)].map((m) => m[1]).sort();
  const read = [...new Set([...readFileSync(path.join(SRC, "action.ts"), "utf8").matchAll(/input\("([a-z-]+)"/g)].map((m) => m[1]))].sort();
  assert.deepEqual(declared, read);
  assert.match(yml, /main: dist\/action\.cjs/);
  statSync(path.join(PKG, "dist/action.cjs"));
});
