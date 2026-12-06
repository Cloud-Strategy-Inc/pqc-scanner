# bulwark-scan

Find quantum-vulnerable cryptography in your source code and TLS endpoints,
and get the post-quantum replacement for each use.

- **Code:** Swift, Kotlin, Java, JavaScript/TypeScript, Go, Python and C#.
- **TLS:** protocol versions, hybrid ML-KEM key exchange, cipher suite and
  certificate chain.
- **Outputs:** a readable report, JSON, Markdown, or a CycloneDX 1.7
  cryptography bill of materials (CBOM).
- **Targets:** NIST PQC (default) or CNSA 2.0.
- **CI:** a GitHub Action that comments on the cryptography a pull request adds.

It is read-only. It never builds, runs or imports the code it scans, doesn't
follow symbolic links, and sends nothing anywhere unless you set up an upload
to [Bulwark](https://auditor.cloudstrategy.ai). It needs Node.js 20 or later
and has no dependencies.

## Scan code

```bash
npx bulwark-scan .                                         # text report
npx bulwark-scan . --format cbom --out app.cdx.json        # CycloneDX 1.7 CBOM
npx bulwark-scan . --framework cnsa --fail-on vulnerable   # exit 1 if anything is vulnerable
```

Or install it: `npm install -g bulwark-scan`, then `bulwark-scan <path>`.

| Option | Meaning |
| --- | --- |
| `--format text\|json\|cbom\|markdown` | Output format (default `text`). |
| `--out <file>` | Write to a file instead of stdout. |
| `--framework nist\|cnsa` | Target for "OK" vs "needs review" (default `nist`). |
| `--exclude <dir-or-path>` | Skip a directory name or relative path (repeatable). |
| `--baseline <file>` | An earlier `--format json` output. Report only what is new since then. Moved code doesn't count as new. |
| `--fail-on vulnerable\|weak\|review` | Exit 1 if any finding is at or above the level. |
| `--all` | Also list OK findings in the text report. |
| `--name <name>` | Project name in the CBOM (default: the folder name). |

To scan a folder that is literally named `tls`, write `./tls`.

### What it finds

- **Swift:** CryptoKit, Security and CommonCrypto.
- **Kotlin/Java:** JCA `getInstance("...")`, Bouncy Castle, Android Keystore
  and Jetpack Security.
- **JavaScript/TypeScript:** Node `crypto`, WebCrypto, JWT `alg`, tweetnacl,
  noble and node-forge.
- **Go:** the standard `crypto/*` packages and `crypto/tls` curve preferences.
- **Python:** pyca/cryptography, hashlib, PyCryptodome and liboqs.
- **C#:** `System.Security.Cryptography`, including .NET 10 `MLKem` and `MLDsa`.

It matches API calls, not words: comments, string literals and
`import`/`using` lines are ignored.

Each finding gets one status:

| Status | Meaning |
| --- | --- |
| `vulnerable` | Public-key cryptography that a quantum computer breaks: RSA, ECDSA, ECDH, X25519, Ed25519, DSA, DH. |
| `weak` | Already broken today: SHA-1, MD5, DES, RC4. |
| `review` | Strength can't be read from the code (for example an AES key size), or it falls short of the chosen framework. |
| `ok` | Meets the framework. |

**Limits:** algorithm names held in variables rather than written as literals
are not seen. Where the key decides the algorithm (Node `createSign`), the
scanner infers it from nearby code and marks the finding medium or low
confidence.

## Scan TLS endpoints

```bash
npx bulwark-scan tls api.example.com example.com:8443
npx bulwark-scan tls --file endpoints.txt --format json --out tls.json
```

For each endpoint (default port 443) it reports the TLS versions accepted
(1.3 OK, 1.2 review, 1.0/1.1 weak), whether the server accepts hybrid ML-KEM
key exchange (X25519MLKEM768), otherwise the classical group it picks, the
negotiated cipher, the leaf certificate's key and each certificate's signature
algorithm. It only completes handshakes and sends no application data.
Certificates are read, not trusted, so self-signed and expired chains are
still reported. Hybrid detection needs Node.js with OpenSSL 3.5 or later
(Node 22.20+ or 24.5+).

Options: `--file`, `--format text|json`, `--out`, `--framework`,
`--timeout <seconds>` (default 8), `--all` and `--fail-on`, as above.

## GitHub Action

```yaml
# .github/workflows/bulwark-scan.yml
name: bulwark-scan
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  pull-requests: write   # for the pull request comment
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: Cloud-Strategy-Inc/pqc-scanner@v1
        with:
          framework: nist        # or cnsa
          fail-on: none          # vulnerable | weak | review to block pull requests
          bulwark-token: ${{ secrets.BULWARK_TOKEN }}   # optional, see below
```

- **Pull requests:** scans the pull request and its base commit, and posts one
  comment listing only the cryptography the pull request **adds**. Later pushes
  update that comment. Nothing is posted while a pull request adds nothing.
- **Pushes to the default branch:** uploads the full scan to Bulwark when
  `bulwark-token` is set.
- **Every run:** writes a job summary and sets outputs. `fail-on` can fail the
  check.

Pull requests from forks get a read-only token, so the comment is skipped with
a warning; the scan and job summary still run. Fork pull requests never see
your secrets, and pull requests never upload in the default `upload: auto`
mode. For a fixed version, pin a commit SHA instead of `@v1`.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Folder to scan, inside the repository. |
| `framework` | `nist` | `nist` (NIST PQC) or `cnsa` (CNSA 2.0). |
| `exclude` | | Extra directories or relative paths to skip (lines or commas). |
| `fail-on` | `none` | `vulnerable`, `weak` or `review`: fail if the pull request adds (on push: the scan has) findings at or above it. |
| `comment` | `true` | Comment on pull requests. |
| `github-token` | `github.token` | Used only for the pull request comment. |
| `upload` | `auto` | `auto` (pushes to the default branch), `always` or `never`. |
| `bulwark-url` | `https://auditor.cloudstrategy.ai` | Bulwark address. Must be https. |
| `bulwark-token` | | A Bulwark "CI scan upload" token, from a secret. Empty means no upload. |

Outputs: `new-findings`, `vulnerable`, `weak`, `review`, `ok` and `scan-run-id`.

## Send results to Bulwark (optional)

[Bulwark](https://auditor.cloudstrategy.ai) turns scans into assessment
evidence, migration plans and reports.

- **By hand:** run `bulwark-scan . --format json --out scan.json` (or
  `bulwark-scan tls ... --format json`) and upload the file on Bulwark's
  **Code scans** page. A CBOM (`--format cbom`) can be imported on the
  **Inventory** page.
- **From CI:** in Bulwark, open **API tokens** and create a token with the
  purpose **CI scan upload** (it can only upload scans; its owner must be an
  Admin or Assessor). Add it to your repository as the Actions secret
  `BULWARK_TOKEN` and pass it as `bulwark-token`, as above.

What an upload contains: each finding's file path, line, algorithm, use,
status, code line (capped at 160 characters) and recommendation, plus the
repository name, branch and commit. Never file contents beyond those single
lines, and never the runner's file system path. Bulwark recomputes every
status itself.

## Exit codes

`0` success, `1` a `--fail-on` threshold was hit, `2` bad arguments or an
unreadable path (for `tls`: every endpoint failed).

## License and contributing

Copyright Cloud Strategy Inc. Licensed under the
[GNU Affero General Public License v3.0 only](LICENSE) (AGPL-3.0-only).

Using the scanner, in CI or anywhere else, puts no obligations on the code it
scans. If you distribute a modified version, or run one as a service that
others use over a network, you must publish your changes under the same
license. We'd much rather have them here: see [CONTRIBUTING.md](CONTRIBUTING.md).
