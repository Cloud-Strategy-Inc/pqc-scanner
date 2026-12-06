// bulwark-scan GitHub Action. Bundled into dist/action.cjs (npm run
// build) so it runs with no install step. Read-only on the repository:
// it never runs, builds or imports the scanned code.
//
// On a pull request: scans the PR head and its base, and comments on the
// cryptography the PR adds (one comment, updated on each push). On a push to
// the default branch (or always, with upload: always): uploads the scan to
// Bulwark when bulwark-url and bulwark-token are set. Every run writes a job
// summary and outputs.

import { execFileSync } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { scanPath, type Finding, type Framework, type ScanResult } from "./scanner/scan";
import { newFindings } from "./scanner/diff";
import { COMMENT_MARKER, countByStatus, markdownReport } from "./scanner/markdown";

type Level = "vulnerable" | "weak" | "review";
const LEVELS: Level[] = ["vulnerable", "weak", "review"];

function input(name: string, fallback = ""): string {
  const v = process.env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`];
  return v === undefined || v.trim() === "" ? fallback : v.trim();
}

const log = (msg: string) => process.stdout.write(`${msg}\n`);
const warn = (msg: string) => process.stdout.write(`::warning::${msg.replace(/\r?\n/g, " ")}\n`);

function setOutput(name: string, value: string | number) {
  const file = process.env.GITHUB_OUTPUT;
  if (file) appendFileSync(file, `${name}=${String(value).replace(/\r?\n/g, " ")}\n`);
}

function summary(md: string) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (file) appendFileSync(file, md + "\n");
}

function git(cwd: string, args: string[]): string {
  return execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

type Event = {
  pull_request?: { number: number; base: { sha: string }; head: { sha: string; repo?: { full_name?: string } } };
  repository?: { default_branch?: string; full_name?: string };
};

async function gh(token: string, method: string, url: string, body?: unknown) {
  const res = await fetch(url, {
    method,
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "bulwark-scan-action",
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw new Error(`GitHub API ${method} ${new URL(url).pathname} returned ${res.status}`);
  return res.status === 204 ? null : res.json();
}

/** Create or update the single bulwark-scan comment on a PR. Skips creating a clean one. */
async function upsertComment(token: string, api: string, repo: string, pr: number, body: string, clean: boolean) {
  let existing: { id: number } | undefined;
  for (let page = 1; page <= 10 && !existing; page++) {
    const list = (await gh(token, "GET", `${api}/repos/${repo}/issues/${pr}/comments?per_page=100&page=${page}`)) as {
      id: number;
      body?: string;
      user?: { type?: string };
    }[];
    existing = list.find((c) => c.user?.type === "Bot" && (c.body ?? "").startsWith(COMMENT_MARKER));
    if (list.length < 100) break;
  }
  if (existing) {
    await gh(token, "PATCH", `${api}/repos/${repo}/issues/comments/${existing.id}`, { body });
    log("Updated the pull request comment.");
  } else if (!clean) {
    await gh(token, "POST", `${api}/repos/${repo}/issues/${pr}/comments`, { body });
    log("Commented on the pull request.");
  } else {
    log("Nothing new to report; no comment posted.");
  }
}

function checkBulwarkUrl(raw: string): URL {
  const u = new URL(raw);
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
  if (u.protocol !== "https:" && !(local && u.protocol === "http:")) throw new Error("bulwark-url must be https");
  if (u.username || u.password) throw new Error("bulwark-url must not contain credentials");
  return u;
}

async function upload(result: ScanResult, opts: { url: string; token: string; repo: string; ref: string; sha: string; framework: Framework }) {
  const base = checkBulwarkUrl(opts.url);
  const target = new URL("/api/scans/ci", base);
  target.search = new URLSearchParams({ repository: opts.repo, ref: opts.ref, commit: opts.sha, framework: opts.framework }).toString();
  // Send the repository name as root, never the runner's path.
  const payload = { root: opts.repo, filesScanned: result.filesScanned, filesSkipped: result.filesSkipped, findings: result.findings };
  const res = await fetch(target, {
    method: "POST",
    headers: { Authorization: `Bearer ${opts.token}`, "Content-Type": "application/json", "User-Agent": "bulwark-scan-action" },
    body: JSON.stringify(payload),
  });
  const body = (await res.json().catch(() => null)) as { scanRunId?: string; error?: string } | null;
  if (!res.ok) throw new Error(`Bulwark upload returned ${res.status}${body?.error ? `: ${body.error}` : ""}`);
  return body?.scanRunId ?? "";
}

async function run() {
  const workspace = path.resolve(process.env.GITHUB_WORKSPACE ?? process.cwd());
  const rel = input("path", ".");
  const target = path.resolve(workspace, rel);
  if (target !== workspace && !target.startsWith(workspace + path.sep)) throw new Error("path must be inside the repository");
  const framework: Framework = input("framework", "nist") === "cnsa" ? "cnsa" : "nist";
  const exclude = input("exclude").split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
  const failOnRaw = input("fail-on", "none");
  if (failOnRaw !== "none" && !(LEVELS as string[]).includes(failOnRaw)) throw new Error("fail-on must be none, vulnerable, weak or review");
  const failOn = failOnRaw === "none" ? null : (failOnRaw as Level);
  const commentOn = input("comment", "true") !== "false";
  const token = input("github-token");
  const uploadMode = input("upload", "auto");
  const bulwarkUrl = input("bulwark-url");
  const bulwarkToken = input("bulwark-token");

  const eventName = process.env.GITHUB_EVENT_NAME ?? "";
  const repo = process.env.GITHUB_REPOSITORY ?? "";
  const api = process.env.GITHUB_API_URL ?? "https://api.github.com";
  const server = process.env.GITHUB_SERVER_URL ?? "https://github.com";
  const event: Event = process.env.GITHUB_EVENT_PATH ? JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, "utf8")) : {};
  const pr = eventName.startsWith("pull_request") ? event.pull_request : undefined;
  const sha = pr?.head.sha ?? process.env.GITHUB_SHA ?? "";

  log(`Scanning ${path.relative(workspace, target) || "."} (${framework === "cnsa" ? "CNSA 2.0" : "NIST PQC"})`);
  const head = scanPath(target, { framework, exclude });
  const totals = countByStatus(head.findings);
  log(`${head.filesScanned} files: ${totals.vulnerable} quantum-vulnerable, ${totals.weak} weak, ${totals.review} to review, ${totals.ok} OK.`);

  // Pull requests: compare with the base commit.
  let reported: Finding[] = head.findings;
  let baselineNote: string | null = null;
  if (pr) {
    const dir = mkdtempSync(path.join(tmpdir(), "bulwark-base-"));
    try {
      git(workspace, ["fetch", "--no-tags", "--depth=1", "origin", pr.base.sha]);
      git(workspace, ["worktree", "add", "--detach", dir, pr.base.sha]);
      const base = scanPath(path.join(dir, path.relative(workspace, target)), { framework, exclude });
      reported = newFindings(head.findings, base.findings);
      log(`New in this pull request: ${reported.length} finding(s).`);
    } catch (e) {
      baselineNote = "Couldn't scan the base commit, so this lists every finding, not only new ones.";
      warn(`${baselineNote} (${(e as Error).message.split("\n")[0]})`);
    } finally {
      try {
        git(workspace, ["worktree", "remove", "--force", dir]);
      } catch {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  }

  const md = markdownReport(reported, {
    framework,
    isDiff: !!pr && !baselineNote,
    baselineNote,
    totals,
    blobBase: repo && sha ? `${server}/${repo}/blob/${sha}` : null,
  });
  summary(md);
  const counts = countByStatus(reported);
  setOutput("new-findings", pr ? reported.length : 0);
  setOutput("vulnerable", counts.vulnerable);
  setOutput("weak", counts.weak);
  setOutput("review", counts.review);
  setOutput("ok", counts.ok);

  if (pr && commentOn) {
    if (!token) warn("No github-token; skipping the pull request comment.");
    else {
      try {
        await upsertComment(token, api, repo, pr.number, md, counts.vulnerable + counts.weak + counts.review === 0);
      } catch (e) {
        // Fork PRs get a read-only token. Don't fail the scan for it.
        warn(`Couldn't comment on the pull request: ${(e as Error).message}`);
      }
    }
  }

  const defaultRef = event.repository?.default_branch ? `refs/heads/${event.repository.default_branch}` : null;
  const ref = process.env.GITHUB_REF ?? "";
  const wantUpload =
    uploadMode === "always" || (uploadMode === "auto" && eventName === "push" && !!defaultRef && ref === defaultRef);
  if (wantUpload) {
    if (!bulwarkUrl || !bulwarkToken) {
      log("Upload skipped: set bulwark-url and bulwark-token to send scans to Bulwark.");
    } else {
      const id = await upload(head, { url: bulwarkUrl, token: bulwarkToken, repo, ref, sha, framework });
      setOutput("scan-run-id", id);
      log(`Uploaded to Bulwark (scan ${id}).`);
    }
  }

  if (failOn) {
    const hit = LEVELS.slice(0, LEVELS.indexOf(failOn) + 1);
    const bad = reported.filter((f) => (hit as string[]).includes(f.status)).length;
    if (bad > 0) {
      process.stdout.write(`::error::${bad} finding(s) at or above "${failOn}"${pr ? " added by this pull request" : ""}.\n`);
      process.exitCode = 1;
    }
  }
}

run().catch((e: Error) => {
  process.stdout.write(`::error::bulwark-scan: ${e.message.replace(/\r?\n/g, " ")}\n`);
  process.exitCode = 1;
});
