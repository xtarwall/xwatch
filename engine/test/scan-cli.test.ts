/**
 * `xwatch scan` (engine/src/cli/scan.ts): argument parsing, exit codes, the SARIF and PR-comment files, and that a
 * bad --base never reaches git. In process through runScan (with the MCP tests' fixture candidates for a real
 * Confirmed finding through the engine's gate), plus one spawn of `bin/dh.ts scan` for the dispatch path.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, realpathSync, existsSync, symlinkSync, lstatSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { parseScanArgs, runScan, ScanUsageError } from "../src/cli/scan.ts";
import fixtureCandidates, { FIXTURE_TARGET } from "./mcp-candidates.fixture.ts";
import type { ScopeGrant } from "../src/core/gate.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..");
const DH = join(ROOT, "bin", "dh.ts");

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-scan-cli-")));
after(() => rmSync(tmp, { recursive: true, force: true }));

function g(cwd: string, ...args: string[]) {
  return execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...args], { encoding: "utf8" });
}

/** main: one commit; feature: a commit touching src/api/orders/ (what the fixture's orders-idor candidate watches). */
function makeRepo(name: string): string {
  const r = join(tmp, name);
  mkdirSync(join(r, "src", "api", "orders"), { recursive: true });
  writeFileSync(join(r, "src", "api", "orders", "get.ts"), "export const get = 1;\n");
  writeFileSync(join(r, "README.md"), "fixture\n");
  g(r, "init", "-q", "-b", "main");
  g(r, "add", ".");
  g(r, "commit", "-q", "-m", "init");
  g(r, "checkout", "-q", "-b", "feature");
  writeFileSync(join(r, "src", "api", "orders", "get.ts"), "export const get = 2;\n");
  g(r, "commit", "-qam", "orders change");
  return r;
}
const repo = makeRepo("repo");

function io() {
  const out: string[] = [], err: string[] = [];
  return { io: { stdout: (s: string) => { out.push(s); }, stderr: (s: string) => { err.push(s); }, cwd: repo }, out, err };
}

const activeGrant: ScopeGrant[] = [{ orgId: "local", target: FIXTURE_TARGET, tier: "active", expiresAt: Date.now() + 3_600_000 }];
const activeEnv = { DH_TARGET: FIXTURE_TARGET, DH_MCP_ACTIVE_CONSENT: FIXTURE_TARGET };

test("parseScanArgs: defaults, both flag forms, and refusals", () => {
  const d = parseScanArgs([], "/w");
  assert.deepEqual(d, { repo: "/w", base: undefined, sarif: undefined, comment: undefined, json: false, failOn: "confirmed", active: false });
  const a = parseScanArgs(["--repo", "r", "--base=origin/main", "--sarif", "/o/x.sarif", "--comment=c.md", "--json", "--fail-on", "never"], "/w");
  assert.equal(a.repo, "/w/r");
  assert.equal(a.base, "origin/main");
  assert.equal(a.sarif, "/o/x.sarif");
  assert.equal(a.comment, "/w/c.md");
  assert.equal(a.json, true);
  assert.equal(a.failOn, "never");
  for (const bad of [
    ["--fail-on", "always"], ["--bogus"], ["--repo"], ["--repo", "--json"], ["--json=1"], ["--json", "--json"],
    ["--base", "--upload-pack=evil"], ["--base", "a..b"], ["--base", "x;rm -rf /"], ["--base", "$(id)"], ["--base", "-x"], ["--base", "HEAD@{1}"],
  ]) {
    assert.throws(() => parseScanArgs(bad, "/w"), ScanUsageError, bad.join(" "));
  }
});

test("bad --base is refused before any git call: exit 2, nothing written", async () => {
  const sarif = join(tmp, "bad.sarif");
  const t = io();
  const code = await runScan(["--base", "main;touch pwned", "--sarif", sarif], {}, t.io);
  assert.equal(code, 2);
  assert.match(t.err.join(""), /--base must be a branch, tag or commit/);
  assert.equal(existsSync(sarif), false);
  assert.equal(existsSync(join(repo, "pwned")), false);
});

test("a well-formed --base that is not a commit: exit 2 with the fetch-depth hint", async () => {
  const t = io();
  assert.equal(await runScan(["--base", "no-such-branch"], {}, t.io), 2);
  assert.match(t.err.join(""), /bad_ref/);
  assert.match(t.err.join(""), /fetch-depth: 0/);
});

test("static scan (no candidates): exit 0, SARIF with no results, comment says nothing was assessed", async () => {
  const sarif = join(tmp, "static.sarif"), comment = join(tmp, "static.md");
  const t = io();
  const code = await runScan(["--base", "main", "--sarif", sarif, "--comment", comment, "--json"], {}, t.io);
  assert.equal(code, 0, t.err.join(""));
  const s = JSON.parse(readFileSync(sarif, "utf8"));
  assert.equal(s.version, "2.1.0");
  assert.deepEqual(s.runs[0].results, []);
  const md = readFileSync(comment, "utf8");
  assert.ok(md.startsWith("<!-- xtarwall:scan -->"));
  assert.doesNotMatch(md, /No exploit, no alert/, "a static run claims no pass");
  assert.match(md, /nothing was assessed/);
  const j = JSON.parse(t.out.join(""));
  assert.equal(j.mode, "static");
  assert.equal(j.changed.count, 1);
  assert.equal(j.exitCode, 0);
});

test("passive by default: candidates + an active grant but no --active → nothing executed, exit 0", async () => {
  const t = io();
  const code = await runScan(["--base", "main", "--json"], activeEnv, t.io, { candidates: fixtureCandidates, grants: activeGrant });
  assert.equal(code, 0);
  const j = JSON.parse(t.out.join(""));
  assert.equal(j.mode, "passive");
  assert.equal(j.counts.confirmed, 0);
});

test("--active without the user's per-target consent stays passive", async () => {
  const t = io();
  const code = await runScan(["--base", "main", "--active", "--json"], { DH_TARGET: FIXTURE_TARGET }, t.io, { candidates: fixtureCandidates, grants: activeGrant });
  assert.equal(code, 0);
  const j = JSON.parse(t.out.join(""));
  assert.equal(j.mode, "passive");
  assert.match(j.notes.join(" "), /active test refused/);
});

test("a Confirmed finding: exit 1 (fail-on confirmed), SARIF carries it, the comment redacts the proof", async () => {
  const sarif = join(tmp, "confirmed.sarif"), comment = join(tmp, "confirmed.md");
  const t = io();
  const code = await runScan(["--base", "main", "--active", "--sarif", sarif, "--comment", comment, "--json"], activeEnv, t.io, { candidates: fixtureCandidates, grants: activeGrant });
  assert.equal(code, 1, t.err.join(""));
  const s = JSON.parse(readFileSync(sarif, "utf8"));
  assert.equal(s.runs[0].results.length, 1);
  assert.equal(s.runs[0].results[0].ruleId, "CWE-639/IDOR");
  const md = readFileSync(comment, "utf8");
  assert.match(md, /1 confirmed/);
  assert.doesNotMatch(md, /SECRET-POC-MARKER/, "the PoC never goes into the public comment");
  assert.doesNotMatch(md, /fixture-copy\.local/, "nor the ephemeral target");
  const stdout = t.out.join("");
  assert.doesNotMatch(stdout, /SECRET-POC-MARKER|EVIDENCE-MARKER/, "--json prints the redacted MCP view only");
  assert.equal(JSON.parse(stdout).exitCode, 1);
});

test("--fail-on never: a Confirmed finding still exits 0", async () => {
  const t = io();
  const code = await runScan(["--base", "main", "--active", "--fail-on", "never"], activeEnv, t.io, { candidates: fixtureCandidates, grants: activeGrant });
  assert.equal(code, 0);
  assert.match(t.out.join(""), /confirmed 1/);
});

test("never writes through a symlink planted at the output path: it is replaced, its target untouched", async () => {
  const target = join(tmp, "victim.txt");
  writeFileSync(target, "keep\n");
  const link = join(tmp, "link.sarif");
  symlinkSync(target, link);
  const t = io();
  assert.equal(await runScan(["--base", "main", "--sarif", link], {}, t.io), 0);
  assert.equal(readFileSync(target, "utf8"), "keep\n");
  assert.equal(lstatSync(link).isSymbolicLink(), false);
  assert.match(readFileSync(link, "utf8"), /"version": ?"2\.1\.0"/);
});

test("refuses output files inside the scanned repo", async () => {
  const t = io();
  assert.equal(await runScan(["--base", "main", "--sarif", join(repo, "out.sarif")], {}, t.io), 2);
  assert.match(t.err.join(""), /bad_output|outside the scanned repo/);
  assert.equal(existsSync(join(repo, "out.sarif")), false);
});

test("refuses DH_CANDIDATES, DH_GRANTS, DH_KEY_DIR and DH_MCP_LEDGER_DIR inside the scanned repo, existing or not", async () => {
  const mod = join(repo, "cands.mjs");
  writeFileSync(mod, "throw new Error('must never be imported');\n");
  const grants = join(repo, "grants.json");
  writeFileSync(grants, "[]\n");
  for (const env of [{ DH_CANDIDATES: mod, DH_TARGET: "t" }, { DH_GRANTS: grants }, { DH_KEY_DIR: join(repo, "keys") }, { DH_MCP_LEDGER_DIR: join(repo, "not-yet", "ledger") }]) {
    const t = io();
    assert.equal(await runScan(["--base", "main"], env, t.io), 2);
    assert.match(t.err.join(""), /inside the scanned repo/);
  }
  rmSync(mod); rmSync(grants);
});

test("a --repo subfolder still guards the whole work tree", async () => {
  const sub = join(repo, "sub");
  mkdirSync(sub, { recursive: true });
  const t = io();
  assert.equal(await runScan(["--repo", sub, "--base", "main", "--sarif", join(repo, "elsewhere.sarif")], {}, t.io), 2);
  assert.equal(existsSync(join(repo, "elsewhere.sarif")), false);
});

test("--base auto: the last commit when it exists", async () => {
  const t = io();
  assert.equal(await runScan(["--base", "auto", "--json"], {}, t.io), 0);
  assert.match(t.err.join(""), /--base auto = HEAD~1/);
});

test("not a git repo: exit 2", async () => {
  const plain = join(tmp, "plain");
  mkdirSync(plain);
  const t = io();
  assert.equal(await runScan(["--repo", plain], {}, t.io), 2);
  assert.match(t.err.join(""), /not_a_repo/);
});

test("bin/dh.ts scan: dispatch, exit codes and files over a real process", () => {
  const sarif = join(tmp, "spawn.sarif"), comment = join(tmp, "spawn.md");
  const env = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: process.env.HOME ?? tmp };
  const ok = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", DH, "scan", "--repo", repo, "--base", "main", "--sarif", sarif, "--comment", comment, "--json"], { cwd: ROOT, env, encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).mode, "static", "stdout is pure JSON");
  assert.ok(existsSync(sarif) && existsSync(comment));
  const bad = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", DH, "scan", "--repo", repo, "--fail-on", "sometimes"], { cwd: ROOT, env, encoding: "utf8" });
  assert.equal(bad.status, 2);
  assert.equal(bad.stdout, "");
});
