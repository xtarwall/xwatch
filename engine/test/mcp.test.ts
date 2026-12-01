/**
 * P2-04: XWatch MCP front door, driven over real stdio with the official SDK
 * client (the server is `dh mcp` in a child process, exactly as a coding agent runs it).
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync, readdirSync, statSync, readFileSync, realpathSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..");
const DH = join(ROOT, "bin", "dh.ts");
const FIXTURE = join(HERE, "mcp-candidates.fixture.ts");
const FAKE_KEY = "sk-test-NOT-A-REAL-KEY-7f3a9c";

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xtarwall-mcp-")));
after(() => rmSync(tmp, { recursive: true, force: true }));

function g(cwd: string, ...args: string[]) {
  return execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...args], { encoding: "utf8" });
}

/** A fixture repo: one commit on main, then a feature branch with a modified file + an untracked one. */
function makeRepo(name: string): string {
  const r = join(tmp, name);
  mkdirSync(join(r, "src", "api", "orders"), { recursive: true });
  mkdirSync(join(r, "src", "billing"), { recursive: true });
  writeFileSync(join(r, "src", "api", "orders", "get.ts"), "export const get = 1;\n");
  writeFileSync(join(r, "src", "billing", "pay.ts"), "export const pay = 1;\n");
  writeFileSync(join(r, "README.md"), "fixture\n");
  g(r, "init", "-q", "-b", "main");
  g(r, "add", ".");
  g(r, "commit", "-q", "-m", "init");
  g(r, "checkout", "-q", "-b", "feature");
  writeFileSync(join(r, "README.md"), "fixture changed\n");
  g(r, "commit", "-qam", "readme");
  writeFileSync(join(r, "src", "api", "orders", "get.ts"), "export const get = 2;\n");
  writeFileSync(join(r, "src", "api", "orders", "new.ts"), "export const n = 1;\n");
  return r;
}

const repo = makeRepo("repo");
const outside = join(tmp, "outside");
mkdirSync(outside);
writeFileSync(join(outside, "secret.txt"), "x\n");
symlinkSync(outside, join(repo, "escape-link"));
const grantsFile = join(tmp, "grants.json");
writeFileSync(grantsFile, JSON.stringify([{ orgId: "local", target: "fixture.local", tier: "active", expiresAt: Date.now() + 3_600_000 }]));

const transcript: string[] = [];

async function connect(env: Record<string, string>) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ["--experimental-strip-types", "--no-warnings", DH, "mcp"],
    env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: process.env.HOME ?? tmp, ...env },
    cwd: ROOT,
    stderr: "pipe",
  });
  const client = new Client({ name: "mcp-test", version: "0.0.0" });
  await client.connect(transport);
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const r = await client.callTool({ name, arguments: args });
    const text = (r.content as { type: string; text: string }[]).map((c) => c.text).join("");
    transcript.push(text);
    return { isError: r.isError === true, body: JSON.parse(text) };
  };
  return { client, call, close: () => client.close() };
}

test("lists exactly the six xtarwall_ tools, all read-only, and the xwatch prompt", async () => {
  const s = await connect({});
  try {
    const { tools } = await s.client.listTools();
    assert.deepEqual(tools.map((t) => t.name).sort(), ["xtarwall_add_xdefend", "xtarwall_check_app", "xtarwall_explain_finding", "xtarwall_get_findings", "xtarwall_scan_changes", "xtarwall_status"]);
    for (const t of tools) assert.equal(t.annotations?.readOnlyHint, true);
    const { prompts } = await s.client.listPrompts();
    assert.deepEqual(prompts.map((p) => p.name), ["xwatch"]);
    const info = s.client.getServerVersion();
    assert.equal(info?.name, "xwatch");
  } finally { await s.close(); }
});

test("static mode (no key, no candidates): change summary + sealed, verified ledger; says it is mock", async () => {
  const s = await connect({});
  try {
    const st = await s.call("xtarwall_status");
    assert.equal(st.body.model.mode, "mock");
    assert.equal(st.body.model.keyPresent, false);
    assert.match(st.body.model.note, /no model key/);
    assert.match(st.body.budget, /none/);
    const r = await s.call("xtarwall_scan_changes", { repoPath: repo });
    assert.equal(r.isError, false);
    assert.equal(r.body.mode, "static");
    assert.equal(r.body.against, "HEAD");
    assert.deepEqual(r.body.changed.files, ["src/api/orders/get.ts", "src/api/orders/new.ts"]);
    assert.equal(r.body.findings.length, 0);
    assert.equal(r.body.ledger.valid, true);
    assert.equal(r.body.ledger.events, 2);
    assert.ok(r.body.notes.some((n: string) => /no candidates configured/.test(n)));
    assert.ok(r.body.notes.some((n: string) => /no key, offline mock/.test(n)));
    // baseRef: merge-base with main also brings in the committed README change
    const b = await s.call("xtarwall_scan_changes", { repoPath: repo, baseRef: "main" });
    assert.deepEqual(b.body.changed.files, ["README.md", "src/api/orders/get.ts", "src/api/orders/new.ts"]);
    assert.equal(b.body.ledger.events, 4, "the org chain grows across scans and stays valid");
    assert.equal(b.body.ledger.valid, true);
    const bad = await s.call("xtarwall_scan_changes", { repoPath: repo, baseRef: "--output=/tmp/x" });
    assert.equal(bad.isError, true);
    assert.equal(bad.body.error, "bad_ref");
  } finally { await s.close(); }
});

test("passive by default: candidates + an active grant, but no user consent → Suspected, no PoC executed", async () => {
  const s = await connect({ DH_CANDIDATES: FIXTURE, DH_GRANTS: grantsFile, DH_TARGET: "fixture.local" });
  try {
    const r = await s.call("xtarwall_scan_changes", { repoPath: repo, active: true });
    assert.equal(r.body.mode, "passive");
    assert.ok(r.body.notes.some((n: string) => /active test refused/.test(n)));
    assert.equal(r.body.affectedCandidates, 1, "only the candidate whose watched path changed");
    assert.equal(r.body.findings[0].state, "suspected");
    assert.match(r.body.findings[0].note, /active scope grant/);
    assert.equal(r.body.counts.confirmed, 0);
    assert.equal(r.body.ledger.valid, true);
  } finally { await s.close(); }
});

test("active only with the user's per-target consent: Confirmed through the real gate; findings redacted; explain", async () => {
  const s = await connect({ DH_CANDIDATES: FIXTURE, DH_GRANTS: grantsFile, DH_TARGET: "fixture.local", DH_MCP_ACTIVE_CONSENT: "fixture.local" });
  try {
    const st = await s.call("xtarwall_status");
    assert.match(st.body.activeTests, /allowed/);
    assert.match(st.body.target, /^sha256:/);
    const quiet = await s.call("xtarwall_scan_changes", { repoPath: repo });
    assert.equal(quiet.body.mode, "passive", "consent alone is not a request: no active:true → passive");
    const r = await s.call("xtarwall_scan_changes", { repoPath: repo, active: true });
    assert.equal(r.body.mode, "active");
    assert.equal(r.body.counts.confirmed, 1);
    const f = await s.call("xtarwall_get_findings");
    assert.equal(f.body.runId, r.body.runId);
    assert.equal(f.body.findings[0].state, "confirmed");
    assert.match(f.body.findings[0].proof, /^sha256:[0-9a-f]{16}$/);
    const x = await s.call("xtarwall_explain_finding", { id: "f1" });
    assert.equal(x.body.cwe, "CWE-639");
    assert.match(x.body.meaning, /^Confirmed/);
    assert.match(x.body.next, /owner === caller/);
    const missing = await s.call("xtarwall_explain_finding", { id: "f9" });
    assert.equal(missing.body.error, "not_found");
    const all = JSON.stringify([r.body, f.body, x.body]);
    for (const leak of ["SECRET-POC-MARKER", "EVIDENCE-MARKER", "fixture-copy", "fixture.local", grantsFile]) assert.ok(!all.includes(leak), `leaked ${leak}`);
  } finally { await s.close(); }
});

test("paths outside the repo root are refused (.., absolute, symlink, remote URL, relative, allowlist)", async () => {
  const s = await connect({ DH_MCP_ALLOWED_ROOTS: tmp });
  try {
    const cases: [Record<string, unknown>, string][] = [
      [{ repoPath: repo, paths: ["../outside"] }, "path_escape"],
      [{ repoPath: repo, paths: ["/etc"] }, "path_escape"],
      [{ repoPath: repo, paths: ["escape-link"] }, "path_escape"],
      [{ repoPath: repo, paths: ["escape-link/secret.txt"] }, "path_escape"],
      [{ repoPath: "https://github.com/someone/app" }, "remote_target"],
      [{ repoPath: "git@github.com:someone/app.git" }, "remote_target"],
      [{ repoPath: "repo" }, "bad_path"],
      [{ repoPath: outside }, "not_a_repo"],
      [{ repoPath: "/usr" }, "outside_allowed_roots"],
      [{ repoPath: repo, target: "x" }, "bad_arg"],
    ];
    for (const [args, code] of cases) {
      const r = await s.call("xtarwall_scan_changes", args);
      assert.equal(r.isError, true, JSON.stringify(args));
      assert.equal(r.body.error, code, JSON.stringify(args));
    }
    const ok = await s.call("xtarwall_scan_changes", { repoPath: repo, paths: ["src/api/orders/new.ts"] });
    assert.deepEqual(ok.body.changed.files, ["src/api/orders/new.ts"]);
  } finally { await s.close(); }
});

test("a key in the env: status says present (boolean + names) and its value never appears in any output", async () => {
  const ledgerDir = join(tmp, "ledger");
  const s = await connect({ ANTHROPIC_API_KEY: FAKE_KEY, DH_MCP_LEDGER_DIR: ledgerDir });
  try {
    const st = await s.call("xtarwall_status");
    assert.equal(st.body.model.keyPresent, true);
    assert.deepEqual(st.body.model.keyVars, ["ANTHROPIC_API_KEY"]);
    // F8: a key names the Anthropic tiers (default models); no budget is set, so the real adapters stay off (mock).
    assert.equal(st.body.model.mode, "mock");
    assert.ok(st.body.warnings.some((w: string) => /DH_RUN_BUDGET_CENTS is not/.test(w)));
    assert.deepEqual(st.body.model.tiers.map((t: { adapter: string; keyFrom: string }) => [t.adapter, t.keyFrom]),
      [["anthropic:claude-haiku-5-5", "ANTHROPIC_API_KEY"], ["anthropic:claude-opus-5-5", "ANTHROPIC_API_KEY"]]);
    assert.ok(!JSON.stringify(st.body).includes(FAKE_KEY));
    const r = await s.call("xtarwall_scan_changes", { repoPath: repo });
    assert.equal(r.body.ledger.file, "written");
    const files = readdirSync(ledgerDir);
    assert.equal(files.length, 1);
    assert.equal(statSync(join(ledgerDir, files[0])).mode & 0o777, 0o600);
    const rec = JSON.parse(readFileSync(join(ledgerDir, files[0]), "utf8"));
    assert.match(rec.publicKeyPem, /BEGIN PUBLIC KEY/);
    assert.ok(!readFileSync(join(ledgerDir, files[0]), "utf8").includes(FAKE_KEY));
    await s.call("xtarwall_get_findings");
  } finally { await s.close(); }
  assert.ok(transcript.length > 10);
  assert.ok(!transcript.join("\n").includes(FAKE_KEY), "the key value leaked into a tool result");
});

test("a bad run budget stops the server at start (like dh)", () => {
  const r = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", DH, "mcp"], {
    env: { PATH: process.env.PATH ?? "", DH_RUN_BUDGET_CENTS: "1e3" }, input: "", encoding: "utf8", timeout: 20_000,
  });
  assert.equal(r.status, 2, "dh refuses to start on a bad budget");
  assert.match(r.stderr, /DH_RUN_BUDGET_CENTS/);
  assert.equal(r.stdout, "", "nothing on stdout (the JSON-RPC channel)");
});

test("a repo whose own git config defines a filter is refused before git can run it (marker never created)", async () => {
  const evil = makeRepo("evil");
  const marker = join(tmp, "FILTER-RAN-MARKER");
  writeFileSync(join(evil, ".gitattributes"), "* filter=evil diff=evil\n");
  g(evil, "config", "filter.evil.clean", `sh -c 'touch ${marker}; cat'`);
  g(evil, "config", "filter.evil.smudge", `sh -c 'touch ${marker}; cat'`);
  g(evil, "config", "diff.evil.textconv", `sh -c 'touch ${marker}; cat'`);
  const s = await connect({});
  try {
    const r = await s.call("xtarwall_scan_changes", { repoPath: evil });
    assert.equal(r.isError, true);
    assert.equal(r.body.error, "repo_config_refused");
    // an include of other config is refused the same way
    const inc = makeRepo("evil-include");
    g(inc, "config", "include.path", join(tmp, "other.gitconfig"));
    const r2 = await s.call("xtarwall_scan_changes", { repoPath: inc });
    assert.equal(r2.body.error, "repo_config_refused");
  } finally { await s.close(); }
  assert.ok(!existsSync(marker), "a repo-configured filter ran");
});

test("repo .gitattributes alone (no config) selects no driver: the scan runs and nothing executes", async () => {
  const r0 = makeRepo("attrs-only");
  writeFileSync(join(r0, ".gitattributes"), "* filter=evil\n");
  const s = await connect({});
  try {
    const r = await s.call("xtarwall_scan_changes", { repoPath: r0 });
    assert.equal(r.isError, false);
    assert.ok(r.body.changed.files.includes(".gitattributes"));
  } finally { await s.close(); }
});

test("engine exception text never reaches the agent: fixed reason + code", async () => {
  const b = makeRepo("boom-repo");
  mkdirSync(join(b, "src", "boom"), { recursive: true });
  writeFileSync(join(b, "src", "boom", "x.ts"), "x\n");
  const s = await connect({ DH_CANDIDATES: FIXTURE, DH_GRANTS: grantsFile, DH_TARGET: "fixture.local", DH_MCP_ACTIVE_CONSENT: "fixture.local" });
  try {
    const r = await s.call("xtarwall_scan_changes", { repoPath: b, active: true });
    const f = r.body.findings.find((x: { candidate: string }) => x.candidate === "boom");
    assert.equal(f.state, "not_assessed");
    assert.equal(f.code, "assessment_failed");
    assert.equal(f.note, "assessment failed (details in the server log)");
    const all = JSON.stringify(r.body) + JSON.stringify((await s.call("xtarwall_get_findings")).body);
    assert.ok(!all.includes("BOOM-INTERNAL-DETAIL") && !all.includes("/Users/someone"));
    const extra = await s.call("xtarwall_status", { leak: 1 });
    assert.equal(extra.body.error, "bad_arg");
  } finally { await s.close(); }
});
