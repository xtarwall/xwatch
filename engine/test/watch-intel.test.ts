/**
 * N3 / P3-03 on local Watch: the app-intelligence hook is ON by default (in-memory profile per server). It only
 * reorders (history first), never changes which candidates run, never skips one, and a confirmed finding is
 * re-proven on every scan.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadWatchConfig, XtarwallWatch } from "../src/mcp/watch.ts";
import { MemoryIntelStore } from "../src/store/intel-memory.ts";
import type { EngineCandidate } from "../src/github/engine-scanner.ts";

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xtarwall-intel-")));
after(() => rmSync(tmp, { recursive: true, force: true }));
const g = (cwd: string, ...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...a], { encoding: "utf8" });

const repo = join(tmp, "repo");
mkdirSync(join(repo, "src", "api", "orders"), { recursive: true });
mkdirSync(join(repo, "src", "billing"), { recursive: true });
writeFileSync(join(repo, "src", "api", "orders", "get.ts"), "export const get = 1;\n");
writeFileSync(join(repo, "src", "billing", "pay.ts"), "export const pay = 1;\n");
g(repo, "init", "-q", "-b", "main"); g(repo, "add", "."); g(repo, "commit", "-q", "-m", "init");
g(repo, "checkout", "-q", "-b", "feature");
writeFileSync(join(repo, "src", "api", "orders", "get.ts"), "export const get = 2;\n");
writeFileSync(join(repo, "src", "billing", "pay.ts"), "export const pay = 2;\n");
g(repo, "commit", "-qam", "change both");

const TARGET = "fixture.local";
const runs = { billing: 0, orders: 0 };
const spinUp = async () => ({ target: "fixture-copy.local#ephemeral", authorizedFor: TARGET, teardown: async () => {} });
// input order: the clean one FIRST, the confirming one second
const candidates: EngineCandidate[] = [
  { id: "billing-ok", watches: ["src/billing/"], plan: { class: "CWE-284", hypothesis: "billing check", poc: "noop", capability: "execute_poc" },
    provisioner: { spinUp }, runner: { run: async () => { runs.billing++; return { executed: true, succeeded: false, evidence: {} }; } } },
  { id: "orders-idor", watches: ["src/api/orders/"], plan: { class: "CWE-639/IDOR", hypothesis: "order lookup not owner-scoped", poc: "GET /api/orders/2", capability: "execute_poc" },
    provisioner: { spinUp }, runner: { run: async () => { runs.orders++; return { executed: true, succeeded: true, evidence: { status: 200 } }; } } },
];

async function watch(intel?: false) {
  const cfg = await loadWatchConfig(
    { DH_TARGET: TARGET, DH_MCP_ACTIVE_CONSENT: TARGET, DH_MCP_ALLOWED_ROOTS: tmp },
    { candidates, grants: [{ orgId: "local", target: TARGET, tier: "active", expiresAt: Date.now() + 3_600_000 }] },
  );
  return new XtarwallWatch(cfg, intel === false ? { port: false } : {});
}

test("Watch uses the intel hook by default: a confirmed finding goes first next scan and is re-proven", async () => {
  const w = await watch();
  runs.billing = 0; runs.orders = 0;
  const first = await w.scan({ repoPath: repo, baseRef: "main", active: true });
  assert.deepEqual(w.lastAssessedOrder, ["billing-ok", "orders-idor"], "no history yet: input order");
  assert.deepEqual(first.findings.map((f) => f.state).sort(), ["confirmed", "no_issue"]);
  const second = await w.scan({ repoPath: repo, baseRef: "main", active: true });
  assert.deepEqual(w.lastAssessedOrder, ["orders-idor", "billing-ok"], "history first: the confirmed area is re-proven first");
  assert.equal(runs.orders, 2, "the confirmed finding was re-proven (PoC executed again), never skipped");
  assert.equal(runs.billing, 2, "the hook skipped nothing");
  assert.equal(second.findings.length, 2);
  assert.equal(second.findings[0].state, "confirmed");
});

test("intel off (port: false) is the old path: input order every time, same candidates run", async () => {
  const w = await watch(false);
  runs.billing = 0; runs.orders = 0;
  await w.scan({ repoPath: repo, baseRef: "main", active: true });
  await w.scan({ repoPath: repo, baseRef: "main", active: true });
  assert.deepEqual(w.lastAssessedOrder, ["billing-ok", "orders-idor"]);
  assert.deepEqual(runs, { billing: 2, orders: 2 });
});

test("an intel store failure is non-fatal: the scan still runs every candidate", async () => {
  const broken = new MemoryIntelStore();
  broken.load = async () => { throw new Error("intel down"); };
  const cfg = await loadWatchConfig({ DH_TARGET: TARGET, DH_MCP_ACTIVE_CONSENT: TARGET, DH_MCP_ALLOWED_ROOTS: tmp },
    { candidates, grants: [{ orgId: "local", target: TARGET, tier: "active", expiresAt: Date.now() + 3_600_000 }] });
  const w = new XtarwallWatch(cfg, { port: broken });
  const r = await w.scan({ repoPath: repo, baseRef: "main", active: true });
  assert.equal(r.findings.length, 2);
  assert.equal(r.counts.confirmed, 1);
});

test("Watch fills the app profile's LEARNED surfaces (fixed-vocabulary tags only, in memory; never a route or target)", async () => {
  const cfg = await loadWatchConfig(
    { DH_TARGET: TARGET, DH_MCP_ACTIVE_CONSENT: TARGET, DH_MCP_ALLOWED_ROOTS: tmp },
    { candidates, grants: [{ orgId: "local", target: TARGET, tier: "active", expiresAt: Date.now() + 3_600_000 }] },
  );
  const intel = new MemoryIntelStore();
  const at = new Date().toISOString();
  await intel.save({ orgId: cfg.orgId, applicationId: cfg.applicationId, areas: [], checks: [],
    facts: [{ orgId: cfg.orgId, applicationId: cfg.applicationId, kind: "sensitivity", key: "POST /api/orders/secret-path", value: "money", firstSeenAt: at, lastSeenAt: at }] as never });
  const w = new XtarwallWatch(cfg, { port: intel });
  await w.scan({ repoPath: repo, baseRef: "main", active: true });
  const profiles = await (w as unknown as { store: { listAppProfiles(o: string): Promise<any[]> } }).store.listAppProfiles(cfg.orgId);
  assert.equal(profiles.length, 1);
  assert.deepEqual(profiles[0].learnedSurfaces, ["payments"]);
  assert.deepEqual(profiles[0].surfaces, [], "nothing declared by a scan");
  const dump = JSON.stringify(profiles);
  assert.ok(!dump.includes("secret-path") && !dump.includes(TARGET), "never a route or target");
});
