/**
 * XWatch 0.3.0 (BUILD-PLAN XW-1): the K7 `report` flag and its CI rules (R2), the brain's top-only answer with the F7
 * report link (no fragment, no route names), the local report record, and `xwatch report send` (K1b: refusals, the
 * y/N, the exact bytes kept in sent/, the Ed25519 upload signature). Every request goes to ONE recording fake fetch,
 * and a test proves no request URL, header or body carries a route path except the single upload after a yes.
 * Every test uses its own temp XWATCH_HOME; nothing reads or writes the real ~/.xwatch.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign as edSign, webcrypto } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAppCheck, renderReport, PLAIN, type AppCheckDeps } from "../src/app/check-app.ts";
import { runCheck } from "../src/cli/check.ts";
import { writeConsent } from "../src/brain/consent.ts";
import { CONSENT_LINES, BRAIN_TERMS_VERSION } from "../src/brain/consent.ts";
import { kidFor, type FetchLike } from "../src/brain/client.ts";
import { buildSummary, type RawAppFacts } from "../src/brain/payload.ts";
import { responseSigningBytes, REPORT_ID_RE } from "../src/brain/schema-v1.ts";
import { F7_LINE, isPlainPath, pruneReportRecords, readReportRecord, reportLinkDecision, writeReportRecord } from "../src/report/link.ts";
import { codingAgentVar, isCi } from "../src/report/ci.ts";
import { runReport, signUpload, uploadBody, uploadSigMessage, INFO_PATH, ROUTES_PATH } from "../src/report/send.ts";

const ROOT = join(import.meta.dirname, "..", "..");
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-030-")));
after(() => rmSync(tmp, { recursive: true, force: true }));
let n = 0;
const home = () => join(tmp, `home${++n}`);
function repo(): string {
  const r = join(tmp, `repo${++n}`);
  mkdirSync(r, { recursive: true }); writeFileSync(join(r, "README.md"), "x\n");
  const g = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", r, ...a]);
  g("init", "-q", "-b", "main"); g("add", "."); g("commit", "-q", "-m", "i");
  return r;
}

// distinctive route paths: none of them can appear in a URL or header by accident
const P1 = "/api/zqx-credits/redeem-k7", P2 = "/api/zqx-admin/users-k7", P3 = "/api/zqx-health-k7", P4 = "/api/zqx-@slot/k7";
const PATHS = [P1, P2, P3, P4];
const FACTS: RawAppFacts = {
  framework: "next-app", frameworkMajor: 15, auth: "session", authProvider: "supabase", dataStore: "supabase", deployHint: "node",
  routes: [
    { method: "POST", path: P1, file: "app/a/route.ts", line: 3, guard: "none", touches: ["credits"] },
    { method: "GET", path: P2, file: "app/b/route.ts", line: 4, guard: "none", touches: ["admin", "personal_data"] },
    { method: "GET", path: P3, file: "app/c/route.ts", line: 5, guard: "none", touches: [] },
    { method: "POST", path: P4, file: "app/d/route.ts", line: 6, guard: "none", touches: ["money"] },
  ],
};
const mapper = () => ({ last: { coverage: [], localChecks: [] }, async map() { return FACTS; } });

type Req = { url: string; headers: Record<string, string>; body: string };
type BrainShape = "top" | "full" | "topNoReport";

/** One fake network: the brain (top-only or full answers) and the leads Worker (info + routes). Records everything. */
function fakeNet(o: { shape?: BrainShape; to?: string; infoStatus?: number; routesStatus?: number } = {}) {
  const kp = generateKeyPairSync("ed25519");
  const pub = (kp.publicKey.export({ format: "jwk" }) as { x: string }).x;
  const reqs: Req[] = [];
  const state = { reportId: randomBytes(16).toString("base64url"), lastSummary: null as any, sentLabels: [] as string[], installPub: "" };
  const fetch: FetchLike = async (url, init) => {
    reqs.push({ url, headers: { ...init.headers }, body: init.body });
    const reply = (status: number, v: unknown) => ({ status, text: async () => (typeof v === "string" ? v : JSON.stringify(v)) });
    const path = new URL(url).pathname;
    if (path === "/v1/install") {
      const b = JSON.parse(init.body); state.installPub = b.pub;
      return reply(200, { v: 1, installId: createHash("sha256").update("xwatch-install-id\n" + b.pub).digest("hex").slice(0, 32) });
    }
    if (path === "/v1/check") {
      const s = JSON.parse(init.body); state.lastSummary = s;
      const all = s.routes.filter((r: any) => r.touches.length > 0).map((r: any, i: number) => ({
        h: r.h, sev: i === 0 ? "critical" : "high", cwe: "CWE-306", title: "Weak spot.", fix: ["Fix it."], xguardKind: true,
      }));
      state.sentLabels = all.map((f: any) => f.h);
      const iat = Math.floor(Date.now() / 1000);
      const head = { v: 1, run: randomBytes(8).toString("hex"), mode: "online", iat, exp: iat + 300, kid: kidFor(pub), req: createHash("sha256").update(init.body).digest("hex").slice(0, 32), coverage: { areas: 3, routesChecked: s.routes.length } };
      const closing = [{ product: "XGuard", text: "XGuard (prove, early access): built to prove this kind of weak spot." }];
      const shape = o.shape ?? "top";
      let body: any;
      if (shape === "full" || s.report === 0) body = { ...head, findings: all, closing };
      else body = { ...head, counts: { critical: 1, high: all.length - 1, medium: 0, low: 0 }, findings: all.slice(0, 1), closing, report: shape === "topNoReport" ? null : { id: state.reportId, expires: iat + 7 * 86400 } };
      const sig = edSign(null, Buffer.from(responseSigningBytes(body)), kp.privateKey).toString("base64url");
      return reply(200, JSON.stringify({ ...body, sig }));
    }
    if (path === INFO_PATH) return reply(o.infoStatus ?? 200, { to: o.to ?? "ana@example.com", reportExpires: 0, labels: state.sentLabels });
    if (path === ROUTES_PATH) return reply(o.routesStatus ?? 200, { ok: true });
    return reply(404, {});
  };
  return { fetch, reqs, state, endpoint: { url: "https://brain.test", pub } };
}

async function checked(o: { env?: Record<string, string>; shape?: BrainShape } = {}) {
  const h = home(), r = repo();
  await writeConsent(h, "allowed");
  const net = fakeNet({ shape: o.shape });
  const deps: AppCheckDeps = { env: { XWATCH_HOME: h, ...(o.env ?? {}) }, mapper: mapper(), fetch: net.fetch, endpoint: net.endpoint, powBits: 4 };
  const res = await runAppCheck(r, deps);
  return { h, r, net, res, text: renderReport(res, PLAIN) };
}
const tty = (answer: string | null) => {
  const out: string[] = [], err: string[] = [], asked: string[] = [];
  return { out, err, asked, io: { stdout: (s: string) => out.push(s), stderr: (s: string) => err.push(s), isTTY: true, prompt: async (q: string) => { asked.push(q); return answer; } } };
};

test("schema-v1.ts is the brain's copy byte for byte (sha pinned in brain/test/reports.test.ts)", () => {
  const sha = createHash("sha256").update(readFileSync(join(ROOT, "engine", "src", "brain", "schema-v1.ts"))).digest("hex");
  assert.equal(sha, "19f63c0d291d66f2df612fc9253ed28f1c45eb8fcac11d4075d1b1dba4f38f0f");
});

test("version 0.3.0 everywhere; the consent asks again (new terms version) and carries the F6 line word for word", () => {
  const v = (f: string) => JSON.parse(readFileSync(join(ROOT, f), "utf8"));
  assert.equal(v("package.json").version, "0.3.0");
  assert.equal(v("jsr.json").version, "0.3.0");
  assert.equal(v("server.json").version, "0.3.0");
  assert.equal(v("server.json").packages[0].version, "0.3.0");
  assert.notEqual(BRAIN_TERMS_VERSION, "2026-12-01");
  assert.ok(CONSENT_LINES.includes("New in this version: the brain keeps each check's results for 7 days behind a private report link, so that you can get the full report by email if you ask. Anyone with the link can open it. A normal check still sends only the coded summary. Real route names leave your machine only if you ask for the full report by email, and only for that report. Brain Terms: xtarwall.com/brain-terms/" as never));
});

test("K7 / R2: report 0 on public or unknown GitHub Actions, other CI without opt-in, or XWATCH_REPORT_LINK=0", async () => {
  const ev = (o: unknown) => { const f = join(tmp, `ev${++n}.json`); writeFileSync(f, JSON.stringify(o)); return f; };
  const pub = ev({ repository: { private: false } }), priv = ev({ repository: { private: true } }), none = ev({});
  assert.equal((await reportLinkDecision({})).report, 1);
  assert.equal((await reportLinkDecision({ XWATCH_REPORT_LINK: "0" })).report, 0);
  assert.equal((await reportLinkDecision({ GITHUB_ACTIONS: "true", CI: "true", GITHUB_EVENT_PATH: pub })).report, 0);
  assert.equal((await reportLinkDecision({ GITHUB_ACTIONS: "true", CI: "true", GITHUB_EVENT_PATH: pub, XWATCH_REPORT_LINK: "1" })).report, 0, "a public repo's log stays link-free even with =1");
  assert.equal((await reportLinkDecision({ GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: none })).report, 0);
  assert.equal((await reportLinkDecision({ GITHUB_ACTIONS: "true" })).report, 0);
  const p = await reportLinkDecision({ GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: priv });
  assert.deepEqual([p.report, p.ci], [1, true]);
  assert.equal((await reportLinkDecision({ GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: priv, XWATCH_REPORT_LINK: "0" })).report, 0);
  assert.equal((await reportLinkDecision({ CI: "1" })).report, 0);
  assert.match((await reportLinkDecision({ CI: "1" })).why!, /^No report link: /);
  assert.equal((await reportLinkDecision({ CI: "1", XWATCH_REPORT_LINK: "1" })).report, 1);
  const s = buildSummary(FACTS, { repoTag: "0".repeat(32), report: 1 });
  assert.equal(s.summary.client, "0.3.0");
  assert.ok(s.body.endsWith(',"report":1}'), "report is the summary's last key");
  assert.ok(buildSummary(FACTS, { repoTag: "0".repeat(32) }).body.endsWith(',"report":0}'), "default 0: nothing kept unless decided");
});

test("isCi fails closed: any CI vendor variable, CI=off/no count; only empty, 0 and false do not", () => {
  assert.equal(isCi({}), false);
  for (const v of ["", "0", "false", "FALSE", " 0 "]) assert.equal(isCi({ CI: v }), false, `CI=${JSON.stringify(v)}`);
  for (const v of ["1", "true", "off", "no", "yes"]) assert.equal(isCi({ CI: v }), true, `CI=${v}`);
  for (const k of ["JENKINS_URL", "TF_BUILD", "TEAMCITY_VERSION", "CODEBUILD_BUILD_ID", "BUILDKITE", "GITLAB_CI", "BUILD_ID", "VERCEL", "NETLIFY"]) assert.equal(isCi({ [k]: "True" }), true, k);
  assert.equal(codingAgentVar({}), null);
  assert.equal(codingAgentVar({ CLAUDECODE: "1" }), "CLAUDECODE");
  assert.equal(codingAgentVar({ CLAUDE_CODE_ENTRYPOINT: "cli" }), "CLAUDE_CODE_ENTRYPOINT");
  assert.equal(codingAgentVar({ CURSOR_TRACE_ID: "abc" }), "CURSOR_TRACE_ID");
  assert.equal(codingAgentVar({ GEMINI_CLI: "1" }), "GEMINI_CLI");
  assert.equal(codingAgentVar({ CLINE_ACTIVE: "true" }), "CLINE_ACTIVE");
  // a person's terminal: IDE-companion and config variables do not count
  assert.equal(codingAgentVar({ GEMINI_CLI_IDE_SERVER_PORT: "1234", CLAUDE_CODE_SSE_PORT: "1", CLAUDE_CONFIG_DIR: "/x", CODEX_HOME: "/x", TERM: "xterm-256color", VSCODE_INJECTION: "1" }), null);
});

test("K7 / R2 fix round: CI without CI=, CI=off, and the CLI terminal backstop", async () => {
  const ev = join(tmp, `ev${++n}.json`); writeFileSync(ev, JSON.stringify({ repository: { private: false } }));
  const priv = join(tmp, `ev${++n}.json`); writeFileSync(priv, JSON.stringify({ repository: { private: true } }));
  assert.equal((await reportLinkDecision({ JENKINS_URL: "https://ci.example.invalid/" })).report, 0, "Jenkins sets no CI");
  assert.equal((await reportLinkDecision({ TF_BUILD: "True" })).report, 0, "Azure Pipelines sets no CI");
  const off = await reportLinkDecision({ CI: "off" });
  assert.deepEqual([off.report, off.ci], [0, true], "CI=off is CI here, as in report send");
  assert.equal((await reportLinkDecision({ TF_BUILD: "True", XWATCH_REPORT_LINK: "1" })).report, 1);
  // the CLI backstop (stdout not a terminal): only XWATCH_REPORT_LINK=1 lifts it, and never a public GHA run's 0
  const nt = await reportLinkDecision({}, { cliStdoutIsTTY: false });
  assert.equal(nt.report, 0);
  assert.match(nt.why!, /^No report link: this output is not going to a terminal/);
  assert.equal((await reportLinkDecision({}, { cliStdoutIsTTY: true })).report, 1);
  assert.equal((await reportLinkDecision({ XWATCH_REPORT_LINK: "1" }, { cliStdoutIsTTY: false })).report, 1);
  assert.equal((await reportLinkDecision({ GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: ev, XWATCH_REPORT_LINK: "1" }, { cliStdoutIsTTY: false })).report, 0);
  assert.equal((await reportLinkDecision({ GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: priv }, { cliStdoutIsTTY: false })).report, 0, "private GHA through the CLI needs =1");
  assert.equal((await reportLinkDecision({ GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: priv, XWATCH_REPORT_LINK: "1" }, { cliStdoutIsTTY: false })).report, 1);
  assert.equal((await reportLinkDecision({ GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: priv })).report, 1, "the MCP path has no terminal rule");
});

test("CLI xwatch check: stdout not a terminal sends report 0 with the why line; a terminal (or =1) gets the link", async () => {
  for (const [isTTY, extra, want] of [[false, {}, 0], [undefined, {}, 0], [true, {}, 1], [false, { XWATCH_REPORT_LINK: "1" }, 1]] as const) {
    const h = home(), r = repo();
    await writeConsent(h, "allowed");
    const net = fakeNet();
    const out: string[] = [];
    const io = { stdout: (s: string) => out.push(s), stderr: () => {}, cwd: r, ...(isTTY === undefined ? {} : { isTTY }) };
    assert.equal(await runCheck([], { XWATCH_HOME: h, ...extra }, io, { mapper: mapper(), fetch: net.fetch, endpoint: net.endpoint, powBits: 4 }), 0);
    assert.equal(net.state.lastSummary.report, want, `isTTY=${isTTY} ${JSON.stringify(extra)}`);
    const text = out.join("");
    if (want === 0) {
      assert.ok(!text.includes("xtarwall.com/r/"));
      assert.match(text, /No report link: this output is not going to a terminal/);
      assert.ok(!existsSync(join(h, "reports")));
    } else assert.ok(text.includes(`xtarwall.com/r/${net.state.reportId}`));
    // --show-payload shows the value this same invocation would send
    const p: string[] = [];
    await runCheck(["--show-payload"], { XWATCH_HOME: h, ...extra }, { ...io, stdout: (s: string) => p.push(s) }, { mapper: mapper() });
    assert.ok(p.join("").endsWith(`,"report":${want}}`));
  }
});

test("a CI check (private GitHub Actions) prints the link but keeps no local route map", async () => {
  const priv = join(tmp, `ev${++n}.json`); writeFileSync(priv, JSON.stringify({ repository: { private: true } }));
  const { h, net, res, text } = await checked({ env: { GITHUB_ACTIONS: "true", CI: "true", GITHUB_EVENT_PATH: priv } });
  assert.equal(net.state.lastSummary.report, 1);
  assert.ok(res.report && text.includes(`xtarwall.com/r/${net.state.reportId}`));
  assert.ok(!existsSync(join(h, "reports", `${net.state.reportId}.json`)));
  assert.ok(!existsSync(join(h, "reports")) || readdirSync(join(h, "reports")).length === 0);
});

test("sent/ route-name copies live exactly as long as their report record", async () => {
  const h = home();
  const now = Date.now(), sec = Math.floor(now / 1000);
  const liveId = "L".repeat(22), oldId = "O".repeat(22), goneId = "G".repeat(22);
  await writeReportRecord(h, { v: 1, id: liveId, expires: sec + 3600, ci: false, routes: { r1: P1 } });
  await writeReportRecord(h, { v: 1, id: oldId, expires: sec - 10, ci: false, routes: { r1: P1 } });
  const sent = join(h, "sent"); mkdirSync(sent, { recursive: true, mode: 0o700 });
  const stamp = "2026-12-16T10-00-00-000Z";
  const names = [`${stamp}-${liveId}-routes.json`, `${stamp}-${oldId}-routes.json`, `${stamp}-${goneId}-routes.json`, `${stamp}-abcdef12.json`, "notes.txt"];
  for (const f of names) writeFileSync(join(sent, f), "{}", { mode: 0o600 });
  await pruneReportRecords(h, now);
  assert.deepEqual(readdirSync(sent).sort(), [`${stamp}-${liveId}-routes.json`, `${stamp}-abcdef12.json`, "notes.txt"].sort(), "only copies whose record is gone or expired are deleted; other files are left alone");
  assert.ok(!existsSync(join(h, "reports", `${oldId}.json`)));
  // once the live report expires too, its copy goes with it
  await pruneReportRecords(h, now + 2 * 3600 * 1000);
  assert.ok(!readdirSync(sent).some((f) => f.endsWith("-routes.json")));
});

test("top-only answer: counts + the top weak spot + the F7 link (no #, no route path); the map is kept locally (0600)", async () => {
  const { h, net, res, text } = await checked();
  assert.equal(net.state.lastSummary.report, 1);
  assert.ok(res.report && REPORT_ID_RE.test(res.report.id));
  const link = `https://xtarwall.com/r/${net.state.reportId}`;
  assert.equal(res.report!.url, link);
  assert.ok(text.trimEnd().endsWith(F7_LINE(link)), "F7 is the last line");
  const linkLine = text.trimEnd().split("\n").at(-1)!;
  assert.ok(!linkLine.includes("#") && !PATHS.some((p) => linkLine.includes(p)));
  assert.match(text, /3\. Suspected weak spots: 3 {2}\(1 critical, 2 high\)/);
  assert.match(text, /Shown here: the top one, with its fix\./);
  assert.equal(res.findings.length, 1);
  const file = join(h, "reports", `${net.state.reportId}.json`);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  const rec = await readReportRecord(h, net.state.reportId);
  assert.ok(rec && Object.values(rec.routes).includes(P1) && rec.ci === false);
  // nothing the check sent carries a route path (only coded labels leave)
  for (const q of net.reqs) for (const p of PATHS) assert.ok(!q.url.includes(p) && !q.body.includes(p) && !JSON.stringify(q.headers).includes(p));
});

test("today's full answer (switch off) shows every finding in full and prints no dead link; no record is kept", async () => {
  const { h, res, text } = await checked({ shape: "full" });
  assert.equal(res.report, null);
  assert.equal(res.findings.length, 3);
  assert.ok(!text.includes("xtarwall.com/r/"));
  assert.ok(!existsSync(join(h, "reports")) || readdirSync(join(h, "reports")).length === 0);
});

test("a top answer without a report id shows counts + top and says why the rest is not shown (no link)", async () => {
  const { res, text } = await checked({ shape: "topNoReport" });
  assert.equal(res.report, null);
  assert.match(text, /No report link was made for this check, so the rest are not shown\./);
  assert.ok(!text.includes("xtarwall.com/r/"));
});

test("simulated public GitHub Actions: report 0 on the wire, the full answer, no link, one line saying why", async () => {
  const ev = join(tmp, "public-event.json"); writeFileSync(ev, JSON.stringify({ repository: { private: false } }));
  const { h, net, res, text } = await checked({ env: { GITHUB_ACTIONS: "true", CI: "true", GITHUB_EVENT_PATH: ev } });
  assert.equal(net.state.lastSummary.report, 0);
  assert.equal(res.report, null);
  assert.ok(!text.includes("xtarwall.com/r/"));
  assert.match(text.trimEnd().split("\n").at(-1)!, /^No report link: this GitHub Actions run is on a public repository/);
  assert.ok(!existsSync(join(h, "reports")));
  // --show-payload shows the same value and sends nothing
  const out: string[] = [], err: string[] = [];
  const r = repo();
  const code = await runCheck(["--show-payload", "--repo", r], { XWATCH_HOME: h, GITHUB_ACTIONS: "true", GITHUB_EVENT_PATH: ev }, { stdout: (s) => out.push(s), stderr: (s) => err.push(s), cwd: r }, { mapper: mapper() });
  assert.equal(code, 0);
  assert.ok(out.join("").endsWith(',"report":0}'));
});

test("an expired local record is deleted on the next check", async () => {
  const h = home();
  await writeReportRecord(h, { v: 1, id: "E".repeat(22), expires: Math.floor(Date.now() / 1000) - 10, ci: false, routes: { r1: P1 } });
  await writeConsent(h, "allowed");
  const net = fakeNet();
  await runAppCheck(repo(), { env: { XWATCH_HOME: h }, mapper: mapper(), fetch: net.fetch, endpoint: net.endpoint, powBits: 4 });
  assert.ok(!existsSync(join(h, "reports", `${"E".repeat(22)}.json`)));
});

test("report send: N, y, CI, coding agent, no TTY, no record and expired; only N sends a no; only the one upload after y carries route paths", async () => {
  const { h, net } = await checked();
  const id = net.state.reportId, token = randomBytes(16).toString("base64url");
  const env = { XWATCH_HOME: h };
  const seams = { fetch: net.fetch, leadsOrigin: "https://leads.test" };
  const before = net.reqs.length;
  const leads = () => net.reqs.slice(before).filter((q) => q.url.startsWith("https://leads.test"));

  // N (the default: an empty answer)
  let t = tty("");
  assert.equal(await runReport(["send", id, token], env, t.io, seams), 1);
  assert.match(t.asked[0]!, /^Send the real route names for this report to ana@example\.com\? \(y\/N\) $/);
  assert.match(t.out.join(""), /This is exactly what XWatch would send/);
  let L = leads();
  assert.deepEqual(L.map((q) => new URL(q.url).pathname), [INFO_PATH, ROUTES_PATH]);
  assert.deepEqual(JSON.parse(L[1]!.body), { reportId: id, token, decision: "no", reason: "declined" });
  assert.ok(!("x-xw-sig" in L[1]!.headers));

  // y
  const mark = net.reqs.length;
  t = tty("y");
  assert.equal(await runReport(["send", id, token], env, t.io, { ...seams, now: () => 1_765_900_000_000 }), 0);
  const up = net.reqs.slice(mark).filter((q) => new URL(q.url).pathname === ROUTES_PATH);
  assert.equal(up.length, 1);
  const sentDir = join(h, "sent");
  const copies = readdirSync(sentDir).filter((f) => f.endsWith(`-${id}-routes.json`));
  assert.equal(copies.length, 1);
  assert.equal(statSync(join(sentDir, copies[0]!)).mode & 0o777, 0o600);
  assert.equal(readFileSync(join(sentDir, copies[0]!), "utf8"), up[0]!.body, "the POST equals the sent/ copy byte for byte");
  const b = JSON.parse(up[0]!.body);
  assert.deepEqual(Object.keys(b), ["reportId", "token", "decision", "routes"]);
  const recRoutes = (await readReportRecord(h, id))!.routes;
  assert.deepEqual(Object.keys(b.routes).sort(), net.state.sentLabels.filter((l) => isPlainPath(recRoutes[l])).sort(), "only labels from info, only plain paths");
  assert.equal(Object.keys(b.routes).length, 2);
  for (const v of Object.values(b.routes)) assert.ok([P1, P2].includes(v as string), "paths only: no method, file or line");
  assert.ok(!up[0]!.body.includes(P4), "a path failing the leads rule is left out");
  // the signature verifies the way the brain checks it (WebCrypto Ed25519, own label, sha256 of the exact bytes)
  const inst = JSON.parse(readFileSync(join(h, "install.json"), "utf8"));
  assert.equal(up[0]!.headers["x-xw-ts"], "1765900000000");
  const key = await webcrypto.subtle.importKey("raw", Buffer.from(inst.pub, "base64url"), { name: "Ed25519" }, false, ["verify"]);
  const line = uploadSigMessage(id, "1765900000000", createHash("sha256").update(up[0]!.body).digest("hex"));
  assert.ok(await webcrypto.subtle.verify({ name: "Ed25519" }, key, Buffer.from(up[0]!.headers["x-xw-sig"]!, "base64url"), new TextEncoder().encode(line)));
  assert.ok(!("origin" in up[0]!.headers));

  // the refusals never call info, never ask and send NOTHING (the token stays usable; 16 Dec 2026 XW-1 fix round)
  const refusals: [Record<string, string>, boolean, string, RegExp][] = [
    [{ ...env, CI: "1" }, true, id, /runs in CI/],
    [{ ...env, CI: "off" }, true, id, /runs in CI/],
    [{ ...env, JENKINS_URL: "https://ci.example.invalid/" }, true, id, /runs in CI/],
    [{ ...env, CLAUDECODE: "1" }, true, id, /coding agent's shell/],
    [{ ...env, CODEX_SANDBOX: "seatbelt" }, true, id, /coding agent's shell/],
    [{ ...env, AIDER_MODEL: "x" }, true, id, /coding agent's shell/],
    [{ ...env, TERM: "dumb" }, true, id, /coding agent's shell/],
    [env, false, id, /interactive terminal/],
    [env, true, "N".repeat(22), /no record of that report/],
  ];
  for (const [e, isTTY, rid, line] of refusals) {
    const m = net.reqs.length; const asked: string[] = []; const err: string[] = [];
    const code = await runReport(["send", rid, token], e, { stdout: () => {}, stderr: (s) => err.push(s), isTTY, prompt: isTTY ? async (q) => { asked.push(q); return "y"; } : undefined }, seams);
    assert.equal(code, 1);
    assert.equal(asked.length, 0);
    assert.equal(net.reqs.length - m, 0, `no request at all (${line})`);
    assert.match(err.join(""), line);
    assert.match(err.join(""), /Nothing was sent\./);
  }
  // end of input at the prompt is no answer: info was asked, but no "no" is sent
  {
    const m = net.reqs.length; t = tty(null);
    assert.equal(await runReport(["send", id, token], env, t.io, seams), 1);
    assert.deepEqual(net.reqs.slice(m).map((q) => new URL(q.url).pathname), [INFO_PATH]);
  }
  // expired: refused locally, nothing sent, the record deleted
  const old = "X".repeat(22);
  await writeReportRecord(h, { v: 1, id: old, expires: Math.floor(Date.now() / 1000) + 5, ci: false, routes: { r1: P1 } });
  const m = net.reqs.length; t = tty("y");
  assert.equal(await runReport(["send", old, token], env, t.io, { ...seams, now: () => Date.now() + 60_000 }), 1);
  assert.equal(t.asked.length, 0);
  assert.equal(net.reqs.length - m, 0);
  assert.ok(!existsSync(join(h, "reports", `${old}.json`)));
  // a CI-flagged record (written by an older build) is refused locally too
  const ciRec = "C".repeat(22);
  await writeReportRecord(h, { v: 1, id: ciRec, expires: Math.floor(Date.now() / 1000) + 3600, ci: true, routes: { r1: P1 } });
  const m2 = net.reqs.length; t = tty("y");
  assert.equal(await runReport(["send", ciRec, token], env, t.io, seams), 1);
  assert.equal(net.reqs.length - m2, 0);
  assert.equal(t.asked.length, 0);

  // over the whole session: no request carries a route path except the single upload after y
  for (const q of net.reqs) {
    if (q === up[0]) continue;
    for (const p of PATHS) assert.ok(!q.url.includes(p) && !q.body.includes(p) && !JSON.stringify(q.headers).includes(p), `route path leaked in ${q.url}`);
  }
});

test("report send refuses bad arguments before touching any file or the network", async () => {
  const net = fakeNet();
  for (const argv of [[], ["send"], ["send", "short", "B".repeat(22)], ["send", "A".repeat(22), "../../etc"], ["get", "A".repeat(22), "B".repeat(22)]]) {
    const t = tty("y");
    assert.equal(await runReport(argv, { XWATCH_HOME: home() }, t.io, { fetch: net.fetch }), 2);
  }
  assert.equal(net.reqs.length, 0);
});

test("report send: a bad info answer (odd address) or an unknown token sends nothing", async () => {
  for (const o of [{ to: "ana@example.com\u001b[2J" }, { to: "not an email" }, { infoStatus: 404 }]) {
    const { h, net } = await checked();
    const net2 = fakeNet(o); net2.state.sentLabels = net.state.sentLabels;
    const t = tty("y");
    const code = await runReport(["send", net.state.reportId, "T".repeat(22)], { XWATCH_HOME: h }, t.io, { fetch: net2.fetch, leadsOrigin: "https://leads.test" });
    assert.notEqual(code, 0);
    assert.equal(t.asked.length, 0);
    assert.deepEqual(net2.reqs.map((q) => new URL(q.url).pathname), [INFO_PATH]);
  }
});

test("K1b signing recipe against a fixed vector (Ed25519 is deterministic)", () => {
  const key = "MC4CAQAwBQYDK2VwBCIEIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
  const body = uploadBody("A".repeat(22), "B".repeat(22), { r17: "/api/billing/refund" });
  assert.equal(body, '{"reportId":"AAAAAAAAAAAAAAAAAAAAAA","token":"BBBBBBBBBBBBBBBBBBBBBB","decision":"yes","routes":{"r17":"/api/billing/refund"}}');
  assert.equal(createHash("sha256").update(body).digest("hex"), "33cb28b098a21de0637d618a895cc057f801a8209ddf50be72cbbf30014b4f1f");
  const h = signUpload({ key }, "A".repeat(22), body, 1_765_900_000_000);
  assert.deepEqual(h, { "x-xw-ts": "1765900000000", "x-xw-sig": "qos4MCMH_Dt8qt3wKWzcAMd48BO2-JF3-r5nfgl6jWG3NRHZLSLw1lnHqvQwkf6-qIE-UkSsSyDEABZuq8TQAQ" });
  assert.equal(h["x-xw-sig"].length, 86);
  assert.equal(createPublicKey({ key: Buffer.from(key, "base64url"), format: "der", type: "pkcs8" }).export({ format: "jwk" }).x, "6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw");
});

test("the path rule matches the leads Worker's (k1b.ts isPlainPath)", () => {
  for (const ok of ["/", "/api/billing/refund", "/users/:id", "/api/items/[id]", "/(group)/x", "/sitemap.xml", "/.well-known/xtarwall.txt", "/a/{id}/b", "/files/*"]) assert.ok(isPlainPath(ok), ok);
  for (const bad of ["", "api", "//evil.example", "/a//b", "/javascript:alert(1)", "/x@y", "/evil.example/x", "/www.x", "/a b", "/a?b", "/a#b", "/" + "a".repeat(256), "/http://x"]) assert.ok(!isPlainPath(bad), bad);
});
