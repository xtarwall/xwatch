/**
 * W13H row 57: opt-in direct upload to AWS Security Hub (BatchImportFindings) and Google SCC, closing findings that
 * vanished (ARCHIVED / INACTIVE), against a LOCAL mock endpoint. No real cloud is ever called.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage } from "node:http";
import { mkdtempSync, mkdirSync, writeFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, createVerify } from "node:crypto";
import { signV4 } from "../src/export/sigv4.ts";
import { awsCredentials, googleAccessToken, CloudCredsError } from "../src/export/cloud-creds.ts";
import { uploadExports, describeUpload, securityHubHost, type ClosePolicy } from "../src/export/upload.ts";
import { fromLocal, type LocalFinding } from "../src/export/model.ts";
import { exportArgsFrom, ExportArgsError, type ExportArgs } from "../src/export/args.ts";
import { runCheck } from "../src/cli/check.ts";
import { plainSafe } from "../src/app/check-app.ts";
import { cut } from "../src/export/asff.ts";
import { closeScope, pullRequestRun } from "../src/export/close-scope.ts";

const NOW = new Date("2026-12-29T10:00:00Z");
/** A GitHub Actions run of `event` on refs/heads/<ref>, whose repository's default branch is main. */
const GIT_ID = ["-c", "user.email=a@b", "-c", "user.name=a", "-c", "commit.gpgsign=false"];
const commitAll = (repo: string) => { execFileSync("git", [...GIT_ID, "add", "-A"], { cwd: repo }); execFileSync("git", [...GIT_ID, "commit", "-qm", "c", "--allow-empty"], { cwd: repo }); };
const headOf = (repo: string) => execFileSync("git", ["rev-parse", "HEAD"], { cwd: repo, encoding: "utf8" }).trim();
/** A GitHub Actions env; with `repo`, GITHUB_SHA is that repo's HEAD (closing needs the scanned HEAD == GITHUB_SHA). */
function ghPush(dir: string, ref: string, event = "push", repo?: string): Record<string, string> {
  const p = join(dir, `event-${Math.random()}.json`);
  writeFileSync(p, JSON.stringify({ repository: { default_branch: "main" } }));
  return { GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: event, GITHUB_REF: `refs/heads/${ref}`, GITHUB_EVENT_PATH: p, ...(repo ? { GITHUB_SHA: headOf(repo) } : {}) };
}
const REPO = "acme/shop";
const ENV_AWS = { AWS_ACCESS_KEY_ID: "AKIDTEST", AWS_SECRET_ACCESS_KEY: "secret", AWS_SESSION_TOKEN: "tok" };

test("SigV4 matches AWS's published test suite (get-vanilla)", () => {
  const h = signV4({ method: "GET", host: "example.amazonaws.com", path: "/", body: "", region: "us-east-1", service: "service", now: new Date("2015-08-30T12:36:00Z"), creds: { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" } });
  assert.equal(h.authorization, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31");
  assert.equal(h["x-amz-date"], "20150830T123600Z");
});

function findings(n: number, prefix = "src/f"): LocalFinding[] {
  return Array.from({ length: n }, (_, i) => ({ origin: "local", ruleId: "CWE-89", title: `SQL ${i}`, fix: ["Use parameters."], severity: "high" as const, file: `${prefix}${i}.ts`, line: 3 }));
}
const args = (extra: Partial<ExportArgs> = {}): ExportArgs => ({
  formats: ["asff", "scc"], out: "/nowhere", onlyProven: false,
  asff: { account: "123456789012", region: "eu-west-1", partition: "aws" },
  scc: { source: "organizations/1/sources/2" }, upload: ["securityhub"], ...extra,
});
const OPEN: ClosePolicy = { enabled: true, checked: 5, notAssessedFiles: new Set(), offline: false };

interface Seen { method: string; url: string; headers: IncomingMessage["headers"]; body: any }
async function mock(handler: (s: Seen) => { status?: number; body: unknown }): Promise<{ url: string; seen: Seen[]; close: () => Promise<void> }> {
  const seen: Seen[] = [];
  const srv = createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => {
      const s: Seen = { method: req.method!, url: req.url!, headers: req.headers, body: b ? JSON.parse(b) : undefined };
      seen.push(s);
      const r = handler(s);
      res.writeHead(r.status ?? 200, { "content-type": "application/json" });
      res.end(JSON.stringify(r.body));
    });
  });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
  const port = (srv.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}`, seen, close: () => new Promise((ok) => srv.close(() => ok())) };
}

/** A Security Hub stand-in: import counts everything, GetFindings answers `open`. */
function hub(open: Record<string, unknown>[], failIds: string[] = []) {
  return (s: Seen) => {
    if (s.url === "/findings/import") {
      const fs = s.body.Findings as { Id: string }[];
      const failed = fs.filter((f) => failIds.includes(f.Id));
      return { body: { SuccessCount: fs.length - failed.length, FailedCount: failed.length, FailedFindings: failed.map((f) => ({ Id: f.Id, ErrorCode: "InvalidInput", ErrorMessage: "bad" })) } };
    }
    if (s.url === "/findings") return { body: { Findings: open } };
    return { status: 404, body: {} };
  };
}
const openHub = (id: string, pf: Record<string, string>, file = "src/old.ts") => ({
  SchemaVersion: "2018-10-08", Id: id, ProductArn: "arn:aws:securityhub:eu-west-1:123456789012:product/123456789012/default", GeneratorId: "xwatch/detected/CWE-89",
  AwsAccountId: "123456789012", Types: ["Software and Configuration Checks/Vulnerabilities"], CreatedAt: "2026-12-01T00:00:00Z", UpdatedAt: "2026-12-01T00:00:00Z",
  Severity: { Label: "INFORMATIONAL" }, Title: "old", Description: "old", RecordState: "ACTIVE", WorkflowState: "NEW", ProcessedAt: "2026-12-01T00:00:00Z",
  ProductFields: { "xwatch/repo": REPO, "xwatch/run": "check", "xwatch/origin": "local", "aws/securityhub/FindingId": "x", ...pf },
  Resources: [{ Type: "Other", Id: "xwatch:r", Details: { Other: { file } } }],
});

test("Security Hub: signed batches of 1-100, repo + run stamped, vanished finding ARCHIVED", async () => {
  const m = await mock(hub([openHub("xwatch/gone", {})]));
  try {
    const list = fromLocal(findings(150), { repoId: REPO });
    const rs = await uploadExports(list, args(), { repoId: REPO, run: "check", now: NOW, close: OPEN }, { env: ENV_AWS, endpoints: { securityhub: m.url } });
    const imports = m.seen.filter((s) => s.url === "/findings/import");
    assert.deepEqual(imports.map((s) => s.body.Findings.length), [100, 50, 1]);
    for (const s of m.seen) {
      assert.match(String(s.headers.authorization), /^AWS4-HMAC-SHA256 Credential=AKIDTEST\/20261229\/eu-west-1\/securityhub\/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, Signature=[0-9a-f]{64}$/);
      assert.equal(s.headers["x-amz-security-token"], "tok");
    }
    const first = imports[0]!.body.Findings[0];
    assert.equal(first.ProductFields["xwatch/repo"], REPO);
    assert.equal(first.ProductFields["xwatch/run"], "check");
    const q = m.seen.find((s) => s.url === "/findings")!.body;
    assert.deepEqual(q.Filters.ProductFields, [{ Key: "xwatch/repo", Value: REPO, Comparison: "EQUALS" }, { Key: "xwatch/run", Value: "check", Comparison: "EQUALS" }]);
    assert.deepEqual(q.Filters.RecordState, [{ Value: "ACTIVE", Comparison: "EQUALS" }]);
    const arch = imports[2]!.body.Findings[0];
    assert.equal(arch.Id, "xwatch/gone");
    assert.equal(arch.RecordState, "ARCHIVED");
    assert.equal(arch.UpdatedAt, NOW.toISOString());
    assert.equal(arch.WorkflowState, undefined); // only the finding's own fields are re-sent
    assert.equal(arch.ProcessedAt, undefined);
    assert.equal(arch.ProductFields["aws/securityhub/FindingId"], undefined);
    assert.deepEqual(rs.map((r) => [r.imported, r.closed, r.failed.length]), [[150, 1, 0]]);
  } finally { await m.close(); }
});

test("Security Hub close-out fails closed: other run, other repo, not-assessed file, brain while offline, still reported", async () => {
  const list = fromLocal(findings(2), { repoId: REPO });
  const stillId = `xwatch/${list[0]!.id}`;
  const open = [
    openHub("xwatch/scan-one", { "xwatch/run": "scan" }),
    openHub("xwatch/other-repo", { "xwatch/repo": "acme/other" }),
    openHub("xwatch/na", {}, "src/dynamic.ts"),
    openHub("xwatch/brain", { "xwatch/origin": "brain" }),
    openHub(stillId, {}),
    openHub("not-ours", {}),
  ];
  const m = await mock(hub(open));
  try {
    const rs = await uploadExports(list, args(), { repoId: REPO, run: "check", now: NOW, close: { ...OPEN, offline: true, notAssessedFiles: new Set(["src/dynamic.ts"]) } }, { env: ENV_AWS, endpoints: { securityhub: m.url } });
    assert.equal(rs[0]!.closed, 0);
    assert.equal(m.seen.filter((s) => s.url === "/findings/import").length, 1); // the upload only, no archive call
  } finally { await m.close(); }
});

test("Security Hub: no close-out for a scan, --only-proven, a failed import, or a run that checked zero routes", async () => {
  for (const [close, failIds, list] of [
    [{ enabled: false, why: "a scan reads only the changed paths" }, [], fromLocal(findings(1), { repoId: REPO })],
    [OPEN, ["__all__"], fromLocal(findings(1), { repoId: REPO })],
    [{ ...OPEN, checked: 0 }, [], []],
  ] as [ClosePolicy, string[], ReturnType<typeof fromLocal>][]) {
    const ids = failIds.length ? list.map((f) => `xwatch/${f.id}`) : [];
    const m = await mock(hub([openHub("xwatch/gone", {})], ids));
    try {
      const rs = await uploadExports(list, args(), { repoId: REPO, run: "check", now: NOW, close }, { env: ENV_AWS, endpoints: { securityhub: m.url } });
      assert.equal(m.seen.some((s) => s.url === "/findings"), false, JSON.stringify(close));
      assert.ok(rs[0]!.closeNote);
      const lines: string[] = [];
      assert.equal(describeUpload(rs, (l) => lines.push(l)), failIds.length === 0);
      if (failIds.length) assert.match(lines.join("\n"), /did NOT reach AWS Security Hub: xwatch\/[0-9a-f]{32} InvalidInput bad/);
    } finally { await m.close(); }
  }
});

test("Google SCC: patch with the bearer token, vanished finding set INACTIVE, others untouched", async () => {
  const src = "organizations/1/sources/2";
  const list = fromLocal(findings(2), { repoId: REPO });
  const gone = `${src}/findings/${"a".repeat(32)}`;
  const m = await mock((s) => {
    if (s.method === "GET") return { body: { listFindingsResults: [
      { finding: { name: gone, state: "ACTIVE", sourceProperties: { repo: REPO, run: "check", origin: "local", file: "src/x.ts" } } },
      { finding: { name: `${src}/findings/${"b".repeat(32)}`, state: "ACTIVE", sourceProperties: { repo: REPO, run: "scan", origin: "local" } } },
      { finding: { name: `${src}/findings/${list[0]!.id}`, state: "ACTIVE", sourceProperties: { repo: REPO, run: "check" } } },
    ] } };
    return { body: {} };
  });
  try {
    const rs = await uploadExports(list, args({ upload: ["scc"] }), { repoId: REPO, run: "check", now: NOW, close: OPEN }, { env: { GOOGLE_OAUTH_ACCESS_TOKEN: "ya29.t" }, endpoints: { scc: m.url } });
    const patches = m.seen.filter((s) => s.method === "PATCH");
    assert.equal(patches.length, 2);
    assert.equal(patches[0]!.headers.authorization, "Bearer ya29.t");
    assert.equal(patches[0]!.body.sourceProperties.run, "check");
    assert.equal(patches[0]!.body.sourceProperties.repo, REPO);
    const get = m.seen.find((s) => s.method === "GET")!;
    assert.match(decodeURIComponent(get.url.replace(/\+/g, " ")), /filter=state="ACTIVE" AND source_properties\.repo="acme\/shop" AND source_properties\.run="check"/);
    const set = m.seen.filter((s) => s.url.endsWith(":setState"));
    assert.deepEqual(set.map((s) => [s.url, s.body.state]), [[`/v1/${gone}:setState`, "INACTIVE"]]);
    assert.deepEqual(rs.map((r) => [r.imported, r.closed]), [[2, 1]]);
  } finally { await m.close(); }
});

test("Google SCC: a quote or backslash in the repo id cannot change the list filter (review PR #50 LOW 6)", async () => {
  const id = 'acme/x" OR source_properties.repo="other\\';
  const m = await mock((s) => (s.method === "GET" ? { body: { listFindingsResults: [] } } : { body: {} }));
  try {
    await uploadExports(fromLocal(findings(1), { repoId: id }), args({ upload: ["scc"] }), { repoId: id, run: "check", now: NOW, close: OPEN }, { env: { GOOGLE_OAUTH_ACCESS_TOKEN: "ya29.t" }, endpoints: { scc: m.url } });
    const get = m.seen.find((s) => s.method === "GET")!;
    const filter = new URL(get.url, "http://x").searchParams.get("filter")!;
    assert.equal(filter, 'state="ACTIVE" AND source_properties.repo="acme/x\\" OR source_properties.repo=\\"other\\\\" AND source_properties.run="check"');
  } finally { await m.close(); }
});

test("credentials: env, shared-file profile, refused kinds name the export-credentials line; Google service-account JWT", async () => {
  const dir = mkdtempSync(join(tmpdir(), "xw-creds-"));
  const cred = join(dir, "credentials"), conf = join(dir, "config");
  writeFileSync(cred, "[default]\naws_access_key_id = AKDEF\naws_secret_access_key = s1\n[ci]\naws_access_key_id=AKCI\naws_secret_access_key=s2\naws_session_token=t2\n");
  writeFileSync(conf, "[profile sso]\nsso_session = corp\n");
  const base = { AWS_SHARED_CREDENTIALS_FILE: cred, AWS_CONFIG_FILE: conf };
  assert.equal((await awsCredentials({ env: { ...base, ...ENV_AWS } })).accessKeyId, "AKIDTEST");
  assert.equal((await awsCredentials({ env: base })).accessKeyId, "AKDEF");
  assert.deepEqual(await awsCredentials({ env: { ...base, AWS_PROFILE: "ci" } }), { accessKeyId: "AKCI", secretAccessKey: "s2", sessionToken: "t2" });
  await assert.rejects(awsCredentials({ env: { ...base, AWS_PROFILE: "sso" } }), /sso_session.*export-credentials --format env/);
  await assert.rejects(awsCredentials({ env: { AWS_SHARED_CREDENTIALS_FILE: join(dir, "none"), AWS_CONFIG_FILE: join(dir, "none") }, homedir: () => dir }), CloudCredsError);

  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const sa = join(dir, "sa.json");
  writeFileSync(sa, JSON.stringify({ type: "service_account", client_email: "x@p.iam.gserviceaccount.com", private_key: privateKey.export({ type: "pkcs8", format: "pem" }), token_uri: "https://evil.example/token" }));
  let assertion = "";
  const tokenSrv = createServer((req, res) => { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => { assertion = new URLSearchParams(b).get("assertion") ?? ""; res.end(JSON.stringify({ access_token: "ya29.sa" })); }); });
  await new Promise<void>((ok) => tokenSrv.listen(0, "127.0.0.1", ok));
  try {
    const url = `http://127.0.0.1:${(tokenSrv.address() as { port: number }).port}/token`;
    assert.equal(await googleAccessToken({ env: { GOOGLE_APPLICATION_CREDENTIALS: sa }, googleTokenUrl: url, now: NOW }), "ya29.sa");
    const [h, p, sig] = assertion.split(".");
    assert.ok(createVerify("RSA-SHA256").update(`${h}.${p}`).verify(publicKey, Buffer.from(sig!, "base64url")));
    const claims = JSON.parse(Buffer.from(p!, "base64url").toString());
    assert.equal(claims.aud, "https://oauth2.googleapis.com/token"); // never the file's token_uri
    assert.equal(claims.iss, "x@p.iam.gserviceaccount.com");
  } finally { await new Promise((ok) => tokenSrv.close(ok)); }
  writeFileSync(sa, JSON.stringify({ type: "external_account" }));
  await assert.rejects(googleAccessToken({ env: { GOOGLE_APPLICATION_CREDENTIALS: sa } }), /print-access-token/);
});

test("--upload flag: needs the matching format, known targets only, aws-eusc refused, absent = no upload", () => {
  const seen = (o: Record<string, string>) => new Map<string, string | true>(Object.entries(o));
  const asff = { "--format": "asff", "--out": "/tmp/o", "--asff-account": "123456789012", "--asff-region": "eu-west-1" };
  assert.equal(exportArgsFrom(seen(asff), "/", {})!.upload, undefined);
  assert.deepEqual(exportArgsFrom(seen({ ...asff, "--upload": "securityhub" }), "/", {})!.upload, ["securityhub"]);
  assert.throws(() => exportArgsFrom(seen({ ...asff, "--upload": "scc" }), "/", {}), /--upload scc needs --format scc/);
  assert.throws(() => exportArgsFrom(seen({ "--format": "sarif", "--out": "/tmp/o", "--upload": "securityhub" }), "/", {}), /needs --format asff/);
  assert.throws(() => exportArgsFrom(seen({ ...asff, "--upload": "s3" }), "/", {}), ExportArgsError);
  assert.throws(() => exportArgsFrom(seen({ ...asff, "--asff-region": "eusc-de-east-1", "--upload": "securityhub" }), "/", {}), /aws-eusc/);
  assert.equal(securityHubHost("aws-cn", "cn-north-1"), "securityhub.cn-north-1.amazonaws.com.cn");
  assert.equal(securityHubHost("aws-eusc", "eusc-de-east-1"), undefined);
});

test("xwatch check: no network call without --upload; with --upload and no login, it fails before any request", async () => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-up-")));
  const app = join(tmp, "app");
  mkdirSync(app);
  writeFileSync(join(app, "package.json"), JSON.stringify({ name: "a", dependencies: { express: "4.0.0" } }));
  writeFileSync(join(app, "server.js"), "const express = require('express');\nconst app = express();\napp.get('/x', (req, res) => res.send(req.query.q));\napp.listen(3000);\n");
  execFileSync("git", ["init", "-q"], { cwd: app });
  execFileSync("git", ["-c", "user.email=a@b", "-c", "user.name=a", "add", "."], { cwd: app });
  execFileSync("git", ["-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "i"], { cwd: app });
  const calls: string[] = [];
  const spy = async (u: string) => { calls.push(String(u)); throw new Error("no network in this test"); };
  const realFetch = globalThis.fetch;
  globalThis.fetch = spy as unknown as typeof fetch;
  try {
    const env = { XWATCH_HOME: join(tmp, "home"), XWATCH_NO_TIPS: "1", AWS_SHARED_CREDENTIALS_FILE: join(tmp, "none"), AWS_CONFIG_FILE: join(tmp, "none") };
    const base = ["--repo", app, "--format", "asff", "--out", join(tmp, "out"), "--asff-account", "123456789012", "--asff-region", "eu-west-1"];
    const err: string[] = [];
    const io = { stdout: () => {}, stderr: (s: string) => { err.push(s); }, cwd: tmp };
    const seams = { homedir: () => tmp, fetch: spy as never, upload: { fetch: spy as never } };
    assert.equal(await runCheck(base, env, io, seams), 0, err.join(""));
    assert.deepEqual(calls, []);
    assert.equal(await runCheck([...base, "--upload", "securityhub"], env, io, seams), 2);
    assert.deepEqual(calls, []);
    assert.match(err.join(""), /no AWS credentials found/);
  } finally { globalThis.fetch = realFetch; }
});

test("xwatch check --upload: closes a vanished finding on a full run, and closes nothing when the AI reader failed or stopped at a cap, or no route was checked", async () => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-upc-")));
  const mk = (name: string, routes: boolean) => {
    const app = join(tmp, name);
    mkdirSync(app);
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "a", dependencies: { express: "4.0.0", ai: "4.0.0" } }));
    if (routes) writeFileSync(join(app, "server.js"), "const express = require('express');\nconst app = express();\napp.get('/x', (req, res) => res.send('ok'));\napp.listen(3000);\n");
    writeFileSync(join(app, "agent.ts"), "import { generateText } from 'ai';\nexport const go = (p: string) => generateText({ model, prompt: p });\n");
    execFileSync("git", ["init", "-q"], { cwd: app });
    commitAll(app);
    return app;
  };
  const full = mk("full", true), noRoutes = mk("none", false);
  const env = { XWATCH_HOME: join(tmp, "home"), XWATCH_NO_TIPS: "1", ...ENV_AWS, ...ghPush(tmp, "main") };
  const failed = async () => ({ filesRead: 0, entries: [], findings: [], notUnderstood: [{ file: ".", reason: "reader_failed" as const }] });
  const capped = async () => ({ filesRead: 1, entries: [{ kind: "model_call" as const, family: "openai", file: "a.ts", line: 1 }], findings: [], notUnderstood: [{ file: "b.ts", reason: "file_cap" as const }] });
  for (const [app, aiSurface, closes] of [[full, undefined, true], [full, failed, false], [full, capped, false], [noRoutes, undefined, false]] as const) {
    const m = await mock(hub([openHub("xwatch/gone", { "xwatch/repo": "acme/shop" })]));
    try {
      const err: string[] = [];
      const argv = ["--repo", app, "--repo-id", "acme/shop", "--format", "asff", "--out", join(tmp, `o-${Math.random()}`), "--asff-account", "123456789012", "--asff-region", "eu-west-1", "--upload", "securityhub"];
      const code = await runCheck(argv, { ...env, GITHUB_SHA: headOf(app) }, { stdout: () => {}, stderr: (s) => { err.push(s); }, cwd: tmp }, { homedir: () => tmp, upload: { endpoints: { securityhub: m.url } }, ...(aiSurface ? { aiSurface } : {}) });
      assert.equal(code, 0, err.join(""));
      const archived = m.seen.filter((s) => s.url === "/findings/import").flatMap((s) => s.body.Findings).filter((f: { RecordState: string }) => f.RecordState === "ARCHIVED");
      assert.equal(archived.length, closes ? 1 : 0, `${app} ${aiSurface ? "seam" : ""}: ${err.join("")}`);
      if (!closes) assert.match(err.join(""), /nothing was closed/);
    } finally { await m.close(); }
  }
});

test("close scope: only the default branch (or --close-fixed) closes; a pull-request run never does, not even with --close-fixed", async () => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-scope-")));
  const repo = join(tmp, "r");
  mkdirSync(repo);
  execFileSync("git", ["init", "-q"], { cwd: repo });
  commitAll(repo);
  const ok = async (env: Record<string, string | undefined>, flag = false) => (await closeScope(env, flag, repo)).ok;
  const lab = { GITLAB_CI: "true", CI_PIPELINE_SOURCE: "push", CI_COMMIT_SHA: headOf(repo) };
  assert.equal(await ok(ghPush(tmp, "main", "push", repo)), true);
  assert.equal(await ok({ ...ghPush(tmp, "main", "push", repo), GITHUB_EVENT_NAME: "schedule" }), true);
  assert.equal(await ok(ghPush(tmp, "feature", "push", repo)), false);
  assert.equal(await ok(ghPush(tmp, "main", "pull_request", repo)), false);
  assert.equal(await ok(ghPush(tmp, "main", "pull_request", repo), true), false); // never on a PR, even with the flag
  assert.equal(await ok(ghPush(tmp, "main", "pull_request_target", repo), true), false);
  assert.equal(await ok({ ...ghPush(tmp, "main", "push", repo), GITHUB_EVENT_PATH: join(tmp, "missing.json") }), false); // unknown default branch
  assert.equal(await ok({ ...ghPush(tmp, "main", "push", repo), GITHUB_EVENT_PATH: undefined }), false);
  assert.equal(await ok({ ...lab, CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main" }), true);
  assert.equal(await ok({ ...lab, CI_COMMIT_BRANCH: "fix", CI_DEFAULT_BRANCH: "main" }), false);
  assert.equal(await ok({ ...lab, CI_DEFAULT_BRANCH: "main", CI_PIPELINE_SOURCE: "merge_request_event" }, true), false);
  assert.equal(await ok({}), false); // a run outside CI: unknown ref
  assert.equal(await ok({}, true), true); // ... unless the caller says it is the default branch's full run
  for (const env of [{ BITBUCKET_PR_ID: "4" }, { TF_BUILD: "True", BUILD_REASON: "PullRequest" }, { CIRCLE_PULL_REQUEST: "https://x/1" }, { BUILDKITE_PULL_REQUEST: "7" }, { JENKINS_URL: "j", CHANGE_ID: "3" }]) {
    assert.ok(pullRequestRun(env), JSON.stringify(env));
    assert.equal(await ok(env, true), false, JSON.stringify(env));
  }
  assert.equal(pullRequestRun({ BUILDKITE_PULL_REQUEST: "false" }), undefined);
  assert.throws(() => exportArgsFrom(new Map<string, string | boolean>([["--format", "asff"], ["--out", "/o"], ["--asff-account", "123456789012"], ["--asff-region", "eu-west-1"], ["--close-fixed", true]]), "/", {}), /--close-fixed needs --upload/);
});

test("close scope is an allow-list: only push, schedule and workflow_dispatch (GitLab push, schedule, web) close, only when the scanned HEAD is the run's commit, and --close-fixed overrides neither (AUTO-SEC-W13H item 8)", async () => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-gate-")));
  const repo = join(tmp, "r"), other = join(tmp, "o");
  for (const r of [repo, other]) { mkdirSync(r); execFileSync("git", ["init", "-q"], { cwd: r }); commitAll(r); }
  commitAll(other); // a different commit
  const scope = (env: Record<string, string | undefined>, flag = false, top = repo) => closeScope(env, flag, top);
  const ok = async (env: Record<string, string | undefined>, flag = false, top = repo) => (await scope(env, flag, top)).ok;
  for (const ev of ["push", "schedule", "workflow_dispatch"]) {
    assert.equal(await ok(ghPush(tmp, "main", ev, repo)), true, ev);
    assert.equal(await ok(ghPush(tmp, "main", ev, repo), true), true, `${ev} + flag`);
  }
  for (const ev of ["pull_request", "pull_request_target", "pull_request_review", "workflow_run", "issue_comment", "merge_group", "release", "repository_dispatch", "something_new"]) {
    assert.equal(await ok(ghPush(tmp, "main", ev, repo)), false, ev);
    assert.equal(await ok(ghPush(tmp, "main", ev, repo), true), false, `${ev} must not close even with --close-fixed`);
  }
  const wr = await scope(ghPush(tmp, "main", "workflow_run", repo), true);
  assert.ok(!wr.ok && /workflow_run run never closes/.test(wr.why), JSON.stringify(wr));
  assert.equal(await ok({ ...ghPush(tmp, "main", "push", repo), GITHUB_EVENT_NAME: undefined }, true), false, "no event name");
  // the scanned HEAD must be GITHUB_SHA: another commit, a missing sha, a bad sha or a repo with no commit never close
  assert.equal(await ok(ghPush(tmp, "main", "push", other)), false, "HEAD != GITHUB_SHA");
  assert.equal(await ok(ghPush(tmp, "main", "push", other), true), false, "HEAD != GITHUB_SHA, even with --close-fixed");
  assert.equal(await ok(ghPush(tmp, "main", "push"), true), false, "no GITHUB_SHA");
  assert.equal(await ok({ ...ghPush(tmp, "main", "push"), GITHUB_SHA: "main" }, true), false, "not a sha");
  assert.equal(await ok({ ...ghPush(tmp, "main", "push", repo), GITHUB_SHA: headOf(repo).toUpperCase() }), true, "sha case does not matter");
  const empty = join(tmp, "e");
  mkdirSync(empty);
  execFileSync("git", ["init", "-q"], { cwd: empty });
  assert.equal(await ok(ghPush(tmp, "main", "push", repo), true, empty), false, "no HEAD commit");
  // GitLab: CI_PIPELINE_SOURCE allow-list and CI_COMMIT_SHA
  const lab = (src: string | undefined, sha = headOf(repo)) => ({ GITLAB_CI: "true", CI_PIPELINE_SOURCE: src, CI_COMMIT_SHA: sha, CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main" });
  for (const src of ["push", "schedule", "web"]) assert.equal(await ok(lab(src)), true, src);
  for (const src of ["merge_request_event", "external_pull_request_event", "api", "trigger", "pipeline", "parent_pipeline", "chat", undefined]) {
    assert.equal(await ok(lab(src), true), false, `GitLab ${src} must not close even with --close-fixed`);
  }
  assert.equal(await ok(lab("push", headOf(other)), true), false, "GitLab HEAD != CI_COMMIT_SHA");
  assert.equal(await ok({ ...lab("push"), CI_COMMIT_SHA: undefined }, true), false, "no CI_COMMIT_SHA");
});

/** A Security Hub that remembers: imports upsert by Id (RecordState from the body, else ACTIVE); GetFindings lists ACTIVE ones. */
function statefulHub() {
  const store = new Map<string, Record<string, any>>();
  const handler = (s: Seen) => {
    if (s.url === "/findings/import") {
      for (const f of s.body.Findings as Record<string, any>[]) store.set(f.Id, { ...f, RecordState: f.RecordState ?? "ACTIVE" });
      return { body: { SuccessCount: s.body.Findings.length, FailedCount: 0, FailedFindings: [] } };
    }
    if (s.url === "/findings") return { body: { Findings: [...store.values()].filter((f) => f.RecordState === "ACTIVE") } };
    return { status: 404, body: {} };
  };
  return { store, handler };
}

test("xwatch check --upload: a pull-request run closes nothing, and a later PR run that deletes the file leaves the default branch's finding open", async () => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-pr-")));
  const app = join(tmp, "app");
  mkdirSync(app);
  writeFileSync(join(app, "package.json"), JSON.stringify({ name: "a", dependencies: { express: "4.0.0", ai: "4.0.0" } }));
  writeFileSync(join(app, "server.js"), "const express = require('express');\nconst app = express();\napp.get('/x', (req, res) => res.send('ok'));\napp.listen(3000);\n");
  writeFileSync(join(app, "agent.ts"), "import { generateText } from 'ai';\nexport const go = (p: string) => generateText({ model, prompt: p });\n");
  execFileSync("git", ["init", "-q"], { cwd: app });
  commitAll(app);
  const h = statefulHub();
  const m = await mock(h.handler);
  try {
    const run = async (extraEnv: Record<string, string>, flags: string[] = []) => {
      const err: string[] = [];
      const argv = ["--repo", app, "--repo-id", "acme/shop", "--format", "asff", "--out", join(tmp, `o-${Math.random()}`), "--asff-account", "123456789012", "--asff-region", "eu-west-1", "--upload", "securityhub", ...flags];
      const code = await runCheck(argv, { XWATCH_HOME: join(tmp, "home"), XWATCH_NO_TIPS: "1", ...ENV_AWS, GITHUB_SHA: headOf(app), ...extraEnv }, { stdout: () => {}, stderr: (s) => { err.push(s); }, cwd: tmp }, { homedir: () => tmp, upload: { endpoints: { securityhub: m.url } } });
      assert.equal(code, 0, err.join(""));
      return err.join("");
    };
    const active = () => [...h.store.values()].filter((f) => f.RecordState === "ACTIVE" && /agent\.ts/.test(JSON.stringify(f.Resources)));
    await run(ghPush(tmp, "main")); // the default branch imports F
    assert.ok(active().length >= 1, "F imported");
    const before = active().map((f) => f.Id).sort();
    assert.match(await run(ghPush(tmp, "main", "pull_request")), /pull_request run never closes findings/); // a PR re-imports F
    rmSync(join(app, "agent.ts")); // a later PR deletes F's file
    assert.match(await run(ghPush(tmp, "main", "pull_request"), ["--close-fixed"]), /nothing was closed|never closes/);
    assert.deepEqual(active().map((f) => f.Id).sort(), before, "F is still open after PR runs");
    assert.match(await run(ghPush(tmp, "feature")), /not on the default branch \(main\)/);
    assert.deepEqual(active().map((f) => f.Id).sort(), before, "a feature-branch push closes nothing either");
    assert.match(await run(ghPush(tmp, "main", "workflow_run"), ["--close-fixed"]), /workflow_run run never closes findings/);
    assert.deepEqual(active().map((f) => f.Id).sort(), before, "a workflow_run (even with --close-fixed) closes nothing");
    assert.match(await run({ ...ghPush(tmp, "main"), GITHUB_SHA: "0".repeat(40) }), /HEAD is not GITHUB_SHA/);
    assert.deepEqual(active().map((f) => f.Id).sort(), before, "a checkout that is not the run's commit closes nothing");
    await run(ghPush(tmp, "main")); // the default branch itself no longer has it: now it closes
    assert.deepEqual(active(), []);
  } finally { await m.close(); }
});

test("Security Hub: a partial brain check (checked < sent) closes nothing; an online run keeps baseline findings open", async () => {
  const list = fromLocal(findings(1), { repoId: REPO });
  for (const [close, open, closes] of [
    [{ ...OPEN, checked: 2, sent: 3 }, [openHub("xwatch/brain-gone", { "xwatch/origin": "brain" })], 0],
    [{ ...OPEN, checked: 3, sent: 3 }, [openHub("xwatch/brain-gone", { "xwatch/origin": "brain" })], 1],
    [{ ...OPEN, checked: 3, sent: 3, offline: false }, [openHub("xwatch/base-gone", { "xwatch/origin": "baseline" })], 0],
    [{ ...OPEN, checked: 3, sent: 3, offline: true }, [openHub("xwatch/base-gone", { "xwatch/origin": "baseline" })], 1],
  ] as [ClosePolicy, Record<string, unknown>[], number][]) {
    const m = await mock(hub(open));
    try {
      const rs = await uploadExports(list, args(), { repoId: REPO, run: "check", now: NOW, close }, { env: ENV_AWS, endpoints: { securityhub: m.url } });
      assert.equal(rs[0]!.closed, closes, JSON.stringify(close) + JSON.stringify(rs[0]));
      if (close.checked! < close.sent!) assert.match(rs[0]!.closeNote ?? "", /only 2 of 3 routes were checked/);
    } finally { await m.close(); }
  }
});

test("close-out: Not assessed files are compared in the stored form (whitespace, invisible characters, the 1024 cut); no usable file stays open", async () => {
  const long = "src/" + "d".repeat(1100) + ".ts";
  const stored = (f: string) => plainSafe(f).length > 1024 ? cut(plainSafe(f), 1024) : plainSafe(f); // what asff.ts writes
  for (const [raw, storedFile] of [
    ["src/a  b.ts", stored("src/a  b.ts")],
    ["src/​zw.ts", stored("src/​zw.ts")],
    [" src/edge.ts\t", stored(" src/edge.ts\t")],
    [long, stored(long)],
  ] as [string, string][]) {
    assert.notEqual(raw, storedFile);
    const m = await mock(hub([openHub("xwatch/na", {}, storedFile)]));
    try {
      const rs = await uploadExports(fromLocal(findings(1), { repoId: REPO }), args(), { repoId: REPO, run: "check", now: NOW, close: { ...OPEN, notAssessedFiles: new Set([raw]) } }, { env: ENV_AWS, endpoints: { securityhub: m.url } });
      assert.equal(rs[0]!.closed, 0, JSON.stringify(raw.slice(0, 40)));
    } finally { await m.close(); }
  }
  // a stored finding with no file stays open while anything is Not assessed; with nothing Not assessed it closes
  for (const [na, closes] of [[new Set(["src/x.ts"]), 0], [new Set<string>(), 1]] as [Set<string>, number][]) {
    const nofile = { ...openHub("xwatch/nofile", {}), Resources: [{ Type: "Other", Id: "xwatch:r", Details: { Other: {} } }] };
    const m = await mock(hub([nofile]));
    try {
      const rs = await uploadExports(fromLocal(findings(1), { repoId: REPO }), args(), { repoId: REPO, run: "check", now: NOW, close: { ...OPEN, notAssessedFiles: na } }, { env: ENV_AWS, endpoints: { securityhub: m.url } });
      assert.equal(rs[0]!.closed, closes);
    } finally { await m.close(); }
  }
});

test("Google SCC close-out sets closeNote when pagination hits MAX_PAGES", async () => {
  const src = "organizations/1/sources/2";
  const list = fromLocal(findings(1), { repoId: REPO });
  let listCalls = 0;
  const m = await mock((s) => {
    if (s.method === "PATCH") return { body: {} };
    if (s.method === "GET" && s.url.startsWith(`/v1/${src}/findings?`)) {
      listCalls++;
      return { body: { listFindingsResults: [], nextPageToken: `p${listCalls}` } };
    }
    return { status: 404, body: {} };
  });
  try {
    const a: ExportArgs = { formats: ["scc"], out: "/tmp/o", onlyProven: false, scc: { source: src }, upload: ["scc"] };
    const rs = await uploadExports(list, a, { repoId: REPO, run: "check", now: NOW, close: OPEN }, { env: { GOOGLE_OAUTH_ACCESS_TOKEN: "tok" }, endpoints: { scc: m.url } });
    assert.equal(listCalls, 200);
    assert.equal(rs[0]!.closeNote, "more than 200000 open findings: only the first pages were closed");
  } finally { await m.close(); }
});
