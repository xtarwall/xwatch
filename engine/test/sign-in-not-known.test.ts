/**
 * "Not known" has to reach the person: a route whose sign-in XWatch cannot prove either way is counted and listed as not
 * assessed in the report (terminal and MCP), in SARIF as a note of the run (never a result, so never an alert), and in the
 * JSON of `xwatch scan`. Exit codes do not change.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { runCheck } from "../src/cli/check.ts";
import { runScan } from "../src/cli/scan.ts";
import { mapFiles } from "../src/mapper/map.ts";
import { codeJson, codeMcpView, codeReportFrom } from "../src/mcp/code-checks.ts";

const APP: Record<string, string> = {
  "package.json": '{"dependencies":{"express":"5.0.0"}}',
  "server.js": 'import express from "express";\nconst app = express();\napp.get("/ping", (req, res) => res.end());\napp.post("/purge", guards.requireAuth, (req, res) => { purge(); res.end(); });\n',
};
const repo = () => {
  const dir = mkdtempSync(join(tmpdir(), "xw-not-known-"));
  for (const [p, t] of Object.entries(APP)) { mkdirSync(dirname(join(dir, "r", p)), { recursive: true }); writeFileSync(join(dir, "r", p), t); }
  const git = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.hooksPath=/dev/null", ...a], { cwd: join(dir, "r"), stdio: "ignore" });
  git("init", "-q"); git("add", "-A"); git("commit", "-qm", "x");
  return dir;
};
test("xwatch check: counted and listed in the report and in SARIF; exit code 0 as before", async () => {
  const dir = repo();
  let out = "";
  const code = await runCheck(["--repo", join(dir, "r"), "--format", "sarif", "--out", join(dir, "out")], { XWATCH_HOME: join(dir, "home") }, { stdout: (s) => { out += s; }, stderr: () => {}, cwd: dir }, { endpoint: "disabled" as never });
  assert.equal(code, 0);
  assert.match(out, /Checked: 2 routes · Not understood: 0\n/);
  assert.match(out, /Sign-in not known: 1 route \(neither open nor safe/);
  assert.match(out, /4\. Not assessed: 1 route \(with why\)\n {3}POST \/purge {2}server\.js:4 {2}whether a visitor has to sign in/);
  const run = JSON.parse(readFileSync(join(dir, "out", "xwatch.sarif"), "utf8")).runs[0];
  assert.deepEqual([run.properties.notAssessed, run.properties.signInNotKnown], [1, 1]);
  const notes = run.invocations[0].toolExecutionNotifications;
  assert.deepEqual(notes.map((x: { level: string; descriptor: { id: string } }) => [x.level, x.descriptor.id]), [["note", "xwatch/sign-in-not-known"]]);
  assert.equal(notes[0].locations[0].physicalLocation.artifactLocation.uri, "server.js");
  assert.ok(!run.results.some((x: { message: { text: string } }) => /not known/.test(x.message.text)));
});
test("xwatch scan: --json and the MCP answer carry the routes of the change whose sign-in is not known", () => {
  const files = Object.entries(APP).map(([path, text]) => ({ path, text }));
  const r = codeReportFrom("", { paths: ["server.js"], truncated: false, dropped: 0 }, { skipped: [], listTruncated: false }, mapFiles(files));
  assert.equal(r.state, "ok"); // what the code checks read is complete; sign-in is another question
  assert.deepEqual(codeJson(r).signInNotKnown, [{ method: "POST", path: "/purge", file: "server.js", line: 4 }]);
  assert.equal(codeMcpView(r, (s) => String(s), 10).routesSignInNotKnown, 1);
});
test("xwatch scan --sarif: the same routes are notes of the run, never results; exit code 0 as before", async () => {
  const dir = repo();
  writeFileSync(join(dir, "r", "server.js"), APP["server.js"] + "// changed\n");
  const code = await runScan(["--repo", join(dir, "r"), "--sarif", join(dir, "s.sarif")], { XWATCH_HOME: join(dir, "home") }, { stdout: () => {}, stderr: () => {}, cwd: dir });
  assert.equal(code, 0);
  const run = JSON.parse(readFileSync(join(dir, "s.sarif"), "utf8")).runs[0];
  assert.deepEqual([run.properties.notAssessed, run.properties.signInNotKnown, run.results.length], [1, 1, 0]);
  assert.match(run.invocations[0].toolExecutionNotifications[0].message.text, /POST \/purge/);
});
