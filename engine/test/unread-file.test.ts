/**
 * One file too large to read puts in doubt only what can depend on it. A generated file leaves the answers of the others
 * alone; the same file with one line that fills the place a check looks at, or that writes a check, does not. Each file is
 * in a real repo on disk, read the way `xwatch check` reads it. Nothing is run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { aside } from "../src/mapper/aside.ts";
import { mapRepo } from "../src/mapper/map.ts";

const APPS: Record<string, { files: Record<string, string>; big: string; row: string; bad: string[] }> = {
  go: {
    files: { "go.mod": "module depot\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n", "main.go": `package main\n\nimport (\n\t"github.com/gin-gonic/gin"\n\t"github.com/gin-contrib/sessions"\n)\n\nfunc requireAuth(c *gin.Context) {\n\tif sessions.Default(c).Get("user") == nil {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}\n\tc.Next()\n}\nfunc purge(c *gin.Context) {\n\tdb.Exec("delete from items")\n}\nfunc main() {\n\tr := gin.Default()\n\tr.Use(requireAuth)\n\tr.POST("/purge", purge)\n\tr.Run()\n}\n` },
    big: "messages.pb.go", row: 'func (x *Message) GetUserName() string { return "a user with a session" }\n',
    bad: ['func enter(c *gin.Context) { c.Set("user", c.Query("u")) }\n', "func requireAuthentication(c *gin.Context) {}\n", "func wire(r *gin.Engine) { r.Use(other) }\n"],
  },
  python: {
    files: { "requirements.txt": "flask\n", "app.py": 'from flask import Flask, session, abort\napp = Flask(__name__)\n@app.post("/purge")\ndef purge():\n    if not session.get("user_id"):\n        abort(401)\n    db.execute("delete from items")\n    return "ok"\n' },
    big: "tables.py", row: 'NAMES["user"] = "the user of a session"\n',
    bad: ['def enter():\n    session["user_id"] = request.args["u"]\n', "def login_required(f):\n    return f\n"],
  },
  js: {
    files: { "package.json": '{"dependencies":{"express":"5.0.0"}}', "server.js": 'import express from "express";\nconst app = express();\nfunction requireAuth(req, res, next) {\n  if (!req.user) return res.status(401).end();\n  next();\n}\napp.post("/purge", requireAuth, async (req, res) => {\n  await db.item.deleteMany({});\n  res.end();\n});\napp.listen(1);\n' },
    big: "messages.js", row: 'export const user_name = "the user of a session";\n',
    bad: ["export const enter = (req) => { req.user = req.query.u; };\n", "export function requireAuthAgain() {}\n"],
  },
};
const guard = async (files: Record<string, string>, link?: [string, string]) => {
  const dir = join(mkdtempSync(join(tmpdir(), "xw-aside-")), "r");
  for (const [p, t] of Object.entries(files)) { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), t); }
  if (link) symlinkSync(link[0], join(dir, link[1]));
  execFileSync("git", ["init", "-q"], { cwd: dir });
  const r = await mapRepo(dir, [dir]);
  return [r.allRoutes.find((x) => x.path === "/purge")!.facts.guard, r.coverage.length] as const;
};
test("a large file in which nothing can touch a sign-in check leaves the other answers alone", async () => {
  for (const [n, a] of Object.entries(APPS)) assert.deepEqual(await guard({ ...a.files, [a.big]: (n === "go" ? "package main\n" : "") + a.row.repeat(24_000) }), ["session", 1], n);
});
test("one line that fills the place, writes a check or adds a rule: everything in doubt again", async () => {
  for (const [n, a] of Object.entries(APPS)) for (const bad of a.bad) assert.equal((await guard({ ...a.files, [a.big]: (n === "go" ? "package main\n" : "") + a.row.repeat(24_000) + bad }))[0], "unknown", `${n}: ${bad}`);
});
test("a link to a file of the repo that is read opens no gap; a link out of it does", async () => {
  const a = APPS.python!;
  assert.equal((await guard({ ...a.files, "lib/names.py": "A = 1\n" }, ["lib/names.py", "names.py"]))[0], "session");
  assert.equal((await guard(a.files, ["/etc/hosts", "names.py"]))[0], "unknown");
});
test("looking through a large file stays quick on text made to be slow", () => {
  for (const x of ["def " + "verify".repeat(1_000_000), "c ".repeat(3_000_000), "func (".repeat(1_000_000), "g" + " ".repeat(6_000_000), ".Set(" + "a".repeat(6_000_000), "request.state.".repeat(400_000)]) { const t = process.cpuUsage(); aside(x); assert.ok(process.cpuUsage(t).user < 3_000_000, x.slice(0, 20)); }
});
