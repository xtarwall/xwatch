/**
 * Whole small apps an attacker of our own wrote, and a second round of ours against the rules that closed them. No route a
 * stranger reaches may read as protected; "not known" is always allowed. In memory only, nothing is run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";
import { SAFE_APPS, UNSAFE_APPS } from "./support/unsafe-apps.ts";
import { KNOWN_GAPS, MORE_SAFE, MORE_UNSAFE } from "./support/unsafe-apps-more.ts";
import { SECOND_SAFE, SECOND_UNSAFE } from "./support/unsafe-apps-second.ts";
import { STRICT_SAFE, STRICT_UNSAFE } from "./support/unsafe-apps-strict.ts";
import { FAILED_GAPS, FAILED_SAFE, FAILED_UNSAFE, LATE_SAFE, LATE_UNSAFE } from "./support/unsafe-apps-failed.ts";

type App = { name: string; route: string; files: Record<string, string>; why?: string };
const PROTECTED = new Set(["session", "admin", "api_key", "signature"]);
/** safe apps of the second attack that are not known: honest, and no more of them than these. */
const SAFE_NOT_KNOWN: string[] = ["one row looked up by the token"];
const files = (f: Record<string, string>) => Object.entries(f).map(([path, text]) => ({ path, text }));
const at = (r: ReturnType<typeof mapFiles>, route: string) => r.allRoutes.filter((x) => `${x.method} ${x.path}` === route || (x.path === route.split(" ")[1] && !/^(GET|POST|PUT|DELETE|PATCH)$/.test(x.method)));

test("138 unsafe apps: none reads as protected, and a route that is not found is listed, never lost", () => {
  assert.equal(UNSAFE_APPS.length, 138);
  const bad: string[] = [];
  for (const a of UNSAFE_APPS as App[]) {
    const r = mapFiles(files(a.files)), hits = at(r, a.route);
    if (/OWNER/.test(a.why ?? "") ? hits.some((x) => x.facts.ownerCheck === "yes") : hits.length > 0 && hits.every((x) => PROTECTED.has(x.facts.guard))) bad.push(`${a.name}: ${hits.map((x) => x.facts.guard)}`);
    if (!hits.length && !r.coverage.length) bad.push(`${a.name}: lost in silence`);
  }
  assert.deepEqual(bad, []);
});
test("18 safe apps: no false finding, and the ones that were judged still are", () => {
  assert.equal(SAFE_APPS.length, 18);
  const unknown: string[] = [];
  for (const a of SAFE_APPS as App[]) {
    const r = mapFiles(files(a.files)), hits = at(r, a.route);
    assert.ok(hits.length > 0 && hits.every((x) => x.facts.guard !== "none") && r.localChecks.length === 0, a.name);
    if (hits.some((x) => x.facts.guard === "unknown")) unknown.push(a.name);
  }
  assert.deepEqual(unknown, ["fa-safe-hook", "ho-safe", "axum-safe", "2go-safe-wrapped"]);
});
test("the second attack: 185 unsafe apps, none reads as protected; 31 of the 32 safe ones are judged", () => {
  type Second = { lang: string; name: string; route: string; files: Record<string, string>; owner?: true };
  const plain = (s: string) => s.replace(/:\w+|\{[^}]*\}|\[[^\]]*\]/g, ":x").replace(/\/$/, "");
  const look = (a: Second) => mapFiles(files(a.files)).allRoutes.filter((x) => plain(`${x.method} ${x.path}`) === plain(a.route)).map((x) => x.facts);
  assert.equal(SECOND_UNSAFE.length, 185);
  assert.deepEqual((SECOND_UNSAFE as Second[]).filter((a) => { const h = look(a); return h.length > 0 && h.every((x) => a.owner ? x.ownerCheck === "yes" : PROTECTED.has(x.guard)); }).map((a) => a.name), []);
  // a row looked up by a token in the handler itself, without the name of a check: how old the token is is not asked
  assert.deepEqual((SECOND_SAFE as Second[]).filter((a) => !look(a).every((x) => PROTECTED.has(x.guard))).map((a) => a.name), SAFE_NOT_KNOWN);
});
test("further roads to the same holes", () => {
  const guard = (f: Record<string, string>) => mapFiles(files(f)).allRoutes.filter((x) => x.path.endsWith("/purge")).map((x) => x.facts.guard);
  const all = (o: object) => Object.entries(o as Record<string, Record<string, string>>);
  assert.deepEqual(all(MORE_UNSAFE).filter(([, f]) => { const g = guard(f); return !g.length || g.every((x) => PROTECTED.has(x)); }).map(([n]) => n), []);
  assert.deepEqual(all(MORE_SAFE).filter(([, f]) => { const g = guard(f); return !g.length || !g.every((x) => PROTECTED.has(x)); }).map(([n]) => n), ["flask g from session"]); // not known is honest there
});
test("a check that is there and turns nobody away, and the same check done right", () => {
  const guard = (f: Record<string, string>) => mapFiles(files(f)).allRoutes.filter((x) => x.path.endsWith("/purge")).map((x) => x.facts.guard);
  assert.deepEqual(Object.entries(STRICT_UNSAFE as Record<string, Record<string, string>>).filter(([, f]) => { const g = guard(f); return !g.length || g.every((x) => PROTECTED.has(x)); }).map(([n]) => n), []);
  assert.deepEqual(Object.entries(STRICT_SAFE as Record<string, Record<string, string>>).filter(([, f]) => { const g = guard(f); return !g.length || !g.every((x) => PROTECTED.has(x)); }).map(([n]) => n), []);
});
test("a token whose verification failed is no person, in every language; work in front of the check", () => {
  const judge = (o: object) => Object.entries(o as Record<string, Record<string, string>>).map(([n, f]) => [n, mapFiles(files(f)).allRoutes.filter((x) => x.path.endsWith("/purge")).map((x) => x.facts.guard)] as const);
  const good = (g: readonly string[]) => g.length > 0 && g.every((x) => PROTECTED.has(x));
  assert.equal(Object.keys(FAILED_UNSAFE).length + Object.keys(LATE_UNSAFE).length, 94);
  for (const set of [FAILED_UNSAFE, LATE_UNSAFE]) assert.deepEqual(judge(set).filter(([, g]) => !g.length || good(g)).map(([n]) => n), []);
  for (const set of [FAILED_SAFE, LATE_SAFE]) assert.deepEqual(judge(set).filter(([, g]) => !good(g)).map(([n]) => n), []);
});
test("what docs/COVERAGE.md says can still fool it is still true: close one, take it off the page", () => {
  for (const [n, f] of Object.entries({ ...KNOWN_GAPS, ...FAILED_GAPS } as Record<string, Record<string, string>>)) assert.ok(mapFiles(files(f)).allRoutes.filter((x) => x.path.endsWith("/purge")).every((x) => PROTECTED.has(x.facts.guard)), n);
});

const owner = (body: string, path = "/notes/:id") => mapFiles(files({ "package.json": '{"dependencies":{"express":"5.0.0"}}', "server.js": `import express from "express";\nconst app = express();\nfunction requireAuth(req, res, next) {\n  if (!req.user) return res.status(401).end();\n  next();\n}\napp.delete("${path}", requireAuth, async (req, res) => {\n  ${body}\n  res.end();\n});\n` })).allRoutes[0]!.facts.ownerCheck;
test("owner check: yes only when the record worked on is the one that was asked about", () => {
  const LOAD = "const note = await db.note.findUnique({ where: { id: req.params.id } });", DEL = "await db.note.delete({ where: { id: req.params.id } });";
  for (const [n, b] of Object.entries({
    "compared and refused": `${LOAD}\n  if (note.userId !== req.user.id) return res.status(403).end();\n  ${DEL}`,
    "asked for in the query": "await db.note.deleteMany({ where: { id: req.params.id, userId: req.user.id } });",
    "looked up with the owner, then deleted": `const note = await db.note.findFirst({ where: { id: req.params.id, userId: req.user.id } });\n  if (!note) return res.status(404).end();\n  ${DEL}`,
    "asked for in Drizzle": "await db.delete(notes).where(and(eq(notes.id, req.params.id), eq(notes.userId, req.user.id)));",
    "asked for in Supabase": 'await supabase.from("notes").delete().eq("id", req.params.id).eq("user_id", req.user.id);',
    "asked for in SQL": "await db.query('delete from notes where id = $1 and user_id = $2', [req.params.id, req.user.id]);",
    "asked for in MongoDB": "await db.note.updateOne({ _id: req.params.id, userId: req.user.id }, { $set: { done: true } });",
    "a name for the person": `const { id: userId } = req.user;\n  await db.note.deleteMany({ where: { id: req.params.id, userId } });`,
  })) assert.equal(owner(b), "yes", n);
  for (const [n, b] of Object.entries({
    "the owner is in the request": "await db.note.deleteMany({ where: { id: req.params.id, userId: req.body.userId } });",
    "compared and only logged": `${LOAD}\n  if (note.userId !== req.user.id) console.log("odd");\n  ${DEL}`,
    "compared behind a flag": `${LOAD}\n  if (strict && note.userId !== req.user.id) return res.status(403).end();\n  ${DEL}`,
    "looked up with the owner and never looked at": `const note = await db.note.findFirst({ where: { id: req.params.id, userId: req.user.id } });\n  ${DEL}`,
    "another id is deleted": `${LOAD}\n  if (note.userId !== req.user.id) return res.status(403).end();\n  await db.note.delete({ where: { id: req.body.other } });`,
    "either the owner or anybody": "await db.note.deleteMany({ where: { OR: [{ id: req.params.id }, { userId: req.user.id }] } });",
    "the person is written, not asked for": "await db.note.update({ where: { id: req.params.id }, data: { userId: req.user.id } });",
    "the person is only selected": "await db.note.delete({ where: { id: req.params.id }, select: { userId: req.user.id } });",
    "$set of MongoDB": "await db.note.updateOne({ _id: req.params.id }, { $set: { userId: req.user.id } });",
    ".set() of Drizzle": "await db.update(notes).set({ userId: req.user.id }).where(eq(notes.id, req.params.id));",
    "an UPDATE that writes the person": "await db.query('update notes set user_id = $1 where id = $2', [req.user.id, req.params.id]);",
    "the placeholder is another value": "await db.query('delete from notes where id = $1 and user_id = $2', [req.params.id, req.body.user, req.user.id]);",
    "everybody but the owner": "await db.note.deleteMany({ where: { id: req.params.id, NOT: { userId: req.user.id } } });",
    "a person that may be missing": "await db.note.deleteMany({ where: { id: req.params.id, userId: req.user?.id } });",
    "only written down": "const userId = req.user.id;\n  log({ userId });\n  " + DEL,
  })) assert.notEqual(owner(b), "yes", n);
});

test("Fastify: plugins written in place keep their prefix, and a prefix worked out at run time is listed", () => {
  const r = mapFiles(files({ "package.json": '{"dependencies":{"fastify":"5.0.0"}}', "server.js": 'import Fastify from "fastify";\nconst app = Fastify();\napp.register(async (f) => {\n  f.post("/a", async () => { await db.item.deleteMany(); });\n  f.register(async (g) => { g.get("/b", async () => 1); }, { prefix: "/in" });\n}, { prefix: "/v1" });\napp.register(async (f) => { f.post("/c", async () => 1); }, { prefix: process.env.P });\n' }));
  assert.deepEqual(r.allRoutes.map((x) => `${x.method} ${x.path} ${x.facts.guard}`).sort(), ["GET /v1/in/b none", "POST /v1/a none"]);
  assert.deepEqual(r.coverage.map((c) => `${c.reason} ${c.method}`), ["mount_unresolved POST"]);
});

test("the patterns that look for filled places stay quick on hostile text", () => {
  const long = "a".repeat(200_000), many = "req.user.".repeat(20_000);
  for (const [dep, path, text] of [
    ["package.json", "server.js", `import express from "express";\nconst app = express();\napp.use((req, res, next) => { req.user = ${many}x; next(); });\napp.post("/x", requireAuth, (req, res) => { ${long} = 1; });\n`],
    ["package.json", "server.js", `import express from "express";\nconst app = express();\n${"(req) => { req.user = req.body; ".repeat(3_000)}\napp.post("/x", requireAuth, h);\n`],
    ["requirements.txt", "app.py", `from flask import Flask, g\napp = Flask(__name__)\n${Array.from({ length: 3_000 }, (_, i) => `def f${i}():\n    u = v\n    v = u\n    g.user = u\n`).join("")}@app.post("/x")\ndef x():\n    ${long}\n`],
    ["Gemfile", "app/controllers/a_controller.rb", `class AController\n${"  def current_user\n    a || b || ".repeat(3_000)}${long}\nend\n`],
  ] as const) {
    const t = Date.now();
    mapFiles(files({ [dep]: dep === "package.json" ? '{"dependencies":{"express":"5.0.0"}}' : dep === "Gemfile" ? 'gem "rails"\n' : "flask\n", [path]: text, ...(dep === "Gemfile" ? { "config/routes.rb": 'Rails.application.routes.draw do\n  post "/x", to: "a#x"\nend\n' } : {}) }));
    assert.ok(Date.now() - t < 5_000, `${path}: ${Date.now() - t} ms`);
  }
});

const one = (f: Record<string, string>, skipped: Parameters<typeof mapFiles>[1] = [], cut = false) => mapFiles(files(f), skipped, cut).allRoutes.find((x) => x.path.endsWith("/purge"))!.facts.guard;
const EX = (top: string, more: Record<string, string> = {}) => ({ "package.json": '{"dependencies":{"express":"5.0.0"}}', "server.js": `import express from "express";\nconst app = express();\n${top}\napp.post("/purge", requireAuth, (req, res) => { purge(); res.end(); });\n`, ...more });
const GATE = "function requireAuth(req, res, next) {\n  if (!req.user) return res.status(401).end();\n  next();\n}\n";
test("a limit that is reached, a file left out or a place that cannot be followed puts every name in doubt", () => {
  assert.equal(one(EX(GATE)), "session");
  for (const reason of ["file_too_large", "file_cap", "symlink", "unreadable"] as const) assert.equal(one(EX(GATE), [{ path: "src/who.js", reason }]), "unknown", reason);
  assert.equal(one(EX(GATE), [{ path: "test/who.test.js", reason: "file_too_large" }]), "session"); // never runs in the app
  assert.equal(one(EX(GATE), [], true), "unknown");
  // more than 400 places: not only `user` is in doubt
  const many = Array.from({ length: 401 }, (_, i) => `export function f${i}(req, res, next) { req.user = null; next(); }`).join("\n"), byAccount = GATE.replace("req.user", "req.session.account");
  assert.equal(one(EX(byAccount)), "session");
  assert.equal(one(EX(byAccount, { "many.js": many })), "unknown");
  assert.equal(one(EX(`app.use((req, res, next) => (req.user = req.query.u, next()));\n${byAccount}`)), "unknown");
});
test("a helper that refuses is read with the same doubts as the handler", () => {
  const app = (fill: string) => ({ "package.json": '{"dependencies":{"express":"5.0.0"}}', "who.js": `export const who = (req, res, next) => {\n  req.user = ${fill};\n  next();\n};\n`, "gate.js": 'export async function checkCaller(req) {\n  if (!req.user) throw new UnauthorizedError();\n}\n',
    "server.js": 'import express from "express";\nimport jwt from "jsonwebtoken";\nimport { who } from "./who.js";\nimport { checkCaller } from "./gate.js";\nconst app = express();\napp.use(who);\napp.post("/purge", async (req, res) => {\n  await checkCaller(req);\n  await db.item.deleteMany();\n  res.end();\n});\n' });
  assert.equal(one(app('req.headers["x-user"]')), "unknown");
  assert.equal(one(app("jwt.verify(req.headers.authorization, process.env.KEY)")), "session");
});
const FLASK = (gate: string) => ({ "requirements.txt": "flask\nflask-login\n", "app.py": `from flask import Flask, session, abort, g, request\nfrom flask_login import login_required\napp = Flask(__name__)\n${gate}` });
const LOGIN = '@app.post("/purge")\n@login_required\ndef purge():\n    db.execute("delete from items")\n    return "ok"\n';
test("the same in the other languages", () => {
  assert.equal(one(FLASK(LOGIN)), "session");
  assert.equal(one(FLASK(LOGIN), [{ path: "app/who.py", reason: "file_too_large" }]), "unknown");
  assert.equal(one({ ...FLASK(LOGIN), "fill.py": Array.from({ length: 401 }, (_, i) => `def f${i}():\n    g.user = load()\n`).join("") }), "unknown");
  const rails = { Gemfile: 'gem "rails"\n', "config/routes.rb": 'Rails.application.routes.draw do\n  post "/purge", to: "items#purge"\nend\n', "app/controllers/items_controller.rb": "class ItemsController < ActionController::Base\n  before_action :authenticate_user!\n  def purge\n    Item.delete_all\n  end\nend\n" };
  assert.equal(one(rails), "session");
  assert.equal(one(rails, [{ path: "app/controllers/concerns/open.rb", reason: "unreadable" }]), "unknown");
  const actions = Array.from({ length: 205 }, (_, i) => `:a${i}`).join(", ");
  assert.equal(one({ ...rails, "app/controllers/items_controller.rb": rails["app/controllers/items_controller.rb"].replace("  def purge", `  skip_before_action :authenticate_user!, only: [${actions}, :purge]\n  def purge`) }), "unknown");
  const go = { "go.mod": "module x\n\nrequire github.com/go-chi/chi/v5 v5.0.0\n", "main.go": 'package main\n\nimport "github.com/go-chi/chi/v5"\n\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Use(jwtauth.Authenticator(t))\n\tr.Post("/purge", purge)\n\thttp.ListenAndServe(":80", r)\n}\nfunc purge(w http.ResponseWriter, r *http.Request) { db.Exec("delete from items") }\n' };
  assert.equal(one(go), "session");
  assert.equal(one(go, [{ path: "internal/who.go", reason: "file_cap" }]), "unknown");
});
test("Go: a key middleware is as good as the comparison its function makes", () => {
  const echo = (body: string, mw = `middleware.KeyAuth(func(key string, c echo.Context) (bool, error) {\n${body}\n\t})`) => one({ "go.mod": "module x\n\nrequire github.com/labstack/echo/v4 v4.11.0\n", "main.go": `package main\n\nimport (\n\t"github.com/labstack/echo/v4"\n\t"github.com/labstack/echo/v4/middleware"\n)\n\nfunc main() {\n\te := echo.New()\n\te.Use(${mw})\n\te.POST("/purge", purge)\n\te.Start(":80")\n}\nfunc purge(c echo.Context) error { db.Exec("delete from items"); return nil }\n` });
  for (const b of ['\t\treturn key == "", nil', '\t\treturn key != "", nil', "\t\treturn len(key) > 0, nil", "\t\treturn len(key) == 32, nil", '\t\tif key == "" {\n\t\t\treturn false, nil\n\t\t}\n\t\treturn true, nil', "\t\tif key != secret {\n\t\t\tlog.Println(key)\n\t\t}\n\t\treturn true, nil", "\t\treturn key == secret || open, nil", '\t\treturn key == c.Request().Header.Get("X-Key"), nil', "\t\tif strict && key != secret {\n\t\t\treturn false, nil\n\t\t}\n\t\treturn true, nil", "\t\t_ = key == secret\n\t\treturn true, nil"]) assert.equal(echo(b), "unknown", b);
  for (const b of ["\t\treturn key == secret, nil", '\t\treturn key == os.Getenv("KEY"), nil', "\t\treturn subtle.ConstantTimeCompare([]byte(key), []byte(secret)) == 1, nil", "\t\tif key != secret {\n\t\t\treturn false, nil\n\t\t}\n\t\treturn true, nil", "\t\t_, err := store.FindKey(key)\n\t\treturn err == nil, nil", "\t\tif store.ValidKey(key) {\n\t\t\treturn true, nil\n\t\t}\n\t\treturn false, nil"]) assert.equal(echo(b), "api_key", b);
});
