/**
 * Whole small apps an attacker of our own wrote, and a second round of ours against the rules that closed them. No route a
 * stranger reaches may read as protected; "not known" is always allowed. In memory only, nothing is run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";
import { SAFE_APPS, UNSAFE_APPS } from "./support/unsafe-apps.ts";
import { MORE_SAFE, MORE_UNSAFE } from "./support/unsafe-apps-more.ts";

type App = { name: string; route: string; files: Record<string, string>; why?: string };
const PROTECTED = new Set(["session", "admin", "api_key", "signature"]);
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
test("further roads to the same holes", () => {
  const guard = (f: Record<string, string>) => mapFiles(files(f)).allRoutes.filter((x) => x.path.endsWith("/purge")).map((x) => x.facts.guard);
  const all = (o: object) => Object.entries(o as Record<string, Record<string, string>>);
  assert.deepEqual(all(MORE_UNSAFE).filter(([, f]) => { const g = guard(f); return !g.length || g.every((x) => PROTECTED.has(x)); }).map(([n]) => n), []);
  assert.deepEqual(all(MORE_SAFE).filter(([, f]) => { const g = guard(f); return !g.length || !g.every((x) => PROTECTED.has(x)); }).map(([n]) => n), ["flask g from session"]); // not known is honest there
});

const owner = (body: string, path = "/notes/:id") => mapFiles(files({ "package.json": '{"dependencies":{"express":"5.0.0"}}', "server.js": `import express from "express";\nconst app = express();\nfunction requireAuth(req, res, next) {\n  if (!req.user) return res.status(401).end();\n  next();\n}\napp.delete("${path}", requireAuth, async (req, res) => {\n  ${body}\n  res.end();\n});\n` })).allRoutes[0]!.facts.ownerCheck;
test("owner check: yes only when the record worked on is the one that was asked about", () => {
  const LOAD = "const note = await db.note.findUnique({ where: { id: req.params.id } });", DEL = "await db.note.delete({ where: { id: req.params.id } });";
  for (const [n, b] of Object.entries({
    "compared and refused": `${LOAD}\n  if (note.userId !== req.user.id) return res.status(403).end();\n  ${DEL}`,
    "asked for in the query": "await db.note.deleteMany({ where: { id: req.params.id, userId: req.user.id } });",
    "looked up with the owner, then deleted": `const note = await db.note.findFirst({ where: { id: req.params.id, userId: req.user.id } });\n  if (!note) return res.status(404).end();\n  ${DEL}`,
    "a name for the person": `const { id: userId } = req.user;\n  await db.note.deleteMany({ where: { id: req.params.id, userId } });`,
  })) assert.equal(owner(b), "yes", n);
  for (const [n, b] of Object.entries({
    "the owner is in the request": "await db.note.deleteMany({ where: { id: req.params.id, userId: req.body.userId } });",
    "compared and only logged": `${LOAD}\n  if (note.userId !== req.user.id) console.log("odd");\n  ${DEL}`,
    "compared behind a flag": `${LOAD}\n  if (strict && note.userId !== req.user.id) return res.status(403).end();\n  ${DEL}`,
    "looked up with the owner and never looked at": `const note = await db.note.findFirst({ where: { id: req.params.id, userId: req.user.id } });\n  ${DEL}`,
    "another id is deleted": `${LOAD}\n  if (note.userId !== req.user.id) return res.status(403).end();\n  await db.note.delete({ where: { id: req.body.other } });`,
    "either the owner or anybody": "await db.note.deleteMany({ where: { OR: [{ id: req.params.id }, { userId: req.user.id }] } });",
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
