/**
 * A route is called protected only when nobody unknown can reach its work. Every UNSAFE app in support/unsafe-twins.ts has
 * a check that looks real and is missing, optional, conditional, swallowed or too late: none of them may read as guarded.
 * Every SAFE one next to it must. Then the bounds: a repository made to be slow is read in a bounded time. In memory only.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";
import { holds } from "../src/mapper/flow.ts";
import { SAFE, UNSAFE } from "./support/unsafe-twins-more.ts";
import type { Twin } from "./support/unsafe-twins.ts";

const files = (f: Record<string, string>) => Object.entries(f).map(([path, text]) => ({ path, text }));
const PROTECTED = new Set(["session", "admin", "api_key", "signature"]);
const guardOf = (t: Twin) => {
  const r = mapFiles(files(t.files));
  const hit = r.allRoutes.find((x) => `${x.method} ${x.path}` === t.route);
  assert.ok(hit, `${t.lang}, ${t.name}: the route was not found (${JSON.stringify(r.coverage)})`);
  return hit.facts.guard;
};

for (const lang of ["js", "python", "go", "php", "java", "ruby", "csharp"] as const) {
  test(`${lang}: a check that does not hold is never called a sign-in check`, () => {
    const fooled = UNSAFE.filter((t) => t.lang === lang && t.point !== "14").map((t) => [`${t.point} ${t.name}`, guardOf(t), t.is] as const).filter(([, g, is]) => (is ? g === is : PROTECTED.has(g))); // `is`: that kind is never claimed
    assert.deepEqual(fooled, []);
  });
  test(`${lang}: a check that holds still counts`, () => {
    const lost = SAFE.filter((t) => t.lang === lang).map((t) => [`${t.point} ${t.name}`, guardOf(t), t.is] as const).filter(([, g, is]) => (is ? g !== is : !PROTECTED.has(g)));
    assert.deepEqual(lost, []);
  });
}

test("a path that ends in register or login is a way in only where strangers may come in", () => {
  for (const t of UNSAFE.filter((x) => x.point === "14")) assert.equal(guardOf(t), "none", t.name);
});

test("a `.use()` in front of a route never answers whose record it is", () => {
  const r = mapFiles(files({ "package.json": '{"dependencies":{"express":"5.0.0"}}', "server.js": 'const express = require("express");\nconst app = express();\napp.use(tag({ userId: 1 }));\napp.get("/notes/:id", (req, res) => { res.json(db.note.findUnique({ where: { id: req.params.id } })); });\n' }));
  assert.equal(r.allRoutes[0]!.facts.ownerCheck, "no");
});

const path = (dep: string, code: string) => mapFiles(files({ "requirements.txt": dep + "\n", "app.py": code })).localChecks.map((x) => x.kind);
test("Python: an annotation clears a path only where the framework converts by it", () => {
  const flask = (route: string, sig: string) => path("flask", `from flask import Flask\napp = Flask(__name__)\n@app.get("${route}")\ndef show(${sig}):\n    return open(f"/data/{name}").read()\n`);
  assert.deepEqual(flask("/<name>", "name: int"), ["path_traversal"]); // Flask ignores it
  assert.deepEqual(flask("/<int:name>", "name"), []); // the route's own converter does the work
  const fast = (sig: string) => path("fastapi", `from fastapi import FastAPI\napp = FastAPI()\n@app.get("/{name}")\ndef show(${sig}):\n    return open(f"/data/{name}").read()\n`);
  assert.deepEqual(fast("name: int"), []);
  assert.deepEqual(fast("name: str"), ["path_traversal"]);
});

const spring = (body: string) => mapFiles(files({ "src/Routes.java": `package shop;\nimport org.springframework.web.reactive.function.server.RouterFunction;\nimport org.springframework.web.reactive.function.server.ServerResponse;\npublic class Routes {\n${body}\n}\n` }));
test("Spring functional routes: a handler alone answers at its group's path; Kotlin's router block is listed, never lost", () => {
  const one = spring('  @Bean\n  RouterFunction<ServerResponse> r(Items items) {\n    return route().path("/items", b -> b.DELETE(request -> store.deleteAll())).build();\n  }');
  assert.deepEqual(one.allRoutes.map((x) => `${x.method} ${x.path}`), ["DELETE /items"]);
  const kt = mapFiles(files({ "src/Routes.kt": 'package shop\nimport org.springframework.web.reactive.function.server.RouterFunction\nimport org.springframework.web.reactive.function.server.coRouter\nclass Routes {\n  @Bean\n  fun r(h: Items) = coRouter {\n    POST("/wipe", h::wipe)\n    "/more".nest { DELETE("/x", h::gone) }\n  }\n}\n' }));
  assert.deepEqual(kt.coverage.map((c) => `${c.reason} ${c.method}`), ["mount_unresolved POST", "mount_unresolved DELETE"]);
});
test("Spring functional routes: every way a request hands over input is input", () => {
  for (const read of ['req.pathVariable("n")', 'req.param("n").get()', 'req.queryParams().getFirst("n")', 'req.headers().firstHeader("n")', 'req.cookies().getFirst("n")', "req.bodyToFlux(String.class)", 'req.pathVariables().get("n")']) {
    const r = spring(`  @Bean\n  RouterFunction<ServerResponse> r() {\n    return route().POST("/run", req -> {\n      String n = ${read};\n      Runtime.getRuntime().exec("ls " + n);\n      return ServerResponse.ok().build();\n    }).build();\n  }`);
    assert.deepEqual(r.localChecks.map((x) => x.kind), ["cmd_injection"], read);
  }
});

test("the reader of statements says no to what it cannot follow", () => {
  const js = (body: string) => holds(`async (req, res) => { ${body} }`, `async (req, res) => { ${body} }`, "js");
  assert.equal(js("if (!req.user) return res.status(401).end(); wipe();"), true);
  assert.equal(js("if (!req.user) return res.status(401).end(); wipe(;"), false); // brackets that do not match
  assert.equal(js("wipe();"), false);
  assert.equal(js(`if (!req.user) return res.status(401).end(); ${"if (a) {".repeat(60)}x();${"}".repeat(60)}`), false); // too deep
  assert.equal(js(`if (!req.user) return res.status(401).end(); ${"x();".repeat(20_000)}`), false); // too long
});

test("one hostile line cannot hold the reader: long chains, blanks, nested router blocks", () => {
  const body = (x: string) => `async (req, res) => { ${x}\n if (!req.user) return res.status(401).end(); wipe(); }`;
  const lines: Record<string, string> = {
    "a chain of a?.b?.": body(`x = ${"a?.b?.".repeat(4_000)}c`), "a chain of a!.": body(`${"a!.".repeat(10_000)}c`), "a chain of a->": body(`${"a->".repeat(10_000)}c`),
    "empty lines inside a statement": body(`x = ${"\n".repeat(40_000)}y`), "a word again and again": body(`x = ${"verify_".repeat(6_000)}`), "one long name": body(`${"a".repeat(50_000)} (`.slice(0, 50_000)), "blanks after a write": body(`x.delete${" ".repeat(50_000)}y`), "blanks after query": body(`db.query${" ".repeat(50_000)}y`),
    "query again and again": body("db.query(x);".repeat(3_000)), "many equal( )": body(`y = ${"equal(".repeat(300)}x${")".repeat(300)}`), "many names": body(Array.from({ length: 1_500 }, (_, i) => `const a${i} = req.body.b${i};`).join("\n")),
  };
  for (const lang of ["js", "php", "jvm", "kotlin", "csharp", "go", "python", "ruby"] as const) for (const [what, s] of Object.entries(lines)) { const t = performance.now(); holds(s, s, lang); const ms = performance.now() - t; assert.ok(ms < 1_500, `${lang}, ${what}: ${ms.toFixed(0)} ms`); }
  const t = performance.now();
  mapFiles(files({ "package.json": '{"dependencies":{"express":"5.0.0"}}', "a.js": `import express from "express";\nimport { requireAuth } from "./b.js";\nconst app = express();\napp.post("/x", requireAuth, h);\napp.post("/y", async (req, res) => { await requireAuth(req); });\n`, "b.js": `${`function${" ".repeat(3_000)}`.repeat(100)}\n` }));
  const nested = spring(`  Object r = ${"router { ".repeat(400)}${'GET("/x", h) '.repeat(400)}${"}".repeat(400)};`);
  assert.equal(nested.coverage.filter((c) => c.method === "GET").length, 400); // each verb once
  assert.ok(performance.now() - t < 3_000);
});

test("a repository made to be slow is read in a bounded time", () => {
  const n = 5000, R = (k: number, f: (i: number) => string) => Array.from({ length: k }, (_, i) => f(i)).join("\n");
  const long = "x".repeat(2_000_000), deep = "if (a) {".repeat(3000) + "x();" + "}".repeat(3000);
  const E = 'import express from "express";\nconst app = express();\n', P = '{"dependencies":{"express":"5.0.0"}}';
  const slow: Record<string, Record<string, string>> = {
    "5,000 routes behind 5,000 middlewares": { "package.json": P, "server.js": E + R(n, (i) => `app.use(mw${i});\napp.post("/x${i}", requireAuth, async (req, res) => { await check(req); wipe(); });`) },
    "routers built by functions": { "package.json": P, "server.js": E + R(2500, (i) => `function make${i}() {\n  const r${i} = express.Router();\n  r${i}.post("/x", (req, res) => res.end());\n  return r${i};\n}\napp.use("/p${i}", limit, make${i}());`) },
    "many awaited helpers": { "package.json": P, "server.js": E + R(400, (i) => `app.post("/x${i}", async (req, res) => {\n${R(200, (j) => `  const a${j} = await h${j}(req);`)}\n});`) },
    "deep nesting and a line of 2 MB": { "package.json": P, "server.js": `${E}app.post("/deep", async (req, res) => { const s = await getServerSession(); ${deep} });\napp.post("/long", async (req, res) => { const t = "${long}"; wipe(); });\n${"\n;{".repeat(50_000)}` },
    "5,000 constants in Python paths": { "requirements.txt": "fastapi\n", "m.py": `from fastapi import FastAPI\napp = FastAPI()\n${R(n, (i) => `C${i} = "/c${i}"`)}\n${R(n, (i) => `@app.post(f"{C${i}}/{C${(i * 7) % n}}")\ndef r${i}():\n    return 1`)}\n` },
    "a Go middleware with 3,000 open conditions": { "go.mod": "module shop\n\nrequire github.com/go-chi/chi/v5 v5.0.0\n", "main.go": `package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Use(requireAuth)\n\tr.Post("/x", h)\n\thttp.ListenAndServe(":1", r)\n}\nfunc h(w http.ResponseWriter, r *http.Request) {}\nfunc requireAuth(next http.Handler) http.Handler { return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n${"if ok == nil { a(); b()\n".repeat(3000)}${"}\n".repeat(3000)}\n}) }\n` },
    "Spring functional routes among 1,500 files": { "src/R.java": `package shop;\nimport org.springframework.web.reactive.function.server.RouterFunction;\nimport org.springframework.web.reactive.function.server.ServerResponse;\npublic class R {\n${"  @Bean\n".repeat(20_000)}  RouterFunction<ServerResponse> items(Items items) {\n    return route()\n${R(n, (i) => `.POST("/x${i}", items::m${i})`)}.build();\n  }\n}\n`, "src/Items.java": `package shop;\npublic class Items {\n${R(n, (i) => `  public Mono<ServerResponse> m${i}(ServerRequest request) { return store.deleteAll(); }`)}\n}\n`, ...Object.fromEntries(Array.from({ length: 1500 }, (_, i) => [`src/F${i}.java`, `package shop;\nclass F${i} {}\n`])) },
  };
  for (const [what, f] of Object.entries(slow)) { const t = performance.now(); mapFiles(files(f)); const ms = performance.now() - t; assert.ok(ms < 5_000, `${what} took ${ms.toFixed(0)} ms`); }
});
