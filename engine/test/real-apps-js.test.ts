/**
 * Express routers behind middleware, mounted without a path or built by a function, and sign-in checked by a helper the
 * handler calls first (real-apps, 1 Jan 2027). Each guarded shape has an unsafe twin. In memory only.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

const map = (dep: string, files: Record<string, string>) => mapFiles([{ path: "package.json", text: `{"dependencies":{"${dep}":"1.0.0"}}` }, ...Object.entries(files).map(([path, text]) => ({ path, text }))]);
const guards = (r: ReturnType<typeof map>) => Object.fromEntries(r.allRoutes.map((x) => [`${x.method} ${x.path}`, x.facts.guard]));

const shop = (use: string, inner = "") => guards(map("express", {
  "server.js": `const express = require("express");\nconst items = require("./items");\nconst { requireAuth } = require("./gate");\nconst app = express();\nfunction start() {\n  ${use}\n}\nstart();\n`,
  "gate.js": "exports.requireAuth = (req, res, next) => {\n  if (!req.user) return res.status(401).end();\n  next();\n};\n",
  "items.js": `const express = require("express");\nconst { requireAuth } = require("./gate");\nconst router = express.Router();\nrouter.post("/early", (req, res) => { wipe(); res.end(); });\n${inner}\nrouter.post("/wipe", (req, res) => { wipe(); res.end(); });\nmodule.exports = router;\n`,
}));

test("Express: a router mounted without a path is read; the guard in front of it, or above the route, counts", () => {
  assert.deepEqual(shop("app.use(items);"), { "POST /early": "none", "POST /wipe": "none" });
  assert.deepEqual(shop('app.use("/shop", requireAuth, items);'), { "POST /shop/early": "session", "POST /shop/wipe": "session" });
  assert.deepEqual(shop("app.use(items);", "router.use(requireAuth);"), { "POST /early": "unknown", "POST /wipe": "session" });
});

test("Express: a guard that runs only sometimes, only for a path, or on one of two mounts is not a sign-in check", () => {
  assert.equal(shop("app.use(items);", "if (process.env.LOCKED) {\n  router.use(requireAuth);\n}")["POST /wipe"], "unknown");
  assert.equal(shop("app.use(items);", 'router.use("/other", requireAuth);')["POST /wipe"], "unknown");
  assert.equal(shop("app.use(requireAuth, items);\n  app.use(items);")["POST /wipe"], "unknown");
});

test("Express: a router built and returned by a function is mounted where its result is used", () => {
  const r = map("express", {
    "server.ts": 'import express from "express";\nimport { createItems } from "./items";\nconst app = express();\nasync function start() {\n  const items = await createItems();\n  app.use("/v1", items);\n}\n',
    "items.ts": 'import express from "express";\nexport async function createItems() {\n  const items = express.Router();\n  items.post("/wipe", (req, res) => { wipe(); res.end(); });\n  return items;\n}\nexport async function other() {\n  const spare = express.Router();\n  spare.post("/spare", (req, res) => res.end());\n  return spare;\n}\n',
  });
  assert.deepEqual(guards(r), { "POST /v1/wipe": "none" });
  assert.deepEqual(r.coverage.map((c) => c.reason), ["mount_unresolved"]); // the one nobody mounts is listed
});

const next = (call: string, stop = "if (error) { return error(); }", helper = "if (!options?.skipAuth) {\n    auth = await checkAuth(request);\n    if (!auth) error = () => unauthorized();\n  }") => guards(map("next", {
  "src/lib/request.ts": `export async function readRequest(request: Request, schema?: any, options?: { skipAuth?: boolean }): Promise<any> {\n  let auth = null;\n  let error: any;\n  ${helper}\n  return { auth, error };\n}\n`,
  "src/app/api/keys/route.ts": `import { readRequest } from "@/lib/request";\nexport async function POST(request: Request) {\n  const { auth, error } = await ${call};\n  ${stop}\n  await save({ email: "x", password: "y" });\n  return Response.json({});\n}\n`,
}))["POST /api/keys"];

test("Next.js: a helper that checks the caller and answers 401 counts when the handler stops on its answer", () => {
  assert.equal(next("readRequest(request)"), "session");
  assert.equal(next("readRequest(request)", ""), "unknown"); // the answer is not used
  assert.equal(next("readRequest(request, null, { skipAuth: true })"), "unknown");
  assert.equal(next("readRequest(request)", undefined, "auth = 1;"), "none"); // the helper checks nobody
});

test("a sign-in or forgot-password route is not reported as unprotected; a route below it is", () => {
  const r = map("express", { "server.js": 'const express = require("express");\nconst app = express();\nconst h = (req, res) => { save(req.body.email); res.end(); };\napp.post("/forgot-password", h);\napp.post("/login", h);\napp.post("/register/members", h);\n' });
  assert.deepEqual(guards(r), { "POST /forgot-password": "unknown", "POST /login": "unknown", "POST /register/members": "none" });
});

test("thousands of routes, guards, mounts and class views map in a bounded time", () => {
  const n = 1500;
  const timed = (what: string, fn: () => unknown) => { const t = performance.now(); fn(); const ms = performance.now() - t; assert.ok(ms < 4000, `${what} took ${ms.toFixed(0)} ms`); };
  timed("express", () => map("express", { "server.js": `const express = require("express");\nconst app = express();\n${Array.from({ length: n }, (_, i) => `const r${i} = express.Router();\nr${i}.use(requireAuth);\nr${i}.post("/x", (req, res) => res.end());\napp.use("/p${i}", limit, r${i});`).join("\n")}\n` }));
  timed("express, one router", () => map("express", { "server.js": `const express = require("express");\nconst app = express();\n${Array.from({ length: n }, (_, i) => `app.use(mw${i});\napp.post("/x${i}", (req, res) => res.end());`).join("\n")}\n` }));
  timed("python", () => mapFiles([{ path: "requirements.txt", text: "fastapi\n" }, { path: "m.py", text: `from fastapi import APIRouter, Depends, FastAPI\nrouter = APIRouter()\n${Array.from({ length: n }, (_, i) => `@view(router)\nclass C${i}(${i ? `C${i - 1}` : "Base"}):\n    a${i} = Depends(x)\n    @router.post("/x${i}")\n    def x(self):\n        return 1\n`).join("")}` }]));
});
