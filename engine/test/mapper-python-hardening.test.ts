/**
 * The Python pack's fix round (review XW-PY of PR #8): one regression per finding.
 *
 *   • bounded work: self-including routers, include chains, unclosed brackets and nested decorators finish fast;
 *   • false "protected" is worse than false "unprotected": a hook that guards only some paths, docstrings, attribute
 *     reads, optional sign-in and a client-supplied user_id never make a route look guarded or owner-scoped;
 *   • every route summarised or listed: Starlette Route / Mount lists and app.mount(...) are listed as not assessed;
 *   • file caps per language, dependency tags from fixed lists only, skipped .py files only in Python apps.
 * All in memory through mapFiles (no git, no HOME, nothing executed).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";
import type { MapResult } from "../src/mapper/map.ts";
import { planReads } from "../src/mapper/files.ts";
import { PY_DEP_TAGS } from "../src/mapper/lang/python/manifest.ts";
import { DEPS as LOCAL_DEPS } from "../src/mapper/summary-v1.ts";
import { DEPS as WIRE_DEPS } from "../src/brain/schema-v1.ts";

type F = { path: string; text: string };
const req = (pkgs: string): F => ({ path: "requirements.txt", text: pkgs.split(" ").join("\n") + "\n" });
const lines = (...l: string[]) => l.join("\n") + "\n";

function factsOf(r: MapResult, method: string, path: string) {
  for (const [h, t] of r.handles) if (t.method === method && t.path === path) return r.summary.routes.find((x) => x.h === h)!;
  assert.fail(`route ${method} ${path} not mapped; have: ${[...r.handles.values()].map((t) => `${t.method} ${t.path}`).join(", ")}`);
}
function timed<T>(budgetMs: number, what: string, fn: () => T): T {
  const t0 = performance.now();
  const out = fn();
  const ms = performance.now() - t0;
  assert.ok(ms < budgetMs, `${what} took ${ms.toFixed(0)} ms (budget ${budgetMs} ms)`);
  return out;
}

/* ------------------------------------------------------------- bounded work ------------------------------------------------------------- */

test("B1: a router included into itself, or a wide include chain, maps in milliseconds", () => {
  const self = lines(
    "from fastapi import FastAPI, APIRouter",
    "app = FastAPI()",
    "r = APIRouter()",
    ...Array.from({ length: 12 }, () => "r.include_router(r)"),
    "app.include_router(r)",
    "@r.get('/x')",
    "def x():",
    "    return 1",
  );
  const r = timed(1000, "12 self-includes", () => mapFiles([req("fastapi"), { path: "main.py", text: self }]));
  // the app mount resolves; the cycle is listed, never guessed
  assert.ok([...r.handles.values()].some((h) => h.path === "/x"));
  assert.ok(r.coverage.some((c) => c.reason === "mount_unresolved"));

  const chain = ["from fastapi import FastAPI, APIRouter", "app = FastAPI()"];
  for (let i = 0; i < 12; i++) chain.push(`r${i} = APIRouter(prefix="/p${i}")`);
  for (let i = 0; i < 11; i++) for (let k = 0; k < 6; k++) chain.push(`r${i + 1}.include_router(r${i}, prefix="/k${k}")`);
  chain.push("app.include_router(r11)", "@r0.get('/leaf')", "def leaf():", "    return 1");
  const c = timed(1000, "12-router chain, 6 includes each", () => mapFiles([req("fastapi"), { path: "main.py", text: lines(...chain) }]));
  assert.ok(c.summary.routes.length > 0 && c.summary.routes.length <= 8, "at most MAX_MOUNTS mounts per route");
});

test("H1: unclosed brackets and nested decorators stay linear (128 KB each)", () => {
  const head = "from flask import Flask\napp = Flask(__name__)\n";
  const big = (unit: string) => head + unit.repeat(Math.ceil((128 * 1024) / unit.length));
  const cases: [string, string][] = [
    ["def a( repeated", big("def a(\n")],
    ["@x.y( repeated", big("@x.y(\n")],
    ["include_router( repeated", big("app.include_router(\n")],
    ["register_blueprint( repeated", big("app.register_blueprint(\n")],
    ["nested closed decorators", head + "@app.get(\n".repeat(8000) + ")".repeat(8000) + "\ndef f():\n    return 1\n"],
    ["urlpatterns with an unclosed path(", "urlpatterns = [" + "path('a/', include(".repeat(10000)],
  ];
  for (const [what, text] of cases) timed(2000, what, () => mapFiles([req("flask django"), { path: "app.py", text }]));
});

test("H1: a url file including itself under many prefixes is bounded", () => {
  const urls = "from django.urls import include, path\nurlpatterns = [\n" + Array.from({ length: 3000 }, (_, i) => `    path("a${i}/", include("urls")),`).join("\n") + "\n]\n";
  timed(5000, "3,000 self-includes", () => mapFiles([req("django"), { path: "urls.py", text: urls }]));
});

test("dependency aliases and optional-auth text stay bounded (self-referencing Annotated alias, 512 KB of optional=True)", () => {
  const n = 280;
  const alias = "B = Annotated[int, " + Array.from({ length: n }, () => "a: B").join(", ") + "]";
  const r = timed(2000, "self-referencing alias", () => mapFiles([req("fastapi"), { path: "main.py", text: lines(
    "from typing import Annotated", "from fastapi import FastAPI", "app = FastAPI()", alias,
    "@app.get('/x')", "def x(u: B):", "    return 1",
  ) }]));
  assert.notEqual(factsOf(r, "GET", "/x").guard, "none");
  const body = "    f(optional=True)\n".repeat(Math.floor((500 * 1024) / 21));
  timed(2000, "512 KB of optional=True", () => mapFiles([req("flask"), { path: "app.py", text: "from flask import Flask\napp = Flask(__name__)\n@app.get('/o')\ndef o():\n" + body }]));
});

/* ------------------------------------------------------- false "protected" ------------------------------------------------------- */

const flaskApp = (...body: string[]) => [req("flask"), { path: "app.py", text: lines("from flask import Flask, request, abort, g", "from flask_login import current_user", "app = Flask(__name__)", ...body) }];

test("B2: a hook that guards only /admin paths does not mark every route admin (or protected)", () => {
  const r = mapFiles(flaskApp(
    "@app.before_request",
    "def gate():",
    "    if request.path.startswith('/admin') and not current_user.is_admin:",
    "        abort(403)",
    "@app.get('/pub/<int:oid>')",
    "def pub(oid):",
    "    return {'oid': oid}",
  ));
  const f = factsOf(r, "GET", "/pub/:oid");
  assert.notEqual(f.guard, "admin");
  assert.notEqual(f.guard, "none", "the hook may still guard it: never a confident 'none'");
  assert.ok(!f.touches.includes("admin"));

  // an unconditional hook is a real guard for every route under it
  const u = mapFiles(flaskApp(
    "@app.before_request",
    "def gate():",
    "    if not current_user.is_admin:",
    "        abort(403)",
    "@app.get('/ops')",
    "def ops():",
    "    return 'x'",
  ));
  assert.equal(factsOf(u, "GET", "/ops").guard, "admin");

  // FastAPI http middleware only ever blocks a "none"
  const m = mapFiles([req("fastapi"), { path: "main.py", text: lines(
    "from fastapi import FastAPI, Request, HTTPException",
    "app = FastAPI()",
    "@app.middleware('http')",
    "async def mw(request: Request, call_next):",
    "    if not request.headers.get('authorization'):",
    "        raise HTTPException(401)",
    "    return await call_next(request)",
    "@app.get('/a')",
    "def a():",
    "    return 1",
  ) }]);
  assert.equal(factsOf(m, "GET", "/a").guard, "unknown");
});

test("H2: guard words in docstrings, strings and comments are not guards", () => {
  const r = mapFiles(flaskApp(
    "@app.get('/doc')",
    "def doc():",
    '    """Public. No login_required here; is_admin and IsAdminUser are not checked. x-api-key not needed."""',
    "    return {'msg': 'call verify_signature() and jwt_required first'}  # login_required",
  ));
  assert.equal(factsOf(r, "GET", "/doc").guard, "none");
});

test("H3: reading is_admin / is_staff as data is not an admin guard; a real check is", () => {
  const r = mapFiles(flaskApp(
    "@app.get('/who')",
    "def who():",
    "    u = load()",
    "    return {'is_admin': u.is_admin, 'staff': u.is_staff, 'email': u.email}",
    "@app.get('/ops')",
    "def ops():",
    "    if not current_user.is_admin:",
    "        abort(403)",
    "    return 'x'",
    "@app.get('/role')",
    "def role():",
    "    if current_user.role != 'admin':",
    "        return 'no', 403",
    "    return 'x'",
  ));
  assert.notEqual(factsOf(r, "GET", "/who").guard, "admin");
  assert.equal(factsOf(r, "GET", "/ops").guard, "admin");
  assert.equal(factsOf(r, "GET", "/role").guard, "admin");
});

test("H4: a client-supplied user_id (query, path or body) is never an owner check; a signed-in identity is", () => {
  const r = mapFiles([req("fastapi"), { path: "main.py", text: lines(
    "from fastapi import FastAPI, Depends",
    "from fastapi.security import OAuth2PasswordBearer",
    "app = FastAPI()",
    "scheme = OAuth2PasswordBearer(tokenUrl='t')",
    "def current(token: str = Depends(scheme)):",
    "    user = jwt.decode(token, KEY, algorithms=['HS256'])",
    "    if not user:",
    "        raise HTTPException(status_code=401)",
    "    return user",
    "@app.get('/orders')",
    "def e(user_id: int):",
    "    return db.query(Order).filter_by(user_id=user_id).all()",
    "@app.get('/orders/{oid}')",
    "def one(oid: int, me=Depends(current)):",
    "    return db.query(Order).filter(Order.id == oid, Order.owner_id == me.id).first()",
  ) }]);
  assert.notEqual(factsOf(r, "GET", "/orders").ownerCheck, "yes");
  const one = factsOf(r, "GET", "/orders/:oid");
  assert.equal(one.ownerCheck, "yes");
  assert.equal(one.guard, "session", "Depends(fn) that verifies the token its security scheme hands over is a sign-in check");

  const f = mapFiles(flaskApp(
    "@app.get('/mine')",
    "def mine():",
    "    return Order.query.filter_by(user_id=request.args['user_id']).all()",
    "@app.get('/mine2')",
    "def mine2():",
    "    return Order.query.filter_by(user_id=current_user.id).all()",
  ));
  assert.notEqual(factsOf(f, "GET", "/mine").ownerCheck, "yes");
  assert.equal(factsOf(f, "GET", "/mine2").ownerCheck, "yes");
});

test("M2: optional sign-in is not 'session' (and still never 'none')", () => {
  const r = mapFiles([req("fastapi flask-jwt-extended"), { path: "main.py", text: lines(
    "from typing import Optional",
    "from fastapi import FastAPI, Depends",
    "from fastapi.security import HTTPBearer",
    "from .auth import get_current_user_optional, get_current_user",
    "app = FastAPI()",
    "soft = HTTPBearer(auto_error=False)",
    "@app.get('/a')",
    "def a(u=Depends(get_current_user_optional)):",
    "    return 1",
    "@app.get('/b')",
    "def b(cred=Depends(soft)):",
    "    return 1",
    "@app.get('/c')",
    "def c(u: Optional[User] = Depends(get_current_user)):",
    "    return 1",
    "@app.get('/d')",
    "def d(cred=Depends(HTTPBearer(auto_error=False))):",
    "    return 1",
  ) }]);
  for (const p of ["/a", "/b", "/c", "/d"]) assert.equal(factsOf(r, "GET", p).guard, "unknown", p);

  const j = mapFiles([req("flask flask-jwt-extended"), { path: "app.py", text: lines(
    "from flask import Flask",
    "from flask_jwt_extended import jwt_required",
    "app = Flask(__name__)",
    "@app.get('/feed')",
    "@jwt_required(optional=True)",
    "def feed():",
    "    return 'x'",
  ) }]);
  assert.equal(factsOf(j, "GET", "/feed").guard, "unknown");
});

test("M3: Depends(oauth2_scheme) alone takes any text for a token, so it is no sign-in check; an unresolved Depends blocks a 'none'; get_db does not", () => {
  const r = mapFiles([req("fastapi"), { path: "main.py", text: lines(
    "from typing import Annotated",
    "from fastapi import FastAPI, Depends",
    "from fastapi.security import OAuth2PasswordBearer, HTTPBearer, APIKeyHeader",
    "from somepkg import opaque",
    "app = FastAPI()",
    "oauth2_scheme = OAuth2PasswordBearer(tokenUrl='token')",
    "security = HTTPBearer()",
    "key = APIKeyHeader(name='k')",
    "def get_db():",
    "    db = Session()",
    "    try:",
    "        yield db",
    "    finally:",
    "        db.close()",
    "def get_current_user(token: str = Depends(oauth2_scheme)):",
    "    return token",
    "CurrentUser = Annotated[dict, Depends(get_current_user)]",
    "@app.get('/t')",
    "def t(token: str = Depends(oauth2_scheme)):",
    "    return 1",
    "@app.get('/s')",
    "def s(c=Depends(security)):",
    "    return 1",
    "@app.get('/k')",
    "def k(v=Depends(key)):",
    "    return 1",
    "@app.get('/alias')",
    "def alias(user: CurrentUser):",
    "    return 1",
    "@app.get('/opaque')",
    "def op(x=Depends(opaque)):",
    "    return 1",
    "@app.get('/db')",
    "def dbr(db=Depends(get_db)):",
    "    return 1",
  ) }]);
  for (const path of ["/t", "/s", "/k", "/alias"]) assert.equal(factsOf(r, "GET", path).guard, "unknown", path);
  assert.equal(factsOf(r, "GET", "/opaque").guard, "unknown");
  assert.equal(factsOf(r, "GET", "/db").guard, "none");
});

test("M5 + L3: a global auth middleware blocks 'none' (Django's stock middleware does not); AllowAny under it is not 'none'", () => {
  const fa = mapFiles([req("fastapi"), { path: "main.py", text: lines(
    "from fastapi import FastAPI",
    "from .mw import AuthMiddleware",
    "app = FastAPI()",
    "app.add_middleware(AuthMiddleware)",
    "@app.get('/a')",
    "def a():",
    "    return 1",
  ) }]);
  assert.equal(factsOf(fa, "GET", "/a").guard, "unknown");

  const dj = (middleware: string[], view = "def v(request):\n    return 1\n") => mapFiles([
    req("django djangorestframework"),
    { path: "manage.py", text: "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'conf.base')\n" },
    { path: "conf/base.py", text: `ROOT_URLCONF = 'urls'\nMIDDLEWARE = [${middleware.map((m) => `'${m}'`).join(", ")}]\n` },
    { path: "urls.py", text: "from django.urls import path\nfrom views import v\nurlpatterns = [path('v/', v)]\n" },
    { path: "views.py", text: "from django.views.decorators.http import require_GET\nfrom rest_framework.decorators import api_view, permission_classes\nfrom rest_framework.permissions import AllowAny\n" + view },
  ]);
  const stock = ["django.contrib.sessions.middleware.SessionMiddleware", "django.contrib.auth.middleware.AuthenticationMiddleware"];
  const getView = "@require_GET\ndef v(request):\n    return 1\n";
  assert.equal(factsOf(dj(stock, getView), "GET", "/v").guard, "none");
  assert.equal(factsOf(dj([...stock, "accounts.middleware.RequireLoginMiddleware"], getView), "GET", "/v").guard, "unknown", "custom MIDDLEWARE via DJANGO_SETTINGS_MODULE");
  const allowAny = "@api_view(['GET'])\n@permission_classes([AllowAny])\ndef v(request):\n    return 1\n";
  assert.equal(factsOf(dj(stock, allowAny), "GET", "/v").guard, "none");
  assert.equal(factsOf(dj([...stock, "django.contrib.auth.middleware.LoginRequiredMiddleware"], allowAny), "GET", "/v").guard, "unknown");
});

test("L4: self.request.user elsewhere in a class is not an owner check for a handler that does not use it", () => {
  const r = mapFiles([
    req("django djangorestframework"),
    { path: "urls.py", text: "from django.urls import path\nfrom views import ItemView\nurlpatterns = [path('items/<int:pk>/', ItemView.as_view())]\n" },
    { path: "views.py", text: lines(
      "from rest_framework.views import APIView",
      "from rest_framework.permissions import IsAuthenticated",
      "class ItemView(APIView):",
      "    permission_classes = [IsAuthenticated]",
      "    def perform_create(self, serializer):",
      "        serializer.save(owner=self.request.user)",
      "    def get(self, request, pk):",
      "        return Item.objects.get(pk=pk)",
    ) },
  ]);
  assert.notEqual(factsOf(r, "GET", "/items/:pk").ownerCheck, "yes");
});

/* ------------------------------------------------------- every route listed ------------------------------------------------------- */

test("M4: Starlette Route / Mount lists and app.mount(...) are listed as not assessed, never dropped", () => {
  const r = mapFiles([req("starlette"), { path: "app.py", text: lines(
    "from starlette.applications import Starlette",
    "from starlette.routing import Route, Mount",
    "from fastapi import FastAPI",
    "async def home(request):",
    "    return 1",
    "routes = [Route('/', home), Mount('/static', app=None)]",
    "app = FastAPI()",
    "app.mount('/sub', other)",
    "import requests",
    "s = requests.Session()",
    "s.mount('https://', adapter)",
    "web = Starlette()",
    "web.mount('/m', other)",
  ) }]);
  const why = r.coverage.map((c) => `${c.line}:${c.reason}`);
  assert.deepEqual(why, ["6:unparsed_export", "6:unparsed_export", "8:unparsed_export", "13:unparsed_export"], "requests' Session.mount is not a route");
});

/* --------------------------------------------------------- files and deps --------------------------------------------------------- */

test("M1: Python files have their own cap; JS / TS files are never pushed out", () => {
  const js = Array.from({ length: 5 }, (_, i) => `web/src/f${i}.ts`);
  const py = Array.from({ length: 5 }, (_, i) => `backend/app/m${i}.py`);
  const plan = planReads(["package.json", "requirements.txt", ...py, ...js], 4, 3);
  assert.deepEqual(plan.read.filter((p) => !p.endsWith(".py") && p !== "requirements.txt"), ["package.json", "web/src/f0.ts", "web/src/f1.ts", "web/src/f2.ts"]);
  assert.deepEqual(plan.read.filter((p) => p.endsWith(".py") || p === "requirements.txt"), ["requirements.txt", "backend/app/m0.py", "backend/app/m1.py"]);
  assert.equal(plan.capped.length, 2 + 3);
  // with no Python at all, the JS plan is exactly the old single sorted list
  const only = planReads(js, 4, 3);
  assert.deepEqual(only.read, [...js].sort().slice(0, 4));
});

test("L1: every Python dependency tag is a wire or local DEPS member; bcrypt / psycopg / pyjwt map to their tags", () => {
  const known = new Set<string>([...WIRE_DEPS, ...LOCAL_DEPS]);
  for (const [pkg, tag] of Object.entries(PY_DEP_TAGS)) assert.ok(known.has(tag), `${pkg} -> ${tag} is in no DEPS list`);
  const r = mapFiles([req("flask bcrypt psycopg2-binary pyjwt acme-internal"), { path: "app.py", text: "from flask import Flask\napp = Flask(__name__)\n" }]);
  assert.deepEqual(r.summary.deps.filter((d) => ["bcrypt", "pg", "jsonwebtoken"].includes(d)).sort(), ["bcrypt", "jsonwebtoken", "pg"]);
  assert.ok(!JSON.stringify(r.summary).includes("acme"));
});

test("L2: a skipped .py file is a coverage gap only in a Python app", () => {
  const skipped = [{ path: "scripts/huge.py", reason: "file_too_large" as const }];
  const jsOnly = mapFiles([
    { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0" } }) },
    { path: "server.js", text: `import express from "express";\nconst app = express();\napp.get("/x", (req, res) => res.send("ok"));\n` },
  ], skipped);
  assert.ok(!jsOnly.coverage.some((c) => c.file === "scripts/huge.py"));
  const pyApp = mapFiles([req("flask"), { path: "app.py", text: "from flask import Flask\napp = Flask(__name__)\n" }], skipped);
  assert.ok(pyApp.coverage.some((c) => c.file === "scripts/huge.py"));
});
