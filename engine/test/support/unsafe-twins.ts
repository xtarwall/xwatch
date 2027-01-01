/**
 * Small apps of our own whose sign-in check looks real and is not (UNSAFE), each next to a shape that does hold (SAFE).
 * Data only: never-too-trusting.test.ts reads them in memory; nothing here is ever run.
 * `point` is the number in the review the case answers, or "more" for a further way found while closing it.
 */
/** `is` = the kind of check that was really made, where another kind only stands beside it. */
export interface Twin { is?: string; lang: "js" | "python" | "go" | "php" | "java" | "ruby" | "csharp"; point: string; name: string; files: Record<string, string>; route?: string }
export type Add = (point: string, name: string, ...rest: string[]) => void;
export const list = (make: (...a: string[]) => { lang: Twin["lang"]; files: Record<string, string>; route?: string }, into: Twin[]): Add => (point, name, ...rest) => { into.push({ point, name, ...make(...rest) }); };
export const UNSAFE: Twin[] = [], SAFE: Twin[] = [];

/* ------------------------------------------------ JavaScript and TypeScript ------------------------------------------------ */

const GATE = `export function requireAuth(req, res, next) {\n  if (!req.user) return res.status(401).end();\n  next();\n}\nexport function requireNothing(req, res, next) {\n  next();\n}\n`;
/** Express: what stands above the route, the route's own middleware, the handler's body. */
export const express = (above: string, mid = "", body = "wipe();\n  res.end();", gate = GATE) => ({
  lang: "js" as const,
  files: {
    "package.json": '{"type":"module","dependencies":{"express":"5.0.0"}}',
    "gate.js": gate,
    "server.js": `import express from "express";\nimport cors from "cors";\nimport helmet from "helmet";\nimport { requireAuth } from "./gate.js";\nimport items from "./items.js";\nconst app = express();\n${above || "app.use(items);"}\napp.listen(1);\n`,
    "items.js": `import express from "express";\nimport { requireAuth } from "./gate.js";\nconst router = express.Router();\n${mid.startsWith("above:") ? mid.slice(6) : ""}\nrouter.post("/wipe", ${mid && !mid.startsWith("above:") ? mid + ", " : ""}async (req, res) => {\n  ${body}\n});\nexport default router;\n`,
  },
  route: "POST /wipe",
});
/** Next.js: the body of the handler, and what the helper file holds. */
export const next = (body: string, helper = "") => ({
  lang: "js" as const,
  files: {
    "package.json": '{"dependencies":{"next":"15.0.0"}}',
    "src/lib/gate.ts": helper || `export async function checkCaller(request: Request) {\n  const user = await getUser(request);\n  if (!user) throw new Response("no", { status: 401 });\n  return user;\n}\n`,
    "src/app/api/wipe/route.ts": `import { checkCaller, requireUser } from "@/lib/gate";\nimport { getServerSession } from "next-auth";\nexport async function POST(request: Request) {\n  ${body}\n  return Response.json({ ok: true });\n}\n`,
  },
  route: "POST /api/wipe",
});
{
  const bad = list(express, UNSAFE), ok = list(express, SAFE), badNext = list(next, UNSAFE), okNext = list(next, SAFE);
  const S401 = "return Response.json({ error: 1 }, { status: 401 });";
  // 9: a helper that throws 401, called where it does not protect
  badNext("9", "helper called in an if", "if (process.env.LOCKED) {\n    await checkCaller(request);\n  }\n  await db.item.deleteMany();");
  badNext("9", "helper called in a loop", "for (const x of list) {\n    await checkCaller(request);\n  }\n  await db.item.deleteMany();");
  badNext("9", "helper called in a try whose catch goes on", "try {\n    await checkCaller(request);\n  } catch (e) {\n    log(e);\n  }\n  await db.item.deleteMany();");
  badNext("9", "helper called after the write", "await db.item.deleteMany();\n  await checkCaller(request);");
  badNext("9", "helper with a catch of its own", "await checkCaller(request).catch(() => null);\n  await db.item.deleteMany();");
  okNext("9", "helper called first", "await checkCaller(request);\n  await db.item.deleteMany();");
  okNext("9", "helper inside a try that answers for everything", "try {\n    await checkCaller(request);\n    await db.item.deleteMany();\n  } catch (e) {\n    return Response.json({}, { status: 500 });\n  }");
  // 10: the name and the direction of the check behind a helper
  const TWO = `export async function checkCaller(request: Request) {\n  const auth = await getUser(request);\n  const body = await request.json();\n  let error = null;\n  if (!auth) error = () => unauthorized();\n  return { auth, body, error };\n}\n`;
  const two = (stop: string) => `const { auth, body, error } = await checkCaller(request);\n  ${stop}\n  await db.item.deleteMany();`;
  badNext("10", "stops when the body is missing", two(`if (!body) return error();`), TWO);
  badNext("10", "stops when the caller IS signed in", two(`if (auth) return Response.json({});`), TWO);
  badNext("10", "stops when there is NO error", two(`if (!error) return Response.json({});`), TWO);
  okNext("10", "stops on the error", two(`if (error) return error();`), TWO);
  okNext("10", "stops without a caller", two(`if (!auth) return error();`), TWO);
  // 11 and 15: what may count as a check in front of a router
  for (const [n, u] of [["cors", "cors({ origin: authOrigins, credentials: requireAuth })"], ["helmet", "helmet({ protect: true })"], ["body parser", "express.json({ verify: verifyToken })"], ["clerkMiddleware", "clerkMiddleware()"]]) bad("11", `${n} in front of a router`, `app.use(${u}, items);`);
  bad("11", "clerkMiddleware above the routes", "app.use(clerkMiddleware());\napp.use(items);");
  ok("11", "a known check in front of a router", "app.use(requireAuth, items);");
  bad("15", "an inline function that mentions a check", "app.use((req, res, next) => { if (req.path === '/x') return requireAuth(req, res, next); next(); });\napp.use(items);");
  bad("15", "unless", "app.use(requireAuth.unless({ path: ['/wipe'] }));\napp.use(items);");
  bad("15", "a check chosen by a flag", "app.use(process.env.OPEN ? pass : requireAuth);\napp.use(items);");
  bad("15", "a check that lets a missing user go on", "app.use(requireAuth);\napp.use(items);", "", undefined as never, "export function requireAuth(req, res, next) {\n  if (!req.headers.authorization) return next();\n  if (!valid(req.headers.authorization)) return res.status(401).end();\n  next();\n}\n");
  bad("15", "a check that checks nothing", "app.use(requireAuth);\napp.use(items);", "", undefined as never, "export function requireAuth(req, res, next) {\n  console.log(req.user);\n  next();\n}\n");
  bad("15", "a check that answers and still goes on", "app.use(items);", "requireAuth", undefined as never, "export function requireAuth(req, res, next) {\n  if (!req.user) res.status(401);\n  next();\n}\n");
  bad("15", "passport, optional", "app.use(items);", "passport.authenticate(['jwt', 'anonymous'], { session: false })");
  bad("15", "a check of the repo that is told to be optional", "app.use(items);", "requireAuth({ optional: true })");
  ok("15", "a check on the route itself", "app.use(items);", "requireAuth");
  ok("15", "passport on the route itself", "app.use(items);", "passport.authenticate('jwt', { session: false })");
  // 12: middleware that is there only sometimes
  bad("12", "if without braces", "app.use(items);", "above:if (process.env.LOCKED) router.use(requireAuth);");
  bad("12", "if without braces, next line", "app.use(items);", "above:if (process.env.LOCKED)\n  router.use(requireAuth);");
  bad("12", "else", "app.use(items);", "above:if (process.env.OPEN) {\n  log();\n} else router.use(requireAuth);");
  bad("12", "brace on the next line", "app.use(items);", "above:if (process.env.LOCKED)\n{\n  router.use(requireAuth);\n}");
  bad("12", "a condition joined with &&", "app.use(items);", "above:process.env.LOCKED && router.use(requireAuth);");
  ok("12", "always there", "app.use(items);", "above:router.use(requireAuth);");
  // more: inside the handler
  badNext("more", "the session is read and never looked at", "const session = await getServerSession();\n  await db.item.deleteMany();");
  badNext("more", "optional chain only", "const session = await getServerSession();\n  await db.item.deleteMany({ where: { by: session?.user?.id } });");
  badNext("more", "only a log line without a session", "const session = await getServerSession();\n  if (!session) console.warn('no session');\n  await db.item.deleteMany();");
  badNext("more", "checked after the write", `const session = await getServerSession();\n  await db.item.deleteMany();\n  if (!session) ${S401}`);
  badNext("more", "only in production", `const session = await getServerSession();\n  if (!session && process.env.NODE_ENV === "production") ${S401}\n  await db.item.deleteMany();`);
  badNext("more", "a flag of the request opens it", `const session = await getServerSession();\n  const preview = request.headers.get("x-preview");\n  if (!session && !preview) ${S401}\n  await db.item.deleteMany();`);
  badNext("more", "another variable is tested", `const session = await getServerSession();\n  const body = await request.json();\n  if (!body) ${S401}\n  await db.item.deleteMany();`);
  badNext("more", "the promise is tested, not the session", `const session = getServerSession();\n  if (!session) ${S401}\n  await db.item.deleteMany();`);
  badNext("more", "the wrong direction", `const session = await getServerSession();\n  if (session) ${S401}\n  await db.item.deleteMany();`);
  badNext("more", "a check inside a callback", "items.forEach(async (i) => {\n    await requireUser(request);\n  });\n  await db.item.deleteMany();");
  badNext("more", "a check that is not awaited", "requireUser(request);\n  await db.item.deleteMany();", "export async function requireUser(request: Request) {\n  const user = await getUser(request);\n  if (!user) throw new Response('no', { status: 401 });\n  return user;\n}\n");
  badNext("more", "a token that is only there", `const token = request.headers.get("authorization");\n  if (!token) ${S401}\n  const verifyToken = 1;\n  await db.item.deleteMany();`);
  badNext("more", "an error swallowed by an empty catch", "try {\n    jwt.verify(token, process.env.KEY);\n  } catch {}\n  await db.item.deleteMany();");
  badNext("more", "admin worked out and only shown", "const session = await getServerSession();\n  const isAdmin = session?.user?.role === 'admin';\n  await db.item.deleteMany();\n  log(isAdmin);");
  bad("more", "answers 401 and goes on", "app.use(items);", "", "if (!req.isAuthenticated()) res.status(401).end();\n  wipe();\n  res.end();");
  bad("more", "only for one method", "app.use(items);", "", "if (req.method === 'DELETE') {\n    if (!req.isAuthenticated()) return res.status(401).end();\n  }\n  wipe();\n  res.end();");
  bad("more", "signature worked out and not used", "app.use(items);", "", "const good = verifySignature(req);\n  wipe();\n  res.end();");
  badNext("more", "after a write with a name of its own", `const session = await getServerSession();\n  await burnEverything(request);\n  if (!session) ${S401}`);
  badNext("more", "check and write started together", "await Promise.all([requireUser(request), db.item.deleteMany()]);");
  badNext("more", "a guest stands in for a missing session", `const session = (await getServerSession()) ?? guest;\n  if (!session) ${S401}\n  await db.item.deleteMany();`);
  badNext("more", "the work sits in finally", `const session = await getServerSession();\n  try {\n    if (!session) ${S401}\n  } finally {\n    await db.item.deleteMany();\n  }`);
  badNext("more", "one case of a switch", `const session = await getServerSession();\n  switch (request.headers.get("x-mode")) {\n    case "strict":\n      if (!session) ${S401}\n      break;\n  }\n  await db.item.deleteMany();`);
  bad("more", "the check stands after the handler", "app.use(items);", "(req, res, next) => { wipe(); res.end(); next(); }, requireAuth, requireAuth");
  bad("more", "the check is the last argument", "app.use(items);", "above:router.post('/wipe', (req, res) => { wipe(); res.end(); }, requireAuth);");
  bad("more", "the check is mounted below the routes", "app.use(items);\napp.use(requireAuth);");
  badNext("more", "a write whose answer is kept", `const done = await burnEverything(request);\n  const session = await getServerSession();\n  if (!session) ${S401}\n  log(done);`);
  badNext("more", "only the error of the session is tested", `const { data, error } = await supabase.auth.getSession();\n  if (error) ${S401}\n  await db.item.deleteMany({ where: { by: data.session?.user.id } });`);
  bad("more", "one thing the caller sent equals another", "app.use(items);", "", "const verifyToken = 1;\n  if (req.headers.token !== req.body.token) return res.status(401).end();\n  wipe();\n  res.end();");
  bad("more", "only the shape of the token is tested", "app.use(items);", "", "const verifyToken = 1;\n  const token = req.headers.authorization;\n  if (!isString(token)) return res.status(401).end();\n  wipe();\n  res.end();");
  okNext("more", "session looked at first", `const session = await getServerSession();\n  if (!session?.user) ${S401}\n  await db.item.deleteMany();`);
  okNext("more", "session or its user missing", `const session = await getServerSession();\n  if (!session || !session.user) {\n    ${S401}\n  }\n  await db.item.deleteMany();`);
  okNext("more", "session and role", `const session = await getServerSession();\n  if (!session || session.user.role !== "admin") ${S401}\n  await db.item.deleteMany();`);
  okNext("more", "the whole work inside the good case", `const session = await getServerSession();\n  if (session) {\n    await db.item.deleteMany();\n    return Response.json({});\n  }\n  ${S401}`);
  ok("more", "answers 401 and returns", "app.use(items);", "", "if (!req.isAuthenticated()) return res.status(401).end();\n  wipe();\n  res.end();");
  ok("more", "answers 401, else works", "app.use(items);", "", "if (!req.isAuthenticated()) {\n    res.status(401).end();\n  } else {\n    wipe();\n    res.end();\n  }");
}
{
  // 14: a way in is quiet only where it is one
  const way = list((path: string) => ({ lang: "js", files: { "package.json": '{"dependencies":{"express":"5.0.0"}}', "server.js": `const express = require("express");\nconst app = express();\napp.post("${path}", (req, res) => { save(req.body.email, req.body.password); res.end(); });\n` }, route: `POST ${path}` }), UNSAFE);
  for (const p of ["/admin/register", "/internal/login", "/webhooks/register", "/users/:id/register"]) way("14", p, p);
}

/* ------------------------------------------------ Python ------------------------------------------------ */

export const fast = (dep: string, body = "    db.execute(\"delete from items\")\n    return {}", args = "who=Depends(signed_in)", head = "") => ({
  lang: "python" as const,
  files: {
    "requirements.txt": "fastapi\n",
    "app/main.py": `from fastapi import Depends, FastAPI, HTTPException, Request\nfrom fastapi.security import HTTPBearer, OAuth2PasswordBearer\nfrom .auth import get_current_user, verify_token\napp = FastAPI()\n${head}\n${dep}\n@app.post("/wipe")\nasync def wipe(request: Request, ${args}):\n${body}\n`,
  },
  route: "POST /wipe",
});
export const flask = (deco: string, body = "    db.session.execute(\"delete from items\")\n    return {}", head = "") => ({
  lang: "python" as const,
  files: { "requirements.txt": "flask\nflask-login\n", "app.py": `from flask import Flask, abort, request\nfrom flask_login import current_user, login_required\nfrom flask_jwt_extended import jwt_required, verify_jwt_in_request, get_jwt_identity\napp = Flask(__name__)\n${head}\n${deco || "@app.post(\"/wipe\")"}\ndef wipe():\n${body}\n` },
  route: "POST /wipe",
});
export const drf = (base: string, own: string, extra = "") => ({
  lang: "python" as const,
  files: {
    "requirements.txt": "django\ndjangorestframework\n",
    "site/settings.py": 'ROOT_URLCONF = "site.urls"\n',
    "site/urls.py": 'from django.urls import path\nfrom shop.views import Wipe\nurlpatterns = [path("wipe/", Wipe.as_view())]\n',
    "shop/bases.py": "from rest_framework.views import APIView\nfrom django.views import View\nfrom django.contrib.auth.mixins import LoginRequiredMixin, UserPassesTestMixin\nfrom rest_framework.permissions import AllowAny, IsAuthenticated\nclass Base(APIView):\n    permission_classes = [IsAuthenticated]\n",
    "shop/views.py": `from rest_framework.permissions import AllowAny, IsAuthenticated, IsAuthenticatedOrReadOnly\nfrom .bases import *\n${extra}\nclass Wipe(${base}):\n${own}    def post(self, request):\n        Item.objects.all().delete()\n        return None\n`,
  },
  route: "POST /wipe",
});
{
  const bad = list(fast, UNSAFE), ok = list(fast, SAFE), badF = list(flask, UNSAFE), okF = list(flask, SAFE), badD = list(drf, UNSAFE), okD = list(drf, SAFE);
  const dep = (b: string) => `def signed_in(request: Request):\n    token = request.cookies.get("sid")\n${b}`;
  bad("1", "a missing token passes", dep("    if token and not verify_token(token):\n        raise HTTPException(status_code=401)\n    return token\n"));
  bad("1", "refuses only a long token", dep("    if len(token or '') > 90:\n        raise HTTPException(status_code=401)\n    return token\n"));
  bad("1", "refuses only while a flag is on", dep("    if settings.LOCKED:\n        if token is None:\n            raise HTTPException(status_code=401)\n    return token\n"));
  bad("1", "the refusal is swallowed", dep("    try:\n        if token is None:\n            raise HTTPException(status_code=401)\n    except Exception:\n        pass\n    return token\n"));
  bad("1", "refuses a closed shop, not a stranger", dep("    if not shop_open():\n        raise HTTPException(status_code=401)\n    return token\n"));
  ok("1", "refuses a missing token", dep("    if token is None or not verify_token(token):\n        raise HTTPException(status_code=401)\n    return token\n"));
  ok("1", "refuses unless the token decodes", dep("    try:\n        user = jwt.decode(token, KEY)\n    except JWTError:\n        raise HTTPException(status_code=401)\n    return user\n"));
  badD("2", "annotated AllowAny on the nearer class", "Base", "    permission_classes: list = [AllowAny]\n");
  badD("2", "get_permissions of the nearer class", "Base", "    def get_permissions(self):\n        return [AllowAny()]\n");
  badD("2", "check_permissions emptied", "Base", "    def check_permissions(self, request):\n        return None\n");
  badD("2", "initial emptied", "Base", "    def initial(self, request, *args, **kwargs):\n        self.format_kwarg = None\n");
  badD("2", "dispatch written again", "LoginRequiredMixin, View", "    def dispatch(self, request, *args, **kwargs):\n        return View.dispatch(self, request, *args, **kwargs)\n");
  badD("more", "a decorator for the other method only", "View", "    page = 1\n", "from django.utils.decorators import method_decorator\nfrom django.contrib.auth.decorators import login_required\n@method_decorator(login_required, name=\"get\")");
  badD("more", "either permission is enough", "Base", "    permission_classes = [IsAuthenticated | AllowAny]\n");
  badD("more", "the mixin stands after the view", "View, LoginRequiredMixin", "    page = 1\n");
  badD("more", "a test that everyone passes", "UserPassesTestMixin, View", "    def test_func(self):\n        return True\n");
  okD("2", "the base's permission", "Base", "    page = 1\n");
  okD("2", "the mixin first", "LoginRequiredMixin, View", "    page = 1\n");
  okD("2", "dispatch that goes on to the mixin", "LoginRequiredMixin, View", "    def dispatch(self, request, *args, **kwargs):\n        return super().dispatch(request, *args, **kwargs)\n");
  const none = "request_id: str = ''";
  bad("more", "a well-known name on code that lets strangers in", "def current_active_user(request: Request):\n    return request.cookies.get('sid')\n", undefined as never, "who=Depends(current_active_user)");
  bad("more", "bearer without auto_error", "bearer = HTTPBearer(auto_error=False)\n", undefined as never, "cred=Depends(bearer)");
  bad("more", "password bearer without auto_error", "scheme = OAuth2PasswordBearer(tokenUrl='t', auto_error=False)\n", undefined as never, "cred=Depends(scheme)");
  bad("more", "not awaited and not looked at", "", "    get_current_user(request)\n    db.execute(\"delete from items\")\n    return {}", none);
  bad("more", "user read, never tested", "", "    user = await get_current_user(request)\n    db.execute(\"delete from items\")\n    return {}", none);
  badF("more", "decorator above the route", "@login_required\n@app.post(\"/wipe\")");
  badF("more", "optional token", "", "    verify_jwt_in_request(optional=True)\n    db.session.execute(\"delete from items\")\n    return {}");
  badF("more", "optional decorator", "@app.post(\"/wipe\")\n@jwt_required(optional=True)");
  badF("more", "error swallowed", "", "    try:\n        verify_jwt_in_request()\n    except Exception:\n        pass\n    db.session.execute(\"delete from items\")\n    return {}");
  badF("more", "after the write", "", "    db.session.execute(\"delete from items\")\n    if not current_user.is_authenticated:\n        abort(401)\n    return {}");
  badF("more", "only for one method", "", "    if request.method == \"DELETE\":\n        if not current_user.is_authenticated:\n            abort(401)\n    db.session.execute(\"delete from items\")\n    return {}");
  badF("more", "only outside debug", "", "    if not current_user.is_authenticated and not app.debug:\n        abort(401)\n    db.session.execute(\"delete from items\")\n    return {}");
  badF("more", "refuses a banned user only", "", "    if current_user.is_authenticated and not current_user.is_authenticated.fresh:\n        abort(401)\n    db.session.execute(\"delete from items\")\n    return {}");
  badF("more", "admin read, not tested", "", "    if current_user.is_admin and full():\n        abort(403)\n    db.session.execute(\"delete from items\")\n    return {}");
  okF("more", "decorator below the route", "@app.post(\"/wipe\")\n@login_required");
  okF("more", "tested first", "", "    if not current_user.is_authenticated:\n        abort(401)\n    db.session.execute(\"delete from items\")\n    return {}");
  okF("more", "token needed", "", "    verify_jwt_in_request()\n    db.session.execute(\"delete from items\")\n    return {}");
}

/* ------------------------------------------------ Go ------------------------------------------------ */

const GO_SAFE = "if r.Header.Get(\"X-Sid\") == \"\" || !verifyToken(r.Header.Get(\"X-Sid\")) {\n\t\t\tw.WriteHeader(http.StatusUnauthorized)\n\t\t\treturn\n\t\t}\n\t\tnext.ServeHTTP(w, r)";
/** net/http: the middleware's inside, how the router leaves the function, the handler's body. */
export const gohttp = (inner = GO_SAFE, last = "return requireAuth(mux)", body = "db.Exec(\"delete from items\")", route = "") => ({
  lang: "go" as const,
  files: {
    "go.mod": "module shop\n\nrequire example.com/x v1.0.0\n",
    "web.go": `package web\nimport (\n\t"net/http"\n\t"os"\n)\nfunc requireAuth(next http.Handler) http.Handler {\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\t\t${inner}\n\t})\n}\nfunc New() http.Handler {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc("POST /wipe", wipe)\n\t${last}\n}\nfunc wipe(w http.ResponseWriter, r *http.Request) {\n\t${body}\n}\n`,
  },
  route: route || "POST /wipe",
});
export const gin = (mw: string, use = "r.Use(requireAuth)", body = "db.Exec(\"delete from items\")") => ({
  lang: "go" as const,
  files: {
    "go.mod": "module shop\n\nrequire github.com/gin-gonic/gin v1.9.0\n",
    "main.go": `package main\nimport (\n\t"os"\n\t"github.com/gin-gonic/gin"\n)\nfunc requireAuth(c *gin.Context) {\n\t${mw}\n}\nfunc main() {\n\tr := gin.New()\n\t${use}\n\tr.POST("/wipe", wipe)\n\tr.Run()\n}\nfunc wipe(c *gin.Context) {\n\t${body}\n}\n`,
  },
  route: "POST /wipe",
});
const PB = `package gen\nimport (\n\t"net/http"\n\t"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"\n)\nfunc RegisterServer(mux *runtime.ServeMux) { mux.Handle(http.MethodPost, pattern_Notes_Wipe_0, func(w http.ResponseWriter, req *http.Request, p map[string]string) {}) }\nvar pattern_Notes_Wipe_0 = runtime.MustPattern(runtime.NewPattern(1, []int{2, 0, 2, 1}, []string{"wipe", "all"}, ""))\n`;
const grpc = (embed: string, req = "WipeRequest") => ({
  lang: "go" as const,
  files: {
    "go.mod": "module shop\n\nrequire github.com/grpc-ecosystem/grpc-gateway/v2 v2.0.0\n",
    "gen/notes.pb.gw.go": PB,
    "svc/svc.go": `package svc\nimport "context"\ntype Service struct {\n\tpb.${embed}\n\tstore Store\n}\nfunc (s *Service) Wipe(ctx context.Context, req *pb.${req}) (*pb.Empty, error) {\n\tuser, err := s.currentUser(ctx)\n\tif err != nil || user == nil { return nil, status.Errorf(codes.Unauthenticated, "sign in") }\n\treturn s.store.Wipe()\n}\n`,
  },
  route: "POST /wipe/all",
});
{
  const bad = list(gohttp, UNSAFE), ok = list(gohttp, SAFE), badG = list(gin, UNSAFE), okG = list(gin, SAFE), badP = list(grpc, UNSAFE), okP = list(grpc, SAFE);
  const u = undefined as never;
  ok("5", "the only way out is the check", u);
  bad("5", "also handed to http.Handle", u, "http.Handle(\"/open/\", mux)\n\treturn requireAuth(mux)");
  bad("5", "also mounted without its prefix", u, "root := http.NewServeMux()\n\troot.Handle(\"/raw/\", http.StripPrefix(\"/raw\", mux))\n\tgo http.ListenAndServe(\":9\", root)\n\treturn requireAuth(mux)", undefined, "POST /raw/wipe");
  bad("5", "also handed to a helper", u, "publish(mux)\n\treturn requireAuth(mux)");
  bad("6", "refuses only a wrong token", "tok := r.Header.Get(\"Authorization\")\n\t\tif tok != \"\" {\n\t\t\tif !verifyToken(tok) { http.Error(w, \"no\", 401); return }\n\t\t}\n\t\tnext.ServeHTTP(w, r)");
  bad("6", "refuses only a wrong token, one line", "tok := r.Header.Get(\"Authorization\")\n\t\tif tok != \"\" && !verifyToken(tok) { http.Error(w, \"no\", 401); return }\n\t\tnext.ServeHTTP(w, r)");
  badP("7", "the method of another service", "UnimplementedDraftsServer");
  badP("7", "another request type", "UnimplementedNotesServer", "DraftWipeRequest");
  okP("7", "the service's own method", "UnimplementedNotesServer");
  bad("more", "answers 401 and goes on", "if r.Header.Get(\"X-Sid\") == \"\" {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t}\n\t\tnext.ServeHTTP(w, r)");
  bad("more", "goes on first, checks after", "next.ServeHTTP(w, r)\n\t\tif !verifyToken(r.Header.Get(\"X-Sid\")) { http.Error(w, \"no\", 401); return }");
  bad("more", "only while a variable is set", "if os.Getenv(\"LOCKED\") != \"\" {\n\t\t\tif !verifyToken(r.Header.Get(\"X-Sid\")) { http.Error(w, \"no\", 401); return }\n\t\t}\n\t\tnext.ServeHTTP(w, r)");
  bad("more", "only for one method", "if r.Method == http.MethodDelete && !verifyToken(r.Header.Get(\"X-Sid\")) { http.Error(w, \"no\", 401); return }\n\t\tnext.ServeHTTP(w, r)");
  bad("more", "the error is dropped", "claims, _ := verifyToken(r)\n\t\t_ = claims\n\t\tif r.ContentLength > 9 { http.Error(w, \"no\", 401); return }\n\t\tnext.ServeHTTP(w, r)");
  bad("more", "handler: answer of the check ignored", u, "return mux", "requireLogin(w, r)\n\tdb.Exec(\"delete from items\")");
  bad("more", "handler: refuses without a return", u, "return mux", "user, ok := r.Context().Value(\"user\").(string)\n\tif !ok || user == \"\" { http.Error(w, \"no\", 401) }\n\tdb.Exec(\"delete from items\")");
  bad("more", "handler: checked after the write", u, "return mux", "db.Exec(\"delete from items\")\n\tuser, ok := r.Context().Value(\"user\").(string)\n\tif !ok || user == \"\" { http.Error(w, \"no\", 401); return }");
  bad("more", "handler: refuses only some signed-in users", u, "return mux", "user, _ := r.Context().Value(\"user\").(*User)\n\tif user != nil && user.Banned { http.Error(w, \"no\", 403); return }\n\tdb.Exec(\"delete from items\")");
  ok("more", "handler: refuses and returns", u, "return mux", "user, ok := r.Context().Value(\"user\").(string)\n\tif !ok || user == \"\" { http.Error(w, \"no\", 401); return }\n\tdb.Exec(\"delete from items\")");
  bad("more", "handler: refuses when the check found NO error", u, "return mux", "err := requireLogin(r)\n\tif err == nil { http.Error(w, \"no\", 401); return }\n\tdb.Exec(\"delete from items\")");
  bad("more", "handler: looks up someone, not the caller", u, "return mux", "me, _ := currentUser(r)\n\tuser, err := store.GetUser(ctx, r.FormValue(\"id\"))\n\tif err != nil { http.Error(w, \"no\", 404); return }\n\tif me != nil && me.Banned { http.Error(w, \"no\", 403); return }\n\tdb.Exec(\"delete from items\", user.ID)");
  bad("more", "handler: a form check that sounds like a user check", u, "return mux", "me, _ := currentUser(r)\n\tif err := ValidateUsername(r.FormValue(\"n\")); err != nil { http.Error(w, \"no\", 400); return }\n\tif me != nil && me.Banned { http.Error(w, \"no\", 403); return }\n\tdb.Exec(\"delete from items\")");
  badG("more", "gin: 401 without Abort", "if c.GetHeader(\"X-Sid\") == \"\" { c.JSON(401, nil); return }\n\tc.Next()");
  badG("more", "gin: Abort only in production", "if gin.Mode() == gin.ReleaseMode && c.GetHeader(\"X-Sid\") == \"\" { c.AbortWithStatus(401); return }\n\tc.Next()");
  badG("more", "gin: Use below the route", "if !verifyToken(c.GetHeader(\"X-Sid\")) { c.AbortWithStatus(401); return }\n\tc.Next()", "r.POST(\"/wipe\", wipe)\n\tr.Use(requireAuth)\n\tr = gin.New()");
  bad("more", "handler: the check runs in the background", u, "return mux", "go func() {\n\t\tif currentUser(r) == nil { http.Error(w, \"no\", 401); return }\n\t}()\n\tdb.Exec(\"delete from items\")");
  badG("more", "gin: Use below an if", "if !verifyToken(c.GetHeader(\"X-Sid\")) { c.AbortWithStatus(401); return }\n\tc.Next()", "if os.Getenv(\"LOCKED\") != \"\" { r.Use(requireAuth) }");
  badG("more", "gin: a helper that never aborts", "stop(c)\n\tc.Next()\n}\nfunc stop(c *gin.Context) {\n\tif !verifyToken(c.GetHeader(\"X-Sid\")) { c.JSON(401, nil) }");
  okG("more", "gin: Abort for every stranger", "if !verifyToken(c.GetHeader(\"X-Sid\")) { c.AbortWithStatus(401); return }\n\tc.Next()");
}

/* ------------------------------------------------ PHP ------------------------------------------------ */

const L_OK = "if (! $request->user()) { abort(401); }\n    return $next($request);";
/** Laravel: the route file, the middleware's handle(), the controller's body. */
export const laravel = (routes: string, handle = L_OK, body = "Item::query()->delete();", boot = "$middleware->alias(['member' => AuthenticateMember::class]);") => ({
  lang: "php" as const,
  files: {
    "composer.json": '{"require":{"laravel/framework":"^12.0"}}',
    "bootstrap/app.php": `<?php\nuse App\\Http\\Middleware\\AuthenticateMember;\nreturn Application::configure()\n  ->withRouting(web: __DIR__.'/../routes/web.php')\n  ->withMiddleware(function (Middleware $middleware): void { ${boot} })\n  ->create();\n`,
    "app/Http/Middleware/AuthenticateMember.php": `<?php\nnamespace App\\Http\\Middleware;\nclass AuthenticateMember {\n  public function handle(Request $request, Closure $next, string $mode = '') {\n    ${handle}\n  }\n}\n`,
    "routes/web.php": `<?php\nuse App\\Http\\Controllers\\WipeController;\n${routes}\n`,
    "app/Http/Controllers/WipeController.php": `<?php\nnamespace App\\Http\\Controllers;\nclass WipeController {\n  public function __invoke(Request $request) {\n    ${body}\n    return response()->noContent();\n  }\n}\n`,
  },
  route: "POST /wipe",
});
{
  const bad = list(laravel, UNSAFE), ok = list(laravel, SAFE), u = undefined as never;
  const M = "Route::post('wipe', WipeController::class)->middleware('member');", P = "Route::post('wipe', WipeController::class);";
  ok("16", "alias of a real check", M);
  ok("16", "group of a real check", "Route::middleware('member')->group(function () { Route::post('wipe', WipeController::class); });");
  bad("16", "refuses only a wrong token", M, "if ($request->bearerToken() && ! $this->verifyToken($request->bearerToken())) { abort(401); }\n    return $next($request);");
  bad("16", "refuses only inside a flag", M, "if (config('app.locked')) {\n      if (! $request->user()) { abort(401); }\n    }\n    return $next($request);");
  bad("16", "only with a condition beside it", M, "if (! $request->user() && app()->isProduction()) { abort(401); }\n    return $next($request);");
  bad("16", "goes on first, checks after", M, "$response = $next($request);\n    if (! $request->user()) { abort(401); }\n    return $response;");
  bad("16", "the refusal is caught", M, "try {\n      if (! $request->user()) { throw new AuthenticationException(); }\n    } catch (\\Throwable $e) {\n      report($e);\n    }\n    return $next($request);");
  bad("16", "a mode lets everyone in", M, "if ($mode === 'open') { return $next($request); }\n    if (! $request->user()) { abort(401); }\n    return $next($request);");
  bad("16", "refuses a wrong shop, not a stranger", M, "abort_unless($request->user() || $request->has('preview'), 401);\n    return $next($request);");
  bad("16", "the group is emptied of its check", "Route::middleware('inside')->withoutMiddleware('member')->group(function () { Route::post('wipe', WipeController::class); });", u, u, "$middleware->alias(['member' => AuthenticateMember::class]); $middleware->group('inside', ['member']);");
  bad("16", "taken off the route again", "Route::middleware('member')->group(function () { Route::post('wipe', WipeController::class)->withoutMiddleware('member'); });");
  bad("16", "taken off by its class", "Route::middleware('member')->group(function () { Route::post('wipe', WipeController::class)->withoutMiddleware(\\App\\Http\\Middleware\\AuthenticateMember::class); });");
  bad("more", "controller asks for sign-in for other actions only", P, u, "Item::query()->delete();\n  }\n  public function __construct() {\n    $this->middleware('auth')->except('__invoke');");
  bad("16", "named but only for guests", "Route::post('wipe', WipeController::class)->middleware('guest');");
  bad("more", "handler: result ignored", P, u, "Auth::check();\n    Item::query()->delete();");
  bad("more", "handler: after the write", P, u, "Item::query()->delete();\n    if (! Auth::check()) { abort(401); }");
  bad("more", "handler: answer without return", P, u, "if (! Auth::check()) { response()->json([], 401); }\n    Item::query()->delete();");
  bad("more", "handler: only for one method", P, u, "if ($request->isMethod('delete')) {\n      if (! Auth::check()) { abort(401); }\n    }\n    Item::query()->delete();");
  bad("more", "handler: caught", P, u, "try {\n      if (! Auth::check()) { abort(401); }\n    } catch (\\Throwable $e) {\n    }\n    Item::query()->delete();");
  bad("more", "handler: a condition beside it", P, u, "if (! Auth::check() && config('app.locked')) { abort(401); }\n    Item::query()->delete();");
  ok("more", "handler: refuses first", P, u, "if (! Auth::check()) { abort(401); }\n    Item::query()->delete();");
}

/* ------------------------------------------------ Java ------------------------------------------------ */

export const spring = (body: string, anno = "", rules = "", args = "HttpServletRequest request, Principal principal") => ({
  lang: "java" as const,
  files: {
    "pom.xml": `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>${rules || anno ? "<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency>" : ""}</dependencies></project>`,
    "src/main/java/shop/Items.java": `package shop;\nimport org.springframework.web.bind.annotation.*;\nimport org.springframework.security.access.prepost.PreAuthorize;\n@RestController\npublic class Items {\n  ${anno}\n  @PostMapping("/wipe")\n  public ResponseEntity<Void> wipe(${args}) {\n    ${body}\n    return ResponseEntity.ok().build();\n  }\n}\n`,
    ...(rules ? { "src/main/java/shop/Security.java": `package shop;\nimport org.springframework.security.config.annotation.web.builders.HttpSecurity;\n@Configuration\n${rules.includes("PROFILE") ? '@Profile("prod")\n' : ""}@EnableMethodSecurity\npublic class Security {\n  @Bean\n  SecurityFilterChain chain(HttpSecurity http) throws Exception {\n    ${rules.replace("PROFILE", "")}\n  }\n}\n` } : {}),
  },
  route: "POST /wipe",
});
{
  const bad = list(spring, UNSAFE), ok = list(spring, SAFE);
  const D = "itemRepository.deleteAll();", R401 = "return ResponseEntity.status(401).build();", T = "throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);";
  bad("more", "after the write", `${D}\n    if (request.getUserPrincipal() == null) { ${R401} }`);
  bad("more", "a condition beside it", `if (request.getUserPrincipal() == null && locked) { ${R401} }\n    ${D}`);
  bad("more", "only for one method", `if ("DELETE".equals(request.getMethod())) {\n      if (request.getUserPrincipal() == null) { ${R401} }\n    }\n    ${D}`);
  bad("more", "the refusal is caught", `try {\n      if (request.getUserPrincipal() == null) { ${T} }\n    } catch (Exception e) {\n      log.warn("no", e);\n    }\n    ${D}`);
  bad("more", "the answer is built and not returned", `if (request.getUserPrincipal() == null) { response.setStatus(HttpStatus.UNAUTHORIZED.value()); }\n    ${D}`);
  bad("more", "the wrong direction", `if (request.getUserPrincipal() != null && auth.isAuthenticated()) { ${R401} }\n    ${D}`);
  bad("more", "an anonymous caller is authenticated too", `if (!SecurityContextHolder.getContext().getAuthentication().isAuthenticated()) { ${R401} }\n    ${D}`);
  bad("more", "isAuthenticated only logged", `if (!auth.isAuthenticated()) { log.warn("Unauthorized"); }\n    ${D}`);
  bad("more", "either rule is enough", D, "@PreAuthorize(\"isAuthenticated() or permitAll()\")", "return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();");
  bad("more", "a parameter opens it", D, "@PreAuthorize(\"isAuthenticated() or #request.getHeader('x-open') != null\")", "return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();");
  bad("more", "rules only in one profile", D, "", "PROFILEreturn http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();");
  bad("more", "open for the path before the rule", D, "", "return http.authorizeHttpRequests(a -> a.requestMatchers(\"/wipe\").permitAll().anyRequest().authenticated()).build();");
  ok("more", "refuses first", `if (request.getUserPrincipal() == null) { ${R401} }\n    ${D}`);
  ok("more", "every request needs sign-in", D, "", "return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();");
}

export const ktor = (body: string) => ({ lang: "java" as const, files: { "build.gradle.kts": 'dependencies {\n  implementation("io.ktor:ktor-server-core:3.0.0")\n}\n', "src/main/kotlin/App.kt": `package shop\nimport io.ktor.server.application.*\nimport io.ktor.server.routing.*\nfun Application.module() {\n  routing {\n    post("/wipe") {\n      ${body}\n    }\n  }\n}\n` }, route: "POST /wipe" });
{
  const bad = list(ktor, UNSAFE), ok = list(ktor, SAFE), D = "transaction { Items.deleteAll() }\n      call.respondText(\"ok\")", NO = "return@post call.respond(HttpStatusCode.Unauthorized)";
  ok("more", "Kotlin: refuses first", `val principal = call.principal<UserPrincipal>()\n      if (principal == null) ${NO}\n      ${D}`);
  ok("more", "Kotlin: or return", `val principal = call.principal<UserPrincipal>() ?: ${NO}\n      ${D}`);
  bad("more", "Kotlin: answers and goes on", `val principal = call.principal<UserPrincipal>()\n      if (principal == null) call.respond(HttpStatusCode.Unauthorized)\n      ${D}`);
  bad("more", "Kotlin: after the write", `${D}\n      val principal = call.principal<UserPrincipal>()\n      if (principal == null) ${NO}`);
}

/* ------------------------------------------------ Ruby ------------------------------------------------ */

export const rails = (gate: string, filter = "before_action :require_login", action = "", app = "") => ({
  lang: "ruby" as const,
  files: {
    Gemfile: 'gem "rails"\n',
    "config/routes.rb": 'Rails.application.routes.draw do\n  post "/wipe", to: "items#wipe"\nend\n',
    "app/controllers/application_controller.rb": `class ApplicationController < ActionController::Base\n${app}  def require_login\n${gate}\n  end\nend\n`,
    "app/controllers/items_controller.rb": `class ItemsController < ApplicationController\n  ${filter}\n  def wipe\n${action || "    Item.delete_all"}\n  end\nend\n`,
  },
  route: "POST /wipe",
});
{
  const bad = list(rails, UNSAFE), ok = list(rails, SAFE), G = "    head :unauthorized unless current_user", u = undefined as never;
  ok("more", "filter that refuses", G);
  ok("more", "filter with a block", "    unless current_user\n      redirect_to login_path\n    end");
  bad("more", "refuses only while a flag is on", "    head :unauthorized if !current_user && ENV[\"LOCKED\"]");
  bad("more", "refuses inside a flag", "    if Setting.locked?\n      head :unauthorized unless current_user\n    end");
  bad("more", "the wrong direction", "    head :unauthorized if current_user");
  bad("more", "the refusal is rescued", "    begin\n      raise NotAuthorized unless current_user\n    rescue NotAuthorized\n      nil\n    end");
  bad("more", "leaves early for everyone with a header", "    return if request.headers[\"X-Preview\"]\n    head :unauthorized unless current_user");
  bad("more", "refuses only a wrong token", "    token = request.headers[\"Authorization\"]\n    head :unauthorized if token && !current_user");
  bad("more", "refuses a banned user only", "    head :forbidden if current_user && current_user.banned?");
  bad("more", "filter for another action", G, "before_action :require_login, only: [:index]");
  bad("more", "after_action", G, "after_action :require_login");
  bad("more", "filter with a condition", G, "before_action :require_login, if: :locked?");
  bad("more", "taken off again", G, "skip_before_action :require_login", "", "  before_action :require_login\n");
  bad("more", "action: asks a filter that only writes the refusal", G, "", "    require_login\n    Item.delete_all");
  bad("more", "action: after the write", G, "", "    Item.delete_all\n    head :unauthorized unless current_user");
  bad("more", "action: refuses and goes on", G, "", "    head :unauthorized unless current_user\n    Item.delete_all");
  bad("more", "action: only for one method", G, "", "    if request.delete?\n      return head(:unauthorized) unless current_user\n    end\n    Item.delete_all");
  bad("more", "action: the check is rescued", G, "", "    begin\n      authenticate_user!\n    rescue StandardError\n      nil\n    end\n    Item.delete_all");
  ok("more", "action: refuses and returns", G, "", "    return head(:unauthorized) unless current_user\n    Item.delete_all");
}

/* ------------------------------------------------ C# ------------------------------------------------ */

export const aspnet = (body: string, attr = "", start = "", cls = "") => ({
  lang: "csharp" as const,
  files: {
    "Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
    "Program.cs": `var builder = WebApplication.CreateBuilder(args);\nbuilder.Services.AddControllers();\nvar app = builder.Build();\n${start}\napp.MapControllers();\napp.Run();\n`,
    "Items.cs": `using Microsoft.AspNetCore.Authorization;\nusing Microsoft.AspNetCore.Mvc;\nnamespace Shop;\n${cls}\n[ApiController]\npublic class ItemsController : ControllerBase\n{\n    ${attr}\n    [HttpPost("/wipe")]\n    public IActionResult Wipe()\n    {\n        ${body}\n        return Ok();\n    }\n}\n`,
  },
  route: "POST /wipe",
});
{
  const bad = list(aspnet, UNSAFE), ok = list(aspnet, SAFE);
  const D = "_db.Items.ExecuteDelete();", C = "if (!User.Identity.IsAuthenticated) return Unauthorized();";
  ok("more", "refuses first", `${C}\n        ${D}`);
  ok("more", "Authorize", D, "[Authorize]");
  bad("more", "after the write", `${D}\n        ${C}`);
  bad("more", "a condition beside it", `if (!User.Identity.IsAuthenticated && _env.IsProduction()) return Unauthorized();\n        ${D}`);
  bad("more", "only for one method", `if (Request.Method == "DELETE")\n        {\n            ${C}\n        }\n        ${D}`);
  bad("more", "the answer is not returned", `if (!User.Identity.IsAuthenticated) Unauthorized();\n        ${D}`);
  bad("more", "the wrong direction", `if (User.Identity.IsAuthenticated) return Forbid();\n        ${D}`);
  bad("more", "refuses some signed-in users only", `if (User.Identity.IsAuthenticated && banned) return Forbid();\n        ${D}`);
  bad("more", "the refusal is caught", `try\n        {\n            if (!User.Identity.IsAuthenticated) throw new UnauthorizedAccessException();\n        }\n        catch (Exception)\n        {\n        }\n        ${D}`);
  bad("more", "AllowAnonymous beside Authorize", D, "[AllowAnonymous]", "", "[Authorize]");
  bad("more", "AllowAnonymous for all controllers", D, "[Authorize]", "app.MapControllers().AllowAnonymous();");
  bad("more", "Authorize under a compile switch", D, "\n#if LOCKED\n    [Authorize]\n#endif");
  bad("more", "either condition opens it", `if (!(User.Identity.IsAuthenticated || Request.Headers.ContainsKey("X-Open"))) return Unauthorized();\n        ${D}`);
  bad("more", "a policy that everyone meets", D, "[Authorize(Policy = \"Anyone\")]", "builder.Services.AddAuthorization(o => o.AddPolicy(\"Anyone\", p => p.RequireAssertion(_ => true)));");
  bad("more", "admin worked out, not used", `var isAdmin = User.IsInRole("Admin");\n        ${D}\n        _log.Info(isAdmin);`);
}
