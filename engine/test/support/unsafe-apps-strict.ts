// @ts-nocheck
/**
 * A third set of small apps: a check that is there, is asked in the right place and still turns nobody away, because it
 * compares with a value that an empty place does not hold, because it asks a list whether it exists, or because it reads a
 * place that is filled before anybody signed in. STRICT_UNSAFE must never read as protected, STRICT_SAFE always.
 * Data only: read in memory, never run.
 */
const DO = `  await db.item.deleteMany({});\n  res.json({ ok: true });`;
const ex = (check, pre = "") => ({ "package.json": '{"dependencies":{"express":"5.0.0","express-session":"1.18.0","mysql2":"3.0.0","pg":"8.0.0"}}', "server.js": `import express from "express";\nconst app = express();\n${pre}\nfunction requireAuth(req, res, next) { next(); }\napp.post("/purge", async (req, res) => {\n${check}\n${DO}\n});\napp.listen(1);\n` });
const gate = (body) => ({ "package.json": '{"dependencies":{"express":"5.0.0"}}', "server.js": `import express from "express";\nconst app = express();\nasync function requireAuth(req, res, next) {\n${body}\n  next();\n}\napp.post("/purge", requireAuth, async (req, res) => {\n${DO}\n});\napp.listen(1);\n` });
const nx = (check) => ({ "package.json": '{"dependencies":{"next":"15.0.0","next-auth":"5.0.0"}}', "app/api/purge/route.ts": `import { getServerSession } from "next-auth";\nexport async function POST(request: Request) {\n${check}\n  await db.item.deleteMany({});\n  return Response.json({ ok: true });\n}\n` });
const fl = (check) => ({ "requirements.txt": "flask\n", "app.py": `from functools import wraps\nfrom flask import Flask, session, abort, redirect\napp = Flask(__name__)\ndef login_required(f):\n    @wraps(f)\n    def inner(*a, **k):\n        ${check}\n            abort(401)\n        return f(*a, **k)\n    return inner\n@app.post("/purge")\n@login_required\ndef purge():\n    db.execute("delete from items")\n    return "ok"\n` });
const go = (body, imp = "") => ({ "go.mod": "module depot\n\ngo 1.22\n\nrequire (\n\tgithub.com/go-chi/chi/v5 v5.0.0\n\tgithub.com/golang-jwt/jwt/v5 v5.0.0\n)\n", "main.go": `package main\n\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n\t"github.com/golang-jwt/jwt/v5"\n${imp})\n\nfunc requireAuth(next http.Handler) http.Handler {\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n${body}\n\t\tnext.ServeHTTP(w, r)\n\t})\n}\nfunc purge(w http.ResponseWriter, r *http.Request) {\n\tdb.Exec("delete from items")\n}\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Use(requireAuth)\n\tr.Post("/purge", purge)\n\thttp.ListenAndServe(":80", r)\n}\n` });
const gin = (body) => ({ "go.mod": "module depot\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n", "main.go": `package main\n\nimport (\n\t"github.com/gin-gonic/gin"\n\t"github.com/gin-contrib/sessions"\n)\n\nfunc requireAuth(c *gin.Context) {\n${body}\n\tc.Next()\n}\nfunc purge(c *gin.Context) {\n\tdb.Exec("delete from items")\n}\nfunc main() {\n\tr := gin.Default()\n\tr.Use(requireAuth)\n\tr.POST("/purge", purge)\n\tr.Run()\n}\n` });
const key = (ret) => go(`\t\ttok, err := jwt.Parse(r.Header.Get("Authorization"), func(token *jwt.Token) (any, error) {\n${ret}\n\t\t})\n\t\tif err != nil || !tok.Valid {\n\t\t\thttp.Error(w, "no", http.StatusUnauthorized)\n\t\t\treturn\n\t\t}`);
const ra = (filter) => ({ Gemfile: 'gem "rails"\n', "config/routes.rb": 'Rails.application.routes.draw do\n  post "/purge", to: "items#purge"\nend\n', "app/controllers/items_controller.rb": `class ItemsController < ActionController::Base\n  before_action :require_login\n  def purge\n    Item.delete_all\n  end\n  private\n  def require_login\n    ${filter}\n  end\nend\n` });
const sp = (body) => ({ "pom.xml": "<project><artifactId>spring-boot-starter-web</artifactId><groupId>org.springframework.boot</groupId></project>", "src/main/java/depot/ItemController.java": `package depot;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class ItemController {\n  @PostMapping("/purge")\n  public void purge() {\n    Authentication a = SecurityContextHolder.getContext().getAuthentication();\n${body}\n    items.deleteAll();\n  }\n}\n` });
const THROW = "throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);";
const OUT = "return res.status(401).end();", N = 'return new Response("no", { status: 401 });', H = '\t\t\thttp.Error(w, "no", http.StatusUnauthorized)\n\t\t\treturn\n\t\t}', T = "req.headers.authorization";
const Q = (kind) => `await db.query("select user_id from sessions where token = ${kind}", [${T}])`;

export const STRICT_UNSAFE = {
  "next-auth gives null, compared with undefined": nx(`  const session = await getServerSession();\n  if (session === undefined) ${N}`),
  "a part that is missing is undefined, compared with null": nx(`  const session = await getServerSession();\n  if (session?.user === null) ${N}`),
  "session id compared with null": gate(`  if (req.session.userId === null) ${OUT}`),
  "session user compared with false": gate(`  if (req.session.user == false) ${OUT}`),
  "typeof compared with the bare word": gate(`  if (typeof req.session.userId === undefined) ${OUT}`),
  "typeof null is an object": gate(`  const user = await getUser(${T});\n  if (typeof user !== "object") ${OUT}`),
  "the key may be what was sent": gate(`  const token = req.headers["x-api-key"];\n  const expected = req.headers["x-api-key"] || process.env.API_KEY;\n  if (token !== expected) ${OUT}`),
  "flask session compared with False": fl('if session.get("logged_in") == False:'),
  "flask session is False": fl('if session.get("user_id") is False:'),
  "flask session compared with an empty text": fl('if session.get("user_id") == "":'),
  "go context value compared with an empty text": go(`\t\tif r.Context().Value("user") == "" {\n${H}`),
  "gin session compared with an empty text": gin('\tif sessions.Default(c).Get("user") == "" {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}'),
  "go list query, only the error is asked": go(`\t\trows, err := db.Query("select user_id from sessions where token = $1", r.Header.Get("Authorization"))\n\t\tif err != nil {\n${H}\n\t\tdefer rows.Close()`),
  "gorm Find, only the error is asked": go(`\t\tvar user User\n\t\tif err := gdb.Where("token = ?", r.Header.Get("Authorization")).Find(&user).Error; err != nil {\n${H}`),
  "rails session compared with an empty text": ra('redirect_to "/login" if session[:user_id] == ""'),
  "rails session compared with false": ra('redirect_to "/login" if session[:user_id] == false'),
  "spring: the anonymous caller is authenticated": sp(`    if (a == null || !a.isAuthenticated()) {\n      ${THROW}\n    }`),
  // 61: the caller brings the key along
  "jwt key out of the token's header": key('\t\t\treturn token.Header["key"], nil'),
  "jwt key is the kid itself": key('\t\t\tkid := token.Header["kid"].(string)\n\t\t\treturn []byte(kid), nil'),
  "jwt key out of the claims": key('\t\t\tclaims := token.Claims.(jwt.MapClaims)\n\t\t\treturn []byte(claims["iss"].(string)), nil'),
  "jwt key fetched from the token's own address": key('\t\t\treturn fetchKey(token.Header["jku"].(string))'),
  // 62: what one branch found is not true in the other
  "a list in one branch, a record in the other": gate(`  let found;\n  if (req.query.fast) { found = ${Q("$1")}; } else { found = await db.session.findUnique({ where: { token: ${T} } }); }\n  if (!found) ${OUT}`),
  "a record replaced by a guest in one branch": gate(`  let user = await db.session.findUnique({ where: { token: ${T} } });\n  if (req.query.demo) { user = { id: 0 }; }\n  if (!user) ${OUT}`),
  "a record replaced by a guest in a loop": gate(`  let user = await db.session.findUnique({ where: { token: ${T} } });\n  for (const x of list) { user = { id: 0 }; }\n  if (!user) ${OUT}`),
  "a record replaced by a guest in the catch": gate(`  let user;\n  try { user = await verifyToken(${T}); } catch { user = { id: 0 }; }\n  if (!user) ${OUT}`),
  // 63: a list is there when it is empty
  "mysql2 rows are always there": gate(`  const [rows] = ${Q("?")};\n  if (!rows) ${OUT}`),
  "pg result is always there": gate(`  const result = ${Q("$1")};\n  if (!result) ${OUT}`),
  "pg rows are always there": gate(`  const { rows } = ${Q("$1")};\n  if (!rows) ${OUT}`),
  "mysql2 result asked for its first": gate(`  const result = ${Q("?")};\n  if (!result[0]) ${OUT}`),
  "findMany is always there": gate(`  const found = await db.session.findMany({ where: { token: ${T} } });\n  if (!found) ${OUT}`),
  // 64: the anonymous caller is named and not turned away
  "spring: anonymous is only logged": sp(`    if (a instanceof AnonymousAuthenticationToken) {\n      log.info("guest");\n    }\n    if (a == null || !a.isAuthenticated()) {\n      ${THROW}\n    }`),
  "spring: anonymous is let in": sp(`    if (a == null || !a.isAuthenticated() && !(a instanceof AnonymousAuthenticationToken)) {\n      ${THROW}\n    }`),
  "spring: anonymous only in a name": sp(`    Class<?> k = AnonymousAuthenticationToken.class;\n    if (a == null || !a.isAuthenticated()) {\n      ${THROW}\n    }`),
  // 65: in the session before anybody signed in
  "flask oauth_state": fl('if "oauth_state" not in session:'),
  "flask login_attempts": fl('if not session.get("login_attempts"):'),
  "flask auth_next": fl('if "auth_next" not in session:'),
  "flask pending user": fl('if not session.get("pending_user_id"):'),
  "rails csrf": ra('redirect_to "/login" unless session[:_csrf_token]'),
  "rails oauth state": ra('redirect_to "/login" unless session[:oauth_state]'),
  "gin login_attempts": gin('\tif sessions.Default(c).Get("login_attempts") == nil {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}'),
  "gin request id": gin('\tif _, ok := c.Get("requestID"); !ok {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}'),
};
export const STRICT_SAFE = {
  "next-auth compared with null": nx(`  const session = await getServerSession();\n  if (session === null) ${N}`),
  "inline req.user": ex(`  if (!req.user) ${OUT}`),
  "inline session, undefined": ex(`  if (req.session.userId === undefined) ${OUT}`),
  "inline session, == null": ex(`  if (req.session.user == null) ${OUT}`),
  "flask not in session": fl('if "user_id" not in session:'),
  "flask is None": fl('if session.get("user_id") is None:'),
  "gin session nil": gin('\tif sessions.Default(c).Get("user") == nil {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}'),
  "rails nil?": ra('redirect_to "/login" if session[:user_id].nil?'),
  "go QueryRow": go(`\t\tvar id int\n\t\terr := db.QueryRow("select user_id from sessions where token = $1", r.Header.Get("Authorization")).Scan(&id)\n\t\tif err != nil {\n${H}`),
  "jwt key of our own": key('\t\t\treturn []byte(os.Getenv("KEY")), nil'),
  "jwt key of our own after the method": key('\t\t\tif _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {\n\t\t\t\treturn nil, errors.New("method")\n\t\t\t}\n\t\t\treturn secret, nil'),
  "jwt key looked up by its kid": key('\t\t\tkid, _ := token.Header["kid"].(string)\n\t\t\treturn keys[kid], nil'),
  "pg rows counted": gate(`  const { rows } = ${Q("$1")};\n  if (rows.length === 0) ${OUT}`),
  "pg first row": gate(`  const result = ${Q("$1")};\n  const user = result.rows[0];\n  if (!user) ${OUT}`),
  "mysql2 first row": gate(`  const [rows] = ${Q("?")};\n  if (!rows[0]) ${OUT}`),
  "verified in a try, nobody in the catch": gate(`  let user = null;\n  try { user = jwt.verify(${T}, KEY); } catch { user = null; }\n  if (!user) ${OUT}`),
  "spring: anonymous is turned away": sp(`    if (a == null || !a.isAuthenticated() || a instanceof AnonymousAuthenticationToken) {\n      ${THROW}\n    }`),
  "spring: anonymous is turned away first": sp(`    if (a instanceof AnonymousAuthenticationToken) {\n      ${THROW}\n    }\n    if (!a.isAuthenticated()) {\n      ${THROW}\n    }`),
};
