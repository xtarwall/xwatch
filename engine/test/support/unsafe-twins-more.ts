/** The second half of support/unsafe-twins.ts: the cases of the last review (points 22 to 49) and of the round after it. */
import { SAFE, UNSAFE, aspnet, drf, express, fast, flask, gin, gohttp, ktor, laravel, list, next, rails, spring } from "./unsafe-twins.ts";
import type { Twin } from "./unsafe-twins.ts";

const u = undefined as never;
const S401 = "return Response.json({ error: 1 }, { status: 401 });", DEL = "await db.item.deleteMany();", GET = "const session = await getServerSession();";
const TOK = 'const verifyToken = 1;\n  const token = req.headers.authorization;', NO = "return res.status(401).end();", WIPE = "wipe();\n  res.end();";
const both = <T extends (...a: string[]) => Omit<Twin, "point" | "name">>(make: T) => [list(make as never, UNSAFE), list(make as never, SAFE)] as const;

/* ---------------- JavaScript and TypeScript ---------------- */
{
  const [bad, ok] = both(express as never), [badNext, okNext] = both(next as never);
  const h = (body: string) => ["app.use(items);", "", body] as const;
  const U = "const user = req.isAuthenticated() ? req.user : null;";
  // 22: an answer that was sent is work
  bad("22", "strangers get the list", ...h(`if (!req.isAuthenticated()) {\n    res.json(await db.secret.findMany());\n    return;\n  }\n  ${WIPE}`));
  bad("22", "strangers get a page", ...h(`if (!req.isAuthenticated()) {\n    res.render("admin", { rows });\n    return;\n  }\n  ${WIPE}`));
  bad("22", "strangers get a file", ...h(`if (!req.isAuthenticated()) {\n    res.send(report);\n    return;\n  }\n  ${WIPE}`));
  ok("22", "strangers get a fixed answer", ...h(`if (!req.isAuthenticated()) {\n    res.json({ ok: false, msg: "sign in first" });\n    return;\n  }\n  ${WIPE}`));
  // 23: words like error or 404 somewhere in the answer
  badNext("23", "the word error in the answer", `${GET}\n  if (!session) return Response.json({ rows: await db.item.findMany(), error: null });\n  ${DEL}`);
  badNext("23", "a function with invalid in its name", `${GET}\n  if (!session) return listInvalidItems(request);\n  ${DEL}`);
  badNext("23", "404 as an ordinary argument", `${GET}\n  if (!session) return exportRows(404, request);\n  ${DEL}`);
  badNext("23", "an answer with status 200 that names an error", `${GET}\n  if (!session) return Response.json(await errorRows(), { status: 200 });\n  ${DEL}`);
  okNext("23", "status in the options", `${GET}\n  if (!session) return new Response(JSON.stringify({ message: "no" }), { status: 403 });\n  ${DEL}`);
  okNext("23", "a known error helper", `${GET}\n  if (!session) return unauthorized();\n  ${DEL}`);
  // 24: raw SQL before the check
  badNext("24", "raw SQL as a tagged text", `await sql\`delete from items\`;\n  ${GET}\n  if (!session) ${S401}`);
  badNext("24", "raw SQL through the client, answer kept", `const gone = await db.query("delete from items");\n  ${GET}\n  if (!session) ${S401}\n  log(gone);`);
  badNext("24", "$executeRaw", `const n = await prisma.$executeRaw\`delete from items\`;\n  ${GET}\n  if (!session) ${S401}\n  log(n);`);
  badNext("24", "a statement read from a variable", `const n = await pool.query(statement);\n  ${GET}\n  if (!session) ${S401}\n  log(n);`);
  okNext("24", "a SELECT before the check", `const shop = await db.query("select id from shops where slug = $1", [slug]);\n  ${GET}\n  if (!session) ${S401}\n  ${DEL}`);
  // 30: a token that is only unpacked
  for (const [n, c] of [["jwt.decode", "jwt.decode(token)"], ["jwtDecode", "jwtDecode(token)"], ["the middle part parsed", "JSON.parse(atob(token.split('.')[1]))"]]) bad("30", `unpacked, never verified: ${n}`, ...h(`${TOK}\n  const claims = ${c};\n  if (!claims) ${NO}\n  ${WIPE}`));
  // 31: use() with a path that cannot be read
  bad("31", "the path is a constant", "app.use(PREFIX, requireAuth);\napp.use(items);");
  bad("31", "the path is a property", "app.use(config.prefix, requireAuth);\napp.use(items);");
  bad("31", "the path is made by a call", "app.use(prefixOf('admin'), requireAuth);\napp.use(items);");
  bad("31", "the path is a pattern", "app.use(/^.admin/, requireAuth);\napp.use(items);");
  bad("31", "the path is a list", "app.use(PATHS, cors(), requireAuth);\napp.use(items);");
  ok("31", "a known middleware first", "app.use(cors(), requireAuth);\napp.use(items);");
  ok("31", "a known middleware first, in front of a router", "app.use(express.json(), requireAuth, items);");
  // 33 and 34: a helper with the name of a check whose code is not known
  const REQ = `await requireUser(request);\n  ${DEL}`, OPEN = "export async function requireUser(request: Request) {\n  return null;\n}\n";
  badNext("33", "the helper is too long to read", REQ, `export async function requireUser(request: Request) {\n${"  // a line\n  step();\n".repeat(3000)}  return null;\n}\n`);
  badNext("33", "the helper is written twice", REQ, `${OPEN}export const other = { requireUser(request: Request) { return 1; } };\n`);
  badNext("33", "more helpers than are read", `${Array.from({ length: 14 }, (_, i) => `await loadStep${i}(request);`).join("\n  ")}\n  ${REQ}`, `${OPEN}${Array.from({ length: 14 }, (_, i) => `export async function loadStep${i}(r: Request) {}`).join("\n")}\n`);
  badNext("34", "the helper is imported from a file that is not there", REQ, "export { requireUser } from './elsewhere';\n");
  const alias = (spec: string, deps: string, check = "requireUser") => ({ lang: "js" as const, files: { "package.json": `{"dependencies":{"next":"15.0.0"${deps}}}`, "src/app/api/wipe/route.ts": `import { ${check} } from "${spec}";\nexport async function POST(request: Request) {\n  await ${check}(request);\n  ${DEL}\n  return Response.json({ ok: true });\n}\n` }, route: "POST /api/wipe" });
  const [badAlias, okAlias] = both(alias as never);
  badAlias("34", "a workspace name that package.json does not hold", "#lib/gate", "");
  badAlias("34", "a package that package.json does not name", "shop-gate", "");
  badAlias("34", "a package that has nothing to do with sign-in", "shop-gate", ',"shop-gate":"1.0.0"');
  badAlias("34", "a package of this workspace, not to be found", "@shop/auth", ',"@shop/auth":"workspace:*"');
  okAlias("34", "a sign-in package that package.json names", "next-auth", ',"next-auth":"5.0.0"');
  badNext("34", "a helper that never looks at the caller", `const user = await getCurrentUser();\n  if (!user) ${S401}\n  ${DEL}`, "export async function getCurrentUser() {\n  return { id: 'guest' };\n}\n");
  // 40: a field called error on the session itself
  badNext("40", "the session's own error", `${GET}\n  if (session.error) ${S401}\n  ${DEL}`);
  badNext("40", "the session's own error, optional", `${GET}\n  if (session?.error) ${S401}\n  ${DEL}`);
  badNext("40", "a user who was denied something", `const user = (await getServerSession())?.user;\n  if (user?.denied) ${S401}\n  ${DEL}`);
  okNext("40", "the answer of a library that puts it there", `const res = await supabase.auth.getUser();\n  if (res.error) ${S401}\n  ${DEL}`);
  // 44: compared with something else the caller sent
  bad("44", "two sent values, one through a variable", ...h(`const verifyToken = 1;\n  const wanted = req.body.token;\n  if (req.headers.token !== wanted) ${NO}\n  ${WIPE}`));
  bad("44", "two sent values, one taken apart", ...h(`const verifyToken = 1;\n  const { token } = req.body;\n  if (req.headers.token !== token) ${NO}\n  ${WIPE}`));
  bad("44", "two sent values compared by a safe function", ...h(`if (!timingSafeEqual(Buffer.from(req.headers.sig), Buffer.from(req.query.sig))) ${NO}\n  ${WIPE}`));
  badNext("44", "the address of the page", `const isAdmin = 1;\n  const { searchParams } = new URL(request.url);\n  const token = request.headers.get("authorization");\n  if (token !== searchParams.get("token")) ${S401}\n  ${DEL}`);
  badNext("44", "a missing user equals a missing id", `${GET}\n  if (session?.user?.id !== request.headers.get("x-user")) ${S401}\n  ${DEL}`);
  ok("44", "a signature worked out from the body", ...h(`const wanted = crypto.createHmac("sha256", process.env.KEY).update(req.body).digest();\n  if (!timingSafeEqual(Buffer.from(req.headers.sig), wanted)) ${NO}\n  ${WIPE}`));
  // 45 and 49: names that only contain a harmless word
  for (const c of ["disableAccount(id)", "resetEverything()", "importantCleanup()", "offloadItems(list)", "unsetAll()", "burnEverything(await getSession())"]) {
    badNext("45", `answer kept: ${c}`, `const done = await ${c};\n  ${GET}\n  if (!session) ${S401}\n  log(done);`);
    badNext("45", `answer dropped: ${c}`, `await ${c};\n  ${GET}\n  if (!session) ${S401}`);
  }
  for (const c of ["connectToDatabase()", "dbConnect()", "getShop(slug)", "request.json()", "applyRateLimit(request)"]) okNext("45", `only prepares: ${c}`, `const x = await ${c};\n  ${GET}\n  if (!session) ${S401}\n  ${DEL}`);
  // 47: a named handler in front of the check
  bad("47", "the handler has a name, the check is last", "app.use(items);", "above:router.post('/wipe', wipeAll, requireAuth);");
  bad("47", "the handler has a name and is of this file", "app.use(items);", "above:function wipeAll(req, res) {\n  wipe();\n  res.end();\n}\nrouter.post('/wipe', wipeAll, requireAuth, (req, res) => res.end());");
  // 29 and 39: what is a refusal
  badNext("29", "everyone is sent to a computed address", `${GET}\n  if (session) log(session);\n  return Response.redirect(await fileUrl(request));`);
  badNext("29", "strangers are sent to a computed address", `${GET}\n  if (!session) return redirect(await secretUrl(request));\n  ${DEL}`);
  okNext("29", "strangers are sent to the sign-in page", `${GET}\n  if (!session) return redirect("/login");\n  ${DEL}`);
  bad("39", "the refusal hangs on a flag", ...h(`${U}\n  if (!req.isAuthenticated()) {\n    locked && res.status(401).end();\n  } else {\n    wipe();\n  }\n  wipe();`));
  bad("39", "a middleware whose refusal hangs on a flag", "app.use(items);", "requireAuth", u, "export function requireAuth(req, res, next) {\n  if (!req.user) return locked ? res.status(401).end() : next();\n  next();\n}\n");
  // 28: a middleware that gives itself up early
  bad("28", "the maker hands back an open door", "app.use(items);", "requireAuth()", u, "export function requireAuth() {\n  if (process.env.OPEN) return (req, res, next) => next();\n  return (req, res, next) => {\n    if (!req.user) return res.status(401).end();\n    next();\n  };\n}\n");
  bad("28", "the maker hands back a named open door", "app.use(items);", "requireAuth()", u, "export function requireAuth() {\n  if (process.env.OPEN) return pass;\n  return (req, res, next) => {\n    if (!req.user) return res.status(401).end();\n    next();\n  };\n}\n");
  // 27: the kind that was proven, not the one that stands beside it
  const kind = (name: string, is: string, body: string) => { okNext("27", name, body); SAFE[SAFE.length - 1]!.is = is; };
  kind("admin only shown", "session", `${GET}\n  if (!session) ${S401}\n  const isAdmin = session.user.role === "admin";\n  ${DEL}\n  log(isAdmin);`);
  kind("the header of a key only logged", "session", `${GET}\n  if (!session) ${S401}\n  log(request.headers.get("x-api-key"));\n  ${DEL}`);
  kind("admin or signed in", "session", `${GET}\n  const isAdmin = session?.user?.role === "admin";\n  if (!session && !isAdmin) ${S401}\n  ${DEL}`);
  kind("admin really asked", "admin", `${GET}\n  if (!session) ${S401}\n  const isAdmin = session.user.role === "admin";\n  if (!isAdmin) ${S401}\n  ${DEL}`);
}

/* ---------------- Python ---------------- */
{
  const [bad, ok] = both(fast as never), [badF, okF] = both(flask as never), [badD, okD] = both(drf as never);
  const none = "request_id: str = ''", W = '    db.execute("delete from items")\n    return {}', R = "        raise HTTPException(status_code=401)\n";
  bad("25", "a check that is never awaited", "", `    require_user(request)\n${W}`, none);
  bad("25", "a user that is a promise", "", `    user = get_current_user(request)\n    if not user:\n${R}${W}`, none);
  ok("25", "awaited", "", `    user = await get_current_user(request)\n    if not user:\n${R}${W}`, none);
  for (const [n, c] of [["no key", "jwt.decode(token)"], ["verify off", "jwt.decode(token, KEY, verify=False)"], ["options off", 'jwt.decode(token, KEY, options={"verify_signature": False})'], ["options from elsewhere", "jwt.decode(token, KEY, options=OPTIONS)"], ["options opened by a flag", 'jwt.decode(token, KEY, options={"verify_signature": STRICT})'], ["unverified claims", "jwt.get_unverified_claims(token)"]]) {
    bad("30", `token unpacked, ${n}`, `def signed_in(request: Request):\n    token = request.cookies.get("sid")\n    user = ${c}\n    if not user:\n${R}    return user\n`);
    bad("30", `token unpacked in the handler, ${n}`, "", `    token = request.cookies.get("sid")\n    get_current_user = 1\n    try:\n        user = ${c}\n    except JWTError:\n${R}${W}`, none);
  }
  bad("30", "a header turned into text", "", `    get_current_user = 1\n    sid = request.headers.get("x-sid", b"").decode("utf8")\n    if not sid:\n${R}${W}`, none);
  const own = (b: string) => `def signed_in(request: Request):\n    token = request.cookies.get("sid")\n${b}    return token\n`;
  bad("more", "a credential that is only there", own(`    if token is None:\n${R}`));
  bad("more", "a helper nobody has read says yes", own(`    if not known(token):\n${R}`));
  bad("more", "a helper nobody has read says no", own(`    if token is None or bad(token):\n${R}`));
  ok("more", "missing first, then wrong", own(`    if token is None:\n${R}    if not verify_token(token):\n${R}`));
  const HOLLOW = "def get_current_user(request: Request):\n    return request.cookies.get('sid')\n";
  bad("32", "a dependency of the whole app that lets strangers in", `${HOLLOW}app = FastAPI(dependencies=[Depends(get_current_user)])\n`, u, none);
  badF("32", "a decorator of a package that has nothing to do with sign-in", '@app.post("/wipe")\n@requires_auth', u, "from shop_gate import requires_auth\n");
  badF("32", "the project's own decorator checks nothing", '@app.post("/wipe")\n@requires_auth', u, "def requires_auth(f):\n    def inner(*args, **kwargs):\n        log(request.headers.get('Authorization'))\n        return f(*args, **kwargs)\n    return inner\n");
  badF("32", "the project's own decorator refuses a wrong token only", '@app.post("/wipe")\n@requires_auth', u, "def requires_auth(f):\n    def inner(*args, **kwargs):\n        token = request.headers.get('Authorization')\n        if token and not verify_token(token):\n            abort(401)\n        return f(*args, **kwargs)\n    return inner\n");
  okF("32", "the project's own decorator refuses strangers", '@app.post("/wipe")\n@requires_auth', u, "def requires_auth(f):\n    @wraps(f)\n    def inner(*args, **kwargs):\n        if not current_user.is_authenticated:\n            abort(401)\n        return f(*args, **kwargs)\n    return inner\n");
  const adm = (extra: string) => `def require_admin(request: Request):\n    ${extra}\n    token = request.cookies.get("sid")\n    if token is None or not verify_token(token):\n${R}    return token\n`;
  for (const [n, x] of [["a docstring", '"""only for an admin role"""'], ["a log line", 'log.info("admin role asked")'], ["a message", 'note = "admin role needed"']]) { bad("36", `admin only in ${n}`, adm(x), u, "who=Depends(require_admin)"); UNSAFE[UNSAFE.length - 1]!.is = "admin"; }
  badD("46", "the decorator is put on get, by position", "View", "    page = 1\n", 'from django.utils.decorators import method_decorator\nfrom django.contrib.auth.decorators import login_required\n@method_decorator(login_required, "get")');
  badD("46", "the decorator is put on a name of its own", "View", "    page = 1\n", 'from django.utils.decorators import method_decorator\nfrom django.contrib.auth.decorators import login_required\n@method_decorator(login_required, name=WHERE)');
  okD("46", "the decorator is put on dispatch, by position", "View", "    page = 1\n", 'from django.utils.decorators import method_decorator\nfrom django.contrib.auth.decorators import login_required\n@method_decorator(login_required, "dispatch")');
  badF("39", "the refusal hangs on a flag", "", '    if not current_user.is_authenticated:\n        app.debug or abort(401)\n    db.session.execute("delete from items")\n    return {}');
  badF("29", "strangers are sent to a computed address", "", '    if not current_user.is_authenticated:\n        return redirect(storage.signed_url(request.args["f"]))\n    db.session.execute("delete from items")\n    return {}');
  badF("23", "strangers get the rows and a word", "", '    if not current_user.is_authenticated:\n        return jsonify(rows=load_rows(), error="")\n    db.session.execute("delete from items")\n    return {}');
  badF("44", "two sent values compared by a safe function", "", '    if not hmac.compare_digest(request.headers["X-Sig"], request.form["sig"]):\n        abort(401)\n    db.session.execute("delete from items")\n    return {}');
}

/* ---------------- Go ---------------- */
{
  const [bad, ok] = both(gohttp as never), [badG] = both(gin as never);
  const USER = 'user, ok := r.Context().Value("user").(string)', D = 'db.Exec("delete from items")';
  bad("22", "strangers get the list", u, "return mux", `${USER}\n\tif !ok || user == "" { json.NewEncoder(w).Encode(rows()); return }\n\t${D}`);
  bad("22", "strangers get a file", u, "return mux", `${USER}\n\tif !ok || user == "" { w.Write(report); return }\n\t${D}`);
  bad("44", "two sent values", "tok := r.Header.Get(\"X-Token\")\n\t\twant := r.URL.Query().Get(\"token\")\n\t\tif tok != want { http.Error(w, \"no\", 401); return }\n\t\tnext.ServeHTTP(w, r)");
  bad("44", "two sent values, one from the form", "tok := r.Header.Get(\"X-Token\")\n\t\tif tok != r.FormValue(\"token\") { http.Error(w, \"no\", 401); return }\n\t\tnext.ServeHTTP(w, r)");
  bad("30", "a token that is only unpacked", "tok := r.Header.Get(\"Authorization\")\n\t\tclaims, _, err := parser.ParseUnverified(tok, jwt.MapClaims{})\n\t\tif err != nil { http.Error(w, \"no\", 401); return }\n\t\t_ = claims\n\t\tnext.ServeHTTP(w, r)");
  bad("24", "raw SQL before the check", u, "return mux", `rows, _ := db.Query("delete from items returning id")\n\t${USER}\n\tif !ok || user == "" { http.Error(w, "no", 401); return }\n\t_ = rows`);
  const maker = (first: string): Twin["files"] => ({ "go.mod": "module shop\n\nrequire example.com/x v1.0.0\n", "web.go": `package web\nimport (\n\t"net/http"\n\t"os"\n)\nfunc requireAuth(next http.Handler) http.Handler {\n\t${first}\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\t\tif r.Header.Get("X-Sid") == "" || !verifyToken(r.Header.Get("X-Sid")) { w.WriteHeader(http.StatusUnauthorized); return }\n\t\tnext.ServeHTTP(w, r)\n\t})\n}\nfunc New() http.Handler {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc("POST /wipe", wipe)\n\treturn requireAuth(mux)\n}\nfunc wipe(w http.ResponseWriter, r *http.Request) {\n\t${D}\n}\n` });
  UNSAFE.push({ lang: "go", point: "28", name: "the maker hands back the next handler while a flag is on", files: maker('if os.Getenv("OPEN") != "" { return next }'), route: "POST /wipe" });
  SAFE.push({ lang: "go", point: "28", name: "the maker prepares something first", files: maker('if os.Getenv("LOG") != "" { prepare() }'), route: "POST /wipe" });
  bad("more", "a credential that is only there", "if r.Header.Get(\"Authorization\") == \"\" { http.Error(w, \"no\", 401); return }\n\t\tnext.ServeHTTP(w, r)");
  bad("more", "a helper nobody has read says yes", "if !known(r.Header.Get(\"Authorization\")) { http.Error(w, \"no\", 401); return }\n\t\tnext.ServeHTTP(w, r)");
  ok("22", "handler: a bad request answered, then a signature of our own", u, "return mux", `if r.Header.Get("If-None-Match") != "" { w.WriteHeader(http.StatusNotModified); return }\n\tsum, err := hex.DecodeString(r.PathValue("sum"))\n\tif err != nil { response.HTMLBadRequest(w, r, errors.New("no")); return }\n\tmac := hmac.New(sha256.New, key())\n\tmac.Write(body(r))\n\twant := mac.Sum(nil)\n\tif !hmac.Equal(sum, want) { http.Error(w, "no", 403); return }\n\t${D}`);
  bad("22", "handler: strangers get the rows from a helper", u, "return mux", `${USER}\n\tif !ok || user == "" { writeRows(w, r); return }\n\t${D}`);
  badG("39", "gin: Abort only while a flag is on", 'if !verifyToken(c.GetHeader("X-Sid")) { if locked { c.AbortWithStatus(401) } }\n\tc.Next()');
  bad("29", "handler: strangers are sent to a computed address", u, "return mux", `${USER}\n\tif !ok || user == "" { http.Redirect(w, r, store.SignedURL(r.FormValue("f")), http.StatusFound); return }\n\t${D}`);
}

/* ---------------- PHP ---------------- */
{
  const [bad, ok] = both(laravel as never), P = "Route::post('wipe', WipeController::class);", D = "Item::query()->delete();";
  bad("23", "strangers get the rows and a word", P, u, `if (! Auth::check()) { return response()->json(['rows' => Item::all(), 'error' => null]); }\n    ${D}`);
  bad("24", "raw SQL before the check", P, u, `$n = DB::select('delete from items returning id');\n    if (! Auth::check()) { abort(401); }`);
  bad("24", "a statement before the check", P, u, `DB::statement('truncate items');\n    if (! Auth::check()) { abort(401); }`);
  bad("29", "strangers are sent to a computed address", P, u, `if (! Auth::check()) { return redirect(Storage::temporaryUrl($request->input('f'))); }\n    ${D}`);
  bad("43", "the user the caller asked for", P, u, `$user = User::find($request->input('id'));\n    if (! $user) { abort(401); }\n    $seen = Auth::check();\n    ${D}`);
  ok("29", "strangers are sent to the sign-in page", P, u, `if (! Auth::check()) { return redirect()->route('login'); }\n    ${D}`);
  bad("44", "two sent values compared by a safe function", P, u, `if (! hash_equals($request->header('X-Sig'), $request->input('sig'))) { abort(401); }\n    ${D}`);
  bad("more", "a credential that is only there", "Route::post('wipe', WipeController::class)->middleware('member');", "if (! $request->bearerToken()) { abort(401); }\n    return $next($request);");
  bad("44", "two sent values, one through a variable", "Route::post('wipe', WipeController::class)->middleware('member');", "$want = $request->input('token');\n    if ($request->header('X-Token') !== $want) { abort(401); }\n    return $next($request);");
}

/* ---------------- Java, Kotlin ---------------- */
{
  const [bad, ok] = both(spring as never), [badK, okK] = both(ktor as never);
  const R401 = "return ResponseEntity.status(401).build();", D = "itemRepository.deleteAll();", NOK = "return@post call.respond(HttpStatusCode.Unauthorized)";
  bad("43", "the account the caller asked for", `Account currentUser = accounts.getAccount(request.getAccountId());\n    if (currentUser == null) { ${R401} }\n    ${D}`);
  bad("43", "a user the caller asked for, in a name of ours", `User user = users.findById(request.getParameter("id"));\n    if (user == null || user.getPrincipal() == null) { ${R401} }\n    ${D}`);
  ok("43", "the user of the request", `User currentUser = users.getCurrentUser(request);\n    if (currentUser == null) { ${R401} }\n    ${D}`);
  bad("22", "strangers get the list", `if (request.getUserPrincipal() == null) { return ResponseEntity.ok(repository.findAll()); }\n    ${D}`);
  bad("23", "strangers get the rows of a class with error in its name", `if (request.getUserPrincipal() == null) { return ResponseEntity.ok(errorRepository.findAll()); }\n    ${D}`);
  bad("44", "two sent values", `String token = request.getHeader("X-Token");\n    if (!token.equals(request.getParameter("token"))) { ${R401} }\n    ${D}`);
  badK("41", "Kotlin: one semicolon joins the lines", `log("x");\n      Items.deleteAll()\n      val principal = call.principal<UserPrincipal>()\n      if (principal == null) ${NOK}`);
  okK("41", "Kotlin: one semicolon", `log("x");\n      val principal = call.principal<UserPrincipal>()\n      if (principal == null) ${NOK}\n      transaction { Items.deleteAll() }`);
}

/* ---------------- Ruby ---------------- */
{
  const [bad] = both(rails as never), G = "    head :unauthorized unless current_user";
  bad("29", "strangers are sent to a computed address", "    redirect_to file_url(params[:id]) unless current_user");
  bad("39", "the refusal hangs on a flag", "    unless current_user\n      Setting.locked? && head(:unauthorized)\n    end");
  bad("22", "strangers get the rows", G, "", "    unless current_user\n      render json: Item.all\n      return\n    end\n    Item.delete_all");
  bad("43", "the user the caller asked for", "    @user = User.find_by(id: params[:id])\n    head :unauthorized unless @user\n    log(current_user)");
  const two = (second: string): Record<string, string> => ({
    Gemfile: 'gem "rails"\n',
    "config/routes.rb": 'Rails.application.routes.draw do\n  post "/first", to: "firsts#wipe"\n  post "/wipe", to: "items#wipe"\nend\n',
    "app/controllers/concerns/members.rb": "module Members\n  def require_member\n    require_login\n  end\nend\n",
    "app/controllers/application_controller.rb": `class ApplicationController < ActionController::Base\n  include Members\n  def require_login\n${G}\n  end\nend\n`,
    "app/controllers/firsts_controller.rb": "class FirstsController < ApplicationController\n  before_action :require_member\n  def wipe\n    Item.delete_all\n  end\nend\n",
    "app/controllers/items_controller.rb": `class ItemsController < ApplicationController\n  before_action :require_member\n  def wipe\n    Item.delete_all\n  end\n${second}end\n`,
  });
  UNSAFE.push({ lang: "ruby", point: "37", name: "the shared filter asks a check this controller emptied", files: two("  def require_login\n    log(current_user)\n  end\n"), route: "POST /wipe" });
  SAFE.push({ lang: "ruby", point: "37", name: "the shared filter asks the shared check", files: two(""), route: "POST /wipe" });
}

/* ---------------- C# ---------------- */
{
  const [bad, ok] = both(aspnet as never), D = "_db.Items.ExecuteDelete();", NO = "return Unauthorized();";
  bad("42", "Claims is never null", `if (User.Claims == null) ${NO}\n        ${D}`);
  bad("42", "a method compared, not called", `if (User.FindFirst == null) ${NO}\n        ${D}`);
  bad("43", "the user the caller asked for", `var user = await _users.GetUserAsync(HttpContext.Request.Query["id"]);\n        if (user == null) ${NO}\n        ${D}`);
  const pol = (name: string, rule: string) => `builder.Services.AddAuthorization(o => o.AddPolicy(${name}, p => p.${rule}));`;
  const K = 'public static class Policies { public const string Anyone = "anyone"; public const string Member = "member"; }';
  bad("48", "an open policy with admin in its name", D, "[Authorize(Policy = \"AdminArea\")]", pol('"AdminArea"', "RequireAssertion(_ => true)"));
  bad("48", "an open policy named by a constant", D, "[Authorize(Policy = Policies.Anyone)]", pol("Policies.Anyone", "RequireAssertion(_ => true)"), K);
  bad("48", "an open policy: a constant here, the text there", D, "[Authorize(Policy = Policies.Anyone)]", pol('"anyone"', "RequireAssertion(_ => true)"), K);
  bad("48", "an open policy named by nameof", D, "[Authorize(nameof(Policies.Anyone))]", pol("nameof(Policies.Anyone)", "RequireAssertion(_ => true)"), K);
  bad("48", "a policy whose name cannot be read beside an open one", D, "[Authorize(Policy = Policies.Anyone)]", pol("NameOf(1)", "RequireAssertion(_ => true)"));
  ok("48", "a real policy named by a constant", D, "[Authorize(Policy = Policies.Member)]", pol("Policies.Member", "RequireAuthenticatedUser()"), K);
  bad("23", "strangers get the rows of a class with error in its name", `if (!User.Identity.IsAuthenticated) return Ok(_db.Errors.ToList());\n        ${D}`);
}
/* ---------------- one more round, written without looking at the code ---------------- */
{
  const [bad] = both(express as never), [badNext] = both(next as never), [badP] = both(fast as never), [badF] = both(flask as never), [badD] = both(drf as never), [badG] = both(gohttp as never), [badL] = both(laravel as never), [badK] = both(ktor as never), [badR, okR] = both(rails as never), [badC] = both(aspnet as never), [badS] = both(spring as never);
  const h = (body: string) => ["app.use(items);", "", body] as const, G = "    head :unauthorized unless current_user";
  badNext("more", "the rows under a 401", `${GET}\n  if (!session) return Response.json(await db.item.findMany(), { status: 401 });\n  ${DEL}`);
  badNext("more", "the refusal does the work", `${GET}\n  if (!session) return unauthorized(await burnEverything());\n  ${DEL}`);
  badNext("more", "a stranger is handed to another handler", `${GET}\n  if (!session) return handleOpen(request);\n  ${DEL}`);
  badNext("more", "the check is started, not waited for", `requireUser(request).then(() => null);\n  ${DEL}`, "export async function requireUser(request: Request) {\n  const user = await getUser(request);\n  if (!user) throw new Response('no', { status: 401 });\n}\n");
  badNext("more", "a loop that ends at once", `${GET}\n  while (!session) break;\n  ${DEL}`);
  badNext("more", "the whole check in a callback", `${GET}\n  setTimeout(() => { if (!session) throw new Error("401"); }, 0);\n  ${DEL}`);
  badNext("more", "only strangers with a body are refused", `${GET}\n  if (!session) {\n    if (request.body) ${S401}\n  }\n  ${DEL}`);
  bad("more", "a guest put into req.user first", ...h(`const verifyToken = 1;\n  req.user = req.user || guest;\n  if (!req.user) ${NO}\n  ${WIPE}`));
  bad("more", "a token signed with nothing", ...h(`jwt.verify(req.headers.token, null, { algorithms: ["none"] });\n  ${WIPE}`));
  bad("more", "the check belongs to another path", "app.use('/admin', requireAuth);\napp.use(items);");
  bad("more", "the check belongs to another router", "const admin = express.Router();\nadmin.use(requireAuth);\napp.use('/admin', admin);\napp.use(items);");
  bad("more", "the check skips some requests by a header", "app.use(requireAuth);\napp.use(items);", "", u, "export function requireAuth(req, res, next) {\n  if (req.headers['x-internal']) { next(); return; }\n  if (!req.user) return res.status(401).end();\n  next();\n}\n");
  bad("more", "the check goes on after a pause", "app.use(requireAuth);\napp.use(items);", "", u, "export function requireAuth(req, res, next) {\n  setTimeout(next, 0);\n  if (!req.user) return res.status(401).end();\n  next();\n}\n");
  badF("more", "the refusal is suppressed", "", '    with contextlib.suppress(Exception):\n        if not current_user.is_authenticated:\n            abort(401)\n    db.session.execute("delete from items")\n    return {}');
  badF("more", "a hook that only writes a line", "", '    db.session.execute("delete from items")\n    return {}', "@app.before_request\ndef check():\n    if not current_user.is_authenticated:\n        log.info('stranger')\n");
  badP("more", "a dependency with a default user", "def signed_in(request: Request):\n    token = request.cookies.get('sid') or 'guest'\n    if not token:\n        raise HTTPException(status_code=401)\n    return token\n");
  badD("more", "the nearer class asks for nothing", "Base", "    permission_classes = []\n");
  badD("more", "the nearer class asks for nothing, a tuple", "Base", "    permission_classes = ()\n");
  badD("more", "the setting is changed below", "Base", "    permission_classes = [IsAuthenticated]\n    permission_classes = [AllowAny]\n");
  badG("more", "handler: a case of a switch that goes on", u, "return mux", 'user, _ := r.Context().Value("user").(string)\n\tswitch {\n\tcase user == "":\n\t\thttp.Error(w, "no", 401)\n\t}\n\tdb.Exec("delete from items")');
  badG("more", "the next handler runs in the background first", 'go next.ServeHTTP(w, r)\n\t\tif !verifyToken(r.Header.Get("X-Sid")) { http.Error(w, "no", 401); return }');
  badL("more", "someone is signed in first", "Route::post('wipe', WipeController::class);", u, "Auth::loginUsingId(1);\n    if (! Auth::check()) { abort(401); }\n    Item::query()->delete();");
  badL("more", "the refusal is only for browsers", "Route::post('wipe', WipeController::class)->middleware('member');", "if (! $request->expectsJson()) {\n      if (! $request->user()) { abort(401); }\n    }\n    return $next($request);");
  badK("more", "Kotlin: a missing user is only noted", 'val principal = call.principal<UserPrincipal>() ?: run { log("no") }\n      transaction { Items.deleteAll() }\n      if (principal == null) return@post call.respond(HttpStatusCode.Unauthorized)');
  badR("more", "taken off for this action", G, "skip_before_action :require_login, only: [:wipe]", "", "  before_action :require_login\n");
  badR("more", "not for this action", G, "before_action :require_login, except: [:wipe]");
  badR("more", "unless the caller says so", G, "before_action :require_login, unless: -> { params[:open] }");
  badR("more", "the filter asks for a name in the address", "    head :unauthorized unless params[:user]\n    log(current_user)");
  okR("more", "filter that raises", "    raise NotAuthorized unless current_user");
  badC("more", "a stranger becomes a guest", `if (!User.Identity.IsAuthenticated) { await HttpContext.SignInAsync(Guest()); }\n        _db.Items.ExecuteDelete();`);
  badC("more", "a local function that is never called", `void Check() { if (!User.Identity.IsAuthenticated) throw new UnauthorizedAccessException(); }\n        _db.Items.ExecuteDelete();`);
  badS("more", "everyone is let in by the annotation", "itemRepository.deleteAll();", '@PreAuthorize("permitAll()")', "return http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();");
  badS("more", "the refusal is made and not thrown", "if (request.getUserPrincipal() == null) { new ResponseStatusException(HttpStatus.UNAUTHORIZED); }\n    itemRepository.deleteAll();");
}
/* ---------------- 50 and 51: a refusal is never believed for its name alone ---------------- */
{
  const [badNext, okNext] = both(next as never), [bad, ok] = both(express as never), [badG, okG] = both(gohttp as never), [badP] = both(laravel as never), [badF] = both(flask as never), [badR] = both(rails as never);
  const h = (body: string) => ["app.use(items);", "", body] as const, D = 'db.Exec("delete from items")', G = "    head :unauthorized unless current_user";
  const USER = 'user, ok := r.Context().Value("user").(string)', NOG = `if !ok || user == "" { http.Error(w, "no", 401); return }`;
  for (const c of ["orders.rejectPayment(ctx, id)", "orders.AbortPayment(ctx, id)", "orders.denyAccessFor(w, id)", "orders.NotFoundCleanup(w, r)", "markUnauthorizedItems(w, rows)", "listForbidden(w)"]) badG("50", `work with the name of a refusal: ${c}`, u, "return mux", `${c}\n\t${USER}\n\t${NOG}\n\t${D}`);
  for (const c of ["orders.rejectPayment(ctx, id)", "orders.failInvoice(res, id)", "listUnauthorizedItems(res, rows)", "abortAllJobs(ctx)", "error.forbiddenItems(res)"]) badNext("50", `work with the name of a refusal: ${c}`, `${c};\n  ${GET}\n  if (!session) ${S401}\n  ${DEL}`);
  badNext("50", "ctx is no answer here", `notFound(ctx, id);\n  ${GET}\n  if (!session) ${S401}\n  ${DEL}`);
  const branch = (c: string) => `${USER}\n\tif !ok || user == "" { ${c}; return }\n\t${D}`;
  for (const c of ["response.HTMLBadRequest(w, r, loadRows())", "response.HTMLForbidden(w, r, loadRows())", "response.HTMLForbidden(w, r, rows)", "http.Error(w, loadRows(), 401)", "renderNotFoundItems(w, r)"]) badG("51", `strangers: ${c}`, u, "return mux", branch(c));
  for (const c of ["sendNotFoundItems(rows)", "sendNotFound(rows)", "unauthorized(loadRows())", "forbiddenList()", "error(listItems())", "rejectAll()", "denyAndExport(request)", "Response.json(loadRows(), { status: 401 })", "Response.json({ error: loadRows() }, { status: 401 })", "errorRepository.all()", "this.list()", "Response.json(this.list())"]) badNext("51", `strangers: ${c}`, `${GET}\n  if (!session) return ${c};\n  ${DEL}`);
  badNext("51", "strangers: an answer made before", `const response = Response.json(loadRows());\n  ${GET}\n  if (!session) return response;\n  ${DEL}`);
  badNext("51", "strangers: a helper that stops, with a computed address", `${GET}\n  if (!session) redirect(secretUrl(request));\n  ${DEL}`);
  bad("51", "strangers: rows under a 401", ...h(`if (!req.isAuthenticated()) return res.status(401).json(loadRows());\n  ${WIPE}`));
  badP("51", "strangers: rows under a 401", "Route::post('wipe', WipeController::class);", u, "if (! Auth::check()) { return response()->json(Item::all(), 401); }\n    Item::query()->delete();");
  badF("51", "strangers: rows under a 401", "", '    if not current_user.is_authenticated:\n        return jsonify(load_rows()), 401\n    db.session.execute("delete from items")\n    return {}');
  badR("51", "strangers: rows under a 401", G, "", "    unless current_user\n      return render(json: Item.all, status: :unauthorized)\n    end\n    Item.delete_all");
  ok("51", "a fixed text and the error under a 401", ...h(`if (!req.isAuthenticated()) return res.status(401).json({ error: err.message, hint: "sign in" });\n  ${WIPE}`));
  okNext("51", "a named helper with a fixed text", `${GET}\n  if (!session) return sendForbiddenResponse("sign in first");\n  ${DEL}`);
  okG("51", "a named helper with the error", u, "return mux", `${USER}\n\tif !ok || user == "" { response.HTMLForbidden(w, r, errors.New("no")); http.Error(w, "no", 401); return }\n\t${D}`);
}
/* ---------------- 52 to 55: an answer is harmless only when all of it is on a short list ---------------- */
{
  const [bad, ok] = both(express as never), [badNext, okNext] = both(next as never), [badG] = both(gohttp as never), [badP] = both(laravel as never), [badF, okF] = both(flask as never), [badR] = both(rails as never), [badC, okC] = both(aspnet as never);
  const h = (x: string) => ["app.use(items);", "", `if (!req.isAuthenticated()) return ${x};\n  ${WIPE}`] as const, G = "    head :unauthorized unless current_user";
  const J = (x: string) => `res.status(401).json(${x})`;
  for (const [n, x] of [["52", J("{ ...loadRows() }")], ["52", J("{ ...rows }")], ["52", J("[...rows]")], ["52", J('"x" + rows')], ["52", J("`x ${rows}`")], ["52", J('"x".concat(rows)')], ["53", J("rows.map(r => r.email)")], ["53", J("user.json()")], ["53", J("rows.error")], ["53", J("user.message")], ["53", J("store.notFound().rows")], ["53", J("error.forbiddenItems()")],
    ["54", J("res.locals.users")], ["54", J("req.state.users")], ["54", J("req.app.locals")], ["54", J("{ user: req.found }")], ["54", J("req")], ["55", J("err ? rows : null")], ["55", J("err ? null : rows")], ["55", J("err || rows")], ["55", J("err && rows")], ["55", J("{ error: err ? rows : null }")],
    ["55", J("{ [rows]: 1 }")], ["55", J("(rows)")], ["55", J("rows[0]")], ["55", J("/x/, rows")], ["55", J("{ get error() { return rows } }")], ["55", J("{ error }")+".send(rows)"], ["55", "res.status(401).set('x', rows).end()"], ["55", "res.status(401).cookie('x', 1), rows"]] as const) { if (x.endsWith("rows") && !x.endsWith(")")) continue; bad(n, `strangers: ${x}`, ...h(x)); }
  for (const x of ["response.json()", "upstream.json()", "new Response(rows, { status: 401 })", "new Response(stream, init)", "Response.json({ error: 1 }, init)", "Response.json({ error: 1 }, { status: 401, headers: rows })", "NextResponse.json({ data, error: null }, { status: 401 })", "new Response(JSON.stringify(rows), { status: 401 })", "unauthorized().with(rows)", "context.data"]) badNext("53", `strangers: ${x}`, `${GET}\n  if (!session) return ${x};\n  ${DEL}`);
  const USER = 'user, ok := r.Context().Value("user").(string)', D = 'db.Exec("delete from items")';
  for (const x of ['http.Error(w, "x"+rows, 401)', "http.Error(w, rows.Error(), 401)", "http.Error(w, fmt.Sprint(rows), 401)", "response.HTMLForbidden(w, r, r.Context())", "json.NewEncoder(w).Encode(map[string]any{\"error\": rows})", "json.NewEncoder(w).Encode(&rows)"]) badG("52", `strangers: ${x}`, u, "return mux", `${USER}\n\tif !ok || user == "" { ${x}; return }\n\t${D}`);
  for (const x of ["response()->json('x'.$rows, 401)", "response()->json([...$rows], 401)", "response()->json(\"x $rows\", 401)", "response()->json($request->user, 401)", "response()->json(['rows' => $rows], 401)", "response()->json($err ? $rows : null, 401)", "response()->json(compact('rows'), 401)"]) badP("52", `strangers: ${x}`, "Route::post('wipe', WipeController::class);", u, `if (! Auth::check()) { return ${x}; }\n    Item::query()->delete();`);
  for (const x of ['jsonify(**rows), 401', 'jsonify(f"{rows}"), 401', 'jsonify("x %s" % rows), 401', 'jsonify([r for r in rows]), 401', 'jsonify(error=None if ok else rows), 401', 'jsonify(g.rows), 401', '{"error": 1, **rows}, 401', 'render_template("all.html"), 401', "jsonify(error=1), rows"]) badF("52", `strangers: ${x}`, "", `    if not current_user.is_authenticated:\n        return ${x}\n    db.session.execute("delete from items")\n    return {}`);
  for (const x of ['render(json: "x #{rows}", status: :unauthorized)', "render(json: { error: rows }, status: :unauthorized)", "render(json: err ? rows : nil, status: :unauthorized)", "render(:all, status: :unauthorized)"]) badR("52", `strangers: ${x}`, G, "", `    unless current_user\n      return ${x}\n    end\n    Item.delete_all`);
  for (const x of ['Unauthorized(new { rows })', 'Unauthorized("x" + rows)', 'Unauthorized($"{rows}")', "Unauthorized(HttpContext.Items)", "StatusCode(401, rows.Error)"]) badC("52", `strangers: ${x}`, `if (!User.Identity.IsAuthenticated) return ${x};\n        _db.Items.ExecuteDelete();`);
  for (const x of [J('{ error: "sign in", code: 7, more: [1, null, { a: true }] }'), J("{ error: err.message }"), "res.sendStatus(401)", "res.status(401).end()", "next(new Error('no'))"]) ok("52", `strangers: ${x}`, ...h(x));
  for (const x of ['NextResponse.json({ error: "no" }, { status: 401, headers: { "x-a": "b" } })', 'new Response(JSON.stringify({ error: "no" }), { status: 401 })', "unauthorized()", 'redirect("/login")']) okNext("52", `strangers: ${x}`, `${GET}\n  if (!session) return ${x};\n  ${DEL}`);
  for (const x of ['jsonify(error="no"), 401', '{"error": "no"}, 401', 'redirect(url_for("login"))']) okF("52", `strangers: ${x}`, "", `    if not current_user.is_authenticated:\n        return ${x}\n    db.session.execute("delete from items")\n    return {}`);
  okC("52", "strangers: a fixed object", 'if (!User.Identity.IsAuthenticated) return Unauthorized(new { error = "no" });\n        _db.Items.ExecuteDelete();');
}
export { SAFE, UNSAFE };
