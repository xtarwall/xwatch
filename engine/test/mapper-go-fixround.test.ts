/**
 * Go pack fix round (review XW-GO, 17 Dec 2026): one test per reviewer finding, built from the reviewer's own probes.
 * The rule under test everywhere: false assurance is the worst outcome. When the pack is unsure, a route says "unknown"
 * or is listed as not understood; it never says "guarded" on a guess and never a confident "none".
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapGo } from "../src/mapper/lang/go/index.ts";

const MOD = (req: string) => `module example.com/app\n\ngo 1.22\n\nrequire (\n${req}\n)\n`;
const CHI = MOD("\tgithub.com/go-chi/chi/v5 v5.0.12");
const HDR = `package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\n`;
function run(files: Record<string, string>) {
  const r = mapGo(Object.entries(files).map(([path, text]) => ({ path, text } as never)));
  return {
    r,
    found: r.found.map((f) => `${f.method} /${f.segments.join("/")} ${f.facts!.guard}`).sort(),
    unc: r.uncovered.map((u) => `${u.reason}${u.method ? ":" + u.method : ""}`).sort(),
  };
}
const res = (name: string) => `${HDR}type ${name}H struct{}
func (h *${name}H) Routes() chi.Router {
	r := chi.NewRouter()
	r.Delete("/{id}", h.del${name})
	return r
}
func (h *${name}H) del${name}(w http.ResponseWriter, r *http.Request) { w.Write(nil) }
`;

/* ---------- blocker 1: links by declaration, caps list routes ---------- */
test("B1: same-named Routes() methods link by receiver type (literal and variable receivers), never cross-wired", () => {
  for (const main of [
    `func main() {\n\tr := chi.NewRouter()\n\tr.With(RequireAdmin).Mount("/admin", (&adminH{}).Routes())\n\tr.Mount("/notes", (&notesH{}).Routes())\n\thttp.ListenAndServe(":3000", r)\n}\n`,
    `func main() {\n\tr := chi.NewRouter()\n\tah := &adminH{}\n\tnh := &notesH{}\n\tr.With(RequireAdmin).Mount("/admin", ah.Routes())\n\tr.Mount("/notes", nh.Routes())\n\thttp.ListenAndServe(":3000", r)\n}\n`,
  ]) {
    const { found } = run({ "go.mod": CHI, "main.go": HDR + main, "admin.go": res("admin"), "notes.go": res("notes") });
    assert.deepEqual(found, ["DELETE /admin/{id} admin", "DELETE /notes/{id} none"]);
  }
});

test("B1: ten same-named Routes() mounts give ten routes, each under its own prefix (no phantoms, none dropped)", () => {
  const names = "abcdefghij".split("");
  const files: Record<string, string> = { "go.mod": CHI, "main.go": `${HDR}func main() {\n\tr := chi.NewRouter()\n${names.map((n) => `\t${n}v := &${n}H{}\n\tr.Mount("/${n}", ${n}v.Routes())`).join("\n")}\n\thttp.ListenAndServe(":3000", r)\n}\n` };
  for (const n of names) files[`${n}.go`] = res(n);
  const { found, unc } = run(files);
  assert.deepEqual(found, names.map((n) => `DELETE /${n}/{id} none`));
  assert.deepEqual(unc, []);
});

test("B1: Register(r) helpers in two packages link by package, not by name", () => {
  const { found } = run({
    "go.mod": CHI,
    "main.go": `package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n\t"example.com/app/admin"\n\t"example.com/app/public"\n)\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Route("/admin", func(r chi.Router) { r.Use(RequireAdmin); admin.Register(r) })\n\tr.Route("/pub", func(r chi.Router) { public.Register(r) })\n\thttp.ListenAndServe(":3000", r)\n}\n`,
    "admin/a.go": `package admin\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\nfunc Register(r chi.Router) { r.Delete("/users/{id}", del) }\nfunc del(w http.ResponseWriter, r *http.Request) { w.Write(nil) }\n`,
    "public/p.go": `package public\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n)\nfunc Register(r chi.Router) { r.Get("/items", list) }\nfunc list(w http.ResponseWriter, r *http.Request) { w.Write(nil) }\n`,
  });
  assert.deepEqual(found, ["DELETE /admin/users/{id} admin", "GET /pub/items none"]);
});

test("B1: a helper called from more places than the mount cap lists the rest (never a silent drop)", () => {
  const prefixes = Array.from({ length: 10 }, (_, i) => `p${i}`);
  const { found, unc } = run({ "go.mod": CHI, "main.go": `${HDR}func main() {\n\tr := chi.NewRouter()\n${prefixes.map((p) => `\tr.Route("/${p}", func(r chi.Router) { reg(r) })`).join("\n")}\n\thttp.ListenAndServe(":3000", r)\n}\nfunc reg(r chi.Router) { r.Get("/x", h) }\nfunc h(w http.ResponseWriter, r *http.Request) {}\n` });
  assert.equal(found.length, 8);
  assert.ok(unc.includes("mount_unresolved:GET"), unc.join(","));
});

test("B1: a call the pack cannot pin to one declaration links nothing; its routers' routes are listed", () => {
  const { found, unc } = run({ "go.mod": CHI, "main.go": `${HDR}type router interface{ Routes() chi.Router }\nfunc main() {\n\tr := chi.NewRouter()\n\tvar x router = pick()\n\tr.With(RequireAdmin).Mount("/admin", x.Routes())\n\thttp.ListenAndServe(":3000", r)\n}\n`, "admin.go": res("admin"), "notes.go": res("notes") });
  assert.deepEqual(found, []);
  assert.equal(unc.filter((u) => u === "mount_unresolved:DELETE").length, 2);
});

/* ---------- blocker 2: a returned router is a root only when nothing unread may mount it ---------- */
test("B2: Mount of an http.Handler-returning method on a constructor result keeps prefix and guard ((&T{}).Routes() is in B1)", () => {
  const { found } = run({ "go.mod": CHI, "main.go": `${HDR}func main() {\n\tr := chi.NewRouter()\n\tr.With(RequireAdmin).Mount("/admin", newAdmin(db).Handler())\n\thttp.ListenAndServe(":3000", r)\n}\ntype admin struct{}\nfunc newAdmin(d any) *admin { return &admin{} }\nfunc (a *admin) Handler() http.Handler {\n\tr := chi.NewRouter()\n\tr.Delete("/users/{id}", delUser)\n\treturn r\n}\nfunc delUser(w http.ResponseWriter, r *http.Request) { w.Write(nil) }\n` });
  assert.deepEqual(found, ["DELETE /admin/users/{id} admin"]);
});
test("B2: a Mount of something repo-local the pack cannot read keeps unmounted returned routers from becoming roots", () => {
  const { found, unc } = run({ "go.mod": CHI, "main.go": `${HDR}var subs = map[string]chi.Router{}\nfunc main() {\n\tr := chi.NewRouter()\n\tsubs["admin"] = (&adminH{}).Routes()\n\tr.With(RequireAdmin).Mount("/admin", subs["admin"])\n\thttp.ListenAndServe(":3000", r)\n}\n`, "admin.go": res("admin") });
  assert.deepEqual(found, []);
  assert.ok(unc.includes("mount_unresolved:DELETE"), unc.join(","));
});

/* ---------- blockers 3 and 4: no false "guarded" ---------- */
test("B3: chi jwtauth.Verifier never rejects: not a guard; Authenticator is", () => {
  const { found } = run({ "go.mod": MOD("\tgithub.com/go-chi/chi/v5 v5.0.12\n\tgithub.com/go-chi/jwtauth/v5 v5.3.0"), "main.go": `package main\nimport (\n\t"net/http"\n\t"github.com/go-chi/chi/v5"\n\t"github.com/go-chi/jwtauth/v5"\n)\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Use(jwtauth.Verifier(tokenAuth))\n\tr.Get("/public/items/{id}", getItem)\n\tr.Group(func(r chi.Router) {\n\t\tr.Use(jwtauth.Authenticator(tokenAuth))\n\t\tr.Get("/me", me)\n\t})\n\thttp.ListenAndServe(":3000", r)\n}\nfunc getItem(w http.ResponseWriter, r *http.Request) { w.Write(nil) }\nfunc me(w http.ResponseWriter, r *http.Request) { w.Write(nil) }\n` });
  assert.deepEqual(found, ["GET /me session", "GET /public/items/{id} unknown"]);
});
test("B4: a Use inside if / for / switch is conditional (unknown); the same Use unconditionally is a guard", () => {
  const gin = MOD("\tgithub.com/gin-gonic/gin v1.9.1");
  const mw = `func AuthRequired() gin.HandlerFunc { return func(c *gin.Context) { if !verifyToken(c.GetHeader("A")) { c.AbortWithStatus(401) } } }\nfunc export(c *gin.Context) { c.JSON(200, nil) }\n`;
  for (const wrap of ["if cfg.EnableAuth {\n\t\tr.Use(AuthRequired())\n\t}", "for _, m := range []int{1} {\n\t\t_ = m\n\t\tr.Use(AuthRequired())\n\t}", "switch mode {\n\tcase 1:\n\t\tr.Use(AuthRequired())\n\t}"]) {
    const { found } = run({ "go.mod": gin, "main.go": `package main\nimport "github.com/gin-gonic/gin"\nfunc main() {\n\tr := gin.Default()\n\t${wrap}\n\tr.GET("/admin/export", export)\n\tr.Run()\n}\n${mw}` });
    assert.deepEqual(found, ["GET /admin/export unknown"], wrap);
  }
  const { found } = run({ "go.mod": gin, "main.go": `package main\nimport "github.com/gin-gonic/gin"\nfunc main() {\n\tr := gin.Default()\n\tr.Use(AuthRequired())\n\tr.GET("/admin/export", export)\n\tr.Run()\n}\n${mw}` });
  assert.deepEqual(found, ["GET /admin/export session"]);
});

/* ---------- high 5-8 ---------- */
const NH = (main: string, extra = "") => ({ "go.mod": MOD(""), "main.go": `package main\nimport "net/http"\n${main}\nfunc requireAuth(next http.Handler) http.Handler { return next }\nfunc listUsers(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }\n${extra}` });
test("H5: whole-mux wraps through assignment, DefaultServeMux or srv.Handler are never a confident 'none'", () => {
  for (const main of [
    `func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc("GET /admin/users", listUsers)\n\tvar h http.Handler = mux\n\th = requireAuth(h)\n\thttp.ListenAndServe(":8080", h)\n}`,
    `func main() {\n\thttp.HandleFunc("GET /admin/users", listUsers)\n\thttp.ListenAndServe(":8080", requireAuth(http.DefaultServeMux))\n}`,
    `func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc("GET /admin/users", listUsers)\n\tsrv := &http.Server{Addr: ":8080", Handler: mux}\n\tsrv.Handler = requireAuth(srv.Handler)\n\tsrv.ListenAndServe()\n}`,
    `func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc("GET /admin/users", listUsers)\n\tvar h http.Handler = mux\n\tfor _, m := range chain { h = m(h) }\n\thttp.ListenAndServe(":8080", h)\n}`,
  ]) assert.deepEqual(run(NH(main)).found, ["GET /admin/users unknown"], main);
  // twins: served bare (directly or through http.Server) stays a finding
  for (const main of [
    `func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc("GET /admin/users", listUsers)\n\thttp.ListenAndServe(":8080", mux)\n}`,
    `func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc("GET /admin/users", listUsers)\n\tsrv := &http.Server{Addr: ":8080", Handler: mux}\n\tsrv.ListenAndServe()\n}`,
  ]) assert.deepEqual(run(NH(main)).found, ["GET /admin/users none"], main);
});
test("H6: a neutral-named gate that redirects or hides is not cleared; a pass-through logger is", () => {
  const body = (b: string) => ({ "go.mod": CHI, "main.go": `${HDR}func main() {\n\tr := chi.NewRouter()\n\tr.Use(gate)\n\tr.Get("/billing/invoices", invoices)\n\thttp.ListenAndServe(":3000", r)\n}\nfunc gate(next http.Handler) http.Handler {\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\t\t${b}\n\t\tnext.ServeHTTP(w, r)\n\t})\n}\nfunc invoices(w http.ResponseWriter, r *http.Request) { w.Write(nil) }\n` });
  assert.deepEqual(run(body(`sess, _ := store.Get(r, "sid"); if sess.Values["uid"] == nil { http.Redirect(w, r, "/signin", http.StatusFound); return }`)).found, ["GET /billing/invoices unknown"]);
  assert.deepEqual(run(body(`if !allowed(r) { http.NotFound(w, r); return }`)).found, ["GET /billing/invoices unknown"]);
  assert.deepEqual(run(body(`start := time.Now(); defer log.Println(time.Since(start))`)).found, ["GET /billing/invoices none"]);
});
test("H7: a wrapper taking a custom handler type: facts come from the wrapped handler", () => {
  const { found } = run({ "go.mod": MOD(""), "main.go": `package main\nimport "net/http"\ntype AppHandler func(w http.ResponseWriter, r *http.Request) error\nfunc main() {\n\tmux := http.NewServeMux()\n\tmux.Handle("DELETE /admin/users/{id}", logged(deleteUser))\n\thttp.ListenAndServe(":8080", mux)\n}\nfunc logged(h AppHandler) http.Handler { return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h(w, r) }) }\nfunc deleteUser(w http.ResponseWriter, r *http.Request) error { if !isAdmin(r) { w.WriteHeader(403); return nil }; return nil }\n` });
  assert.deepEqual(found, ["DELETE /admin/users/{id} admin"]);
});
test("H8: name-only guards: a path-skipping AuthMiddleware, a fiber Use with a non-literal prefix, an ignored jwt.Parse error", () => {
  const a = run({ "go.mod": CHI, "main.go": `package main\nimport (\n\t"net/http"\n\t"strings"\n\t"github.com/go-chi/chi/v5"\n)\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Use(AuthMiddleware)\n\tr.Post("/public/upload", up)\n\thttp.ListenAndServe(":3000", r)\n}\nfunc AuthMiddleware(next http.Handler) http.Handler { return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\tif strings.HasPrefix(r.URL.Path, "/public") { next.ServeHTTP(w, r); return }\n\tif r.Header.Get("Authorization") == "" { w.WriteHeader(401); return }\n\tnext.ServeHTTP(w, r) }) }\nfunc up(w http.ResponseWriter, r *http.Request) { r.FormFile("f") }\n` });
  assert.deepEqual(a.found, ["POST /public/upload unknown"]);
  const b = run({ "go.mod": MOD("\tgithub.com/gofiber/fiber/v2 v2.52.0"), "main.go": `package main\nimport "github.com/gofiber/fiber/v2"\nconst p = "/admin"\nfunc main() {\n\tapp := fiber.New()\n\tapp.Use(p, requireAuth)\n\tapp.Get("/open", hx)\n\tapp.Listen(":3000")\n}\nfunc requireAuth(c *fiber.Ctx) error { if c.Get("A") == "" { return fiber.ErrUnauthorized }; return c.Next() }\nfunc hx(c *fiber.Ctx) error { return c.SendString("x") }\n` });
  assert.deepEqual(b.found, ["GET /open unknown"]);
  const c = run({ "go.mod": CHI, "main.go": `${HDR}func main() {\n\tr := chi.NewRouter()\n\tr.Delete("/notes/{id}", del)\n\tr.Delete("/notes2/{id}", del2)\n\thttp.ListenAndServe(":3000", r)\n}\nfunc del(w http.ResponseWriter, r *http.Request) { tok, _ := jwt.Parse(hdr, kf); _ = tok }\nfunc del2(w http.ResponseWriter, r *http.Request) { tok, err := jwt.Parse(hdr, kf); if err != nil || !tok.Valid { w.WriteHeader(401); return } }\n` });
  assert.deepEqual(c.found, ["DELETE /notes/{id} unknown", "DELETE /notes2/{id} session"]);
});

test("merge gate: an admin-role call counts only in masked text and, in a handler body, only as a denying condition", () => {
  const { found } = run({ "go.mod": CHI, "main.go": `${HDR}func main() {\n\tr := chi.NewRouter()\n\tr.Get("/a", a)\n\tr.Get("/b", b)\n\tr.Get("/c", c)\n\tr.Get("/d", d)\n\thttp.ListenAndServe(":3000", r)\n}\n`
    + `func a(w http.ResponseWriter, r *http.Request) { w.Write([]byte("RequireRole(\\"admin\\")")) }\n`
    + `func b(w http.ResponseWriter, r *http.Request) { // HasRole("admin")\n\tw.Write(nil) }\n`
    + `func c(w http.ResponseWriter, r *http.Request) { RequireRole("admin"); w.Write(nil) }\n`
    + `func d(w http.ResponseWriter, r *http.Request) { if !u.HasRole("admin") { w.WriteHeader(403); return }; w.Write(nil) }\n` });
  assert.ok(!found.some((f) => / admin$/.test(f) && !f.startsWith("GET /d ")), found.join(" | "));
  assert.ok(found.includes("GET /d admin"), found.join(" | "));
  assert.ok(found.includes("GET /a none") && found.includes("GET /b none"), found.join(" | "));
});

/* ---------- mediums and lows ---------- */
test("M15: RequireRole is admin only for an admin role", () => {
  const { found } = run({ "go.mod": CHI, "main.go": `${HDR}func main() {\n\tr := chi.NewRouter()\n\tr.With(RequireRole("viewer")).Get("/reports", rep)\n\tr.With(RequireRole("admin")).Get("/admin/reports", rep)\n\thttp.ListenAndServe(":3000", r)\n}\nfunc rep(w http.ResponseWriter, r *http.Request) { w.Write(nil) }\n` });
  assert.deepEqual(found, ["GET /admin/reports admin", "GET /reports session"]);
});
test("M16: a bare name resolves in its own package only (another package's same-named func is not its body)", () => {
  const { found } = run({ "go.mod": CHI, "main.go": `${HDR}func main() {\n\tr := chi.NewRouter()\n\tr.Get("/admin/x", list)\n\thttp.ListenAndServe(":3000", r)\n}\nvar list = makeList()\n`, "other/o.go": `package other\nimport "net/http"\nfunc list(w http.ResponseWriter, r *http.Request) { w.Write(nil) }\n` });
  assert.deepEqual(found, ["GET /admin/x unknown"]);
});
test("L17 / L18 / L20: untracked receiver with a run-time path, one-line import block, repo method strings as an enum", () => {
  const a = run({ "go.mod": CHI, "main.go": `${HDR}type server struct{ router chi.Router }\nfunc (s *server) routes(prefix string) {\n\ts.router.Get(prefix+"/x", s.items)\n}\nfunc (s *server) items(w http.ResponseWriter, r *http.Request) {}\n` });
  assert.deepEqual(a.unc, ["dynamic_path"]);
  const b = run({ "go.mod": CHI, "main.go": `package main\nimport ("net/http"; "github.com/go-chi/chi/v5")\nfunc main() {\n\tr := chi.NewRouter()\n\tr.Get("/a", h)\n\thttp.ListenAndServe(":3000", r)\n}\nfunc h(w http.ResponseWriter, r *http.Request) {}\n` });
  assert.deepEqual(b.found, ["GET /a none"]);
  const c = run({ "go.mod": MOD("\tgithub.com/gin-gonic/gin v1.9.1"), "main.go": `package main\nimport "github.com/gin-gonic/gin"\nfunc main() {\n\tr := gin.New()\n\tr.Match([]string{"SECRETWORD"}, "/x", h)\n\tr.Run()\n}\nfunc h(c *gin.Context) {}\n` });
  assert.deepEqual(c.unc, ["unsupported_method:OTHER"]);
  assert.ok(!JSON.stringify(c.r.uncovered).includes("SECRET"));
});
test("L19: dependency tags and app facts come from the module that holds the routes, not tools/ or examples/", () => {
  const { r } = run({
    "go.mod": CHI, "main.go": `${HDR}func main() {\n\tr := chi.NewRouter()\n\tr.Get("/a", h)\n\thttp.ListenAndServe(":3000", r)\n}\nfunc h(w http.ResponseWriter, r *http.Request) {}\n`,
    "tools/go.mod": MOD("\tgithub.com/stripe/stripe-go/v81 v81.0.0\n\tgithub.com/supabase-community/supabase-go v0.0.4"), "tools/gen.go": `package main\nfunc main() {}\n`,
  });
  assert.deepEqual(r.depTags, []);
  assert.equal(r.app!.dataStore, "unknown");
});

/* ---------- XW7: a helper's Use reaches every caller's router in one linear pass, with no 256-step cap ---------- */
test("XW7: a conditional Use 300 helpers down still blocks a 'none' on the router handed down (one linear pass)", () => {
  const chain = (n: number) => `${HDR}func main() {\n r := chi.NewRouter()\n f0(r)\n r.Get("/a", h)\n http.ListenAndServe(":3000", r)\n}\nfunc h(w http.ResponseWriter, r *http.Request) {}\n`
    + Array.from({ length: n }, (_, i) => (i < n - 1 ? `func f${i}(r chi.Router) { f${i + 1}(r) }\n` : `func f${i}(r chi.Router) { if cfg { r.Use(requireAuth) } }\n`)).join("");
  for (const n of [3, 300]) assert.deepEqual(run({ "go.mod": CHI, "main.go": chain(n) }).found, ["GET /a unknown"], `chain of ${n}`);
});

/* ---------- rule 10: linear readers, 512 KB hostile inputs ---------- */
test("rule 10: hostile 512 KB Go inputs each map in under 1 s", { timeout: 60_000 }, () => {
  const GM = "module x\n\nrequire github.com/go-chi/chi/v5 v5.0.12\n";
  const cases: Record<string, string> = {
    imports: HDR + "import (\n".repeat(57_000),
    importws: HDR + "import (\n" + "\n".repeat(500_000) + ")\n",
    funcs: HDR + Array.from({ length: 12_000 }, (_, i) => `func f${i}(r chi.Router) { x := 1; _ = x }\n`).join(""),
    uses: HDR + "func main() {\n r := chi.NewRouter()\n" + " r.Use(mwX)\n r.Get(\"/a\", h)\n".repeat(15_000) + "}\nfunc mwX(n http.Handler) http.Handler { return n }\nfunc h(w http.ResponseWriter, r *http.Request) {}\n",
    ifs: HDR + "func main() {\n r := chi.NewRouter()\n" + " r.Get(\"/a\", h)\n".repeat(50) + "}\nfunc h(w http.ResponseWriter, r *http.Request) {\n" + Array.from({ length: 12_000 }, (_, i) => ` u${i} := r.Context().Value(1)\n`).join("") + " if x {\n }\n".repeat(12_000) + "}\n",
    bigbody: HDR + "func main() {\n r := chi.NewRouter()\n" + " r.Post(\"/a\", h)\n".repeat(2000) + "}\nfunc h(w http.ResponseWriter, r *http.Request) {\n" + " a.b = c\n".repeat(50_000) + "}\n",
    paramchain: HDR + "func main() {\n r := chi.NewRouter()\n f0(r)\n}\n" + Array.from({ length: 6000 }, (_, i) => `func f${i}(r chi.Router) { r.Use(m); f${i + 1}(r); r.Get("/x", h) }\n`).join(""),
    routerargs: HDR + "func main() {\n r := chi.NewRouter()\n g(" + "r, ".repeat(120_000) + "r)\n}\n",
    longident: HDR + "func main() {\n" + "a".repeat(500_000) + ".Get(x, y)\n}\n",
    nested: HDR + "func main() {\n r := chi.NewRouter()\n" + " r.Route(\"/a\", func(r chi.Router) {\n".repeat(3000) + " r.Get(\"/x\", h)\n" + " })\n".repeat(3000) + "}\n",
  };
  for (const [name, text] of Object.entries(cases)) {
    const t0 = Date.now();
    const r = mapGo([{ path: "go.mod", text: GM } as never, { path: "main.go", text } as never]);
    const ms = Date.now() - t0;
    assert.ok(ms < 1000, `${name}: ${text.length} bytes took ${ms} ms`);
    assert.ok(r.found.length + r.uncovered.length >= 0);
    if (name === "paramchain") assert.ok(r.uncovered.length > 0, "a router chain past the depth cap is listed");
  }
});
