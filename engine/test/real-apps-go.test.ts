/**
 * Go sign-in that sits on a group, a whole router or in a service method (real-apps, 1 Jan 2027). Each guarded shape has
 * an unsafe twin that must read "none" (or "unknown" where a check may sit out of sight). In memory only.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

const map = (mod: string, files: Record<string, string>) => mapFiles([{ path: "go.mod", text: `module shop\n\nrequire ${mod} v1.0.0\n` }, ...Object.entries(files).map(([path, text]) => ({ path, text }))]);
const guards = (r: ReturnType<typeof map>) => Object.fromEntries(r.allRoutes.map((x) => [`${x.method} ${x.path}`, x.facts.guard]));

const GATE = (then: string) => `package gate
import "github.com/gin-gonic/gin"
type Gate struct { Users map[string]int }
func (g *Gate) RequireMember(c *gin.Context) { g.checkOr(c) }
func (g *Gate) OptionalMember(c *gin.Context) { g.checkOr(c) }
func (g *Gate) checkOr(c *gin.Context) {
	if _, ok := g.Users[c.GetHeader("X-Sid")]; !ok { ${then} }
}
`;
const API = `package api
import "github.com/gin-gonic/gin"
type Items struct { Names []string }
func (i *Items) Wipe(c *gin.Context) { i.Names = nil }
`;
const SERVER = (mw: string, wrap = "{") => `package main
import (
	"shop/api"
	"shop/gate"
	"github.com/gin-gonic/gin"
)
func main() {
	r := gin.New()
	g := gate.Gate{}
	items := api.Items{}
	r.Group("/open").POST("/wipe", items.Wipe)
	r.Group("/chain").Use(g.${mw}).POST("/wipe", items.Wipe)
	in := r.Group("/in")
	${wrap}
		in.Use(g.${mw})
		in.POST("/wipe", items.Wipe)
	}
	r.Run()
}
`;
const gin = (then: string, mw = "RequireMember", wrap?: string) => {
  const r = map("github.com/gin-gonic/gin", { "gate/gate.go": GATE(then), "api/items.go": API, "main.go": SERVER(mw, wrap) });
  assert.equal(r.localSkipped.length, 0); // the handler on a typed variable was read
  return guards(r);
};

test("Go: a group's middleware counts by what it does (401), through its own helper methods, also inside a bare block", () => {
  assert.deepEqual(gin("c.AbortWithStatus(401)"), { "POST /open/wipe": "none", "POST /chain/wipe": "session", "POST /in/wipe": "session" });
});

test("Go: the same middleware that never refuses, is optional, or runs only sometimes is not a sign-in check", () => {
  assert.deepEqual(gin("c.Set(\"guest\", true)"), { "POST /open/wipe": "none", "POST /chain/wipe": "unknown", "POST /in/wipe": "unknown" });
  assert.equal(gin("c.AbortWithStatus(401)", "OptionalMember")["POST /chain/wipe"], "unknown");
  assert.equal(gin("c.AbortWithStatus(401)", "RequireMember", "if len(items.Names) > 3 {")["POST /in/wipe"], "unknown");
});

const MUX = (last: string, mid = "") => `package web
import "net/http"
type gate struct { keys map[string]bool }
func (g *gate) checkAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k := r.Header.Get("X-Sid")
		${mid}
		if !g.keys[k] { w.WriteHeader(http.StatusUnauthorized); return }
		next.ServeHTTP(w, r)
	})
}
func New() http.Handler {
	g := &gate{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /wipe", wipe)
	${last}
}
func wipe(w http.ResponseWriter, r *http.Request) { w.Write(nil) }
`;
const mux = (last: string, mid?: string) => guards(map("example.com/x", { "web/web.go": MUX(last, mid) }))["POST /wipe"];

test("Go: a check around the whole router counts only when it is the router's only way out", () => {
  assert.equal(mux("return g.checkAuth(mux)"), "session");
  assert.equal(mux("return mux"), "none");
  assert.equal(mux("if len(g.keys) == 0 { return mux }\n\treturn g.checkAuth(mux)"), "unknown");
  assert.equal(mux("return g.checkAuth(mux)", 'if k == "" { next.ServeHTTP(w, r); return }'), "unknown"); // lets a caller with no key in
});

const GW = `package gen
import (
	"net/http"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
)
func RegisterServer(mux *runtime.ServeMux) { mux.Handle(http.MethodPost, pattern_Notes_Wipe_0, func(w http.ResponseWriter, req *http.Request, p map[string]string) {}) }
func RegisterClient(mux *runtime.ServeMux) { mux.Handle(http.MethodPost, pattern_Notes_Wipe_0, func(w http.ResponseWriter, req *http.Request, p map[string]string) {}) }
var pattern_Notes_Wipe_0 = runtime.MustPattern(runtime.NewPattern(1, []int{2, 0, 2, 1, 1, 0, 4, 1, 5, 2}, []string{"v1", "notes", "id"}, "wipe"))
`;
const SVC = (check: string) => `package svc
import "context"
type Service struct {
	pb.UnimplementedNotesServer
	store Store
}
func (s *Service) Wipe(ctx context.Context, req *pb.WipeRequest) (*pb.Empty, error) {
	user, err := s.currentUser(ctx)
	${check}
	return s.store.Wipe(req.Id)
}
`;
test("Go: a grpc-gateway route is read once, with its path, and judged by the service method; never called open", () => {
  const gw = (check: string) => { const r = map("github.com/grpc-ecosystem/grpc-gateway/v2", { "gen/notes.pb.gw.go": GW, "svc/svc.go": SVC(check), "main.go": 'package main\nimport "net/http"\nfunc main() { http.HandleFunc("GET /up", up) }\nfunc up(w http.ResponseWriter, r *http.Request) {}\n' }); assert.equal(r.coverage.length, 0); return guards(r); };
  assert.equal(gw("if err != nil || user == nil { return nil, status.Errorf(codes.Unauthenticated, \"sign in\") }")["POST /v1/notes/{id}:wipe"], "session");
  assert.equal(gw("_ = user")["POST /v1/notes/{id}:wipe"], "unknown");
});
