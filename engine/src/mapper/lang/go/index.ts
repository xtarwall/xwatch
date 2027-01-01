/**
 * Go language pack for the XWatch mapper: net/http (incl. Go 1.22 "METHOD /path/{id}" patterns), chi, gin, echo and
 * fiber. Reads files only; runs nothing (no Go toolchain); no network.
 *
 * Output is the same as the other packs: FoundRoute (facts worked out by the Go extractor) and CoverageEntry for every
 * route candidate it could not summarise, so the mapper's invariant "every route summarised or listed as not understood"
 * holds. Schema v1 has no Go framework names, so the app facts say framework "unknown".
 *
 * Model: every router value (a constructor result, a Group / With / Route sub-router, a router-typed function parameter,
 * a router a function returns) is a node; a node's full prefixes come from its edges up to a root (memoised, cycle-safe,
 * capped; a cap that cuts an edge lists the routes, never drops them). Links between a call and the function it calls
 * are made by the RESOLVED declaration (package, receiver type, name), never by a bare name: an ambiguous call links
 * nothing and its routers' routes are listed as `mount_unresolved`. A router a function returns becomes a root only when
 * no call to that function sits somewhere the pack could not follow.
 *
 * Every reader here is linear in its input (Rules.md rule 10): per-function scans run on the function's own span, the
 * bracket table answers every "where does this close" question, no regex is built from repo text, and the facts are
 * worked out once per handler and once per distinct middleware set.
 */
import { reached } from "../../limits.ts";
import { holds, losesError, VERIFYING } from "../../flow.ts";
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method } from "../../summary-v1.ts";
import { METHODS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { lineAt, literalAt } from "../../source.ts";
import { prepareGo, goMatchClose, goSplitArgs, funcBodyOpen } from "./source.ts";
import type { GoSource } from "./source.ts";
import { readGoMod, goDepTags, goAppFacts, GO_FRAMEWORK_MODS, GO_RATE_MODS, baseModule } from "./manifest.ts";
import { goHandlerFacts, goWrapPart, CLEAR_MW, GO_RATE_ANYWHERE } from "./facts.ts";
import type { GoSignals, WrapPart } from "./facts.ts";

export interface GoMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  depTags: string[];
}

type Kind = "nethttp" | "chi" | "gin" | "echo" | "fiber";
interface Span { start: number; end: number }
interface GoFile { path: string; dir: string; src: GoSource; alias: Map<string, string>; importPaths: string[]; funcs: FuncDecl[]; depth?: Uint16Array; rev?: Map<number, number>; split: Map<number, Span[] | null> }
interface FuncDecl { gf: GoFile; key: string; name: string; recv: string | null; recvName: string | null; line: number; params: Span; body: Span; result: string; ps: { name: string; type: string }[]; routerParams: Map<number, Kind>; handlerParam: boolean }
/** middleware text, sorted by what it can prove: `pos` = a named guard that certainly runs; `weak` = may only block a "none". */
interface Pieces { posMasked: string; posCode: string; weak: string; clear: string }
interface Use { pos: number; file: string; mw: Pieces; scoped: boolean }
interface Edge { parent: number; prefix: string | null; pos: number; file: string; mw: Pieces }
interface Node { id: number; kind: Kind; edges: Edge[]; uses: Use[]; root: boolean; returned: boolean; decl: FuncDecl | null; overflow: boolean }
interface Paths { prefix: string | null; pos: Pieces; key: string }
/** per function: variable -> type text (from `x := &T{}`, `var x T`) and variable -> callee text (`x := f(...)`). */
interface VarTypes { types: Map<string, string>; calls: Map<string, string> }
/** the function a handler or middleware expression is written in: its variables say what `h.list` is a method of. */
interface Scope { fn: FuncDecl; vt: VarTypes }

const MAX_MOUNTS = 8;
const MOUNT_BUDGET = 5000;
const MAX_USES = 64;
/** characters of Go helpers looked at for a lost error, every look counted. */
const MAX_HELPER_TEXT = 64 * 1024 * 1024;
const PIECE_CAP = 16_384;
const BODY_CAP = 65_536;
const MAX_NEST = 16;
const MAX_PARAM_EDGES = 64;
const EMPTY: Pieces = { posMasked: "", posCode: "", weak: "", clear: "" };
const OVERFLOW: Pieces = { ...EMPTY, weak: "?" };
/** weak middleware only ever blocks a "none": its text is never read, so it folds to one marker (no text grows down
 *  a chain of routers). */
const W = (x: string) => (/\S/.test(x) ? "?" : "");
/** join two middleware sets; a set past the cap keeps a weak marker (a cut guard may only become "unknown", never "none"). */
const join2 = (a: Pieces, b: Pieces): Pieces => {
  if (b === EMPTY) return a;
  if (a === EMPTY) return b;
  const cat = (x: string, y: string) => (x === "" ? y : y === "" ? x : x + "\n" + y);
  const j = { posMasked: cat(a.posMasked, b.posMasked), posCode: cat(a.posCode, b.posCode), weak: W(a.weak) || W(b.weak), clear: cat(a.clear, b.clear) };
  if (j.posMasked.length <= PIECE_CAP && j.posCode.length <= PIECE_CAP && j.clear.length <= PIECE_CAP) return j;
  return { posMasked: j.posMasked.slice(0, PIECE_CAP), posCode: j.posCode.slice(0, PIECE_CAP), weak: "?", clear: j.clear.slice(0, PIECE_CAP) };
};
const asWeak = (a: Pieces): Pieces => (W(a.posMasked) || W(a.weak) ? OVERFLOW : EMPTY);

const CTORS: Record<Kind, RegExp> = { nethttp: /^NewServeMux$/, chi: /^(NewRouter|NewMux)$/, gin: /^(Default|New)$/, echo: /^New$/, fiber: /^New$/ };
const ROUTER_TYPE: Record<Kind, RegExp> = { nethttp: /^ServeMux$/, chi: /^(Router|Mux)$/, gin: /^(Engine|RouterGroup|IRouter|IRoutes)$/, echo: /^(Echo|Group)$/, fiber: /^(Router|App)$/ };
const HANDLER_TYPE = /^(\*?\w+\.)?(Handler|HandlerFunc)$|^func\s*\(/;
const UNSUPPORTED = new Set(["HEAD", "OPTIONS", "CONNECT", "TRACE"]);
/** calls a router may be handed to without being wrapped: serving it, printing it, walking it. */
const SERVE = /^(ListenAndServe|ListenAndServeTLS|Serve|ServeTLS|Run|RunTLS|Start|StartTLS|Listen|ListenTLS|NewServer|Shutdown|Walk)$/;
/** verb name -> what it registers: an HTTP method, ANY (every method), METHOD (method in arg 0), MATCH (list in arg 0). */
function verbOf(kind: Kind, name: string): string | null {
  if (kind === "nethttp") return name === "Handle" || name === "HandleFunc" ? "PATTERN" : null;
  if (kind === "gin" || kind === "echo") {
    if (/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)$/.test(name)) return name;
    if (name === "Any") return "ANY";
    if (name === "Handle" || name === "Add") return "METHOD";
    if (name === "Match") return "MATCH";
    return null;
  }
  if (/^(Get|Post|Put|Patch|Delete|Head|Options|Connect|Trace)$/.test(name)) return name.toUpperCase();
  if (kind === "fiber") return name === "All" ? "ANY" : name === "Add" ? "METHOD" : null;
  if (name === "Handle" || name === "HandleFunc") return "ANY";
  if (name === "Method" || name === "MethodFunc") return "METHOD";
  return null;
}
/** a method name read from repo text, as an enum: a known method, or "OTHER" (repo strings never reach coverage). */
const methodEnum = (m: string): string => ((METHODS as readonly string[]).includes(m) || UNSUPPORTED.has(m) ? m : "OTHER");

function defaultAlias(path: string): string {
  const parts = baseModule(path).split("/");
  let last = parts[parts.length - 1];
  last = last.replace(/\.v\d+$/, "").replace(/^go-/, "").replace(/-go$/, "");
  return last.replace(/[^\w]/g, "");
}

function indexFile(f: RepoFile): GoFile {
  const src = prepareGo(f.text);
  const alias = new Map<string, string>();
  const importPaths: string[] = [];
  const addImp = (a: string | undefined, p: string) => { importPaths.push(p); if (a !== "_" && a !== ".") alias.set(a ?? defaultAlias(p), p); };
  // import blocks: the bracket table finds each block's ")" (an unclosed "import (" is skipped, never scanned to EOF);
  // lines are split on newlines and ";" (one-line `import ("a"; "b")`)
  let lastClose = -1;
  for (const im of src.code.matchAll(/^import[ \t]*\(/gm)) {
    const open = im.index! + im[0].length - 1;
    if (open < lastClose) continue;
    const close = goMatchClose(src, open);
    if (close < 0) continue;
    lastClose = close;
    for (const l of src.code.slice(open + 1, close - 1).split(/[\n;]/)) {
      const x = /^[ \t]*([\w.]+[ \t]+)?"([^"\n]{1,300})"/.exec(l);
      if (x) addImp(x[1]?.trim(), x[2]);
    }
  }
  for (const l of src.code.matchAll(/^import[ \t]+([\w.]+[ \t]+)?"([^"\n]{1,300})"/gm)) addImp(l[1]?.trim(), l[2]);
  const slash = f.path.lastIndexOf("/");
  const gf: GoFile = { path: f.path, dir: slash < 0 ? "" : f.path.slice(0, slash), src, alias, importPaths, funcs: [], split: new Map() };
  const m = src.masked;
  for (const d of m.matchAll(/^func[ \t]*(\([^()\n]*\)[ \t]*)?([A-Za-z_]\w*)[ \t]*(\[[^\]\n]*\][ \t]*)?\(/gm)) {
    const open = d.index! + d[0].length - 1;
    const close = goMatchClose(src, open);
    if (close < 0) continue;
    const bo = funcBodyOpen(src, close);
    if (bo < 0) continue;
    const bc = goMatchClose(src, bo);
    if (bc < 0) continue;
    const ps = paramTypes(src, open);
    const routerParams = new Map<number, Kind>();
    let handlerParam = false;
    ps.forEach((p, i) => { const k = routerKind(gf, p.type); if (k) routerParams.set(i, k); if (HANDLER_TYPE.test(p.type)) handlerParam = true; });
    const rm = d[1] ? /^\(\s*(?:([A-Za-z_]\w*)\s+)?\*?\s*([A-Za-z_]\w*)/.exec(d[1]) : null;
    gf.funcs.push({
      gf, key: `${f.path}:${bo}`, name: d[2], recv: rm ? rm[2] : null, recvName: rm?.[1] ?? null, line: lineAt(src, d.index!),
      params: { start: open, end: close }, body: { start: bo, end: bc }, result: m.slice(close, bo).trim(), ps, routerParams, handlerParam,
    });
  }
  return gf;
}

/** parameter names and types of the list whose "(" is at `open` (Go's `a, b T` grouping resolved). */
function paramTypes(src: GoSource, open: number): { name: string; type: string }[] {
  const args = goSplitArgs(src, open) ?? [];
  const raw = args.slice(0, 64).map((a) => src.masked.slice(a.start, Math.min(a.end, a.start + 400)).trim());
  const out: { name: string; type: string }[] = [];
  let pendingNames: string[] = [];
  for (const r of raw) {
    const m = /^([A-Za-z_]\w*)\s+(.+)$/s.exec(r);
    if (m) { for (const n of pendingNames) out.push({ name: n, type: m[2].trim() }); pendingNames = []; out.push({ name: m[1], type: m[2].trim() }); }
    else if (/^[A-Za-z_]\w*$/.test(r)) pendingNames.push(r);
    else out.push({ name: "", type: r });
  }
  for (const n of pendingNames) out.push({ name: "", type: n });
  return out;
}

function kindOfAlias(gf: GoFile, a: string): Kind | null {
  const p = gf.alias.get(a);
  if (!p) return null;
  if (p === "net/http") return "nethttp";
  return GO_FRAMEWORK_MODS[baseModule(p)] ?? null;
}
function routerKind(gf: GoFile, type: string): Kind | null {
  const m = /^\*?([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/.exec(type.trim());
  if (!m) return null;
  const k = kindOfAlias(gf, m[1]);
  return k && ROUTER_TYPE[k].test(m[2]) ? k : null;
}
/** the first result type of a declaration (`(chi.Router, error)` -> `chi.Router`). */
const firstResult = (f: FuncDecl): string => f.result.replace(/^\(|\)$/g, "").split(",")[0]?.trim() ?? "";
/** a declaration that hands back a router: a router type, or an http.Handler (a router built inside and returned). */
function returnsRouterish(f: FuncDecl): boolean {
  const r = firstResult(f);
  if (routerKind(f.gf, r)) return true;
  const h = /^([A-Za-z_]\w*)\.Handler$/.exec(r);
  return !!h && kindOfAlias(f.gf, h[1]) === "nethttp";
}
/** brace depth before each offset (linear, once per file, only for files that need it). */
function depthOf(gf: GoFile): Uint16Array {
  if (gf.depth) return gf.depth;
  const m = gf.src.masked;
  const d = new Uint16Array(m.length + 1);
  let k = 0;
  for (let i = 0; i < m.length; i++) { d[i] = k; const c = m[i]; if (c === "{") { if (k < 65535) k++; } else if (c === "}" && k > 0) k--; }
  d[m.length] = k;
  gf.depth = d;
  return d;
}
/** the opener of the bracket that closes just before `closeEnd` (a reverse view of the bracket table, built once per file). */
function openOf(gf: GoFile, closeEnd: number): number {
  if (!gf.rev) {
    gf.rev = new Map();
    const t = gf.src.closeAt;
    for (let i = 0; i < t.at.length; i++) if (t.close[i] >= 0) gf.rev.set(t.close[i], t.at[i]);
  }
  return gf.rev.get(closeEnd) ?? -1;
}
/** how many of the blocks around `at` (inside the body that opens at `from`) are bare: nothing on the line before the
 *  "{". Closed blocks in between are jumped; past the step limit none count, so a Use stays conditional. */
function bareBlocks(gf: GoFile, from: number, at: number, want: number): number {
  const m = gf.src.masked;
  let n = 0;
  if (want < 0 || want > 4) return 0;
  for (let k = at - 1, steps = 0; k > from && n < want; k--) {
    if (++steps > 4_000) return 0;
    const c = m[k];
    if (c === "}" || c === ")" || c === "]") { const o = openOf(gf, k + 1); if (o < 0) return 0; k = o; continue; }
    if (c === "(" || c === "[") return 0;
    if (c !== "{") continue;
    const line = m.slice(Math.max(m.lastIndexOf("\n", k) + 1, k - 200), k);
    if (line.trim() !== "") return 0;
    n++;
  }
  return n;
}
/** goSplitArgs, memoised per call (a call with many router arguments is split once). */
function splitArgs(gf: GoFile, open: number): Span[] | null {
  if (gf.split.has(open)) return gf.split.get(open)!;
  const r = goSplitArgs(gf.src, open);
  gf.split.set(open, r);
  return r;
}

export function mapGo(files: RepoFile[]): GoMapResult {
  const allMods = readGoMod(files);
  const goList = files.filter((f) => f.path.endsWith(".go"));
  const fwMod = [...allMods].some((m) => GO_FRAMEWORK_MODS[m]);
  const detected = goList.length > 0 && (fwMod || goList.some((f) => /"github\.com\/(gin-gonic\/gin|go-chi\/chi|labstack\/echo|gofiber\/fiber)[/"]/.test(f.text)
    || (/"net\/http"/.test(f.text) && /\.(HandleFunc|Handle)\s*\(/.test(f.text))));
  if (!detected) return { detected, found: [], uncovered: [], app: null, depTags: goDepTags(allMods) };
  const gfs = goList.map(indexFile);
  const byName = new Map<string, FuncDecl[]>();
  for (const g of gfs) for (const fn of g.funcs) { const l = byName.get(fn.name) ?? []; l.push(fn); byName.set(fn.name, l); }

  const nodes: Node[] = [];
  const newNode = (kind: Kind, root: boolean): number => { nodes.push({ id: nodes.length, kind, edges: [], uses: [], root, returned: false, decl: null, overflow: false }); return nodes.length - 1; };
  const paramNode = new Map<string, number>();
  const pNode = (fn: FuncDecl, i: number, k: Kind) => { const key = `${fn.key}#${i}`; let n = paramNode.get(key); if (n === undefined) { n = newNode(k, false); paramNode.set(key, n); } return n; };
  let defaultMux = -1;
  const dmux = () => { if (defaultMux < 0) defaultMux = newNode("nethttp", true); return defaultMux; };
  /** declaration key -> the routers it returns */
  const returnedBy = new Map<string, number[]>();
  interface RouteRec { node: number; gf: GoFile; pos: number; verb: string; methodArg: Span | null; sc?: Scope; mount?: boolean; path: Span | null; handlers: Span[]; mwArgs: Span[] }
  interface Link { decl: FuncDecl; child: number | null; parent: number | null; prefix: string | null; pos: number; file: string; line: number; mw: Pieces; fallback: RouteRec | null }
  const pendingLinks: Link[] = [];
  const callSites: { key: string; arg: number; node: number; pos: number; file: string }[] = [];
  /** names of functions / methods called somewhere the pack could not follow as a mount: their routers are never roots. */
  const blockedNames = new Set<string>();
  /** a Mount of something repo-local the pack cannot read at all (`r.Mount("/admin", handlers[k])`): then only a router
   *  that is provably served (held in a variable from a resolved call) may be a root. */
  let opaqueMount = false;
  const aliasLinked = new Set<string>();
  const block = (callee: string) => { const n = /([A-Za-z_]\w*)\s*$/.exec(callee)?.[1]; if (n) blockedNames.add(n); };
  const routes: RouteRec[] = [];
  /** registrations the finders consumed (file:offset of the verb): the sweep lists every other one as not understood. */
  const consumed = new Set<string>();
  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  const cover = (file: string, line: number, reason: CoverageReason, method?: string) => uncovered.push(method ? { file, line, reason, method: methodEnum(method) } : { file, line, reason });

  /* ---------------- resolving names to declarations (same package, or the imported package; never "any") ---------------- */
  const pkgDirMatch = (p: string, f: FuncDecl) => { const last = f.gf.dir.split("/").slice(-1)[0]; return f.gf.dir !== "" && p.endsWith("/" + last) && last === p.split("/").pop(); };
  const ffMemo = new Map<string, FuncDecl[]>();
  const funcsFor = (gf: GoFile, ref: string): FuncDecl[] => {
    const mk = `${gf.path}\u0000${ref}`;
    let hit = ffMemo.get(mk);
    if (!hit) { hit = funcsFor0(gf, ref); ffMemo.set(mk, hit); }
    return hit;
  };
  const funcsFor0 = (gf: GoFile, ref: string): FuncDecl[] => {
    const parts = ref.split(".");
    if (parts.length > 2) return [];
    const name = parts[parts.length - 1];
    const all = byName.get(name) ?? [];
    if (parts.length === 2) {
      if (gf.alias.has(parts[0])) { const p = gf.alias.get(parts[0])!; return all.filter((f) => f.recv === null && pkgDirMatch(p, f)); }
      return all.filter((f) => f.recv !== null && f.gf.dir === gf.dir); // a method value `h.list`: this package's methods
    }
    return all.filter((f) => f.recv === null && f.gf.dir === gf.dir);
  };
  const mfMemo = new Map<string, FuncDecl[]>();
  const methodsOf = (gf: GoFile, type: string, name: string): FuncDecl[] => {
    const mk = `${gf.path}\u0000${type}\u0000${name}`;
    let hit = mfMemo.get(mk);
    if (!hit) { hit = methodsOf0(gf, type, name); mfMemo.set(mk, hit); }
    return hit;
  };
  const methodsOf0 = (gf: GoFile, type: string, name: string): FuncDecl[] => {
    const t = type.replace(/^[\s*&(]+|[\s)]+$/g, "").replace(/\[[^\]]*\]$/, "");
    const all = (byName.get(name) ?? []).filter((f) => f.recv !== null);
    const q = /^([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/.exec(t);
    if (q && gf.alias.has(q[1])) { const p = gf.alias.get(q[1])!; return all.filter((f) => f.recv === q[2] && pkgDirMatch(p, f)); }
    if (/^[A-Za-z_]\w*$/.test(t)) return all.filter((f) => f.recv === t && f.gf.dir === gf.dir);
    return [];
  };
  /** the type of a receiver expression: `(&T{})`, `T{}`, a variable, the method's own receiver, a parameter, or a call's result. */
  const typeOfRecv = (gf: GoFile, fn: FuncDecl | null, vt: VarTypes, expr: string): { gf: GoFile; type: string } | null => {
    const c = /^\(?\s*&?\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*\{/.exec(expr);
    if (c) return { gf, type: c[1] };
    if (/^[A-Za-z_]\w*$/.test(expr)) {
      if (fn && fn.recvName === expr && fn.recv) return { gf, type: fn.recv };
      const p = fn?.ps.find((x) => x.name === expr);
      if (p) return { gf, type: p.type };
      const t = vt.types.get(expr);
      if (t) return { gf, type: t };
      const made = vt.calls.get(expr); // `users := api.NewUsers(db)`: what the constructor returns
      if (made && !made.startsWith(expr + ".")) { const parts = made.split("."); const fs = parts.length > 2 || (parts.length === 2 && !gf.alias.has(parts[0])) ? [] : funcsFor(gf, made); if (fs.length === 1) return { gf: fs[0].gf, type: firstResult(fs[0]) }; }
      return null;
    }
    const call = /^([A-Za-z_][\w.]*)\s*\(/.exec(expr);
    if (call && expr.endsWith(")")) { const fs = funcsFor(gf, call[1]); if (fs.length === 1) return { gf: fs[0].gf, type: firstResult(fs[0]) }; }
    return null;
  };
  /** the declarations a call names. `external` = a call into an imported package that is not in the repo. */
  const resolveCall = (gf: GoFile, fn: FuncDecl | null, vt: VarTypes, callee: string): { decls: FuncDecl[]; name: string; external: boolean } => {
    const dm = /^(.*?)\s*\.\s*([A-Za-z_]\w*)$/s.exec(callee);
    if (!dm) { const name = callee.trim(); return { decls: /^[A-Za-z_]\w*$/.test(name) ? funcsFor(gf, name) : [], name, external: false }; }
    const recv = dm[1].trim(), name = dm[2];
    if (/^[A-Za-z_]\w*$/.test(recv) && gf.alias.has(recv) && !(fn && (fn.recvName === recv || fn.ps.some((p) => p.name === recv)))) {
      const decls = funcsFor(gf, `${recv}.${name}`);
      return { decls, name, external: decls.length === 0 };
    }
    const t = typeOfRecv(gf, fn, vt, recv);
    if (t) {
      const d = methodsOf(t.gf, t.type, name);
      const q = /^\*?([A-Za-z_]\w*)\./.exec(t.type.trim());
      return { decls: d, name, external: d.length === 0 && !!q && t.gf.alias.has(q[1]) && !(byName.get(name) ?? []).some((f) => pkgDirMatch(t.gf.alias.get(q[1])!, f)) };
    }
    // receiver type unknown: this package's methods of that name (one = resolved; several = ambiguous, never all)
    return { decls: (byName.get(name) ?? []).filter((f) => f.recv !== null && f.gf.dir === gf.dir), name, external: false };
  };
  /** an alias-qualified call into the standard library or a router framework: never a sign-in wrap. */
  const stdOrFramework = (gf: GoFile, callee: string): boolean => {
    const head = /^([A-Za-z_]\w*)\./.exec(callee)?.[1];
    if (!head || !gf.alias.has(head)) return false;
    const p = gf.alias.get(head)!;
    return !p.split("/")[0].includes(".") || kindOfAlias(gf, head) !== null;
  };

  /** the declarations a handler or middleware name stands for: a method of a typed variable (`users.List`, where
   *  `users := api.Users{...}`) by that type, everything else as funcsFor reads it. */
  const named = (gf: GoFile, ref: string, sc?: Scope): FuncDecl[] => {
    const i = ref.lastIndexOf(".");
    if (sc && i > 0 && !gf.alias.has(ref.split(".")[0])) {
      const t = typeOfRecv(gf, sc.fn, sc.vt, ref.slice(0, i));
      const d = t ? methodsOf(t.gf, t.type, ref.slice(i + 1)) : [];
      if (d.length) return d;
    }
    return funcsFor(gf, ref);
  };

  /* ---------------- middleware and handler resolution ---------------- */
  const text = (gf: GoFile, s: Span) => ({ code: gf.src.code.slice(s.start, s.end), masked: gf.src.masked.slice(s.start, s.end) });
  const NAMED_GUARD = /\b(Require|require|Must|must|Ensure|ensure|Only|only|Verify|verify|Check|check)?\w*(Auth|auth|Admin|admin|APIKey|ApiKey|apiKey|JWT|jwt|Login|login|Session|session|Role|role|Signature|signature|BasicAuth|KeyAuth)\w*\b|\b(jwtauth|echojwt|jwtware|keyauth|basicauth)\./;
  /** middleware that reads a token but never rejects a request (chi's jwtauth.Verifier): may only block a "none". */
  const NON_REJECTING = /^jwtauth\.(Verifier|Verify)\w*$|^\w*Verifier$|\b\w*([Oo]ptional|[Mm]aybe|^[Tt]ry|\.[Tt]ry)\w*$/;
  const LIB_GUARD = /\bjwtauth\.Authenticator\w*|\bechojwt\.|\bjwtware\.New\b|\bkeyauth\.New\b|\bbasicauth\.New\b|\bgin\.BasicAuth\w*|\bmiddleware\.(JWT|BasicAuth|KeyAuth)\w*/;
  const REJECTS = /\b40[13]\b|\bStatus(Unauthorized|Forbidden|Found|SeeOther|TemporaryRedirect|NotFound)\b|\bAbort\w*\s*\(|\bErr(Unauthorized|Forbidden)\b|\bRedirect\s*\(|\bNotFound\s*\(|\bNewHTTPError\s*\(|\bhttp\.Error\s*\(|\b\w*[Uu]nauthorized\s*\(/;
  /** answers 401: the caller is not signed in (stronger than REJECTS: a redirect or a 404 may mean anything). */
  const SAYS_401 = /\b401\b|\bStatusUnauthorized\b|\bErrUnauthorized\b|\b\w*[Uu]nauthorized\s*\(/;
  /** a middleware whose name says it insists (`RequireMember`, `mustSignIn`), whatever it calls the caller. */
  const INSISTS = /(?:^|\.)(?:[Rr]equire|[Mm]ust|[Ee]nsure|[Oo]nly)[A-Z]\w*$/;
  /** a guard that lets some paths through by looking at the path: not certain for any route. */
  const PATH_SKIP = /\bURL\.Path\b|\bURL\.RawPath\b|\bHasPrefix\s*\(\s*(?!\w*(?:[hH]eader|[tT]oken|[aA]uth|[bB]earer|[vV]alue|[cC]ookie)\w*\s*,)|\bSkipper\b|\bRequestURI\b|\.Path\s*\(\s*\)|\bFullPath\s*\(|\.OriginalURL\s*\(|\bstrings\.Contains\s*\(\s*\w+\.URL/;
  /** anything a middleware body could gate on: a body with none of it is a pass-through (logger, timer). */
  const MAYBE_GATE = /\b(if|switch|select|panic)\b|\bRedirect\s*\(|\bNotFound\s*\(|\bError\s*\(|\bWriteHeader\s*\(|\bAbort\w*\s*\(|\bStatus\w*\s*\(|\b40[13]\b|\w*(auth|Auth|token|Token|session|Session|jwt|JWT|user|User|role|Role|admin|Admin|key|Key|claims|Claims)\w*|\.Header\b|\.Cookie\s*\(|\.BasicAuth\s*\(/;
  /** Does this middleware let nobody unknown on? Read as a small tree of statements (flow.ts), with the functions of the
   *  repo it asks: `if !a.known(r) { ... return }` counts by what `known` reads, `g.checkOr(c)` in gin when it aborts. */
  /** helpers of the repo, by name, that hand back what a verifying call gave them and lose its error (`t, _ := jwt.Parse(...);
   *  return t`): what they answer proves nobody, wherever they are called from. */
  // Worked out for the whole repo at once: first the helpers that lose an error themselves, then those that hand on what such a
  // one gave them, until nothing is added. So there is no depth and no order, and helpers that call each other are no special
  // case. Past the limit every function of the repo counts as one that loses it.
  let lossy: Set<string> | null = null;
  const losing = (): Set<string> => {
    if (lossy) return lossy;
    lossy = new Set();
    const ds = gfs.flatMap((g) => g.funcs).filter((d) => d.result.trim());
    let left = MAX_HELPER_TEXT;
    const spend = (d: FuncDecl): boolean => (left -= d.body.end - d.params.start) >= 0;
    const loses = (d: FuncDecl): boolean => { const { code, masked } = text(d.gf, { start: d.params.start, end: d.body.end }); return losesError(code, masked, lossy!); };
    const all = (): Set<string> => (lossy = new Set(byName.keys())), todo: string[] = [];
    const add = (d: FuncDecl) => { if (!lossy!.has(d.name)) { lossy!.add(d.name); todo.push(d.name); } };
    for (const d of ds) { if (!spend(d)) return all(); if (VERIFYING.test(d.gf.src.masked.slice(d.body.start, d.body.end)) && (spend(d) ? loses(d) : true)) add(d); }
    if (left < 0) return all();
    if (!todo.length) return lossy;
    const callers = new Map<string, FuncDecl[]>(); // who calls a name, read once
    for (const d of ds) {
      if (!spend(d)) return all();
      for (const n of new Set([...d.gf.src.masked.slice(d.body.start, d.body.end).matchAll(/([A-Za-z_]\w*)\s*\(/g)].map((x) => x[1]!))) if (byName.has(n)) { const l = callers.get(n); if (l) l.push(d); else callers.set(n, [d]); }
    }
    for (let n = todo.pop(); n !== undefined; n = todo.pop()) for (const d of callers.get(n) ?? []) {
      if (lossy.has(d.name)) continue;
      if (!spend(d)) return all();
      if (loses(d)) add(d);
    }
    return lossy;
  };
  const losers = (masked: string): Set<string> => {
    const all = losing();
    return new Set(all.size ? [...masked.matchAll(/([A-Za-z_]\w*)\s*\(/g)].map((x) => x[1]!).filter((n) => all.has(n)) : []);
  };
  const gateMemo = new Map<string, boolean>();
  const gateHolds = (fn: FuncDecl, depth = 0): boolean => {
    const hit = gateMemo.get(fn.key);
    if (hit !== undefined) return hit;
    gateMemo.set(fn.key, false);
    const { code, masked } = text(fn.gf, { start: fn.params.start, end: fn.body.end });
    if (masked.length > BODY_CAP) return false;
    const gin = /\bgin\.(?:Context|HandlerFunc)\b/.test(masked.slice(0, fn.body.start - fn.params.start)) ;
    const enforce = new Set<string>(), read = new Set<string>(), distrust = new Set<string>(), seen = new Set<string>(), refuses = new Set<string>();
    if (depth < 3) for (const c of masked.slice(fn.body.start - fn.params.start).matchAll(/(?<![\w.])(?:([A-Za-z_]\w*)\.)?([A-Za-z_]\w*)\s*\(/g)) {
      const name = c[2]!;
      if (seen.has(c[0]) || /^(?:if|for|switch|return|func|string|len|append|make|panic)$/.test(name)) continue;
      seen.add(c[0]);
      if (seen.size > 40) { reached(); break; } // past it a function's name would be believed unread
      const ds = c[1] && c[1] === fn.recvName && fn.recv ? methodsOf(fn.gf, fn.recv, name) : c[1] ? [] : funcsFor(fn.gf, name);
      if (ds.length !== 1 || ds[0]!.key === fn.key) continue;
      const d = ds[0]!, b = d.gf.src.masked.slice(d.body.start, Math.min(d.body.end, d.body.start + BODY_CAP));
      if (/^\s*\{\s*[\w.]*Abort\w*\s*\([^{}]*\)\s*\}?\s*$/.test(b)) refuses.add(name);
      else if (gin && gateHolds(d, depth + 1)) enforce.add(name);
      else if (d.result.trim() && (/\bHeader\b|\bGetHeader\s*\(|\bCookies?\s*\(|\bBasicAuth\s*\(/.test(b) || SAYS_401.test(b))) { if (/^\s*\{\s*return\s+(?:true|nil)\s*\}?\s*$/.test(b)) distrust.add(name); else read.add(name); }
    }
    for (const n of losers(masked.slice(fn.body.start - fn.params.start))) { distrust.add(n); read.delete(n); }
    const out = holds(code, masked, "go", gin ? "filter" : "gate", { enforce, read, distrust, refuses, ...(gin ? { refuse: /\bAbort\w*\s*\(/ } : {}) });
    gateMemo.set(fn.key, out);
    return out;
  };
  const bodyTraits = new Map<string, { rejects: boolean; pathSkip: boolean; gate: boolean; says401: boolean }>();
  const traitsOf = (fn: FuncDecl) => {
    let t = bodyTraits.get(fn.key);
    if (!t) {
      let b = fn.gf.src.masked.slice(fn.body.start, Math.min(fn.body.end, fn.body.start + BODY_CAP));
      let cut = fn.body.end - fn.body.start > BODY_CAP;
      // the methods of the same receiver it hands the work to (`a.checkOr401(ctx, ...)`): read with it, 3 deep
      const seen = new Set([fn.key]);
      let todo = [fn];
      for (let hop = 0; hop < 3 && todo.length && !cut; hop++) {
        const next: FuncDecl[] = [];
        for (const f of todo) {
          if (!f.recv || !f.recvName) continue;
          for (const c of f.gf.src.masked.slice(f.body.start, f.body.end).matchAll(/(?<![\w.])([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(/g)) {
            if (c[1] !== f.recvName) continue;
            const d = methodsOf(f.gf, f.recv, c[2]);
            if (d.length !== 1 || seen.has(d[0].key)) continue;
            seen.add(d[0].key);
            if (seen.size > 24 || d[0].body.end - d[0].body.start > BODY_CAP) { cut = true; break; }
            next.push(d[0]); b += "\n" + d[0].gf.src.masked.slice(d[0].body.start, d[0].body.end);
          }
        }
        todo = next;
      }
      // a path that is only written to a log decides nothing
      b = b.replace(/\b(?:slog|log|logger|zap)\.\w+\([^()\n]*\)/g, " ");
      const soft = !gateHolds(fn);
      t = { rejects: !cut && !soft && (REJECTS.test(b) || LIB_GUARD.test(b)), pathSkip: cut || PATH_SKIP.test(b), gate: cut || MAYBE_GATE.test(b), says401: !cut && !soft && SAYS_401.test(b) };
      bodyTraits.set(fn.key, t);
    }
    return t;
  };
  /** Every `return true` of a key check has to hang on a real comparison: what was sent against something that is not
   *  empty and did not come with the request, or a lookup of it. `key == ""`, `len(key) > 0` and `key != nil` ask nothing. */
  const saysYesOnlyTo = (body: string, names: string[]): boolean => {
    const P = `\\b(?:${names.join("|")})\\b`, CALL = `[\\w.]*(?:Compare|Equal|[vV]alid|[vV]erify|[cC]heck|[lL]ookup|[fF]ind|[gG]et|[eE]xist|[mM]atch)\\w*\\s*\\((?=[^{}\\n]{0,300}${P})[^{}\\n]{0,400}?\\)`;
    const EMPTY = `(?:""|\`\`|nil\\b|\\d|len\\b|true\\b|false\\b|[\\w.]*(?:Request|Query|Header|Param|Form|Cookie)\\w*\\s*\\()`;
    // names that hold what a lookup answered: `user, ok := store.Find(key)`
    const got = [...body.matchAll(new RegExp(`(?:^|[\\n;{]|\\bif\\s)\\s*((?:\\w+\\s*,\\s*){0,2}\\w+)\\s*:?=(?!=)\\s*(?:${CALL}|\\w+\\[\\s*${P}\\s*\\])`, "g"))].flatMap((x) => x[1]!.split(",").map((y) => y.trim())).filter((x) => x !== "_");
    const OK = got.filter((x) => !/^err/i.test(x)).map((x) => `(?<![\\w.!])${x}\\b(?!\\s*[=!]=)|\\b${x}\\s*!=\\s*nil\\b`), ERR = got.filter((x) => /^err/i.test(x));
    const yes = new RegExp([`(?<!len\\(\\s*)${P}\\s*==\\s*(?!${EMPTY})[\\w"\`]`, `(?<![\\w")\`])(?!${EMPTY})[\\w.]+(?:\\(\\s*"[^"\\n]*"\\s*\\))?\\s*==\\s*${P}`, `(?<![!\\w.])${CALL}(?!\\s*(?:==\\s*0|!=\\s*1))`, ...OK, ...ERR.map((x) => `\\b${x}\\s*==\\s*nil\\b`)].join("|"));
    const no = new RegExp([`(?<!len\\(\\s*)${P}\\s*!=\\s*(?!${EMPTY})[\\w"\`]`, `(?<![\\w")\`])(?!${EMPTY})[\\w.]+(?:\\(\\s*"[^"\\n]*"\\s*\\))?\\s*!=\\s*${P}`, `!\\s*${CALL}`, `${CALL}\\s*(?:==\\s*0|!=\\s*1)\\b`, ...got.filter((x) => !/^err/i.test(x)).map((x) => `!\\s*${x}\\b|\\b${x}\\s*==\\s*nil\\b`), ...ERR.map((x) => `\\b${x}\\s*!=\\s*nil\\b`)].join("|"));
    const only = (cond: string) => yes.test(cond) && !/\|\|/.test(cond);
    let n = 0;
    for (const r of body.matchAll(/\breturn\s+([^\n;}]*)/g)) {
      const first = splitTop(r[1]!)[0]!.trim();
      if (/^false\b/.test(first)) continue;
      n++;
      if (first !== "true") { if (only(first)) continue; if (!/^(?:true|ok|valid)$/.test(first) || !got.includes(first)) return false; continue; }
      const before = body.slice(0, r.index!), open = enclosing(before);
      const head = open >= 0 ? /\bif\b([^{}]*)$/.exec(before.slice(0, open))?.[1] : undefined;
      if (head !== undefined && only(head)) continue;
      // a refusal above it, in the same block or the one around: `if key != secret { return false, nil }`
      if ([...before.matchAll(/\bif\b([^{}]*)\{[^{}]*\breturn\s+false\b[^{}]*\}/g)].some((x) => no.test(x[1]!) && !/&&/.test(x[1]!))) continue;
      return false;
    }
    return n > 0;
  };
  const blockOf = (t: string, open: number): string => { let d = 0, i = open; for (; i < t.length; i++) { if (t[i] === "{") d++; else if (t[i] === "}" && --d === 0) break; } return t.slice(open + 1, i); };
  const splitTop = (t: string): string[] => { const out: string[] = []; let d = 0, from = 0; for (let i = 0; i < t.length; i++) { const c = t[i]!; if ("([{".includes(c)) d++; else if (")]}".includes(c)) d--; else if (c === "," && d === 0) { out.push(t.slice(from, i)); from = i + 1; } } out.push(t.slice(from)); return out; };
  const enclosing = (t: string): number => { let d = 0; for (let i = t.length - 1; i >= 0; i--) { if (t[i] === "}") d++; else if (t[i] === "{" && d-- === 0) return i; } return -1; };
  const asksKey = (gf: GoFile, masked: string, sc?: Scope): boolean => {
    let fn = /\bfunc\s*\(([^()]*)\)[^{]{0,80}\{/.exec(masked), body = fn ? blockOf(masked, fn.index + fn[0].length - 1) : "", params = fn?.[1] ?? "";
    if (!fn) {
      const n = /\bValidator\s*:\s*([\w.]+)|(?:KeyAuth|BasicAuth)\s*\(\s*([\w.]+)\s*\)/.exec(masked), name = n?.[1] ?? n?.[2];
      if (!name) return !/\bValidator\s*:/.test(masked); // accounts written out (`gin.Accounts{...}`)
      const d = named(gf, name, sc);
      if (d.length !== 1) return false;
      params = d[0]!.gf.src.masked.slice(d[0]!.params.start, d[0]!.params.end).replace(/^\(|\)$/g, ""); body = d[0]!.gf.src.masked.slice(d[0]!.body.start + 1, d[0]!.body.end);
    }
    const names = [...params.matchAll(/(?:^|,)\s*(\w+)/g)].map((x) => x[1]!).filter((x) => !/^(?:c|ctx|_)$/.test(x));
    if (!names.length) return false;
    return saysYesOnlyTo(body, names);
  };
  /** sort one middleware expression: clear, a named guard that certainly rejects (pos), or maybe (weak). */
  const classify = (gf: GoFile, s: Span, sc?: Scope): Pieces => {
    const t = text(gf, { start: s.start, end: Math.min(s.end, s.start + PIECE_CAP) });
    const name = (/^\s*&?([\w.]+)/.exec(t.masked)?.[1] ?? "").trim();
    if (!name) return { ...EMPTY, weak: t.masked.trim() || "?" };
    if (CLEAR_MW.test(name)) return { ...EMPTY, clear: t.masked };
    if (NON_REJECTING.test(name) || /\bSkipper\b/.test(t.masked)) return { ...EMPTY, weak: t.masked };
    const fns = named(gf, name, sc);
    // a middleware of the repo that answers 401 on every path unless the caller is known: a sign-in check by what it does
    if (fns.length && (NAMED_GUARD.test(name) || INSISTS.test(name)) && fns.every((fn) => { const x = traitsOf(fn); return x.says401 && !x.pathSkip; })) {
      return { ...EMPTY, posMasked: t.masked + "\nRequireAuth", posCode: t.code + "\nRequireAuth" };
    }
    // a key or password middleware is as good as the function it asks: `return true, nil` takes every key
    if (!fns.length && /KeyAuth|keyauth|BasicAuth|basicauth/.test(name) && !asksKey(gf, t.masked, sc)) return { ...EMPTY, weak: t.masked };
    if (NAMED_GUARD.test(name)) {
      // a library guard (no body in the repo) is trusted by name; a repo guard must reject, and for every path
      if (!fns.length || fns.every((fn) => { const x = traitsOf(fn); return x.rejects && !x.pathSkip; })) return { ...EMPTY, posMasked: t.masked, posCode: t.code };
      return { ...EMPTY, weak: t.masked };
    }
    if (fns.length && fns.every((fn) => !traitsOf(fn).gate)) return EMPTY;
    return { ...EMPTY, weak: t.masked };
  };
  const mwOf = (gf: GoFile, spans: Span[], sc?: Scope): Pieces => spans.slice(0, MAX_USES).reduce((acc, s) => join2(acc, classify(gf, s, sc)), spans.length > MAX_USES ? OVERFLOW : EMPTY);

  interface Resolved { code: string; masked: string; bodyKnown: boolean; mw: Pieces; imports: string[]; ref?: object; file?: string }
  const handlerMemo = new Map<string, Resolved>();
  const ofDecl = (fn: FuncDecl): Resolved => {
    let r = handlerMemo.get(fn.key);
    if (!r) {
      const s = { start: fn.params.start, end: fn.body.end };
      const cut = s.end - s.start > BODY_CAP;
      r = { ...text(fn.gf, { start: s.start, end: cut ? s.start + BODY_CAP : s.end }), bodyKnown: !cut, mw: EMPTY, imports: fn.gf.importPaths, file: fn.gf.path };
      handlerMemo.set(fn.key, r);
    }
    return r;
  };
  /** an argument that is itself a handler: a func literal, or a name that resolves to one function. */
  const isHandlerArg = (gf: GoFile, s: Span, sc?: Scope): boolean => {
    const e = gf.src.masked.slice(s.start, s.end).trim();
    if (/^func\s*\(/.test(e)) return true;
    return /^&?[A-Za-z_]\w*(\.[A-Za-z_]\w*)?$/.test(e) && named(gf, e.replace(/^&/, ""), sc).length === 1;
  };
  /** the handler an expression names: an inline func literal, a func by name, a factory call, or wrapped by middleware calls. */
  const resolveHandler = (gf: GoFile, s: Span, depth = 0, sc?: Scope): Resolved => {
    const m = gf.src.masked;
    let a = s.start; while (a < s.end && /\s/.test(m[a])) a++;
    const expr = m.slice(a, Math.min(s.end, a + 400)).trim();
    const none: Resolved = { code: "", masked: "", bodyKnown: false, mw: EMPTY, imports: gf.importPaths };
    if (depth > 6 || !expr) return none;
    if (/^func\s*\(/.test(expr)) {
      const key = `${gf.path}@${a}:${s.end}`;
      let r = handlerMemo.get(key);
      if (!r) { const cut = s.end - a > BODY_CAP; r = { ...text(gf, { start: a, end: cut ? a + BODY_CAP : s.end }), bodyKnown: !cut, mw: EMPTY, imports: gf.importPaths }; handlerMemo.set(key, r); }
      return r;
    }
    if (/^&?[A-Za-z_][\w.]*$/.test(m.slice(a, s.end).trim())) {
      const fns = named(gf, expr.replace(/^&/, ""), sc);
      return fns.length === 1 ? ofDecl(fns[0]) : none;
    }
    const call = /^([A-Za-z_][\w.]*)\s*\(/.exec(expr);
    if (!call) return none;
    const open = a + call[0].length - 1;
    const args = splitArgs(gf, open);
    const close = goMatchClose(gf.src, open);
    if (!args || close < 0 || m.slice(close, s.end).trim() !== "") return none;
    const callee = call[1];
    if (/^(\w+\.)?(HandlerFunc|Handler)$/.test(callee) && args.length === 1) return resolveHandler(gf, args[0], depth + 1, sc);
    if (/(^|\.)TimeoutHandler$/.test(callee) && args.length >= 1) return resolveHandler(gf, args[0], depth + 1, sc);
    const fns = named(gf, callee, sc);
    // a wrap: one of the arguments is itself a handler (`logged(deleteUser)`, whatever the wrapper's parameter type);
    // the facts come from the wrapped handler, the wrapper adds its own guard behaviour
    let hi = -1;
    for (let i = args.length - 1; i >= 0 && hi < 0; i--) if (isHandlerArg(gf, args[i], sc)) hi = i;
    if (hi < 0 && args.length >= 1 && (fns.length === 0 || fns.every((f) => f.handlerParam))) {
      for (let i = args.length - 1; i >= 0 && hi < 0; i--) if (/^[A-Za-z_(&]/.test(m.slice(args[i].start, args[i].end).trim())) hi = i;
    }
    if (hi >= 0) {
      const inner = resolveHandler(gf, args[hi], depth + 1, sc);
      return { ...inner, mw: join2(classify(gf, { start: a, end: open }, sc), inner.mw), ref: inner.ref ?? inner };
    }
    // a factory: the handler is the closure its body returns
    if (fns.length === 1) return ofDecl(fns[0]);
    return none;
  };

  /* ---------------- scanning function bodies ---------------- */
  const literalOf = (gf: GoFile, s: Span): string | null => {
    const lit = literalAt(gf.src, s.start);
    if (!lit || lit.quote === "'") return null;
    return gf.src.masked.slice(lit.end, s.end).trim() === "" ? lit.value : null;
  };
  /** the variable an expression at `at` is assigned to (`x :=`, `x =`, `var x T =`), from at most 160 chars of its line. */
  const lhsAt = (gf: GoFile, at: number): string | null => {
    const m = gf.src.masked;
    const ls = Math.max(m.lastIndexOf("\n", at - 1) + 1, at - 160);
    const t = m.slice(ls, at).trimEnd();
    const x = /(?:^|[\s;{(])(?:var\s+)?([A-Za-z_]\w*)(?:\s+[\w.*[\]]+)?\s*:?=$/.exec(t);
    return x && !/[=!<>]=$/.test(t) ? x[1] : null;
  };
  const varTypes = (gf: GoFile, body: Span): VarTypes => {
    const vt: VarTypes = { types: new Map(), calls: new Map() };
    const s = gf.src.masked.slice(body.start, body.end);
    for (const x of s.matchAll(/(?<![\w.])([A-Za-z_]\w*)[ \t]*:?=[ \t]*&?[ \t]*([A-Za-z_][\w.]*)[ \t]*([{(])/g)) {
      if (x[3] === "{") vt.types.set(x[1], x[2]); else vt.calls.set(x[1], x[2]);
    }
    for (const x of s.matchAll(/\bvar[ \t]+([A-Za-z_]\w*)[ \t]+(\*?[A-Za-z_][\w.]*)/g)) vt.types.set(x[1], x[2]);
    return vt;
  };
  const CHAIN_SRC = /(?<![\w.])([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(/.source;
  let budgetScan = 0;
  const markReturned = (n: number, fn: FuncDecl) => {
    nodes[n].returned = true; nodes[n].root = false; nodes[n].decl = fn;
    const l = returnedBy.get(fn.key) ?? []; if (!l.includes(n)) l.push(n); returnedBy.set(fn.key, l);
  };
  /** a wrap or flow that may guard every route of `n`: blocks a "none" (a cleared wrap, a logger, adds nothing). */
  const weakUse = (n: number, file: string, w: Pieces) => { if (w.weak || w.posMasked) nodes[n].uses.push({ pos: Number.MAX_SAFE_INTEGER, file, mw: asWeak(w), scoped: true }); };

  /** an expression that is a router: a router variable, `http.DefaultServeMux`, `http.StripPrefix("/p", x)`, a wrap
   *  `auth(x)`, or a call to a function / method that returns one (resolved by declaration, linked after every body is
   *  scanned). `blocked` = a repo call the pack could not pin to one declaration. */
  interface Sub { node: number | null; decl: FuncDecl | null; blocked: boolean; strip: string | null; mw: Pieces }
  const routerExpr = (gf: GoFile, s: Span, env: Map<string, number>, fn: FuncDecl, vt: VarTypes, depth = 0): Sub | null => {
    if (depth > 4) return null;
    const m = gf.src.masked;
    let a = s.start; while (a < s.end && /\s/.test(m[a])) a++;
    let e = s.end; while (e > a && /\s/.test(m[e - 1])) e--;
    if (e <= a) return null;
    const head = m.slice(a, Math.min(e, a + 200));
    if (/^[A-Za-z_]\w*$/.test(head) && e - a === head.length) {
      if (env.has(head)) return { node: env.get(head)!, decl: null, blocked: false, strip: "", mw: EMPTY };
      const vc = vt.calls.get(head);
      if (vc && !stdOrFramework(gf, vc)) block(vc); // a router held in a variable from a call we cannot follow
      return null;
    }
    const dm = /^([A-Za-z_]\w*)\s*\.\s*DefaultServeMux$/.exec(head);
    if (dm && e - a === head.length && kindOfAlias(gf, dm[1]) === "nethttp") return { node: dmux(), decl: null, blocked: false, strip: "", mw: EMPTY };
    if (m[e - 1] !== ")") return null;
    const open = openOf(gf, e);
    if (open < a) return null;
    const callee = m.slice(a, open).trim();
    if (!callee || callee.length > 400) return null;
    const args = splitArgs(gf, open) ?? [];
    const last = /([A-Za-z_]\w*)$/.exec(callee)?.[1] ?? "";
    if (last === "StripPrefix" && args.length === 2) {
      const inner = routerExpr(gf, args[1], env, fn, vt, depth + 1);
      return inner ? { ...inner, strip: literalOf(gf, args[0]) } : null;
    }
    const rc = resolveCall(gf, fn, vt, callee);
    const rr = rc.decls.filter(returnsRouterish);
    if (rr.length === 1 && rc.decls.length === 1) return { node: null, decl: rr[0], blocked: false, strip: "", mw: EMPTY };
    if (rr.length >= 1) { blockedNames.add(rc.name); return { node: null, decl: null, blocked: true, strip: "", mw: EMPTY }; }
    if (args.length === 1) {
      const inner = routerExpr(gf, args[0], env, fn, vt, depth + 1);
      if (inner) return { ...inner, mw: join2(classify(gf, { start: a, end: open }), inner.mw) };
    }
    if (rc.decls.length === 0 && !rc.external && !stdOrFramework(gf, callee)) blockedNames.add(rc.name);
    return null;
  };

  /** how many times each router leaves the function being read (served, wrapped, returned, stored), and the wraps that may
   *  be its only way out. */
  let flows = new Map<number, number>();
  let leaves: { n: number; file: string; mw: Pieces }[] = [];
  /** a router value used as an argument: a router parameter (a link, by declaration), served, or wrapped (weak). */
  const callArg = (gf: GoFile, body: Span, fn: FuncDecl, vt: VarTypes, env: Map<string, number>, p: number, n: number) => {
    const m = gf.src.masked;
    let k = p - 1;
    while (k >= body.start && /\s/.test(m[k])) k--;
    if (m[k] === ",") {
      k--;
      for (let steps = 0; k >= body.start && steps < 400; k--, steps++) {
        const c = m[k];
        if (c === ")" || c === "]" || c === "}") { const o = openOf(gf, k + 1); if (o < 0) { k = -1; break; } k = o; continue; }
        if (c === "(" || c === "[" || c === "{") break;
      }
    }
    if (k < body.start || m[k] !== "(") return;
    let j = k - 1;
    while (j >= body.start && /\s/.test(m[j])) j--;
    const ce = j + 1;
    while (j >= body.start && ce - j < 200 && /[\w.]/.test(m[j])) j--;
    const callee = m.slice(j + 1, ce);
    if (!/^[A-Za-z_]/.test(callee)) return;
    const last = callee.split(".").pop()!;
    // handed to another router (`root.Handle("/raw/", mux)`): a second way in that a wrap elsewhere does not cover
    if (/^(Mount|Handle|HandleFunc|Group|Route|With|Use|StripPrefix)$/.test(last)) { flows.set(n, (flows.get(n) ?? 0) + 1); return; }
    const args = splitArgs(gf, k) ?? [];
    const idx = args.findIndex((x) => x.start <= p && p < x.end);
    if (idx < 0) return;
    const rc = resolveCall(gf, fn, vt, callee);
    const targets = rc.decls.filter((f) => f.routerParams.has(idx));
    // a helper that does more with the router than add routes to it (serves it, hands it on, keeps it) is a second way in
    if (targets.length === 1 && targets[0]!.ps[idx] && new RegExp(`\\b${targets[0]!.ps[idx]!.name}\\b(?!\\s*\\.)`).test(targets[0]!.gf.src.masked.slice(targets[0]!.body.start, targets[0]!.body.end))) flows.set(n, (flows.get(n) ?? 0) + 1);
    if (targets.length === 1) { callSites.push({ key: targets[0].key, arg: idx, node: n, pos: k, file: gf.path }); return; }
    if (targets.length > 1) return; // ambiguous helper: its parameter routers stay unresolved (listed, never cross-wired)
    flows.set(n, (flows.get(n) ?? 0) + 1);
    if (SERVE.test(last) || stdOrFramework(gf, callee)) return;
    // a wrap around the whole router (ListenAndServe(addr, auth(mux)), h := auth(mux)): may only block a "none"
    const w = classify(gf, { start: j + 1, end: ce }, { fn, vt });
    // `return cors(signedIn(mux))`: when that is the only way the router leaves the function, nothing reaches its routes
    // past the check (decided after the whole body is read, see `leaves`)
    if (w.posMasked && args.length === 1 && /(?:^|[;{}])\s*return\s+(?:[\w.]+\s*\(\s*)*$/.test(m.slice(Math.max(body.start, m.lastIndexOf("\n", j) + 1), j + 1)) && depthOf(gf)[j + 1] === depthOf(gf)[body.start] + 1) { leaves.push({ n, file: gf.path, mw: w }); return; }
    if (w.weak || w.posMasked) weakUse(n, gf.path, w);
    const lhs = lhsAt(gf, j + 1);
    if (lhs) env.set(lhs, n); // the wrapped value is the same router: later wraps of it are seen too
  };

  const scan = (gf: GoFile, body: Span, env: Map<string, number>, fn: FuncDecl, vt: VarTypes, level = 0): void => {
    if (++budgetScan > 20_000 || level > MAX_NEST) return;
    const m = gf.src.masked;
    const slice = m.slice(body.start, body.end);
    const nested: Span[] = [];
    const re = new RegExp(CHAIN_SRC, "g");
    for (let mt = re.exec(slice); mt; mt = re.exec(slice)) {
      const at0 = body.start + mt.index;
      const recv = mt[1];
      let meth = mt[2];
      let open = at0 + mt[0].length - 1;
      let metAt = at0 + mt[0].lastIndexOf(meth);
      let cur: number | undefined;
      const kAlias = env.has(recv) ? null : kindOfAlias(gf, recv);
      if (kAlias) {
        if (CTORS[kAlias].test(meth)) {
          const n = newNode(kAlias, true);
          const lhs = lhsAt(gf, at0);
          if (lhs) env.set(lhs, n);
          if (/\breturn\s+$/.test(m.slice(Math.max(body.start, at0 - 12), at0))) markReturned(n, fn);
          continue;
        }
        if (kAlias === "nethttp" && (meth === "Handle" || meth === "HandleFunc")) cur = dmux();
        else continue;
      } else if (env.has(recv)) cur = env.get(recv)!;
      else continue;
      const lhs = lhsAt(gf, at0);
      // walk the chain: r.With(a).Group(...).Get(...)
      for (let hop = 0; hop < 8 && cur !== undefined; hop++) {
        const node = nodes[cur];
        const close = goMatchClose(gf.src, open);
        if (close < 0) break;
        const args = splitArgs(gf, open) ?? [];
        re.lastIndex = Math.max(re.lastIndex, close - body.start);
        const verb = verbOf(node.kind, meth);
        let next: number | undefined;
        if (verb) {
          let methodArg: Span | null = null, pathArg: Span | null = null, rest = args;
          if (verb === "METHOD" || verb === "MATCH") { methodArg = args[0] ?? null; pathArg = args[1] ?? null; rest = args.slice(2); }
          else { pathArg = args[0] ?? null; rest = args.slice(1); }
          // which argument is the handler: gin / fiber / chi / net/http = the last; echo = the first (middleware follow it)
          let handlers: Span[] = [], mwArgs: Span[] = [];
          if (rest.length) {
            if (node.kind === "echo") { handlers = [rest[0]]; mwArgs = rest.slice(1); } else { handlers = [rest[rest.length - 1]]; mwArgs = rest.slice(0, -1); }
          }
          const rec: RouteRec = { node: cur, gf, pos: metAt, sc: { fn, vt }, verb, methodArg, path: pathArg, handlers, mwArgs };
          // net/http Handle whose handler is a router (a Mount); other kinds: a router handed to Handle is listed
          const sub = handlers.length ? routerExpr(gf, handlers[0], env, fn, vt) : null;
          const line = lineAt(gf.src, metAt);
          if (sub && node.kind === "nethttp") {
            consumed.add(`${gf.path}:${metAt}`);
            if (sub.node !== null) nodes[sub.node].edges.push({ parent: cur, prefix: sub.strip, pos: metAt, file: gf.path, mw: sub.mw });
            else if (sub.decl) pendingLinks.push({ decl: sub.decl, child: null, parent: cur, prefix: sub.strip, pos: metAt, file: gf.path, line, mw: sub.mw, fallback: rec });
            else cover(gf.path, line, "mount_unresolved");
          } else {
            if (sub?.decl) blockedNames.add(sub.decl.name);
            routes.push(rec);
          }
        } else if (meth === "Use" || meth === "Pre") {
          // certain only when it runs unconditionally: a Use inside an if / switch / loop / closure is conditional
          // (a bare `{ ... }` block only groups lines: it always runs)
          const dep = depthOf(gf);
          const over = dep[metAt] - dep[body.start] - 1;
          const conditional = over !== 0 && bareBlocks(gf, body.start, metAt, over) !== over;
          const fiberScoped = node.kind === "fiber" && (args.length !== 1 || literalOf(gf, args[0]) !== null || /^\s*\[\]string\b/.test(m.slice(args[0].start, args[0].end)));
          node.uses.push({ pos: metAt, file: gf.path, mw: mwOf(gf, args, { fn, vt }), scoped: conditional || fiberScoped });
          if (node.kind === "gin" || node.kind === "fiber") next = cur; // `g.Group("/x").Use(auth).POST(...)`
        } else if (meth === "Group" && node.kind !== "chi") {
          const p = args[0] ? literalOf(gf, args[0]) : null;
          next = newNode(node.kind, false);
          nodes[next].edges.push({ parent: cur, prefix: p, pos: metAt, file: gf.path, mw: mwOf(gf, args.slice(1), { fn, vt }) });
        } else if (meth === "With" && node.kind === "chi") {
          next = newNode("chi", false);
          nodes[next].edges.push({ parent: cur, prefix: "", pos: metAt, file: gf.path, mw: mwOf(gf, args, { fn, vt }) });
        } else if ((meth === "Route" && (node.kind === "chi" || node.kind === "fiber")) || (meth === "Group" && node.kind === "chi")) {
          const isRoute = meth === "Route";
          const p = isRoute ? (args[0] ? literalOf(gf, args[0]) : null) : "";
          const fnArg = isRoute ? args[1] : args[0];
          const child = newNode(node.kind, false);
          nodes[child].edges.push({ parent: cur, prefix: p, pos: metAt, file: gf.path, mw: EMPTY });
          const sp = fnArg ? closure(gf, fnArg, env, child, fn, vt, level) : null;
          if (sp) nested.push(sp);
          next = child;
        } else if (meth === "Mount" && (node.kind === "chi" || node.kind === "fiber")) {
          const p = args[0] ? literalOf(gf, args[0]) : null;
          const sub = args[1] ? routerExpr(gf, args[1], env, fn, vt) : null;
          consumed.add(`${gf.path}:${metAt}`);
          const line = lineAt(gf.src, metAt);
          if (sub?.node != null) nodes[sub.node].edges.push({ parent: cur, prefix: p, pos: metAt, file: gf.path, mw: sub.mw });
          else if (sub?.decl) pendingLinks.push({ decl: sub.decl, child: null, parent: cur, prefix: p, pos: metAt, file: gf.path, line, mw: sub.mw, fallback: null });
          else if (sub?.blocked) cover(gf.path, line, "mount_unresolved");
          else {
            const st = args[1] ? m.slice(args[1].start, Math.min(args[1].end, args[1].start + 200)).trim() : "";
            if (st && !stdOrFramework(gf, st) && !(/^([A-Za-z_]\w*)\./.test(st) && resolveCall(gf, fn, vt, /^([\w.]+)/.exec(st)![1]).external)) opaqueMount = true;
            routes.push({ node: cur, gf, pos: metAt, verb: "ANY", methodArg: null, path: args[0] ?? null, handlers: args[1] ? [args[1]] : [], mwArgs: [], mount: true });
          }
        }
        // continue the chain?
        const after = /^\s*\.\s*([A-Za-z_]\w*)\s*\(/.exec(m.slice(close, close + 200));
        if (!after || next === undefined) {
          if (next !== undefined && lhs) env.set(lhs, next);
          break;
        }
        meth = after[1];
        metAt = close + after[0].indexOf(meth);
        open = close + after[0].length - 1;
        cur = next;
      }
    }
    // every other use of a router value in this body (one identifier pass, env lookups only): returned, handed to a
    // call (router parameter / served / wrapped), aliased (`h := mux`), re-assigned (`h = auth(h)`), or anything else
    nested.sort((x, y) => x.start - y.start);
    const reassignsHandler = /\.Handler\s*=(?!=)/.test(slice);
    const ir = /(?<![\w.])[A-Za-z_]\w*/g;
    let ni = 0;
    for (let t = ir.exec(slice); t; t = ir.exec(slice)) {
      const p = body.start + t.index;
      while (ni < nested.length && nested[ni].end <= p) ni++;
      if (ni < nested.length && nested[ni].start <= p) { ir.lastIndex = nested[ni].end - body.start; continue; }
      const name = t[0];
      let end = p + name.length;
      if (name === "func") {
        // a func literal whose parameters shadow a router name (`func(w, r *http.Request)`): not this router
        const fo = /^\s*\(/.exec(m.slice(end, end + 20));
        if (!fo) continue;
        const open = end + fo[0].length - 1;
        if (!paramTypes(gf.src, open).some((x) => env.has(x.name))) continue;
        const pc = goMatchClose(gf.src, open);
        const bo = pc < 0 ? -1 : funcBodyOpen(gf.src, pc);
        const bc = bo < 0 ? -1 : goMatchClose(gf.src, bo);
        if (bc > p && bc <= body.end) ir.lastIndex = bc - body.start;
        continue;
      }
      let n: number | undefined = env.get(name);
      if (n === undefined) {
        const dm = kindOfAlias(gf, name) === "nethttp" ? /^\s*\.\s*DefaultServeMux\b/.exec(m.slice(end, end + 40)) : null;
        if (!dm) continue;
        n = dmux(); end += dm[0].length; ir.lastIndex = end - body.start;
      }
      const after = m.slice(end, Math.min(end + 60, body.end));
      const before = m.slice(Math.max(body.start, p - 80), p).trimEnd();
      if (/^\s*\./.test(after)) continue; // a method call on it: the chain finder read it
      const asg = /^\s*(:=|=(?!=))/.exec(after);
      if (asg) {
        if (asg[1] === "=") {
          // re-assignment: `mux = withAuth(mux)` wraps the router; `h = other` re-points the name
          const rs = end + asg[0].length;
          const le = m.indexOf("\n", rs);
          const rhsEnd = Math.min(le < 0 ? body.end : le, body.end, rs + 400);
          const rhs = m.slice(rs, rhsEnd).replace(/;.*$/s, "").trim();
          if (/^[A-Za-z_]\w*$/.test(rhs) && env.has(rhs)) env.set(name, env.get(rhs)!);
          else {
            const cm = /^([A-Za-z_][\w.]*)\s*\(/.exec(rhs);
            const ws = m.indexOf(rhs, rs);
            weakUse(n, gf.path, cm && ws >= 0 ? classify(gf, { start: ws, end: ws + cm[1].length }) : OVERFLOW);
          }
        }
        continue;
      }
      if (!(before.endsWith("(") || before.endsWith(","))) flows.set(n, (flows.get(n) ?? 0) + 1);
      if (/(?:^|[^\w])return$/.test(before)) {
        if (/^\s*(?:[\n;}]|,\s*nil\b|$)/.test(after)) markReturned(n, fn);
        else weakUse(n, gf.path, OVERFLOW);
        continue;
      }
      if ((before.endsWith("(") || before.endsWith(",")) && /^\s*[,)]/.test(after)) { callArg(gf, body, fn, vt, env, p, n); continue; }
      if (before.endsWith(":=") || (before.endsWith("=") && !/[=!<>]=$/.test(before))) {
        const lhs = lhsAt(gf, p);
        if (lhs) env.set(lhs, n); else weakUse(n, gf.path, OVERFLOW); // `srv.Handler = mux`, `m[k] = mux`: followed nowhere
        continue;
      }
      if (/\bHandler\s*:$/.test(before.slice(-24))) { if (reassignsHandler) weakUse(n, gf.path, OVERFLOW); continue; }
      weakUse(n, gf.path, OVERFLOW); // any other flow (a struct field, a slice, a channel): it may be wrapped later
    }
  };

  /** a chi Route / Group or fiber Route closure: `func(r chi.Router) { ... }` scanned with `r` bound to `child`. */
  const closure = (gf: GoFile, s: Span, env: Map<string, number>, child: number, fn: FuncDecl, vt: VarTypes, level: number): Span | null => {
    const m = gf.src.masked;
    let a = s.start; while (a < s.end && /\s/.test(m[a])) a++;
    if (!/^func\s*\(/.test(m.slice(a, a + 10))) return null;
    const open = m.indexOf("(", a);
    const close = goMatchClose(gf.src, open);
    if (close < 0) return null;
    const ps = paramTypes(gf.src, open);
    const bo = funcBodyOpen(gf.src, close);
    if (bo < 0) return null;
    const bc = goMatchClose(gf.src, bo);
    if (bc < 0) return null;
    const inner = new Map(env);
    if (ps[0]?.name) inner.set(ps[0].name, child);
    scan(gf, { start: bo, end: bc }, inner, fn, vt, level + 1);
    return { start: a, end: bc };
  };

  for (const gf of gfs) {
    for (const fn of gf.funcs) {
      const env = new Map<string, number>();
      for (const [i, k] of fn.routerParams) if (fn.ps[i]?.name) env.set(fn.ps[i].name, pNode(fn, i, k));
      const vt = varTypes(gf, fn.body);
      // `api := routes.Build(deps)` / `h := s.routes()`: the router another declaration returns (linked after the scan)
      for (const [v, callee] of vt.calls) {
        if (stdOrFramework(gf, callee)) continue;
        const rc = resolveCall(gf, fn, vt, callee);
        const rr = rc.decls.filter(returnsRouterish);
        if (!rr.length) continue;
        const k = routerKind(rr[0].gf, firstResult(rr[0])) ?? "nethttp";
        const alias = newNode(k, false);
        env.set(v, alias);
        if (rr.length === 1 && rc.decls.length === 1) pendingLinks.push({ decl: rr[0], child: alias, parent: null, prefix: "", pos: fn.body.start, file: gf.path, line: fn.line, mw: EMPTY, fallback: null });
        else blockedNames.add(rc.name); // ambiguous: the alias stays unlinked, its routes are listed
      }
      flows = new Map(); leaves = [];
      scan(gf, fn.body, env, fn, vt);
      for (const l of leaves) nodes[l.n].uses.push(flows.get(l.n) === 1 ? { pos: -1, file: l.file, mw: l.mw, scoped: false } : { pos: Number.MAX_SAFE_INTEGER, file: l.file, mw: asWeak(l.mw), scoped: true });
    }
  }
  // links, by declaration: Mount(prefix, x.Routes()) -> the returned router is a child; r := build() -> r is an alias of it
  const mountedNodes = new Set<number>();
  for (const l of pendingLinks) {
    const ret = returnedBy.get(l.decl.key) ?? [];
    if (!ret.length) {
      if (l.child !== null) continue; // an alias of nothing we read: its routes are listed
      if (l.fallback) routes.push(l.fallback); // a handler-returning function after all (logged(h)): a route
      else { blockedNames.add(l.decl.name); cover(l.file, l.line, "mount_unresolved"); }
      continue;
    }
    for (const r of ret) {
      if (l.child === null && l.parent !== null) { nodes[r].edges.push({ parent: l.parent, prefix: l.prefix, pos: l.pos, file: l.file, mw: l.mw }); mountedNodes.add(r); }
      else if (l.child !== null) { nodes[l.child].edges.push({ parent: r, prefix: "", pos: -1, file: "", mw: EMPTY }); aliasLinked.add(l.decl.key); }
    }
  }
  // a returned router nothing mounts is the app's root (served as is), unless a call to its function sits somewhere we
  // could not follow (then it may be mounted under a prefix and a guard we did not read: its routes are listed)
  for (const n of nodes) if (n.returned && n.edges.length === 0 && !mountedNodes.has(n.id) && !(n.decl && blockedNames.has(n.decl.name))
    && (!opaqueMount || (n.decl !== null && aliasLinked.has(n.decl.key)))) n.root = true;
  // router parameters: each call resolved to this declaration that passes a router there is an edge
  const sitesBy = new Map<string, typeof callSites>();
  for (const c of callSites) { const l = sitesBy.get(c.key) ?? []; l.push(c); sitesBy.set(c.key, l); }
  for (const g of gfs) for (const fn of g.funcs) for (const [i] of fn.routerParams) {
    const n = paramNode.get(`${fn.key}#${i}`);
    if (n === undefined) continue;
    for (const c of sitesBy.get(fn.key) ?? []) {
      if (c.arg !== i || c.node === n) continue;
      if (nodes[n].edges.length >= MAX_PARAM_EDGES) { nodes[n].overflow = true; break; }
      nodes[n].edges.push({ parent: c.node, prefix: "", pos: c.pos, file: c.file, mw: EMPTY });
    }
  }

  // a Use() inside a helper that receives the router (middlewares.Register(r)) may guard the helper's siblings too: it
  // reaches the router it was passed as a weak use (blocks a "none", never sets a guard)
  // The carried mark is one bit (weak text folds to one "?"), so it is spread in ONE linear pass over the whole graph,
  // not one walk per helper (a 6,000-helper chain made that 6,000 x 256 steps). A node takes the mark when a helper
  // other than itself reaches it through parameter routers; each node keeps at most two distinct origins (enough to
  // tell "only itself, round a cycle" from "someone else"), so every node is visited at most twice. No depth cap: the
  // mark may only turn a "none" into "unknown", so spreading further is the safe side.
  const paramSet = new Set(paramNode.values());
  const CARRIED: Use = { pos: Number.MAX_SAFE_INTEGER, file: "", mw: OVERFLOW, scoped: true };
  const origins = new Map<number, number[]>();
  const carriedOn = new Set<number>();
  const cq: { p: number; from: number }[] = [];
  for (const n of paramSet) {
    if (!nodes[n].uses.length) continue;
    let weak = false;
    for (let i = 0; i < nodes[n].uses.length && i < MAX_USES && !weak; i++) weak = asWeak(nodes[n].uses[i].mw) !== EMPTY;
    if (!weak) continue;
    for (const e of nodes[n].edges) cq.push({ p: e.parent, from: n });
  }
  for (let i = 0; i < cq.length; i++) {
    const { p, from } = cq[i];
    const o = origins.get(p) ?? [];
    if (o.length >= 2 || o.includes(from)) continue;
    o.push(from);
    origins.set(p, o);
    if (from !== p && !carriedOn.has(p)) { carriedOn.add(p); nodes[p].uses.push(CARRIED); }
    if (paramSet.has(p)) for (const e of nodes[p].edges) cq.push({ p: e.parent, from });
  }

  /* ---------------- prefixes ---------------- */
  const memo = new Map<number, Paths[]>();
  const busy = new Set<number>();
  let budget = MOUNT_BUDGET;
  /** uses of node `n` seen from position `pos` in `file`: before it = certain; after it, conditional, prefix-scoped or
   *  elsewhere = weak. At most MAX_USES are folded (the rest add a weak marker); memoised per (node, file, how many). */
  const certPos = new Map<string, number[]>();
  const useMemo = new Map<string, { p: Pieces; key: string }>();
  const usesAt = (n: number, pos: number, file: string): { p: Pieces; key: string } => {
    const us = nodes[n].uses;
    if (!us.length) return { p: EMPTY, key: "" };
    const ck = `${n}|${file}`;
    let arr = certPos.get(ck);
    if (!arr) { arr = []; for (let i = 0; i < us.length && i < MAX_USES; i++) { const u = us[i]; if (!u.scoped && u.file === file) arr.push(u.pos); } arr.sort((x, y) => x - y); certPos.set(ck, arr); }
    let lo = 0, hi = arr.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (arr[mid] < pos) lo = mid + 1; else hi = mid; }
    const key = `${ck}|${lo}`;
    let got = useMemo.get(key);
    if (!got) {
      let acc = us.length > MAX_USES ? OVERFLOW : EMPTY;
      for (let i = 0; i < us.length && i < MAX_USES; i++) { const u = us[i]; acc = join2(acc, !u.scoped && u.file === file && u.pos < pos ? u.mw : asWeak(u.mw)); }
      got = { p: acc, key };
      useMemo.set(key, got);
    }
    return got;
  };
  const paths = (n: number): Paths[] => {
    const hit = memo.get(n);
    if (hit) return hit;
    // cycle, budget, or a router chain deeper than 64 (recursion depth stays bounded whatever the caller's stack): listed
    if (busy.has(n) || busy.size > 64 || --budget < 0) return [{ prefix: null, pos: EMPTY, key: "x" }];
    busy.add(n);
    const node = nodes[n];
    const out: Paths[] = [];
    let cut = node.overflow;
    if (node.root && node.edges.length === 0) out.push({ prefix: "", pos: EMPTY, key: `${n}.r` });
    for (const e of node.edges) {
      if (out.length >= MAX_MOUNTS) { cut = true; break; }
      for (const p of paths(e.parent)) {
        if (out.length >= MAX_MOUNTS) { cut = true; break; }
        const prefix = p.prefix === null || e.prefix === null ? null : joinPath(p.prefix, e.prefix);
        out.push({ prefix, pos: join2(join2(p.pos, e.pos < 0 ? EMPTY : usesAt(e.parent, e.pos, e.file).p), e.mw), key: `${n}.${out.length}` });
      }
    }
    // a cap that cut an edge (or a parameter with too many callers) lists the routes: never a silent drop
    if (cut || !out.length) out.push({ prefix: null, pos: EMPTY, key: `${n}.x` });
    busy.delete(n);
    memo.set(n, out);
    return out;
  };

  /* ---------------- grpc-gateway ---------------- */
  // generated `*.pb.gw.go` files: every route is `mux.Handle(http.MethodGet, pattern_Service_Method_0, func...)`, written
  // once for the server and once for the client side, with the path encoded in the pattern. The handler that matters is
  // the service method the repo wrote; an interceptor may guard all of them, so a route here is never called open.
  const gateway: { gf: GoFile; pos: number; method: string; path: string; h: Resolved }[] = [];
  /** the request type the generated file reads for this method (`var protoReq pb.WipeRequest`), else by the usual name. */
  const reqMemo = new Map<GoFile, Map<string, string>>();
  const requestOf = (gf: GoFile, service: string, method: string): string => {
    let m = reqMemo.get(gf);
    if (!m) { m = new Map(); for (const x of gf.src.masked.matchAll(/\bfunc\s+(?:local_)?request_(\w+)_\d+\s*\([^{}]{0,600}\{\s*var\s+(?:\(\s*)?protoReq\s+([\w.]+)/g)) m.set(x[1]!, x[2]!.split(".").pop()!); reqMemo.set(gf, m); }
    return m.get(`${service}_${method}`) ?? `${method}Request`;
  };
  let structs: Map<string, string> | null = null;
  /** is this method the service's own: its receiver embeds what the generator wrote for that service, and it takes that request? */
  const ofService = (f: FuncDecl, service: string, request: string): boolean => {
    if (!structs) { structs = new Map(); for (const g of gfs) for (const x of g.src.masked.matchAll(/\btype\s+(\w+)\s+struct\s*\{([^{}]{0,8000})/g)) structs.set(`${g.path.slice(0, g.path.lastIndexOf("/") + 1)}#${x[1]}`, x[2]!); }
    const recv = f.recv!.replace(/^[*\s]+/, "").replace(/\[[\s\S]*$/, "");
    const own = structs.get(`${f.gf.path.slice(0, f.gf.path.lastIndexOf("/") + 1)}#${recv}`);
    return !!own && new RegExp(`(?:^|[\\s.])(?:Unimplemented|Unsafe)${service}Server\\s*(?:\\n|;|$)`).test(own) && f.ps[1]!.type.replace(/^[*\s]+/, "").split(".").pop() === request;
  };
  for (const gf of gfs) {
    if (!/\.pb\.gw\.go$/.test(gf.path)) continue;
    const pats = new Map<string, string>();
    for (const p of gf.src.code.matchAll(/\b(pattern_\w+)\s*=\s*runtime\.MustPattern\(runtime\.NewPattern\(1,\s*\[\]int\{([\d,\s]{0,2000})\},\s*\[\]string\{([^{}]{0,4000})\},\s*"([\w:.-]*)"/g)) {
      const path = gatewayPath(p[2].split(",").map((x) => Number(x.trim())), [...p[3].matchAll(/"([^"\\]*)"/g)].map((x) => x[1]), p[4]);
      if (path !== null) pats.set(p[1], path);
    }
    const seen = new Set<string>();
    for (const c of gf.src.masked.matchAll(/\bmux\.(Handle)\s*\(\s*http\.Method(\w+)\s*,\s*(pattern_(\w+?)_(\w+)_\d+)\s*,/g)) {
      const path = pats.get(c[3]);
      if (path === undefined) continue;
      const pos = c.index! + c[0].indexOf("Handle");
      consumed.add(`${gf.path}:${pos}`);
      if (seen.has(c[3])) continue;
      seen.add(c[3]);
      const impl = (byName.get(c[5]) ?? []).filter((f) => f.recv !== null && !/\.pb(\.gw)?\.go$/.test(f.gf.path) && /(^|\.)Context$/.test(f.ps[0]?.type ?? "") && f.ps.length === 2 && /Request$/.test(f.ps[1].type) && ofService(f, c[4]!, requestOf(gf, c[4]!, c[5]!)));
      gateway.push({ gf, pos, method: c[2].toUpperCase(), path, h: impl.length === 1 ? ofDecl(impl[0]) : { code: "", masked: "", bodyKnown: false, mw: EMPTY, imports: gf.importPaths } });
    }
  }

  /* ---------------- routes ---------------- */
  for (const r of routes) consumed.add(`${r.gf.path}:${r.pos}`);
  // the sweep: a registration-looking call (`x.y.Get("/path", ...)`, gorilla/mux `r.HandleFunc("/x", h)`, a package-level
  // router) that no finder placed is listed as not understood, never dropped
  const ROUTERISH_RECV = /^(r|e|g|app|api|v\d+|mux|router|rtr|engine|grp|group|admin|routes?|srv|server|\w*(Router|router|Mux|mux|Group|group|App|Api|API|Engine|engine))$/;
  for (const gf of gfs) {
    const m = gf.src.masked;
    const webFile = [...gf.alias.keys()].some((a) => kindOfAlias(gf, a) !== null) || gf.importPaths.some((p) => /^github\.com\/gorilla\/mux(\/|$)/.test(p));
    for (const s0 of m.matchAll(/\.\s*(Get|Post|Put|Patch|Delete|Head|Options|Connect|Trace|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE|Handle|HandleFunc|Any|All|Add|Match|Method|MethodFunc)\s*\(/g)) {
      // the receiver token just before the ".", read backwards (bounded)
      let rb = s0.index! - 1;
      while (rb >= 0 && s0.index! - rb < 64 && /\w/.test(m[rb])) rb--;
      const s = [s0[0], m.slice(rb + 1, s0.index!), s0[1]] as const;
      const at = s0.index! + s0[0].indexOf(s0[1]);
      if (consumed.has(`${gf.path}:${at}`)) continue;
      const args = splitArgs(gf, s0.index! + s0[0].length - 1);
      if (!args || !args.length) continue;
      const a0 = literalOf(gf, args[0]);
      const a1 = args[1] ? literalOf(gf, args[1]) : null;
      let meth: string | undefined;
      if (a0 !== null && /^\/|^[A-Z]+[ \t]+\S*\//.test(a0)) meth = /^([A-Z]+)[ \t]/.exec(a0)?.[1];
      else if (a0 !== null && /^[A-Z]{3,7}$/.test(a0) && a1 !== null && a1.startsWith("/")) meth = a0;
      else {
        // a non-literal path on a router-looking receiver nobody tracks (`s.router.Get(prefix+"/x", h)`): dynamic_path
        if (webFile && args.length >= 2 && ROUTERISH_RECV.test(s[1]) && a0 === null && !/^[A-Z]/.test(s[1])) cover(gf.path, lineAt(gf.src, at), "dynamic_path");
        continue;
      }
      if (!meth && /^[A-Za-z]+$/.test(s[2]) && verbOf("chi", s[2]) && /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)$/.test(s[2].toUpperCase())) meth = s[2].toUpperCase();
      cover(gf.path, lineAt(gf.src, at), "mount_unresolved", meth);
    }
  }

  // app facts from the go.mod of the module(s) that hold the mapped code (a tools/ or examples/ module is not the app)
  const modDirs = files.filter((f) => /(^|\/)go\.mod$/.test(f.path)).map((f) => f.path.replace(/(^|\/)go\.mod$/, ""));
  const nearest = (dir: string): string | null => { let best: string | null = null; for (const d of modDirs) if ((d === "" || dir === d || dir.startsWith(d + "/")) && (best === null || d.length > best.length)) best = d; return best; };
  const used = new Set<string>();
  for (const r of routes) { const d = nearest(r.gf.dir); if (d !== null) used.add(d); }
  const modFiles = used.size ? files.filter((f) => /(^|\/)go\.mod$/.test(f.path) && used.has(f.path.replace(/(^|\/)go\.mod$/, ""))) : files;
  const mods = used.size ? readGoMod(modFiles) : allMods;
  const app = goAppFacts(files, mods);
  const sig: GoSignals = {
    rateLimitAnywhere: [...mods].some((m) => GO_RATE_MODS.test(m)) || gfs.some((g) => GO_RATE_ANYWHERE.test(g.src.masked)),
    supabaseData: app.dataStore === "supabase",
  };

  const wrapMemo = new Map<string, WrapPart>();
  const methodsMemo = new WeakMap<object, string[] | null>();
  for (const r of routes) {
    const line = lineAt(r.gf.src, r.pos);
    const file = r.gf.path;
    const raw = r.path ? literalOf(r.gf, r.path) : null;
    if (raw === null) { cover(file, line, "dynamic_path"); continue; }
    let methods: string[] = [];
    let path = raw;
    if (r.verb === "PATTERN") {
      const pm = /^([A-Z]+)[ \t]+(.*)$/s.exec(raw.trim());
      path = pm ? pm[2].trim() : raw.trim();
      if (!path.startsWith("/")) { const k = path.indexOf("/"); if (k < 0) { cover(file, line, "dynamic_path"); continue; } path = path.slice(k); }
      if (pm) methods = [pm[1]];
    } else if (r.verb === "METHOD") {
      const v = r.methodArg ? methodLit(r.gf, r.methodArg) : null;
      if (v === null) { cover(file, line, "dynamic_method"); continue; }
      methods = [v];
    } else if (r.verb === "MATCH") {
      const s = r.methodArg ? r.gf.src.code.slice(r.methodArg.start, Math.min(r.methodArg.end, r.methodArg.start + 2000)) : "";
      const list = /^\s*\[\]string\s*\{([^}]*)\}\s*$/.exec(s);
      if (!list) { cover(file, line, "dynamic_method"); continue; }
      methods = [...list[1].matchAll(/"([A-Za-z]+)"|\bhttp\.Method(\w+)|\bfiber\.Method(\w+)/g)].map((x) => (x[1] ?? x[2] ?? x[3]).toUpperCase());
      if (!methods.length) { cover(file, line, "dynamic_method"); continue; }
    } else if (r.verb !== "ANY") methods = [r.verb];

    const h: Resolved = r.handlers.length ? resolveHandler(r.gf, r.handlers[0], 0, r.sc) : { code: "", masked: "", bodyKnown: false, mw: EMPTY, imports: r.gf.importPaths };
    let anyMethod = false;
    if (!methods.length) {
      // no method in the pattern (net/http) or every method (Any / All / chi Handle): a method check in the body may say which
      let bm: string[] | null = null;
      const ref: object = (h as Resolved).ref ?? h;
      if (h.bodyKnown) { if (methodsMemo.has(ref)) bm = methodsMemo.get(ref)!; else { bm = bodyMethods(h.masked, h.code); methodsMemo.set(ref, bm); } }
      // none: the handler answers every method, POST included, so it is checked as a POST route (not dropped)
      // (a sub-router handed to Mount is not a handler: it keeps its "any method" entry)
      if ((!bm || !bm.length) && r.mount) { cover(file, line, "any_method"); continue; }
      if (!bm || !bm.length) { methods = ["POST"]; anyMethod = true; } else methods = bm;
    }
    const routeMw = join2(mwOf(r.gf, r.mwArgs, r.sc), h.mw);
    const routeKey = routeMw === EMPTY ? "" : routeMw.posMasked + "\u0001" + routeMw.weak + "\u0001" + routeMw.clear + "\u0001" + routeMw.posCode;
    for (const p of paths(r.node)) {
      const ua = usesAt(r.node, r.pos, file);
      const wk = `${p.key}\u0002${ua.key}\u0002${routeKey}`;
      let wrap = wrapMemo.get(wk);
      let own: Pieces | null = null;
      if (!wrap) { own = join2(join2(p.pos, ua.p), routeMw); wrap = goWrapPart(own.posMasked, own.posCode, own.weak, own.clear); wrapMemo.set(wk, wrap); }
      for (const meth of [...new Set(methods)]) {
        if (UNSUPPORTED.has(meth)) { cover(file, line, "unsupported_method", meth); continue; }
        if (!(METHODS as readonly string[]).includes(meth)) { cover(file, line, "unsupported_method", "OTHER"); continue; }
        if (p.prefix === null) { cover(file, line, "mount_unresolved", meth); continue; }
        const full = joinPath(p.prefix, path);
        const segments = full.split("/").filter((x) => x !== "" && x !== "{$}").map((x) => (x === "+" ? "*" : x));
        const shape = shapeOf(segments);
        const facts = goHandlerFacts({ method: meth as Method, shape, segments, code: h.code, masked: h.masked, wrapMasked: "", wrapCode: "", wrapClear: "", weakMasked: "", imports: h.imports, bodyKnown: h.bodyKnown, bodyRef: (h as Resolved).ref ?? h, losers }, sig, wrap);
        found.push({ file, line, method: meth as Method, segments, code: h.code, masked: h.masked, wrappers: "", imports: h.imports, bodyKnown: h.bodyKnown, facts, lang: "go", ...(h.file && h.file !== file ? { sinkFile: h.file } : {}), ...(anyMethod ? { anyMethod } : {}) });
      }
    }
  }
  const gwWrap = goWrapPart("", "", "?", "");
  for (const g of gateway) {
    const line = lineAt(g.gf.src, g.pos);
    if (!(METHODS as readonly string[]).includes(g.method)) { cover(g.gf.path, line, "unsupported_method", g.method); continue; }
    const segments = g.path.split("/").filter((x) => x !== "");
    const shape = shapeOf(segments);
    const facts = goHandlerFacts({ method: g.method as Method, shape, segments, code: g.h.code, masked: g.h.masked, wrapMasked: "", wrapCode: "", wrapClear: "", weakMasked: "", imports: g.h.imports, bodyKnown: g.h.bodyKnown, bodyRef: g.h, losers }, sig, gwWrap);
    found.push({ file: g.gf.path, line, method: g.method as Method, segments, code: g.h.code, masked: g.h.masked, wrappers: "", imports: g.h.imports, bodyKnown: g.h.bodyKnown, facts, lang: "go", ...(g.h.file && g.h.file !== g.gf.path ? { sinkFile: g.h.file } : {}) });
  }
  return { detected, found, uncovered, app, depTags: goDepTags(mods) };
}

/** A grpc-gateway pattern (pairs of opcode and operand over a string pool) -> "/api/v1/{name}"; null when it is not one
 *  this reader knows. 1 = "*", 2 = a literal, 3 = "**", 4 = join the last n, 5 = capture the last under a name. */
function gatewayPath(ops: number[], pool: string[], verb: string): string | null {
  const st: string[] = [];
  if (ops.length % 2 !== 0 || ops.some((n) => !Number.isInteger(n))) return null;
  for (let i = 0; i < ops.length; i += 2) {
    const [op, x] = [ops[i], ops[i + 1]];
    if (op === 1 || op === 3) st.push("*");
    else if (op === 2) { if (pool[x] === undefined) return null; st.push(pool[x]); }
    else if (op === 4) { if (x < 1 || x > st.length) return null; st.push(st.splice(-x).join("/")); }
    else if (op === 5) { if (pool[x] === undefined || !st.length) return null; const cur = st.pop()!; st.push(cur.includes("/") ? cur.replace(/\*/g, `{${pool[x]}}`) : `{${pool[x]}}`); }
    else if (op !== 0) return null;
  }
  return "/" + st.join("/") + (verb ? `:${verb}` : "");
}

function joinPath(a: string, b: string): string {
  const j = (a + "/" + b).replace(/\/{2,}/g, "/");
  return j.length > 1 ? j.replace(/\/$/, "") : j;
}

function methodLit(gf: GoFile, s: Span): string | null {
  const t = gf.src.code.slice(s.start, Math.min(s.end, s.start + 200)).trim();
  const lit = /^"([A-Za-z]{1,16})"$/.exec(t);
  if (lit) return lit[1].toUpperCase();
  const c = /^(?:http|fiber|echo)\.Method([A-Z][a-z]+)$/.exec(t);
  return c ? c[1].toUpperCase() : null;
}

/** methods a handler checks for itself: `switch r.Method { case http.MethodGet: ... }` or `if r.Method != "POST" {`. */
function bodyMethods(masked: string, code: string): string[] | null {
  const out = new Set<string>();
  const tok = (s: string) => { for (const x of s.matchAll(/\bhttp\.Method([A-Z][a-z]+)\b|"([A-Z]{3,7})"/g)) out.add((x[1] ?? x[2]).toUpperCase()); };
  let after = 0;
  for (const sw of masked.matchAll(/\bswitch\s+\w+\.Method\s*\{/g)) {
    if (sw.index! < after) continue;
    let depth = 0, e = sw.index! + sw[0].length - 1;
    for (; e < masked.length && e < sw.index! + 20_000; e++) { const c = masked[e]; if (c === "{") depth++; else if (c === "}") { depth--; if (depth === 0) break; } }
    after = e;
    for (const cs of code.slice(sw.index!, e).matchAll(/^[ \t]*case[ \t]+([^:\n]+):/gm)) tok(cs[1]);
  }
  for (const ifm of code.matchAll(/\bif\s+\w+\.Method\s*!=\s*(http\.Method[A-Z][a-z]+|"[A-Z]{3,7}")\s*\{/g)) tok(ifm[1]);
  return out.size ? [...out].filter((m) => /^[A-Z]{3,7}$/.test(m)) : null;
}
