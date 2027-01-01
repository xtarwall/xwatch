/**
 * Rust language pack for the XWatch mapper: axum (Router::new().route / nest / merge / layer / route_layer, method routers
 * get(h).post(h2), middleware::from_fn, tower-http auth layers, extractor guards) and actix-web (#[get("/x")] macros,
 * App / web::scope / web::resource, .service / .route / .configure / .wrap). Reads files only; runs nothing (no cargo);
 * no network.
 *
 * Output is the same as the other packs: FoundRoute (facts worked out by the Rust extractor) and CoverageEntry for every
 * route candidate it could not summarise. Schema v1 has no Rust framework names, so the app facts say framework "unknown".
 *
 * Model: every method-call chain on a router value is a node (`Router::new()…`, `app.layer(…)`, `routes().nest(…)`,
 * `App::new()…`, `web::scope("/x")…`, `cfg.service(…)`); a node's base (a variable bound earlier in the same function, or
 * a function that returns a router) and the routers it nests / merges / registers are resolved by name from a one-time
 * index. Layer order follows each framework: in axum `.layer` / `.route_layer` cover only the routes added BEFORE them
 * (nested and merged ones included); in actix-web `.wrap` covers every service of that App / Scope / Resource. Nodes
 * nothing consumes are roots. Expansion is memoised, cycle-safe and capped while it runs; every route site that was never
 * emitted (a cycle, the cap, a router nothing reaches) is listed as `mount_unresolved`, never dropped.
 *
 * Hardening (review of PR #19): brackets come from one per-file pair table (./source.ts); expansion is depth-capped (64),
 * work-capped (entries copied, base copies included) and the route cap is charged once per emitted route; a wrap list per
 * entry holds each kind at most once, so copies stay O(1). A router that flows into something the resolver cannot follow
 * (a helper fn, a closure, a macro, a fn whose return is not a plain chain), a layer under `if` / `match` / `#[cfg]`, and
 * an optional or presence-only check all read "maybe", never "none" and never a certain guard. The pack never throws:
 * `mapRust` falls back to listing the Rust files as coverage.
 */
import { first } from "../../limits.ts";
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method, Tri } from "../../summary-v1.ts";
import { LIMITS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { lineAt, literalAt, splitArgs } from "../../source.ts";
import { prepareRust, rsClose, rsOpen, rsArgs, rsEnclosing } from "./source.ts";
import type { RsSource } from "./source.ts";
import { readCargo, rsDepTags, rsLayout, rsAppFacts, RS_RATE_CRATES } from "./manifest.ts";
import { rsHandlerFacts, classifyGuardBody, RS_RATE } from "./facts.ts";
import type { WrapFact, WrapKind } from "./facts.ts";

export interface RsMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  depTags: string[];
}

interface Span { start: number; end: number }
interface Attr { start: number; end: number; name: string; open: number }
interface FnDecl { rf: RsFile; name: string; at: number; params: Span; body: Span | null; attrs: Attr[] }
interface RsFile { path: string; src: RsSource; byBody?: FnDecl[]; uses: string[]; axum: boolean; actix: boolean; fns: FnDecl[] }
type Fw = "axum" | "app" | "scope" | "resource" | "cfg";
type Base = { kind: "new"; pathArg: Span | null } | { kind: "var"; name: string } | { kind: "call"; name: string; qual: string } | { kind: "none" };
interface Op { name: string; dot: number; open: number; args: Span[] }
interface Chain { id: number; rf: RsFile; fw: Fw; start: number; end: number; base: Base; ops: Op[]; fn: FnDecl | null; bind: string | null }
interface HRef { rf: RsFile; code: Span; params: Span | null; extra: WrapFact[] }
interface Entry { method: Method | null; any?: boolean; cov?: CoverageReason; covMethod?: string; path: string | null; file: string; line: number; h: HRef | null; wraps: WrapFact[] }

const MAX_EXPANDED = LIMITS.maxRoutes * 2;
const MAX_STEPS = 50_000;
/** entries copied while expanding (base copies included): past it, expansion stops and the sweep lists the sites. */
const MAX_WORK = 200_000;
const MAX_DEPTH = 64;
const MAYBE: WrapFact = { kind: "maybe", rate: false };
/** ServiceBuilder ops that add no sign-in decision (tower / tower-http ServiceBuilderExt). Any other op reads "maybe". */
const SB_CLEAR = new Set(["timeout", "concurrency_limit", "load_shed", "buffer", "rate_limit", "trace_for_http", "compression", "decompression",
  "catch_panic", "sensitive_headers", "sensitive_request_headers", "sensitive_response_headers", "set_x_request_id", "propagate_x_request_id",
  "request_body_limit", "into_inner", "check_clone", "check_service", "check_service_clone", "map_err", "map_response", "map_result"]);
/** callees a router may be handed to without losing what wraps it. */
const PASS_FNS = new Set(["serve", "run", "Ok", "Some", "spawn", "block_on"]);
const PASS_QUAL_NEW = /(?:^|::)(?:HttpServer|Server|Box|Arc|Rc)$/;
const FW_METHODS = new Set(["route", "nest", "merge", "layer", "route_layer", "nest_service", "route_service", "fallback", "fallback_service", "service",
  "configure", "wrap", "wrap_fn", "serve", "with_state", "into_make_service", "into_make_service_with_connect_info", "to", "app_data", "default_service"]);
/** std / common macros: never a route wrapper. */
const STD_MACROS = new Set(["vec", "format", "println", "print", "eprintln", "write", "writeln", "json", "matches", "assert", "assert_eq", "assert_ne",
  "debug_assert", "panic", "todo", "unimplemented", "unreachable", "concat", "include_str", "include_bytes", "env", "option_env", "info", "warn", "error",
  "debug", "trace", "tracing", "anyhow", "bail", "ensure", "format_args", "dbg", "cfg", "html", "sqlx", "query", "query_as", "query_scalar", "select",
  "join", "try_join", "pin", "lazy_static", "thread_local", "macro_rules", "stringify"]);
const addWrap = (list: WrapFact[], w: WrapFact) => { if (!list.some((x) => x.kind === w.kind && x.rate === w.rate)) list.push(w); };
const METHOD_FNS: Record<string, Method> = { get: "GET", post: "POST", put: "PUT", patch: "PATCH", delete: "DELETE" };
const UNSUPPORTED = new Set(["head", "options", "trace", "connect"]);
const AXUM_OP = /\.\s*(?:route|nest|merge|layer|route_layer|nest_service|route_service)\s*\(/g;
const ACTIX_OP = /\.\s*(?:service|route|configure|wrap|wrap_fn)\s*\(/g;
const IDENT_CH = /[A-Za-z0-9_]/;
const CLEAR_LAYERS = new Set(["TraceLayer", "CorsLayer", "Cors", "CompressionLayer", "Compress", "TimeoutLayer", "Logger", "NormalizePath",
  "DefaultHeaders", "RequestIdLayer", "SetRequestIdLayer", "PropagateRequestIdLayer", "CatchPanicLayer", "RequestBodyLimitLayer",
  "DefaultBodyLimit", "HandleErrorLayer", "SetResponseHeaderLayer", "SetSensitiveHeadersLayer", "SetSensitiveRequestHeadersLayer",
  "AddExtensionLayer", "CookieManagerLayer", "SessionManagerLayer", "SessionMiddleware", "IdentityMiddleware", "ErrorHandlers",
  "GovernorLayer", "Governor", "RateLimitLayer", "Extension", "PayloadConfig", "JsonConfig"]);
const CLEAR_TYPES = new Set(["State", "Data", "Path", "Query", "Multipart", "MultipartForm", "HeaderMap", "HttpRequest", "Request", "Method", "Uri",
  "OriginalUri", "ConnectInfo", "Host", "MatchedPath", "RawQuery", "Body", "CookieJar", "PrivateCookieJar", "SignedCookieJar", "Html", "WebSocketUpgrade",
  "u8", "u16", "u32", "u64", "i32", "i64", "usize", "bool", "Version", "Extensions", "RawPathParams"]);
const ID_NAME = /User|Claims|Session|Identity|Principal|Auth|Account|Caller|Member|Admin/;

/** never throws into the mapper: on any failure the Rust files are listed as coverage (other packs are untouched). */
export function mapRust(files: RepoFile[]): RsMapResult {
  try { return mapRustUnsafe(files); } catch {
    const srcs = files.filter((f) => f.path.endsWith(".rs"));
    let detected = false;
    try { detected = (() => { const l = rsLayout(files, readCargo(files)); return l.axum || l.actix; })(); } catch { detected = srcs.length > 0; }
    return { detected, found: [], uncovered: detected ? srcs.slice(0, 500).map((f) => ({ file: f.path, line: 1, reason: "mount_unresolved" as const })) : [], app: null, depTags: [] };
  }
}

function mapRustUnsafe(files: RepoFile[]): RsMapResult {
  const crates = readCargo(files);
  const lay = rsLayout(files, crates);
  const depTags = rsDepTags(crates);
  const detected = lay.axum || lay.actix;
  if (!detected) return { detected, found: [], uncovered: [], app: null, depTags };
  const app = rsAppFacts(files, crates);
  // framework per crate (nearest Cargo.toml): a crate that names axum / actix-web gets that one; a crate naming neither
  // (a workspace root, a lib re-exporting the framework) gets the repo's. Never by spelling inside each file.
  const manis = files.filter((f) => /(^|\/)Cargo\.toml$/.test(f.path)).map((f) => {
    const c = readCargo([f]);
    return { dir: f.path.replace(/Cargo\.toml$/, ""), axum: c.has("axum"), actix: c.has("actix-web") };
  }).sort((a, b) => b.dir.length - a.dir.length);
  const fwOf = (p: string) => {
    const mf = manis.find((x) => p.startsWith(x.dir));
    return mf && (mf.axum || mf.actix) ? { axum: lay.axum && mf.axum, actix: lay.actix && mf.actix } : { axum: lay.axum, actix: lay.actix };
  };
  const all: RsFile[] = files.filter((f) => f.path.endsWith(".rs")).map((f) => {
    const src = prepareRust(f.text);
    return { path: f.path, src, uses: usesOf(src), ...fwOf(f.path), fns: [] };
  });
  // files a `#[cfg(test)] mod name;` declares are test code, not the app
  const testFiles = new Set<string>();
  for (const rf of all) for (const n of rf.src.testMods) {
    const dir = rf.path.includes("/") ? rf.path.slice(0, rf.path.lastIndexOf("/") + 1) : "";
    const stem = rf.path.slice(dir.length).replace(/\.rs$/, "");
    const base = /^(?:main|lib|mod)$/.test(stem) ? dir : `${dir}${stem}/`;
    testFiles.add(`${base}${n}.rs`); testFiles.add(`${base}${n}/mod.rs`);
  }
  const rsFiles = all.filter((rf) => !testFiles.has(rf.path));
  const rateLimitAnywhere = [...crates.keys()].some((n) => RS_RATE_CRATES.test(n)) || rsFiles.some((f) => RS_RATE.test(f.src.masked));

  // ---- one-time index: functions (+ attributes), request-model structs, extractor impls
  const byName = new Map<string, FnDecl[]>();
  const models = new Set<string>();
  const extractors = new Map<string, WrapKind>();
  for (const rf of rsFiles) indexFile(rf, byName, models, extractors);

  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  const seen = new Set<string>();
  const cover = (file: string, line: number, reason: CoverageReason, method?: string) => {
    seen.add(`${file}:${line}`);
    uncovered.push(method ? { file, line, reason, method } : { file, line, reason });
  };
  // a string, raw string or comment that runs to the end of the file: the lexer's place is unsure for the whole file
  for (const rf of rsFiles) if (rf.src.lost) cover(rf.path, 1, "unparsed_export");

  const resolveFn = (name: string, qual: string, from: RsFile): FnDecl | null => {
    const list = byName.get(name) ?? [];
    if (!list.length) return null;
    const q = qual.split("::").filter((s) => s && s !== "crate" && s !== "self" && s !== "super").pop();
    if (q) {
      // a qualified name binds only inside that module (file q.rs, q/mod.rs or a q/ folder); else unknown, never a same-name fn
      const hit = list.filter((d) => d.rf.path === `${q}.rs` || d.rf.path.endsWith(`/${q}.rs`) || d.rf.path.includes(`/${q}/`) || d.rf.path.startsWith(`${q}/`));
      return hit.length === 1 ? hit[0] : null;
    }
    const same = list.filter((d) => d.rf === from);
    if (same.length === 1) return same[0];
    if (list.length === 1) return list[0];
    return null;
  };

  // ---- chains
  const chains: Chain[] = [];
  const chainAt = new Map<string, Chain>();
  const routeSites = new Set<string>();
  for (const rf of rsFiles) findChains(rf, chains, chainAt, cover);
  for (const ch of chains) {
    for (const op of ch.ops) {
      const routeOp = op.name === "route" || (ch.fw === "resource" && METHOD_FNS[op.name] !== undefined);
      if (routeOp && op.args.length) routeSites.add(`${ch.rf.path}:${lineAt(ch.rf.src, firstNonWs(ch.rf.src.masked, op.args[0].start))}`);
    }
  }

  const fnScope = (rf: RsFile, pos: number): FnDecl | null => {
    const fs = rf.byBody ??= rf.fns.filter((d) => d.body).sort((a, b) => a.body!.start - b.body!.start);
    let lo = 0, hi = fs.length - 1, i = -1;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (fs[mid].body!.start < pos) { i = mid; lo = mid + 1; } else hi = mid - 1; }
    for (let n = 0; i >= 0 && n < 256; i--, n++) if (pos < fs[i].body!.end) return fs[i];
    return null;
  };
  const byFn = new Map<FnDecl, Chain[]>();
  const byVar = new Map<string, Chain[]>();
  const varKey = (rf: RsFile, d: FnDecl | null, name: string) => `${rf.path}\0${d ? d.at : -1}\0${name}`;
  for (const ch of chains) {
    ch.fn = fnScope(ch.rf, ch.start); ch.bind = bindingOf(ch.rf.src.masked, ch.start);
    if (ch.fn) { const l = byFn.get(ch.fn) ?? []; l.push(ch); byFn.set(ch.fn, l); }
    if (ch.bind) { const k = varKey(ch.rf, ch.fn, ch.bind); const l = byVar.get(k) ?? []; l.push(ch); byVar.set(k, l); }
  }
  for (const l of byVar.values()) l.sort((a, b) => a.start - b.start);

  const varRef = (rf: RsFile, name: string, pos: number): Chain | null => {
    const l = byVar.get(varKey(rf, fnScope(rf, pos), name));
    if (!l) return null;
    let lo = 0, hi = l.length - 1, best: Chain | null = null;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (l[mid].start < pos) { best = l[mid]; lo = mid + 1; } else hi = mid - 1; }
    return best;
  };
  const returnedMemo = new Map<FnDecl, Chain | null>();
  const returned = (d: FnDecl): Chain | null => {
    if (returnedMemo.has(d)) return returnedMemo.get(d)!;
    returnedMemo.set(d, null);
    let out: Chain | null = null;
    if (d.body) {
      const m = d.rf.src.masked;
      for (const c of byFn.get(d) ?? []) {
        if (c.bind) continue;
        const after = firstNonWs(m, c.end);
        if (after === d.body.end - 1 || /\breturn\s*$/.test(m.slice(Math.max(d.body.start, c.start - 20), c.start))) out = c;
      }
      if (!out) {
        const tail = /([a-z_]\w{0,60})\s*$/.exec(m.slice(Math.max(d.body.start + 1, d.body.end - 200), d.body.end - 1));
        if (tail) out = varRef(d.rf, tail[1], d.body.end - 1);
      }
    }
    returnedMemo.set(d, out);
    return out;
  };
  /** an actix ServiceConfig function: every `cfg.op(…)` chain on its `&mut ServiceConfig` parameter, as one node. */
  const cfgMemo = new Map<FnDecl, Chain | null>();
  const cfgNode = (d: FnDecl): Chain | null => {
    if (cfgMemo.has(d)) return cfgMemo.get(d)!;
    const m = /\b([a-z_]\w{0,60})\s*:\s*&\s*mut\s+(?:[\w]{1,40}\s*::\s*){0,3}ServiceConfig\b/.exec(d.rf.src.masked.slice(d.params.start, d.params.end));
    let out: Chain | null = null;
    if (m) {
      const mine = (byFn.get(d) ?? []).filter((c) => c.base.kind === "var" && c.base.name === m[1]);
      const ops = mine.flatMap((c) => c.ops);
      out = { id: -1 - cfgMemo.size, rf: d.rf, fw: "cfg", start: d.at, end: d.at, base: { kind: "none" }, ops, fn: d, bind: null };
      for (const c of mine) consumed.add(c);
    }
    cfgMemo.set(d, out);
    return out;
  };
  const consumed = new Set<Chain>();
  const baseOf = (c: Chain): Chain | null => {
    if (c.base.kind === "var") return varRef(c.rf, c.base.name, c.start);
    if (c.base.kind === "call") { const d = resolveFn(c.base.name, c.base.qual, c.rf); return d ? returned(d) : null; }
    return null;
  };
  /** what an argument expression names: a chain written there, a variable, or a function returning a router. */
  const exprRef = (rf: RsFile, sp: Span): { chain: Chain | null; fn: FnDecl | null; ident: string | null } => {
    let pos = firstNonWs(rf.src.masked, sp.start);
    while (rf.src.masked[pos] === "&") pos = firstNonWs(rf.src.masked, pos + 1);
    const direct = chainAt.get(`${rf.path}:${pos}`);
    if (direct) return { chain: direct, fn: null, ident: null };
    const m = /^((?:[A-Za-z_]\w{0,60}\s*::\s*){0,8})([A-Za-z_]\w{0,99})\s*(\()?/.exec(rf.src.masked.slice(pos, Math.min(sp.end, pos + 600)));
    if (!m) return { chain: null, fn: null, ident: null };
    if (m[3]) { const d = resolveFn(m[2], m[1].replace(/\s+/g, ""), rf); return { chain: d ? returned(d) : null, fn: d, ident: m[2] }; }
    if (!m[1]) { const v = varRef(rf, m[2], pos); return { chain: v, fn: v ? null : resolveFn(m[2], "", rf), ident: m[2] }; }
    const d = resolveFn(m[2], m[1].replace(/\s+/g, ""), rf);
    return { chain: null, fn: d, ident: m[2] };
  };

  // pre-pass: which nodes something else consumes (the rest are roots)
  const registered = new Set<FnDecl>();
  for (const c of chains) {
    const b = baseOf(c);
    if (b && b !== c) consumed.add(b);
    for (const op of c.ops) {
      if (c.fw === "axum" && (op.name === "nest" || op.name === "merge")) {
        const r = exprRef(c.rf, op.args[op.name === "nest" ? 1 : 0] ?? { start: op.open + 1, end: op.open + 1 });
        if (r.chain && r.chain !== c) consumed.add(r.chain);
      } else if (c.fw !== "axum" && op.name === "service" && op.args[0]) {
        for (const it of tupleItems(c.rf, op.args[0])) {
          const r = exprRef(c.rf, it);
          if (r.chain && r.chain !== c) consumed.add(r.chain);
        }
      } else if (c.fw !== "axum" && op.name === "configure" && op.args[0]) {
        const r = exprRef(c.rf, op.args[0]);
        if (r.fn) cfgNode(r.fn);
      }
    }
  }
  for (const list of byName.values()) for (const d of list) if (d.body) cfgNode(d); // ServiceConfig fns: their cfg.* chains are consumed

  // ---- classification memo (per span) and the false-"none" taint
  const layerMemo = new Map<string, WrapFact>();
  const guardMemo = new Map<FnDecl, WrapKind>();
  const bodyKind = (d: FnDecl): WrapKind => {
    let k = guardMemo.get(d);
    if (k === undefined) { k = classifyGuardBody(d.rf.src.masked.slice(d.body!.start, d.body!.end), d.rf.src.code.slice(d.body!.start, d.body!.end)); guardMemo.set(d, k); }
    return k;
  };
  const layered = (c: Chain): boolean => c.ops.some((op) => ((op.name === "layer" || op.name === "route_layer" || op.name === "wrap") && op.args[0] && classifyLayer(c.rf, op.args[0]).kind !== "clear") || op.name === "wrap_fn");
  /** a position that is DIRECTLY an argument of a call the resolver cannot follow (a user fn, a closure, a macro, a method
   *  other than the framework's own router ops); `serve`, `run`, `HttpServer::new`, `Ok`, `Some`, `Box::new` pass through. */
  const opaqueArg = (rf: RsFile, pos: number): boolean => {
    const m = rf.src.masked;
    let k = pos - 1;
    while (k >= 0 && /\s/.test(m[k])) k--;
    if (m[k] === "t" && /\bmut$/.test(m.slice(Math.max(0, k - 3), k + 1))) { k -= 3; while (k >= 0 && /\s/.test(m[k])) k--; }
    while (k >= 0 && (m[k] === "&" || /\s/.test(m[k]))) k--;
    if (m[k] !== "(" && m[k] !== "[" && m[k] !== ",") return false;
    const enc = rsEnclosing(rf.src, pos, 64);
    if (enc < 0 || (m[enc] !== "(" && m[enc] !== "[")) return false;
    // the callee, read backwards by hand (an end-anchored regex would backtrack at every start position)
    let j = enc - 1;
    while (j >= 0 && /\s/.test(m[j])) j--;
    const isMacro = m[j] === "!";
    if (isMacro) { j--; while (j >= 0 && /\s/.test(m[j])) j--; }
    const segs: string[] = [];
    for (let n = 0; n < 9; n++) {
      const e = j + 1;
      while (j >= 0 && IDENT_CH.test(m[j])) j--;
      if (j + 1 === e || /^\d/.test(m[j + 1])) break;
      segs.unshift(m.slice(j + 1, e));
      let q = j;
      while (q >= 0 && /\s/.test(m[q])) q--;
      if (m[q] === ":" && m[q - 1] === ":") { j = q - 2; while (j >= 0 && /\s/.test(m[j])) j--; continue; }
      j = q;
      break;
    }
    if (!segs.length) return isMacro;
    const name = segs[segs.length - 1];
    if (isMacro) return !STD_MACROS.has(name);
    if (m[enc] === "[") return false;
    if (m[j] === ".") return !FW_METHODS.has(name);
    if (PASS_FNS.has(name)) return false;
    if (name === "new" && segs.length > 1 && PASS_QUAL_NEW.test(segs.slice(0, -1).join("::"))) return false;
    return true;
  };
  const escName = new Set<string>(); // fns whose call result is handed directly to an opaque call
  const escVar = new Set<string>();  // variables handed directly to an opaque call (key: file, fn, name)
  for (const rf of rsFiles) {
    const m = rf.src.masked;
    for (const x of m.matchAll(/\b([a-z_]\w{0,60})\s*\(/g)) {
      let s0 = x.index!;
      while (s0 > 1 && m[s0 - 1] === ":" && m[s0 - 2] === ":") { s0 -= 2; while (s0 > 0 && /[A-Za-z0-9_]/.test(m[s0 - 1])) s0--; }
      if (m[s0 - 1] !== "." && opaqueArg(rf, s0)) escName.add(x[1]);
    }
    for (const x of m.matchAll(/[(,[]\s*(?:&\s*)?(?:mut\s+)?([a-z_]\w{0,60})\s*(?=[,)\]])/g)) {
      const at = x.index! + x[0].length - x[1].length - (x[0].length - x[0].trimEnd().length);
      if (opaqueArg(rf, at)) escVar.add(varKey(rf, fnScope(rf, at), x[1]));
    }
  }
  const taint = new Set<Chain>();
  for (const c of chains) {
    if (consumed.has(c)) continue;
    if (opaqueArg(c.rf, c.start)) taint.add(c);
    else if (c.bind && escVar.has(varKey(c.rf, c.fn, c.bind))) taint.add(c);
    else if (c.fn && escName.has(c.fn.name) && returned(c.fn) === c) taint.add(c);
  }
  // a layered chain that reaches a fn whose returned router cannot be read: every root inside that fn may sit under it
  for (const c of chains) {
    const refs: FnDecl[] = [];
    if (c.base.kind === "call") { const d = resolveFn(c.base.name, c.base.qual, c.rf); if (d) refs.push(d); }
    for (const op of c.ops) {
      const arg = op.name === "nest" ? op.args[1] : op.name === "merge" || op.name === "service" ? op.args[0] : undefined;
      if (arg) { const r = exprRef(c.rf, arg); if (r.fn && !r.chain) refs.push(r.fn); }
    }
    const lost = refs.filter((d) => d.body && !returned(d) && !cfgNode(d));
    if (!lost.length || !layered(c)) continue;
    for (const d of lost) for (const x of byFn.get(d) ?? []) if (!consumed.has(x)) taint.add(x);
  }

  // ---- expansion
  let steps = 0, work = 0, aborted = false;
  const sliceMemo = new Map<string, { code: string; masked: string }>();
  const memo = new Map<Chain, Entry[]>();
  const condMemo = new Map<Chain, boolean>();
  /** a chain under `#[cfg(..)]`, or inside an `if` / `else` / `match` block of its fn: its layers may be off. */
  const conditional = (c: Chain): boolean => {
    let v = condMemo.get(c);
    if (v !== undefined) return v;
    const src = c.rf.src, m = src.masked;
    let s0 = c.start - 1;
    while (s0 >= 0 && c.start - s0 < 400 && m[s0] !== ";" && m[s0] !== "{" && m[s0] !== "}") s0--;
    v = /^\s*#\s*\[\s*cfg(?:_attr)?\s*\(/.test(m.slice(s0 + 1, c.start));
    let enc = rsEnclosing(src, c.start, 64);
    for (let n = 0; !v && enc >= 0 && n < 32 && m[enc] !== "{"; n++) enc = rsEnclosing(src, enc, 64);
    if (!v && enc >= 0 && m[enc] === "{" && (!c.fn || !c.fn.body || enc > c.fn.body.start)) {
      v = /\b(?:if|else|match)\b[^;{}]{0,300}$|=>\s*$/.test(m.slice(Math.max(0, enc - 300), enc));
    }
    condMemo.set(c, v);
    return v;
  };
  const fnHref = (d: FnDecl): HRef => ({ rf: d.rf, code: { start: d.at, end: d.body ? d.body.end : d.params.end + 1 }, params: d.params, extra: guardAttrs(d) });
  const handlerRef = (rf: RsFile, sp: Span | undefined): HRef | null => {
    if (!sp) return null;
    const start = firstNonWs(rf.src.masked, sp.start);
    const t = rf.src.masked.slice(start, sp.end);
    const cl = /^(?:async\s+)?(?:move\s+)?\|/.exec(t);
    if (cl) {
      const p1 = start + cl[0].length;
      const p2 = rf.src.masked.indexOf("|", p1);
      return { rf, code: { start, end: sp.end }, params: p2 > 0 && p2 < sp.end ? { start: p1, end: p2 } : null, extra: [] };
    }
    const m = /^((?:[A-Za-z_]\w{0,60}\s*::\s*){0,8})([A-Za-z_]\w{0,99})\s*(?:::\s*<[^<>]{0,100}>\s*)?$/.exec(t.trimEnd());
    if (!m) return null;
    const d = resolveFn(m[2], m[1].replace(/\s+/g, ""), rf);
    return d && d.body ? fnHref(d) : null;
  };
  /** copies are charged to the work budget BEFORE they are made (wrap lists hold each kind once, so a copy is O(1)). */
  const clone = (es: Entry[], prefix: string | null | undefined): Entry[] => {
    work += es.length;
    if (work > MAX_WORK) { aborted = true; return []; }
    return es.map((e) => ({ ...e, wraps: [...e.wraps], path: prefix === undefined ? e.path : prefix === null || e.path === null ? null : joinPath(prefix, e.path) }));
  };

  const expand = (c: Chain, stack: Set<Chain>): Entry[] => {
    const hit = memo.get(c);
    if (hit) return hit;
    if (aborted || stack.has(c) || stack.size >= MAX_DEPTH || ++steps > MAX_STEPS) return [];
    // a long `let aN = aN-1.layer(..)` run: expand its bases deepest-first (iteratively), so the recursion stays shallow
    if (stack.size === 0 || stack.size % 16 === 0) {
      const bases: Chain[] = [];
      const on = new Set<Chain>([c]);
      for (let b = baseOf(c); b && !memo.has(b) && !on.has(b) && !stack.has(b) && bases.length < MAX_STEPS; b = baseOf(b)) { bases.push(b); on.add(b); }
      for (let i = bases.length - 1; i >= 0 && !aborted; i--) expand(bases[i], stack);
    }
    stack.add(c);
    const rf = c.rf, src = rf.src;
    let out: Entry[] = [];
    const b = baseOf(c);
    if (b && b !== c) out = clone(expand(b, stack), undefined);
    const nodeWraps: WrapFact[] = [];
    const cond = conditional(c);
    const condW = (w: WrapFact): WrapFact => (cond && w.kind !== "clear" ? { kind: "maybe", rate: w.rate } : w);
    const lineOf = (sp: Span) => lineAt(src, firstNonWs(src.masked, sp.start));
    const site = (sp: Span) => ({ file: rf.path, line: lineOf(sp) });
    const add = (es: Entry[], _at: { file: string; line: number }) => { work += es.length; if (work > MAX_WORK) aborted = true; else out.push(...es); };
    const sub = (sp: Span | undefined, prefix: string | null | undefined, opSp: Span) => {
      const r = sp ? exprRef(rf, sp) : { chain: null, fn: null, ident: null };
      if (!r.chain) { cover(rf.path, lineOf(opSp), "mount_unresolved"); return; }
      add(clone(expand(r.chain, stack), prefix), site(opSp));
    };
    for (const op of c.ops) {
      const a = op.args;
      const opSp = { start: op.dot, end: op.open };
      if (c.fw === "axum") {
        if (op.name === "route" && a.length >= 2) add(methodRouter(rf, a[1], literalPath(src, a[0]), lineOf(a[0]), handlerRef), site(a[0]));
        else if (op.name === "nest" && a.length >= 2) sub(a[1], literalPath(src, a[0]), opSp);
        else if (op.name === "merge") sub(a[0], undefined, opSp);
        else if (op.name === "fallback" || op.name === "fallback_service") cover(rf.path, lineOf(opSp), "any_method");
        else if (op.name === "nest_service" || op.name === "route_service") cover(rf.path, lineOf(opSp), /\b(?:ServeDir|ServeFile)\b/.test(src.masked.slice(op.open, op.open + 400)) ? "framework_owned" : "mount_unresolved");
        else if ((op.name === "layer" || op.name === "route_layer") && a[0]) { const w = condW(classifyLayer(rf, a[0])); for (const e of out) addWrap(e.wraps, w); }
      } else {
        if (op.name === "service" && a[0]) {
          for (const it of tupleItems(rf, a[0])) {
            const t = src.masked.slice(it.start, it.end);
            if (/\bFiles\s*::\s*new\b/.test(t)) { cover(rf.path, lineOf(it), "framework_owned"); continue; }
            const r = exprRef(rf, it);
            if (r.chain) add(clone(expand(r.chain, stack), undefined), site(it));
            else if (r.fn && routeAttrs(r.fn).length) add(attrEntries(r.fn), site(it));
            else cover(rf.path, lineOf(it), "mount_unresolved");
          }
        } else if (op.name === "route" && a.length >= 2) add(actixRoute(rf, a[1], literalPath(src, a[0]), lineOf(a[0]), handlerRef), site(a[0]));
        else if (op.name === "route" && a.length === 1) add(actixRoute(rf, a[0], "", lineOf(a[0]), handlerRef), site(a[0]));
        // `web::resource("/x").to(h)` answers every method, POST included: checked as a POST route
        else if (op.name === "to" && c.fw === "resource" && a[0]) add([{ method: "POST", any: true, path: "", file: rf.path, line: lineOf(a[0]), h: handlerRef(rf, a[0]), wraps: [] }], site(a[0]));
        else if (op.name === "to" && c.fw === "resource") cover(rf.path, lineOf(opSp), "any_method");
        else if (METHOD_FNS[op.name] && c.fw === "resource" && a[0]) add([{ method: METHOD_FNS[op.name], path: "", file: rf.path, line: lineOf(a[0]), h: handlerRef(rf, a[0]), wraps: [] }], site(a[0]));
        else if (op.name === "configure" && a[0]) {
          const r = exprRef(rf, a[0]);
          const n = r.fn ? cfgNode(r.fn) : null;
          if (n) add(clone(expand(n, stack), undefined), site(a[0])); else cover(rf.path, lineOf(opSp), "mount_unresolved");
        } else if ((op.name === "wrap" || op.name === "wrap_fn") && a[0]) nodeWraps.push(condW(op.name === "wrap_fn" ? closureWrap(rf, a[0]) : classifyLayer(rf, a[0])));
      }
    }
    if (aborted) { stack.delete(c); return []; } // a half-expanded node could miss a later layer: never emit it
    if (c.fw !== "axum") {
      for (const e of out) for (const w of nodeWraps) addWrap(e.wraps, w); // actix: wrap covers every service of the node, whatever the order
      if ((c.fw === "scope" || c.fw === "resource") && c.base.kind === "new") {
        const p = c.base.pathArg ? literalPath(src, c.base.pathArg) : null;
        out = clone(out, p);
      }
    }
    stack.delete(c);
    memo.set(c, out);
    return out;
  };

  /** axum method router: get(h).post(h2).layer(x) — a layer covers the methods before it. */
  function methodRouter(rf: RsFile, sp: Span, path: string | null, line: number, href: typeof handlerRef): Entry[] {
    const calls = callSeq(rf, sp);
    if (!calls) return [{ method: null, cov: "unparsed_export", path, file: rf.path, line, h: null, wraps: [] }];
    const out: Entry[] = [];
    for (const k of calls) {
      const n = k.name;
      if (METHOD_FNS[n]) out.push({ method: METHOD_FNS[n], path, file: rf.path, line, h: href(rf, k.args[0]), wraps: [] });
      else if (UNSUPPORTED.has(n)) out.push({ method: null, cov: "unsupported_method", covMethod: n.toUpperCase(), path, file: rf.path, line, h: null, wraps: [] });
      // axum `any(handler)` answers every method, POST included: checked as a POST route (not dropped)
      else if (n === "any") out.push({ method: "POST", any: true, path, file: rf.path, line, h: href(rf, k.args[0]), wraps: [] });
      else if (n === "on" || n === "method") out.push({ method: null, cov: "dynamic_method", path, file: rf.path, line, h: null, wraps: [] });
      else if (/_service$/.test(n)) out.push({ method: null, cov: /\b(?:ServeDir|ServeFile)\b/.test(rf.src.masked.slice(sp.start, sp.end)) ? "framework_owned" : "unparsed_export", path, file: rf.path, line, h: null, wraps: [] });
      else if ((n === "layer" || n === "route_layer") && k.args[0]) { const w = classifyLayer(rf, k.args[0]); for (const e of out) addWrap(e.wraps, w); }
      else if (n === "with_state" || n === "fallback" || n === "into") continue;
      else if (!out.length) return [{ method: null, cov: "unparsed_export", path, file: rf.path, line, h: null, wraps: [] }];
    }
    return out.length ? out : [{ method: null, cov: "unparsed_export", path, file: rf.path, line, h: null, wraps: [] }];
  }

  /** actix route: web::get().to(h), web::route().guard(guard::Post()).to(h), web::method(..).to(h). */
  function actixRoute(rf: RsFile, sp: Span, path: string | null, line: number, href: typeof handlerRef): Entry[] {
    const calls = callSeq(rf, sp);
    const base = { path, file: rf.path, line, wraps: [] as WrapFact[] };
    if (!calls || !calls.length) return [{ ...base, method: null, cov: "unparsed_export", h: null }];
    let method: Method | null = null, cov: CoverageReason | undefined, covMethod: string | undefined, h: HRef | null = null, sawTo = false;
    const first = calls[0].name;
    if (METHOD_FNS[first]) method = METHOD_FNS[first];
    else if (UNSUPPORTED.has(first)) { cov = "unsupported_method"; covMethod = first.toUpperCase(); }
    else if (first === "method") cov = "dynamic_method";
    else if (first !== "route" && first !== "new") cov = "unparsed_export";
    for (const k of calls.slice(1)) {
      if (k.name === "to" || k.name === "to_async") { sawTo = true; h = href(rf, k.args[0]); }
      else if (k.name === "guard" && k.args[0] && first === "route" && !method) {
        const g = /\bguard\s*::\s*(Get|Post|Put|Patch|Delete|Head|Options|Trace|Connect)\s*\(\s*\)/.exec(rf.src.masked.slice(k.args[0].start, k.args[0].end));
        if (g && METHOD_FNS[g[1].toLowerCase()]) method = METHOD_FNS[g[1].toLowerCase()];
        else if (g) { cov = "unsupported_method"; covMethod = g[1].toUpperCase(); }
      } else if (k.name === "method" && first === "route") cov = "dynamic_method";
    }
    // `web::route().to(h)` with no method guard answers every method, POST included: checked as a POST route
    if (!cov && !method && sawTo) return [{ ...base, method: "POST", any: true, h }];
    if (!cov && !method) cov = "unparsed_export";
    if (cov) return [{ ...base, method: null, cov, covMethod, h: null }];
    return [{ ...base, method, h }];
  }

  /** an actix macro handler: one entry per route attribute (#[get("/x")], #[route("/x", method = "GET", …)]). */
  function attrEntries(d: FnDecl): Entry[] {
    registered.add(d);
    const out: Entry[] = [];
    const src = d.rf.src;
    const extra = guardAttrs(d);
    for (const a of routeAttrs(d)) {
      const line = lineAt(src, a.start);
      const args = a.open >= 0 ? rsArgs(src, a.open) : null;
      const path = args && args[0] ? literalPath(src, args[0]) : null;
      const wraps: WrapFact[] = [];
      for (const w of src.code.slice(a.start, a.end).matchAll(/\bwrap\s*=\s*"([^"\n]{0,200})"/g)) wraps.push(classifyLayerText(w[1], w[1], d.rf));
      const href = d.body ? { rf: d.rf, code: { start: d.at, end: d.body.end }, params: d.params, extra } : null;
      const methods: string[] = a.name === "route"
        ? [...src.code.slice(a.start, a.end).matchAll(/\bmethod\s*=\s*"([A-Za-z]{1,10})"/g)].map((m) => m[1].toLowerCase())
        : [a.name];
      if (!methods.length) out.push({ method: null, cov: "any_method", path, file: d.rf.path, line, h: null, wraps });
      for (const m of methods) {
        if (METHOD_FNS[m]) out.push({ method: METHOD_FNS[m], path, file: d.rf.path, line, h: href, wraps: [...wraps] });
        else out.push({ method: null, cov: "unsupported_method", covMethod: m.toUpperCase(), path, file: d.rf.path, line, h: null, wraps });
      }
    }
    return out;
  }

  function classifyLayer(rf: RsFile, sp: Span, depth = 0): WrapFact {
    const key = `${rf.path}:${sp.start}:${sp.end}`;
    const hit = layerMemo.get(key);
    if (hit) return hit;
    // only the head is searched for a builder, and a long argument is "maybe" unread: nested `.layer(from_fn(a.layer(…)))`
    // arguments would otherwise be scanned once per level (quadratic). Real layer expressions are short.
    const headT = rf.src.masked.slice(sp.start, Math.min(sp.end, sp.start + 400));
    const sb = /\bServiceBuilder\s*::\s*new\s*\(\s*\)/.exec(headT);
    const long = sp.end - sp.start > 4000;
    const t = long ? headT : rf.src.masked.slice(sp.start, sp.end);
    let out: WrapFact;
    if (sb || /\bServiceBuilder\b/.test(headT)) {
      // only the builder's own top-level ops: `.layer(x)` = x (depth-capped); a known-benign op = clear; anything else = maybe
      const rate = RS_RATE.test(headT);
      if (!sb || depth >= 4) out = { kind: "maybe", rate };
      else {
        const parts: WrapFact[] = [];
        for (const op of parseOps(rf.src, sp.start + sb.index + sb[0].length).ops) {
          if (op.open >= sp.end) break;
          if (op.name === "layer" && op.args[0]) parts.push(classifyLayer(rf, op.args[0], depth + 1));
          else if (SB_CLEAR.has(op.name)) parts.push({ kind: "clear", rate: op.name === "rate_limit" });
          else parts.push({ kind: "maybe", rate: false });
        }
        out = combine(parts, rate);
      }
    } else if (long) out = { kind: "maybe", rate: RS_RATE.test(headT) };
    else out = classifyLayerText(t, rf.src.code.slice(sp.start, sp.end), rf);
    layerMemo.set(key, out);
    return out;
  }
  function classifyLayerText(t: string, code: string, rf: RsFile): WrapFact {
    const rate = RS_RATE.test(t);
    if (/\bServiceBuilder\b/.test(t)) return { kind: "maybe", rate };
    // a layer that is on only sometimes (actix Condition, tower option_layer / Either): never a certain guard
    if (/\bCondition\s*::\s*(?:new|from_option)\b|\boption_layer\b|\bEither\s*::/.test(t)) return { kind: "maybe", rate };
    const ff = /\b(from_fn|from_fn_with_state|map_request|map_request_with_state|from_extractor|from_extractor_with_state)\s*(?:::\s*<\s*([A-Za-z_][\w:]{0,100})\s*(?:,[^<>]{0,100})?>\s*)?\(/.exec(t);
    if (ff) {
      if (ff[1].startsWith("from_extractor")) {
        const ty = (ff[2] ?? "").split("::").pop() ?? "";
        return { kind: extractors.get(ty) ?? "maybe", rate };
      }
      const open = ff.index + ff[0].length - 1;
      const args = splitArgs(t, open);
      const last = args && args.length ? t.slice(args[args.length - 1].start, args[args.length - 1].end).trim() : "";
      const m = /^((?:[A-Za-z_]\w{0,60}\s*::\s*){0,8})([A-Za-z_]\w{0,99})$/.exec(last);
      const d = m ? resolveFn(m[2], m[1].replace(/\s+/g, ""), rf) : null;
      if (!d || !d.body) return { kind: "maybe", rate };
      return { kind: bodyKind(d), rate };
    }
    if (/\b(?:ValidateRequestHeaderLayer|RequireAuthorizationLayer)\s*::\s*bearer\b/.test(t)) return { kind: "api_key", rate };
    if (/\b(?:ValidateRequestHeaderLayer|RequireAuthorizationLayer)\s*::\s*basic\b/.test(t)) return { kind: "session", rate };
    if (/\bAsyncRequireAuthorizationLayer\b|\bRequireAuthorizationLayer\s*::\s*custom\b|\blogin_required!\s*\(/.test(t)) return { kind: "session", rate };
    if (/\bpermission_required!\s*\(/.test(t)) return { kind: "admin", rate };
    const ha = /\bHttpAuthentication\s*::\s*(?:bearer|basic|with_fn)\s*\(\s*((?:[A-Za-z_]\w{0,60}\s*::\s*){0,8})([A-Za-z_]\w{0,99})/.exec(t);
    if (ha) {
      const d = resolveFn(ha[2], ha[1].replace(/\s+/g, ""), rf);
      // the validator decides: an unreadable or optional one is "maybe", never a certain session
      // the middleware itself rejects a request without credentials: never "clear", whatever the validator body says
      const k = d && d.body ? bodyKind(d) : "maybe";
      return { kind: k === "clear" ? "maybe" : k, rate };
    }
    const head = /\b([A-Z][A-Za-z0-9_]{0,60})\b/.exec(t);
    if (head && CLEAR_LAYERS.has(head[1])) {
      if (head[1] === "Extension" && /\b\w{0,40}(?:auth|Auth|user|User|session|Session|token|Token|claims|Claims)\w{0,40}\b/.test(t)) return { kind: "maybe", rate };
      return { kind: "clear", rate };
    }
    return { kind: "maybe", rate };
  }
  function closureWrap(rf: RsFile, sp: Span): WrapFact {
    if (sp.end - sp.start > 8000) return MAYBE;
    const t = rf.src.masked.slice(sp.start, sp.end);
    return { kind: classifyGuardBody(t, rf.src.code.slice(sp.start, sp.end)), rate: RS_RATE.test(t) };
  }

  /** actix-web-grants / guard attributes on a handler: #[protect("ROLE_ADMIN")], #[has_roles(..)], #[has_permissions(..)]. */
  function guardAttrs(d: FnDecl): WrapFact[] {
    const out: WrapFact[] = [];
    for (const a of d.attrs) {
      if (!/^(?:protect|has_roles|has_permissions|has_any_role|has_any_permission|authorize|requires_auth|login_required)$/.test(a.name)) continue;
      // admin only when EVERY role / permission it names is admin-like (`any("ROLE_ADMIN", "ROLE_USER")` lets users in)
      const t = d.rf.src.code.slice(a.start, a.end);
      const names = [...t.matchAll(/"([^"\n]{0,100})"|\b[A-Z]\w{0,60}\s*::\s*([A-Za-z_]\w{0,60})/g)].map((x) => x[1] ?? x[2]).filter((x) => x);
      const adminish = (x: string) => /admin|superuser|staff/i.test(x);
      out.push({ kind: (names.length ? names.every(adminish) : adminish(t.replace(/^#\s*\[\s*\w+/, ""))) ? "admin" : "session", rate: false });
    }
    return out;
  }

  // roots: nodes nothing consumes; then every unemitted route site and every unregistered macro handler is listed
  for (const c of chains) {
    if (consumed.has(c) || aborted) continue;
    const t = taint.has(c);
    for (const e of expand(c, new Set())) emit(t ? { ...e, wraps: [...e.wraps, MAYBE] } : e);
  }
  for (const list of byName.values()) for (const d of list) {
    if (registered.has(d)) continue;
    for (const a of routeAttrs(d)) cover(d.rf.path, lineAt(d.rf.src, a.start), "mount_unresolved");
  }
  for (const s of routeSites) if (!seen.has(s)) { const i = s.lastIndexOf(":"); cover(s.slice(0, i), Number(s.slice(i + 1)), "mount_unresolved"); }
  // accounting: every `.route(` written anywhere (a chain the parser missed, an unbalanced file) and every user macro that
  // carries a "/path" and a method router is a route or a coverage row
  for (const rf of rsFiles) {
    if (!rf.axum && !rf.actix) continue;
    const m = rf.src.masked;
    for (const x of m.matchAll(/\.\s*route\s*\(/g)) {
      const line = lineAt(rf.src, firstNonWs(m, x.index! + x[0].length));
      if (!seen.has(`${rf.path}:${line}`)) cover(rf.path, line, "mount_unresolved");
    }
    for (const x of m.matchAll(/\b([a-z_]\w{0,60})\s*!\s*([(\[{])/g)) {
      if (STD_MACROS.has(x[1])) continue;
      const open = x.index! + x[0].length - 1;
      const close = rsClose(rf.src, open);
      const end = close < 0 ? Math.min(m.length, open + 4000) : Math.min(close, open + 4000);
      const inner = rf.src.code.slice(open, end);
      if (!/"\/[^"\n]{0,200}"/.test(inner) || !/\b(?:get|post|put|patch|delete|route|resource|scope)\s*\(/.test(inner)) continue;
      const line = lineAt(rf.src, x.index!);
      let any = false;
      for (let l = line; l <= lineAt(rf.src, end) && !any; l++) any = seen.has(`${rf.path}:${l}`);
      if (!any) cover(rf.path, line, "unparsed_export");
    }
  }

  return { detected, found, uncovered, app, depTags };

  function sliceOf(h: HRef): { code: string; masked: string } {
    const k = `${h.rf.path}:${h.code.start}:${h.code.end}`;
    let v = sliceMemo.get(k);
    if (!v) { v = { code: h.rf.src.code.slice(h.code.start, h.code.end), masked: h.rf.src.masked.slice(h.code.start, h.code.end) }; sliceMemo.set(k, v); }
    return v;
  }
  function emit(e: Entry): void {
    if (e.cov) { cover(e.file, e.line, e.cov, e.covMethod); return; }
    if (e.path === null || e.method === null) { cover(e.file, e.line, "dynamic_path", e.method ?? undefined); return; }
    if (found.length >= MAX_EXPANDED) { cover(e.file, e.line, "mount_unresolved"); return; } // the cap: charged once per emitted route
    seen.add(`${e.file}:${e.line}`);
    const segments = e.path.split("/").filter((s) => s !== "");
    const shape = shapeOf(segments);
    const h = e.h;
    const sl = h ? sliceOf(h) : { code: "", masked: "" };
    const code = sl.code, masked = sl.masked;
    const p = h && h.params ? params(h.rf, h.params) : { wraps: [], ids: new Set<string>(), pathParam: false, body: "unknown" as Tri };
    const facts = rsHandlerFacts({
      method: e.method, shape, segments, code, masked, wraps: [...e.wraps, ...p.wraps, ...(h ? h.extra : [])], ids: p.ids,
      pathParam: p.pathParam, body: p.body, imports: h ? h.rf.uses : [], bodyKnown: !!h,
    }, { rateLimitAnywhere });
    found.push({ file: e.file, line: e.line, method: e.method, segments, code, masked, wrappers: "", imports: h ? h.rf.uses : [], bodyKnown: !!h, facts, lang: "rust", ...(e.any ? { anyMethod: true } : {}) });
  }

  /** handler arguments: extractor guards (only arguments count), identity names, path parameters and the body type. */
  function params(rf: RsFile, sp: Span): { wraps: WrapFact[]; ids: Set<string>; pathParam: boolean; body: Tri } {
    const wraps: WrapFact[] = [];
    const ids = new Set<string>();
    let pathParam = false;
    let body: Tri = "unknown";
    for (const p of splitTop(rf.src.masked, sp)) {
      const colon = topColon(p);
      if (colon < 0) continue;
      const pat = p.slice(0, colon);
      const ty = p.slice(colon + 1).replace(/^\s*&\s*(?:'\w{1,40}\s*)?(?:mut\s+)?/, "");
      const k = typeKind(ty, 0);
      if (k.path) pathParam = true;
      if (k.body === "yes" || (k.body === "no" && body !== "yes")) body = k.body;
      if (k.kind !== "clear") wraps.push({ kind: k.kind, rate: false });
      if (k.kind !== "clear" && k.id) for (const m of pat.matchAll(/\b([a-z_]\w{0,60})\b/g)) if (m[1] !== "mut" && m[1] !== "ref") ids.add(m[1]);
    }
    return { wraps, ids, pathParam, body };
  }
  function typeKind(ty: string, depth: number): { kind: WrapKind; id: boolean; path: boolean; body: Tri } {
    const m = /^\s*(?:[A-Za-z_]\w{0,60}\s*::\s*){0,8}([A-Za-z_]\w{0,60})\s*(<)?/.exec(ty);
    const none = { kind: "clear" as WrapKind, id: false, path: false, body: "unknown" as Tri };
    if (!m) return /^\s*\(/.test(ty) ? none : { ...none, kind: "maybe" };
    const head = m[1];
    const inner = m[2] ? ty.slice(m.index + m[0].length, ty.lastIndexOf(">")) : "";
    const innerHead = (/^\s*(?:[A-Za-z_]\w{0,60}\s*::\s*){0,8}([A-Za-z_]\w{0,60})/.exec(inner) ?? [])[1] ?? "";
    if (head === "Option" || head === "Result") {
      const k = depth < 4 ? typeKind(inner, depth + 1) : none;
      return { ...k, kind: k.kind === "clear" ? "clear" : "maybe" };
    }
    if (head === "Path") return { ...none, path: true };
    if (head === "Json" || head === "Form") {
      if (/^(?:Value|HashMap|BTreeMap|Map)$/.test(innerHead)) return { ...none, body: "no" };
      if (models.has(innerHead)) return { ...none, body: "yes" };
      if (/^(?:Valid|Validated)\w{0,20}$/.test(innerHead)) return { ...none, body: "yes" };
      return none;
    }
    if (/^(?:Valid|Validated|ValidatedJson|ValidatedForm|Garde)$/.test(head)) return { ...none, body: "yes" };
    if (head === "Bytes" || head === "String" || head === "Payload") return { ...none, body: "no" };
    if (head === "Extension" || head === "ReqData") return ID_NAME.test(innerHead) ? { ...none, kind: "maybe", id: true } : none;
    if (head === "TypedHeader" || head === "Header") return /\bAuthorization\b/.test(inner) ? { ...none, kind: "maybe" } : none;
    if (head === "Identity") return { ...none, kind: "session", id: true };
    if (head === "AuthSession") return { ...none, kind: "maybe", id: true };
    if (head === "Query" || CLEAR_TYPES.has(head)) return none;
    const ex = extractors.get(head);
    if (ex) return { ...none, kind: ex, id: ex !== "clear" };
    return { ...none, kind: "maybe", id: ID_NAME.test(head) };
  }
}

/* ------------------------------------------------------------------ index ------------------------------------------------------------------ */

function usesOf(src: RsSource): string[] {
  const out: string[] = [];
  for (const m of src.masked.matchAll(/^[ \t]*(?:pub(?:\([\w\s:]{0,40}\))?\s+)?use\s+([^;]{1,300});/gm)) out.push(m[1].replace(/\s+/g, ""));
  return first(out, 500);
}

function indexFile(rf: RsFile, byName: Map<string, FnDecl[]>, models: Set<string>, extractors: Map<string, WrapKind>): void {
  const m = rf.src.masked, code = rf.src.code;
  // attributes, then what each one is attached to (a fn, or a struct / enum for #[derive(Deserialize)])
  const attrs: Attr[] = [];
  for (const a of m.matchAll(/#\s*\[/g)) {
    const open = a.index! + a[0].length - 1;
    const close = rsClose(rf.src, open);
    if (close < 0) continue;
    const nm = /^\s*((?:[A-Za-z_]\w{0,60}\s*::\s*){0,6}[A-Za-z_]\w{0,60})\s*(\()?/.exec(m.slice(open + 1, Math.min(close, open + 400)));
    if (!nm) continue;
    const name = nm[1].replace(/\s+/g, "").split("::").pop()!;
    attrs.push({ start: a.index!, end: close, name, open: nm[2] ? open + 1 + nm[0].length - 1 : -1 });
  }
  const attrTarget = new Map<number, number | string>(); // attr start -> fn keyword index, or struct name
  for (let k = attrs.length - 1; k >= 0; k--) {
    const a = attrs[k];
    const pos = firstNonWs(m, a.end);
    if (m[pos] === "#") { const t = attrTarget.get(pos); if (t !== undefined) attrTarget.set(a.start, t); continue; }
    const head = m.slice(pos, pos + 300);
    const f = /^(?:pub(?:\s*\([^()]{0,40}\))?\s+)?(?:(?:async|unsafe|const|extern(?:\s+"x{0,10}")?)\s+){0,3}fn\b/.exec(head);
    if (f) { attrTarget.set(a.start, pos + f[0].length - 2); continue; }
    const s = /^(?:pub(?:\s*\([^()]{0,40}\))?\s+)?(?:struct|enum)\s+([A-Za-z_]\w{0,99})/.exec(head);
    if (s) attrTarget.set(a.start, s[1]);
  }
  const fnAttrs = new Map<number, Attr[]>();
  for (const a of attrs) {
    const t = attrTarget.get(a.start);
    if (typeof t === "number") { const l = fnAttrs.get(t) ?? []; l.push(a); fnAttrs.set(t, l); }
    else if (typeof t === "string" && a.name === "derive" && /\bDeserialize\b/.test(m.slice(a.start, a.end))) models.add(t);
  }
  for (const f of m.matchAll(/\bfn\s+([A-Za-z_]\w{0,99})/g)) {
    let k = firstNonWs(m, f.index! + f[0].length);
    if (m[k] === "<") {
      let d = 0;
      const stop = Math.min(m.length, k + 1000);
      for (; k < stop; k++) {
        if (m[k] === "-" && m[k + 1] === ">") { k++; continue; }
        if (m[k] === "<") d++;
        else if (m[k] === ">" && --d === 0) { k++; break; }
      }
      k = firstNonWs(m, k);
    }
    if (m[k] !== "(") continue;
    const pclose = rsClose(rf.src, k);
    if (pclose < 0) continue;
    let body: Span | null = null;
    let d = 0;
    for (let j = pclose; j < m.length && j < pclose + 2000; j++) {
      const c = m[j];
      if (c === "(" || c === "[") d++;
      else if (c === ")" || c === "]") d--;
      else if (d <= 0 && c === ";") break;
      else if (d <= 0 && c === "{") { const e = rsClose(rf.src, j); if (e > 0) body = { start: j, end: e }; break; }
    }
    const decl: FnDecl = { rf, name: f[1], at: f.index!, params: { start: k + 1, end: pclose - 1 }, body, attrs: fnAttrs.get(f.index!) ?? [] };
    rf.fns.push(decl);
    const l = byName.get(f[1]) ?? [];
    l.push(decl);
    byName.set(f[1], l);
  }
  // extractor impls: impl<S> FromRequestParts<S> for AuthUser { … } (axum), impl FromRequest for AuthUser { … } (actix)
  for (const im of m.matchAll(/\bimpl\b/g)) {
    let brace = -1;
    for (let j = im.index! + 4; j < m.length && j < im.index! + 600; j++) { if (m[j] === "{") { brace = j; break; } if (m[j] === ";") break; }
    if (brace < 0) continue;
    const header = m.slice(im.index!, brace);
    if (!/\bFromRequest(?:Parts)?\b/.test(header) || /\bOptionalFromRequest/.test(header)) continue;
    const ty = /\bfor\s+([A-Za-z_]\w{0,99})/.exec(header);
    if (!ty) continue;
    const end = rsClose(rf.src, brace);
    if (end < 0) continue;
    const kind = classifyGuardBody(m.slice(brace, end), code.slice(brace, end));
    const prev = extractors.get(ty[1]);
    if (!prev || prev === "clear" || (prev === "maybe" && kind !== "clear")) extractors.set(ty[1], kind);
  }
}

/** route attributes of a fn (actix-web macros). */
function routeAttrs(d: FnDecl): Attr[] {
  return d.rf.actix ? d.attrs.filter((a) => /^(?:get|post|put|patch|delete|head|options|trace|connect|route)$/.test(a.name) && a.open >= 0) : [];
}

/** every router chain in a file: constructor-based ones first, then chains on a variable or a call that a router op follows. */
function findChains(rf: RsFile, chains: Chain[], chainAt: Map<string, Chain>, cover: (f: string, l: number, r: CoverageReason) => void): void {
  const m = rf.src.masked;
  const dots = new Set<number>();
  const push = (fw: Fw, start: number, baseEnd: number, base: Base) => {
    if (chainAt.has(`${rf.path}:${start}`)) return;
    const { ops, end } = parseOps(rf.src, baseEnd);
    for (const o of ops) dots.add(o.dot);
    const c: Chain = { id: chains.length, rf, fw, start, end, base, ops, fn: null, bind: null };
    chains.push(c);
    chainAt.set(`${rf.path}:${start}`, c);
  };
  if (rf.axum) {
    for (const x of m.matchAll(/\bRouter\s*(?:::\s*<[^<>;{}]{0,200}(?:<[^<>;{}]{0,200}>[^<>;{}]{0,200})?>\s*)?::\s*new\s*\(\s*\)/g)) push("axum", x.index!, x.index! + x[0].length, { kind: "new", pathArg: null });
  }
  if (rf.actix) {
    for (const x of m.matchAll(/\bApp\s*::\s*new\s*\(\s*\)/g)) push("app", x.index!, x.index! + x[0].length, { kind: "new", pathArg: null });
    for (const x of m.matchAll(/\bweb\s*::\s*(scope|resource)\s*\(|\b(Scope|Resource)\s*::\s*new\s*\(/g)) {
      const open = x.index! + x[0].length - 1;
      const close = rsClose(rf.src, open);
      if (close < 0) continue;
      const fw: Fw = (x[1] ?? x[2]).toLowerCase() === "scope" ? "scope" : "resource";
      push(fw, x.index!, close, { kind: "new", pathArg: { start: open + 1, end: close - 1 } });
    }
  }
  const scan = (re: RegExp, fw: Fw) => {
    for (const x of m.matchAll(re)) {
      if (dots.has(x.index!)) continue;
      const b = receiver(rf.src, x.index!);
      // only a route-adding op with no readable receiver is listed (a `.layer(` / `.merge(` on anything else is noise)
      if (!b) { if (/^\.\s*(?:route|nest|service)\s*\(/.test(x[0])) cover(rf.path, lineAt(rf.src, x.index!), "unparsed_export"); continue; }
      push(fw, b.start, b.end, b.base);
    }
  };
  if (rf.axum) scan(AXUM_OP, "axum");
  if (rf.actix) scan(ACTIX_OP, "cfg");
}

/** walk back from a `.op(` to the start of its receiver: a variable, or a call (method calls in between are skipped). */
function receiver(src: RsSource, dot: number): { start: number; end: number; base: Base } | null {
  const m = src.masked;
  let k = dot;
  for (let guard = 0; guard < 200; guard++) {
    let j = k - 1;
    while (j >= 0 && /\s/.test(m[j])) j--;
    if (j >= 0 && m[j] === "?") j--;
    let callOpen = -1;
    if (m[j] === ")") {
      const p = rsOpen(src, j);
      if (p < 0 || m[p] !== "(") return null;
      callOpen = p;
      j = p - 1;
      while (j >= 0 && /\s/.test(m[j])) j--;
    }
    if (j < 0 || !IDENT_CH.test(m[j])) return null;
    let s = j;
    while (s > 0 && (IDENT_CH.test(m[s - 1]) || (m[s - 1] === ":" && m[s - 2] === ":"))) s -= m[s - 1] === ":" ? 2 : 1;
    const path = m.slice(s, j + 1);
    if (/^\d/.test(path) || path === "await") { k = s; continue; }
    let q = s - 1;
    while (q >= 0 && /\s/.test(m[q])) q--;
    if (m[q] === ".") { k = q; continue; } // a method call on something earlier: keep walking back
    const parts = path.split("::");
    const name = parts.pop()!;
    if (callOpen >= 0) return { start: s, end: rsClose(src, callOpen), base: { kind: "call", name, qual: parts.join("::") } };
    if (parts.length || !/^[a-z_]/.test(name) || name === "self") return null;
    return { start: s, end: j + 1, base: { kind: "var", name } };
  }
  return null;
}

/** `.name(args)` calls after `from`; `?` and `.await` are skipped; stops at anything else. */
function parseOps(src: RsSource, from: number): { ops: Op[]; end: number } {
  const m = src.masked;
  const ops: Op[] = [];
  let k = from, end = from;
  while (ops.length < 500) {
    k = firstNonWs(m, k);
    if (m[k] === "?") { k++; end = k; continue; }
    if (m[k] !== ".") break;
    const dot = k;
    const id = /^\.\s*([A-Za-z_]\w{0,60})\s*(?:::\s*<[^<>;{}]{0,200}>\s*)?/.exec(m.slice(k, k + 300));
    if (!id) break;
    if (id[1] === "await") { k += id[0].length; end = k; continue; }
    const open = k + id[0].length;
    if (m[open] !== "(") break;
    const close = rsClose(src, open);
    if (close < 0) break;
    ops.push({ name: id[1], dot, open, args: rsArgs(src, open) ?? [] });
    k = close; end = close;
  }
  return { ops, end };
}

/** `name(args).name2(args)…` starting at a span (a method router or an actix Route): null when it is not such a chain. */
function callSeq(rf: RsFile, sp: Span): { name: string; args: Span[] }[] | null {
  const m = rf.src.masked;
  const s = firstNonWs(m, sp.start);
  const head = /^((?:[A-Za-z_]\w{0,60}\s*::\s*){0,8})([A-Za-z_]\w{0,60})\s*(?:::\s*<[^<>;{}]{0,200}>\s*)?\(/.exec(m.slice(s, Math.min(sp.end, s + 600)));
  if (!head) return null;
  const open = s + head[0].length - 1;
  const close = rsClose(rf.src, open);
  if (close < 0 || close > sp.end) return null;
  const out = [{ name: head[2], args: rsArgs(rf.src, open) ?? [] }];
  const { ops, end } = parseOps(rf.src, close);
  if (m.slice(end, sp.end).trim() !== "") return null;
  for (const o of ops) out.push({ name: o.name, args: o.args });
  return out;
}

function tupleItems(rf: RsFile, sp: Span): Span[] {
  const s = firstNonWs(rf.src.masked, sp.start);
  if (rf.src.masked[s] !== "(") return [sp];
  const close = rsClose(rf.src, s);
  if (close < 0 || rf.src.masked.slice(close, sp.end).trim() !== "") return [sp];
  return rsArgs(rf.src, s) ?? [sp];
}

/** a route path argument that is one plain string literal, else null (dynamic). */
function literalPath(src: RsSource, sp: Span): string | null {
  const lit = literalAt(src, sp.start);
  if (!lit || src.masked.slice(lit.end, sp.end).trim() !== "" || lit.value.length > 2000) return null;
  return lit.value;
}

/** `let [mut] name[: T] = <here>` or `name = <here>`, within the same statement. */
function bindingOf(m: string, start: number): string | null {
  let s = start - 1;
  while (s >= 0 && start - s < 400 && m[s] !== ";" && m[s] !== "{" && m[s] !== "}") s--;
  const seg = m.slice(s + 1, start).replace(/^\s*(?:#\s*\[[^\]]{0,300}\]\s*)+/, ""); // `#[cfg(..)] let app = …` still binds app
  const a = /^\s*let\s+(?:mut\s+)?([a-z_]\w{0,60})\s*(?::[^=;]{0,200})?=\s*$/.exec(seg) ?? /^\s*([a-z_]\w{0,60})\s*=\s*$/.exec(seg);
  return a ? a[1] : null;
}

function firstNonWs(m: string, k: number): number {
  while (k < m.length && /\s/.test(m[k])) k++;
  return k;
}

function joinPath(a: string, b: string): string {
  if (!b) return a;
  return a.replace(/\/+$/, "") + "/" + b.replace(/^\/+/, "");
}

/** split a parameter list at top-level commas (angle brackets count, `->` does not). */
function splitTop(m: string, sp: Span): string[] {
  const out: string[] = [];
  let d = 0, s = sp.start;
  for (let k = sp.start; k < sp.end; k++) {
    const c = m[k];
    if (c === "-" && m[k + 1] === ">") { k++; continue; }
    if (c === "(" || c === "[" || c === "{" || c === "<") d++;
    else if (c === ")" || c === "]" || c === "}" || c === ">") d--;
    else if (c === "," && d === 0) { out.push(m.slice(s, k)); s = k + 1; }
  }
  out.push(m.slice(s, sp.end));
  return out.filter((x) => x.trim() !== "");
}

/** index of the first `:` at depth 0 that is not part of `::`. */
function topColon(p: string): number {
  let d = 0;
  for (let k = 0; k < p.length; k++) {
    const c = p[k];
    if (c === "(" || c === "[" || c === "<") d++;
    else if (c === ")" || c === "]" || c === ">") d--;
    else if (c === ":" && d === 0) { if (p[k + 1] === ":") { k++; continue; } return k; }
  }
  return -1;
}

function combine(parts: WrapFact[], rate: boolean): WrapFact {
  const r = rate || parts.some((p) => p.rate);
  for (const k of ["admin", "api_key", "session", "maybe"] as const) if (parts.some((p) => p.kind === k)) return { kind: k, rate: r };
  return { kind: "clear", rate: r };
}
