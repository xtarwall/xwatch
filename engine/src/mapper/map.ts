/**
 * XWatch app mapper (lane L2): reads a local repo and produces the coded app summary of
 * schema v1 (section 4.2) plus a LOCAL handle map and a LOCAL coverage list.
 *
 *   • summary  — enums, small integers and opaque handles only (what may leave the machine);
 *   • handles  — r17 -> { file, line, method, path }: kept in memory on the machine, never sent;
 *   • coverage — every route candidate the mapper could not summarise, with a reason.
 *
 * Invariant (checked here and in the tests): every route candidate is either summarised or
 * in coverage. Deterministic, no AI calls, no network.
 */
import { resolveRepo } from "../mcp/repo.ts";
import { readRepoFiles } from "./files.ts";
import type { RepoFile, SkippedFile } from "./files.ts";
import { prepare } from "./source.ts";
import type { Source } from "./source.ts";
import { readPackages, layout, detectApp, detectDeps } from "./detect.ts";
import { findNextApp, findNextPages, findServerActions } from "./next.ts";
import { findNode } from "./node.ts";
import { buildsSqlFromInput, handlerFacts, shapeOf, RATE_ANYWHERE, SESSION_GUARD } from "./facts.ts";
import { mapPython } from "./lang/python/index.ts";
import { mapJvm } from "./lang/jvm/index.ts";
import { mapGo } from "./lang/go/index.ts";
import { mapDotnet } from "./lang/dotnet/index.ts";
import { mapRuby } from "./lang/ruby/index.ts";
import { CODE_EXT, PY_ONLY, JVM_ONLY, GO_ONLY, PHP_ONLY, RS_ONLY, NET_ONLY, RB_ONLY } from "./files.ts";
import { mapPhp } from "./lang/php/index.ts";
import { runPack } from "./lang/pack.ts";
import { handlerSinks, type SinkKind, type HelperFile, type SinkLang } from "./sinks.ts";
import { makeLinker } from "./xfile.ts";
import { preparePy } from "./lang/python/source.ts";
import { prepareJvm } from "./lang/jvm/source.ts";
import { prepareGo } from "./lang/go/source.ts";
import { preparePhp } from "./lang/php/source.ts";
import { prepareRb } from "./lang/ruby/source.ts";
import { prepareCs } from "./lang/dotnet/source.ts";
import { prepareRust } from "./lang/rust/source.ts";
import { mapRust } from "./lang/rust/index.ts";
import type { RepoSignals } from "./facts.ts";
import { JsGuards } from "./jsguard.ts";
import { filledByCaller } from "./doubt.ts";
import { EVERYBODY, NO_APP_CODE, watched } from "./limits.ts";
import { doubting, holds } from "./flow.ts";
import type { CoverageEntry, FoundRoute, HandleEntry } from "./types.ts";
import type { AppSummary, RouteFacts } from "./summary-v1.ts";
import { DEPS, LIMITS, METHODS } from "./summary-v1.ts";
import type { Dep } from "./summary-v1.ts";

export interface MapResult {
  summary: AppSummary;
  /** LOCAL ONLY: handle -> where the route lives. Never serialise into a payload. */
  handles: Map<string, HandleEntry>;
  /** LOCAL ONLY: candidates not summarised, with the reason. */
  coverage: CoverageEntry[];
  stats: { candidates: number; summarised: number; notUnderstood: number; filesRead: number; filesSkipped: number };
  /** LOCAL ONLY: every route found, with its facts, before any cap (input for the brain payload builder). */
  allRoutes: { method: string; path: string; file: string; line: number; facts: RouteFacts }[];
  /** LOCAL ONLY: npm package names from package.json files, plus the dependency TAGS a language pack worked out
   *  (Python); the payload builder reduces both to tags. */
  rawDeps: string[];
  /** LOCAL ONLY: routes a local code check flagged (they read code, so they never enter the summary or the payload). */
  localChecks: LocalCheckHit[];
  /** LOCAL ONLY: routes the local code checks did NOT read (body too large, unreadable, or not read at all: in another
   *  file or over a pack's read cap): listed under "Not assessed". */
  localSkipped: LocalSkip[];
  /** LOCAL ONLY: every route the local code checks looked at, with the repo files its handler body and sinks were read
   *  from (route file, sinkFile, linked helper files). A changed helper file maps back to its routes through this. */
  localRead: { method: string; path: string; file: string; line: number; files: string[] }[];
  /** LOCAL ONLY: the deadline passed during the local code checks (the rest are listed as over_budget). */
  budgetExhausted: boolean;
  /** LOCAL ONLY: routes whose handler answers every method (checked as POST routes); the report says so. */
  anyMethod: { file: string; line: number }[];
  /** LOCAL ONLY: the language pack's framework in plain words ("Flask", "Go net/http"), for the terminal report when
   *  schema v1 has no name for it (the summary's framework field stays "unknown"). null for a JavaScript app. */
  frameworkLabel: string | null;
}

/** weak = a guard-like check was seen in the handler (at `guard`, "file:line" when found): lower confidence, still
 *  reported, never cleared. LOCAL ONLY. */
export interface LocalCheckHit { kind: SinkKind; method: string; path: string; file: string; line: number; anyMethod?: boolean; weak?: boolean; guard?: string; files?: string[] }
/** `files` (both shapes, LOCAL ONLY): the repo files the handler body and its sinks were read from (the route file,
 *  sinkFile and every linked helper file), so a change to a helper file alone still reaches its routes. */
export interface LocalSkip { method: string; path: string; file: string; line: number; reason: "too_large" | "unreadable" | "body_not_read" | "calls_unread" | "over_budget"; files?: string[] }

/** The language pack's framework, read from its manifests and imports (local only, never sent). Each file is tested on
 *  its own (first 64 KB, at most 400 files) with `[ \t]*` line starts, so a huge blank-line file stays linear. */
export function packFramework(files: RepoFile[], pack: "python" | "jvm" | "go" | "php" | "rust" | "dotnet" | "ruby"): string {
  const any = (pathRe: RegExp, re: RegExp) => files.filter((f) => pathRe.test(f.path)).slice(0, 400).some((f) => re.test(f.text.slice(0, 64 * 1024)));
  switch (pack) {
    case "python": {
      const PY = /(\.py|requirements[^/]*\.txt|pyproject\.toml|Pipfile|setup\.cfg)$/;
      for (const [name, mod] of [["FastAPI", "fastapi"], ["Django", "django"], ["Flask", "flask"], ["Starlette", "starlette"]] as const) {
        if (any(PY, new RegExp(`^[ \\t]*(?:from|import)[ \\t]+${mod}\\b`, "m"))) return name;
      }
      return "Python";
    }
    case "go": {
      const GOMOD = /(^|\/)go\.mod$/;
      if (any(GOMOD, /github\.com\/gin-gonic\/gin\b/)) return "Gin";
      if (any(GOMOD, /github\.com\/go-chi\/chi\b/)) return "chi";
      if (any(GOMOD, /github\.com\/labstack\/echo\b/)) return "Echo";
      if (any(GOMOD, /github\.com\/gofiber\/fiber\b/)) return "Fiber";
      if (any(GOMOD, /github\.com\/gorilla\/mux\b/)) return "gorilla/mux";
      return "Go net/http";
    }
    case "jvm": { const M = /(pom\.xml|\.gradle(\.kts)?|libs\.versions\.toml)$/; return any(M, /springframework|spring-boot/) ? "Spring" : any(M, /ktor/) ? "Ktor" : "JVM"; }
    case "php": { const M = /(^|\/)composer\.json$/; return any(M, /laravel\/framework/) ? "Laravel" : any(M, /symfony\//) ? "Symfony" : any(M, /slim\/slim/) ? "Slim" : "PHP"; }
    case "rust": { const M = /(^|\/)Cargo\.toml$/; return any(M, /^[ \t]*axum\b/m) ? "Axum" : any(M, /^[ \t]*actix-web\b/m) ? "Actix Web" : any(M, /^[ \t]*rocket\b/m) ? "Rocket" : "Rust"; }
    case "dotnet": return "ASP.NET Core";
    case "ruby": { const M = /(^|\/)Gemfile(\.lock)?$/; return any(M, /\brails\b/) ? "Rails" : any(M, /\bsinatra\b/) ? "Sinatra" : any(M, /\bhanami\b/) ? "Hanami" : "Ruby"; }
  }
}

export class MapperInvariantError extends Error {}

/** never a way in for everyone: someone else's account, or a part of the app strangers have no business in. */
const NOT_A_WAY_IN = /^(?::|\[|\{|\*|<)|^(?:admins?|internal|staff|superadmin|backoffice|ops|manage|management|webhooks?|hooks?|callbacks?|private|system)$/i;
/** a path that ENDS in a way in; anything after it (`/login/history`, `/users/register-device`) is a route like any other. */
const WAY_IN = /\/(?:log-?in|sign-?in|sign-?up|register|forgot-?password|password\/(?:forgot|email)|reset-?password|password\/reset)\/?$/i;

function skippedToCoverage(s: SkippedFile): CoverageEntry {
  return { file: s.path, line: 0, reason: s.reason };
}


/** Pure core: map already-read files (tests call this directly with fixture files). */
/** Options for one map. `deadline` (a Date.now() value): past it, the local code checks stop and every route not yet
 *  checked is listed as over_budget (never passed as clean), and the result says budgetExhausted. Language-pack
 *  discovery before the checks is bounded by the bytes it is given, not by this clock. */
export interface MapOptions { deadline?: number }

export function mapFiles(allFiles: RepoFile[], skipped: SkippedFile[] = [], listTruncated = false, opts: MapOptions = {}): MapResult {
  // the JS finders see only JS / TS and their manifests; a language pack reads its own files (a Next.js or Express app
  // next to a Python backend keeps exactly the facts it had alone)
  const files = allFiles.filter((f) => !PY_ONLY.test(f.path) && !JVM_ONLY.test(f.path) && !GO_ONLY.test(f.path) && !PHP_ONLY.test(f.path) && !RS_ONLY.test(f.path) && !NET_ONLY.test(f.path) && !RB_ONLY.test(f.path));
  const jsGap = listTruncated || skipped.some((s) => !s.aside && /\.(?:[cm]?[jt]s|[jt]sx)$/.test(s.path) && !NO_APP_CODE.test(s.path));
  const cacheMap = new Map<string, Source>();
  const cache = (f: RepoFile) => {
    let s = cacheMap.get(f.path);
    if (!s) { s = prepare(f.text); cacheMap.set(f.path, s); }
    return s;
  };
  const pkg = readPackages(files);
  const lay = layout(files, pkg);
  const jsApp = detectApp(files, pkg, lay);
  const unread = (ext: RegExp) => listTruncated || skipped.some((s) => !s.aside && ext.test(s.path) && !NO_APP_CODE.test(s.path));
  /** reads one language. Code left out (a limit, a file not read) may fill or open what a check relies on, so nothing of
   *  that language is called protected then (limits.ts). */
  const careful = <T extends { found: FoundRoute[] }>(lang: "python" | "go" | "php" | "ruby" | "jvm" | "rust" | "dotnet", ext: RegExp, read: () => T): T => {
    const gap = unread(ext), names = gap ? new Set([EVERYBODY]) : lang === "python" || lang === "go" || lang === "php" || lang === "ruby" ? filledByCaller(allFiles, lang) : new Set<string>();
    const r = watched(() => doubting(names, read));
    if (gap || r.cut || names.has(EVERYBODY)) for (const x of r.value.found) if (x.facts && x.facts.guard !== "none") x.facts.guard = "unknown";
    return r.value;
  };
  const py = careful("python", /\.py$/, () => mapPython(allFiles));
  const jvm = careful("jvm", /\.(?:java|kt|kts)$/, () => mapJvm(allFiles));
  const go = careful("go", /\.go$/, () => mapGo(allFiles));
  const rs = careful("rust", /\.rs$/, () => mapRust(allFiles)); // self-safe: on a throw it lists the .rs files as coverage, other packs untouched
  // a pack that throws becomes coverage entries for its own files; JS / Python / other packs are untouched
  const php = runPack("php", allFiles, /\.php$/, () => careful("php", /\.php$/, () => mapPhp(allFiles)));
  const net = runPack("net", allFiles, /\.cs$/, () => careful("dotnet", /\.cs$/, () => mapDotnet(allFiles)));
  const rb = runPack("ruby", allFiles, /\.rb$/, () => careful("ruby", /\.rb$/, () => mapRuby(allFiles)));
  // a JS framework wins the app facts; then a Python app's, then a JVM app's, then a Go app's, then a PHP app's, then a Rust app's, then a .NET app's, then a Ruby app's (framework "unknown" on schema v1)
  const pack = py.app ?? jvm.app ?? go.app ?? php.app ?? rs.app ?? net.app ?? rb.app;
  const packName = py.app ? "python" : jvm.app ? "jvm" : go.app ? "go" : php.app ? "php" : rs.app ? "rust" : net.app ? "dotnet" : rb.app ? "ruby" : null;
  const app = jsApp.framework === "unknown" && pack ? {
    ...pack,
    authProvider: pack.authProvider !== "unknown" ? pack.authProvider : jsApp.authProvider,
    auth: pack.authProvider !== "unknown" ? pack.auth : jsApp.auth,
    dataStore: pack.dataStore !== "unknown" ? pack.dataStore : jsApp.dataStore,
    deployHint: pack.deployHint !== "unknown" ? pack.deployHint : jsApp.deployHint,
  } : jsApp;
  // a Ruby pack's tags count only when its app was found (a fastlane / Jekyll Gemfile in a JS repo adds nothing)
  const langTags = [...py.depTags, ...jvm.depTags, ...go.depTags, ...php.depTags, ...rs.depTags, ...net.depTags, ...(rb.detected ? rb.depTags : [])];
  const deps = [...new Set([...detectDeps(pkg), ...(DEPS as readonly string[]).filter((d) => langTags.includes(d)) as Dep[]])]
    .sort((a, b) => DEPS.indexOf(a) - DEPS.indexOf(b)).slice(0, LIMITS.maxDeps);

  const found: FoundRoute[] = [];
  // a skipped .py file is a coverage gap only when a Python app was found (a JS repo's stray script is not a route)
  const uncovered: CoverageEntry[] = skipped.filter((s) => CODE_EXT.test(s.path) && (!s.path.endsWith(".py") || py.detected)
    && (!/\.(java|kt|kts)$/.test(s.path) || jvm.detected) && (!s.path.endsWith(".go") || go.detected) && (!s.path.endsWith(".php") || php.detected) && (!s.path.endsWith(".rs") || rs.detected) && (!s.path.endsWith(".cs") || net.detected) && (!s.path.endsWith(".rb") || rb.detected)).map(skippedToCoverage);
  let nodeSignals = { globalGuard: false, globalRateLimit: false };
  let nextGuard = false;
  if (lay.nextApp || lay.nextPages) {
    if (lay.nextApp) {
      const d = findNextApp(files, cache);
      found.push(...d.found); uncovered.push(...d.uncovered);
      uncovered.push(...findServerActions(files, cache));
    }
    if (lay.nextPages) {
      const d = findNextPages(files, cache);
      found.push(...d.found); uncovered.push(...d.uncovered);
    }
    // a middleware/proxy file with any auth call may guard routes by a matcher we do not evaluate
    for (const f of files) {
      if (!/^(src\/)?(middleware|proxy)\.(ts|js|mjs)$/.test(f.path)) continue;
      const src = cache(f);
      if (SESSION_GUARD.test(src.code) || /\b[\w$]*(auth|Auth|session|Session|clerk|Clerk|protect|Protect)[\w$]*\s*\(/.test(src.masked)) nextGuard = true;
      if (RATE_ANYWHERE.test(src.code)) nodeSignals = { ...nodeSignals, globalRateLimit: true };
    }
  }
  if (lay.express || lay.hono || lay.fastify) {
    const d = findNode(files, cache, jsGap);
    found.push(...d.found); uncovered.push(...d.uncovered);
    nodeSignals = { globalGuard: d.signals.globalGuard, globalRateLimit: nodeSignals.globalRateLimit || d.signals.globalRateLimit };
  }

  found.push(...py.found); uncovered.push(...py.uncovered);
  found.push(...jvm.found); uncovered.push(...jvm.uncovered);
  found.push(...go.found); uncovered.push(...go.uncovered);
  found.push(...php.found); uncovered.push(...php.uncovered);
  found.push(...rs.found); uncovered.push(...rs.uncovered);
  found.push(...net.found); uncovered.push(...net.uncovered);
  found.push(...rb.found); uncovered.push(...rb.uncovered);

  const rateDep = [...pkg.deps.keys()].some((k) => /^(@upstash\/ratelimit|express-rate-limit|@fastify\/rate-limit|hono-rate-limiter|rate-limiter-flexible|express-slow-down|limiter)$/.test(k));
  const sig: RepoSignals = {
    globalGuard: nextGuard || nodeSignals.globalGuard,
    globalRateLimit: nodeSignals.globalRateLimit,
    rateLimitAnywhere: rateDep || files.some((f) => RATE_ANYWHERE.test(f.text)),
    supabaseData: app.dataStore === "supabase",
  };

  // facts, then a stable order: (file, line, method)
  const jsByPath = new Map(files.map((f) => [f.path, f]));
  const js = new JsGuards(jsByPath, new Set(jsByPath.keys()), cache, jsGap);
  const rows = found.map((r) => {
    const shape = shapeOf(r.segments);
    const help = r.facts || !r.bodyKnown ? null : js.flowOf(r);
    const facts = r.facts ?? handlerFacts({ above: r.above, trusted: r.trusted, flow: help?.flow, method: r.method, shape, code: r.code, masked: r.masked, wrappers: r.wrappers, imports: r.imports, bodyKnown: r.bodyKnown, segments: r.segments }, sig);
    // sign-in checked by a helper of the repo the handler calls first (JS / TS only)
    if (help && (facts.guard === "none" || facts.guard === "unknown")) {
      if (help.found && holds(r.code, r.masked, "js", "handler", help.flow)) facts.guard = "session";
      else if (help.found || help.weak) facts.guard = "unknown";
    }
    // the way in itself (sign in, sign up, "I forgot my password") cannot ask for a sign-in: never called unprotected
    if (facts.guard === "none" && r.method === "POST" && WAY_IN.test("/" + r.segments.join("/")) && !r.segments.some((x) => NOT_A_WAY_IN.test(x) || x.includes(":"))) facts.guard = "unknown";
    return { r, shape: shape.slice(0, LIMITS.maxTagsPerRoute), facts };
  });
  rows.sort((a, b) => (a.r.file < b.r.file ? -1 : a.r.file > b.r.file ? 1 : 0) || a.r.line - b.r.line
    || METHODS.indexOf(a.r.method) - METHODS.indexOf(b.r.method) || a.r.segments.join("/").localeCompare(b.r.segments.join("/")));

  // over the route cap: keep the routes with the most touchpoints (stable), drop the rest to coverage
  let kept = rows;
  if (rows.length > LIMITS.maxRoutes) {
    const ranked = rows.map((x, i) => ({ x, i })).sort((a, b) => b.x.facts.touches.length - a.x.facts.touches.length || a.i - b.i);
    const keep = new Set(ranked.slice(0, LIMITS.maxRoutes).map((y) => y.i));
    kept = rows.filter((_, i) => keep.has(i));
    rows.forEach((x, i) => { if (!keep.has(i)) uncovered.push({ file: x.r.file, line: x.r.line, reason: "over_route_cap", method: x.r.method }); });
  }

  const build = (list: typeof rows) => {
    const handles = new Map<string, HandleEntry>();
    const routes: RouteFacts[] = list.map((x, i) => {
      const h = `r${i + 1}`;
      handles.set(h, { file: x.r.file, line: x.r.line, method: x.r.method, path: "/" + x.r.segments.join("/") });
      return { h, method: x.r.method, shape: x.shape, ...x.facts };
    });
    return { handles, summary: { app, routes, deps } as AppSummary };
  };
  let out = build(kept);
  // 128 KB body cap (brain contract): drop the lowest-ranked routes until it fits
  while (Buffer.byteLength(JSON.stringify(out.summary)) > LIMITS.maxBodyBytes - 1024 && kept.length > 0) {
    let worst = 0;
    for (let i = 1; i < kept.length; i++) if (kept[i].facts.touches.length <= kept[worst].facts.touches.length) worst = i;
    const [gone] = kept.splice(worst, 1);
    uncovered.push({ file: gone.r.file, line: gone.r.line, reason: "over_size_cap", method: gone.r.method });
    out = build(kept);
  }

  // local code checks (they read code, so they never enter the summary): a handler they could not read is listed
  const local = { checks: [] as LocalCheckHit[], skipped: [] as LocalSkip[] };
  // file text is read only when a Possible finding needs its check's line (a pack's own failures stay coverage)
  const byPathFile = new Map(allFiles.map((f) => [f.path, f]));
  const byPathText = (p: string): string | undefined => { try { return byPathFile.get(p)?.text; } catch { return undefined; } };
  // the handler's own file, prepared once with its pack's rules, so same-file helper calls can be followed (XW8)
  const helperFiles = new Map<string, HelperFile | null>();
  // detect-gap 30 Dec (automated review 14:22): which repo file each prepared helper file is, and which other repo files
  // its links resolved to (recorded on every link call, so a memoised follow still counts), for LocalCheckHit.files
  const pathOf = new WeakMap<HelperFile, string>();
  const linkedOf = new WeakMap<HelperFile, Set<string>>();
  // closure of linked files per helper file, memoised (many routes share one handler file); the path index is built once
  let byPathHf: Map<string, HelperFile[]> | null = null;
  const closureMemo = new Map<HelperFile, ReadonlySet<string>>();
  const closureOf = (root: HelperFile): ReadonlySet<string> => {
    const hit = closureMemo.get(root);
    if (hit) return hit;
    if (!byPathHf) {
      byPathHf = new Map();
      for (const [k, v] of helperFiles) if (v) { const p = k.slice(k.indexOf(":") + 1); const l = byPathHf.get(p); if (l) l.push(v); else byPathHf.set(p, [v]); }
    }
    const out = new Set<string>(), todo = [root], seen = new Set<HelperFile>();
    while (todo.length) {
      const h = todo.pop()!;
      if (seen.has(h)) continue;
      seen.add(h);
      const own = pathOf.get(h); if (own) out.add(own);
      for (const p of linkedOf.get(h) ?? []) { out.add(p); for (const v of byPathHf.get(p) ?? []) if (!seen.has(v)) todo.push(v); }
    }
    closureMemo.set(root, out);
    return out;
  };
  const filesFrom = (start: readonly string[], hfs: readonly (HelperFile | undefined)[]): string[] => {
    const out = new Set(start.filter((p) => typeof p === "string" && p !== ""));
    for (const h of hfs) if (h) for (const p of closureOf(h)) out.add(p);
    return [...out].sort();
  };
  // XWATCH-0.2.10 item 7 (XW38): handler files whose text could not be read again or prepared (the read or the pack's
  // lexer threw): their same-file helpers and links are unknown, so the route is listed (see `unreadable` below)
  const unprepared = new Set<string>();
  // XW39B (review XW39 2): files the reader skipped (caps, size, links) and a truncated git listing make the linker's
  // tables partial (a project namespace / type may sit in a file it never saw)
  const linker = makeLinker(new Set(byPathFile.keys()), byPathText, (p, l) => helperFile(p, l), undefined, { paths: skipped.map((s) => s.path), truncated: listTruncated });
  const helperFile = (path: string, lang: SinkLang): HelperFile | undefined => {
    const key = `${lang}:${path}`;
    if (!helperFiles.has(key)) {
      let hf: HelperFile | null = null;
      try {
        const t = byPathText(path);
        if (t === undefined) unprepared.add(key);
        else if (t.length <= 4 * 256 * 1024) {
          const s = lang === "python" ? preparePy(t) : lang === "jvm" ? prepareJvm(t, /\.kts?$/.test(path)) : lang === "go" ? prepareGo(t)
            : lang === "php" ? preparePhp(t) : lang === "ruby" ? prepareRb(t) : lang === "dotnet" ? prepareCs(t) : lang === "rust" ? prepareRust(t) : prepare(t);
          hf = { code: s.code, masked: s.masked };
        }
      } catch { hf = null; unprepared.add(key); }
      helperFiles.set(key, hf);
      if (hf) pathOf.set(hf, path);
      // XW33: helpers imported from other project files are followed too (bounded; unresolved ones are listed)
      if (hf) { try { linker.attach(hf, path, lang); } catch { /* the file is still read on its own */ } }
      if (hf && typeof hf.link === "function") {
        const own = hf.link, seen = new Set<string>();
        linkedOf.set(hf, seen);
        hf.link = (name, ns, kind) => {
          const r = own(name, ns, kind);
          if (Array.isArray(r)) for (const t of r) { const p = t?.file ? pathOf.get(t.file) : undefined; if (p) seen.add(p); }
          return r;
        };
      }
    }
    return helperFiles.get(key) ?? undefined;
  };
  const deadline = typeof opts.deadline === "number" ? opts.deadline : undefined;
  let budgetExhausted = false;
  const readRows: { at: { method: string; path: string; file: string; line: number }; start: string[]; hf?: HelperFile; hits: LocalCheckHit[]; skips: LocalSkip[] }[] = [];
  for (const x of rows) {
    const at = { method: x.r.method, path: "/" + x.r.segments.join("/"), file: x.r.file, line: x.r.line };
    const row: (typeof readRows)[number] = { at, start: [x.r.file, ...(x.r.sinkFile ? [x.r.sinkFile] : [])], hits: [], skips: [] };
    readRows.push(row);
    const skipsBefore = local.skipped.length, hitsBefore = local.checks.length;
    const track = () => { row.skips.push(...local.skipped.slice(skipsBefore)); row.hits.push(...local.checks.slice(hitsBefore)); };
    // detect-gap 30 Dec (automated review 14:22): past the deadline every route not yet checked is listed, never clean
    if (deadline !== undefined && Date.now() >= deadline) { budgetExhausted = true; local.skipped.push({ ...at, reason: "over_budget" }); track(); continue; }
    // a handler whose body was not read (in another file, over a pack's read cap, unresolved) is listed, never passed
    const code = x.r.bodyKnown ? x.r.code : x.r.sinkCode, masked = x.r.bodyKnown ? x.r.masked : x.r.sinkMasked;
    if (code === undefined || masked === undefined || (!x.r.bodyKnown && !code)) { local.skipped.push({ ...at, reason: "body_not_read" }); track(); continue; }
    // XW37C: a handler file too large to prepare for helper following is passed as a blind file: a bare call in the
    // handler that carries input is listed (its same-file helpers cannot be read), never silent
    // XW38 (0.2.10 item 7): a handler file that could not be read again or prepared (it was silent: no helper followed,
    // no coverage line) is passed as unreadable: any call in the handler lists the route (calls_unread)
    const hp = x.r.sinkFile ?? x.r.file, hl = x.r.lang ?? "js";
    const hf = helperFile(hp, hl);
    row.hf = hf;
    const s = handlerSinks(code, masked, hl, hf ?? (unprepared.has(`${hl}:${hp}`) ? { code: "", masked: "", blind: true, unreadable: true }
      : (byPathText(hp)?.length ?? 0) > 4 * 256 * 1024 ? { code: "", masked: "", blind: true, raw: byPathText(hp) } : undefined), { typed: x.r.typed, scalars: x.r.scalars });
    if (s.skipped) local.skipped.push({ ...at, reason: s.skipped });
    const kinds = new Map<SinkKind, { weak: boolean; guardAt?: number }>(s.hits.map((h) => [h.kind, { weak: h.weak === true, guardAt: h.guardAt }]));
    if (!x.r.lang && buildsSqlFromInput(code, masked)) kinds.set("sql_concat", { weak: false });
    for (const [kind, k] of kinds) {
      const guard = k.weak && k.guardAt !== undefined ? guardLocation(code, k.guardAt, x.r.sinkFile ?? x.r.file, x.r.file, x.r.line, byPathText) : null;
      local.checks.push({ kind, ...at, ...(x.r.anyMethod ? { anyMethod: true } : {}), ...(k.weak ? { weak: true } : {}), ...(guard ? { guard } : {}) });
    }
    track();
  }
  // the files each route read, worked out after every route ran (links recorded later still count: more files, never fewer)
  const localRead = readRows.map((r) => {
    const files = filesFrom(r.start, [r.hf]);
    for (const h of r.hits) h.files = files;
    for (const s of r.skips) s.files = files;
    return { ...r.at, files };
  });

  uncovered.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) || a.line - b.line || a.reason.localeCompare(b.reason));
  const candidates = found.length + uncovered.filter((u) => u.reason !== "over_route_cap" && u.reason !== "over_size_cap").length;
  if (out.summary.routes.length + uncovered.length !== candidates) {
    throw new MapperInvariantError("route accounting mismatch: a route was neither summarised nor listed");
  }
  return {
    summary: out.summary,
    handles: out.handles,
    coverage: uncovered,
    stats: { candidates, summarised: out.summary.routes.length, notUnderstood: uncovered.length, filesRead: allFiles.length, filesSkipped: skipped.length },
    allRoutes: rows.map((x) => ({ method: x.r.method, path: "/" + x.r.segments.join("/"), file: x.r.file, line: x.r.line, facts: { h: "", method: x.r.method, shape: x.shape, ...x.facts } })),
    rawDeps: [...new Set([...pkg.deps.keys(), ...py.depTags, ...jvm.depTags, ...go.depTags, ...php.depTags, ...rs.depTags, ...net.depTags, ...(rb.detected ? rb.depTags : [])])].sort(),
    localChecks: local.checks,
    localSkipped: local.skipped,
    localRead,
    budgetExhausted,
    anyMethod: rows.filter((x) => x.r.anyMethod).map((x) => ({ file: x.r.file, line: x.r.line })),
    frameworkLabel: jsApp.framework === "unknown" && packName ? packFramework(allFiles, packName) : null,
  };
}

/**
 * Where a guard-like check sits, as "file:line", for a Possible finding. The handler text has no file offsets, so the
 * check's own line is looked up in the file the body came from (searching from the route's line first, since a body
 * follows its route), then anywhere in that file. Never another file: a guard is never cited where it is not. null when
 * the line is not found (the report then says "in this handler").
 */
export function guardLocation(code: string, at: number, bodyFile: string, routeFile: string, routeLine: number, textOf: (path: string) => string | undefined): string | null {
  const ls = code.lastIndexOf("\n", at - 1) + 1;
  let le = code.indexOf("\n", at); if (le < 0) le = code.length;
  const want = code.slice(ls, Math.min(le, ls + 400)).trim();
  const text = textOf(bodyFile);
  if (!want || text === undefined) return null;
  let from = 0;
  if (bodyFile === routeFile) for (let n = 1; n < routeLine && from >= 0; n++) from = text.indexOf("\n", from) + 1 || -1;
  let i = from > 0 ? text.indexOf(want, from) : -1;
  if (i < 0) i = text.indexOf(want);
  if (i < 0) return null;
  let line = 1;
  for (let j = text.indexOf("\n"); j >= 0 && j < i; j = text.indexOf("\n", j + 1)) line++;
  return `${bodyFile}:${line}`;
}

/** Map a local repo. Same confinement as the MCP front door (resolveRepo + hardened git). */
export async function mapRepo(repoPath: string, allowedRoots: string[] = []): Promise<MapResult> {
  const repo = await resolveRepo(repoPath, allowedRoots);
  const { files, skipped, listTruncated } = await readRepoFiles(repo);
  return mapFiles(files, skipped, listTruncated);
}
