/**
 * JVM language pack for the XWatch mapper: Spring MVC / WebFlux annotated controllers (Java and Kotlin, with Spring
 * Security's `authorizeHttpRequests` URL rules and method annotations) and Ktor routing (`routing { }`, `route()`,
 * `authenticate { }`, `fun Route.x()` extensions). Reads source text only; compiles nothing, runs nothing, no network.
 *
 * Output is the same as the other finders: FoundRoute (facts already worked out) and CoverageEntry for every route
 * candidate it could not summarise, so the mapper's invariant "every route summarised or listed as not understood"
 * holds. Schema v1 has no JVM framework names, so the app facts say framework "unknown".
 */
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method } from "../../summary-v1.ts";
import { LIMITS, METHODS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import type { HandlerFacts } from "../../facts.ts";
import { literalAt, lineAt } from "../../source.ts";
import { prepareJvm, jvmClose, jvmArgs } from "./source.ts";
import type { JvmSource } from "./source.ts";
import { readJvmManifests, jvmDepTags, jvmLayout, jvmAppFacts, JVM_RATE_PKGS } from "./manifest.ts";
import { jvmFactsFor, JVM_RATE, rolesDecision, quoted } from "./facts.ts";
import type { AnnoText, Decision, JvmRoute, JvmSignals, MethodSec } from "./facts.ts";

export interface JvmMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  /** wire dependency tags (DEPS members). */
  depTags: string[];
}

const JVM_SRC = /\.(java|kt)$/;
/** Ktor extension functions walked in one map (each call re-walks a body): past it, the rest read as unresolved. */
const WALK_BUDGET = 5000;

interface Span { start: number; end: number }
interface JFile { path: string; src: JvmSource; kotlin: boolean; imports: string[] }
interface Anno { name: string; at: number; end: number; args: Span | null }
interface Decl { annos: Anno[]; start: number; kind: "class" | "fun" | "other"; header: Span; params: Span | null; body: Span | null; end: number }

const isWord = (c: string | undefined) => !!c && /[\w$]/.test(c);
const skipWs = (m: string, k: number, end: number) => { while (k < end && /\s/.test(m[k])) k++; return k; };

function indexFile(f: RepoFile): JFile {
  const kotlin = f.path.endsWith(".kt");
  const src = prepareJvm(f.text, kotlin);
  const imports = [...src.masked.matchAll(/^[ \t]*import[ \t]+(?:static[ \t]+)?([\w.]+)/gm)].map((m) => m[1]);
  return { path: f.path, src, kotlin, imports };
}

/* ------------------------------------------------------------------ declarations ------------------------------------------------------------------ */

/** Annotated declarations directly inside [start, end) (nested bodies are jumped through the bracket table). */
function scanDecls(jf: JFile, start: number, end: number, max = Infinity): Decl[] {
  const m = jf.src.masked;
  const out: Decl[] = [];
  for (let i = start; i < end;) {
    const c = m[i];
    if (c === "(" || c === "[" || c === "{") { const e = jvmClose(jf.src, i); if (e < 0 || e > end) return out; i = e; continue; }
    if (c === "@" && /[A-Za-z_]/.test(m[i + 1] ?? "") && !isWord(m[i - 1])) {
      const annos: Anno[] = [];
      let k = i;
      for (let n = 0; n < 50; n++) {
        k = skipWs(m, k, end);
        if (m[k] !== "@" || !/[A-Za-z_]/.test(m[k + 1] ?? "")) break;
        const nm = /^@(?:(?:field|get|set|param|file|property):)?([A-Za-z_][\w.]{0,200})/.exec(m.slice(k, k + 220));
        if (!nm) break;
        let e = k + nm[0].length;
        let args: Span | null = null;
        let j = e;
        while (j < end && (m[j] === " " || m[j] === "\t")) j++;
        if (m[j] === "(") { const ce = jvmClose(jf.src, j); if (ce < 0 || ce > end) break; args = { start: j, end: ce }; e = ce; }
        annos.push({ name: nm[1].split(".").pop()!, at: k, end: e, args });
        k = e;
      }
      if (!annos.length) { i++; continue; }
      const d = parseDecl(jf, k, end);
      out.push({ annos, start: annos[0].at, ...d });
      if (out.length >= max) return out;
      i = Math.max(d.end, k + 1);
      continue;
    }
    i++;
  }
  return out;
}

const MEMBER_START = /^(@|fun\b|val\b|var\b|class\b|object\b|interface\b|private\b|public\b|protected\b|internal\b|override\b|suspend\b|open\b|data\b|enum\b|\}|$)/;

/** The declaration starting at `k`: kind, parameter list, body ({...} or a Kotlin `= expr`). */
function parseDecl(jf: JFile, k: number, end: number): Omit<Decl, "annos" | "start"> {
  const m = jf.src.masked;
  let params: Span | null = null;
  let kind: Decl["kind"] = "other";
  for (let j = k; j < end && j < k + 4000; j++) {
    const c = m[j];
    if (c === "(" || c === "[") {
      const e = jvmClose(jf.src, j);
      if (e < 0 || e > end) break;
      if (c === "(" && !params) {
        const before = m.slice(k, j);
        if (/\b(class|interface|enum|record|object)\s+\w+/.test(before)) kind = "class";
        else if (/\bfun\s/.test(before) || (!jf.kotlin && /\w\s*$/.test(before) && !/=/.test(before))) kind = "fun";
        params = { start: j, end: e };
      }
      j = e - 1; continue;
    }
    if (c === "{") {
      if (kind === "other" && /\b(class|interface|enum|record|object)\s+\w+/.test(m.slice(k, j))) kind = "class";
      const e = jvmClose(jf.src, j);
      if (e < 0 || e > end) break;
      return { kind, header: { start: k, end: j }, params, body: { start: j, end: e }, end: e };
    }
    if (c === ";") return { kind, header: { start: k, end: j }, params, body: null, end: j + 1 };
    if (c === "=" && m[j + 1] !== "=" && m[j - 1] !== "=" && m[j - 1] !== "!" && m[j - 1] !== "<" && m[j - 1] !== ">") {
      if (kind !== "fun") return { kind, header: { start: k, end: j }, params, body: null, end: j + 1 };
      // Kotlin expression body: to the next line that starts a new member
      let e = j + 1;
      for (; e < end; e++) {
        const ce = m[e];
        if (ce === "(" || ce === "[" || ce === "{") { const x = jvmClose(jf.src, e); if (x < 0 || x > end) { e = end; break; } e = x - 1; continue; }
        if (ce === "\n" && MEMBER_START.test(m.slice(skipWs(m, e, end), skipWs(m, e, end) + 12))) break;
      }
      return { kind, header: { start: k, end: j }, params, body: { start: j, end: e }, end: e };
    }
    if (c === "\n" && params && MEMBER_START.test(m.slice(skipWs(m, j, end), skipWs(m, j, end) + 12))) {
      return { kind, header: { start: k, end: j }, params, body: null, end: j };
    }
    if (c === "@" && j > k && /\n\s*$/.test(m.slice(Math.max(k, j - 200), j))) return { kind, header: { start: k, end: j }, params, body: null, end: j };
  }
  return { kind, header: { start: k, end: Math.min(end, k + 1) }, params, body: null, end: Math.min(end, k + 1) };
}

/* ------------------------------------------------------------------ paths ------------------------------------------------------------------ */

/** A route tail that spans several segments (`/**`, `{*rest}`, Ktor `{...}` / `{rest...}`): one marker segment, so a
 *  single-segment rule (`*`, `{x}`) is never read as covering it. */
export const TAIL = ":*rest";
/** "/orders/{id}" / "{id:\\d+}" / Ktor "{id?}" "{...}" -> segments with every parameter as ":name". */
function segmentsOf(path: string): string[] {
  return path.split("/").filter((s) => s !== "").map((s) => {
    if (s === "**" || /^\{\*\w{0,64}\}$/.test(s) || /^\{\w{0,64}\.\.\.\}$/.test(s)) return TAIL;
    const m = /^\{(\w+)\??(?::[^}]*)?\}$/.exec(s);
    if (m) return `:${m[1]}`;
    if (/[{}]/.test(s) || s === "*" || s === "**") return ":param";
    return s;
  });
}
const paramNames = (segs: string[]) => segs.filter((s) => s.startsWith(":")).map((s) => s.slice(1)).filter((s) => /^\w{1,64}$/.test(s) && s !== "param");
const joinPath = (...p: string[]) => "/" + p.map((x) => x.replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");

/** String values of an annotation value / argument: a literal, `{ "a", "b" }`, `["a"]` or `arrayOf("a")`; null when
 *  any element is not a plain literal (a constant, a property placeholder, a template). */
function literalValues(jf: JFile, s: Span): string[] | null {
  const m = jf.src.masked;
  let a = skipWs(m, s.start, s.end);
  let b = s.end;
  while (b > a && /\s/.test(m[b - 1])) b--;
  const arr = /^(arrayOf\s*\(|\{|\[)/.exec(m.slice(a, a + 10));
  if (arr) {
    const open = a + arr[0].length - 1;
    const parts = jvmArgs(jf.src, open);
    if (!parts) return null;
    const vals: string[] = [];
    for (const p of parts) { const v = literalValues(jf, p); if (!v) return null; vals.push(...v); }
    return vals;
  }
  const lit = literalAt(jf.src, a);
  if (!lit || lit.end !== b || lit.hasExpr || /\$\{|#\{/.test(lit.value)) return null;
  return [lit.value];
}

/* ------------------------------------------------------------------ Spring Security URL rules ------------------------------------------------------------------ */

interface UrlRule { methods: Method[] | null; patterns: string[] | null; decision: Decision | "deny"; loose: boolean }

type Match = "full" | "partial" | "none";

const GLOB_MAX_LEN = 512;
const GLOB_MAX_STARS = 16;
/** One Ant / PathPattern segment against one literal route segment, linear (two pointers, no RegExp from repo text):
 *  `*` any run, `?` one char, `{x}` one or more chars. null = not readable here (`{x:regex}`, stray braces, caps). */
function globSegment(p: string, r: string): boolean | null {
  if (p.length > 256 || r.length > 256) return null;
  const toks: string[] = [];
  for (let k = 0; k < p.length; k++) {
    const c = p[k];
    if (c === "{") {
      const e = p.indexOf("}", k);
      if (e < 0 || !/^\w{1,64}$/.test(p.slice(k + 1, e))) return null;
      toks.push("?", "*"); k = e; continue;
    }
    if (c === "}") return null;
    toks.push(c === "*" || c === "?" ? c : "=" + c);
  }
  if (toks.filter((t) => t === "*").length > GLOB_MAX_STARS) return null;
  let ti = 0, ri = 0, star = -1, mark = 0;
  while (ri < r.length) {
    const t = toks[ti];
    if (ti < toks.length && (t === "?" || t === "=" + r[ri])) { ti++; ri++; }
    else if (ti < toks.length && t === "*") { star = ti++; mark = ri; }
    else if (star >= 0) { ti = star + 1; ri = ++mark; }
    else return false;
  }
  while (ti < toks.length && toks[ti] === "*") ti++;
  return ti === toks.length;
}

/** An Ant / PathPattern (`/**`, `*`, `{x}`, `{*x}`) against a route template (`:x` segments, TAIL). "partial" = the
 *  pattern matches some values of a path parameter only, or could not be read. Never throws. */
export function matchPattern(pattern: string, route: string[]): Match {
  try { return matchInner(pattern, route); } catch { return "partial"; }
}
function matchInner(pattern: string, route: string[]): Match {
  if (pattern.length > GLOB_MAX_LEN) return "partial";
  const P = pattern.split("/").filter((s) => s !== "");
  if (P.length > 40 || route.length > 40) return "partial";
  const multi = (p: string) => p === "**" || /^\{\*\w{0,64}\}$/.test(p);
  const memo = new Map<number, Match>();
  const go = (pi: number, ri: number): Match => {
    const key = pi * 1000 + ri;
    const hit = memo.get(key);
    if (hit) return hit;
    let res: Match = "none";
    const next = () => { const x = go(pi + 1, ri + 1); return x === "none" ? "none" : "partial"; };
    if (pi === P.length) res = ri === route.length ? "full" : ri === route.length - 1 && route[ri] === TAIL ? "partial" : "none";
    else {
      const p = P[pi];
      if (multi(p)) {
        const a = go(pi + 1, ri);
        const b = ri < route.length ? go(pi, ri + 1) : "none";
        res = a === "full" || b === "full" ? "full" : a === "partial" || b === "partial" ? "partial" : "none";
      } else if (ri < route.length) {
        const r = route[ri];
        const isParam = r.startsWith(":");
        if (r === TAIL) res = "partial";
        else if (p === "*" || /^\{\w{1,64}\}$/.test(p)) res = go(pi + 1, ri + 1);
        else if (/^\{\w{1,64}:.*\}$/.test(p)) res = next();
        else if (/[*?{}]/.test(p)) {
          if (isParam) res = next();
          else { const g = globSegment(p, r); res = g === null ? next() : g ? go(pi + 1, ri + 1) : "none"; }
        } else if (isParam) res = next();
        else res = p === r ? go(pi + 1, ri + 1) : "none";
      }
    }
    memo.set(key, res);
    return res;
  };
  return go(0, 0);
}

const IGNORING_MAX_SITES = 50;
const IGNORING_BUDGET = 200_000;
const AUTHZ_CALL = /\.\s*(authorizeHttpRequests|authorizeRequests|authorizeExchange)\s*\(/g;
const MATCHER = /\b(requestMatchers|antMatchers|mvcMatchers|regexMatchers|pathMatchers|anyRequest|anyExchange)\s*\(/g;
const DECIDER = /^\s*\.\s*(permitAll|authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|denyAll|anonymous|access|rememberMe|not|hasIpAddress)\s*\(/;

/** One matcher call's rule. `HttpMethod.X` with no pattern = every X request (`/**`); `loose` = Spring 5 ant
 *  matching (a pattern without a trailing `/**` misses `/x/` and `/x.json`, which Spring MVC 5 still serves). */
function matcherRule(jf: JFile, kind: string, open: number, decision: UrlRule["decision"], loose: boolean): UrlRule {
  const m = jf.src.masked;
  if (kind === "anyRequest" || kind === "anyExchange") return { methods: null, patterns: ["/**"], decision, loose: false };
  const args = jvmArgs(jf.src, open) ?? [];
  let methods: Method[] | null = null;
  const pats: string[] = [];
  let dynamic = args.length === 0;
  for (const a of args) {
    const t = m.slice(a.start, a.end).trim();
    const hm = /^HttpMethod\.(\w{1,16})$/.exec(t);
    if (hm) { const up = hm[1].toUpperCase(); methods = (METHODS as readonly string[]).includes(up) ? [up as Method] : []; continue; }
    const v = literalValues(jf, a);
    if (!v || kind === "regexMatchers") { dynamic = true; break; }
    pats.push(...v);
  }
  if (!dynamic && !pats.length && methods) pats.push("/**");
  if (!dynamic && !pats.length) dynamic = true;
  return { methods, patterns: dynamic ? null : pats, decision, loose };
}

/** The app's URL rules: null = no Spring Security in the app; "unknown" = present but not read (several chains, a
 *  `securityMatcher`, the Kotlin `http { }` DSL, an `ignoring()` that cannot be read, a file whose unicode escapes
 *  hide structure, or no readable rules). `web.ignoring()` paths skip the filter chain: they come first as "none". */
function springRules(files: JFile[], springSecurity: boolean): UrlRule[] | null | "unknown" {
  if (!springSecurity) return null;
  const sites: { jf: JFile; at: number; call: string }[] = [];
  let ambiguous = false;
  const ignored: UrlRule[] = [];
  // `ignoring()` reads share one budget for the whole app: at most IGNORING_MAX_SITES sites, and every walked region
  // (its real length, bracket jumps included) is charged to IGNORING_BUDGET. Past either cap the rules are "unknown".
  let igSites = 0, igBudget = IGNORING_BUDGET;
  for (const jf of files) {
    const m = jf.src.masked;
    for (const c of m.matchAll(AUTHZ_CALL)) sites.push({ jf, at: c.index! + c[0].length - 1, call: c[1] });
    if (/@(?:Profile|Conditional\w*)\b/.test(m)) ambiguous = true; // these rules are there only sometimes
    if (/\bsecurityMatchers?\s*[({]|\.requestMatchers\s*\(\s*\)\s*\.|(?<![\w.])authorize\s*\(|\bSecurityWebFilterChain\b[^\n]{0,400}\bsecurityMatcher/.test(m)) ambiguous = true;
    if (/\.\s*(authorizeHttpRequests|authorizeRequests)\s*\{/.test(m)) ambiguous = true;
    if (jf.src.opaque && /\bSecurity|\bauthorize|\bMatchers?\b|\bignoring\b/.test(m)) ambiguous = true;
    // web.ignoring().requestMatchers(...) / .antMatchers(...): those paths skip security entirely
    const igAll = [...m.matchAll(/\bignoring\b/g)].length;
    let igRead = 0;
    igSites += igAll;
    if (igSites > IGNORING_MAX_SITES) ambiguous = true;
    else for (const g of m.matchAll(/\bignoring\s*\(\s*\)/g)) {
      const start = g.index! + g[0].length;
      let e = start;
      for (; e < m.length && e < start + 20000; e++) {
        if (m[e] === "(" || m[e] === "{" || m[e] === "[") { const x = jvmClose(jf.src, e); if (x < 0) break; e = x - 1; continue; }
        if (m[e] === ";" || m[e] === "}" || m[e] === ")") break;
      }
      igBudget -= e - start;
      if (igBudget < 0) { ambiguous = true; break; }
      let n = 0;
      for (const mm of m.slice(start, e).matchAll(MATCHER)) {
        const open = start + mm.index! + mm[0].length - 1;
        const r = matcherRule(jf, mm[1], open, "none", false);
        if (!r.patterns) { ambiguous = true; break; }
        ignored.push(r); n++;
      }
      if (n) igRead++;
    }
    if (igAll !== igRead) ambiguous = true;
  }
  if (ambiguous || sites.length !== 1) return "unknown";
  const { jf, at, call } = sites[0];
  const m = jf.src.masked;
  // the rule chain: the lambda inside authorizeHttpRequests(...), or (old style, no lambda) the rest of the statement
  const close = jvmClose(jf.src, at);
  if (close < 0) return "unknown";
  let region: Span = { start: at, end: close };
  if (/^\(\s*\)/.test(m.slice(at, at + 20))) {
    let e = close;
    for (; e < m.length && e < close + 20000; e++) {
      if (m[e] === "(" || m[e] === "{" || m[e] === "[") { const x = jvmClose(jf.src, e); if (x < 0) break; e = x - 1; continue; }
      if (m[e] === ";" || m[e] === "}") break;
    }
    region = { start: close, end: e };
  }
  const rules: UrlRule[] = [...ignored];
  for (const mm of m.slice(region.start, region.end).matchAll(MATCHER)) {
    const open = region.start + mm.index! + mm[0].length - 1;
    const mclose = jvmClose(jf.src, open);
    if (mclose < 0) return "unknown";
    const dm = DECIDER.exec(m.slice(mclose, mclose + 200));
    if (!dm) continue; // a matcher with no decision after it (inside another call): not a rule
    const dopen = mclose + dm[0].length - 1;
    const dclose = jvmClose(jf.src, dopen);
    const dargs = dclose > 0 ? jf.src.code.slice(dopen, dclose) : "";
    let decision: UrlRule["decision"];
    switch (dm[1]) {
      case "permitAll": case "anonymous": decision = "none"; break;
      case "authenticated": case "fullyAuthenticated": case "rememberMe": decision = "session"; break;
      case "hasRole": case "hasAnyRole": case "hasAuthority": case "hasAnyAuthority": {
        // every argument a quoted name; admin only when every name is an admin word
        const rest = dargs.replace(/["'][^"'\n]{0,200}["']/g, "").replace(/[\s,()]/g, "");
        decision = rest === "" ? rolesDecision(quoted(dargs)) : "unknown"; break;
      }
      case "denyAll": decision = "deny"; break;
      default: decision = "unknown";
    }
    const loose = mm[1] === "antMatchers" || (call === "authorizeRequests" && mm[1] !== "mvcMatchers");
    rules.push(matcherRule(jf, mm[1], open, decision, loose));
  }
  return rules.length > ignored.length ? rules : "unknown";
}

/** First-match evaluation (Spring's order). A dynamic or partly matching rule before the match makes the answer
 *  "unknown" unless it decides the same way. */
function decide(rules: UrlRule[] | null | "unknown", method: Method, segments: string[]): Decision {
  if (rules === null) return "absent";
  if (rules === "unknown") return "unknown";
  const pending = new Set<string>();
  for (const r of rules) {
    if (r.methods && !r.methods.includes(method)) continue;
    if (!r.patterns) { pending.add(r.decision); continue; }
    let best: Match = "none";
    for (const p of r.patterns) {
      let x = matchPattern(p, segments);
      if (x === "full" && r.loose && !/(\/\*\*|\{\*\w{0,64}\})$/.test(p)) x = "partial";
      if (x === "full") { best = "full"; break; }
      if (x === "partial") best = "partial";
    }
    if (best === "partial") { pending.add(r.decision); continue; }
    if (best === "full") {
      if ([...pending].some((d) => d !== r.decision)) return "unknown";
      return r.decision === "deny" ? "unknown" : r.decision;
    }
  }
  return "unknown";
}

/** A route that answers every method (`@RequestMapping` with no method) is decided for EVERY method and keeps the
 *  weakest answer: one open method (anyRequest().permitAll() after a POST-only matcher) leaves the route open. */
const WEAKEST: Decision[] = ["none", "unknown", "absent", "session", "admin"];
function decideAny(rules: UrlRule[] | null | "unknown", segments: string[]): Decision {
  let worst = WEAKEST.length - 1;
  for (const m of METHODS) { const i = WEAKEST.indexOf(decide(rules, m, segments)); worst = Math.min(worst, i < 0 ? 1 : i); }
  return WEAKEST[worst];
}

/* ------------------------------------------------------------------ the pack ------------------------------------------------------------------ */

interface Wrap { code: string; masked: string; weak: string; ktorAuth: boolean }
const EMPTY: Wrap = { code: "", masked: "", weak: "", ktorAuth: false };
const slice = (jf: JFile, s: Span) => ({ code: jf.src.code.slice(s.start, s.end), masked: jf.src.masked.slice(s.start, s.end) });

/** Every route found during generation stops here (methods × prefixes × paths); the rest is listed as coverage. */
const MAX_EXPANDED = LIMITS.maxRoutes * 2;
const MAP_ANNO = /@(Get|Post|Put|Patch|Delete|Request)Mapping\b/g;
const KTOR_SITE = /(?<![\w.@$`])(get|post|put|patch|delete|head|options|webSocket|webSocketRaw|sse|handle)\b/g;

/** The JVM pack never throws into the mapper: any failure becomes coverage for the JVM files, and the JS / Python
 *  results are untouched. */
export function mapJvm(files: RepoFile[]): JvmMapResult {
  try { return mapJvmUnsafe(files); } catch {
    const srcs = files.filter((f) => JVM_SRC.test(f.path));
    return { detected: srcs.length > 0, found: [], uncovered: srcs.slice(0, 500).map((f) => ({ file: f.path, line: 1, reason: "mount_unresolved" as const })), app: null, depTags: [] };
  }
}

/** Which method-security families are enforced, from `@EnableMethodSecurity` (pre/post on unless switched off) and
 *  `@EnableGlobalMethodSecurity` (everything off unless `= true`), plus custom annotations meta-annotated with one. */
function methodSecurity(list: JFile[]): MethodSec {
  const out: MethodSec = { prePost: false, secured: false, jsr250: false, metaAuth: new Set() };
  for (const jf of list) {
    const m = jf.src.masked;
    for (const e of m.matchAll(/@Enable(Global|Reactive)?MethodSecurity\b/g)) {
      const k = skipWs(m, e.index! + e[0].length, Math.min(m.length, e.index! + e[0].length + 200));
      const close = m[k] === "(" ? jvmClose(jf.src, k) : -1;
      const args = close > 0 ? m.slice(k, close) : "";
      const on = (n: string) => new RegExp(`\\b${n}\\s*=\\s*true\\b`).test(args);
      const off = (n: string) => new RegExp(`\\b${n}\\s*=\\s*false\\b`).test(args);
      if (e[1] === "Global") { out.prePost ||= on("prePostEnabled"); out.secured ||= on("securedEnabled"); out.jsr250 ||= on("jsr250Enabled"); }
      else { out.prePost ||= !off("prePostEnabled"); out.secured ||= on("securedEnabled"); out.jsr250 ||= on("jsr250Enabled"); }
    }
    for (const d of m.matchAll(/@interface\s+(\w{1,64})|\bannotation\s+class\s+(\w{1,64})/g)) {
      if (/@(PreAuthorize|PostAuthorize|Secured|RolesAllowed)\b/.test(m.slice(Math.max(0, d.index! - 600), d.index!))) out.metaAuth.add(d[1] ?? d[2]);
    }
  }
  return out;
}

function mapJvmUnsafe(files: RepoFile[]): JvmMapResult {
  const names = readJvmManifests(files);
  const list = files.filter((f) => JVM_SRC.test(f.path)).map(indexFile);
  const lay = jvmLayout(names, list.flatMap((f) => f.imports));
  const detected = lay.spring || lay.ktor;
  if (!detected) return { detected, found: [], uncovered: [], app: null, depTags: [] };
  const depTags = jvmDepTags(names);
  const app = jvmAppFacts(files, names, lay);
  const all = list.map((f) => f.src.masked).join("\n");

  const rules = lay.spring ? springRules(list, lay.springSecurity) : null;
  const FILTER = /\b(class|object)\s+\w+[^{]{0,400}\b(OncePerRequestFilter|GenericFilterBean|HandlerInterceptor|WebFilter|Filter|HandlerInterceptorAdapter)\b/;
  const authyFilter = list.some((f) => FILTER.test(f.src.masked) && /auth|Auth|token|Token|jwt|Jwt|JWT|session|Session|40[13]|UNAUTHORIZED|FORBIDDEN/.test(f.src.masked));
  const ktorWeak = /\bintercept\s*\(\s*ApplicationCallPipeline\b|\bcreate(Application|RouteScoped)Plugin\s*\(/.test(all)
    && /\b(Unauthorized|Forbidden|principal|authenticate)\b/.test(all);
  const ktorRateGlobal = /\binstall\s*\(\s*RateLimit\s*\)\s*\{[\s\S]{0,2000}?\bglobal\s*\{/.test(all);
  const sig: JvmSignals = {
    globalWeak: rules === "unknown" || (rules === null && authyFilter) || ktorWeak,
    methodSecurity: methodSecurity(list),
    globalRateLimit: ktorRateGlobal,
    rateLimitAnywhere: ktorRateGlobal || [...names].some((n) => JVM_RATE_PKGS.test(n)) || JVM_RATE.test(all),
    supabaseData: app.dataStore === "supabase",
    validationPlugin: /\binstall\s*\(\s*RequestValidation\s*\)/.test(all),
  };

  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  /** offsets (`file:offset`) of mapping annotations and Ktor verbs that became a route, coverage, or a prefix. */
  const consumed = new Set<string>();
  const cover = (file: string, line: number, reason: CoverageReason, method?: string) => uncovered.push(method ? { file, line, reason, method } : { file, line, reason });
  const emit: Emit = (jf, line, method, paths, handler, sigSpan, bodyKnown, wrap, meta) => {
    let finish: ((r: JvmRoute) => HandlerFacts) | null = null;
    let h = { code: "", masked: "" };
    for (const path of paths) {
      if (found.length >= MAX_EXPANDED) { cover(jf.path, line, "mount_unresolved", method); return; }
      if (!finish) {
        h = slice(jf, handler);
        const s = sigSpan ? slice(jf, sigSpan) : { code: "", masked: "" };
        finish = jvmFactsFor({
          method, code: h.code, masked: h.masked, sigCode: s.code, sigMasked: s.masked, wrapCode: wrap.code, wrapMasked: wrap.masked,
          weakMasked: wrap.weak, annos: meta.annos, classAnnos: meta.classAnnos, privateFn: meta.privateFn, opaque: jf.src.opaque, kotlin: jf.kotlin,
          ktorAuth: wrap.ktorAuth, bodyKnown,
        }, sig);
      }
      const segments = segmentsOf(path);
      const facts = finish({ rule: meta.anyMethod ? decideAny(rules, segments) : decide(rules, method, segments), segments, shape: shapeOf(segments), params: paramNames(segments) });
      found.push({ file: jf.path, line, method, segments, code: h.code, masked: h.masked, wrappers: "", imports: jf.imports, bodyKnown, facts, lang: "jvm", ...(meta.anyMethod ? { anyMethod: true } : {}) });
    }
  };

  if (lay.spring) for (const jf of list) mapSpringFile(jf, cover, emit, consumed);
  const homes: Homes = { byClass: null, defs: new Map(), types: new Map(), routes: 0 };
  if (lay.spring) for (const jf of list) mapSpringFunctional(jf, list, homes, cover, emit);
  if (lay.ktor) mapKtor(list.filter((f) => f.kotlin), cover, emit, consumed);

  // accounting: every mapping annotation / Ktor verb is a route, coverage or a prefix. Whatever the parser missed
  // (a nested or unannotated class, an unknown lambda, a file whose brackets do not balance) is listed, never lost.
  for (const jf of list) {
    const m = jf.src.masked;
    if (lay.spring) for (const a of m.matchAll(MAP_ANNO)) if (!consumed.has(`${jf.path}:${a.index}`)) cover(jf.path, lineAt(jf.src, a.index!), "mount_unresolved");
    // Ktor: only files that build routes; a function named get/delete/handle, or a property getter, is not a verb
    if (!lay.ktor || !jf.kotlin || !/\brouting\b|\bRoute\b|(?<![\w.])route\s*\(/.test(m)) continue;
    for (const v of m.matchAll(KTOR_SITE)) {
      const at = v.index!;
      if (consumed.has(`${jf.path}:${at}`)) continue;
      if (/\bfun\s+(<[^>\n]{0,40}>\s*)?([\w.]{1,80}\.)?$/.test(m.slice(Math.max(0, at - 60), at))) continue;
      let k = skipWs(m, at + v[0].length, m.length);
      if ((v[1] === "get" || v[1] === "set") && /^\(\s*\)/.test(m.slice(k, k + 20))) continue;
      if (m[k] === "<") { const w = m.slice(k + 1, k + 201).indexOf(">"); if (w < 0) continue; k = skipWs(m, k + 1 + w + 1, m.length); } // window only: never a whole-file search per `<`
      if (m[k] === "(") { const c = jvmClose(jf.src, k); if (c < 0) { cover(jf.path, lineAt(jf.src, at), "mount_unresolved", KTOR_VERBS[v[1]]); continue; } k = skipWs(m, c, m.length); }
      if (m[k] !== "{") continue;
      cover(jf.path, lineAt(jf.src, at), "mount_unresolved", KTOR_VERBS[v[1]]);
    }
  }
  return { detected, found, uncovered, app, depTags };
}

interface Meta { annos: AnnoText[]; classAnnos: AnnoText[]; privateFn: boolean; anyMethod?: boolean }
const KTOR_META: Meta = { annos: [], classAnnos: [], privateFn: false };
type Cover = (file: string, line: number, reason: CoverageReason, method?: string) => void;
type Emit = (jf: JFile, line: number, method: Method, paths: Iterable<string>, handler: Span, sigSpan: Span | null, bodyKnown: boolean, wrap: Wrap, meta: Meta) => void;

/* ------------------------------------------------------------------ Spring ------------------------------------------------------------------ */

const MAPPINGS: Record<string, Method | null> = { GetMapping: "GET", PostMapping: "POST", PutMapping: "PUT", PatchMapping: "PATCH", DeleteMapping: "DELETE", RequestMapping: null };
const CLIENT_ANNOS = /^(FeignClient|HttpExchange|RegisterRestClient|RestClient)$/;

/** Paths of a mapping annotation: `("/x")`, `(value = ...)`, `(path = ...)`, none = [""]; null = not a literal. */
function mappingPaths(jf: JFile, a: Anno): string[] | null {
  if (!a.args) return [""];
  const args = jvmArgs(jf.src, a.args.start) ?? [];
  let pathArg: Span | null = null;
  for (const x of args) {
    const t = jf.src.masked.slice(x.start, x.end);
    const kv = /^\s*(\w+)\s*=(?!=)/.exec(t);
    if (!kv) { if (!pathArg) pathArg = x; continue; }
    if (kv[1] === "value" || kv[1] === "path") pathArg = { start: x.start + kv[0].length, end: x.end };
  }
  if (!pathArg) return [""];
  const v = literalValues(jf, pathArg);
  return v && v.length ? v : v ? [""] : null;
}

/** Methods of a mapping: the shortcut's own, or `method = RequestMethod.X` / `{...}` / `[...]`; null = none named. */
function mappingMethods(jf: JFile, a: Anno): string[] | null {
  const fixed = MAPPINGS[a.name];
  if (fixed) return [fixed];
  if (!a.args) return null;
  for (const x of jvmArgs(jf.src, a.args.start) ?? []) {
    const t = jf.src.masked.slice(x.start, x.end);
    if (!/^\s*method\s*=(?!=)/.test(t)) continue;
    const ms = [...t.matchAll(/\bRequestMethod\.(\w+)/g)].map((y) => y[1].toUpperCase());
    return ms.length ? ms : ["?"];
  }
  return null;
}

const annoText = (jf: JFile, a: Anno): AnnoText => ({ name: a.name, args: a.args ? jf.src.code.slice(a.args.start, a.args.end) : "" });

function mapSpringFile(jf: JFile, cover: Cover, emit: Emit, consumed: Set<string>): void {
  const line = (at: number) => lineAt(jf.src, at);
  const take = (at: number) => consumed.add(`${jf.path}:${at}`);
  const seen = new Set<number>();
  const annoSeen = new Set<number>();
  const visit = (start: number, end: number, depth: number, max = Infinity) => {
    for (const cls of scanDecls(jf, start, end, max)) {
      if (cls.kind !== "class" || !cls.body || seen.has(cls.start)) continue;
      seen.add(cls.start);
      for (const a of cls.annos) annoSeen.add(a.at);
      const names = cls.annos.map((a) => a.name);
      if (names.some((n) => CLIENT_ANNOS.test(n))) {
        // a client (Feign, HTTP interface): its mappings are calls out, never routes
        for (const a of jf.src.masked.slice(cls.start, cls.end).matchAll(MAP_ANNO)) take(cls.start + a.index!);
        continue;
      }
      const controller = names.some((n) => n === "RestController" || n === "Controller");
      const classMap = cls.annos.find((a) => a.name === "RequestMapping");
      if (classMap) take(classMap.at);
      const prefixes = classMap ? mappingPaths(jf, classMap) : [""];
      const wrapSpan: Span = { start: cls.start, end: cls.body.start };
      const w = slice(jf, wrapSpan);
      const wrap: Wrap = { code: w.code, masked: w.masked, weak: "", ktorAuth: false };
      const classAnnos = cls.annos.map((a) => annoText(jf, a));
      for (const d of scanDecls(jf, cls.body.start + 1, cls.body.end - 1)) {
        if (d.kind === "class") { if (depth < 8) visit(d.start, d.end, depth + 1); continue; }
        const mapping = d.annos.find((a) => a.name in MAPPINGS);
        if (!mapping) continue;
        take(mapping.at);
        const at = line(mapping.at);
        const listed = mappingMethods(jf, mapping);
        const paths = mappingPaths(jf, mapping);
        if (!controller) { cover(jf.path, at, "mount_unresolved"); continue; }
        // @RequestMapping with no method answers every method, POST included: checked as a POST route (not dropped)
        const anyMethod = !listed;
        const methods = listed ?? ["POST"];
        if (prefixes === null || paths === null) { for (const mm of methods) cover(jf.path, at, "dynamic_path", mm); continue; }
        const handler: Span = { start: d.start, end: d.body ? d.body.end : d.end };
        const sigSpan: Span = { start: d.header.start, end: d.body ? d.body.start : d.end };
        const meta: Meta = {
          annos: d.annos.map((a) => annoText(jf, a)), classAnnos,
          privateFn: /\bprivate\b/.test(jf.src.masked.slice(d.header.start, d.params ? d.params.start : d.header.end)),
          ...(anyMethod ? { anyMethod } : {}),
        };
        for (const mm of methods) {
          if (!(METHODS as readonly string[]).includes(mm)) { cover(jf.path, at, "unsupported_method", mm === "?" ? undefined : mm); continue; }
          const gen = function* () { for (const pre of prefixes) for (const p of paths) yield joinPath(pre, p); };
          emit(jf, at, mm as Method, gen(), handler, sigSpan, !!d.body, wrap, meta);
        }
      }
    }
  };
  visit(0, jf.src.masked.length, 0);
  // a controller nested in a class that has no annotations of its own (`public class Outer { @RestController static
  // class Inner { } }`): read it from its own annotation (one declaration each, so the walk stays linear)
  const m = jf.src.masked;
  let extra = 0;
  for (const c of m.matchAll(/@(RestController|Controller)\b/g)) {
    if (annoSeen.has(c.index!) || ++extra > 200) continue;
    // back up over whole-line annotations stacked above it, so the declaration starts at its first annotation
    let at = c.index!;
    for (let n = 0; n < 20; n++) {
      const ls = m.lastIndexOf("\n", at - 1) + 1;
      if (/\S/.test(m.slice(ls, at)) || ls === 0) break;
      const ps = m.lastIndexOf("\n", ls - 2) + 1;
      const prev = m.slice(ps, ls - 1);
      if (!/^\s*@[A-Za-z_][\w.]*(\s*\([^()\n]*\))?\s*$/.test(prev)) break;
      at = ps + prev.length - prev.trimStart().length;
    }
    // a class-level mapping we could not line up stays with the accounting pass (coverage), never a wrong prefix
    if (at === c.index! && /@RequestMapping\b/.test(m.slice(Math.max(0, at - 400), at))) continue;
    visit(at, m.length, 1, 1);
  }
}

/* ------------------------------------------------------------------ Ktor ------------------------------------------------------------------ */

const KTOR_VERBS: Record<string, string> = { get: "GET", post: "POST", put: "PUT", patch: "PATCH", delete: "DELETE", head: "HEAD", options: "OPTIONS" };
const KTOR_SOCKETS = /^(webSocket|webSocketRaw|sse)$/;
const KTOR_SCOPES = /^(if|else|run|apply|also|let|with|when|try)$/;

interface Ext { jf: JFile; name: string; body: Span; callers: number; walked: boolean }

/** Spring's functional routes: `@Bean RouterFunction<ServerResponse> r(H h) { return route().GET("/x", h::list).build(); }`,
 *  `route(GET("/x"), h::list).andRoute(...)`, under `.path("/p", b -> ...)` / `.nest(path("/p"), ...)`. A builder in a method
 *  Spring does not publish itself (no `@Bean`) is put somewhere by the repo's own code, so its path is not known: listed. */
/** read once per run: the files each class is written in, the methods of a file, the type of a name in a file. */
interface Homes { byClass: Map<string, JFile[]> | null; defs: Map<JFile, Map<string, number[]>>; types: Map<JFile, Map<string, string>>; routes: number }
function mapSpringFunctional(jf: JFile, all: JFile[], homes: Homes, cover: Cover, emit: Emit): void {
  if (!jf.imports.some((i) => /^org\.springframework\.web\.(reactive|servlet)\.function\b/.test(i))) return;
  const m = jf.src.masked;
  if (!/\bRouterFunctions?\b/.test(m)) return;
  const VERB = "GET|POST|PUT|PATCH|DELETE";
  const argsAt = (open: number): { spans: Span[]; end: number } | null => {
    const close = jvmClose(jf.src, open);
    if (close < 0) return null;
    const spans: Span[] = [];
    let from = open + 1;
    for (let k = open + 1; k < close - 1; k++) {
      const c = m[k];
      if (c === "(" || c === "[" || c === "{") { const e = jvmClose(jf.src, k); if (e < 0) return null; k = e - 1; }
      else if (c === ",") { spans.push({ start: from, end: k }); from = k + 1; }
    }
    if (m.slice(from, close - 1).trim()) spans.push({ start: from, end: close - 1 });
    return { spans, end: close };
  };
  const lit = (s: Span): string | null => { const v = literalValues(jf, s); return v && v.length === 1 ? v[0] : null; };
  const classesOf = () => {
    if (!homes.byClass) { homes.byClass = new Map(); for (const f of all) for (const n of new Set([...f.src.masked.matchAll(/\bclass[ \t]+(\w+)/g)].map((x) => x[1]!))) homes.byClass.set(n, [...(homes.byClass.get(n) ?? []), f].slice(0, 2)); }
    return homes.byClass;
  };
  const defsOf = (f: JFile) => {
    let d = homes.defs.get(f);
    if (!d) { d = new Map(); for (const x of f.src.masked.matchAll(/[\w>\]][ \t\n]+(\w+)[ \t]*\(/g)) { const l = d.get(x[1]!) ?? []; if (l.length < 9) l.push(x.index! + x[0].length - 1); d.set(x[1]!, l); } homes.defs.set(f, d); }
    return d;
  };
  const typesOf = (f: JFile) => {
    let t = homes.types.get(f);
    if (!t) { t = new Map(); for (const x of f.src.masked.matchAll(/\b([A-Z]\w*)(?:<[^<>]{0,80}>)?[ \t\n]+(\w+)[ \t]*[,;)=]/g)) if (!t.has(x[2]!)) t.set(x[2]!, x[1]!); homes.types.set(f, t); }
    return t;
  };
  // the groups: every route inside the parentheses of one is under its path; one whose path is not plain hides them
  const groups: { at: Span; prefix: string | null }[] = [];
  for (const g of m.matchAll(/(?:\.\s*path|\bnest)\s*\(/g)) {
    const a = argsAt(g.index! + g[0].length - 1);
    if (!a || a.spans.length < 2) continue;
    const first = a.spans[0], t = m.slice(first.start, first.end);
    const inner = /^\s*(?:RequestPredicates\s*\.\s*)?path\s*\(/.exec(t);
    const plain = inner ? argsAt(first.start + inner[0].length - 1) : null;
    const prefix = inner ? (plain && plain.spans.length === 1 && m.slice(plain.end, first.end).trim() === "" ? lit(plain.spans[0]) : null)
      : /^\s*(?:RequestPredicates\s*\.\s*)?(?:accept|contentType)\s*\([^()]*\)\s*$/.test(t) ? "" : lit(first);
    groups.push({ at: { start: g.index!, end: a.end }, prefix });
  }
  /** is `at` inside a method that carries @Bean? (the nearest one above whose body holds it) */
  const beans: Span[] = [];
  for (const b of m.matchAll(/@Bean\b/g)) {
    const near = m.slice(b.index!, b.index! + 2_000), par = near.indexOf(")"); // the signature: never more than this is read
    const br = par < 0 ? -1 : near.indexOf("{", par), brace = br < 0 ? -1 : b.index! + br;
    const e = brace < 0 || !/\bRouterFunction\b/.test(near.slice(0, br)) ? -1 : jvmClose(jf.src, brace);
    if (e > 0) beans.push({ start: b.index!, end: e });
  }
  const add = (at: number, method: Method, path: Span | null | undefined, handler: Span | undefined, bean: Span | undefined) => {
    const line = lineAt(jf.src, at);
    if (++homes.routes > MAX_EXPANDED) { cover(jf.path, line, "mount_unresolved", method); return; }
    const p = path === null ? "" : path ? lit(path) : null;
    if (p === null) { cover(jf.path, line, "dynamic_path", method); return; }
    const over = groups.filter((g) => g.at.start < at && at < g.at.end).sort((x, y) => x.at.start - y.at.start);
    if (!bean || over.some((g) => g.prefix === null)) { cover(jf.path, line, "mount_unresolved", method); return; }
    const full = joinPath(...over.map((g) => g.prefix!), p);
    const wrap = { code: "", masked: "", weak: /\.\s*(?:filter|before)\s*\(/.test(m.slice(bean.start, bean.end)) ? "auth" : "", ktorAuth: false } as Parameters<Emit>[7];
    const meta = { annos: [], classAnnos: [], privateFn: false, anyMethod: false } as unknown as Parameters<Emit>[8];
    const t = handler ? m.slice(handler.start, handler.end).trim() : "";
    const ref = /^(\w+)\s*::\s*(\w+)$/.exec(t);
    if (handler && /->/.test(t)) { emit(jf, line, method, [full], handler, null, true, wrap, meta); return; }
    if (ref) {
      // `this::list` is a method of this file; `h::list` one of the class the parameter or field `h` has
      const type = ref[1] === "this" ? null : typesOf(jf).get(ref[1]!) ?? (/^[A-Z]/.test(ref[1]) ? ref[1] : undefined);
      const at1 = type === null ? [jf] : type ? classesOf().get(type) ?? [] : [];
      if (at1.length === 1) {
        const h = at1[0]!, hm = h.src.masked;
        const defs = (defsOf(h).get(ref[2]!) ?? []).slice(0, 8).map((o) => { const c = jvmClose(h.src, o); const b = c < 0 ? null : /^\s*(?:throws\s+[\w.,\s]{1,200})?\{/.exec(hm.slice(c, c + 300)); const e = b ? jvmClose(h.src, c + b[0].length - 1) : -1; return e > 0 ? { start: hm.lastIndexOf(ref[2]!, o), end: e, sig: { start: o, end: c } } : null; }).filter((d) => d !== null);
        if (defs.length === 1) { emit(h, h === jf ? line : lineAt(h.src, defs[0].start), method, [full], defs[0], defs[0].sig, true, wrap, meta); return; }
      }
    }
    emit(jf, line, method, [full], { start: at, end: at }, null, false, wrap, meta);
  };
  const beanOf = (at: number) => beans.find((b) => b.start < at && at < b.end);
  for (const v of m.matchAll(new RegExp(`\\.\\s*(${VERB})\\s*\\(`, "g"))) {
    if (/\bRequestPredicates\s*$/.test(m.slice(Math.max(0, v.index! - 40), v.index!))) continue;
    const a = argsAt(v.index! + v[0].length - 1);
    if (!a || a.spans.length === 0) continue;
    const at = v.index! + v[0].indexOf(v[1]);
    // `.GET(h::list)`: a handler alone answers at the path of its group
    if (a.spans.length === 1) { if (/::|->/.test(m.slice(a.spans[0]!.start, a.spans[0]!.end))) add(at, v[1] as Method, null, a.spans[0], beanOf(at)); continue; }
    add(at, v[1] as Method, a.spans[0], a.spans.slice(1).find((x) => /::|->/.test(m.slice(x.start, x.end))), beanOf(at));
  }
  // Kotlin's `router { GET("/x", h::list) }` and `coRouter { "/p".nest { ... } }`: not read, so each verb is listed
  let past = 0;
  for (const d of m.matchAll(/(?<![\w.])(?:coRouter|router)\s*\{/g)) {
    if (d.index! < past) continue; // inside a block that was listed already
    const end = jvmClose(jf.src, d.index! + d[0].length - 1);
    if (end < 0) continue;
    past = end;
    for (const v of m.slice(d.index!, end).matchAll(/(?<![\w.])(GET|POST|PUT|PATCH|DELETE)\s*\(/g)) { if (++homes.routes > MAX_EXPANDED) break; cover(jf.path, lineAt(jf.src, d.index! + v.index!), "mount_unresolved", v[1]); }
  }
  for (const v of m.matchAll(/\b(?:route|andRoute)\s*\(/g)) {
    const a = argsAt(v.index! + v[0].length - 1);
    if (!a || a.spans.length !== 2) continue;
    const p = new RegExp(`^\\s*(?:RequestPredicates\\s*\\.\\s*)?(${VERB})\\s*\\(`).exec(m.slice(a.spans[0].start, a.spans[0].end));
    if (!p) { cover(jf.path, lineAt(jf.src, v.index!), "mount_unresolved"); continue; }
    const pa = argsAt(a.spans[0].start + p[0].length - 1);
    add(a.spans[0].start + p[0].indexOf(p[1]), p[1] as Method, pa?.spans[0], a.spans[1], beanOf(v.index!));
  }
}

function mapKtor(files: JFile[], cover: Cover, emit: Emit, consumed: Set<string>): void {
  // `fun Route.name()` extensions and how many places call them
  const exts = new Map<string, Ext>();
  const dup = new Set<string>();
  const every: Ext[] = [];
  for (const jf of files) {
    for (const m of jf.src.masked.matchAll(/\bfun\s+Route\s*\.\s*(\w+)\s*\(/g)) {
      const d = parseDecl(jf, m.index!, jf.src.masked.length);
      if (!d.body || d.body.start >= d.body.end || jf.src.masked[d.body.start] !== "{") continue;
      if (exts.has(m[1])) dup.add(m[1]);
      const e: Ext = { jf, name: m[1], body: d.body, callers: 0, walked: false };
      exts.set(m[1], e);
      every.push(e);
    }
  }
  for (const jf of files) {
    for (const m of jf.src.masked.matchAll(/(?<![\w.])(\w+)\s*\(\s*\)/g)) {
      const e = exts.get(m[1]);
      if (e && !/\bfun\s+Route\s*\.\s*$/.test(jf.src.masked.slice(Math.max(0, m.index! - 40), m.index!))) e.callers++;
    }
  }
  let budget = WALK_BUDGET;

  const walk = (jf: JFile, start: number, end: number, prefix: string | null, why: CoverageReason, wrap: Wrap, depth: number, verb: string | null = null) => {
    if (depth > 12 || --budget < 0) return;
    const m = jf.src.masked;
    const line = (at: number) => lineAt(jf.src, at);
    // interceptors and plugins installed in this block may refuse requests: they block a "none" for its routes
    for (const x of m.slice(start, end).matchAll(/\b(intercept|install)\s*\(/g)) {
      const o = start + x.index! + x[0].length - 1;
      const c = jvmClose(jf.src, o);
      let e = c;
      const after = c > 0 ? skipWs(m, c, end) : -1;
      if (after > 0 && m[after] === "{") e = jvmClose(jf.src, after);
      if (e > 0) wrap = { ...wrap, weak: wrap.weak + "\n" + m.slice(o, e) };
    }
    for (let i = start; i < end;) {
      const c = m[i];
      if (c === "(" || c === "[" || c === "{") { const e = jvmClose(jf.src, i); if (e < 0 || e > end) return; i = e; continue; }
      if (!/[A-Za-z_]/.test(c) || isWord(m[i - 1]) || m[i - 1] === "." || m[i - 1] === "@") { i++; continue; }
      const id = /^(\w+)\s*(<[^>\n]{0,200}>)?\s*/.exec(m.slice(i, i + 260));
      if (!id) { i++; continue; }
      const name = id[1];
      let k = i + id[0].length;
      let args: Span | null = null;
      if (m[k] === "(") { const e = jvmClose(jf.src, k); if (e < 0 || e > end) { i = k + 1; continue; } args = { start: k, end: e }; k = skipWs(m, e, end); }
      const lambda: Span | null = m[k] === "{" ? (() => { const e = jvmClose(jf.src, k); return e > 0 && e <= end ? { start: k, end: e } : null; })() : null;
      const next = lambda ? lambda.end : args ? args.end : i + name.length;
      const at = line(i);
      const positional = args ? (jvmArgs(jf.src, args.start) ?? []).filter((a) => !/^\s*\w+\s*=(?!=)/.test(m.slice(a.start, a.end))) : [];
      const pathOf = (): string | null | undefined => {
        if (!positional.length) return "";
        const v = literalValues(jf, positional[0]);
        return v && v.length === 1 ? v[0] : null;
      };
      const httpMethod = (a: Span | undefined) => { const x = a ? /^\s*HttpMethod\.(\w{1,16})\s*$/.exec(m.slice(a.start, a.end)) : null; return x ? x[1].toUpperCase() : null; };
      if (name === "handle" && lambda) {
        consumed.add(`${jf.path}:${i}`);
        if (!verb) { cover(jf.path, at, prefix === null ? why : "any_method"); i = next; continue; }
        if (!(METHODS as readonly string[]).includes(verb)) { cover(jf.path, at, "unsupported_method", verb); i = next; continue; }
        if (prefix === null) { cover(jf.path, at, why, verb); i = next; continue; }
        emit(jf, at, verb as Method, [prefix], { start: i, end: lambda.end }, args, true, wrap, KTOR_META);
        i = next; continue;
      }
      if (name === "method" && lambda && positional.length === 1) {
        const v = httpMethod(positional[0]);
        walk(jf, lambda.start + 1, lambda.end - 1, v ? prefix : null, v ? why : "dynamic_method", wrap, depth + 1, v);
        i = next; continue;
      }
      if (name in KTOR_VERBS && lambda) {
        consumed.add(`${jf.path}:${i}`);
        const verb = KTOR_VERBS[name];
        if (id[2]) { cover(jf.path, at, "dynamic_path", verb); i = next; continue; } // type-safe resources: get<Res> { }
        if (!(METHODS as readonly string[]).includes(verb)) { cover(jf.path, at, "unsupported_method", verb); i = next; continue; }
        if (positional.length > 1) { cover(jf.path, at, "dynamic_method", verb); i = next; continue; }
        const p = pathOf();
        if (prefix === null) { cover(jf.path, at, why, verb); i = next; continue; }
        if (p === null || p === undefined) { cover(jf.path, at, "dynamic_path", verb); i = next; continue; }
        emit(jf, at, verb as Method, [joinPath(prefix, p)], { start: i, end: lambda.end }, args, true, wrap, KTOR_META);
        i = next; continue;
      }
      if (KTOR_SOCKETS.test(name) && lambda) { consumed.add(`${jf.path}:${i}`); cover(jf.path, at, "unsupported_method", name === "sse" ? "SSE" : "WEBSOCKET"); i = next; continue; }
      if (name === "route" && lambda) {
        const rv = positional.length === 2 ? httpMethod(positional[1]) : null;
        if (rv) {
          const p = pathOf();
          walk(jf, lambda.start + 1, lambda.end - 1, p === null || p === undefined || prefix === null ? null : joinPath(prefix, p), p === null || p === undefined ? "dynamic_path" : why, wrap, depth + 1, rv);
          i = next; continue;
        }
        if (positional.length !== 1) { walk(jf, lambda.start + 1, lambda.end - 1, null, "dynamic_method", wrap, depth + 1); i = next; continue; }
        const p = pathOf();
        if (p === null || p === undefined) walk(jf, lambda.start + 1, lambda.end - 1, null, "dynamic_path", wrap, depth + 1);
        else walk(jf, lambda.start + 1, lambda.end - 1, prefix === null ? null : joinPath(prefix, p), why, wrap, depth + 1);
        i = next; continue;
      }
      if (name === "authenticate" && lambda) {
        const head = slice(jf, { start: i, end: lambda.start });
        // required only with no `optional` / `strategy` argument, or `optional = false`, or a required strategy
        const optional = (/\boptional\s*=/.test(head.masked) && !/\boptional\s*=\s*false\b/.test(head.masked))
          || (/\bstrategy\s*=/.test(head.masked) && !/\bstrategy\s*=\s*AuthenticationStrategy\s*\.\s*(FirstSuccessful|Required)\b/.test(head.masked));
        const w: Wrap = optional ? { ...wrap, weak: wrap.weak + "\n" + head.masked } : { code: wrap.code + "\n" + head.code, masked: wrap.masked + "\n" + head.masked, weak: wrap.weak, ktorAuth: true };
        walk(jf, lambda.start + 1, lambda.end - 1, prefix, why, w, depth + 1, verb);
        i = next; continue;
      }
      if ((name === "rateLimit" || KTOR_SCOPES.test(name)) && lambda) {
        const head = slice(jf, { start: i, end: lambda.start });
        walk(jf, lambda.start + 1, lambda.end - 1, prefix, why, { ...wrap, code: wrap.code + "\n" + head.code, masked: wrap.masked + "\n" + head.masked }, depth + 1, verb);
        i = next; continue;
      }
      const ext = exts.get(name);
      if (ext && args && !lambda && positional.length === 0 && !dup.has(name)) {
        if (ext.callers === 1 && !ext.walked) { ext.walked = true; walk(ext.jf, ext.body.start + 1, ext.body.end - 1, prefix, why, wrap, depth + 1); }
        i = next; continue;
      }
      // any other call with a trailing lambda (`withRole(ADMIN) { }`, a custom DSL): its routes are listed, never dropped
      if (lambda && !(name === "install" || name === "intercept")) { walk(jf, lambda.start + 1, lambda.end - 1, null, "mount_unresolved", wrap, depth + 1); i = next; continue; }
      i = next > i ? next : i + 1;
    }
  };

  for (const jf of files) {
    for (const r of jf.src.masked.matchAll(/(?<![\w])routing\s*\{/g)) {
      const open = r.index! + r[0].length - 1;
      const close = jvmClose(jf.src, open);
      if (close > 0) walk(jf, open + 1, close - 1, "", "mount_unresolved", EMPTY, 0);
    }
  }
  // an extension nobody calls, or called from several places: its routes are listed, never dropped
  for (const e of every.sort((a, b) => (a.jf.path < b.jf.path ? -1 : a.jf.path > b.jf.path ? 1 : a.body.start - b.body.start))) {
    if (!e.walked) { e.walked = true; walk(e.jf, e.body.start + 1, e.body.end - 1, null, "mount_unresolved", EMPTY, 0); }
  }
}
