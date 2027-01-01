/**
 * .NET language pack for the XWatch mapper: ASP.NET Core minimal APIs (`MapGet` / `MapPost` / … / `MapMethods`,
 * `MapGroup` prefixes, endpoint conventions such as `.RequireAuthorization()` / `.AllowAnonymous()`) and controllers
 * (`[Route]` on the class and the action with `[controller]` / `[action]` tokens, `[Http*("…")]`, `[Authorize]` /
 * `[AllowAnonymous]` at class or action level, inherited from a base controller read in the repo), plus app-wide guards
 * (a fallback policy requiring a signed-in user, a global AuthorizeFilter, `MapControllers().RequireAuthorization()`).
 * Reads files only; runs nothing; no network.
 *
 * Output is the same as the JS finders: FoundRoute (with its facts already worked out) and CoverageEntry for every route
 * candidate it could not summarise, so the mapper's invariant "every route summarised or listed as not understood"
 * holds. Schema v1 has no .NET framework names, so the app facts say framework "unknown".
 */
import { first } from "../../limits.ts";
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method } from "../../summary-v1.ts";
import { METHODS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { lineAt, literalAt } from "../../source.ts";
import { prepareCs, bracketTable, splitTop, skipWs, skipWsBack, condIn } from "./source.ts";
import type { CsSource } from "./source.ts";
import { readCsproj, netDepTags, netDetected, netAppFacts, NET_RATE_PKGS } from "./manifest.ts";
import { netHandlerFacts, policyName, validatedTypes, attrsOf, NET_RATE_ANYWHERE, NET_GLOBAL_RATE } from "./facts.ts";
import type { NetSignals } from "./facts.ts";

export interface NetMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  /** wire dependency tags (schema-v1 DEPS members). */
  depTags: string[];
  rateLimitAnywhere: boolean;
}

interface CsFile { path: string; src: CsSource; pair: Int32Array; usings: string[]; ns: string; project: string; scope?: Int32Array }
/** code + masked text that may give a guard; `weak` = masked text that may only block a "none"; `cond` = some of it
 *  sits in an #if group. */
interface Wrap { code: string; masked: string; weak?: string; cond?: boolean }
type Mount = { ok: true; prefix: string; wrap: Wrap } | { ok: false; reason: CoverageReason };
interface ClassInfo { file: CsFile; name: string; base: string | null; attrs: Wrap; abstract: boolean; partial: boolean; mods: string; open: number; close: number; nameAt: number }

/** hops while following one receiver (each group, chain call and call site is one or two hops). */
const MAX_DEPTH = 32;
/** receiver resolutions in one map (groups of groups, extension-method call sites): past it, unresolved. */
const RESOLVE_BUDGET = 5000;
const VERBS: Record<string, Method> = { MapGet: "GET", MapPost: "POST", MapPut: "PUT", MapPatch: "PATCH", MapDelete: "DELETE" };
const HTTP_ATTR: Record<string, string> = { HttpGet: "GET", HttpPost: "POST", HttpPut: "PUT", HttpPatch: "PATCH", HttpDelete: "DELETE", HttpHead: "HEAD", HttpOptions: "OPTIONS" };
/** endpoints the framework serves itself (SignalR hubs, health checks, gRPC, Razor Pages, Identity API, OpenAPI …). */
const FRAMEWORK_OWNED = /^Map(Hub|HealthChecks|GrpcService|RazorPages|IdentityApi|OpenApi|Swagger\w*|StaticAssets|BlazorHub|RazorComponents)$/;
const MAP_CALL = /\.\s*(Map(?:Get|Post|Put|Patch|Delete|Methods|Fallback|Hub|HealthChecks|GrpcService|RazorPages|IdentityApi|OpenApi|Swagger\w*|StaticAssets|BlazorHub|RazorComponents)?)\s*(<[^<>()]{0,200}>)?\s*\(/g;
const ROOT_CALL = /^(Build|Create|CreateBuilder|CreateSlimBuilder|CreateEmptyBuilder)$/;
const CONVENTION = /^(RequireAuthorization|AllowAnonymous|RequireRateLimiting|DisableRateLimiting|AddEndpointFilter\w*|RequireHost|RequireCors|WithMetadata)$/;
/** a convention method whose name says it may check sign-in (`api.RequireApiKey()`): kept in the wrap. */
const AUTHISH_NAME = /auth|login|token|jwt|api_?key|permission|role|guard|protect|admin|secure|policy|user|claim|session|signature/i;
const ENDPOINT_TYPES = /^(IEndpointRouteBuilder|WebApplication|RouteGroupBuilder|IApplicationBuilder)$/;

const text = (f: CsFile, a: number, b: number): Wrap => ({ code: f.src.code.slice(a, b), masked: f.src.masked.slice(a, b), cond: condIn(f.src, a, b) });
/** a handler: `cond` only when its own leading attributes sit in an #if group (an #if inside the body is not a guard). */
const handlerText = (f: CsFile, a: number, b: number): Wrap => {
  const w = text(f, a, b);
  return { ...w, cond: w.cond && condIn(f.src, a, a + attrsOf(w.masked).length) };
};
const addWrap = (a: Wrap, b: Wrap): Wrap => ({ code: a.code + "\n" + b.code, masked: a.masked + "\n" + b.masked,
  weak: (a.weak ?? "") + "\n" + (b.weak ?? ""), cond: !!(a.cond || b.cond) });
const EMPTY: Wrap = { code: "", masked: "" };
const dirOf = (p: string) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");

function indexFile(f: RepoFile, project: string): CsFile {
  const src = prepareCs(f.text);
  const usings = [...src.masked.matchAll(/^[ \t]*(?:global\s+)?using\s+(?:static\s+)?([\w.]{1,200})\s*;/gm)].map((m) => m[1]);
  const ns = /^[ \t]*namespace\s+([\w.]{1,200})/m.exec(src.masked)?.[1] ?? "";
  return { path: f.path, src, pair: bracketTable(src.masked), usings, ns, project };
}

const CONTROL_PAREN = /\b(if|for|foreach|while|using|lock|switch|catch|fixed)\s*$/;
const CONTROL_WORD = /\b(else|try|finally|do|checked|unchecked|unsafe)\s*$/;
/**
 * For each offset, the `{` that opens its scope (a method, local function, lambda, class or namespace body; -1 = top
 * level). Blocks of if / for / while / using / try / … and bare blocks belong to the scope around them. One linear pass,
 * computed only for files a resolution touches.
 */
function scopes(f: CsFile): Int32Array {
  if (f.scope) return f.scope;
  const m = f.src.masked;
  const sc = new Int32Array(m.length);
  const stack: number[] = [];
  const top = () => (stack.length ? stack[stack.length - 1] : -1);
  for (let k = 0; k < m.length; k++) {
    const c = m[k];
    if (c === "{" && f.pair[k] > k) {
      sc[k] = top();
      const j = skipWsBack(m, k);
      const control = m[j - 1] === ")" && f.pair[j - 1] >= 0 ? CONTROL_PAREN.test(m.slice(Math.max(0, f.pair[j - 1] - 24), f.pair[j - 1]))
        : j === 0 || "{};".includes(m[j - 1]) || CONTROL_WORD.test(m.slice(Math.max(0, j - 12), j));
      stack.push(control ? top() : k);
      continue;
    }
    if (c === "}" && f.pair[k] >= 0 && f.pair[k] < k) stack.pop();
    sc[k] = top();
  }
  f.scope = sc;
  return sc;
}
const scopeSpan = (f: CsFile, s: number): [number, number] => (s < 0 ? [0, f.src.masked.length] : [s, f.pair[s]]);

/** Where a declaration starts (its attributes, modifiers and return type), walking back from its name to the end of
 *  the previous member or statement: multi-line attribute lists are kept whatever the line layout. */
function declStart(f: CsFile, at: number): number { return declGap(f, at)[1]; }
/** [end of the previous member, first character of this declaration]. */
function declGap(f: CsFile, at: number): [number, number] {
  const m = f.src.masked;
  let k = at;
  for (let n = 0; k > 0 && n < 4000; n++) {
    const c = m[k - 1];
    if ((c === ")" || c === "]") && f.pair[k - 1] >= 0 && f.pair[k - 1] < k - 1) { k = f.pair[k - 1]; continue; }
    if (c === ";" || c === "{" || c === "}") break;
    k--;
  }
  return [k, skipWs(m, k)];
}

/** Every `partial` part of a class with the same name in the same namespace, merged (attributes, base, modifiers). */
function mergeParts(parts: ClassInfo[]): ClassInfo {
  const c = parts[0];
  if (parts.length === 1) return c;
  return { ...c, base: parts.map((p) => p.base).find(Boolean) ?? null, mods: parts.map((p) => p.mods).join(" "),
    abstract: parts.some((p) => p.abstract), attrs: parts.reduce((w, p) => addWrap(w, p.attrs), EMPTY) };
}
function partsOf(list: ClassInfo[], c: ClassInfo): ClassInfo[] {
  return c.partial ? list.filter((p) => p.partial && p.file.ns === c.file.ns) : [c];
}

/** A plain string literal that is the whole argument, or null (interpolated, a constant, an expression). */
function argLiteral(f: CsFile, a: { start: number; end: number }): string | null {
  const L = literalAt(f.src, a.start);
  if (!L || L.hasExpr) return null;
  if (f.src.masked.slice(L.end, a.end).trim() !== "") return null;
  return L.value;
}

/** The `>` closing the generic argument list opened at `lt`, counting nested `<…>`; -1 when it does not close
 *  within 200 characters. */
function angleEnd(m: string, lt: number): number {
  let depth = 0;
  const lim = Math.min(m.length, lt + 201);
  for (let k = lt; k < lim; k++) {
    if (m[k] === "<") depth++;
    else if (m[k] === ">" && --depth === 0) return k;
  }
  return -1;
}

/** Endpoint-convention calls chained after the call whose ")" is at `close`: `.RequireAuthorization().WithName(...)`. */
function chainAfter(f: CsFile, close: number): { end: number; wrap: Wrap } {
  const m = f.src.masked;
  let k = close + 1;
  for (let n = 0; n < 64; n++) {
    let j = skipWs(m, k);
    if (m[j] !== ".") break;
    j = skipWs(m, j + 1);
    const id = /^\w+/.exec(m.slice(j, j + 200));
    if (!id) break;
    j = skipWs(m, j + id[0].length);
    if (m[j] === "<") { const gt = angleEnd(m, j); if (gt < 0) break; j = skipWs(m, gt + 1); }
    if (m[j] !== "(" || f.pair[j] < 0) break;
    k = f.pair[j] + 1;
  }
  return { end: k, wrap: text(f, close + 1, k) };
}

/** Index of the `;` ending the statement that starts at k (brackets skipped), bounded. */
function statementEnd(f: CsFile, k: number, limit = 4000): number {
  const m = f.src.masked;
  for (let e = k; e < m.length && e < k + limit; e++) {
    const c = m[e];
    if ((c === "(" || c === "[" || c === "{") && f.pair[e] > e) { e = f.pair[e]; continue; }
    if (c === ";" || c === "}") return e;
  }
  return -1;
}

/** `[...]` attribute lists and modifiers right before `idx` (a declaration keyword or name). */
function attrsBefore(f: CsFile, idx: number): { start: number; spans: [number, number][]; mods: string } {
  const m = f.src.masked;
  const spans: [number, number][] = [];
  let k = idx;
  let mods = "";
  for (let n = 0; n < 64; n++) {
    k = skipWsBack(m, k);
    if (m[k - 1] === "]") { const o = f.pair[k - 1]; if (o < 0) break; spans.unshift([o, k]); k = o; continue; }
    const w = /\b(public|internal|sealed|abstract|static|partial|private|protected|file|unsafe|new|readonly|async|virtual|override)$/.exec(m.slice(Math.max(0, k - 20), k));
    if (w) { mods += " " + w[1]; k -= w[1].length; continue; }
    break;
  }
  return { start: spans.length ? spans[0][0] : idx, spans, mods };
}

class Repo {
  files: CsFile[];
  classes = new Map<string, ClassInfo[]>();
  budget = RESOLVE_BUDGET;
  /** the one-pass call index hit its cap in this file: lookups after that are never trusted. */
  truncatedAt: CsFile | null = null;
  private calls: Map<string, { f: CsFile; at: number; open: number }[]> | null = null;
  private methodMemo = new Map<string, Wrap | null>();
  private convMemo = new Map<string, Wrap>();
  private sitesMemo = new Map<string, { f: CsFile; dot: number | null; arg: { start: number; end: number } | null }[] | null>();
  /** parameter declarations named X in a file, scanned once per (file, X): every route on `app` asks for the same list,
   *  and rescanning the whole file per route was quadratic (5k MapGet calls on one file). */
  private paramMemo = new Map<string, RegExpMatchArray[]>();
  constructor(files: CsFile[]) {
    this.files = files;
    for (const f of files) {
      for (const c of f.src.masked.matchAll(/\b(class|record)\s+(\w+)\s*(<[^<>{]{0,200}>)?\s*(?:\([^(){]{0,2000}\))?\s*(?::\s*([^{;]{1,1000}))?\{/g)) {
        const open = c.index! + c[0].length - 1;
        if (f.pair[open] < 0) continue; // the file reports an unmatched "{" as coverage (mapDotnet)
        const pre = attrsBefore(f, c.index!);
        const attrs0 = pre.spans.reduce((w, [a, b]) => addWrap(w, text(f, a, b)), EMPTY);
        // an #if group anywhere between the previous member and the name (a dropped #else may hold [Authorize])
        const attrs = { ...attrs0, cond: !!attrs0.cond || condIn(f.src, skipWsBack(f.src.masked, pre.start), c.index!) };
        const base = c[4] ? (/^\s*([\w.]+)/.exec(c[4])?.[1].split(".").pop() ?? null) : null;
        const info: ClassInfo = { file: f, name: c[2], base, attrs, abstract: /\babstract\b/.test(pre.mods), partial: /\bpartial\b/.test(pre.mods),
          mods: pre.mods, open, close: f.pair[open], nameAt: c.index! };
        const list = this.classes.get(c[2]) ?? [];
        list.push(info);
        this.classes.set(c[2], list);
      }
    }
  }

  /** Every `name(` / `name<T>(` in the repo, indexed once (one pass per file), so lookups never rescan the repo. */
  occurrences(name: string): { f: CsFile; at: number; open: number }[] {
    if (!this.calls) {
      this.calls = new Map();
      let total = 0;
      for (const f of this.files) {
        for (const x of f.src.masked.matchAll(/\b([A-Za-z_]\w*)\s*(<[^<>()]{0,200}>)?\s*\(/g)) {
          if (++total > 2_000_000) { this.truncatedAt ??= f; break; }
          const list = this.calls.get(x[1]) ?? [];
          list.push({ f, at: x.index!, open: x.index! + x[0].length - 1 });
          this.calls.set(x[1], list);
        }
      }
    }
    return this.calls.get(name) ?? [];
  }

  /** One class by name: a single declaration, or the partial parts of one class merged; null when ambiguous. */
  one(name: string): ClassInfo | null {
    const list = this.classes.get(name);
    if (!list || !list.length) return null;
    if (list.length === 1) return list[0];
    const parts = partsOf(list, list[0]);
    return parts.length === list.length ? mergeParts(parts) : null;
  }

  /** The declaration of a method named `name` (attributes + signature + body), when exactly one exists; with
   *  `owner` (a qualified method group `Owner.Name`), only a declaration inside class `owner` counts. */
  findMethod(name: string, owner = ""): Wrap | null {
    const key = owner + "." + name;
    if (this.methodMemo.has(key)) return this.methodMemo.get(key)!;
    const got = this.findMethodOnce(name, owner);
    this.methodMemo.set(key, got);
    return got;
  }
  private findMethodOnce(name: string, owner: string): Wrap | null {
    const hits: Wrap[] = [];
    const occ = this.occurrences(name);
    if (this.truncatedAt) return null;
    const owners = owner ? (this.classes.get(owner) ?? []) : null;
    if (owners && !owners.length) return null; // a class not in the repo (a library): its body is not read
    {
      for (const x of occ) {
        const f = x.f;
        if (owners && !owners.some((o) => o.file === f && o.open < x.at && x.at < o.close)) continue;
        const m = f.src.masked;
        const before = skipWsBack(m, x.at);
        if (!/[\w>\]?]/.test(m[before - 1] ?? "") || /\b(new|return|await|throw|is|as|in|nameof|typeof)$/.test(m.slice(Math.max(0, before - 8), before))) continue;
        const open = x.open;
        const close = f.pair[open];
        if (close < 0) continue;
        const after = skipWs(m, close + 1);
        let end = -1;
        if (m[after] === "{" && f.pair[after] > after) end = f.pair[after] + 1;
        else if (m.startsWith("=>", after)) { const s = statementEnd(f, after + 2); if (s > 0) end = s + 1; }
        if (end < 0) continue;
        // the declaration: its attributes, modifiers and return type, read back from the name (not by line layout)
        const [gap, ds] = declGap(f, x.at);
        hits.push({ ...handlerText(f, ds, end), cond: condIn(f.src, gap, x.at) });
        if (hits.length > 1) return null;
      }
    }
    return hits.length === 1 ? hits[0] : null;
  }

  /** Where the receiver expression ending just before `end` (a `.` of a Map call) is mounted: prefix + conventions. */
  resolveEnd(f: CsFile, end: number, depth: number): Mount {
    if (--this.budget < 0 || depth > MAX_DEPTH) return { ok: false, reason: "mount_unresolved" };
    const m = f.src.masked;
    const e = skipWsBack(m, end);
    if (m[e - 1] === ")") {
      const open = f.pair[e - 1];
      if (open < 0) return { ok: false, reason: "mount_unresolved" };
      let nameEnd = skipWsBack(m, open);
      if (m[nameEnd - 1] === ">") { const lt = m.lastIndexOf("<", nameEnd - 1); if (lt < 0 || nameEnd - lt > 200) return { ok: false, reason: "mount_unresolved" }; nameEnd = skipWsBack(m, lt); }
      const nm = /(\w+)$/.exec(m.slice(Math.max(0, nameEnd - 200), nameEnd));
      if (!nm) return { ok: false, reason: "mount_unresolved" };
      const nameStart = nameEnd - nm[1].length;
      if (ROOT_CALL.test(nm[1])) return { ok: true, prefix: "", wrap: EMPTY };
      const dot = skipWsBack(m, nameStart);
      if (m[dot - 1] !== ".") return { ok: false, reason: "mount_unresolved" };
      const base = this.resolveEnd(f, dot - 1, depth + 1);
      if (!base.ok) return base;
      if (nm[1] === "MapGroup") {
        const args = splitTop(m, f.pair, open);
        const lit = args && args.length ? argLiteral(f, args[0]) : null;
        if (lit === null) return { ok: false, reason: "dynamic_path" };
        return { ok: true, prefix: joinPath(base.prefix, lit), wrap: base.wrap };
      }
      return { ok: true, prefix: base.prefix, wrap: addWrap(base.wrap, text(f, dot - 1, e)) };
    }
    const id = /(\w+)$/.exec(m.slice(Math.max(0, e - 200), e));
    if (!id) return { ok: false, reason: "mount_unresolved" };
    const idStart = e - id[1].length;
    const pd = skipWsBack(m, idStart);
    if (m[pd - 1] === "." && !/\bthis\s*$/.test(m.slice(Math.max(0, pd - 10), pd - 1))) return { ok: false, reason: "mount_unresolved" };
    return this.resolveIdent(f, id[1], idStart, depth + 1);
  }

  resolveIdent(f: CsFile, name: string, at: number, depth: number): Mount {
    if (--this.budget < 0 || depth > MAX_DEPTH) return { ok: false, reason: "mount_unresolved" };
    const m = f.src.masked;
    // a parameter of the enclosing method: follow its single call site
    const pk = `${f.path}\0${name}`;
    let params = this.paramMemo.get(pk);
    if (!params) {
      params = [...m.matchAll(new RegExp(`\\(\\s*((?:[^()]{0,400},\\s*)?)(this\\s+)?([\\w.]+)\\s*\\??\\s+${name}\\s*[,)=]`, "g"))];
      this.paramMemo.set(pk, params);
    }
    for (const p of params) {
      const open = p.index!;
      const close = f.pair[open];
      if (close < 0 || open > at) continue;
      const after = skipWs(m, close + 1);
      const bodyEnd = m[after] === "{" ? f.pair[after] : m.startsWith("=>", after) ? statementEnd(f, after + 2) : -1;
      if (bodyEnd < at) continue;
      if (!ENDPOINT_TYPES.test(p[3].split(".").pop()!)) return { ok: false, reason: "mount_unresolved" };
      if (this.truncatedAt) return { ok: false, reason: "mount_unresolved" };
      const mn = /(\w+)\s*(<[^<>]{0,200}>)?\s*$/.exec(m.slice(Math.max(0, open - 300), open));
      if (!mn) return { ok: false, reason: "mount_unresolved" };
      const index = p[1] ? (p[1].match(/,/g) ?? []).length : 0;
      const key = `${f.path}\0${open}\0${mn[1]}\0${p[2] ? "this" : index}`;
      let sites = this.sitesMemo.get(key);
      if (sites === undefined) {
        const found: { f: CsFile; dot: number | null; arg: { start: number; end: number } | null }[] = [];
        for (const c of this.occurrences(mn[1])) {
          const g = c.f;
          if (g === f && c.open === open) continue; // the declaration itself
          const args = splitTop(g.src.masked, g.pair, c.open);
          if (!args) continue;
          const db = skipWsBack(g.src.masked, c.at);
          const dotted = g.src.masked[db - 1] === ".";
          if (p[2]) { if (!dotted) continue; found.push({ f: g, dot: db - 1, arg: null }); }
          else { const a = args[index]; if (dotted || !a) continue; found.push({ f: g, dot: null, arg: a }); }
          if (found.length > 1) break;
        }
        sites = found.length === 1 ? found : null;
        this.sitesMemo.set(key, sites);
      }
      if (!sites) return { ok: false, reason: "mount_unresolved" };
      const s = sites[0];
      const base = s.dot !== null ? this.resolveEnd(s.f, s.dot, depth + 1) : this.resolveEnd(s.f, skipWsBack(s.f.src.masked, s.arg!.end), depth + 1);
      if (!base.ok) return base;
      // conventions count only inside this method's body (another extension method may use the same parameter name)
      const scope = m[after] === "{" ? after : scopes(f)[after];
      const reassigned = this.assignments(f, name).some((a) => a > after && a < bodyEnd);
      return { ...base, wrap: addWrap(base.wrap, this.conventions(f, name, after, bodyEnd, scope, reassigned)) };
    }
    // a local assigned before use, in a scope that holds the use: `var api = app.MapGroup("/api");`
    const sc = scopes(f);
    let last = -1, declScope = -1, lastLen = 0;
    for (const a of this.assignments(f, name)) {
      if (a >= at) break;
      const [lo, hi] = scopeSpan(f, sc[a]);
      if (lo <= at && at < hi) { last = a; declScope = sc[a]; lastLen = (/^\w+\s*=/.exec(m.slice(a, a + 200))?.[0].length ?? 0); }
    }
    if (last < 0 || !lastLen) return { ok: false, reason: "mount_unresolved" };
    const stop = statementEnd(f, last + lastLen);
    if (stop < 0) return { ok: false, reason: "mount_unresolved" };
    const base = this.resolveEnd(f, stop, depth + 1);
    if (!base.ok) return base;
    // assigned more than once in its scope: which group a convention applies to is not followed (weak, never a guard)
    const [lo, hi] = scopeSpan(f, declScope);
    const reassigned = this.assignments(f, name).filter((a) => a >= lo && a < hi).length > 1;
    return { ...base, wrap: addWrap(base.wrap, this.conventions(f, name, lo, hi, declScope, reassigned)) };
  }

  private assignMemo = new Map<string, number[]>();
  /** Offsets of `name =` (not `x.name =`, not `==` / `=>`) in a file, in order. */
  assignments(f: CsFile, name: string): number[] {
    const key = `${f.path}\0${name}`;
    let got = this.assignMemo.get(key);
    if (!got) {
      const m = f.src.masked;
      got = [];
      for (const a of m.matchAll(new RegExp(`\\b${name}\\s*=(?![=>])`, "g"))) if (m[skipWsBack(m, a.index!) - 1] !== ".") got.push(a.index!);
      this.assignMemo.set(key, got);
    }
    return got;
  }

  private convHits = new Map<string, { at: number; end: number }[]>();
  /** Convention statements on a group variable (`api.RequireAuthorization();`) in [lo, hi): those in the declaration's
   *  own scope may guard; those in a nested lambda / local function, or on a variable assigned more than once, only
   *  block a "none". */
  conventions(f: CsFile, name: string, lo: number, hi: number, scope: number, reassigned: boolean): Wrap {
    const key = `${f.path}\0${name}\0${lo}\0${hi}\0${reassigned}`;
    const hit = this.convMemo.get(key);
    if (hit) return hit;
    const hk = `${f.path}\0${name}`;
    let hits = this.convHits.get(hk);
    const m = f.src.masked;
    if (!hits) {
      hits = [];
      for (const c of m.matchAll(new RegExp(`\\b${name}\\s*\\.\\s*(\\w+)\\s*(<[^<>()]{0,200}>)?\\s*\\(`, "g"))) {
        // pipeline setup on the app (UseAuthentication, AddX, MapX, Run) is not an endpoint convention
        if (!CONVENTION.test(c[1]) && (/^(Map|Use|Add|Run|Build)/.test(c[1]) || !AUTHISH_NAME.test(c[1]))) continue;
        if (m[skipWsBack(m, c.index!) - 1] === ".") continue; // x.api.Foo(): another object's member
        const o = c.index! + c[0].length - 1;
        if (f.pair[o] > o) hits.push({ at: c.index!, end: f.pair[o] + 1 });
      }
      this.convHits.set(hk, hits);
    }
    const sc = scopes(f);
    let w: Wrap = EMPTY;
    for (const h of hits) {
      if (h.at < lo || h.at >= hi) continue;
      const t = text(f, h.at, h.end);
      if (reassigned || sc[h.at] !== scope) w = { ...w, weak: (w.weak ?? "") + "\n" + t.masked, cond: w.cond || t.cond };
      else w = addWrap(w, t);
    }
    this.convMemo.set(key, w);
    return w;
  }

  /** A controller's inherited attributes (base classes read in the repo); `unknown` when a base is not found. */
  inherited(c: ClassInfo): { attrs: Wrap; bases: ClassInfo[]; framework: boolean; unknown: boolean } {
    let attrs = EMPTY;
    const bases: ClassInfo[] = [];
    let base = c.base;
    for (let n = 0; n < 6 && base; n++) {
      if (base === "Controller" || base === "ControllerBase") return { attrs, bases, framework: true, unknown: false };
      const one = this.one(base);
      if (!one) return { attrs, bases, framework: false, unknown: !/^I[A-Z]/.test(base) };
      attrs = addWrap(attrs, one.attrs);
      bases.push(one);
      base = one.base;
    }
    return { attrs, bases, framework: false, unknown: !!base };
  }
}

function joinPath(...p: string[]): string {
  return "/" + p.map((x) => x.replace(/^~/, "").replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");
}
function segmentsOf(path: string): string[] {
  return path.split("/").filter(Boolean).map((seg) => { const m = /\{\**([A-Za-z_]\w*)/.exec(seg); return m ? ":" + m[1] : seg; });
}
const paramNames = (segs: string[]) => segs.filter((s) => s.startsWith(":")).map((s) => s.slice(1)).filter((s) => /^\w{1,64}$/.test(s));

interface Attr { name: string; args: { start: number; end: number }[]; at: number }
function parseAttrs(f: CsFile, spans: [number, number][]): Attr[] {
  const out: Attr[] = [];
  for (const [a] of spans) {
    for (const part of splitTop(f.src.masked, f.pair, a) ?? []) {
      const s = skipWs(f.src.masked, part.start);
      const nm = /^(?:\w{1,64}\s*:(?!:)\s*)?(?:global\s*::\s*)?([\w.]{1,300})/.exec(f.src.masked.slice(s, Math.min(part.end, s + 400)));
      if (!nm) continue;
      const name = nm[1].split(".").pop()!.replace(/Attribute$/, "");
      const po = skipWs(f.src.masked, s + nm[0].length);
      const args = f.src.masked[po] === "(" && po < part.end ? (splitTop(f.src.masked, f.pair, po) ?? []) : [];
      out.push({ name, args, at: s });
    }
  }
  return out;
}
const positional = (f: CsFile, args: { start: number; end: number }[]) => args.filter((x) => !/^\s*\w+\s*[=:](?!=)/.test(f.src.masked.slice(x.start, x.end)));

/** A fallback / filter policy's strength: "guard" only for a policy that refuses anonymous callers outright. */
const STRICT_POLICY = /\bRequireAuthenticatedUser\s*\(|\bRequireClaim\s*\(|\bRequireRole\s*\(|\bRequireUserName\s*\(/;
const LOOSE_POLICY = /\bRequireAssertion\s*\(|\bAllowAnonymous|\bAddRequirements\s*\(|\bRequirements\s*\.\s*Add\s*\(/;
type Strength = "guard" | "weak" | "off";
function policyStrength(f: CsFile, start: number, hops = 0): Strength {
  const m = f.src.masked;
  const e = statementEnd(f, start);
  const rhs = m.slice(start, e < 0 ? Math.min(m.length, start + 4000) : e);
  if (/^\s*null\b/.test(rhs)) return "off";
  if (condIn(f.src, start, start + 1) || LOOSE_POLICY.test(rhs)) return "weak";
  if (STRICT_POLICY.test(rhs)) return "guard";
  const id = /^\s*([\w.]{1,200})\s*(?:[;),]|$)/.exec(rhs);
  if (id && hops < 2) {
    const last = id[1].split(".").pop()!;
    if (/^\w{1,64}$/.test(last)) {
      // the framework's default policy (signed-in user) unless the app redefines it; a policy built earlier in this file
      const def = last === "DefaultPolicy" ? /\bDefaultPolicy\s*=(?![=>])/.exec(m) : null;
      if (last === "DefaultPolicy") return def ? policyStrength(f, def.index + def[0].length, hops + 1) : "guard";
      for (const a of m.matchAll(new RegExp(`\\b${last}\\s*=(?![=>])`, "g"))) if (a.index! < start) return policyStrength(f, a.index! + a[0].length, hops + 1);
    }
  }
  return "weak";
}

export function mapDotnet(files: RepoFile[]): NetMapResult {
  const man = readCsproj(files);
  const depTags = netDepTags(man.packages);
  const detected = netDetected(files, man);
  if (!detected) return { detected, found: [], uncovered: [], app: null, depTags, rateLimitAnywhere: false };
  // projects: each .cs file belongs to the nearest *.csproj above it; test projects are never read for routes
  const projects = files.filter((f) => /(^|\/)[^/]+\.csproj$/.test(f.path)).map((f) => ({ dir: dirOf(f.path),
    // a web project is never a test project (a stray test-SDK reference must not hide its routes)
    test: !/\bSdk\s*=\s*"Microsoft\.NET\.Sdk\.Web"/i.test(f.text)
      && (/Microsoft\.NET\.Test\.Sdk|<IsTestProject>\s*true\s*</i.test(f.text) || /<Project\b[^>]{0,400}\bSdk\s*=\s*"MSTest\.Sdk/i.test(f.text)) }));
  const projectOf = (p: string) => {
    let best: { dir: string; test: boolean } | null = null;
    for (const d of projects) if ((d.dir === "" || p.startsWith(d.dir + "/")) && (!best || d.dir.length > best.dir.length)) best = d;
    return best;
  };
  const cs = files.filter((f) => f.path.endsWith(".cs")).flatMap((f) => { const pr = projectOf(f.path); return pr?.test ? [] : [indexFile(f, pr ? pr.dir : "\0")]; });
  const repo = new Repo(cs);
  const allCode = cs.map((f) => f.src.code).join("\n");
  const app = netAppFacts(files, man, allCode);

  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  const cover = (file: string, line: number, reason: CoverageReason, method?: string) => uncovered.push(method ? { file, line, reason, method } : { file, line, reason });
  // a file the reader could not follow to its end: one file-level entry, never a silent loss
  for (const f of cs) {
    let first = -1;
    for (const b of f.src.broken) if (first < 0 || b < first) first = b;
    for (let k = 0; k < f.pair.length; k++) if (f.src.masked[k] === "{" && f.pair[k] < 0) { if (first < 0 || k < first) first = k; break; }
    if (first >= 0) cover(f.path, lineAt(f.src, first), "unparsed_export");
  }

  const validated = new Set<string>();
  const adminPolicies = new Set<string>(), loosePolicies = new Set<string>(), knownPolicies = new Set<string>();
  const constText = new Map<string, string[]>(), constName = new Map<string, string[]>();
  for (const f of cs) for (const k of f.src.code.matchAll(/\bconst\s+string\s+(\w{1,200})\s*=\s*"([^"\n]{1,200})"/g)) { constText.set(k[1]!, first([...(constText.get(k[1]!) ?? []), k[2]!], 20)); constName.set(k[2]!, first([...(constName.get(k[2]!) ?? []), k[1]!], 20)); }
  let weak = "";
  for (const f of cs) {
    const m = f.src.masked;
    for (const v of validatedTypes(m)) validated.add(v);
    for (const p of m.matchAll(/\bAdd(?:Policy)\s*\(/g)) {
      const o = p.index! + p[0].length - 1;
      const args = splitTop(m, f.pair, o);
      const first = args && args.length ? argLiteral(f, args[0]) ?? policyName(f.src.code.slice(args[0].start, args[0].end)) : null;
      const body = f.src.code.slice(o, f.pair[o] + 1);
      if (first === null) { if (LOOSE_POLICY.test(body)) loosePolicies.add(""); continue; }
      // the same policy may be asked for by its text or by the constant that holds the text
      const names = [first, ...(constText.get(first) ?? []), ...(constName.get(first) ?? [])], nm = first;
      for (const n of names) knownPolicies.add(n);
      if (LOOSE_POLICY.test(body) && !/\bRequire(?:AuthenticatedUser|Role|Claim|UserName)\s*\(/.test(body)) for (const n of names) loosePolicies.add(n);
      if (/\bRequireRole\s*\(|\bRequireClaim\s*\(\s*(ClaimTypes\s*\.\s*Role|"role")/.test(body) || /admin|owner|superuser|staff/i.test(nm)) adminPolicies.add(nm);
    }
    // middleware and global filters MAY guard every route: they only block a "none"
    for (const u of m.matchAll(/\.\s*(Use|UseWhen|UseMiddleware|Add)\s*(<\s*(\w+)\s*>)?\s*\(/g)) {
      if (u[1] === "Add" && !/\bFilters\s*$/.test(m.slice(Math.max(0, u.index! - 20), u.index!))) continue;
      const o = u.index! + u[0].length - 1;
      if (f.pair[o] < o) continue;
      const call = m.slice(o, f.pair[o] + 1);
      if (/\bAuthorizeFilter\b/.test(call) || u[3] === "AuthorizeFilter") continue;
      weak += "\n" + (u[3] ?? "") + call;
      const named = u[3] ?? /\btypeof\s*\(\s*(\w+)\s*\)|\bnew\s+(\w+)\s*\(/.exec(call)?.slice(1).find(Boolean);
      const cls = named ? repo.one(named) : null;
      if (cls) weak += "\n" + cls.file.src.masked.slice(cls.open, cls.close);
    }
  }
  // app-wide guards, per project (the nearest csproj), from code only (masked: never from a string). A strict fallback
  // policy refuses anonymous calls to endpoints with no metadata; a permissive one (RequireAssertion, custom
  // requirements), one built where it cannot be followed, one inside #if, or one set in ANOTHER project of the repo
  // only blocks a "none".
  const fallback = new Map<string, Strength>();
  const ctrlGuard = new Map<string, Strength>();
  const note = (map: Map<string, Strength>, proj: string, k: Strength) => { if (k !== "off") map.set(proj, map.get(proj) === "weak" || k === "weak" ? "weak" : "guard"); };
  for (const f of cs) {
    const m = f.src.masked;
    let budget = 32; // each policy may rescan its file once to follow a variable: bounded per file (past it, weak)
    for (const x of m.matchAll(/\bFallbackPolicy\s*=(?![=>])|\bSetFallbackPolicy\s*\(/g)) note(fallback, f.project, --budget < 0 ? "weak" : policyStrength(f, x.index! + x[0].length));
    for (const x of m.matchAll(/\bMapControllers\s*\(\s*\)\s*\.\s*RequireAuthorization\s*\(|\bFilters\s*\.\s*Add\s*\(\s*new\s+AuthorizeFilter\s*\(|\bFilters\s*\.\s*Add\s*<\s*AuthorizeFilter\s*>/g)) {
      const o = x.index! + x[0].length - 1;
      const args = m[o] === "(" && f.pair[o] > o ? m.slice(o, f.pair[o] + 1) : "";
      note(ctrlGuard, f.project, condIn(f.src, x.index!, x.index! + 1) || LOOSE_POLICY.test(args) ? "weak" : "guard");
    }
  }
  // `app.MapControllers().AllowAnonymous()`: every [Authorize] on a controller is switched off
  const openAll = new Set(cs.filter((f) => /\bMapControllers\s*\(\s*\)[^;]{0,400}?\.\s*AllowAnonymous\s*\(/.test(f.src.masked)).map((f) => f.project));
  const appGuard = (proj: string, controllers: boolean): { globalGuard: boolean; globalWeak: string; openAll?: boolean } => {
    if (controllers && openAll.has(proj)) return { globalGuard: false, globalWeak: "", openAll: true };
    const own = [fallback.get(proj), controllers ? ctrlGuard.get(proj) : undefined];
    if (own.includes("guard") && !own.includes("weak")) return { globalGuard: true, globalWeak: "" };
    const elsewhere = own.includes("weak") || fallback.size > 0 || (controllers && ctrlGuard.size > 0);
    return { globalGuard: false, globalWeak: elsewhere ? "\nFallbackPolicy" : "" };
  };
  const globalRate = cs.some((f) => NET_GLOBAL_RATE.test(f.src.masked));
  const rateLimitAnywhere = globalRate || [...man.packages].some((n) => NET_RATE_PKGS.test(n)) || cs.some((f) => NET_RATE_ANYWHERE.test(f.src.masked));
  const sig: NetSignals = { globalRateLimit: globalRate, rateLimitAnywhere, minimalValidation: /\bAddValidation\s*\(/.test(allCode), supabaseData: app.dataStore === "supabase" };

  const emit = (f: CsFile, line: number, method: Method, path: string, handler: Wrap, wrap: Wrap, bodyKnown: boolean,
    o: { globalGuard: boolean; globalWeak: string; openAll?: boolean; baseUnknown: boolean; apiController: boolean }, anyMethod = false) => {
    if (o.openAll) wrap = { ...wrap, code: wrap.code + "\n.AllowAnonymous()", masked: wrap.masked + "\n.AllowAnonymous()" };
    const segments = segmentsOf(path);
    const shape = shapeOf(segments);
    const facts = netHandlerFacts({
      method, shape, segments, code: handler.code, masked: handler.masked, wrapCode: wrap.code, wrapMasked: wrap.masked,
      weakMasked: weak + o.globalWeak + (wrap.weak ?? "") + (handler.weak ?? ""), cond: !!(wrap.cond || handler.cond),
      globalGuard: o.globalGuard, baseUnknown: o.baseUnknown, apiController: o.apiController, bodyKnown, params: paramNames(segments), validated, adminPolicies, loosePolicies, knownPolicies,
    }, sig);
    found.push({ file: f.path, line, method, segments, code: handler.code, masked: handler.masked, wrappers: "", imports: f.usings, bodyKnown, facts, lang: "dotnet", ...(anyMethod ? { anyMethod } : {}) });
  };

  /* ---------------- minimal APIs ---------------- */
  for (const f of cs) {
    const m = f.src.masked;
    for (const x of m.matchAll(MAP_CALL)) {
      const name = x[1];
      const open = x.index! + x[0].length - 1;
      const line = lineAt(f.src, x.index!);
      const args = splitTop(m, f.pair, open);
      let methods: string[] = [];
      let any = false;
      if (name === "Map") {
        // `Map(pattern, handler)`: any method, assessed as the state-changing one (POST). Only with a string pattern
        // (AutoMapper's mapper.Map<T>(x) is not a route).
        if (x[2] || !args || args.length < 2 || !literalAt(f.src, args[0].start)) continue;
        // `app.Map("/x", b => b.Run(...))` is a middleware branch (IApplicationBuilder.Map), not one endpoint: listed
        const last = m.slice(args[args.length - 1].start, args[args.length - 1].end);
        if (/\.\s*(?:Run|Use\w*|Map(?:Get|Post|Put|Patch|Delete|Methods|When|Group)?)\s*(?:<[^<>()]{0,200}>)?\s*\(/.test(last)) { cover(f.path, line, "any_method"); continue; }
        methods = ["POST"]; any = true;
      } else if (FRAMEWORK_OWNED.test(name)) { cover(f.path, line, "framework_owned"); continue; }
      else if (name === "MapFallback") { cover(f.path, line, "any_method"); continue; }
      else if (!args || args.length < 2) { cover(f.path, line, "unparsed_export"); continue; }
      else if (name === "MapMethods") {
        if (args.length < 3) { cover(f.path, line, "unparsed_export"); continue; }
        const lits = f.src.literals.filter((l) => l.start >= args[1].start && l.end <= args[1].end);
        const rest = m.slice(args[1].start, args[1].end).replace(/"x*"/g, "").replace(/\bnew\b|\bstring\b|[\s[\]{},]/g, "");
        if (!lits.length || lits.some((l) => l.hasExpr) || rest !== "") { cover(f.path, line, "dynamic_method"); continue; }
        methods = [...new Set(lits.map((l) => l.value.toUpperCase()))];
      } else methods = [VERBS[name]];
      if (!args) continue;
      const path = argLiteral(f, args[0]);
      const mount = repo.resolveEnd(f, x.index!, 0);
      for (const meth of methods) {
        if (!(METHODS as readonly string[]).includes(meth)) { cover(f.path, line, "unsupported_method", meth); continue; }
        if (path === null) { cover(f.path, line, "dynamic_path", meth); continue; }
        if (!mount.ok) { cover(f.path, line, mount.reason, meth); continue; }
        const h = args[args.length - 1];
        let handler: Wrap | null = handlerText(f, h.start, h.end);
        let bodyKnown = true;
        if (!/=>/.test(handler.masked)) {
          // a method group: `Handler`, or `Owner.Handler` (looked up inside class Owner only)
          const g = handler.masked.length <= 400 ? /^\s*((?:\w+\s*\.\s*){0,8})(\w+)\s*$/.exec(handler.masked) : null;
          const owner = g && g[1] ? g[1].split(".").map((x) => x.trim()).filter(Boolean).pop()! : "";
          handler = g ? repo.findMethod(g[2], owner) : null;
          bodyKnown = !!handler;
          if (!handler) handler = EMPTY;
        }
        const chain = chainAfter(f, f.pair[open]);
        emit(f, line, meth as Method, joinPath(mount.prefix, path), handler, addWrap(mount.wrap, chain.wrap), bodyKnown,
          { ...appGuard(f.project, false), baseUnknown: false, apiController: false }, any);
      }
    }
  }

  /* ---------------- controllers ---------------- */
  const seen = new Set<ClassInfo>();
  for (const list of repo.classes.values()) {
    for (const c0 of list) {
      if (seen.has(c0)) continue;
      // a partial class: every part with the same name and namespace is one controller (attributes, base, members)
      const parts = partsOf(list, c0);
      for (const p of parts) seen.add(p);
      const c = mergeParts(parts);
      if (c.abstract) continue;
      const own = parts.flatMap((p) => parseAttrs(p.file, attrsBefore(p.file, p.nameAt).spans).map((a) => ({ ...a, file: p.file })));
      if (own.some((a) => a.name === "NonController")) continue;
      const inh = repo.inherited(c);
      // ASP.NET: a public class named *Controller is a controller whatever it derives from (a POCO controller)
      const isController = (/Controller$/.test(c.name) && (/\bpublic\b/.test(c.mods) || inh.framework || inh.unknown || !c.base))
        || own.some((a) => a.name === "ApiController" || a.name === "Controller") || inh.framework;
      if (!isController) continue;
      const wrap = addWrap(c.attrs, inh.attrs);
      const apiController = /\bApiController\b/.test(wrap.masked);
      // class route templates: its own [Route]s (any part), else the nearest base's
      let prefixes: (string | null)[] = own.filter((a) => a.name === "Route").map((a) => { const p = positional(a.file, a.args); return p.length ? argLiteral(a.file, p[0]) : null; });
      let prefixUnknown = false;
      for (const b of inh.bases) {
        if (prefixes.length) break;
        prefixes = parseAttrs(b.file, attrsBefore(b.file, b.nameAt).spans).filter((a) => a.name === "Route")
          .map((a) => { const p = positional(b.file, a.args); return p.length ? argLiteral(b.file, p[0]) : null; });
      }
      if (!prefixes.length && inh.unknown) prefixUnknown = true;
      const ctrl = c.name.replace(/Controller$/, "");
      const ag = appGuard(c.file.project, true);

      for (const part of parts) {
      const f = part.file;
      const m = f.src.masked;
      // members at class-body depth: [attrs] modifiers type Name(params) { body } | => expr;
      let k = part.open + 1, start = k;
      while (k < part.close) {
        const ch = m[k];
        if ((ch === "(" || ch === "[") && f.pair[k] > k) { k = f.pair[k] + 1; continue; }
        let headEnd = -1, end = -1;
        if (ch === "{" && f.pair[k] > k) { headEnd = k; end = f.pair[k] + 1; }
        else if (ch === "=" && m[k + 1] === ">") {
          // 0.2.9 item 30 (XW37B): an expression body is read to its `;` however long (bounded by the class body: linear,
          // `k` jumps past it); with no `;` before the class closes, the rest of the class is listed, never dropped
          const s = statementEnd(f, k + 2, part.close - (k + 2));
          if (s < 0) { cover(f.path, lineAt(f.src, k), "unparsed_export"); break; }
          headEnd = k; end = s + 1;
        }
        else if (ch === ";") { k++; start = k; continue; }
        if (headEnd < 0) { k++; continue; }
        const memberStart = start;
        k = end; start = end;
        const head = m.slice(memberStart, headEnd);
        if (/\b(class|record|struct|interface|enum|delegate|event|operator)\b/.test(head)) continue;
        // the top-level "(" of the parameter list (attribute brackets skipped)
        let po = -1;
        for (let q = memberStart; q < headEnd; q++) {
          if (m[q] === "[" && f.pair[q] > q) { q = f.pair[q]; continue; }
          if (m[q] === "(") { po = q; break; }
        }
        if (po < 0) continue;
        const nm = /(\w+)\s*(<[^<>]{0,200}>)?\s*$/.exec(m.slice(memberStart, po));
        if (!nm || nm[1] === c.name) continue;
        const spans: [number, number][] = [];
        for (let q = skipWs(m, memberStart); q < po && m[q] === "["; q = skipWs(m, f.pair[q] + 1)) { if (f.pair[q] < q) break; spans.push([q, f.pair[q] + 1]); }
        const declText = m.slice(spans.length ? spans[spans.length - 1][1] : memberStart, po);
        if (!/\bpublic\b/.test(declText) || /\bstatic\b/.test(declText)) continue;
        const attrs = parseAttrs(f, spans);
        if (attrs.some((a) => a.name === "NonAction")) continue;
        // cond over the whole gap before the name: a dropped #else between members may hold [AllowAnonymous] / [Authorize]
        const handler = { ...handlerText(f, spans.length ? spans[0][0] : skipWs(m, memberStart), end), cond: condIn(f.src, memberStart, po) };
        const action = nm[1].replace(/Async$/, "");
        const nameLine = lineAt(f.src, memberStart + m.slice(memberStart, po).lastIndexOf(nm[1]));
        const actionRoutes = attrs.filter((a) => a.name === "Route").map((a) => { const p = positional(f, a.args); return p.length ? argLiteral(f, p[0]) : null; });
        const verbs: { method: string; tpl: string | null | undefined; line: number }[] = [];
        for (const a of attrs) {
          const line = lineAt(f.src, a.at);
          if (HTTP_ATTR[a.name]) { const p = positional(f, a.args); verbs.push({ method: HTTP_ATTR[a.name], tpl: p.length ? argLiteral(f, p[0]) : undefined, line }); }
          else if (a.name === "AcceptVerbs") {
            const p = positional(f, a.args);
            const vals = p.map((x) => argLiteral(f, x));
            if (!vals.length || vals.some((v) => v === null)) { cover(f.path, line, "dynamic_method"); continue; }
            for (const v of vals) verbs.push({ method: v!.toUpperCase(), tpl: actionRoutes.length === 1 ? actionRoutes[0] : undefined, line });
          }
        }
        if (!verbs.length) {
          // no verb attribute: reachable with any method (attribute route) or by a conventional route
          cover(f.path, nameLine, actionRoutes.length || prefixes.length ? "any_method" : "mount_unresolved");
          continue;
        }
        for (const v of verbs) {
          let tpl = v.tpl;
          if (tpl === undefined && actionRoutes.length === 1) tpl = actionRoutes[0];
          if (tpl === null) { cover(f.path, v.line, "dynamic_path", v.method); continue; }
          if (!(METHODS as readonly string[]).includes(v.method)) { cover(f.path, v.line, "unsupported_method", v.method); continue; }
          const absolute = tpl !== undefined && /^~?\//.test(tpl);
          let paths: (string | null)[];
          if (absolute) paths = [tpl!];
          else if (prefixUnknown) { cover(f.path, v.line, "mount_unresolved", v.method); continue; }
          else if (!prefixes.length) { if (tpl === undefined) { cover(f.path, v.line, "mount_unresolved", v.method); continue; } paths = [tpl]; }
          else paths = prefixes.map((p) => (p === null ? null : joinPath(p, tpl ?? "")));
          for (const raw of paths) {
            if (raw === null) { cover(f.path, v.line, "dynamic_path", v.method); continue; }
            const path = raw.replace(/\[controller\]/gi, ctrl).replace(/\[action\]/gi, action);
            if (/\[[^\]]*\]/.test(path)) { cover(f.path, v.line, "dynamic_path", v.method); continue; }
            emit(f, v.line, v.method as Method, joinPath(path), handler, wrap, true, { ...ag, baseUnknown: inh.unknown, apiController });
          }
        }
      }
      }
    }
  }
  // the call index stopped at its cap: lookups past it were refused (unknown / unresolved); say so once
  if (repo.truncatedAt) cover(repo.truncatedAt.path, 1, "unparsed_export");
  return { detected, found, uncovered, app, depTags, rateLimitAnywhere };
}
