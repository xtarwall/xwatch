/**
 * PHP language pack for the XWatch mapper: Laravel (routes/*.php with Route::group / prefix / middleware / controller,
 * Route::resource / apiResource, controller middleware) and Symfony (#[Route] attributes with class-level prefixes,
 * YAML route files, security.yaml access_control). A PHP app with neither framework has its front controllers listed
 * as not understood. Reads files only; runs nothing; no network.
 *
 * Output is the same as the other packs: FoundRoute (facts already worked out) and CoverageEntry for every candidate it
 * could not summarise, so the invariant "every route summarised or listed as not understood" holds. Schema v1 has no
 * PHP framework names, so the app facts say framework "unknown".
 */
import { first } from "../../limits.ts";
import { holds } from "../../flow.ts";
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method } from "../../summary-v1.ts";
import { METHODS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { literalAt } from "../../source.ts";
import { lineOf } from "../python/source.ts";
import { preparePhp, closeOf, splitArgs } from "./source.ts";
import type { PhpSource } from "./source.ts";
import { readComposer, phpDepTags, phpAppFacts } from "./manifest.ts";
import { phpHandlerFacts, PHP_RATE_ANYWHERE, scanBody, ownerScoped } from "./facts.ts";
import type { BodyScan, GuardKind, PhpSignals } from "./facts.ts";
import { readEntries, readSecurity, regexPrefixes, yamlTruncated, inlineList, inlineMap, unquote } from "./yaml.ts";
import type { Firewall, SecurityConfig, YamlEntry } from "./yaml.ts";

export interface PhpMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  depTags: string[];
}

const MAX_DEPTH = 8;
const WALK_BUDGET = 20_000;
/** Symfony route YAML files read in one map (each is also capped in yaml.ts). */
const MAX_YAML_FILES = 200;
/** distinct (prefix, middleware) expansions of one route file before it is listed instead (include fan-out). */
const MAX_EXPANSIONS = 16;

interface Span { start: number; end: number }
interface PhpFile { path: string; src: PhpSource; ns: string; uses: Map<string, string>; useList: string[]; attrEnd: Map<number, number> }
interface MethodInfo { name: string; at: number; line: number; params: Span; body: Span; attrs: Span[] }
interface ClassInfo { pf: PhpFile; name: string; fqcn: string; parent: string | null; at: number; line: number; attrs: Span[]; methods: Map<string, MethodInfo> }

/* ------------------------------------------------------------------ per-file index ------------------------------------------------------------------ */

function indexFile(f: RepoFile, classes: ClassInfo[], broken: string[]): PhpFile {
  const src = preparePhp(f.text);
  const m = src.masked;
  // W11G-3 (list item 51): PHP keywords ignore case (`NAMESPACE`, `USE`, `AS`, `CLASS`, `EXTENDS`, `FUNCTION`); only the
  // keywords: these patterns hold no literal names, so no class / function name is folded (list item 52 stays parked)
  const ns = /\bnamespace\s+([\w\\]{1,300})\s*[;{]/i.exec(m)?.[1] ?? "";
  const uses = new Map<string, string>();
  const useList: string[] = [];
  for (const u of m.matchAll(/^[ \t]*use[ \t]+\\?([\w\\]{1,300})(?:[ \t]+as[ \t]+(\w{1,100}))?[ \t]*;/gim)) {
    uses.set(u[2] ?? u[1].split("\\").pop()!, u[1]);
    useList.push(u[1]);
  }
  const attrEnd = new Map<number, number>();
  for (const a of m.matchAll(/#\[/g)) { const c = closeOf(src, a.index! + 1); if (c > 0) attrEnd.set(c, a.index!); }
  const pf: PhpFile = { path: f.path, src, ns, uses, useList, attrEnd };
  if (src.unbalanced) { broken.push(f.path); return pf; }
  for (const c of m.matchAll(/\b(?:class|trait)[ \t\n]+(\w{1,100})/gi)) {
    const at = c.index!;
    if (at >= 2 && (m.slice(at - 2, at) === "::" || m.slice(at - 2, at) === "->")) continue;
    if (/^(?:extends|implements)$/i.test(c[1])) continue;
    let brace = -1;
    for (let k = at + c[0].length; k < m.length && k < at + 1000; k++) { if (m[k] === "{") { brace = k; break; } if (m[k] === ";") break; }
    if (brace < 0) continue;
    const end = closeOf(src, brace);
    if (end < 0) continue;
    const header = m.slice(at + c[0].length, brace);
    const parent = /\bextends\s+\\?([\w\\]{1,300})/i.exec(header)?.[1] ?? null;
    const methods = new Map<string, MethodInfo>();
    let last = brace;
    const re = /\bfunction\s+&?\s*(\w{1,100})\s*\(/gi;
    re.lastIndex = brace;
    for (let fm = re.exec(m); fm && fm.index < end; fm = re.exec(m)) {
      if (fm.index < last) continue;
      const open = fm.index + fm[0].length - 1;
      const pclose = closeOf(src, open);
      if (pclose < 0) break;
      let b = -1;
      for (let k = pclose; k < m.length && k < pclose + 500; k++) { if (m[k] === "{") { b = k; break; } if (m[k] === ";") break; }
      if (b < 0) { re.lastIndex = pclose; continue; }
      const bend = closeOf(src, b);
      if (bend < 0) break;
      methods.set(fm[1].toLowerCase(), { name: fm[1], at: fm.index, line: lineOf(src, fm.index), params: { start: open, end: pclose }, body: { start: b, end: bend }, attrs: attrsBefore(pf, fm.index) });
      last = bend;
      re.lastIndex = bend;
    }
    const fqcn = (ns ? ns + "\\" : "") + c[1];
    classes.push({ pf, name: c[1], fqcn, parent, at, line: lineOf(src, at), attrs: attrsBefore(pf, at), methods });
  }
  return pf;
}

/** attribute blocks right before a declaration (modifiers and whitespace skipped). */
function attrsBefore(pf: PhpFile, idx: number): Span[] {
  const m = pf.src.masked;
  const out: Span[] = [];
  let k = idx;
  for (let guard = 0; guard < 30; guard++) {
    while (k > 0 && /\s/.test(m[k - 1])) k--;
    const mod = /(?:^|[^\w$])(public|protected|private|static|final|abstract|readonly)$/i.exec(m.slice(Math.max(0, k - 12), k));
    if (mod) { k -= mod[1].length; continue; }
    if (m[k - 1] === "]" && pf.attrEnd.has(k)) { const s = pf.attrEnd.get(k)!; out.unshift({ start: s, end: k }); k = s; continue; }
    break;
  }
  return out;
}

/* ------------------------------------------------------------------ small readers ------------------------------------------------------------------ */

const slice = (pf: PhpFile, s: Span) => pf.src.masked.slice(s.start, s.end);
function litOf(pf: PhpFile, s: Span): string | null {
  const l = literalAt(pf.src, s.start);
  if (!l || l.hasExpr || l.end > s.end || pf.src.masked.slice(l.end, s.end).trim() !== "") return null;
  return l.value;
}
const classOf = (pf: PhpFile, s: Span): string | null => /^\s*(\\?[\w\\]{1,300})::class\s*$/.exec(slice(pf, s))?.[1] ?? null;
/** `[ 'a', 'b' ]` or `'a'` -> values; null when any element is not a plain literal. */
function listOf(pf: PhpFile, s: Span): string[] | null {
  const t = slice(pf, s);
  const lead = t.length - t.trimStart().length;
  if (t.trimStart().startsWith("[")) {
    const items = splitArgs(pf.src, s.start + lead);
    if (!items) return null;
    const out: string[] = [];
    for (const it of items) { const v = litOf(pf, it); if (v === null) return null; out.push(v); }
    return out;
  }
  const v = litOf(pf, s);
  return v === null ? null : [v];
}
/** named argument `name: value` -> [name, value span]. */
function named(pf: PhpFile, s: Span): [string, Span] | null {
  const m = /^\s*(\w{1,60})\s*:(?!:)/.exec(slice(pf, s));
  return m ? [m[1], { start: s.start + m[0].length, end: s.end }] : null;
}
/** `'key' => value` array element -> [key, value span]. */
function pair(pf: PhpFile, s: Span): [string, Span] | null {
  const t = slice(pf, s);
  const arrow = t.indexOf("=>");
  if (arrow < 0) return null;
  const key = litOf(pf, { start: s.start, end: s.start + arrow });
  return key === null ? null : [key, { start: s.start + arrow + 2, end: s.end }];
}
const firstNonSpace = (m: string, k: number) => { while (k < m.length && /\s/.test(m[k])) k++; return k; };

/* ------------------------------------------------------------------ paths ------------------------------------------------------------------ */

function segmentsOf(path: string): string[] {
  return path.split("/").filter((s) => s !== "").map((s) => {
    const m = /^\{(\w{1,64})(?:<[^>]{0,200}>)?(?:\?[^}]{0,200})?\}$/.exec(s);
    if (m) return `:${m[1]}`;
    if (/[{}]/.test(s)) return ":param";
    return s;
  });
}
const joinPath = (...p: string[]) => "/" + p.map((x) => x.replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");
function normPath(p: string): string {
  const out: string[] = [];
  for (const part of p.split("/")) { if (part === "" || part === ".") continue; if (part === "..") out.pop(); else out.push(part); }
  return out.join("/");
}
const dirOf = (p: string) => p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "";

/* ------------------------------------------------------------------ middleware ------------------------------------------------------------------ */

const CLEAR_CLASSES = new Set(["TrustProxies", "TrustHosts", "HandleCors", "PreventRequestsDuringMaintenance", "CheckForMaintenanceMode", "ValidatePostSize",
  "TrimStrings", "ConvertEmptyStringsToNull", "EncryptCookies", "AddQueuedCookiesToResponse", "StartSession", "ShareErrorsFromSession", "VerifyCsrfToken",
  "ValidateCsrfToken", "SubstituteBindings", "AuthenticateSession", "EnsureFrontendRequestsAreStateful", "SetCacheHeaders", "HandlePrecognitiveRequests",
  "HandleInertiaRequests", "AddLinkHeadersForPreloadedAssets", "RedirectIfAuthenticated", "InvokeDeferredCallbacks"]);
type MwKind = GuardKind | "rate";

/** Admin middleware recognised by class name: an explicit list, never a substring ("LogAdminActions" is not one). */
const ADMIN_CLASSES = new Set(["EnsureUserIsAdmin", "EnsureAdmin", "EnsureIsAdmin", "IsAdmin", "AdminMiddleware", "EnsureUserIsSuperAdmin", "SuperAdmin"]);
const ADMIN_NAME = /^(?:super[-_ ]?)?admin(?:istrator)?$/i;
/** a role / ability list (`admin|editor`, `admin,editor`) is admin only when EVERY entry is an admin name. */
const allAdmin = (param: string) => { const xs = param.split(/[|,]/).map((x) => x.trim()).filter(Boolean); return xs.length > 0 && xs.every((x) => ADMIN_NAME.test(x)); };

/** a middleware class (resolved from an alias, or written as X::class) -> what it says. Unknown classes are "maybe". */
function classifyClass(cls: string, param: string): MwKind {
  if (/^(Authenticate|AuthenticateWithBasicAuth|EnsureEmailIsVerified|RequirePassword|CheckAbilities|CheckForAnyAbility|CheckClientCredentials)$/.test(cls)) return cls === "CheckClientCredentials" ? "api_key" : "session";
  if (cls === "Authorize") return allAdmin(param) ? "admin" : "session";
  if (cls === "RoleMiddleware") return allAdmin(param) ? "admin" : "session";
  if (cls === "PermissionMiddleware" || cls === "RoleOrPermissionMiddleware") return "session";
  if (/^ThrottleRequests/.test(cls)) return "rate";
  if (cls === "VerifyWebhookSignature") return "signature";
  if (CLEAR_CLASSES.has(cls)) return "clear";
  if (ADMIN_CLASSES.has(cls)) return "admin";
  if (/Api_?Key/i.test(cls)) return "api_key";
  return "maybe";
}

/**
 * One middleware name (`auth:sanctum`, `throttle:6,1`, a class) -> what it says. The app's alias map wins: when the app
 * defines the name (Kernel `$middlewareAliases` / `$routeMiddleware`, bootstrap `->alias()`), the class decides, so an
 * app that re-points `auth` to its own class gets "maybe". Built-in framework names are used only when no definition was
 * read; names only an app can define (`admin`, `is_admin`, …) are "maybe" without one. Unknown names are "maybe".
 */
export function classifyMw(name: string, aliases: Map<string, string>): MwKind {
  if (name === "?") return "maybe";
  const colon = name.indexOf(":");
  const base = colon < 0 ? name : name.slice(0, colon);
  const param = colon < 0 ? "" : name.slice(colon + 1);
  const short = base.split("\\").pop()!;
  const aliased = aliases.get(base);
  const ofClass = (cls: string): MwKind => (aliases.get(READ_CLASS + cls) as MwKind | undefined) ?? classifyClass(cls, param);
  if (aliased !== undefined) return ofClass(aliased.split("\\").pop()!);
  switch (base) {
    case "auth": return /^admin$/i.test(param) ? "admin" : "session";
    case "auth.basic": case "auth.basic.once": case "verified": case "password.confirm": case "abilities": case "ability": return "session";
    case "can": if (aliases.has(OPEN_RULE + param.split(",")[0]!.trim()) || aliases.has(OPEN_RULE + "*")) return "maybe"; return allAdmin(param) ? "admin" : "session";
    // spatie/laravel-permission's documented aliases
    case "role": case "roles": return allAdmin(param) ? "admin" : "session";
    case "permission": case "role_or_permission": return "session";
    case "client": return "api_key";
    case "throttle": return "rate";
    case "guest": case "web": case "api": case "bindings": case "cache.headers": case "precognitive": case "auth.session": case "json": return "clear";
    case "signed": return "maybe";
  }
  if (/^[A-Z]/.test(short)) return ofClass(short);
  return "maybe";
}

/** key prefix in the alias map for what the app's own middleware class was read to do (its code beats its name). */
const READ_CLASS = "\u0000class:";
/** key prefix for a middleware group of the app and the names in it, one per line (`web` and `api` are read on their own). */
const GROUP = "\u0000group:";
/** key prefix for a Gate rule or policy method that is also asked for visitors who are not signed in (`?User $user`). */
const OPEN_RULE = "\u0000open:";
function openRules(pf: PhpFile, aliases: Map<string, string>): void {
  const m = pf.src.masked, c = pf.src.code, GUEST = /^\s*(?:\?\s*[\w\\]+|null\s*\|\s*[\w\\]+|[\w\\]+\s*\|\s*null)\s*\$\w+|^\s*[\w\\]*\s*\$\w+\s*=\s*null\b/;
  for (const x of m.matchAll(/\bGate::(define|before|after)\s*\(/g)) {
    const at = x.index! + x[0].length, fn = /\b(?:function|fn)\s*\(/.exec(m.slice(at, at + 300));
    if (!fn || !GUEST.test(m.slice(at + fn.index + fn[0].length, at + fn.index + fn[0].length + 120))) continue;
    aliases.set(OPEN_RULE + (x[1] === "define" ? /^\s*["']([\w.: -]{1,80})["']/.exec(c.slice(at, at + 100))?.[1] ?? "*" : "*"), "1");
  }
  if (/Policy\.php$/.test(pf.path)) for (const x of m.matchAll(/\bfunction\s+(\w{1,80})\s*\(/g)) {
    if (!GUEST.test(m.slice(x.index! + x[0].length, x.index! + x[0].length + 120))) continue;
    aliases.set(OPEN_RULE + (x[1] === "before" ? "*" : x[1]!), "1");
    aliases.set(OPEN_RULE + x[1]!.replace(/([a-z])([A-Z])/g, "$1-$2").toLowerCase(), "1");
  }
}
const NO_USER = /\bHTTP_UNAUTHORIZED\b|\b401\b|\bAuthenticationException\b|->unauthenticated\s*\(/;
/** What the app's own middleware does in `handle()`: "session" when every way to `$next` passes a 401 for a caller who is
 *  not known (`abort_unless($request->user(), 401)`; an earlier way in only behind a checked signature), "maybe" when a
 *  class with a sign-in name lets callers through without one. undefined = nothing read: the name decides as before. */
export function readMiddleware(cls: string, masked: string, code: string): MwKind | undefined {
  // Laravel's own `Authenticate` with its refusal written again: an empty `unauthenticated()` lets everybody on
  for (const x of masked.matchAll(/\bfunction\s+(?:unauthenticated|authenticate)\s*\([^(){}]{0,300}\)\s*(?::\s*[\w\\|?]+\s*)?\{/g)) {
    let k = x.index! + x[0].length, d = 1, own = "";
    for (; k < masked.length && d > 0 && own.length < 16_384; k++) { if (masked[k] === "{") d++; else if (masked[k] === "}") { if (--d === 1) own += "{}"; } else if (d === 1) own += masked[k]; }
    if (!/\bthrow\b|\babort\s*\(|\bparent::\w+\s*\(/.test(own) || /\bif\s*\([^;]*\)\s*(?:throw|abort|parent)/.test(own)) return "maybe";
  }
  const h = /\bfunction\s+handle\s*\(/.exec(masked);
  if (!h) return undefined;
  const open = masked.indexOf("{", h.index);
  if (open < 0) return undefined;
  let d = 0, end = open;
  for (; end < masked.length && end < open + 16_384; end++) { if (masked[end] === "{") d++; else if (masked[end] === "}" && --d === 0) break; }
  if (d !== 0) return undefined;
  // nobody unknown gets to `$next`: not past a wrong token only, a flag, a mode, a caught refusal, or after the fact
  const enforce = new Set<string>(), distrust = new Set<string>();
  // `$this->authenticate($request, $guards)`: a method of the class itself counts when its own code lets no stranger return
  for (const x of [...masked.slice(h.index, end).matchAll(/\$this->(\w+)\s*\(/g)].slice(0, 12)) {
    const m = new RegExp(`\\bfunction\\s+${x[1]}\\s*\\(`).exec(masked), o = m ? masked.indexOf("{", m.index) : -1;
    if (!m || o < 0) { distrust.add(x[1]!); continue; }
    let k = o, n = 0;
    for (; k < masked.length && k < o + 16_384; k++) { if (masked[k] === "{") n++; else if (masked[k] === "}" && --n === 0) break; }
    (n === 0 && holds(code.slice(m.index, k + 1), masked.slice(m.index, k + 1), "php", "filter") ? enforce : distrust).add(x[1]!);
  }
  const held = holds(code.slice(h.index, end + 1), masked.slice(h.index, end + 1), "php", "gate", { enforce, distrust });
  if (held && enforce.size && !/\bparent::/.test(masked.slice(h.index, end))) return "session";
  // a class whose name alone would be trusted (`Authenticate`) is not, when its own code lets callers through
  const byName = !/^(?:clear|rate|maybe)$/.test(classifyClass(cls, ""));
  const named = /Auth|Login|SignedIn|Session|Member/.test(cls);
  let checked = false, depth = 0, passes = 0;
  const conds: string[] = [];
  for (const t of masked.slice(open + 1, end).matchAll(/[{}]|\$next\s*\(|\bparent::handle\s*\(|\babort_(?:unless|if)\s*\(|\babort\s*\(|\bthrow\b|\breturn\s+response\b/g)) {
    const at = open + 1 + t.index!;
    if (t[0] === "{") { const ls = Math.max(masked.lastIndexOf(";", at), masked.lastIndexOf("}", at), masked.lastIndexOf("{", at - 1)); conds.push(masked.slice(ls + 1, at)); depth++; continue; }
    if (t[0] === "}") { conds.pop(); depth--; continue; }
    if (t[0].startsWith("parent")) return undefined;
    if (t[0].startsWith("$next")) {
      passes++;
      if ((!checked || !held) && !(depth === 1 && /^\s*if\s*\([^!]*\bhasValid\w*Signature\w*\s*\(/.test(conds[0]))) return named || byName ? "maybe" : undefined;
      continue;
    }
    const semi = masked.indexOf(";", at);
    if (!NO_USER.test(code.slice(at, semi < 0 ? end : Math.min(semi, end)))) continue;
    if (depth === 0 && !/^abort\s*\(/.test(t[0])) checked = checked || /user\s*\(|\bAuth::|\bauth\s*\(|===|hash_equals|->get\s*\(|header\s*\(|bearerToken/.test(masked.slice(at, semi));
    else if (depth === 1 && /^\s*if\s*\(\s*!|^\s*if\b[^=]*===?\s*null|Auth::guest/.test(conds[0]) && /user\b|[tT]oken|Auth::|auth\s*\(|[kK]ey/.test(conds[0])) checked = true;
  }
  return checked && held && passes > 0 ? "session" : (named || byName || checked) && passes > 0 ? "maybe" : undefined;
}

/** middleware names in an argument: literals, arrays, X::class, X::class.':param'; anything else is "?". */
function mwNames(pf: PhpFile, s: Span, out: string[] = [], depth = 0): string[] {
  const t = slice(pf, s);
  const lead = t.length - t.trimStart().length;
  if (t.trim() === "") return out;
  if (depth < 3 && t.trimStart().startsWith("[")) {
    const items = splitArgs(pf.src, s.start + lead);
    if (!items) { out.push("?"); return out; }
    for (const it of items) mwNames(pf, it, out, depth + 1);
    return out;
  }
  const v = litOf(pf, s);
  if (v !== null) { out.push(v); return out; }
  const c = classOf(pf, s);
  if (c) { out.push(c.split("\\").pop()!); return out; }
  const cc = /^\s*\\?([\w\\]{1,300})::class\s*\.\s*/.exec(t);
  if (cc) { const p = litOf(pf, { start: s.start + cc[0].length, end: s.end }); out.push(cc[1].split("\\").pop()! + (p !== null ? (p.startsWith(":") ? p : ":" + p) : "")); return out; }
  out.push("?");
  return out;
}

interface Guards { kinds: GuardKind[]; weak: boolean; rate: boolean; rateUnknown: boolean; policy: boolean }
const NO_GUARDS: Guards = { kinds: [], weak: false, rate: false, rateUnknown: false, policy: false };
function applyNames(g: Guards, names: string[], aliases: Map<string, string>): Guards {
  const out = { ...g, kinds: [...g.kinds] };
  for (const n of names.flatMap((x) => aliases.get(GROUP + x)?.split("\n") ?? [x])) {
    const k = classifyMw(n, aliases);
    if (k === "rate") out.rate = true;
    else if (k !== "clear") out.kinds.push(k);
    if (/^can(:|$)/.test(n) || /^Authorize$/.test(n.split(":")[0])) out.policy = true;
  }
  return out;
}

/* ------------------------------------------------------------------ the pack ------------------------------------------------------------------ */

type Cover = (file: string, line: number, reason: CoverageReason, method?: string) => void;

export function mapPhp(files: RepoFile[]): PhpMapResult {
  const { names } = readComposer(files);
  const depTags = phpDepTags(names);
  const phpList = files.filter((f) => f.path.endsWith(".php"));
  const composer = files.some((f) => /(^|\/)composer\.json$/.test(f.path));
  if (!phpList.length && !composer) return { detected: false, found: [], uncovered: [], app: null, depTags };

  const classes: ClassInfo[] = [];
  const pfs = new Map<string, PhpFile>();
  const broken: string[] = [];
  for (const f of phpList) pfs.set(f.path, indexFile(f, classes, broken));
  const byFq = new Map<string, ClassInfo>();
  const byShort = new Map<string, ClassInfo[]>();
  for (const c of classes) {
    byFq.set(c.fqcn.toLowerCase(), c);
    const l = byShort.get(c.name.toLowerCase()) ?? [];
    l.push(c);
    byShort.set(c.name.toLowerCase(), l);
  }
  const findFq = (fq: string): ClassInfo | null => {
    const hit = byFq.get(fq.replace(/^\\/, "").toLowerCase());
    if (hit) return hit;
    const s = byShort.get(fq.split("\\").pop()!.toLowerCase());
    return s && s.length === 1 ? s[0] : null;
  };
  /** a class name as written in `pf` -> its class (use-imports, the file's namespace, then a unique short name). */
  const resolve = (pf: PhpFile, name: string, fallbackNs = ""): ClassInfo | null => {
    if (name.startsWith("\\")) return findFq(name.slice(1));
    const first = name.split("\\")[0];
    const imp = pf.uses.get(first);
    if (imp) return findFq(imp + name.slice(first.length));
    return byFq.get(((fallbackNs || pf.ns) ? (fallbackNs || pf.ns) + "\\" : "").toLowerCase() + name.toLowerCase()) ?? findFq(name);
  };
  const parentOf = (c: ClassInfo): ClassInfo | null => (c.parent ? resolve(c.pf, c.parent) : null);
  const lineage = (c: ClassInfo): ClassInfo[] => { const out = [c]; let p = parentOf(c); while (p && out.length < 4 && !out.includes(p)) { out.push(p); p = parentOf(p); } return out; };
  const extendsAny = (c: ClassInfo, re: RegExp) => lineage(c).some((x) => !!x.parent && re.test(x.parent.split("\\").pop()!));
  const models = new Set<ClassInfo>(classes.filter((c) => extendsAny(c, /^(Model|Authenticatable|Pivot|Eloquent)$/)
    || c.attrs.some((a) => /\bEntity\b/.test(c.pf.src.code.slice(a.start, a.end))) || /\\Entity$/.test(c.pf.ns)));
  const formRequests = new Set<ClassInfo>(classes.filter((c) => extendsAny(c, /^FormRequest$/)));
  const findMethod = (c: ClassInfo, name: string): { cls: ClassInfo; m: MethodInfo } | null => {
    for (const x of lineage(c)) { const m = x.methods.get(name.toLowerCase()); if (m) return { cls: x, m }; }
    return null;
  };

  const lay = {
    laravel: names.has("laravel/framework") || phpList.some((f) => /(^|\/)routes\/(web|api)\.php$/.test(f.path) && /\bRoute::/.test(f.text)),
    symfony: names.has("symfony/framework-bundle") || names.has("symfony/routing") || phpList.some((f) => /\buse\s+Symfony\\Component\\Routing\\/.test(f.text)),
  };

  const found: FoundRoute[] = [];
  /** `Route::any(...)` statements (file:line): their one POST route is marked as answering every method */
  const anyAt = new Set<string>();
  const uncovered: CoverageEntry[] = [];
  const cover: Cover = (file, line, reason, method) => uncovered.push(method ? { file, line, reason, method } : { file, line, reason });
  const rateAnywhere = files.some((f) => (f.path.endsWith(".php") || /\.ya?ml$/.test(f.path)) && PHP_RATE_ANYWHERE.test(f.path.endsWith(".php") ? pfs.get(f.path)!.src.code : f.text));
  // a file whose brackets do not balance is never read with a half-wiped table: route attributes in it are listed
  for (const p of broken) if (/#\[\s*(?:\\?[\w\\]{0,200}\\)?Route\b/.test(pfs.get(p)!.src.code)) cover(p, 1, "unparsed_export");
  let authSeen = false;
  const sig: PhpSignals = { globalWeak: false, rateLimitAnywhere: rateAnywhere };

  /** `cls` declares the method (its body); `routed` is the class the route names (its middleware and class attributes:
   *  an inherited action is guarded by the CHILD's constructor / attributes). `key` identifies the body for memos. */
  interface Handler { pf: PhpFile; code: string; masked: string; params: Span | null; cls: ClassInfo | null; routed: ClassInfo | null; method: string | null; key: string }
  interface ParamInfo { nullable: boolean; cls: ClassInfo | null; name: string; current: boolean }
  interface HandlerInfo { scan: BodyScan; items: ParamInfo[]; identities: string[]; ownerExtra: string; validated: boolean; ownerYes: boolean }
  const infoMemo = new Map<string, HandlerInfo>();
  const paramMemo = new Map<string, boolean>();
  const infoOf = (h: Handler): HandlerInfo => {
    const hit = infoMemo.get(h.key);
    if (hit) return hit;
    const items: ParamInfo[] = [];
    let validated = false, ownerExtra = "";
    const identities: string[] = [];
    if (h.params) for (const it of splitArgs(h.pf.src, h.params.start) ?? []) {
      const t = h.pf.src.masked.slice(it.start, it.end);
      const pm = /(\??)\\?([\w\\]{1,300})\s{1,20}&?\$(\w{1,64})\s*(?:=|$)/.exec(t);
      if (!pm) continue;
      const cls = resolve(h.pf, pm[2]);
      const current = /#\[\s{0,20}\\?(?:[\w\\]{0,200}\\)?CurrentUser\b/.test(t);
      if (current) identities.push(pm[3]);
      items.push({ nullable: !!pm[1], cls, name: pm[3], current });
      if (cls && formRequests.has(cls)) {
        validated = true;
        const auth = findMethod(cls, "authorize");
        if (auth) ownerExtra += cls.pf.src.code.slice(auth.m.at, auth.m.body.end) + "\n";
      }
    }
    for (const a of h.masked.matchAll(/\$(\w{1,64})\s{0,20}=\s{0,20}(?:\$request->user\(\)|auth\(\)->user\(\)|Auth::user\(\)|\$this->getUser\(\))/g)) identities.push(a[1]);
    const info = { scan: scanBody(h.code, h.masked), items, identities, ownerExtra, validated, ownerYes: ownerScoped(h.code + "\n" + ownerExtra, identities) };
    infoMemo.set(h.key, info);
    return info;
  };
  const emit = (file: string, line: number, method: Method, path: string, h: Handler | null, g: Guards, extraNames: string[] = [], aliases = new Map<string, string>()) => {
    const segments = segmentsOf(path);
    const params = segments.filter((s) => s.startsWith(":")).map((s) => s.slice(1)).filter((s) => /^\w{1,64}$/.test(s));
    let gg = applyNames(g, extraNames, aliases);
    let bound = false;
    const info = h ? infoOf(h) : null;
    for (const p of info?.items ?? []) {
      if (p.current && !p.nullable) gg = { ...gg, kinds: [...gg.kinds, "session"] };
      // Laravel binds by parameter name; Symfony's entity resolver also looks an entity up by an {id} route parameter
      if (p.cls && models.has(p.cls) && (params.includes(p.name) || (lay.symfony && params.includes("id")))) bound = true;
    }
    let paramRead: boolean | undefined;
    if (h) {
      const pk = h.key + "|" + params.join(",");
      paramRead = paramMemo.get(pk);
      if (paramRead === undefined) { paramRead = params.some((p) => new RegExp(`\\$${p}\\b`).test(h.masked)); paramMemo.set(pk, paramRead); }
    }
    if (gg.kinds.some((k) => k === "session" || k === "admin")) authSeen = true;
    const bodyKnown = !!h;
    const facts = phpHandlerFacts({
      method, shape: shapeOf(segments), segments, params, code: h?.code ?? "", masked: h?.masked ?? "", kinds: gg.kinds, weak: gg.weak,
      rate: gg.rate, rateUnknown: gg.rateUnknown, policy: gg.policy, ownerExtra: info?.ownerExtra ?? "", bound, validated: info?.validated ?? false,
      identities: info?.identities ?? [], imports: h?.pf.useList ?? [], bodyKnown, scan: info?.scan, ownerYes: info?.ownerYes, paramRead,
    }, sig);
    found.push({ file, line, method, segments, code: h?.code ?? "", masked: h?.masked ?? "", wrappers: "", imports: h?.pf.useList ?? [], bodyKnown, facts, lang: "php", ...(method === "POST" && anyAt.has(`${file}:${line}`) ? { anyMethod: true } : {}) });
  };
  const methodHandler = (cls: ClassInfo, name: string): Handler | null => {
    const fm = findMethod(cls, name);
    if (!fm) return null;
    const src = fm.cls.pf.src;
    return { pf: fm.cls.pf, code: src.code.slice(fm.m.at, fm.m.body.end), masked: src.masked.slice(fm.m.at, fm.m.body.end), params: fm.m.params, cls: fm.cls, routed: cls, method: fm.m.name, key: `${fm.cls.pf.path}#${fm.m.at}` };
  };

  if (lay.laravel) {
    const roots = [...new Set(phpList.filter((f) => /(^|\/)routes\/(web|api)\.php$/.test(f.path)).map((f) => f.path.slice(0, f.path.search(/routes\/(web|api)\.php$/))))];
    if (!roots.length) roots.push("");
    const reachedAll = new Set<string>();
    const onceCovered = new Set<string>();
    for (const root of roots.sort()) mapLaravel(root, reachedAll, onceCovered);
    // a PHP file that registers routes but that no loader reached (module route files, packages): listed, never dropped
    const REG = /\bRoute::(?:get|post|put|patch|delete|options|any|match|resource|apiResource|resources|apiResources|singleton|apiSingleton|group|view|redirect|inertia|livewire|fallback|middleware|prefix|controller|name)\s*\(/;
    for (const pf of pfs.values()) {
      if (reachedAll.has(pf.path) || onceCovered.has(pf.path)) continue;
      const r = REG.exec(pf.src.masked);
      if (r) { onceCovered.add(pf.path); cover(pf.path, lineOf(pf.src, r.index), "mount_unresolved"); }
    }
  }
  if (lay.symfony) mapSymfony();
  if (!lay.laravel && !lay.symfony) {
    // a PHP app we cannot read routes for: its entry files are listed, never guessed
    for (const pf of pfs.values()) {
      if (/(^|\/)index\.php$/.test(pf.path) || /\$_(?:GET|POST|REQUEST|FILES|COOKIE)\b/.test(pf.src.masked) || /php:\/\/input/.test(pf.src.code)) cover(pf.path, 1, "unparsed_export");
    }
  }
  const detected = lay.laravel || lay.symfony || uncovered.length > 0 || composer;
  const app = detected ? phpAppFacts(files, names, authSeen) : null;
  return { detected, found, uncovered, app, depTags };

  /* ------------------------------------------------------------------ Laravel ------------------------------------------------------------------ */

  function mapLaravel(root: string, reachedAll: Set<string>, onceCovered: Set<string>): void {
    const coverOnce = (file: string, line: number) => { if (!onceCovered.has(file)) { onceCovered.add(file); cover(file, line, "mount_unresolved"); } };
    // middleware aliases, global middleware and groups (Kernel.php up to Laravel 10, bootstrap/app.php from 11)
    const aliases = new Map<string, string>();
    const groups = new Map<string, string[]>();
    let apiThrottle = false;
    const kernel = pfs.get(root + "app/Http/Kernel.php");
    const boot = pfs.get(root + "bootstrap/app.php");
    const readPairs = (pf: PhpFile, open: number, fn: (k: string, v: Span) => void) => { for (const it of splitArgs(pf.src, open) ?? []) { const p = pair(pf, it); if (p) fn(p[0], p[1]); } };
    const globalNames: string[] = [];
    if (kernel) {
      const km = kernel.src.masked;
      for (const a of km.matchAll(/\$(middlewareAliases|routeMiddleware|middlewareGroups|middleware)\s*=\s*\[/g)) {
        const open = a.index! + a[0].length - 1;
        if (a[1] === "middleware") { globalNames.push(...mwNames(kernel, { start: open, end: closeOf(kernel.src, open) })); continue; }
        if (a[1] === "middlewareGroups") { readPairs(kernel, open, (k, v) => groups.set(k, mwNames(kernel, v))); continue; }
        readPairs(kernel, open, (k, v) => { const c = classOf(kernel, v); if (c) aliases.set(k, c.split("\\").pop()!); });
      }
      apiThrottle = (groups.get("api") ?? []).some((n) => classifyMw(n, aliases) === "rate");
    }
    if (boot) {
      const bm = boot.src.masked;
      for (const a of bm.matchAll(/->(alias|append|prepend|use|web|api|group|appendToGroup|prependToGroup|throttleApi)\s*\(/g)) {
        const open = a.index! + a[0].length - 1;
        const args = splitArgs(boot.src, open) ?? [];
        if (a[1] === "throttleApi") { apiThrottle = true; continue; }
        if (a[1] === "alias") { const arr = args[0] ? firstNonSpace(bm, args[0].start) : -1; if (arr >= 0 && bm[arr] === "[") readPairs(boot, arr, (k, v) => { const c = classOf(boot, v); if (c) aliases.set(k, c.split("\\").pop()!); }); continue; }
        if (a[1] === "append" || a[1] === "prepend" || a[1] === "use") { for (const x of args) globalNames.push(...mwNames(boot, x)); continue; }
        if (a[1] === "web" || a[1] === "api") { for (const x of args) { const n = named(boot, x); groups.set(a[1], [...(groups.get(a[1]) ?? []), ...mwNames(boot, n ? n[1] : x)]); } continue; }
        const gname = args[0] ? litOf(boot, args[0]) : null;
        if (gname && args[1]) groups.set(gname, [...(a[1] === "group" ? [] : groups.get(gname) ?? []), ...mwNames(boot, args[1])]);
      }
    }
    // a group is what these lists say, unless some code changes it at run time
    const changed = [...pfs.values()].some((pf) => /\b(?:middlewareGroup|removeFromGroup|replaceInGroup|removeMiddlewareFromGroup|flushMiddlewareGroups|setMiddlewareGroups)\s*\(/.test(pf.src.masked));
    for (const [n, names] of groups) if (!/^(?:web|api)$/.test(n)) {
      const all = (l: string[], d: number): string[] => l.flatMap((x) => groups.has(x) && !/^(?:web|api)$/.test(x) ? d > 3 ? ["?"] : all(groups.get(x)!, d + 1) : [x]);
      if (!aliases.has(n)) aliases.set(GROUP + n, changed ? "?" : all(names, 0).join("\n") || "web");
    }
    // what the app's own middleware classes do, read from their code
    const twice = new Set<string>();
    for (const pf of pfs.values()) {
      openRules(pf, aliases);
      if (!/\/Middleware\//.test(pf.path)) continue;
      const cls = pf.path.split("/").pop()!.replace(/\.php$/, "");
      const k = readMiddleware(cls, pf.src.masked, pf.src.code);
      if (twice.has(cls)) aliases.delete(READ_CLASS + cls); // two classes of one name: neither is used
      else if (k) aliases.set(READ_CLASS + cls, k);
      twice.add(cls);
    }
    if (globalNames.some((n) => { const k = classifyMw(n, aliases); return k !== "clear" && k !== "rate"; })) sig.globalWeak = true;
    const groupGuards = (name: string): Guards => {
      let g = applyNames(NO_GUARDS, groups.get(name) ?? [], aliases);
      // a group we cannot see (Laravel 11 keeps web / api inside the framework) never says "no rate limit"
      if (name === "api") g = { ...g, rate: g.rate || apiThrottle, rateUnknown: !kernel && !apiThrottle };
      // Laravel 11: `withRouting(api: ...)` puts the file into the group `api`, and the group is written out in the same file
      const wired = !!boot && !kernel && !changed && groups.has(name) && new RegExp(`\\bwithRouting\\s*\\([^()]*\\b${name}\\s*:`).test(boot.src.masked);
      if (!wired) g = { ...g, kinds: g.kinds.filter((k) => k !== "session" && k !== "admin" && k !== "api_key"), weak: g.weak || g.kinds.some((k) => k !== "clear") };
      return g;
    };

    /** `excluded`: a withoutMiddleware / excluded_middleware applies (it also strips controller middleware);
     *  `stack`: the route files being walked (an include of one of them is a cycle). */
    interface Ctx { prefix: string; prefixOk: boolean; g: Guards; controller: ClassInfo | null | undefined; ns: string; unresolved: boolean; depth: number; excluded: boolean; stack: string[] }
    const visited = new Set<string>();
    const expansions = new Map<string, number>();
    let budget = WALK_BUDGET;

    const includeTarget = (pf: PhpFile, s: Span): string | null => {
      const t = pf.src.code.slice(s.start, s.end).trim().replace(/;$/, "").trim();
      let m = /^base_path\s*\(\s*(['"])([^'"\n]{1,300})\1\s*\)$/.exec(t);
      if (m && !(m[1] === '"' && m[2].includes("$"))) return normPath(root + m[2]);
      m = /^(dirname\s*\(\s*)?__DIR__\s*\)?\s*\.\s*(['"])([^'"\n]{1,300})\2$/.exec(t);
      if (m) return normPath((m[1] ? dirOf(dirOf(pf.path)) : dirOf(pf.path)) + "/" + m[3]);
      return null;
    };

    /** route files whose name is put together at run time (`base_path(sprintf('routes/%s.main.php', $type))`,
     *  `base_path("routes/{$type}.php")`): every file of the repo's routes/ folder the fixed parts fit. The parts must name
     *  the folder and the ending, with one word in each gap; the group's prefix and middleware are the ones written here. */
    const includePattern = (pf: PhpFile, s: Span): string[] => {
      const t = pf.src.code.slice(s.start, s.end).trim();
      const f = /^base_path\s*\(\s*(?:sprintf\s*\(\s*'([^'\n]{1,200})'\s*,[^()]*\)|"([^"\n]{1,200})"|'([^'\n]{1,200})'\s*\.\s*\$\w+\s*\.\s*'([^'\n]{1,200})')\s*\)$/.exec(t);
      if (!f) return [];
      const shape = f[1] !== undefined ? f[1].replace(/%s/g, "\u0001") : f[2] !== undefined ? f[2].replace(/\{\$\w+\}|\$\w+/g, "\u0001") : `${f[3]}\u0001${f[4]}`;
      const parts = shape.split("\u0001");
      if (parts.length < 2 || parts.length > 4 || !/^\/?routes\//.test(parts[0]) || !/\.php$/.test(parts[parts.length - 1])) return [];
      const re = new RegExp(`^${parts.map((x) => x.replace(/^\//, "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[\\w-]+")}$`);
      return first([...pfs.keys()].filter((p) => p.startsWith(root + "routes/") && re.test(p.slice(root.length))), 16);
    };
    /** false = not walked (not in the repo, a cycle, or too deep): the caller lists the include. */
    const walkFile = (path: string, ctx: Ctx): boolean => {
      const pf = pfs.get(path);
      if (!pf || ctx.stack.includes(path) || ctx.depth > MAX_DEPTH) return false;
      reachedAll.add(path);
      if (budget < 0 || pf.src.unbalanced) { coverOnce(path, 1); return true; }
      const key = `${path}|${ctx.prefix}|${ctx.prefixOk}|${ctx.unresolved}|${ctx.excluded}|${ctx.ns}|${ctx.controller === undefined ? "-" : ctx.controller?.fqcn ?? "?"}|${JSON.stringify(ctx.g)}`;
      if (visited.has(key)) return true;
      const n = (expansions.get(path) ?? 0) + 1;
      expansions.set(path, n);
      if (n > MAX_EXPANSIONS) { coverOnce(path, 1); return true; }
      visited.add(key);
      walk(pf, 0, pf.src.masked.length, { ...ctx, stack: [...ctx.stack, path] });
      return true;
    };

    /** spans of [start, end) run only under a condition or a loop (`if (app()->isLocal()) { Route::… }`): routes in them
     *  may not exist in production, so they are never assured (one pass, a difference array). */
    const condSpans = (pf: PhpFile, start: number, end: number): Int32Array | null => {
      const m = pf.src.masked;
      const re = /\b(if|elseif|else|foreach|for|while|switch|unless)\b\s*/g;
      re.lastIndex = start;
      let diff: Int32Array | null = null;
      for (let x = re.exec(m); x && x.index < end; x = re.exec(m)) {
        let k = x.index + x[0].length;
        if (x[1] !== "else") {
          if (m[k] !== "(") continue;
          const c = closeOf(pf.src, k);
          if (c < 0) continue;
          k = c;
          while (k < end && /\s/.test(m[k])) k++;
        }
        let bEnd: number;
        if (m[k] === "{") { bEnd = closeOf(pf.src, k); if (bEnd < 0) continue; }
        else { const semi = m.indexOf(";", k); bEnd = semi < 0 ? end : semi + 1; }
        diff ??= new Int32Array(end - start + 2);
        diff[Math.max(0, k - start)]++;
        diff[Math.min(end - start + 1, bEnd - start)]--;
      }
      if (!diff) return null;
      for (let i = 1; i < diff.length; i++) diff[i] += diff[i - 1];
      return diff;
    };

    const walk = (pf: PhpFile, start: number, end: number, ctx: Ctx) => {
      if (pf.src.unbalanced) { coverOnce(pf.path, 1); return; }
      const m = pf.src.masked;
      const cond = condSpans(pf, start, end);
      const re = /\bRoute::(\w{1,60})\s*\(|\b(Volt|Folio|Auth)::(\w{1,60})\s*\(|\$router\s*->\s*(\w{1,60})\s*\(|->\s*loadRoutesFrom\s*\(|\b(?:require|require_once|include|include_once)\b/g;
      re.lastIndex = start;
      for (let hit = re.exec(m); hit && hit.index < end; hit = re.exec(m)) {
        const line = lineOf(pf.src, hit.index);
        // the walk budget ran out: the rest of this file is listed, never dropped
        if (--budget < 0) { coverOnce(pf.path, line); return; }
        const open = hit[0].endsWith("(") ? hit.index + hit[0].length - 1 : -1;
        if (hit[2]) {
          const c = closeOf(pf.src, open);
          if (c < 0) { coverOnce(pf.path, line); return; }
          re.lastIndex = c;
          if (hit[2] === "Auth") { if (hit[3] === "routes") cover(pf.path, line, "framework_owned"); continue; }
          cover(pf.path, line, "unparsed_export"); // Volt::route, Folio::path / Folio::route: component pages we do not read
          continue;
        }
        if (/loadRoutesFrom/.test(hit[0])) {
          const c = closeOf(pf.src, open);
          if (c < 0) { coverOnce(pf.path, line); return; }
          re.lastIndex = c;
          const target = includeTarget(pf, { start: open + 1, end: c - 1 });
          if (!target || !walkFile(target, { ...ctx, depth: ctx.depth + 1 })) cover(pf.path, line, "mount_unresolved");
          continue;
        }
        if (!hit[1] && !hit[4]) {
          const semi = m.indexOf(";", hit.index);
          const stop = semi < 0 ? end : Math.min(semi, end);
          const target = includeTarget(pf, { start: hit.index + hit[0].length, end: stop });
          if (target && pfs.has(target) && !walkFile(target, { ...ctx, depth: ctx.depth + 1 })) cover(pf.path, line, "mount_unresolved");
          re.lastIndex = stop;
          continue;
        }
        // the chain: Route::a(...)->b(...)->c(...)  ($router->a(...) inside a group closure is the same router)
        const calls: { name: string; open: number; args: Span[] }[] = [];
        let k = open;
        let close = closeOf(pf.src, k);
        if (close < 0) { coverOnce(pf.path, line); return; }
        calls.push({ name: hit[1] ?? hit[4], open: k, args: splitArgs(pf.src, k) ?? [] });
        const link = /\s*->\s*(\w{1,60})\s*\(/y;
        for (;;) {
          link.lastIndex = close;
          const l = link.exec(m);
          if (!l) break;
          k = close + l[0].length - 1;
          const c = closeOf(pf.src, k);
          if (c < 0) { coverOnce(pf.path, line); return; }
          calls.push({ name: l[1], open: k, args: splitArgs(pf.src, k) ?? [] });
          close = c;
        }
        re.lastIndex = close;
        const inCond = cond !== null && cond[hit.index - start] > 0;
        chain(pf, line, calls, inCond ? { ...ctx, g: { ...ctx.g, weak: true } } : ctx);
      }
    };

    const TERMINAL = /^(get|post|put|patch|delete|options|any|match|redirect|permanentRedirect|view|inertia|livewire|resource|apiResource|resources|apiResources|singleton|apiSingleton|fallback|group)$/;
    /** Route:: / $router-> calls that register no route (anything else with no route verb is listed). */
    const NON_ROUTE = /^(pattern|patterns|bind|model|macro|mixin|hasMacro|resourceVerbs|aliasMiddleware|middlewareGroup|pushMiddlewareToGroup|prependMiddlewareToGroup|removeMiddlewareFromGroup|substituteBindings|substituteImplicitBindings|has|current|currentRouteName|currentRouteNamed|currentRouteAction|currentRouteUses|is|getRoutes|getCurrentRoute|getCurrentRequest|input|uses|getFacadeRoot|clearResolvedInstances|singularResourceParameters|resourceParameters|setRoutes|middlewarePriority|getMiddleware|getMiddlewareGroups|getBindingCallback|matched|dispatch|dispatchToRoute|toRoute|gatherRouteMiddleware|resolveMiddleware|fake|spy|shouldReceive|swap|getPatterns|hasGroupStack|getGroupStack|getLastGroupPrefix|mergeWithLastGroup|respondWithRoute|permanentRedirect_|redirectToRoute)$/;
    const modify = (pf: PhpFile, ctx: Ctx, c: { name: string; args: Span[] }): Ctx => {
      switch (c.name) {
        case "prefix": { const v = c.args[0] ? litOf(pf, c.args[0]) : null; return v === null ? { ...ctx, prefixOk: false } : { ...ctx, prefix: joinPath(ctx.prefix, v) }; }
        case "middleware": return { ...ctx, g: applyNames(ctx.g, c.args.flatMap((a) => mwNames(pf, a)), aliases) };
        case "can": { const v = c.args[0] ? litOf(pf, c.args[0]) : null; return { ...ctx, g: { ...applyNames(ctx.g, [`can:${v ?? "?"}`], aliases), policy: true } }; }
        // Laravel strips excluded middleware from route, group AND controller middleware (route(): ctrl guards too)
        case "withoutMiddleware": return { ...ctx, excluded: true, g: { ...ctx.g, kinds: [], weak: true } };
        case "controller": { const n = c.args[0] ? classOf(pf, c.args[0]) : null; return { ...ctx, controller: n ? resolve(pf, n) : null }; }
        case "namespace": { const v = c.args[0] ? litOf(pf, c.args[0]) : null; return { ...ctx, ns: v ?? ctx.ns }; }
        default: return ctx;
      }
    };

    /** a route action -> its handler (null = not in the repo), or "missing" when the class is here without the method. */
    const action = (pf: PhpFile, s: Span | undefined, ctx: Ctx): Handler | null | "missing" => {
      if (!s) return null;
      const t = slice(pf, s);
      const lead = t.length - t.trimStart().length;
      if (/^\s*(?:static\s+)?(?:function|fn)\b/i.test(t)) {
        const p = m0(pf.src.masked, s.start + lead, s.end, "(");
        return { pf, code: pf.src.code.slice(s.start, s.end), masked: t, params: p >= 0 ? { start: p, end: closeOf(pf.src, p) } : null, cls: null, routed: null, method: null, key: `${pf.path}#${s.start}` };
      }
      let cls: ClassInfo | null = null, meth: string | null = null, named = false;
      if (t.trimStart().startsWith("[")) {
        const items = splitArgs(pf.src, s.start + lead) ?? [];
        const cn = items[0] ? classOf(pf, items[0]) : null;
        meth = items[1] ? litOf(pf, items[1]) : null;
        if (cn) { cls = resolve(pf, cn); named = true; }
      } else if (classOf(pf, s)) { cls = resolve(pf, classOf(pf, s)!); meth = "__invoke"; named = true; }
      else {
        const v = litOf(pf, s);
        if (v !== null && v.includes("@")) { const [c, mm] = v.split("@"); cls = resolve(pf, c, ctx.ns || "App\\Http\\Controllers"); meth = mm; named = true; }
        else if (v !== null && ctx.controller !== undefined) { cls = ctx.controller; meth = v; named = true; }
      }
      if (!named || !cls || !meth) return null;
      return methodHandler(cls, meth) ?? "missing";
    };

    const ctrlMemo = new Map<string, Guards>();
    /**
     * Controller middleware for the ROUTED class (an inherited action is guarded by the child's constructor):
     *   • constructor `$this->middleware(...)` counts only as a top-level statement of the body; one under an `if`, a
     *     loop or an expression makes the route weak (it may not be registered);
     *   • a parent's constructor counts only while the child has no constructor or calls `parent::__construct(`;
     *   • the static `middleware()` (HasMiddleware) is the most derived one only (PHP static resolution).
     */
    const ctrlGuards = (h: Handler | null): Guards => {
      const top = h?.routed ?? h?.cls;
      if (!top || !h?.method) return NO_GUARDS;
      const want = h.method.toLowerCase();
      const mk = `${top.fqcn}|${want}`;
      const memo = ctrlMemo.get(mk);
      if (memo) return memo;
      let g = NO_GUARDS;
      let ctorLive = true, statDone = false;
      for (const c of lineage(top)) {
        const pf = c.pf;
        const ctor = c.methods.get("__construct");
        if (ctorLive && ctor) {
          const m = pf.src.masked;
          const body = m.slice(ctor.body.start, ctor.body.end);
          if (/\bauthorizeResource\s*\(/.test(body)) g = { ...g, policy: true };
          const pos = [...body.matchAll(/\$this->middleware\s*\(/g)].map((x) => ctor.body.start + x.index!);
          const tops = new Set<number>();
          if (pos.length) {
            let d = 0, prev = "{", pi = 0;
            for (let k = ctor.body.start + 1; k < ctor.body.end - 1 && pi < pos.length; k++) {
              if (k === pos[pi]) { if (d === 0 && (prev === ";" || prev === "{" || prev === "}")) tops.add(k); pi++; }
              const ch = m[k];
              if (ch === "(" || ch === "[" || ch === "{") d++; else if (ch === ")" || ch === "]" || ch === "}") d--;
              if (ch !== " " && ch !== "\t" && ch !== "\n" && ch !== "\r") prev = ch;
            }
          }
          for (const at of pos) {
            if (!tops.has(at)) { g = { ...g, weak: true }; continue; }
            const open = m.indexOf("(", at);
            const close = closeOf(pf.src, open);
            if (close < 0) { g = { ...g, weak: true }; continue; }
            const mwArgs = (splitArgs(pf.src, open) ?? []).flatMap((a) => mwNames(pf, a));
            const lim = /\s*->\s*(only|except)\s*\(/y;
            lim.lastIndex = close;
            const lm = lim.exec(m);
            if (lm) {
              const lo = close + lm[0].length - 1;
              const items = splitArgs(pf.src, lo) ?? [];
              const list = items.length === 1 ? listOf(pf, items[0]) : items.map((x) => litOf(pf, x)).every((x) => x !== null) ? items.map((x) => litOf(pf, x)!) : null;
              if (!list) { g = { ...g, weak: true }; continue; }
              const inList = list.some((x) => x.toLowerCase() === want);
              if ((lm[1] === "only") !== inList) continue;
            }
            g = applyNames(g, mwArgs, aliases);
          }
          if (!/\bparent::__construct\s*\(/.test(body)) ctorLive = false;
        }
        const stat = statDone ? undefined : c.methods.get("middleware");
        if (stat) {
          statDone = true;
          const body = pf.src.masked.slice(stat.body.start, stat.body.end);
          const r = /\breturn\s*\[/.exec(body);
          if (!r) { g = { ...g, weak: true }; continue; }
          for (const it of splitArgs(pf.src, stat.body.start + r.index + r[0].length - 1) ?? []) {
            const t = slice(pf, it);
            const nm = /^\s*new\s+\\?(?:[\w\\]{0,200}\\)?Middleware\s*\(/.exec(t);
            if (!nm) { const n = mwNames(pf, it); if (n.includes("?")) g = { ...g, weak: true }; else g = applyNames(g, n, aliases); continue; }
            const args = splitArgs(pf.src, it.start + nm[0].length - 1) ?? [];
            let applies = true, ok = true;
            const mwList: string[] = [];
            for (const a of args) {
              const n = named(pf, a);
              if (n && (n[0] === "only" || n[0] === "except")) {
                const list = listOf(pf, n[1]);
                if (!list) { ok = false; continue; }
                const inList = list.some((x) => x.toLowerCase() === want);
                if ((n[0] === "only") !== inList) applies = false;
              } else if (!n || n[0] === "middleware") mwList.push(...mwNames(pf, n ? n[1] : a));
            }
            if (!ok) g = { ...g, weak: true };
            else if (applies) g = applyNames(g, mwList, aliases);
          }
        }
      }
      ctrlMemo.set(mk, g);
      return g;
    };
    const merge = (a: Guards, b: Guards): Guards => ({ kinds: [...a.kinds, ...b.kinds], weak: a.weak || b.weak, rate: a.rate || b.rate, rateUnknown: a.rateUnknown, policy: a.policy || b.policy });

    const route = (pf: PhpFile, line: number, method: Method, path: string, h: Handler | null | "missing", ctx: Ctx) => {
      if (ctx.unresolved || !ctx.prefixOk) { cover(pf.path, line, "mount_unresolved", method); return; }
      if (h === "missing") { cover(pf.path, line, "no_handler", method); return; }
      let cg = ctrlGuards(h);
      if (ctx.excluded) cg = { ...cg, kinds: [], weak: true }; // conservative: any exclusion makes the controller's guards unknown
      emit(pf.path, line, method, joinPath(ctx.prefix, path), h, merge(ctx.g, cg), [], aliases);
    };

    const chain = (pf: PhpFile, line: number, calls: { name: string; open: number; args: Span[] }[], ctx0: Ctx) => {
      const t = calls.findIndex((c) => TERMINAL.test(c.name));
      if (t < 0) { if (!NON_ROUTE.test(calls[0].name)) cover(pf.path, line, "unparsed_export"); return; }
      let ctx = ctx0;
      for (let i = 0; i < t; i++) ctx = modify(pf, ctx, calls[i]);
      const term = calls[t];
      const post = calls.slice(t + 1);
      if (term.name === "group") {
        let args = term.args;
        if (t === 0 && args.length >= 2) {
          // Route::group(['prefix' => ..., 'middleware' => ...], fn)
          const arr = firstNonSpace(pf.src.masked, args[0].start);
          if (pf.src.masked[arr] === "[") for (const it of splitArgs(pf.src, arr) ?? []) {
            const p = pair(pf, it);
            if (!p) { ctx = { ...ctx, g: { ...ctx.g, weak: true } }; continue; }
            ctx = modify(pf, ctx, { name: p[0] === "as" ? "name" : p[0], args: [p[1]] });
            if (p[0] === "excluded_middleware" || p[0] === "withoutMiddleware") ctx = { ...ctx, excluded: true, g: { ...ctx.g, kinds: [], weak: true } };
          }
          args = args.slice(1);
        }
        for (const c of post) ctx = modify(pf, ctx, c);
        const body = args[args.length - 1];
        if (!body) return;
        // nesting past MAX_DEPTH is listed, never walked (deep nesting would otherwise exhaust the stack)
        if (ctx.depth >= MAX_DEPTH) { cover(pf.path, line, "mount_unresolved"); return; }
        const bt = slice(pf, body);
        if (/^\s*(?:static\s+)?function\b/i.test(bt)) {
          const p = m0(pf.src.masked, body.start, body.end, "(");
          const pc = p >= 0 ? closeOf(pf.src, p) : -1;
          const brace = pc >= 0 ? m0(pf.src.masked, pc, body.end, "{") : -1;
          const bend = brace >= 0 ? closeOf(pf.src, brace) : -1;
          if (bend > 0) walk(pf, brace, bend, { ...ctx, depth: ctx.depth + 1 });
          return;
        }
        if (/^\s*(?:static\s+)?fn\b/.test(bt)) { walk(pf, body.start, body.end, { ...ctx, depth: ctx.depth + 1 }); return; }
        const target = includeTarget(pf, body);
        const several = target ? [] : includePattern(pf, body);
        if (several.length) { for (const p of several) if (!walkFile(p, { ...ctx, depth: ctx.depth + 1 })) cover(pf.path, line, "mount_unresolved"); return; }
        if (!target || !walkFile(target, { ...ctx, depth: ctx.depth + 1 })) cover(pf.path, line, "mount_unresolved");
        return;
      }
      let rctx = ctx;
      for (const c of post) rctx = modify(pf, rctx, c);
      const a = term.args;
      const lit = (i: number) => (a[i] ? litOf(pf, a[i]) : null);
      const verb = term.name.toUpperCase();
      switch (term.name) {
        case "get": case "post": case "put": case "patch": case "delete": {
          const p = lit(0);
          if (p === null) { cover(pf.path, line, "dynamic_path", verb); return; }
          route(pf, line, verb as Method, p, action(pf, a[1], rctx), rctx);
          return;
        }
        case "options": cover(pf.path, line, "unsupported_method", "OPTIONS"); return;
        case "any": {
          // answers every method: assessed as the state-changing one (POST)
          const p = lit(0);
          if (p === null) { cover(pf.path, line, "dynamic_path", "POST"); return; }
          anyAt.add(`${pf.path}:${line}`);
          route(pf, line, "POST", p, action(pf, a[1], rctx), rctx);
          return;
        }
        case "redirect": case "permanentRedirect": cover(pf.path, line, "any_method"); return;
        case "fallback": cover(pf.path, line, "dynamic_path"); return;
        case "livewire": cover(pf.path, line, "unparsed_export", "GET"); return;
        case "view": case "inertia": {
          const p = lit(0);
          if (p === null) { cover(pf.path, line, "dynamic_path", "GET"); return; }
          route(pf, line, "GET", p, null, rctx);
          return;
        }
        case "match": {
          const ms = a[0] ? listOf(pf, a[0]) : null;
          const p = lit(1);
          if (!ms) { cover(pf.path, line, "dynamic_method"); return; }
          if (p === null) { cover(pf.path, line, "dynamic_path"); return; }
          const h = action(pf, a[2], rctx);
          for (const mm of [...new Set(ms.map((x) => x.toUpperCase()))]) {
            if ((METHODS as readonly string[]).includes(mm)) route(pf, line, mm as Method, p, h, rctx);
            else cover(pf.path, line, "unsupported_method", mm);
          }
          return;
        }
        case "resource": case "apiResource": case "singleton": case "apiSingleton": {
          resource(pf, line, term.name, lit(0), a[1] ? classOf(pf, a[1]) : null, post, rctx);
          return;
        }
        case "resources": case "apiResources": {
          const arr = a[0] ? firstNonSpace(pf.src.masked, a[0].start) : -1;
          if (arr < 0 || pf.src.masked[arr] !== "[") { cover(pf.path, line, "dynamic_path"); return; }
          for (const it of splitArgs(pf.src, arr) ?? []) {
            const p = pair(pf, it);
            if (!p) { cover(pf.path, line, "dynamic_path"); continue; }
            resource(pf, line, term.name === "resources" ? "resource" : "apiResource", p[0], classOf(pf, p[1]), post, rctx);
          }
          return;
        }
      }
    };

    const ACTIONS: Record<string, [string, Method, string][]> = {
      resource: [["index", "GET", ""], ["create", "GET", "create"], ["store", "POST", ""], ["show", "GET", "{}"], ["edit", "GET", "{}/edit"], ["update", "PUT", "{}"], ["update", "PATCH", "{}"], ["destroy", "DELETE", "{}"]],
      apiResource: [["index", "GET", ""], ["store", "POST", ""], ["show", "GET", "{}"], ["update", "PUT", "{}"], ["update", "PATCH", "{}"], ["destroy", "DELETE", "{}"]],
      singleton: [["show", "GET", ""], ["edit", "GET", "edit"], ["update", "PUT", ""], ["update", "PATCH", ""]],
      apiSingleton: [["show", "GET", ""], ["update", "PUT", ""], ["update", "PATCH", ""]],
    };
    const singular = (w: string) => w.replace(/-/g, "_").replace(/ies$/, "y").replace(/(ss|sh|ch|x)es$/, "$1").replace(/([^s])s$/, "$1");
    const resource = (pf: PhpFile, line: number, kind: string, name: string | null, ctrlName: string | null, post: { name: string; args: Span[] }[], ctx: Ctx) => {
      if (name === null) { cover(pf.path, line, "dynamic_path"); return; }
      let only: string[] | null = null, except: string[] | null = null, unknownFilter = false;
      const listArgs = (args: Span[]) => args.length === 1 ? listOf(pf, args[0]) : args.map((x) => litOf(pf, x)).every((x) => x !== null) ? args.map((x) => litOf(pf, x)!) : null;
      let actions = [...ACTIONS[kind]];
      for (const c of post) {
        if (c.name === "only") { only = listArgs(c.args); if (!only) unknownFilter = true; }
        if (c.name === "except") { except = listArgs(c.args); if (!except) unknownFilter = true; }
        if (c.name === "creatable" && kind === "singleton") actions.push(["create", "GET", "create"], ["store", "POST", ""], ["destroy", "DELETE", ""]);
        if (c.name === "destroyable" || (c.name === "creatable" && kind === "apiSingleton")) actions.push(["destroy", "DELETE", ""]);
      }
      if (unknownFilter) { cover(pf.path, line, "dynamic_method"); return; }
      actions = actions.filter(([n]) => (!only || only.includes(n)) && (!except || !except.includes(n)));
      const parts = name.split(".");
      const shallow = post.some((c) => c.name === "shallow");
      let base = "";
      parts.forEach((p, i) => { base += "/" + p + (i < parts.length - 1 ? `/{${singular(p)}}` : ""); });
      const last = parts[parts.length - 1];
      const memberBase = shallow ? "/" + last : base;
      const cls = ctrlName ? resolve(pf, ctrlName) : null;
      for (const [act, method, suffix] of actions) {
        const isMember = suffix.startsWith("{}");
        const path = isMember && !kind.toLowerCase().includes("singleton")
          ? memberBase + `/{${singular(last)}}` + suffix.slice(2)
          : base + (suffix ? "/" + suffix : "");
        const h: Handler | null | "missing" = cls ? (methodHandler(cls, act) ?? "missing") : null;
        route(pf, line, method, path, h, ctx);
      }
    };

    const start = (g: Guards, prefix: string): Ctx => ({ prefix, prefixOk: true, g, controller: undefined, ns: "", unresolved: false, depth: 0, excluded: false, stack: [] });
    // loaders: bootstrap/app.php and service providers register route files (and sometimes routes) themselves
    for (const pf of pfs.values()) if (pf.path === root + "bootstrap/app.php" || pf.path.startsWith(root + "app/Providers/")) {
      reachedAll.add(pf.path);
      walk(pf, 0, pf.src.masked.length, { ...start(NO_GUARDS, ""), stack: [pf.path] });
    }
    const reached = (p: string) => reachedAll.has(p);
    let usingCustom = false;
    let apiPrefix = "api";
    if (boot) {
      const w = /->withRouting\s*\(/.exec(boot.src.masked);
      if (w) for (const x of splitArgs(boot.src, w.index + w[0].length - 1) ?? []) {
        const n = named(boot, x);
        if (n?.[0] === "using") usingCustom = true;
        if (n?.[0] === "apiPrefix") { const v = litOf(boot, n[1]); if (v !== null) apiPrefix = v; }
      }
    }
    if (!usingCustom) {
      if (!reached(root + "routes/web.php")) walkFile(root + "routes/web.php", start(groupGuards("web"), ""));
      if (!reached(root + "routes/api.php")) walkFile(root + "routes/api.php", start(groupGuards("api"), apiPrefix));
    }
    // other route files nobody loads: their routes are listed (we cannot know their prefix or middleware)
    for (const pf of pfs.values()) {
      if (!pf.path.startsWith(root + "routes/") || reached(pf.path) || !/\bRoute::/.test(pf.src.masked)) continue;
      walkFile(pf.path, { ...start(NO_GUARDS, ""), unresolved: true });
    }
  }

  /* ------------------------------------------------------------------ Symfony ------------------------------------------------------------------ */

  function mapSymfony(): void {
    const yamlAll = files.filter((f) => /(^|\/)config\/routes(\/[^/]{1,200}){0,2}\.ya?ml$/.test(f.path)).sort((a, b) => (a.path < b.path ? -1 : 1));
    const yamlFiles = yamlAll.slice(0, MAX_YAML_FILES);
    for (const f of yamlAll.slice(MAX_YAML_FILES)) cover(f.path, 1, "unparsed_export");
    const yamlPaths = new Set(yamlFiles.map((f) => f.path));
    // PHP (RoutingConfigurator) and XML route config are not read: listed
    for (const f of files) if (/(^|\/)config\/routes(\/[^/]{1,200}){0,2}\.(php|xml)$/.test(f.path)) cover(f.path, 1, "unparsed_export");
    // one security.yaml per Symfony app (the directory that holds config/): a route takes the one whose app holds it
    const secs: { root: string; conf: SecurityConfig }[] = files.filter((f) => /(^|\/)config\/packages\/security\.ya?ml$/.test(f.path)).map((f) => {
      const root = f.path.slice(0, f.path.search(/config\/packages\/security\.ya?ml$/));
      const conf = readSecurity(f.text);
      // an environment-specific security file (config/packages/prod/…) may change the rules: never assured
      if (files.some((x) => x.path.startsWith(root + "config/packages/prod/security."))) conf.unsure = true;
      return { root, conf };
    });
    const secFor = (file: string) => { let best: { root: string; conf: SecurityConfig } | null = null; for (const s of secs) if (file.startsWith(s.root) && (!best || s.root.length > best.root.length)) best = s; return best; };
    const imports: { dir: string | null; prefix: string }[] = [];

    /** which firewall serves `path`: "on" (access_control enforced), "off" (security: false, or no firewall matches),
     *  "maybe" (a pattern we cannot expand, a request_matcher / host / methods firewall, or no firewalls read). */
    const fwFor = (fws: Firewall[] | null, path: string): "on" | "off" | "maybe" => {
      if (!fws) return "maybe";
      const brace = path.indexOf("{");
      const lit = brace < 0 ? path : path.slice(0, brace);
      for (const fw of fws) {
        if (fw.unsure) return "maybe";
        let match = true;
        if (fw.pattern !== null) {
          const pre = regexPrefixes(fw.pattern);
          if (!pre) return "maybe";
          match = false;
          for (const p of pre) {
            if (path.startsWith(p) && (brace < 0 || p.length <= lit.length)) { match = true; break; }
            if (brace >= 0 && p.startsWith(lit) && p.length > lit.length) return "maybe"; // the prefix reaches into a parameter
          }
        }
        if (match) return fw.off ? "off" : "on";
      }
      return "off";
    };
    const ADMIN_ROLE = /^ROLE_(?:SUPER_)?ADMIN$/;
    const accessFor = (file: string, path: string, method: string): GuardKind | null => {
      const sec = secFor(file);
      if (!sec) return null;
      let out: GuardKind | null = null;
      for (const r of sec.conf.access) {
        if (r.methods && !r.methods.includes(method)) continue;
        let match = true;
        if (r.path !== null) {
          if (!/^\^?[\w/-]{0,300}$/.test(r.path)) { out = "maybe"; break; } // a real regex: never evaluated (it comes from the repo)
          const lit = r.path.replace(/^\^/, "");
          match = r.path.startsWith("^") ? path.startsWith(lit) : path.includes(lit);
        }
        if (!match) continue;
        if (r.conditional) out = "maybe";
        else if (r.roles.some((x) => x === "PUBLIC_ACCESS" || x === "IS_AUTHENTICATED_ANONYMOUSLY")) out = "clear";
        // a role list lets in anyone holding ANY of them (affirmative): admin only when every role is an admin role
        else if (r.roles.length && r.roles.every((x) => ADMIN_ROLE.test(x))) out = "admin";
        else if (r.roles.length && r.roles.every((x) => /^(IS_AUTHENTICATED\w{0,30}|ROLE_\w{1,60})$/.test(x))) out = "session";
        else out = "maybe";
        break;
      }
      if (sec.conf.unsure) return out === null || out === "clear" ? (out === null ? "maybe" : out) : "maybe";
      if (out === null || out === "clear") return out;
      return fwFor(sec.conf.firewalls, path) === "on" ? out : "maybe";
    };
    const granted = (v: string | null): GuardKind => {
      if (v === null) return "maybe";
      if (v === "PUBLIC_ACCESS") return "clear";
      if (ADMIN_ROLE.test(v)) return "admin";
      if (/^(IS_AUTHENTICATED\w{0,30}|ROLE_\w{1,60})$/.test(v)) return "session";
      return "maybe";
    };
    interface AttrItem { name: string; args: Span[]; line: number }
    const attrItems = (pf: PhpFile, spans: Span[]): AttrItem[] => {
      const out: AttrItem[] = [];
      for (const s of spans) for (const it of splitArgs(pf.src, s.start + 1) ?? []) {
        const t = slice(pf, it);
        const nm = /^\s*\\?([\w\\]{1,300})\s*/.exec(t);
        if (!nm) continue;
        const after = it.start + nm[0].length;
        const args = pf.src.masked[after] === "(" ? splitArgs(pf.src, after) ?? [] : [];
        out.push({ name: nm[1].split("\\").pop()!, args, line: lineOf(pf.src, it.start + (t.length - t.trimStart().length)) });
      }
      return out;
    };
    /** env: undefined = none, null = not a literal. */
    const routeArgs = (pf: PhpFile, a: AttrItem): { path: string | null; methods: string[] | null; hasMethods: boolean; env?: string | null } => {
      let path: string | null = null, methods: string[] | null = null, hasMethods = false, pos = 0;
      let env: string | null | undefined;
      for (const x of a.args) {
        const n = named(pf, x);
        if (!n) { if (pos++ === 0) path = litOf(pf, x); continue; }
        if (n[0] === "path") path = litOf(pf, n[1]);
        if (n[0] === "methods") { hasMethods = true; methods = listOf(pf, n[1]); if (methods) methods = methods.flatMap((s) => s.split("|")).map((s) => s.trim().toUpperCase()); }
        if (n[0] === "env") env = litOf(pf, n[1]);
      }
      return { path, methods, hasMethods, env };
    };
    const guardsOf = (pf: PhpFile, items: AttrItem[], g: Guards): Guards => {
      let out = g;
      for (const a of items) {
        if (a.name === "IsGranted") {
          let v: string | null = null, subject = false, pos = 0;
          for (const x of a.args) { const n = named(pf, x); if (!n) { if (pos++ === 0) v = litOf(pf, x); else subject = true; } else if (n[0] === "attribute") v = litOf(pf, n[1]); else if (n[0] === "subject") subject = true; }
          const k = granted(v);
          out = { ...out, kinds: [...out.kinds, k], policy: out.policy || subject || k === "maybe" };
        } else if (a.name === "Security") {
          const v = a.args[0] ? litOf(pf, a.args[0]) : null;
          // only the plain expression is read: `is_granted('ROLE_ADMIN') or true` is "maybe"
          out = { ...out, kinds: [...out.kinds, v !== null && /^\s*is_granted\(\s*(['"])ROLE_(?:SUPER_)?ADMIN\1\s*\)\s*$/.test(v) ? "admin" : "maybe"] };
        }
      }
      return out;
    };
    /** `alts`: the same route under other import prefixes (overlapping imports): an access rule that differs between
     *  them is "maybe", never a guard. */
    const emitSf = (file: string, line: number, method: string, path: string, h: Handler | null, g: Guards, alts: string[] = []) => {
      if (!(METHODS as readonly string[]).includes(method)) { cover(file, line, "unsupported_method", method); return; }
      let acc = accessFor(file, path, method);
      for (const a of alts) if (accessFor(file, a, method) !== acc) acc = "maybe";
      const gg = acc && acc !== "clear" ? { ...g, kinds: [...g.kinds, acc] } : g;
      emit(file, line, method as Method, path, h, gg);
    };

    // YAML route files
    for (const f of yamlFiles) {
      const dir = dirOf(f.path);
      if (yamlTruncated(f.text)) cover(f.path, 1, "unparsed_export");
      const visit = (e: YamlEntry) => {
        // `when@dev:` / `when@test:` routes do not exist in production; `when@prod:` ones do
        if (/^when@/.test(e.key)) { if (e.key === "when@prod") e.children.forEach(visit); return; }
        if (e.children.length) { e.children.forEach(visit); return; }
        const p = e.props;
        if (p.has("alias")) return;
        if (p.has("resource")) {
          const res = unquote(p.get("resource.path") ?? p.get("resource") ?? "");
          if (res.startsWith("@")) { cover(f.path, e.line, "framework_owned"); return; }
          const type = unquote(p.get("type") ?? "");
          if (res === "routing.controllers" || ((type === "attribute" || type === "annotation") && !/\.\w{1,5}$/.test(res))) {
            imports.push({ dir: res === "routing.controllers" ? null : normPath(dir + "/" + res), prefix: unquote(p.get("prefix") ?? "") });
            return;
          }
          if (/\.ya?ml$/.test(res) && !p.has("prefix") && yamlPaths.has(normPath(dir + "/" + res))) return; // read on its own
          cover(f.path, e.line, "unparsed_export");
          return;
        }
        if (!p.has("path") || p.has("?")) { cover(f.path, e.line, "unparsed_export"); return; }
        const path = unquote(p.get("path")!);
        if (path === "" || inlineMap(p.get("path")!)) { cover(f.path, e.line, "dynamic_path"); return; }
        const ctrl = unquote(p.get("controller") ?? p.get("defaults._controller") ?? "");
        let h: Handler | null = null;
        if (ctrl) {
          const [cn, mn] = ctrl.includes("::") ? ctrl.split("::") : [ctrl, "__invoke"];
          const cls = findFq(cn);
          if (cls) { h = methodHandler(cls, mn); if (!h) { cover(f.path, e.line, "no_handler"); return; } }
        }
        // PHP attributes are not inherited: class attributes from the routed class, method attributes from the declaring one
        let g = NO_GUARDS;
        if (h?.cls) {
          const top = h.routed ?? h.cls;
          g = guardsOf(top.pf, attrItems(top.pf, top.attrs), NO_GUARDS);
          g = guardsOf(h.cls.pf, attrItems(h.cls.pf, h.cls.methods.get(h.method!.toLowerCase())?.attrs ?? []), g);
        }
        if (!p.has("methods")) { cover(f.path, e.line, "any_method"); return; }
        for (const mm of new Set(inlineList(p.get("methods")!).flatMap((s) => s.split("|")).map((s) => s.trim().toUpperCase()))) emitSf(f.path, e.line, mm, path, h, g);
      };
      for (const e of readEntries(f.text)) visit(e);
    }

    // attribute routes
    for (const c of classes) {
      const pf = c.pf;
      const isRoute = (a: AttrItem) => a.name === "Route" && (pf.uses.get("Route") ?? "").includes("Routing") || a.name === "Route" && !pf.uses.has("Route");
      const classItems = attrItems(pf, c.attrs);
      const classRoute = classItems.find(isRoute);
      const methodRoutes = [...c.methods.values()].map((m) => ({ m, items: attrItems(pf, m.attrs) })).filter((x) => x.items.some(isRoute) || (x.m.name === "__invoke" && classRoute));
      if (!methodRoutes.length) continue;
      // overlapping imports: the longest matching dir wins the reported path; the others are kept as alternatives
      const imps = imports.filter((i) => i.dir === null || pf.path.startsWith(i.dir + "/"));
      const best = imps.reduce<{ dir: string | null; prefix: string } | null>((a, b) => (!a || (b.dir ?? "").length >= (a.dir ?? "").length ? b : a), null);
      const altPrefixes = [...new Set(imps.map((i) => i.prefix))].filter((x) => x !== (best?.prefix ?? ""));
      let prefix = "";
      let prefixOk = true;
      let classEnvSkip = false;
      if (classRoute) {
        const ra = routeArgs(pf, classRoute);
        if (ra.path === null) prefixOk = false; else prefix = ra.path;
        if (ra.env === null) prefixOk = false; else if (ra.env !== undefined && ra.env !== "prod") classEnvSkip = true;
      }
      if (classEnvSkip) continue;
      const classG = guardsOf(pf, classItems, NO_GUARDS);
      for (const { m, items } of methodRoutes) {
        const h: Handler = { pf, code: pf.src.code.slice(m.at, m.body.end), masked: pf.src.masked.slice(m.at, m.body.end), params: m.params, cls: c, routed: c, method: m.name, key: `${pf.path}#${m.at}` };
        const g = guardsOf(pf, items, classG);
        const routes = items.filter(isRoute);
        const list = routes.length ? routes.map((r) => ({ line: r.line, ra: routeArgs(pf, r) })) : [{ line: classRoute!.line, ra: { ...routeArgs(pf, classRoute!), path: "" } }];
        for (const { line, ra } of list) {
          if (ra.env !== undefined && ra.env !== null && ra.env !== "prod") continue; // a dev / test-only route
          if (!prefixOk || ra.path === null || ra.env === null) { cover(pf.path, line, "dynamic_path"); continue; }
          const local = routes.length ? joinPath(prefix, ra.path) : joinPath(prefix);
          const path = joinPath(best?.prefix ?? "", local);
          const alts = altPrefixes.map((x) => joinPath(x, local));
          if (!ra.hasMethods) { cover(pf.path, line, "any_method"); continue; }
          if (!ra.methods) { cover(pf.path, line, "dynamic_method"); continue; }
          for (const mm of new Set(ra.methods)) emitSf(pf.path, line, mm, path, h, g, alts);
        }
      }
    }

    // docblock @Route annotations are comments: listed, never read
    const rawText = new Map(phpList.map((f) => [f.path, f.text]));
    for (const pf of pfs.values()) {
      const text = rawText.get(pf.path)!;
      for (const a of text.matchAll(/@Route\s*\(/g)) if (pf.src.masked[a.index!] === " ") cover(pf.path, lineOf(pf.src, a.index!), "unparsed_export");
    }
  }
}

/** first index of `ch` in masked[from, to), or -1. */
function m0(masked: string, from: number, to: number, ch: string): number {
  const k = masked.indexOf(ch, from);
  return k >= 0 && k < to ? k : -1;
}
