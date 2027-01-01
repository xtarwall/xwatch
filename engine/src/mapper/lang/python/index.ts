/**
 * Python language pack for the XWatch mapper: FastAPI (and Starlette-style APIRouter), Flask (+ blueprints) and Django
 * (urls.py, function and class views, DRF routers / viewsets). Reads files only; runs nothing; no network.
 *
 * Output is the same as the JS finders: FoundRoute (with its facts already worked out by the Python extractor) and
 * CoverageEntry for every route candidate it could not summarise, so the mapper's invariant "every route summarised or
 * listed as not understood" holds. Schema v1 has no Python framework names, so the app facts say framework "unknown";
 * the brain's rules fire on route facts, not on the framework.
 */
import { first, reached } from "../../limits.ts";
import { holds, writesSomething } from "../../flow.ts";
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method } from "../../summary-v1.ts";
import { METHODS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { literalAt } from "../../source.ts";
import { preparePy, blockAfter, lineOf, pyMatchClose, pySplitArgs } from "./source.ts";
import type { PySource } from "./source.ts";
import { readPyManifests, pyDepTags, pyLayout, pyAppFacts, PY_RATE_PKGS } from "./manifest.ts";
import { pyHandlerFacts, modelClasses, signatureOf, PY_RATE_ANYWHERE, PY_GLOBAL_RATE } from "./facts.ts";
import type { DepKind, DepRef, PySignals } from "./facts.ts";

export interface PyMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  /** wire dependency tags (schema-v1 DEPS members). */
  depTags: string[];
  /** a rate limiter is present somewhere (package or code). */
  rateLimitAnywhere: boolean;
}

const MAX_MOUNTS = 8;
const MAX_DEPTH = 8;
/** every router expansion in one map (mounts of mounts): past it, the remaining mounts read as unresolved. */
const MOUNT_BUDGET = 5000;
/** Django url items walked in one map (each include re-walks a file under its prefix): past it, unresolved. */
const URL_ITEM_BUDGET = 20_000;
/** a hook body longer than this is not read for a guard (it still blocks a "none"). */
const HOOK_MAX = 16 * 1024;
/** FastAPI / Starlette security scheme classes: an instance used as a dependency rejects a request with no credential. */
const SCHEME = /^(OAuth2PasswordBearer|OAuth2AuthorizationCodeBearer|OAuth2|HTTPBearer|HTTPBasic|HTTPDigest|OpenIdConnect|APIKeyHeader|APIKeyQuery|APIKeyCookie)$/;
/** a dependency body that may check sign-in. */
const DEP_AUTHISH = /\w*(auth|Auth|login|Login|token|Token|jwt|JWT|permission|Permission|verify|Verify|admin|Admin|bearer|Bearer|api_key|apikey|APIKey|credential|Credential|current_user)\w*|\brequest\.(session|user|headers|cookies)\b|\b40[13]\b/;
/** a hook that branches on which request it sees guards only some routes: it may block a "none", never set a guard. */
const HOOK_COND = /\brequest\.(path|full_path|endpoint|blueprint|url|url_rule|base_url|method|scope)\b|\bscope\s*\[/;

/* ------------------------------------------------------------------ per-file index ------------------------------------------------------------------ */

interface Span { start: number; end: number }
interface PyDef {
  kind: "def" | "class";
  name: string;
  indent: number;
  /** offset of `def` / `async` / `class`. */
  at: number;
  line: number;
  /** the parenthesised args/bases [open, close). */
  paren: Span | null;
  body: Span;
  decorators: Span[];
}
interface ImportInfo {
  /** local name -> module + imported name (`from m import n as local`). */
  from: Map<string, { mod: string; name: string }>;
  /** local name -> module (`import a.b as local`, `import a`). */
  mods: Map<string, string>;
  /** every module named (for touch hints). */
  all: string[];
  /** modules imported whole (`from m import *`). */
  stars: string[];
}
interface PyFile { path: string; src: PySource; defs: PyDef[]; imports: ImportInfo; assigns?: Map<string, number> }

function indexFile(f: RepoFile): PyFile {
  const src = preparePy(f.text);
  const m = src.masked;
  // decorators: '@' at a line start, through the matching ')' when it is a call
  const decs: Span[] = [];
  for (const d of m.matchAll(/^[ \t]*@[ \t]*[\w.]+/gm)) {
    const at = d.index! + d[0].indexOf("@");
    let end = d.index! + d[0].length;
    let k = end;
    while (k < m.length && (m[k] === " " || m[k] === "\t")) k++;
    if (m[k] === "(") { const c = pyMatchClose(src, k); end = c > 0 ? c : k + 1; }
    decs.push({ start: at, end });
  }
  const nextSig = (from: number) => { let k = from; while (k < m.length && /\s/.test(m[k])) k++; return k; };
  const decByNext = new Map<number, Span>();
  for (const d of decs) decByNext.set(nextSig(d.end), d);
  const defs: PyDef[] = [];
  for (const d of m.matchAll(/^([ \t]*)((?:async[ \t]+)?(def|class))[ \t]+(\w+)/gm)) {
    const indent = d[1].length;
    const at = d.index! + indent;
    let k = d.index! + d[0].length;
    while (k < m.length && (m[k] === " " || m[k] === "\t")) k++;
    let paren: Span | null = null;
    if (m[k] === "(") {
      const c = pyMatchClose(src, k);
      if (c < 0) continue;
      paren = { start: k, end: c };
      k = c;
    }
    // the header's ':' (after an optional `-> annotation`)
    let colon = -1;
    // brackets are jumped through the table (an unclosed one ends the search): linear, never a rescan
    for (let j = k; j < m.length && j < k + 2000; j++) {
      const ch = m[j];
      if (ch === "(" || ch === "[" || ch === "{") { const e = pyMatchClose(src, j); if (e < 0) break; j = e - 1; }
      else if (ch === ")" || ch === "]" || ch === "}") break;
      else if (ch === ":") { colon = j; break; }
      else if (ch === "\n" && m[j - 1] !== "\\") break;
    }
    if (colon < 0) continue;
    const body = blockAfter(src, colon, indent);
    const decorators: Span[] = [];
    let p = at;
    for (let guard = 0; guard < 50; guard++) { const dd = decByNext.get(p); if (!dd) break; decorators.unshift(dd); p = dd.start; }
    defs.push({ kind: d[3] as "def" | "class", name: d[4], indent, at, line: lineOf(src, at), paren, body, decorators });
  }
  const imports: ImportInfo = { from: new Map(), mods: new Map(), all: [], stars: [] };
  for (const im of m.matchAll(/^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|[^\n]*)/gm)) {
    imports.all.push(im[1]);
    if (/^\(?\s*\*/.test(im[2])) { imports.stars.push(im[1]); continue; }
    for (const part of im[2].replace(/[()\\]/g, " ").split(",")) {
      const x = /^\s*(\w+)(?:\s+as\s+(\w+))?\s*$/.exec(part);
      if (x) imports.from.set(x[2] ?? x[1], { mod: im[1], name: x[1] });
    }
  }
  for (const im of m.matchAll(/^[ \t]*import[ \t]+([^\n]+)/gm)) {
    for (const part of im[1].split(",")) {
      const x = /^\s*([\w.]+)(?:\s+as\s+(\w+))?\s*$/.exec(part);
      if (!x) continue;
      imports.all.push(x[1]);
      imports.mods.set(x[2] ?? x[1].split(".")[0], x[2] ? x[1] : x[1].split(".")[0]);
    }
  }
  return { path: f.path, src, defs, imports };
}

const text = (pf: PyFile, s: Span) => ({ code: pf.src.code.slice(s.start, s.end), masked: pf.src.masked.slice(s.start, s.end) });
/** a wrap piece with its FastAPI dependencies resolved (decorator / router / include `dependencies=`). */
const depWrap = (repo: Repo, pf: PyFile, s: Span): Wrap => {
  const t = text(pf, s), deps = repo.depsIn(pf, t.masked);
  // a dependency or decorator of the repo whose own code lets strangers through is not trusted for its name
  const open = deps.filter((d) => d.name && repo.hollow(pf, d)), decs = repo.hollowDecorator(pf, t.masked), hollow = [...open.map((d) => d.name), ...decs];
  const out = (x: string) => hollow.reduce((y, n) => y.split(n).join("_".repeat(n.length)), x);
  return { code: out(t.code), masked: out(t.masked), weak: decs.length || open.some((d) => d.kind !== "clear") ? "auth" : "", deps: deps.map((d) => d.kind) };
};

/** A literal that is the WHOLE argument (not an f-string): its value; otherwise null. */
function argLiteral(pf: PyFile, a: Span): string | null {
  const pre = /^\s*[rRuU]?/.exec(pf.src.masked.slice(a.start, a.end))![0].length;
  const lit = literalAt(pf.src, a.start + pre);
  if (!lit || lit.hasExpr) return null;
  if (pf.src.masked.slice(lit.end, a.end).trim() !== "") return null;
  return lit.value;
}
/** `key=value` argument of a call. */
function kwarg(pf: PyFile, args: Span[], key: string): Span | null {
  for (const a of args) {
    const s = pf.src.masked.slice(a.start, a.end);
    const m = new RegExp(`^\\s*${key}\\s*=(?!=)`).exec(s);
    if (m) return { start: a.start + m[0].length, end: a.end };
  }
  return null;
}
const positional = (pf: PyFile, args: Span[]) => args.filter((a) => !/^\s*\w+\s*=(?!=)/.test(pf.src.masked.slice(a.start, a.end)) && !/^\s*\*/.test(pf.src.masked.slice(a.start, a.end)));

/** A list / tuple of string literals -> upper-case values; null when any element is not a plain literal. */
function literalList(pf: PyFile, v: Span): string[] | null {
  const s = pf.src.masked.slice(v.start, v.end).trim();
  const open = v.start + pf.src.masked.slice(v.start, v.end).indexOf(s[0] ?? "");
  if (s[0] !== "[" && s[0] !== "(") return null;
  const items = pySplitArgs(pf.src, open);
  if (!items) return null;
  const out: string[] = [];
  for (const it of items) { const l = argLiteral(pf, it); if (l === null) return null; out.push(l.toUpperCase()); }
  return out;
}

interface Lineage { classes: { pf: PyFile; d: PyDef }[]; bases: string; open: boolean }
/** packages whose base classes never check sign-in unless their name says so (the name stays in the text we read). */
const SIGN_IN_MODULE = /auth|login|jwt|security|principal|permission|^(?:django|rest_framework|fastapi|starlette|flask|ninja|allauth|guardian|functools|slowapi|drf)\w*(?:\.|$)/i;
const ROLE_WORD = /\b[\w.]*(?:role|admin|superuser|staff|scope|perm)\w*/i;
/** does this code ask for a role: in a condition, a comparison, a membership test or an argument of a call that answers?
 *  A docstring, a log line, a message or a text in a variable asks nothing. */
function asksRole(code: string, masked: string): boolean {
  const c = code.split("\n"), m = masked.split("\n");
  for (let i = 0; i < Math.min(m.length, 400); i++) {
    const x = m[i]!, y = c[i] ?? "";
    if (/^\s*(?:raise|print|#)|^\s*(?:\w+\.)*(?:log\w*|debug|info|warn\w*|error|print)\s*[.(]/.test(x)) continue;
    const cond = /^\s*(?:if|elif|assert|while|return|and|or|not)\b/.test(x) || /[^=!<>]==|!=|\bnot\s+in\b|\bin\b/.test(x);
    if (cond && (ROLE_WORD.test(x) || /(?:==|!=|\bin\b)\s*[[({]?\s*["'][\w:. -]*(?:role|admin|superuser|staff|scope|perm)|["'][\w:. -]*(?:role|admin|superuser|staff|scope|perm)[\w:. -]*["']\s*(?:==|!=|\bnot\s+in\b|\bin\b)/i.test(y))) return true;
    if (/\b(?:has|check|require|verify|ensure|is)_?\w*\s*\([^()]*$|\b(?:has|check|require|verify|ensure|is)_?\w*\s*\([^()]*\)|\b(?:Security|Depends)\s*\(/i.test(x) && ROLE_WORD.test(y)) return true;
  }
  return false;
}
const KNOWN_BASE_MODS = /^(django|rest_framework|fastapi|starlette|flask|pydantic|typing|typing_extensions|abc|enum|collections)(\.|$)/;

/* ------------------------------------------------------------------ module resolution ------------------------------------------------------------------ */

class Repo {
  files = new Map<string, PyFile>();
  paths: string[] = [];
  private resolved = new Map<string, string | null>();
  private defs = new Map<string, PyDef | null>();
  private depMemo = new Map<string, DepKind>();
  private aliasMemo = new Map<string, DepRef[]>();
  private depBudget = 2000;
  constructor(list: PyFile[]) { for (const f of list) this.files.set(f.path, f); this.paths = [...this.files.keys()]; }
  /** dotted module (relative dots allowed) -> file path (memoised: a hostile url file repeats the same include). */
  resolve(fromFile: string, mod: string): string | null {
    const key = (mod.startsWith(".") ? fromFile.split("/").slice(0, -1).join("/") : "") + "|" + mod;
    if (this.resolved.has(key)) return this.resolved.get(key)!;
    const r = this.resolveUncached(fromFile, mod);
    this.resolved.set(key, r);
    return r;
  }
  private resolveUncached(fromFile: string, mod: string): string | null {
    const dots = /^\.*/.exec(mod)![0].length;
    const rest = mod.slice(dots).split(".").filter(Boolean);
    if (dots > 0) {
      const dir = fromFile.split("/").slice(0, -1);
      for (let i = 1; i < dots; i++) dir.pop();
      const base = [...dir, ...rest].join("/");
      for (const c of [`${base}.py`, `${base}/__init__.py`]) if (this.files.has(c.replace(/^\//, ""))) return c.replace(/^\//, "");
      return null;
    }
    const base = rest.join("/");
    let best: string | null = null;
    for (const c of [`${base}.py`, `${base}/__init__.py`]) {
      for (const p of this.paths) if ((p === c || p.endsWith("/" + c)) && (best === null || p.length < best.length)) best = p;
      if (best) return best;
    }
    return null;
  }
  /** a name used in `pf` -> (file, name) where it is defined: same file, `from m import name`, or `mod.name`, through
   *  packages that only pass it on (`from .base import *`, `from .base import Name` in an `__init__.py`). */
  symbol(pf: PyFile, expr: string): { file: string; name: string } | null {
    const s = this.symbolHere(pf, expr);
    return s ? this.passedOn(s.file, s.name, 0) ?? s : null;
  }
  private passMemo = new Map<string, { file: string; name: string } | null>();
  private passedOn(file: string, name: string, depth: number): { file: string; name: string } | null {
    if (this.def(file, name) || this.assignment(file, name) !== null) return { file, name };
    const key = `${file}#${name}`;
    if (this.passMemo.has(key)) return this.passMemo.get(key)!;
    this.passMemo.set(key, null); // a cycle ends here
    const pf = this.files.get(file);
    let out: { file: string; name: string } | null = null;
    if (pf && depth < 6) {
      const imp = pf.imports.from.get(name);
      const f = imp ? this.resolve(file, imp.mod) : null;
      if (imp && f) out = this.passedOn(f, imp.name, depth + 1);
      for (const m of out || imp ? [] : first(pf.imports.stars, 40)) { const g = this.resolve(file, m); if (g) out = this.passedOn(g, name, depth + 1); if (out) break; }
    }
    this.passMemo.set(key, out);
    return out;
  }
  private constants = new Map<string, { times: Map<string, number>; value: Map<string, string | null> }>();
  /** a module-level name set once to a plain string (`prefix = ""`): its value; null when it is anything else. */
  constant(pf: PyFile, name: string): string | null {
    const sym = this.symbol(pf, name);
    const f = sym ? this.files.get(sym.file) : undefined;
    const at = sym && f ? this.assignment(sym.file, sym.name) : null;
    if (!sym || !f || at === null) return null;
    let all = this.constants.get(sym.file);
    if (!all) { // how often each name is set, counted once per file
      all = { times: new Map(), value: new Map() };
      for (const m of f.src.masked.matchAll(/^(\w+)[ \t]*(?::[^=\n]{0,200})?=(?!=)/gm)) all.times.set(m[1]!, (all.times.get(m[1]!) ?? 0) + 1);
      this.constants.set(sym.file, all);
    }
    if (all.times.get(sym.name) !== 1) return null;
    let v = all.value.get(sym.name);
    if (v === undefined) {
      const nl = f.src.masked.indexOf("\n", at);
      const end = nl < 0 ? f.src.masked.length : nl;
      v = end - at > 1_000 ? null : argLiteral(f, { start: at, end });
      all.value.set(sym.name, v);
    }
    return v;
  }
  /** a module-level `name = [ ... ]` of this file. */
  listAt(pf: PyFile, name: string): boolean {
    const at = this.assignment(pf.path, name);
    return at !== null && /^\s*\[/.test(pf.src.masked.slice(at, at + 200));
  }
  private lineMemo = new Map<string, Lineage>();
  /** a class and the repo classes it inherits from, nearest first (the class, then each base depth-first); `open` = a base
   *  the repo does not hold and no framework we know ships, which may check sign-in where we cannot see it. */
  lineage(pf: PyFile, cls: PyDef): Lineage {
    const key = `${pf.path}#${cls.at}`;
    const hit = this.lineMemo.get(key);
    if (hit) return hit;
    const out: Lineage = { classes: [], bases: "", open: false };
    const seen = new Set<string>();
    const add = (p: PyFile, c: PyDef, depth: number) => {
      const k = `${p.path}#${c.at}`;
      if (seen.has(k)) return;
      if (depth > 8 || out.classes.length >= 24) { out.open = true; return; }
      seen.add(k);
      out.classes.push({ pf: p, d: c });
      if (!c.paren) return;
      out.bases += p.src.masked.slice(c.paren.start, c.paren.end) + "\n";
      for (const b of positional(p, pySplitArgs(p.src, c.paren.start) ?? [])) {
        const name = p.src.masked.slice(b.start, b.end).trim().replace(/\[[\s\S]*$/, "");
        const sym = /^[\w.]+$/.test(name) ? this.symbol(p, name) : null;
        const f = sym ? this.files.get(sym.file) : undefined;
        const d = sym && f ? this.def(sym.file, sym.name, "class") : null;
        if (d && f) { add(f, d, depth + 1); continue; }
        const head = name.split(".")[0];
        const mod = p.imports.from.get(head)?.mod ?? p.imports.mods.get(head) ?? "";
        if (!KNOWN_BASE_MODS.test(mod) && !/^(object|Exception|ABC|Generic|Protocol)$/.test(name)) out.open = true;
      }
    };
    add(pf, cls, 0);
    this.lineMemo.set(key, out);
    return out;
  }
  private symbolHere(pf: PyFile, expr: string): { file: string; name: string } | null {
    const parts = expr.trim().split(".");
    if (parts.length === 1) {
      const n = parts[0];
      const imp = pf.imports.from.get(n);
      // written again in this file below the import: that one counts
      if (imp && !pf.defs.some((d) => d.indent === 0 && d.name === n)) {
        const f = this.resolve(pf.path, imp.mod);
        if (f) return { file: f, name: imp.name };
        return null;
      }
      return { file: pf.path, name: n };
    }
    if (parts.length === 2) {
      const [a, b] = parts;
      const imp = pf.imports.from.get(a);
      let f: string | null = null;
      if (imp) f = this.resolve(pf.path, `${imp.mod}${imp.mod.endsWith(".") ? "" : "."}${imp.name}`);
      else if (pf.imports.mods.has(a)) f = this.resolve(pf.path, pf.imports.mods.get(a)!);
      return f ? { file: f, name: b } : null;
    }
    return null;
  }
  /** a name that refers to a MODULE (`from app import urls`, `import app.urls as u`) -> its file. */
  moduleFile(pf: PyFile, expr: string): string | null {
    const e = expr.trim();
    if (!/^\w+$/.test(e)) return null;
    const imp = pf.imports.from.get(e);
    if (imp) return this.resolve(pf.path, `${imp.mod}${imp.mod.endsWith(".") ? "" : "."}${imp.name}`);
    const mod = pf.imports.mods.get(e);
    return mod ? this.resolve(pf.path, mod) : null;
  }
  def(file: string, name: string, kind?: "def" | "class"): PyDef | null {
    const key = `${file}#${name}#${kind ?? ""}`;
    if (this.defs.has(key)) return this.defs.get(key)!;
    const pf = this.files.get(file);
    let best: PyDef | null = null;
    if (pf) for (const d of pf.defs) if (d.name === name && (!kind || d.kind === kind) && (best === null || d.indent < best.indent)) best = d;
    this.defs.set(key, best);
    return best;
  }
  /** module-level `name = ...` in a file -> offset just past the "=" (index built once per file, linear). */
  private assignment(file: string, name: string): number | null {
    const pf = this.files.get(file);
    if (!pf) return null;
    if (!pf.assigns) {
      pf.assigns = new Map();
      for (const m of pf.src.masked.matchAll(/^(\w+)[ \t]*(?::[^=\n]{0,200})?=(?!=)/gm)) if (!pf.assigns.has(m[1])) pf.assigns.set(m[1], m.index! + m[0].length);
    }
    return pf.assigns.get(name) ?? null;
  }

  /**
   * Every FastAPI `Depends(x)` / `Security(x)` in masked text, resolved: a security scheme instance (OAuth2PasswordBearer,
   * HTTPBearer, APIKeyHeader, ... without auto_error=False) is a sign-in check; a plain helper that takes no request,
   * header, cookie or token and never raises (get_db, pagination) cannot be one; anything else, unresolved included, MAY
   * be one (it blocks a "none" and never gives a guard). An `Annotated[..., Depends(x)]` alias used as a parameter type
   * (`user: CurrentUser`) is followed too. Bounded: depth 4, one shared budget, memoised.
   */
  depsIn(pf: PyFile, masked: string, depth = 0): DepRef[] {
    const out: DepRef[] = [];
    for (const m of masked.matchAll(/\b(Depends|Security)\s*\(\s*([\w.]*)\s*(\(?)/g)) {
      if (out.length >= 32) { reached(); break; }
      const before = masked.slice(Math.max(0, m.index! - 160), m.index!);
      const param = /(\w+)\s*(?::[^=,()]*)?=\s*$/.exec(before)?.[1] ?? /(\w+)\s*:\s*Annotated\s*\[[^\]=]*$/.exec(before)?.[1] ?? null;
      const own = before.slice(Math.max(before.lastIndexOf(","), before.lastIndexOf("(")) + 1);
      const optional = /Optional\s*\[|\|\s*None\b|\bNone\s*\|/.test(own) || /Annotated\s*\[\s*(Optional\s*\[|[\w.]+\s*\|\s*None)[^\]]*\]?\s*,\s*$/.test(before);
      const name = m[2];
      let kind: DepKind;
      if (optional || /optional|or_none|maybe/i.test(name)) kind = "maybe";
      else if (!name) kind = "maybe";
      else if (m[3] === "(") {
        // a call expression: a scheme constructed in place (`Depends(HTTPBearer())`), else unknown
        const open = m.index! + m[0].length - 1;
        let e = open, d = 0;
        for (; e < masked.length && e < open + 400; e++) { if (masked[e] === "(") d++; else if (masked[e] === ")" && --d === 0) break; }
        const args = masked.slice(open, e);
        const scheme = SCHEME.exec(name.split(".").pop()!);
        kind = "maybe"; // any text passes for a credential there
        if (scheme && !/auto_error\s*=\s*False/.test(args)) { out.push({ kind, param, name, scheme: true }); continue; }
      } else kind = this.resolveDep(pf, name, depth);
      out.push({ kind, param, name, ...(kind === "maybe" && name && this.isScheme(pf, name) ? { scheme: true } : {}) });
    }
    // `user: CurrentUser` where CurrentUser = Annotated[User, Depends(get_current_user)]
    let tries = 0;
    for (const m of masked.matchAll(/(?:^|[(,])\s*(\w+)\s*:\s*([A-Z]\w*)\s*(?=[,)=]|$)/g)) {
      if (++tries > 32 || out.length >= 32) { reached(); break; }
      const alias = this.aliasDeps(pf, m[2], depth);
      for (const d of alias) out.push({ kind: d.kind, param: m[1], name: d.name, ...(d.scheme ? { scheme: true } : {}) });
    }
    return out;
  }
  /** `Name = Annotated[..., Depends(x)]` -> the dependencies it carries. Memoised; a cycle, the depth limit or the
   *  shared budget gives a "maybe" (never an empty list, which could let a "none" through). */
  private aliasDeps(pf: PyFile, typeName: string, depth: number): DepRef[] {
    const sym = this.symbol(pf, typeName);
    if (!sym || !/^\w+$/.test(sym.name)) return [];
    const key = `${sym.file}#${sym.name}`;
    const hit = this.aliasMemo.get(key);
    if (hit) return hit;
    const cut: DepRef[] = [{ kind: "maybe", param: null, name: typeName }];
    if (depth > 3 || --this.depBudget < 0) return cut;
    this.aliasMemo.set(key, cut); // in progress: a self-referencing alias reads as "maybe"
    const at = this.assignment(sym.file, sym.name);
    const f = this.files.get(sym.file);
    let out: DepRef[] = [];
    const a = at !== null && f ? /^[ \t]*Annotated[ \t]*\[/.exec(f.src.masked.slice(at, at + 200)) : null;
    if (a && f && at !== null) {
      const open = at + a[0].length - 1;
      const close = pyMatchClose(f.src, open);
      out = close < 0 || close - open > 2000 ? cut : this.depsIn(f, f.src.masked.slice(open, close), depth + 1).map((d) => ({ ...d, param: null }));
    }
    this.aliasMemo.set(key, out);
    return out;
  }
  /** `security = HTTPBearer()` of this repo. */
  private isScheme(pf: PyFile, name: string): boolean {
    const sym = this.symbol(pf, name), at = sym && /^\w+$/.test(sym.name) ? this.assignment(sym.file, sym.name) : null, f = sym ? this.files.get(sym.file) : undefined;
    const rhs = at !== null && f ? /^[ \t]*(?:\w+\.)*(\w+)[ \t]*\(/.exec(f.src.masked.slice(at, at + 300)) : null;
    return !!rhs && SCHEME.test(rhs[1]!);
  }
  private replaced: Set<string> | null = null;
  /** `app.dependency_overrides[get_current_user] = lambda: ...` outside the tests: FastAPI calls the other function. */
  private overridden(name: string): boolean {
    if (!this.replaced) {
      this.replaced = new Set();
      for (const [path, f] of this.files) {
        if (/(?:^|\/)(?:tests?|testing)\/|(?:^|\/)(?:test_[^/]*|conftest)\.py$|_test\.py$/.test(path)) continue;
        for (const m of f.src.masked.matchAll(/\bdependency_overrides\b[ \t]*(\[[ \t]*([\w.]+)[ \t]*\][ \t]*=(?!=)|=(?!=)|\.(?:update|setdefault|__setitem__)\b)/g)) this.replaced.add(m[2]?.split(".").pop() ?? "*");
      }
    }
    return this.replaced.has("*") || this.replaced.has(name);
  }
  /** does `test_func`, or what `user_passes_test` is given, say yes to signed-in people only? */
  asksWho(pf: PyFile, masked: string): boolean {
    const back = /^\s*lambda\b[^:\n]*:([\s\S]*)$/.exec(masked)?.[1], returns = back !== undefined ? [back] : [...masked.matchAll(/^[ \t]*return\b[ \t]*([^\n]*)/gm)].map((x) => x[1]!);
    void pf;
    const good = (x: string): boolean => x.split(/\bor\b/).every((part) => !/^[\s(]*not\b/.test(part) && /\.(?:is_authenticated|is_staff|is_superuser|is_admin|is_\w*(?:member|owner|moderator|editor|manager)\w*|has_\w+|role|groups|user_permissions|can_\w+)\b|(?:==|\bin\b)[ \t]*(?:self\.)?request\.user\b(?!\.)|(?:request\.user|\buser|\bu)[ \t]*(?:==|\bin\b)|\bsuper\s*\(/.test(part));
    return returns.length > 0 && returns.some(good) && returns.every((x) => good(x) || /^\s*False\b/.test(x));
  }
  /** the dependency's code is in the repo and does not do what its name says (`get_current_user` that may return None, a
   *  `require_admin` that asks for no role). */
  hollow(pf: PyFile, d: DepRef): boolean {
    const sym = this.symbol(pf, d.name);
    const f = sym ? this.files.get(sym.file) : undefined;
    const def = sym && f ? this.def(sym.file, sym.name, "def") : null;
    if (!def || !f) return false;
    if (d.kind === "maybe" || d.kind === "clear") return true;
    return /admin|superuser|role/i.test(d.name) && !asksRole(f.src.code.slice((def.paren?.end ?? def.at), def.body.end), f.src.masked.slice((def.paren?.end ?? def.at), def.body.end));
  }
  private decorators = new Map<string, boolean>();
  /** `@requires_auth` written in the repo: its name counts only when the function it puts around the handler lets nobody
   *  unknown get to the call of the handler. Code that cannot be followed is not trusted either. */
  hollowDecorator(pf: PyFile, masked: string): string[] {
    const n = /^@\s*([\w.]+)/.exec(masked)?.[1];
    if (n && /(?:^|\.)user_passes_test$/.test(n)) { // only as good as the question it is given
      const arg = /^@\s*[\w.]+\s*\(\s*([\s\S]*)\)\s*$/.exec(masked)?.[1] ?? "", fn = /^(\w+)\s*(?:,|$)/.exec(arg)?.[1];
      const s2 = fn ? this.symbol(pf, fn) : null, f2 = s2 ? this.files.get(s2.file) : undefined, d2 = s2 && f2 ? this.def(s2.file, s2.name, "def") : null;
      return (d2 && f2 ? this.asksWho(f2, f2.src.masked.slice(d2.at, d2.body.end)) : this.asksWho(pf, arg.replace(/,[ \t]*(?:login_url|redirect_field_name)[ \t]*=[\s\S]*$/, ""))) ? [] : ["user_passes_test"];
    }
    if (!n || !DEP_AUTHISH.test(n) && !/user|require|session|role|member|staff|owner|guard|protect|secur/i.test(n)) return []; // no name of a check
    const sym = n ? this.symbol(pf, n) : null, f = sym ? this.files.get(sym.file) : undefined;
    const d = sym && f ? this.def(sym.file, sym.name, "def") : null;
    // from a package: only one that is about sign-in, or the framework itself, is trusted for the name
    const from = n && !sym ? pf.imports.from.get(n.split(".")[0]!)?.mod ?? pf.imports.mods.get(n.split(".")[0]!) : undefined;
    if (n && from && !SIGN_IN_MODULE.test(from)) return [n.split(".").pop()!];
    if (!n || !f || !d) return [];
    const key = `${f.path}#${d.at}`;
    let bad = this.decorators.get(key);
    if (bad === undefined) {
      const inner = f.defs.filter((x) => x.kind === "def" && x.at > d.at && x.body.end <= d.body.end);
      const last = inner[inner.length - 1], outer = inner[inner.length - 2] ?? d;
      const fn = outer.paren ? /^\(\s*(\w+)/.exec(f.src.masked.slice(outer.paren.start, outer.paren.end))?.[1] : undefined;
      // `current_app.login_manager.unauthorized()` and the like refuse too; the call of the handler is the way on
      bad = !last || !fn || inner.length > 2 || !holds(f.src.code.slice(last.at, last.body.end), f.src.masked.slice(last.at, last.body.end), "python", "gate", { pass: new RegExp(`\\b${fn}\\s*\\(|\\bensure_sync\\s*\\(\\s*${fn}\\b`) });
      this.decorators.set(key, bad);
    }
    return bad ? [n.split(".").pop()!] : [];
  }
  private resolveDep(pf: PyFile, name: string, depth: number): DepKind {
    if (depth > 3) return "maybe";
    const sym = this.symbol(pf, name);
    if (!sym || !/^\w+$/.test(sym.name) || this.overridden(sym.name) || this.overridden(name)) return "maybe";
    const key = `${sym.file}#${sym.name}`;
    const hit = this.depMemo.get(key);
    if (hit) return hit;
    if (--this.depBudget < 0) return "maybe";
    this.depMemo.set(key, "maybe"); // a cycle reads as "maybe"
    const kind = this.resolveDepUncached(sym.file, sym.name, depth);
    this.depMemo.set(key, kind);
    return kind;
  }
  /** A dependency that refuses a caller with no valid credential: it reads a token, cookie, header or session, answers 401
   *  (written here, or an exception object this file built with 401), and never comes back empty-handed. */
  private refuses(f: PyFile, d: PyDef, sig: string, body: string): boolean {
    if (!/\b(token|credentials?|authorization|jwt)\b|\brequest\.(cookies|headers|session)\b/i.test(sig + "\n" + body)) return false;
    if (/^[ \t]*return[ \t]*(None|False|""|'')?[ \t]*$/m.test(body) || /\byield\b/.test(body)) return false;
    // every way out passes the refusal of a missing credential (`if token and bad(token): raise` lets a missing one through)
    if (!holds(f.src.code.slice(d.at, d.body.end), f.src.masked.slice(d.at, d.body.end), "python", "filter")) return false;
    const code = f.src.code.slice(d.body.start, d.body.end);
    const is401 = (x: string) => /\b(401|HTTP_401_UNAUTHORIZED|UNAUTHORIZED)\b/.test(x);
    for (const m of body.matchAll(/^[ \t]*raise[ \t]+([\w.]+)/gm)) {
      const nl = code.indexOf("\n\n", m.index!);
      if (is401(code.slice(m.index!, Math.min(nl < 0 ? code.length : nl, m.index! + 300)))) return true;
      const at = /^\w+$/.test(m[1]) ? this.assignment(f.path, m[1]) : null;
      if (at !== null && is401(f.src.code.slice(at, at + 200))) return true;
      // the exception made at the top of the function itself (FastAPI's own example)
      const here = /^\w+$/.test(m[1]) ? new RegExp(`^[ \\t]+${m[1]}[ \\t]*=(?!=)`, "m").exec(body) : null;
      if (here && is401(code.slice(here.index, here.index + 200))) return true;
    }
    return false;
  }
  private resolveDepUncached(file: string, name: string, depth: number): DepKind {
    const f = this.files.get(file)!;
    const at = this.assignment(file, name);
    if (at !== null) {
      const rhs = /^[ \t]*(?:\w+\.)*(\w+)[ \t]*\(/.exec(f.src.masked.slice(at, at + 300));
      const scheme = rhs ? SCHEME.exec(rhs[1]) : null;
      if (!rhs || !scheme) return "maybe";
      return "maybe"; // it asks only whether a credential was sent; whether it is a good one is asked elsewhere, or nowhere
    }
    const d = this.def(file, name);
    if (!d || d.kind !== "def" || !d.paren) return "maybe";
    const sigM = f.src.masked.slice(d.paren.start, d.paren.end);
    const nested = this.depsIn(f, sigM, depth + 1);
    if (nested.some((x) => x.kind === "session")) return "session";
    if (nested.some((x) => x.kind === "api_key")) return "api_key";
    const body = f.src.masked.slice(d.body.start, d.body.end);
    if (this.refuses(f, d, sigM, body)) return "session";
    const plain = nested.every((x) => x.kind === "clear")
      && !/\b(request|Request|HTTPConnection|WebSocket|Header|Cookie|token|Token|credentials|authorization|Authorization|user|User)\b/.test(sigM.replace(/\b(Depends|Security)\s*\([^()]*\)/g, ""))
      && !/\braise\b|\babort\s*\(/.test(body) && !DEP_AUTHISH.test(body);
    return plain ? "clear" : "maybe";
  }
}

/* ------------------------------------------------------------------ paths ------------------------------------------------------------------ */

/** "/items/{item_id}" + Flask "<int:id>" + Django "<slug:slug>" -> segments with every parameter as ":name". */
function segmentsOf(path: string): string[] {
  return path.split("/").filter((s) => s !== "").map((s) => {
    let m = /^\{(\w+)(?::[^}]*)?\}$/.exec(s);
    if (m) return `:${m[1]}`;
    m = /^<(?:[\w.]+:)?(\w+)>$/.exec(s);
    if (m) return `:${m[1]}`;
    if (/[{}<>]/.test(s)) return `:param`;
    return s;
  });
}
const paramNames = (segs: string[]) => segs.filter((s) => s.startsWith(":")).map((s) => s.slice(1)).filter((s) => /^\w{1,64}$/.test(s));
const joinPath = (...p: string[]) => "/" + p.map((x) => x.replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");

/** A Django re_path / url() regex -> a plain path, or null when it is not a simple anchored literal with named groups. */
function regexToPath(re: string): string | null {
  const s = re.replace(/^\^/, "").replace(/(\$|\\Z)$/, "");
  let out = "";
  for (let i = 0; i < s.length; i++) {
    if (s.startsWith("(?P<", i)) {
      const nameEnd = s.indexOf(">", i);
      if (nameEnd < 0) return null;
      const name = s.slice(i + 4, nameEnd);
      let d = 0, j = i;
      for (; j < s.length; j++) { if (s[j] === "\\") { j++; continue; } if (s[j] === "(") d++; else if (s[j] === ")" && --d === 0) break; }
      if (j >= s.length) return null;
      out += `<${name}>`;
      i = j;
      continue;
    }
    if (s[i] === "\\" && /[./-]/.test(s[i + 1] ?? "")) { out += s[i + 1]; i++; continue; }
    if (/[()[\]{}*+?|\\^$]/.test(s[i])) return null;
    out += s[i];
  }
  return out;
}

/* ------------------------------------------------------------------ the pack ------------------------------------------------------------------ */

/** Text wrapped around a handler. `code` / `masked` may give a positive guard; `weak` (masked) may only block a "none";
 *  `deps` are the resolved FastAPI dependencies in it. */
interface Wrap { code: string; masked: string; weak: string; deps: DepKind[] }
const addWrap = (a: Wrap, b: Wrap): Wrap => ({ code: a.code + "\n" + b.code, masked: a.masked + "\n" + b.masked, weak: a.weak + "\n" + b.weak, deps: [...a.deps, ...b.deps] });
const EMPTY: Wrap = { code: "", masked: "", weak: "", deps: [] };
const plainWrap = (t: { code: string; masked: string }): Wrap => ({ ...t, weak: "", deps: [] });

export function mapPython(files: RepoFile[]): PyMapResult {
  const names = readPyManifests(files);
  const lay = pyLayout(files, names);
  const detected = lay.fastapi || lay.flask || lay.django;
  const depTags = pyDepTags(names);
  const pyList = files.filter((f) => f.path.endsWith(".py"));
  if (!detected) return { detected, found: [], uncovered: [], app: null, depTags, rateLimitAnywhere: false };
  const repo = new Repo(pyList.map(indexFile));
  const app = pyAppFacts(files, names, lay);

  const models = new Set<string>();
  for (const pf of repo.files.values()) for (const c of modelClasses(pf.src.masked)) models.add(c);
  // settings modules: settings*.py, plus whatever DJANGO_SETTINGS_MODULE names (manage.py / wsgi.py / asgi.py)
  const settingsFiles = new Set(pyList.filter((f) => /(^|\/)settings(\/[^/]+)?\.py$/.test(f.path)).map((f) => f.path));
  for (const pf of repo.files.values()) {
    for (const m of pf.src.code.matchAll(/["']DJANGO_SETTINGS_MODULE["']\s*,\s*["']([\w.]{1,200})["']/g)) { const f = repo.resolve("", m[1]); if (f) settingsFiles.add(f); }
  }
  const settings = [...settingsFiles].sort().map((p) => repo.files.get(p)!.src.code).join("\n");
  const drfPerm = /["']DEFAULT_PERMISSION_CLASSES["']\s*:\s*[[(]([^\])]*)[\])]/.exec(settings);
  const globalRate = pyList.some((f) => PY_GLOBAL_RATE.test(repo.files.get(f.path)!.src.code));
  const rateLimitAnywhere = globalRate || [...names].some((n) => PY_RATE_PKGS.test(n)) || pyList.some((f) => PY_RATE_ANYWHERE.test(repo.files.get(f.path)!.src.code));
  const sig: PySignals = {
    globalGuard: /LoginRequiredMiddleware/.test(settings) || authMiddleware(repo, settings),
    drfGuard: !!drfPerm && /\w/.test(drfPerm[1]) && !/^\s*["']rest_framework\.permissions\.AllowAny["']\s*,?\s*$/.test(drfPerm[1]),
    globalRateLimit: globalRate,
    rateLimitAnywhere,
    supabaseData: app.dataStore === "supabase",
  };

  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  const cover = (file: string, line: number, reason: CoverageReason, method?: string) => uncovered.push(method ? { file, line, reason, method } : { file, line, reason });

  const emit = (pf: PyFile, at: { file: string; line: number }, method: Method, path: string, handler: Wrap, wrap: Wrap, bodyKnown: boolean, drfView: boolean, adjust?: (f: ReturnType<typeof pyHandlerFacts>) => void, ownerExtra = "", anyMethod = false) => {
    const segments = segmentsOf(path);
    const shape = shapeOf(segments);
    const deps = handler.masked ? repo.depsIn(pf, signatureOf(handler.masked)) : [];
    const facts = pyHandlerFacts({
      method, shape, segments, code: handler.code, masked: handler.masked, wrapCode: wrap.code, wrapMasked: wrap.masked,
      weakMasked: wrap.weak, deps, hollow: deps.filter((x) => x.name && repo.hollow(pf, x)).map((x) => x.name), wrapDeps: wrap.deps, ownerExtra,
      imports: pf.imports.all, bodyKnown, params: paramNames(segments), models,
    }, sig, drfView);
    adjust?.(facts);
    // the view lives in another file than its url rule (Django): a Possible finding's check line is looked up there
    found.push({ file: at.file, line: at.line, method, segments, code: handler.code, masked: handler.masked, wrappers: "", imports: pf.imports.all, bodyKnown, facts, lang: "python", ...((lay.fastapi && !lay.flask && !lay.django) || pf.imports.all.some((x) => /^fastapi\b/.test(x)) ? { typed: true } : {}), ...(/<(?:int|float|uuid):/.test(path) ? { scalars: [...path.matchAll(/<(?:int|float|uuid):(\w+)>/g)].map((x) => x[1]).join(",") } : {}), ...(anyMethod ? { anyMethod } : {}), ...(pf.path !== at.file ? { sinkFile: pf.path } : {}) });
  };
  const defText = (pf: PyFile, d: PyDef): Wrap => plainWrap(text(pf, { start: d.at, end: d.body.end }));
  const decText = (pf: PyFile, d: PyDef): Wrap => d.decorators.reduce((w, s) => addWrap(w, depWrap(repo, pf, s)), EMPTY);

  if (lay.fastapi || lay.flask) mapAppRouters(repo, cover, emit, defText, decText);
  if (lay.django) mapDjango(repo, settings, cover, emit, defText, decText);

  return { detected, found, uncovered, app, depTags, rateLimitAnywhere };
}

type Cover = (file: string, line: number, reason: CoverageReason, method?: string) => void;
type Emit = (pf: PyFile, at: { file: string; line: number }, method: Method, path: string, handler: Wrap, wrap: Wrap, bodyKnown: boolean, drfView: boolean, adjust?: (f: { ownerCheck: string; guard: string }) => void, ownerExtra?: string, anyMethod?: boolean) => void;

/** A global sign-in middleware MAY guard every route: an auth-like `add_middleware(...)` (FastAPI / Starlette), a
 *  non-Django auth-like MIDDLEWARE entry, or a Flask `before_request(fn)` call. It only blocks a "none" (Django's own
 *  AuthenticationMiddleware and SessionMiddleware only load the user; they never refuse a request). */
function authMiddleware(repo: Repo, settings: string): boolean {
  const AUTHY = /auth|login|jwt|token|permission|require|guard|protect|access|bearer|api_?key|session_?check/i;
  const mw = /\bMIDDLEWARE\s*=\s*[[(]([^\])]*)[\])]/.exec(settings);
  if (mw) for (const e of mw[1].matchAll(/["']([\w.]{1,200})["']/g)) if (!e[1].startsWith("django.") && AUTHY.test(e[1].split(".").pop()!)) return true;
  for (const pf of repo.files.values()) {
    for (const m of pf.src.masked.matchAll(/\.add_middleware\s*\(\s*([\w.]{1,200})/g)) {
      const n = m[1].split(".").pop()!;
      if (AUTHY.test(n) && !/^(SessionMiddleware|CORSMiddleware|TrustedHostMiddleware|GZipMiddleware|HTTPSRedirectMiddleware)$/.test(n)) return true;
    }
    if (/\.(before_request|before_app_request)\s*\(\s*\w+\s*\)/.test(pf.src.masked)) return true;
  }
  return false;
}
type DefText = (pf: PyFile, d: PyDef) => Wrap;

/* ------------------------------------------------------------------ FastAPI / Flask ------------------------------------------------------------------ */

interface Holder { key: string; file: string; name: string; kind: string; prefix: string | null; wrap: Wrap }
interface Mount { prefix: string | null; wrap: Wrap }
interface Include { parent: string | null; child: string | null; prefix: string | null | undefined; wrap: Wrap; replaces: boolean }

const ROUTER_CLASS = /^(FastAPI|APIRouter|Flask|Blueprint)$/;
interface RouterClass { kind: string; wrap: Wrap; prefix: (given: string | null, has: boolean) => string | null }
/** The repo's own router class (`class AdminRouter(APIRouter)`): what its constructor passes on to the framework's, so a
 *  sign-in dependency or a prefix set there counts for every route of every such router. */
function routerClass(repo: Repo, pf: PyFile, expr: string): RouterClass | null {
  const name = expr.split(".").pop()!;
  if (!/^[A-Z]/.test(name)) return null;
  const sym = repo.symbol(pf, expr);
  const f = sym ? repo.files.get(sym.file) : undefined;
  const cls = sym && f ? repo.def(sym.file, sym.name, "class") : null;
  if (!cls || !f) return null;
  const lin = repo.lineage(f, cls);
  const kind = /\b(FastAPI|APIRouter|Flask|Blueprint)\b/.exec(lin.bases)?.[1];
  if (!kind) return null;
  let wrap = EMPTY;
  let prefix: RouterClass["prefix"] = (given) => given;
  const pkey = kind === "Blueprint" ? "url_prefix" : "prefix";
  for (const c of lin.classes) {
    const init = childrenOf(c.pf, c.d).find((k) => k.name === "__init__");
    if (!init) continue;
    const m = /\bsuper\s*\(\s*\)\s*\.\s*__init__\s*\(/.exec(c.pf.src.masked.slice(init.body.start, init.body.end));
    if (!m) { wrap = addWrap(wrap, { ...EMPTY, weak: "auth" }); prefix = () => null; break; }
    const args = pySplitArgs(c.pf.src, init.body.start + m.index! + m[0].length - 1) ?? [];
    const dk = kwarg(c.pf, args, "dependencies");
    if (dk) wrap = addWrap(wrap, depWrap(repo, c.pf, dk));
    const pk = kwarg(c.pf, args, pkey);
    if (pk) {
      const lit = argLiteral(c.pf, pk);
      const passes = c.pf.src.masked.slice(pk.start, pk.end).trim() === pkey;
      const dflt = init.paren ? new RegExp(`\\b${pkey}\\s*(?::[^=,()]{0,80})?=\\s*(["'])([^"'\\n]{0,200})\\1`).exec(c.pf.src.code.slice(init.paren.start, init.paren.end))?.[2] : undefined;
      const before = prefix;
      prefix = lit !== null ? () => lit : passes ? (given, has) => (has ? before(given, has) : dflt ?? null) : () => null;
    }
  }
  return { kind, wrap, prefix };
}

/** The sign-in a class-based view gives its methods: `@controller(router) class Items(UserController)`, where the class or
 *  a class it inherits from has `user: User = Depends(get_current_user)`. The nearest class that sets a name wins, as in
 *  Python. Only a class handed to a decorator together with its router is read this way; any other class around a route
 *  method may hold a check we do not follow, so it can only block a "none". */
function classWrap(repo: Repo, pf: PyFile, d: PyDef, isHolder: (expr: string) => boolean): Wrap {
  let cls: PyDef | null = null;
  for (const c of pf.defs) if (c.kind === "class" && c.at < d.at && d.at < c.body.end && c.indent < d.indent && (!cls || c.at > cls.at)) cls = c;
  if (!cls) return EMPTY;
  const lin = repo.lineage(pf, cls);
  const bound = cls.decorators.some((x) => { const m = /^@\s*[\w.]+\s*\(\s*([\w.]+)\s*[,)]/.exec(pf.src.masked.slice(x.start, x.end)); return !!m && isHolder(m[1]); });
  let wrap: Wrap = lin.open ? { ...EMPTY, weak: "auth" } : EMPTY;
  const seen = new Set<string>();
  for (const c of lin.classes) {
    const kids = childrenOf(c.pf, c.d);
    const init = kids.find((k) => k.name === "__init__");
    if (init?.paren && !seen.has("__init__")) { seen.add("__init__"); wrap = addWrap(wrap, depWrap(repo, c.pf, init.paren)); }
    const m = c.pf.src.masked;
    const ind = /\n([ \t]+)\S/.exec(m.slice(c.d.body.start, c.d.body.end));
    if (!ind) continue;
    for (const a of m.slice(c.d.body.start, c.d.body.end).matchAll(/^([ \t]+)(\w+)[ \t]*(?=[:=])[^\n]*/gm)) {
      if (a[1] !== ind[1] || seen.has(a[2]) || /^(def|class|async|if|for|with|try|else|return)$/.test(a[2])) continue;
      seen.add(a[2]);
      const start = c.d.body.start + a.index! + a[1].length;
      let end = c.d.body.start + a.index! + a[0].length;
      const p = m.indexOf("(", start);
      if (p >= 0 && p < end) { const e = pyMatchClose(c.pf.src, p); if (e > end) end = Math.min(e, start + 1000); }
      const line = m.slice(start, end);
      if (/\b(Depends|Security)\s*\(|:\s*[A-Z]\w*\s*$/.test(line)) {
        const w = depWrap(repo, c.pf, { start, end });
        // `user: Annotated[User, Depends(x)]` through an alias is only seen as a signature
        const alias = repo.depsIn(c.pf, `(${line.trim()})`).map((x) => x.kind);
        wrap = addWrap(wrap, w.deps.length || alias.length ? { ...w, deps: w.deps.length ? w.deps : alias } : EMPTY);
      }
    }
  }
  return bound ? wrap : { ...EMPTY, weak: wrap.masked.trim() || wrap.weak.trim() || wrap.deps.length ? "auth" : "" };
}

function mapAppRouters(repo: Repo, cover: Cover, emit: Emit, defText: DefText, decText: DefText): void {
  const holders = new Map<string, Holder>();
  for (const pf of repo.files.values()) {
    for (const m of pf.src.masked.matchAll(/^[ \t]*(\w+)[ \t]*(?::[ \t]*\w+[ \t]*)?=[ \t]*((?:[\w]+\.)?([A-Za-z]\w*))[ \t]*\(/gm)) {
      const own = ROUTER_CLASS.test(m[3]) ? null : routerClass(repo, pf, m[2]);
      if (!own && !ROUTER_CLASS.test(m[3])) continue;
      const open = m.index! + m[0].length - 1;
      const args = pySplitArgs(pf.src, open) ?? [];
      const kind = own?.kind ?? m[3];
      let prefix: string | null = "";
      const pk = kwarg(pf, args, kind === "Blueprint" ? "url_prefix" : "prefix");
      if (pk) prefix = routeText(repo, pf, pk);
      if (own) prefix = positional(pf, args).length ? null : own.prefix(prefix, !!pk);
      const dk = kwarg(pf, args, "dependencies");
      const key = `${pf.path}#${m[1]}`;
      const wrap = dk ? depWrap(repo, pf, dk) : EMPTY;
      holders.set(key, { key, file: pf.path, name: m[1], kind, prefix, wrap: own ? addWrap(own.wrap, wrap) : wrap });
    }
  }
  const holderOf = (pf: PyFile, expr: string): Holder | null => {
    const s = repo.symbol(pf, expr);
    return s ? holders.get(`${s.file}#${s.name}`) ?? null : null;
  };
  // app-wide hooks: Flask before_request, FastAPI http middleware -> the holder's wrap. Only a hook that runs the same
  // way for every request (no branch on the path / endpoint / method, no early return) may give its routes a guard;
  // middleware and conditional hooks go to the weak channel, where they can only block a "none".
  for (const pf of repo.files.values()) {
    for (const d of pf.defs) {
      for (const dec of d.decorators) {
        const t = pf.src.masked.slice(dec.start, dec.end);
        const h = /^@\s*(\w+)\.(before_request|before_app_request|middleware)\b/.exec(t);
        if (!h) continue;
        const holder = holderOf(pf, h[1]);
        if (!holder) continue;
        const ht = defText(pf, d);
        const body = pf.src.masked.slice(d.body.start, d.body.end);
        const conditional = h[2] === "middleware" || HOOK_COND.test(body) || /\breturn\b/.test(body) || ht.masked.length > HOOK_MAX;
        holder.wrap = addWrap(holder.wrap, conditional ? { code: "", masked: "", weak: ht.masked.length > HOOK_MAX ? "auth" : ht.masked, deps: [] } : ht);
      }
    }
  }
  const includes: Include[] = [];
  for (const pf of repo.files.values()) {
    for (const m of pf.src.masked.matchAll(/\b(\w+)\.(include_router|register_blueprint)\s*\(/g)) {
      const open = m.index! + m[0].length - 1;
      const args = pySplitArgs(pf.src, open) ?? [];
      const pos = positional(pf, args);
      if (pos.length === 0) continue;
      const parent = holderOf(pf, m[1]);
      const child = holderOf(pf, pf.src.masked.slice(pos[0].start, pos[0].end).trim());
      const pk = kwarg(pf, args, m[2] === "include_router" ? "prefix" : "url_prefix");
      const dk = kwarg(pf, args, "dependencies");
      includes.push({ parent: parent?.key ?? null, child: child?.key ?? null, prefix: pk ? routeText(repo, pf, pk) : undefined, wrap: dk ? depWrap(repo, pf, dk) : EMPTY, replaces: m[2] === "register_blueprint" });
    }
  }
  // where a router is mounted: memoised per router, a router already being expanded (include cycle, self-include) is
  // unresolved, the cap is checked BEFORE recursing, and one budget bounds all expansion (B1: a 255-byte self-include
  // used to take seconds; the work is now linear in the include graph)
  const incsOf = new Map<string, Include[]>();
  for (const inc of includes) if (inc.child) incsOf.set(inc.child, [...(incsOf.get(inc.child) ?? []), inc]);
  const memo = new Map<string, Mount[]>();
  const active = new Set<string>();
  let budget = MOUNT_BUDGET;
  const mounts = (key: string): Mount[] => {
    const h = holders.get(key)!;
    if (h.kind === "FastAPI" || h.kind === "Flask") return [{ prefix: "", wrap: h.wrap }];
    const hit = memo.get(key);
    if (hit) return hit;
    if (active.has(key) || active.size > MAX_DEPTH * 8 || --budget < 0) return [{ prefix: null, wrap: h.wrap }];
    const incs = incsOf.get(key) ?? [];
    if (incs.length === 0) { const r = [{ prefix: h.prefix, wrap: h.wrap }]; memo.set(key, r); return r; }
    active.add(key);
    const out: Mount[] = [];
    const seen = new Set<string>(); // the same prefix reached twice is one route
    outer: for (const inc of incs) {
      if (out.length >= MAX_MOUNTS) break;
      const parents = inc.parent ? mounts(inc.parent) : [{ prefix: null, wrap: EMPTY }];
      for (const p of parents) {
        if (out.length >= MAX_MOUNTS) break outer;
        const own = inc.replaces && inc.prefix !== undefined ? "" : h.prefix;
        const incP = inc.prefix === undefined ? "" : inc.prefix;
        const prefix = p.prefix === null || incP === null || own === null ? null : joinPath(p.prefix, incP, own);
        const k = String(prefix);
        if (seen.has(k)) continue;
        seen.add(k);
        out.push({ prefix, wrap: addWrap(addWrap(p.wrap, inc.wrap), h.wrap) });
      }
    }
    active.delete(key);
    memo.set(key, out);
    return out;
  };

  for (const pf of repo.files.values()) {
    for (const d of pf.defs) {
      if (d.kind !== "def") continue;
      for (const dec of d.decorators) {
        const t = pf.src.masked.slice(dec.start, dec.end);
        const r = /^@\s*(\w+)\.(get|post|put|patch|delete|head|options|route|api_route|websocket)\s*\(/.exec(t);
        if (!r) continue;
        const holder = holderOf(pf, r[1]);
        if (!holder) continue;
        const line = lineOf(pf.src, dec.start);
        const open = dec.start + t.indexOf("(");
        const args = pySplitArgs(pf.src, open) ?? [];
        const verb = r[2];
        if (verb === "websocket" || verb === "head" || verb === "options") { cover(pf.path, line, "unsupported_method", verb.toUpperCase()); continue; }
        let methods: string[] | null = [verb.toUpperCase()];
        if (verb === "route" || verb === "api_route") {
          const mk = kwarg(pf, args, "methods");
          methods = mk ? literalList(pf, mk) : ["GET"];
          if (!methods) { cover(pf.path, line, "dynamic_method"); continue; }
        }
        const pos = positional(pf, args);
        const pathArg = pos[0] ?? kwarg(pf, args, "path") ?? kwarg(pf, args, "rule");
        const path = pathArg ? routeText(repo, pf, pathArg) : null;
        if (path === null) { cover(pf.path, line, "dynamic_path"); continue; }
        const handler = defText(pf, d);
        // the route is what stands BELOW its decorator: a check written above it wraps a name nobody serves
        const below = { ...d, decorators: d.decorators.filter((x) => x.start > dec.start) }, over = d.decorators.some((x) => x.start < dec.start && !/^@\s*\w+\.(?:get|post|put|patch|delete|route|api_route)\b/.test(pf.src.masked.slice(x.start, x.end)));
        const wrap0 = addWrap(addWrap(decText(pf, below), over ? { ...EMPTY, weak: "auth" } : EMPTY), classWrap(repo, pf, d, (e) => !!holderOf(pf, e)));
        for (const mnt of mounts(holder.key)) {
          if (mnt.prefix === null) { cover(pf.path, line, "mount_unresolved"); continue; }
          for (const meth of new Set(methods)) {
            if (!(METHODS as readonly string[]).includes(meth)) { cover(pf.path, line, "unsupported_method", meth); continue; }
            emit(pf, { file: pf.path, line }, meth as Method, joinPath(mnt.prefix, path), handler, addWrap(wrap0, mnt.wrap), true, false);
          }
        }
      }
    }
    // routes registered in ways the pack does not follow: listed, never guessed
    // (Starlette Route / Mount / WebSocketRoute / Host lists and app.mount(...) included: never silently dropped)
    for (const m of pf.src.masked.matchAll(/\b\w+\.(add_url_rule|add_api_route|add_route|add_websocket_route)\s*\(/g)) cover(pf.path, lineOf(pf.src, m.index!), "unparsed_export");
    const apps = new Set([...pf.src.masked.matchAll(/^[ \t]*(\w+)[ \t]*(?::[ \t]*\w+[ \t]*)?=[ \t]*(?:\w+\.)?(Starlette|Router)[ \t]*\(/gm)].map((m) => m[1]));
    for (const m of pf.src.masked.matchAll(/\b(\w+)\.mount\s*\(/g)) if (holderOf(pf, m[1]) || apps.has(m[1])) cover(pf.path, lineOf(pf.src, m.index!), "unparsed_export");
    const starlette = [...pf.imports.from.values()].filter((v) => /^starlette(\.|$)/.test(v.mod)).map((v) => v.name);
    if (starlette.length) for (const m of pf.src.masked.matchAll(/(?<![\w.])(Route|Mount|WebSocketRoute|Host)\s*\(/g)) {
      if (/^(Route|Mount|WebSocketRoute|Host)$/.test(m[1]) && starlette.includes(m[1])) cover(pf.path, lineOf(pf.src, m.index!), "unparsed_export");
    }
  }
}

/* ------------------------------------------------------------------ Django ------------------------------------------------------------------ */

const VERBS: Record<string, Method> = { get: "GET", post: "POST", put: "PUT", patch: "PATCH", delete: "DELETE" };
/** Generic class views whose handlers live in the framework: the methods they answer. */
const GENERIC: [RegExp, Method[]][] = [
  [/\bRetrieveUpdateDestroyAPIView\b/, ["GET", "PUT", "PATCH", "DELETE"]],
  [/\bRetrieveUpdateAPIView\b/, ["GET", "PUT", "PATCH"]],
  [/\bRetrieveDestroyAPIView\b/, ["GET", "DELETE"]],
  [/\bListCreateAPIView\b/, ["GET", "POST"]],
  [/\b(ListAPIView|RetrieveAPIView)\b/, ["GET"]],
  [/\bCreateAPIView\b/, ["POST"]],
  [/\bUpdateAPIView\b/, ["PUT", "PATCH"]],
  [/\bDestroyAPIView\b/, ["DELETE"]],
  [/\b(CreateView|UpdateView|FormView|DeleteView)\b/, ["GET", "POST"]],
  [/\b(TemplateView|ListView|DetailView|RedirectView)\b/, ["GET"]],
];
const VIEWSET_ACTIONS: [string, Method, boolean][] = [
  ["list", "GET", false], ["create", "POST", false], ["retrieve", "GET", true], ["update", "PUT", true], ["partial_update", "PATCH", true], ["destroy", "DELETE", true],
];
const DRF_BASES = /\b(APIView|GenericAPIView|ViewSet|GenericViewSet|ModelViewSet|ReadOnlyModelViewSet|generics\.|mixins\.)/;

/** The class body with each method's own span blanked (class-level statements only), plus header and decorators. */
function classLevel(pf: PyFile, cls: PyDef, children: PyDef[]): Wrap {
  // only the handlers are blanked: helpers such as get_queryset / get_object stay, they carry the owner scoping
  let code = pf.src.code.slice(cls.at, cls.body.end);
  let masked = pf.src.masked.slice(cls.at, cls.body.end);
  for (const ch of children) {
    if (!isHandler(pf, ch)) continue;
    const s = (ch.decorators[0]?.start ?? ch.at) - cls.at;
    const e = ch.body.end - cls.at;
    const blank = (x: string) => x.slice(0, s) + x.slice(s, e).replace(/[^\n]/g, " ") + x.slice(e);
    code = blank(code); masked = blank(masked);
  }
  // `@method_decorator(login_required, name="get")` guards that one method; only `dispatch` stands in front of them all
  const decs = cls.decorators.map((d) => { const t = text(pf, d), args = /^@\s*(?:\w+\.)*method_decorator\s*\(/.test(t.masked) ? pySplitArgs(pf.src, d.start + t.masked.indexOf("(")) ?? [] : null;
    const on = args ? kwarg(pf, args, "name") ?? positional(pf, args)[1] : undefined;
    return args && (!on || argLiteral(pf, on) !== "dispatch") ? { ...EMPTY, weak: "auth" } : plainWrap(t); });
  return decs.reduce(addWrap, plainWrap({ code, masked }));
}
/** L4: class-level data scoping counts for a handler only through `get_queryset` / `get_object`, and only when the
 *  handler is the framework's (body not read) or calls them: `self.request.user` in perform_create says nothing about a
 *  `get` that loads any row by id. */
function scoping(kids: Kid[], handlerMasked: string | null): string {
  if (handlerMasked !== null && !/\bget_(queryset|object)\s*\(/.test(handlerMasked)) return "";
  return kids.filter((k) => k.d.name === "get_queryset" || k.d.name === "get_object").map((k) => k.pf.src.masked.slice(k.d.at, k.d.body.end)).join("\n");
}
function isHandler(pf: PyFile, d: PyDef): boolean {
  return !!VERBS[d.name] || VIEWSET_ACTIONS.some(([a]) => a === d.name) || d.decorators.some((x) => /^@\s*action\b/.test(pf.src.masked.slice(x.start, x.end)));
}
function childrenOf(pf: PyFile, cls: PyDef): PyDef[] {
  const inner = pf.defs.filter((d) => d.kind === "def" && d.at > cls.at && d.at < cls.body.end && d.indent > cls.indent);
  const min = Math.min(...inner.map((d) => d.indent));
  return inner.filter((d) => d.indent === min);
}

interface Kid { pf: PyFile; d: PyDef }
/** A class view read together with the repo classes it inherits from: the nearest method of each name, every class-level
 *  text (mixins, `permission_classes`, `dispatch`, `test_func`), and the bases of all of them. A class-level setting the
 *  nearer class sets again is blanked in the farther ones, so `permission_classes = [AllowAny]` on the view wins over a
 *  base that asks for sign-in, as it does in Django. */
function classFamily(repo: Repo, vf: PyFile, cls: PyDef): { kids: Kid[]; wrap: Wrap; bases: string } {
  const lin = repo.lineage(vf, cls);
  const kids: Kid[] = [];
  const names = new Set<string>(), set = new Set<string>();
  let wrap: Wrap = lin.open ? { ...EMPTY, weak: "auth" } : EMPTY;
  for (const c of lin.classes) {
    const own = childrenOf(c.pf, c.d);
    let w = classLevel(c.pf, c.d, own);
    const blank = (from: number, to: number) => { const x = (t: string) => t.slice(0, from) + t.slice(from, to).replace(/[^\n]/g, " ") + t.slice(to); w = { ...w, code: x(w.code), masked: x(w.masked) }; };
    // `permission_classes: list = [...]` is the same setting: the annotation is blanked
    w = { ...w, masked: w.masked.replace(ANNOTATED, (_x, a: string, b: string) => a + " ".repeat(b.length)), code: w.code.replace(ANNOTATED, (_x, a: string, b: string) => a + " ".repeat(b.length)) };
    const here: string[] = [];
    const sets = [...w.masked.matchAll(/^[ \t]+(permission_classes|authentication_classes|permission_required|raise_exception|queryset|lookup_field)[ \t]*(?::[^=\n]{0,200})?=(?!=)[ \t]*/gm)], lastSet = new Map(sets.map((a) => [a[1]!, a.index!]));
    for (const a of sets) {
      const s0 = a.index!, v = s0 + a[0].length;
      here.push(a[1]);
      if (!set.has(a[1]) && lastSet.get(a[1]) === a.index) continue; // set again below in the same class: the last one counts
      const o = w.masked[v], close = o === "[" ? "]" : o === "(" ? ")" : "";
      let e = w.masked.indexOf(close || "\n", v); if (e < 0) e = w.masked.length;
      blank(s0, e);
    }
    for (const n of here) set.add(n);
    for (const k of own) {
      if (!names.has(k.name)) { names.add(k.name); kids.push({ pf: c.pf, d: k }); }
      // a method the nearer class wrote again does not run: a farther `test_func` / `dispatch` / `get_permissions` is not read
      else if (/^(test_func|dispatch|get_permissions|has_permission|check_permissions|initial)$/.test(k.name)) { const s0 = (k.decorators[0]?.start ?? k.at) - c.d.at; if (s0 >= 0) blank(s0, k.body.end - c.d.at); }
    }
    wrap = addWrap(wrap, w);
  }
  return { kids, wrap: sure(repo, lin, kids, wrap), bases: lin.bases };
}
const ANNOTATED = /^([ \t]+(?:permission_classes|authentication_classes)[ \t]*)(:[^=\n]{0,200})(?==(?!=))/gm;
const CHECKS = /\b(?:IsAuthenticated\w*|IsAdminUser|IsSuperUser|HasAPIKey|LoginRequiredMixin|UserPassesTestMixin|PermissionRequiredMixin)\b/g;
/** Takes away the trust a class view does not earn: a mixin that stands after the view in the list of bases never runs;
 *  `IsAuthenticated | AllowAny` lets everyone in; `get_permissions`, `check_permissions`, `initial` or `dispatch` written
 *  again without going on to the parent's leave the setting unused; a `test_func` that asks nothing passes everyone. */
function sure(repo: Repo, lin: Lineage, kids: Kid[], wrap: Wrap): Wrap {
  let masked = wrap.masked, code = wrap.code, weak = false;
  const drop = (re: RegExp) => { const x = (t: string) => t.replace(re, (n) => "x".repeat(n.length)); masked = x(masked); code = x(code); weak = true; };
  if (/\bpermission_classes[ \t]*=(?!=)[^\n]*(?:\||~|\bif\b)/.test(masked) && /\bpermission_classes[ \t]*=(?!=)[^\n]*(?:\bAllowAny\b|ReadOnly\b|~|\bif\b)/.test(masked)) drop(/\b(?:IsAuthenticated\w*|IsAdminUser|IsSuperUser|HasAPIKey)\b/g);
  // `permissions_classes = [IsAuthenticated]`: Django REST framework reads `permission_classes` and no other name
  for (const a of first([...masked.matchAll(/^[ \t]+(\w+)[ \t]*(?::[^=\n]{0,200})?=(?!=)[ \t]*/gm)], 400)) {
    if (a[1] === "permission_classes") continue;
    const v = a.index! + a[0].length, o = masked[v], close = o === "[" ? "]" : o === "(" ? ")" : "";
    let e = masked.indexOf(close || "\n", v); if (e < 0) e = masked.length;
    if (!/\b(?:IsAuthenticated\w*|IsAdminUser|IsSuperUser|HasAPIKey)\b/.test(masked.slice(v, e))) continue;
    const x = (t: string) => t.slice(0, v) + t.slice(v, e).replace(/\w/g, "x") + t.slice(e);
    masked = x(masked); code = x(code); weak = true;
  }
  for (const c of lin.classes) {
    if (!c.d.paren) continue;
    let view = false;
    for (const b of positional(c.pf, pySplitArgs(c.pf.src, c.d.paren.start) ?? [])) {
      const n = c.pf.src.masked.slice(b.start, b.end).trim().split(".").pop()!;
      if (/(?:View|ViewSet)$/.test(n)) view = true;
      else if (view && /^(?:LoginRequiredMixin|UserPassesTestMixin|PermissionRequiredMixin)$/.test(n)) drop(new RegExp(`\\b${n}\\b`, "g"));
    }
  }
  for (const { pf, d } of kids) {
    if (!/^(?:test_func|dispatch|get_permissions|check_permissions|initial)$/.test(d.name)) continue;
    const m = pf.src.masked.slice(d.at, d.body.end), c = pf.src.code.slice(d.at, d.body.end);
    if (d.name === "test_func") { if (!repo.asksWho(pf, m)) drop(/\bUserPassesTestMixin\b/g); continue; }
    if (d.name === "get_permissions") {
      // every list it can hand back has to ask who is there: one that is empty (`[] if public else [...]`), or that holds only
      // what is not known here, opens the view
      const lists = [...m.matchAll(/(?:^|[:;])[ \t]*(?:return\b|(?:self\.)?permission_classes[ \t]*=(?!=))[ \t]*/gm)].flatMap((x) => {
        let e = x.index! + x[0].length, deep = 0;
        const from = e;
        for (; e < m.length && (deep > 0 || m[e] !== "\n"); e++) { if (/[([{]/.test(m[e]!)) deep++; else if (/[)\]}]/.test(m[e]!)) deep--; }
        return m.slice(from, e).split(/\bif\b[\s\S]*?\belse\b|\bor\b/);
      });
      const asks = (x: string): boolean => /\bsuper\s*\(|\bIs(?:Authenticated|AdminUser|SuperUser)\b|\bpermission_classes\b/.test(x) && !/[|~]/.test(x);
      if (/\b(?:AllowAny|\w*ReadOnly)\b/.test(m) || !lists.length || !lists.every(asks)) drop(/\b(?:IsAuthenticated\w*|IsAdminUser|IsSuperUser|HasAPIKey)\b/g);
      continue;
    }
    const goesOn = new RegExp(`\\bsuper\\s*\\([^()]*\\)\\s*\\.\\s*${d.name}\\s*\\(`).test(m);
    if (!goesOn && !holds(c, m, "python", "filter")) drop(CHECKS);
    // work before `super().dispatch(...)`: the check of the parent comes after it
    const up = m.search(/\bsuper\s*\(/);
    if (goesOn && writesSomething(c.slice(0, up), m.slice(0, up), "python")) drop(CHECKS);
    // a check written in the method itself counts only when nobody unknown gets past it
    if (/\bis_authenticated\b|\bis_staff\b|\bis_superuser\b|\bis_admin\b/.test(m) && !holds(c, m, "python", "filter")) { const at = masked.indexOf(m); if (at >= 0) { masked = masked.slice(0, at) + m.replace(/[^\n]/g, " ") + masked.slice(at + m.length); code = code.slice(0, at) + m.replace(/[^\n]/g, " ") + code.slice(at + m.length); } weak = true; }
  }
  return weak ? { ...wrap, masked, code, weak: wrap.weak + " auth" } : wrap;
}

/** The route of a `path(...)`: a literal, a module constant (`path(prefix, include(...))`), or an f-string / `+` made only
 *  of those (`f"{prefix}admin/"`). A constant that the module may change later is read at the value it starts with. */
function routeText(repo: Repo, pf: PyFile, a: Span): string | null {
  const lit = argLiteral(pf, a);
  if (lit !== null) return lit;
  const code = pf.src.code.slice(a.start, a.end).trim();
  if (/^[A-Za-z_]\w*$/.test(code)) return repo.constant(pf, code);
  const f = /^f(["'])([^"'\\]{0,400})\1$/.exec(code);
  if (f) {
    let ok = (f[2]!.match(/\{/g)?.length ?? 0) <= 8;
    if (!ok) return null;
    const out = f[2].replace(/\{([^{}]*)\}/g, (_x, n: string) => { const v = /^[A-Za-z_]\w*$/.test(n) ? repo.constant(pf, n) : null; if (v === null) ok = false; return v ?? ""; });
    return ok ? out : null;
  }
  const j = /^([A-Za-z_]\w*)\s*\+\s*(["'])([^"'\\]{0,400})\2$/.exec(code);
  const c = j ? repo.constant(pf, j[1]) : null;
  return j && c !== null ? c + j[3] : null;
}

function mapDjango(repo: Repo, settings: string, cover: Cover, emit: Emit, defText: DefText, decText: DefText): void {
  const urlFiles = [...repo.files.values()].filter((f) => /\burlpatterns\s*\+?=/.test(f.src.masked));
  if (urlFiles.length === 0) return;
  const included = new Set<string>();
  const routerMounts = new Map<string, string[]>();
  const done = new Set<string>();
  let budget = 2000;
  let steps = URL_ITEM_BUDGET;

  const rootMod = /ROOT_URLCONF\s*=\s*["']([\w.]+)["']/.exec(settings)?.[1];
  // first pass: which url files are included by another (the rest are roots)
  for (const pf of urlFiles) for (const m of pf.src.masked.matchAll(/\binclude\s*\(/g)) {
    const a = pySplitArgs(pf.src, m.index! + m[0].length - 1)?.[0];
    if (!a) continue;
    let lit = argLiteral(pf, a);
    if (lit === null) { const inner = pf.src.masked.slice(a.start, a.end).trim(); if (inner.startsWith("(")) { const items = pySplitArgs(pf.src, a.start + pf.src.masked.slice(a.start, a.end).indexOf("(")); if (items?.[0]) lit = argLiteral(pf, items[0]); } }
    const target = lit !== null ? repo.resolve(pf.path, lit) : repo.moduleFile(pf, pf.src.masked.slice(a.start, a.end).trim());
    if (target) included.add(target);
  }
  const rootFile = rootMod ? repo.resolve("", rootMod) : null;
  const roots = rootFile ? [rootFile] : urlFiles.map((f) => f.path).filter((p) => !included.has(p));

  const viewRoutes = (pf: PyFile, line: number, prefix: string, target: string) => {
    // X.as_view(...) or views.X.as_view()
    const asView = /^([\w.]+)\.as_view\s*\(/.exec(target);
    const sym = repo.symbol(pf, asView ? asView[1] : target);
    const vf = sym ? repo.files.get(sym.file) : undefined;
    const d = sym && vf ? repo.def(sym.file, sym.name) : null;
    if (!d || !vf) { cover(pf.path, line, "unparsed_export"); return; }
    if (d.kind === "def") functionView(vf, d, line, pf, prefix);
    else classView(vf, d, line, pf, prefix);
  };
  const functionView = (vf: PyFile, d: PyDef, line: number, urlFile: PyFile, path: string) => {
    // `@permission_classes` above `@api_view` is applied to the finished view, which never looks at it
    const api = d.decorators.findIndex((x) => /^@\s*(?:\w+\.)?api_view\b/.test(vf.src.masked.slice(x.start, x.end)));
    const idle = api > 0 && d.decorators.slice(0, api).some((x) => /^@\s*(?:\w+\.)?permission_classes\b/.test(vf.src.masked.slice(x.start, x.end)));
    const decs = idle ? addWrap(decText(vf, { ...d, decorators: d.decorators.filter((x, k) => k >= api || !/^@\s*(?:\w+\.)?permission_classes\b/.test(vf.src.masked.slice(x.start, x.end))) }), { ...EMPTY, weak: "auth" }) : decText(vf, d);
    let methods: string[] | null = null;
    let drf = false;
    for (const dec of d.decorators) {
      const t = vf.src.masked.slice(dec.start, dec.end);
      if (/^@\s*require_POST\b/.test(t)) methods = ["POST"];
      else if (/^@\s*(require_GET|require_safe)\b/.test(t)) methods = ["GET"];
      else if (/^@\s*(require_http_methods|api_view)\b/.test(t)) {
        drf = drf || /api_view/.test(t);
        const open = dec.start + t.indexOf("(");
        const args = t.includes("(") ? pySplitArgs(vf.src, open) ?? [] : [];
        const first = positional(vf, args)[0] ?? kwarg(vf, args, "http_method_names") ?? kwarg(vf, args, "request_method_list");
        methods = first ? literalList(vf, first) : ["GET"];
        if (methods === null) { cover(urlFile.path, line, "dynamic_method"); return; }
      }
    }
    if (!methods) {
      const body = vf.src.code.slice(d.body.start, d.body.end);
      const cmp = new Set<string>();
      for (const m of body.matchAll(/\brequest\.method\s*==\s*["'](\w+)["']/g)) cmp.add(m[1].toUpperCase());
      for (const m of body.matchAll(/\brequest\.method\s+in\s*[[(]([^\])]*)[\])]/g)) for (const x of m[1].matchAll(/["'](\w+)["']/g)) cmp.add(x[1].toUpperCase());
      // none: the view answers every method, POST included, so it is checked as a POST route (not dropped)
      if (cmp.size === 0) { emit(vf, { file: urlFile.path, line }, "POST", path, defText(vf, d), decs, true, drf, undefined, "", true); return; }
      methods = [...cmp];
    }
    for (const meth of new Set(methods)) {
      if (!(METHODS as readonly string[]).includes(meth)) { cover(urlFile.path, line, "unsupported_method", meth); continue; }
      emit(vf, { file: urlFile.path, line }, meth as Method, path, defText(vf, d), decs, true, drf);
    }
  };
  const classView = (vf: PyFile, cls: PyDef, line: number, urlFile: PyFile, path: string) => {
    const { kids, wrap, bases } = classFamily(repo, vf, cls);
    const drf = DRF_BASES.test(bases);
    const explicit = kids.filter((k) => VERBS[k.d.name]);
    if (explicit.length > 0) {
      for (const { pf: kf, d: k } of explicit) { const ht = defText(kf, k); emit(kf, { file: urlFile.path, line }, VERBS[k.name], path, ht, addWrap(wrap, decText(kf, k)), true, drf, undefined, scoping(kids, ht.masked)); }
      return;
    }
    const g = GENERIC.find(([re]) => re.test(bases));
    if (!g) { cover(urlFile.path, line, "unparsed_export"); return; }
    for (const meth of g[1]) emit(vf, { file: urlFile.path, line }, meth, path, EMPTY, wrap, false, drf, (f) => ownerFromQueryset(f, wrap, path), scoping(kids, null));
  };
  const ownerFromQueryset = (f: { ownerCheck: string; guard: string }, wrap: Wrap, path: string) => {
    if (f.ownerCheck !== "unknown" || !/(^|\/):/.test(path) && !path.includes(":")) return;
    if (/\bqueryset\s*=\s*\w+\.objects\.all\s*\(\s*\)/.test(wrap.masked) && !/\bdef\s+(get_queryset|get_object)\b|has_object_permission|filter_backends|Owner/.test(wrap.masked)) f.ownerCheck = "no";
  };
  const viewsetRoutes = (rf: PyFile, line: number, prefix: string, vsExpr: string) => {
    const sym = repo.symbol(rf, vsExpr);
    const vf = sym ? repo.files.get(sym.file) : undefined;
    const cls = sym && vf ? repo.def(sym.file, sym.name, "class") : null;
    if (!cls || !vf) { cover(rf.path, line, "unparsed_export"); return; }
    const { kids, wrap, bases } = classFamily(repo, vf, cls);
    const lookup = /\blookup_field\s*=\s*["'](\w+)["']/.exec(vf.src.code.slice(cls.at, cls.body.end))?.[1] ?? "pk";
    const implied = new Set<string>();
    if (/\bModelViewSet\b/.test(bases) && !/ReadOnlyModelViewSet/.test(bases)) VIEWSET_ACTIONS.forEach(([a]) => implied.add(a));
    if (/\bReadOnlyModelViewSet\b/.test(bases)) { implied.add("list"); implied.add("retrieve"); }
    if (/\bListModelMixin\b/.test(bases)) implied.add("list");
    if (/\bCreateModelMixin\b/.test(bases)) implied.add("create");
    if (/\bRetrieveModelMixin\b/.test(bases)) implied.add("retrieve");
    if (/\bUpdateModelMixin\b/.test(bases)) { implied.add("update"); implied.add("partial_update"); }
    if (/\bDestroyModelMixin\b/.test(bases)) implied.add("destroy");
    let any = false;
    for (const [action, meth, detail] of VIEWSET_ACTIONS) {
      const hit = kids.find((x) => x.d.name === action), k = hit?.d, kf = hit?.pf ?? vf;
      const p = detail ? joinPath(prefix, `:${lookup}`) : joinPath(prefix);
      if (k) { any = true; const ht = defText(kf, k); emit(kf, { file: kf.path, line: k.line }, meth, p, ht, addWrap(wrap, decText(kf, k)), true, true, undefined, scoping(kids, ht.masked)); }
      else if (implied.has(action)) { any = true; emit(vf, { file: rf.path, line }, meth, p, EMPTY, wrap, false, true, (f) => ownerFromQueryset(f, wrap, p), scoping(kids, null)); }
    }
    for (const { pf: kf, d: k } of kids) {
      const dec = k.decorators.find((d) => /^@\s*action\b/.test(kf.src.masked.slice(d.start, d.end)));
      if (!dec) continue;
      any = true;
      const t = kf.src.masked.slice(dec.start, dec.end);
      const dline = lineOf(kf.src, dec.start);
      const args = t.includes("(") ? pySplitArgs(kf.src, dec.start + t.indexOf("(")) ?? [] : [];
      const mk = kwarg(kf, args, "methods");
      const methods = mk ? literalList(kf, mk) : ["GET"];
      if (!methods) { cover(kf.path, dline, "dynamic_method"); continue; }
      const detail = /^\s*True\b/.test(kwarg(kf, args, "detail") ? kf.src.masked.slice(kwarg(kf, args, "detail")!.start, kwarg(kf, args, "detail")!.end) : "");
      const up = kwarg(kf, args, "url_path");
      const seg = up ? argLiteral(kf, up) : k.name;
      if (seg === null) { cover(kf.path, dline, "dynamic_path"); continue; }
      const p = detail ? joinPath(prefix, `:${lookup}`, seg) : joinPath(prefix, seg);
      for (const meth of new Set(methods)) {
        if (!(METHODS as readonly string[]).includes(meth)) { cover(kf.path, dline, "unsupported_method", meth); continue; }
        const ht = defText(kf, k);
        emit(kf, { file: kf.path, line: dline }, meth as Method, p, ht, addWrap(wrap, decText(kf, k)), true, true, undefined, scoping(kids, ht.masked));
      }
    }
    if (!any) cover(rf.path, line, "unparsed_export");
  };

  const routerKey = (pf: PyFile, expr: string) => { const s = repo.symbol(pf, expr); return s ? `${s.file}#${s.name}` : null; };
  const walk = (file: string, prefix: string, depth: number, list?: string) => {
    const pf = repo.files.get(file);
    if (!pf || depth > MAX_DEPTH || --budget < 0) return;
    const visitKey = `${file}|${prefix}|${list ?? ""}`;
    if (done.has(visitKey)) return;
    done.add(visitKey);
    // `list`: a module-level list of routes the file includes by name (`path("api/v1/", include(api_urls))`)
    for (const m of pf.src.masked.matchAll(/^[ \t]*(\w+)[ \t]*(?::[^=\n]{0,200})?\+?=(?!=)\s*/gm)) {
      if (m[1] !== (list ?? "urlpatterns")) continue;
      // the right-hand side: [ ... ] lists and `x.urls` terms joined by "+"
      let k = m.index! + m[0].length;
      for (let terms = 0; terms < 20; terms++) {
        while (k < pf.src.masked.length && /[ \t]/.test(pf.src.masked[k])) k++;
        if (pf.src.masked[k] === "[") {
          const items = pySplitArgs(pf.src, k) ?? [];
          for (const it of items) {
            if (--steps < 0) { cover(pf.path, lineOf(pf.src, it.start), "mount_unresolved"); break; }
            item(pf, it, prefix, depth);
          }
          k = pyMatchClose(pf.src, k);
          if (k < 0) break;
        } else {
          const r = /^([\w.]+)\.urls\b/.exec(pf.src.masked.slice(k, k + 200));
          if (!r) break;
          const key = routerKey(pf, r[1]);
          if (key) routerMounts.set(key, [...(routerMounts.get(key) ?? []), prefix]);
          k += r[0].length;
        }
        while (k < pf.src.masked.length && /[ \t]/.test(pf.src.masked[k])) k++;
        if (pf.src.masked[k] !== "+") break;
        k++;
      }
    }
  };
  const item = (pf: PyFile, it: Span, prefix: string, depth: number) => {
    const s = pf.src.masked.slice(it.start, it.end);
    const call = /^\s*(path|re_path|url)\s*\(/.exec(s);
    if (!call) return;
    const open = it.start + s.indexOf("(");
    const line = lineOf(pf.src, it.start + s.search(/\S/));
    const args = pySplitArgs(pf.src, open) ?? [];
    const pos = positional(pf, args);
    if (pos.length < 2) { cover(pf.path, line, "unparsed_export"); return; }
    let route = routeText(repo, pf, pos[0]);
    if (route !== null && call[1] !== "path") route = regexToPath(route);
    const target = pf.src.masked.slice(pos[1].start, pos[1].end).trim();
    if (/^admin\.site\.urls\b/.test(target)) { cover(pf.path, line, "framework_owned"); return; }
    if (route === null) { cover(pf.path, line, /^include\s*\(/.test(target) ? "mount_unresolved" : "dynamic_path"); return; }
    const full = joinPath(prefix, route);
    if (/^include\s*\(/.test(target)) {
      const incOpen = pos[1].start + pf.src.masked.slice(pos[1].start, pos[1].end).indexOf("(");
      const ia = pySplitArgs(pf.src, incOpen)?.[0];
      if (!ia) { cover(pf.path, line, "mount_unresolved"); return; }
      const iText = pf.src.masked.slice(ia.start, ia.end).trim();
      let lit = argLiteral(pf, ia);
      if (lit === null && iText.startsWith("(")) { const tup = pySplitArgs(pf.src, ia.start + pf.src.masked.slice(ia.start, ia.end).indexOf("(")); if (tup?.[0]) lit = argLiteral(pf, tup[0]); }
      if (lit !== null) { const f = repo.resolve(pf.path, lit); if (f) walk(f, full, depth + 1); else cover(pf.path, line, "mount_unresolved"); return; }
      const r = /^([\w.]+)\.urls$/.exec(iText);
      if (r) { const key = routerKey(pf, r[1]); if (key) routerMounts.set(key, [...(routerMounts.get(key) ?? []), full]); else cover(pf.path, line, "mount_unresolved"); return; }
      const f = repo.moduleFile(pf, iText);
      if (f) walk(f, full, depth + 1);
      else if (/^\w+$/.test(iText) && iText !== "urlpatterns" && repo.listAt(pf, iText)) walk(pf.path, full, depth + 1, iText);
      else cover(pf.path, line, "mount_unresolved");
      return;
    }
    viewRoutes(pf, line, full, target);
  };
  for (const r of roots) walk(r, "", 0);

  // DRF routers: every registration, at each place its router's urls are mounted
  for (const pf of repo.files.values()) {
    const routers = new Set<string>();
    for (const m of pf.src.masked.matchAll(/^[ \t]*(\w+)[ \t]*=[ \t]*(?:\w+\.)?(DefaultRouter|SimpleRouter|ExtendedSimpleRouter|ExtendedDefaultRouter)[ \t]*\(/gm)) routers.add(m[1]);
    if (routers.size === 0) continue;
    for (const m of pf.src.masked.matchAll(/\b(\w+)\.register\s*\(/g)) {
      if (!routers.has(m[1])) continue;
      const line = lineOf(pf.src, m.index!);
      const args = pySplitArgs(pf.src, m.index! + m[0].length - 1) ?? [];
      const pos = positional(pf, args);
      const pre = pos[0] ? argLiteral(pf, pos[0]) : null;
      if (pre === null || !pos[1]) { cover(pf.path, line, "dynamic_path"); continue; }
      const mountsHere = routerMounts.get(`${pf.path}#${m[1]}`) ?? [""];
      for (const base of mountsHere.slice(0, MAX_MOUNTS)) {
        const rp = regexToPath(pre);
        if (rp === null) { cover(pf.path, line, "dynamic_path"); break; }
        viewsetRoutes(pf, line, joinPath(base, rp), pf.src.masked.slice(pos[1].start, pos[1].end).trim());
      }
    }
  }
}
