/**
 * Python language pack for the XWatch mapper: FastAPI (and Starlette-style APIRouter), Flask (+ blueprints) and Django
 * (urls.py, function and class views, DRF routers / viewsets). Reads files only; runs nothing; no network.
 *
 * Output is the same as the JS finders: FoundRoute (with its facts already worked out by the Python extractor) and
 * CoverageEntry for every route candidate it could not summarise, so the mapper's invariant "every route summarised or
 * listed as not understood" holds. Schema v1 has no Python framework names, so the app facts say framework "unknown";
 * the brain's rules fire on route facts, not on the framework.
 */
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method } from "../../summary-v1.ts";
import { METHODS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { literalAt, matchClose, splitArgs } from "../../source.ts";
import { preparePy, blockAfter, lineOf } from "./source.ts";
import type { PySource } from "./source.ts";
import { readPyManifests, pyDepTags, pyLayout, pyAppFacts, PY_RATE_PKGS } from "./manifest.ts";
import { pyHandlerFacts, modelClasses, PY_RATE_ANYWHERE, PY_GLOBAL_RATE } from "./facts.ts";
import type { PySignals } from "./facts.ts";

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
}
interface PyFile { path: string; src: PySource; defs: PyDef[]; imports: ImportInfo }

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
    if (m[k] === "(") { const c = matchClose(m, k); end = c > 0 ? c : k + 1; }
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
      const c = matchClose(m, k);
      if (c < 0) continue;
      paren = { start: k, end: c };
      k = c;
    }
    // the header's ':' (after an optional `-> annotation`)
    let colon = -1;
    for (let j = k, depth = 0; j < m.length && j < k + 2000; j++) {
      const ch = m[j];
      if (ch === "(" || ch === "[" || ch === "{") depth++;
      else if (ch === ")" || ch === "]" || ch === "}") depth--;
      else if (ch === ":" && depth === 0) { colon = j; break; }
      else if (ch === "\n" && depth === 0 && m[j - 1] !== "\\") break;
    }
    if (colon < 0) continue;
    const body = blockAfter(src, colon, indent);
    const decorators: Span[] = [];
    let p = at;
    for (let guard = 0; guard < 50; guard++) { const dd = decByNext.get(p); if (!dd) break; decorators.unshift(dd); p = dd.start; }
    defs.push({ kind: d[3] as "def" | "class", name: d[4], indent, at, line: lineOf(src, at), paren, body, decorators });
  }
  const imports: ImportInfo = { from: new Map(), mods: new Map(), all: [] };
  for (const im of m.matchAll(/^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|[^\n]*)/gm)) {
    imports.all.push(im[1]);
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
  const items = splitArgs(pf.src.masked, open);
  if (!items) return null;
  const out: string[] = [];
  for (const it of items) { const l = argLiteral(pf, it); if (l === null) return null; out.push(l.toUpperCase()); }
  return out;
}

/* ------------------------------------------------------------------ module resolution ------------------------------------------------------------------ */

class Repo {
  files = new Map<string, PyFile>();
  paths: string[] = [];
  constructor(list: PyFile[]) { for (const f of list) this.files.set(f.path, f); this.paths = [...this.files.keys()]; }
  /** dotted module (relative dots allowed) -> file path. */
  resolve(fromFile: string, mod: string): string | null {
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
  /** a name used in `pf` -> (file, name) where it is defined: same file, `from m import name`, or `mod.name`. */
  symbol(pf: PyFile, expr: string): { file: string; name: string } | null {
    const parts = expr.trim().split(".");
    if (parts.length === 1) {
      const n = parts[0];
      const imp = pf.imports.from.get(n);
      if (imp) {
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
    const pf = this.files.get(file);
    if (!pf) return null;
    let best: PyDef | null = null;
    for (const d of pf.defs) if (d.name === name && (!kind || d.kind === kind) && (best === null || d.indent < best.indent)) best = d;
    return best;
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

interface Wrap { code: string; masked: string }
const addWrap = (a: Wrap, b: Wrap): Wrap => ({ code: a.code + "\n" + b.code, masked: a.masked + "\n" + b.masked });
const EMPTY: Wrap = { code: "", masked: "" };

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
  const settings = pyList.filter((f) => /(^|\/)settings(\/[^/]+)?\.py$/.test(f.path)).map((f) => repo.files.get(f.path)!.src.code).join("\n");
  const drfPerm = /["']DEFAULT_PERMISSION_CLASSES["']\s*:\s*[[(]([^\])]*)[\])]/.exec(settings);
  const globalRate = pyList.some((f) => PY_GLOBAL_RATE.test(repo.files.get(f.path)!.src.code));
  const rateLimitAnywhere = globalRate || [...names].some((n) => PY_RATE_PKGS.test(n)) || pyList.some((f) => PY_RATE_ANYWHERE.test(repo.files.get(f.path)!.src.code));
  const sig: PySignals = {
    globalGuard: /LoginRequiredMiddleware/.test(settings),
    drfGuard: !!drfPerm && /\w/.test(drfPerm[1]) && !/^\s*["']rest_framework\.permissions\.AllowAny["']\s*,?\s*$/.test(drfPerm[1]),
    globalRateLimit: globalRate,
    rateLimitAnywhere,
    supabaseData: app.dataStore === "supabase",
  };

  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  const cover = (file: string, line: number, reason: CoverageReason, method?: string) => uncovered.push(method ? { file, line, reason, method } : { file, line, reason });

  const emit = (pf: PyFile, at: { file: string; line: number }, method: Method, path: string, handler: Wrap, wrap: Wrap, bodyKnown: boolean, drfView: boolean, adjust?: (f: ReturnType<typeof pyHandlerFacts>) => void) => {
    const segments = segmentsOf(path);
    const shape = shapeOf(segments);
    const facts = pyHandlerFacts({
      method, shape, segments, code: handler.code, masked: handler.masked, wrapCode: wrap.code, wrapMasked: wrap.masked,
      imports: pf.imports.all, bodyKnown, params: paramNames(segments), models,
    }, sig, drfView);
    adjust?.(facts);
    found.push({ file: at.file, line: at.line, method, segments, code: handler.code, masked: handler.masked, wrappers: "", imports: pf.imports.all, bodyKnown, facts, lang: "python" });
  };
  const defText = (pf: PyFile, d: PyDef): Wrap => text(pf, { start: d.at, end: d.body.end });
  const decText = (pf: PyFile, d: PyDef): Wrap => d.decorators.reduce((w, s) => addWrap(w, text(pf, s)), EMPTY);

  if (lay.fastapi || lay.flask) mapAppRouters(repo, cover, emit, defText, decText);
  if (lay.django) mapDjango(repo, settings, cover, emit, defText, decText);

  return { detected, found, uncovered, app, depTags, rateLimitAnywhere };
}

type Cover = (file: string, line: number, reason: CoverageReason, method?: string) => void;
type Emit = (pf: PyFile, at: { file: string; line: number }, method: Method, path: string, handler: Wrap, wrap: Wrap, bodyKnown: boolean, drfView: boolean, adjust?: (f: { ownerCheck: string; guard: string }) => void) => void;
type DefText = (pf: PyFile, d: PyDef) => Wrap;

/* ------------------------------------------------------------------ FastAPI / Flask ------------------------------------------------------------------ */

interface Holder { key: string; file: string; name: string; kind: string; prefix: string | null; wrap: Wrap }
interface Include { parent: string | null; child: string | null; prefix: string | null | undefined; wrap: Wrap; replaces: boolean }

function mapAppRouters(repo: Repo, cover: Cover, emit: Emit, defText: DefText, decText: DefText): void {
  const holders = new Map<string, Holder>();
  for (const pf of repo.files.values()) {
    for (const m of pf.src.masked.matchAll(/^[ \t]*(\w+)[ \t]*(?::[ \t]*\w+[ \t]*)?=[ \t]*(?:[\w]+\.)?(FastAPI|APIRouter|Flask|Blueprint)[ \t]*\(/gm)) {
      const open = m.index! + m[0].length - 1;
      const args = splitArgs(pf.src.masked, open) ?? [];
      const kind = m[2];
      let prefix: string | null = "";
      const pk = kwarg(pf, args, kind === "Blueprint" ? "url_prefix" : "prefix");
      if (pk) prefix = argLiteral(pf, pk);
      const dk = kwarg(pf, args, "dependencies");
      const key = `${pf.path}#${m[1]}`;
      holders.set(key, { key, file: pf.path, name: m[1], kind, prefix, wrap: dk ? text(pf, dk) : EMPTY });
    }
  }
  const holderOf = (pf: PyFile, expr: string): Holder | null => {
    const s = repo.symbol(pf, expr);
    return s ? holders.get(`${s.file}#${s.name}`) ?? null : null;
  };
  // app-wide hooks: Flask before_request, FastAPI http middleware -> the holder's wrap
  for (const pf of repo.files.values()) {
    for (const d of pf.defs) {
      for (const dec of d.decorators) {
        const t = pf.src.masked.slice(dec.start, dec.end);
        const h = /^@\s*(\w+)\.(before_request|before_app_request|middleware)\b/.exec(t);
        if (!h) continue;
        const holder = holderOf(pf, h[1]);
        if (holder) holder.wrap = addWrap(holder.wrap, defText(pf, d));
      }
    }
  }
  const includes: Include[] = [];
  for (const pf of repo.files.values()) {
    for (const m of pf.src.masked.matchAll(/\b(\w+)\.(include_router|register_blueprint)\s*\(/g)) {
      const open = m.index! + m[0].length - 1;
      const args = splitArgs(pf.src.masked, open) ?? [];
      const pos = positional(pf, args);
      if (pos.length === 0) continue;
      const parent = holderOf(pf, m[1]);
      const child = holderOf(pf, pf.src.masked.slice(pos[0].start, pos[0].end).trim());
      const pk = kwarg(pf, args, m[2] === "include_router" ? "prefix" : "url_prefix");
      const dk = kwarg(pf, args, "dependencies");
      includes.push({ parent: parent?.key ?? null, child: child?.key ?? null, prefix: pk ? argLiteral(pf, pk) : undefined, wrap: dk ? text(pf, dk) : EMPTY, replaces: m[2] === "register_blueprint" });
    }
  }
  const mounts = (key: string, depth: number): { prefix: string | null; wrap: Wrap }[] => {
    const h = holders.get(key)!;
    if (h.kind === "FastAPI" || h.kind === "Flask") return [{ prefix: "", wrap: h.wrap }];
    if (depth > MAX_DEPTH) return [{ prefix: null, wrap: h.wrap }];
    const incs = includes.filter((i) => i.child === key);
    if (incs.length === 0) return [{ prefix: h.prefix, wrap: h.wrap }];
    const out: { prefix: string | null; wrap: Wrap }[] = [];
    for (const inc of incs) {
      const parents = inc.parent ? mounts(inc.parent, depth + 1) : [{ prefix: null, wrap: EMPTY }];
      for (const p of parents) {
        if (out.length >= MAX_MOUNTS) break;
        const own = inc.replaces && inc.prefix !== undefined ? "" : h.prefix;
        const incP = inc.prefix === undefined ? "" : inc.prefix;
        const prefix = p.prefix === null || incP === null || own === null ? null : joinPath(p.prefix, incP, own);
        out.push({ prefix, wrap: addWrap(addWrap(p.wrap, inc.wrap), h.wrap) });
      }
    }
    // the same prefix reached twice is one route
    const seen = new Set<string>();
    return out.filter((o) => { const k = String(o.prefix); if (seen.has(k)) return false; seen.add(k); return true; });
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
        const args = splitArgs(pf.src.masked, open) ?? [];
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
        const path = pathArg ? argLiteral(pf, pathArg) : null;
        if (path === null) { cover(pf.path, line, "dynamic_path"); continue; }
        const handler = defText(pf, d);
        const wrap0 = decText(pf, d);
        for (const mnt of mounts(holder.key, 0)) {
          if (mnt.prefix === null) { cover(pf.path, line, "mount_unresolved"); continue; }
          for (const meth of new Set(methods)) {
            if (!(METHODS as readonly string[]).includes(meth)) { cover(pf.path, line, "unsupported_method", meth); continue; }
            emit(pf, { file: pf.path, line }, meth as Method, joinPath(mnt.prefix, path), handler, addWrap(wrap0, mnt.wrap), true, false);
          }
        }
      }
    }
    // routes registered in ways the pack does not follow: listed, never guessed
    for (const m of pf.src.masked.matchAll(/\b\w+\.(add_url_rule|add_api_route|add_route)\s*\(/g)) cover(pf.path, lineOf(pf.src, m.index!), "unparsed_export");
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
  const decs = cls.decorators.map((d) => text(pf, d));
  return decs.reduce(addWrap, { code, masked });
}
function isHandler(pf: PyFile, d: PyDef): boolean {
  return !!VERBS[d.name] || VIEWSET_ACTIONS.some(([a]) => a === d.name) || d.decorators.some((x) => /^@\s*action\b/.test(pf.src.masked.slice(x.start, x.end)));
}
function childrenOf(pf: PyFile, cls: PyDef): PyDef[] {
  const inner = pf.defs.filter((d) => d.kind === "def" && d.at > cls.at && d.at < cls.body.end && d.indent > cls.indent);
  const min = Math.min(...inner.map((d) => d.indent));
  return inner.filter((d) => d.indent === min);
}

function mapDjango(repo: Repo, settings: string, cover: Cover, emit: Emit, defText: DefText, decText: DefText): void {
  const urlFiles = [...repo.files.values()].filter((f) => /\burlpatterns\s*\+?=/.test(f.src.masked));
  if (urlFiles.length === 0) return;
  const included = new Set<string>();
  const routerMounts = new Map<string, string[]>();
  const done = new Set<string>();
  let budget = 2000;

  const rootMod = /ROOT_URLCONF\s*=\s*["']([\w.]+)["']/.exec(settings)?.[1];
  // first pass: which url files are included by another (the rest are roots)
  for (const pf of urlFiles) for (const m of pf.src.masked.matchAll(/\binclude\s*\(/g)) {
    const a = splitArgs(pf.src.masked, m.index! + m[0].length - 1)?.[0];
    if (!a) continue;
    let lit = argLiteral(pf, a);
    if (lit === null) { const inner = pf.src.masked.slice(a.start, a.end).trim(); if (inner.startsWith("(")) { const items = splitArgs(pf.src.masked, a.start + pf.src.masked.slice(a.start, a.end).indexOf("(")); if (items?.[0]) lit = argLiteral(pf, items[0]); } }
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
    const decs = decText(vf, d);
    let methods: string[] | null = null;
    let drf = false;
    for (const dec of d.decorators) {
      const t = vf.src.masked.slice(dec.start, dec.end);
      if (/^@\s*require_POST\b/.test(t)) methods = ["POST"];
      else if (/^@\s*(require_GET|require_safe)\b/.test(t)) methods = ["GET"];
      else if (/^@\s*(require_http_methods|api_view)\b/.test(t)) {
        drf = drf || /api_view/.test(t);
        const open = dec.start + t.indexOf("(");
        const args = t.includes("(") ? splitArgs(vf.src.masked, open) ?? [] : [];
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
      if (cmp.size === 0) { cover(urlFile.path, line, "any_method"); return; }
      methods = [...cmp];
    }
    for (const meth of new Set(methods)) {
      if (!(METHODS as readonly string[]).includes(meth)) { cover(urlFile.path, line, "unsupported_method", meth); continue; }
      emit(vf, { file: urlFile.path, line }, meth as Method, path, defText(vf, d), decs, true, drf);
    }
  };
  const classView = (vf: PyFile, cls: PyDef, line: number, urlFile: PyFile, path: string) => {
    const kids = childrenOf(vf, cls);
    const wrap = classLevel(vf, cls, kids);
    const bases = cls.paren ? vf.src.masked.slice(cls.paren.start, cls.paren.end) : "";
    const drf = DRF_BASES.test(bases);
    const explicit = kids.filter((k) => VERBS[k.name]);
    if (explicit.length > 0) {
      for (const k of explicit) emit(vf, { file: urlFile.path, line }, VERBS[k.name], path, defText(vf, k), addWrap(wrap, decText(vf, k)), true, drf);
      return;
    }
    const g = GENERIC.find(([re]) => re.test(bases));
    if (!g) { cover(urlFile.path, line, "unparsed_export"); return; }
    for (const meth of g[1]) emit(vf, { file: urlFile.path, line }, meth, path, EMPTY, wrap, false, drf, (f) => ownerFromQueryset(f, wrap, path));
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
    const kids = childrenOf(vf, cls);
    const wrap = classLevel(vf, cls, kids);
    const bases = cls.paren ? vf.src.masked.slice(cls.paren.start, cls.paren.end) : "";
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
      const k = kids.find((x) => x.name === action);
      const p = detail ? joinPath(prefix, `:${lookup}`) : joinPath(prefix);
      if (k) { any = true; emit(vf, { file: vf.path, line: k.line }, meth, p, defText(vf, k), addWrap(wrap, decText(vf, k)), true, true); }
      else if (implied.has(action)) { any = true; emit(vf, { file: rf.path, line }, meth, p, EMPTY, wrap, false, true, (f) => ownerFromQueryset(f, wrap, p)); }
    }
    for (const k of kids) {
      const dec = k.decorators.find((d) => /^@\s*action\b/.test(vf.src.masked.slice(d.start, d.end)));
      if (!dec) continue;
      any = true;
      const t = vf.src.masked.slice(dec.start, dec.end);
      const dline = lineOf(vf.src, dec.start);
      const args = t.includes("(") ? splitArgs(vf.src.masked, dec.start + t.indexOf("(")) ?? [] : [];
      const mk = kwarg(vf, args, "methods");
      const methods = mk ? literalList(vf, mk) : ["GET"];
      if (!methods) { cover(vf.path, dline, "dynamic_method"); continue; }
      const detail = /^\s*True\b/.test(kwarg(vf, args, "detail") ? vf.src.masked.slice(kwarg(vf, args, "detail")!.start, kwarg(vf, args, "detail")!.end) : "");
      const up = kwarg(vf, args, "url_path");
      const seg = up ? argLiteral(vf, up) : k.name;
      if (seg === null) { cover(vf.path, dline, "dynamic_path"); continue; }
      const p = detail ? joinPath(prefix, `:${lookup}`, seg) : joinPath(prefix, seg);
      for (const meth of new Set(methods)) {
        if (!(METHODS as readonly string[]).includes(meth)) { cover(vf.path, dline, "unsupported_method", meth); continue; }
        emit(vf, { file: vf.path, line: dline }, meth as Method, p, defText(vf, k), addWrap(wrap, decText(vf, k)), true, true);
      }
    }
    if (!any) cover(rf.path, line, "unparsed_export");
  };

  const routerKey = (pf: PyFile, expr: string) => { const s = repo.symbol(pf, expr); return s ? `${s.file}#${s.name}` : null; };
  const walk = (file: string, prefix: string, depth: number) => {
    const pf = repo.files.get(file);
    if (!pf || depth > MAX_DEPTH || --budget < 0) return;
    const visitKey = `${file}|${prefix}`;
    if (done.has(visitKey)) return;
    done.add(visitKey);
    for (const m of pf.src.masked.matchAll(/\burlpatterns\s*\+?=\s*/g)) {
      // the right-hand side: [ ... ] lists and `x.urls` terms joined by "+"
      let k = m.index! + m[0].length;
      for (let terms = 0; terms < 20; terms++) {
        while (k < pf.src.masked.length && /[ \t]/.test(pf.src.masked[k])) k++;
        if (pf.src.masked[k] === "[") {
          const items = splitArgs(pf.src.masked, k) ?? [];
          for (const it of items) item(pf, it, prefix, depth);
          k = matchClose(pf.src.masked, k);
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
    const args = splitArgs(pf.src.masked, open) ?? [];
    const pos = positional(pf, args);
    if (pos.length < 2) { cover(pf.path, line, "unparsed_export"); return; }
    let route = argLiteral(pf, pos[0]);
    if (route !== null && call[1] !== "path") route = regexToPath(route);
    const target = pf.src.masked.slice(pos[1].start, pos[1].end).trim();
    if (/^admin\.site\.urls\b/.test(target)) { cover(pf.path, line, "framework_owned"); return; }
    if (route === null) { cover(pf.path, line, /^include\s*\(/.test(target) ? "mount_unresolved" : "dynamic_path"); return; }
    const full = joinPath(prefix, route);
    if (/^include\s*\(/.test(target)) {
      const incOpen = pos[1].start + pf.src.masked.slice(pos[1].start, pos[1].end).indexOf("(");
      const ia = splitArgs(pf.src.masked, incOpen)?.[0];
      if (!ia) { cover(pf.path, line, "mount_unresolved"); return; }
      const iText = pf.src.masked.slice(ia.start, ia.end).trim();
      let lit = argLiteral(pf, ia);
      if (lit === null && iText.startsWith("(")) { const tup = splitArgs(pf.src.masked, ia.start + pf.src.masked.slice(ia.start, ia.end).indexOf("(")); if (tup?.[0]) lit = argLiteral(pf, tup[0]); }
      if (lit !== null) { const f = repo.resolve(pf.path, lit); if (f) walk(f, full, depth + 1); else cover(pf.path, line, "mount_unresolved"); return; }
      const r = /^([\w.]+)\.urls$/.exec(iText);
      if (r) { const key = routerKey(pf, r[1]); if (key) routerMounts.set(key, [...(routerMounts.get(key) ?? []), full]); else cover(pf.path, line, "mount_unresolved"); return; }
      const f = repo.moduleFile(pf, iText);
      if (f) walk(f, full, depth + 1); else cover(pf.path, line, "mount_unresolved");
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
      const args = splitArgs(pf.src.masked, m.index! + m[0].length - 1) ?? [];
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
