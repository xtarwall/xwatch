/**
 * Route finder for Express, Hono and Fastify: `x.get('/p', ...mw, handler)` style calls on a
 * known app/router instance, Express `router.route('/p').get(..)` chains, Hono `.route()` and
 * Express `.use()` mounts, Fastify `register(plugin, { prefix })` and `fastify.route({ ... })`.
 * Mount prefixes are followed across files through relative imports; a router whose prefix
 * cannot be followed is listed as not understood (never guessed).
 */
// repo paths come from git and always use `/`; the OS `path` would join them with `\` on Windows
import { dirname, join, normalize } from "node:path/posix";
import type { RepoFile } from "./files.ts";
import { prepare, matchClose, splitArgs, importsOf, literalAt, lineAt } from "./source.ts";
import type { Source } from "./source.ts";
import type { CoverageEntry, Discovery, FoundRoute } from "./types.ts";
import type { Method } from "./summary-v1.ts";
import { LIMITS } from "./summary-v1.ts";
import { RATE_ANYWHERE, SESSION_GUARD } from "./facts.ts";

void prepare;

const KNOWN_RECEIVERS = new Set(["app", "router", "api", "server", "fastify", "instance", "routes", "r", "v1", "v2", "hono", "route"]);
const VERB = /^(get|post|put|patch|delete|all|head|options)$/;
const CALL_RE = /(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|patch|delete|all|head|options|route|use|register|on)\s*\(/g;

type Kind = "root" | "router" | "param";

interface Mount { ownerKey: string; prefix: string[]; targetKey: string; wrap?: string; file?: string; pos?: number }
/** a `.use(mw)` without a path, as a plain statement: it runs before every route added to the same router after it. */
interface OwnUse { file: string; pos: number; text: string }

interface PendingRoute {
  ownerKey: string;
  route: Omit<FoundRoute, "segments"> & { path: string[] };
  pos?: number;
}

/** mount-prefix expansion bounds: each key's distinct prefixes stop at LIMITS.maxRoutes; one route's extra
 * mount combinations stop once the whole finder has MAX_EXPANDED routes; the graph walk stops at MAX_MOUNT_STEPS.
 * Anything cut is listed as mount_unresolved, never dropped silently. */
const MAX_EXPANDED = LIMITS.maxRoutes * 2;
const MAX_MOUNT_STEPS = 50_000;

/** `wrap`: the text of the middleware in front of the mount, all the way up. */
interface Prefix { segs: string[]; wrap: string }
interface PrefixResult { list: Prefix[] | null; overflow: boolean; cyclic: boolean }

export interface NodeSignals { globalGuard: boolean; globalRateLimit: boolean }

function splitPath(p: string): string[] {
  return p.split("/").filter((s) => s !== "");
}

export function resolveSpec(fromFile: string, spec: string, paths: Set<string>): string | null {
  let base: string;
  if (spec.startsWith(".")) base = normalize(join(dirname(fromFile), spec));
  else if (spec.startsWith("@/") || spec.startsWith("~/")) base = spec.slice(2);
  else return null;
  const stems = [base, base.replace(/\.(js|mjs|cjs)$/, ""), "src/" + base];
  for (const stem of stems) {
    for (const c of [stem, ...[".ts", ".js", ".mjs", ".cjs", ".tsx", ".mts"].map((e) => stem + e), ...["/index.ts", "/index.js", "/index.mjs"].map((e) => stem + e)]) {
      if (paths.has(c)) return c;
    }
  }
  return null;
}

/** is the statement at `at` inside an if / loop / switch / callback of its function? Walks out through the open braces
 *  (bounded); a `{` that follows `)` or `=>` of a plain function is where the search ends. */
function conditionalAt(s: string, at: number): boolean {
  let d = 0;
  for (let k = at - 1, steps = 0; k >= 0; k--) {
    if (++steps > 20_000) return true;
    const c = s[k];
    if (c === "}") d++;
    else if (c === "{") {
      if (d > 0) { d--; continue; }
      const line = s.slice(Math.max(s.lastIndexOf("\n", k) + 1, k - 300), k);
      return !(/^\s*$/.test(line) || /\bfunction\b|=>\s*$/.test(line)) || /\b(?:if|for|while|switch|else|catch)\b/.test(line);
    }
  }
  return false;
}

export function findNode(files: RepoFile[], cache: (f: RepoFile) => Source): Discovery & { signals: NodeSignals } {
  const paths = new Set(files.map((f) => f.path));
  const byPath = new Map(files.map((f) => [f.path, f]));
  const kinds = new Map<string, Kind>(); // key file#ident
  const aliases = new Map<string, string>(); // file#default -> file#ident
  const mounts: Mount[] = [];
  const pending: PendingRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  const signals: NodeSignals = { globalGuard: false, globalRateLimit: false };
  const ownUses = new Map<string, OwnUse[]>();
  const useTexts: { text: string; targetKey: string | null; scoped: boolean }[] = [];

  for (const f of files) {
    if (!/\.(ts|js|mjs|cjs|mts|cts|tsx|jsx)$/.test(f.path)) continue;
    if (!/\.\s*(get|post|put|patch|delete|all|head|options|route|use|register|on)\s*\(/.test(f.text)) continue;
    const src = cache(f);
    const s = src.masked;
    const imports = importsOf(src);
    const importSpecs = imports.map((i) => i.spec);
    const local = new Map<string, Kind>();
    // a receiver not declared here counts only in a server file, or when it is a function parameter
    // (fastify plugins, `module.exports = (app) => ...`); an axios `api.post(...)` in client code never does.
    const serverFile = imports.some((i) => /^(express|hono|hono\/.+|@hono\/.+|fastify|fastify-plugin)$/.test(i.spec));
    const params = new Set<string>();
    for (const pm of s.matchAll(/\bfunction\s*(?:\*\s*)?(?:[\w$]+\s*)?\(([^()]*)\)|\(([^()]*)\)\s*(?::[^=;\n]{0,200})?=>|\b([A-Za-z_$][\w$]*)\s*=>/g)) {
      for (const part of (pm[1] ?? pm[2] ?? pm[3] ?? "").split(",")) {
        const id = /^\s*\.{0,3}([A-Za-z_$][\w$]*)/.exec(part);
        if (id) params.add(id[1]);
      }
    }
    const instRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{0,200})?=\s*(?:await\s+)?(express\s*\(\s*\)|express\.Router\s*\(|Router\s*\(|new\s+(?:Open[Aa][Pp][Ii])?Hono\b|[Ff]astify\s*\()/g;
    let mm: RegExpExecArray | null;
    while ((mm = instRe.exec(s))) local.set(mm[1], /Router/.test(mm[2]) ? "router" : "root");
    const exportDef = /\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*;?/.exec(s) ?? /\bmodule\.exports\s*=\s*([A-Za-z_$][\w$]*)/.exec(s);
    if (exportDef && local.has(exportDef[1])) aliases.set(`${f.path}#default`, `${f.path}#${exportDef[1]}`);
    // a function that builds a router and returns it: `app.use(createApiRouter())`, `const r = await createApiRouter()`
    for (const [v, kind] of local) {
      if (kind !== "router" || !new RegExp(`\\breturn\\s+${v.replace(/\$/g, "\\$")}\\s*[;\\n}]`).test(s)) continue;
      const at = new RegExp(`\\b(?:const|let|var)\\s+${v.replace(/\$/g, "\\$")}\\b`).exec(s)?.index ?? 0;
      const fns = [...s.slice(0, at).matchAll(/\bfunction\s+([A-Za-z_$][\w$]*)\s*\(|\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^()]*\)\s*(?::[^=;\n]{0,200})?=>/g)];
      const last = fns[fns.length - 1];
      if (last) aliases.set(`${f.path}#fn:${last[1] ?? last[2]}`, `${f.path}#${v}`);
    }

    const keyFor = (recv: string): string => {
      if (local.has(recv)) { kinds.set(`${f.path}#${recv}`, local.get(recv)!); return `${f.path}#${recv}`; }
      kinds.set(`${f.path}#default`, kinds.get(`${f.path}#default`) ?? "param");
      return `${f.path}#default`;
    };
    const targetKey = (ident: string, depth = 0): string | null => {
      if (local.has(ident)) return `${f.path}#${ident}`;
      const made = depth > 0 ? null : /^(?:await\s+)?([A-Za-z_$][\w$]*)\s*\([^()]*\)$/.exec(ident)
        ?? (/^[A-Za-z_$][\w$]*$/.test(ident) ? new RegExp(`\\b(?:const|let|var)\\s+${ident.replace(/\$/g, "\\$")}\\s*=\\s*(?:await\\s+)?(?!require\\b|import\\b)([A-Za-z_$][\\w$]*)\\s*\\(`).exec(s) : null);
      if (made) {
        const im = imports.find((i) => i.names.includes(made[1]) || i.def === made[1]);
        const file = im ? resolveSpec(f.path, im.spec, paths) : f.path;
        if (file) return `${file}#fn:${made[1]}`;
      }
      if (!/^[A-Za-z_$][\w$]*$/.test(ident)) return null;
      for (const im of imports) {
        const file = resolveSpec(f.path, im.spec, paths);
        if (!file) continue;
        if (im.def === ident) return `${file}#default`;
        if (im.names.includes(ident)) return `${file}#${ident}`;
      }
      return null;
    };
    const fnBody = (ident: string): { from: number; to: number } | null => {
      const re = new RegExp(`\\b(?:function\\s+${ident.replace(/\$/g, "\\$")}\\s*\\(|(?:const|let|var)\\s+${ident.replace(/\$/g, "\\$")}\\s*(?::[^=;\\n]{0,200})?=)`);
      const d = re.exec(s);
      if (!d) return null;
      const brace = s.indexOf("{", d.index + d[0].length);
      const semi = s.indexOf(";", d.index + d[0].length);
      if (brace < 0) return { from: d.index, to: semi < 0 ? s.length : semi };
      const end = matchClose(s, brace);
      return { from: d.index, to: end < 0 ? s.length : end };
    };
    /** The body of a handler exported by another repo file: `ctrl.ping` (ctrl imported / required), `ping` (a named
     *  import), `require("./ctrl").ping`, optionally inside one wrapper call (`asyncHandler(ctrl.ping)`). One hop. */
    const importedBody = (text: string, off: number): { code: string; masked: string; file: string } | null => {
      const wrap = /^[\w$.]+\s*\(/.exec(text);
      let inner = text, innerAt = off;
      if (wrap && !/^require\s*\($/.test(wrap[0].replace(/\s+/g, "")) && text.endsWith(")")) {
        const body = text.slice(wrap[0].length, -1);
        inner = body.trim(); innerAt = off + wrap[0].length + (body.length - body.trimStart().length);
      }
      let file: string | null = null, name: string | null = null;
      const rq = /^require\s*\(\s*/.exec(inner);
      const rqTail = rq ? /\)\s*\.\s*([A-Za-z_$][\w$]*)$/.exec(inner) : null;
      if (rq && rqTail) {
        const lit = literalAt(src, innerAt + rq[0].length);
        if (lit && lit.quote !== "`") { file = resolveSpec(f.path, lit.value, paths); name = rqTail[1]; }
      } else {
        const mem = /^([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)$/.exec(inner);
        const bare = /^[A-Za-z_$][\w$]*$/.test(inner) ? inner : null;
        for (const im of imports) {
          if (mem && im.def === mem[1]) { file = resolveSpec(f.path, im.spec, paths); name = mem[2]; break; }
          if (bare && im.names.includes(bare)) { file = resolveSpec(f.path, im.spec, paths); name = bare; break; }
        }
      }
      if (!file || !name || file === f.path) return null;
      const g = byPath.get(file);
      if (!g) return null;
      const gs = cache(g);
      const n = name.replace(/\$/g, "\\$");
      const d = new RegExp(`\\b(?:module\\.)?exports\\.${n}\\s*=(?!=)|\\bexport\\s+(?:default\\s+)?(?:async\\s+)?function\\s*\\*?\\s*${n}\\s*\\(|\\bexport\\s+(?:const|let|var)\\s+${n}\\s*(?::[^=;\\n]{0,200})?=|(?:^|[;\\n])\\s*(?:async\\s+)?function\\s+${n}\\s*\\(|\\b(?:const|let|var)\\s+${n}\\s*=(?!=)`).exec(gs.masked);
      if (!d) return null;
      const brace = gs.masked.indexOf("{", d.index + d[0].length);
      if (brace < 0 || brace - (d.index + d[0].length) > 2000) return null;
      const end = matchClose(gs.masked, brace);
      const to = end < 0 ? gs.masked.length : end + 1;
      return { code: gs.code.slice(d.index, to), masked: gs.masked.slice(d.index, to), file };
    };
    const consumed = new Set<number>();

    const addRoute = (ownerKey: string, verb: string, pathLit: string[] | null, callIdx: number, args: { start: number; end: number }[], handlerArgs: number) => {
      const line = lineAt(src, callIdx);
      const method = verb.toUpperCase();
      if (!pathLit) { uncovered.push({ file: f.path, line, reason: "dynamic_path", method }); return; }
      if (!/^(GET|POST|PUT|PATCH|DELETE)$/.test(method)) { uncovered.push({ file: f.path, line, reason: "unsupported_method", method }); return; }
      const hArgs = args.slice(args.length - handlerArgs);
      const mid = args.slice(0, args.length - handlerArgs);
      const last = hArgs[hArgs.length - 1];
      let code = "", masked = "", bodyKnown = false;
      let sinkCode: string | undefined, sinkMasked: string | undefined, sinkFile: string | undefined;
      if (last) {
        const text = s.slice(last.start, last.end).trim();
        const ident = /^[A-Za-z_$][\w$]*$/.test(text) ? text : null;
        const body = ident ? fnBody(ident) : null;
        if (ident && body) { code = src.code.slice(body.from, body.to); masked = s.slice(body.from, body.to); bodyKnown = true; }
        // an inline function only: a reference such as `require("./ctrl").ping` or `wrap(ctrl.ping)` is not a body
        else if (!ident && /=>|\bfunction\b/.test(text)) { code = src.code.slice(last.start, last.end); masked = s.slice(last.start, last.end); bodyKnown = true; }
        // a handler in another file of the repo (`ctrl.ping`, `require("./ctrl").ping`, an imported name): followed one
        // hop for the local code checks only (the route's facts keep bodyKnown false, so guards are not guessed)
        if (!bodyKnown) { const far = importedBody(text, last.start + (s.slice(last.start, last.end).length - s.slice(last.start, last.end).trimStart().length)); if (far) { sinkCode = far.code; sinkMasked = far.masked; sinkFile = far.file; } }
      }
      const wrappers = mid.map((a) => src.code.slice(a.start, a.end)).join("\n");
      pending.push({ ownerKey, pos: callIdx, route: { file: f.path, line, method: method as Method, path: pathLit, code, masked, wrappers, imports: importSpecs, bodyKnown, ...(sinkCode !== undefined ? { sinkCode, sinkMasked, sinkFile } : {}) } });
    };
    const pathOf = (a: { start: number; end: number } | undefined): string[] | null => {
      if (!a) return null;
      const lit = literalAt(src, a.start);
      if (!lit || lit.hasExpr || s.slice(lit.end, a.end).trim() !== "") return null;
      return splitPath(lit.value);
    };
    /** follow `.get(...).post(...)` chained after a call that ends at `end`. */
    const followChain = (ownerKey: string, end: number, path: string[] | null, pathInArgs: boolean) => {
      let at = end;
      for (;;) {
        const cm = /^\s*\.\s*(get|post|put|patch|delete|all|head|options)\s*\(/.exec(s.slice(at));
        if (!cm) return;
        const open = at + cm[0].length - 1;
        const args = splitArgs(s, open);
        if (!args) return;
        consumed.add(at);
        if (pathInArgs) addRoute(ownerKey, cm[1], pathOf(args[0]), at + cm[0].indexOf(cm[1]), args.slice(1), args.length - 1 >= 1 ? 1 : 0);
        else addRoute(ownerKey, cm[1], path, at + cm[0].indexOf(cm[1]), args, args.length >= 1 ? 1 : 0);
        at = matchClose(s, open);
        if (at < 0) return;
      }
    };

    CALL_RE.lastIndex = 0;
    while ((mm = CALL_RE.exec(s))) {
      const [, recv, verb] = mm;
      if (!local.has(recv) && !(KNOWN_RECEIVERS.has(recv) && (serverFile || params.has(recv)))) continue;
      const open = mm.index + mm[0].length - 1;
      const args = splitArgs(s, open);
      if (!args) continue;
      const close = matchClose(s, open);
      const ownerKey = keyFor(recv);
      const isRoot = local.get(recv) === "root" || !local.has(recv);
      if (VERB.test(verb)) {
        if (args.length < 2) continue; // app.get('setting') and the like: not a route
        addRoute(ownerKey, verb, pathOf(args[0]), mm.index, args.slice(1), 1);
        followChain(ownerKey, close, null, true);
      } else if (verb === "route") {
        if (args.length === 1 && literalAt(src, args[0].start)?.quote !== undefined && s.slice(args[0].start, args[0].end).trim().match(/^["'`]/)) {
          followChain(ownerKey, close, pathOf(args[0]), false); // express router.route('/p').get(..)
        } else if (args.length === 1) {
          // fastify.route({ method, url, handler })
          const obj = src.code.slice(args[0].start, args[0].end);
          const meth = /\bmethod\s*:\s*["']([A-Za-z]+)["']/.exec(obj);
          const url = /\b(?:url|path)\s*:\s*(["'])([^"'`$]*)\1/.exec(obj);
          const line = lineAt(src, mm.index);
          if (!meth) uncovered.push({ file: f.path, line, reason: "dynamic_method" });
          else if (!url) uncovered.push({ file: f.path, line, reason: "dynamic_path", method: meth[1].toUpperCase() });
          else {
            const m2 = meth[1].toUpperCase();
            if (!/^(GET|POST|PUT|PATCH|DELETE)$/.test(m2)) uncovered.push({ file: f.path, line, reason: "unsupported_method", method: m2 });
            else pending.push({ ownerKey, route: { file: f.path, line, method: m2 as Method, path: splitPath(url[2]), code: obj, masked: s.slice(args[0].start, args[0].end), wrappers: "", imports: importSpecs, bodyKnown: true } });
          }
        } else if (args.length >= 2) {
          // hono app.route('/p', sub)
          const p = pathOf(args[0]);
          const t = targetKey(s.slice(args[1].start, args[1].end).trim());
          if (p && t) mounts.push({ ownerKey, prefix: p, targetKey: t });
        }
      } else if (verb === "use") {
        const p = args.length >= 2 ? pathOf(args[0]) : null;
        const rest = p ? args.slice(1) : args;
        const texts = rest.map((a) => src.code.slice(a.start, a.end));
        // a path that is there but not plain (`app.use(base + "/x", r)`) is no mount we can place
        const plain = p !== null || args.every((a) => !/^\s*["'`+]|["'`]/.test(s.slice(a.start, a.end)));
        const keys = texts.map((t) => (plain ? targetKey(t.trim()) : null));
        const statement = /(?:^|[;{}\n])\s*$/.test(s.slice(Math.max(0, mm.index - 40), mm.index)) && !conditionalAt(s, mm.index);
        for (const [i, t] of texts.entries()) {
          const k = keys[i];
          if (k) mounts.push({ ownerKey, prefix: p ?? [], targetKey: k, wrap: texts.slice(0, i).filter((_, j) => !keys[j]).join("\n"), file: f.path, pos: mm.index });
          if (!p && plain && statement) { const l = ownUses.get(ownerKey) ?? []; l.push({ file: f.path, pos: mm.index, text: t }); ownUses.set(ownerKey, l); }
          useTexts.push({ text: t, targetKey: k, scoped: !!p || !isRoot });
        }
      } else if (verb === "register") {
        const first = args[0] ? s.slice(args[0].start, args[0].end).trim() : "";
        const opts = args[1] ? src.code.slice(args[1].start, args[1].end) : "";
        const pre = /\bprefix\s*:\s*(["'])([^"'`$]*)\1/.exec(opts);
        let t: string | null = null;
        const dyn = /^import\s*\(/.test(first) ? literalAt(src, args[0].start + first.indexOf("(") + 1) : null;
        if (dyn) { const file = resolveSpec(f.path, dyn.value, paths); t = file ? `${file}#default` : null; }
        else t = targetKey(first);
        if (t) mounts.push({ ownerKey, prefix: pre ? splitPath(pre[2]) : [], targetKey: t });
        if (/\b[\w$]*(auth|Auth|jwt|Jwt|session|Session)[\w$]*\b/.test(first) && isRoot) signals.globalGuard = true;
        if (RATE_ANYWHERE.test(first)) signals.globalRateLimit = true;
      } else if (verb === "on") {
        const line = lineAt(src, mm.index);
        const ml = args[0] ? literalAt(src, args[0].start) : null;
        const first = args[0] ? s.slice(args[0].start, args[0].end).trim() : "";
        if (!ml || ml.quote === "`") { if (first.startsWith("[")) uncovered.push({ file: f.path, line, reason: "dynamic_method" }); }
        else if (!/^(get|post|put|patch|delete|head|options)$/i.test(ml.value)) continue; // server.on("error", ...)
        else addRoute(ownerKey, ml.value.toLowerCase(), pathOf(args[1]), mm.index, args.slice(2), 1);
      }
    }
    void consumed;
    // fastify hooks: addHook('onRequest'|'preHandler', auth) on the root
    if (/\baddHook\s*\(\s*["'](onRequest|preHandler|preValidation)["']\s*,\s*[\w$.]*(auth|Auth|jwt|Jwt|verify|Verify|session|Session)/.test(src.code)) signals.globalGuard = true;
  }

  // resolve mount prefixes
  const canon = (k: string) => aliases.get(k) ?? k;
  const byTarget = new Map<string, Mount[]>();
  for (const m of mounts) {
    const k = canon(m.targetKey);
    byTarget.set(k, [...(byTarget.get(k) ?? []), m]);
  }
  const canonOwners = new Set([...pending.map((p) => canon(p.ownerKey)), ...mounts.map((m) => canon(m.ownerKey))]);
  const mountedAt = new Set(mounts.filter((m) => canonOwners.has(canon(m.targetKey))).map((m) => `${m.file}:${m.pos}`));
  for (const [key, l] of ownUses) ownUses.set(key, l.filter((u) => !mountedAt.has(`${u.file}:${u.pos}`)).sort((a, b) => a.pos - b.pos)); // a mounted router is not middleware
  const useMemo = new Map<string, string>();
  /** the plain `.use(mw)` texts of a router that stand before `pos` in the same file (joined once per router and count). */
  const usesBefore = (key: string, file: string | undefined, pos: number | undefined): string => {
    const l = ownUses.get(key);
    if (!l || file === undefined || pos === undefined || l[0]?.file !== file) return "";
    let lo = 0, hi = l.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (l[mid].pos < pos) lo = mid + 1; else hi = mid; }
    const mk = `${key}|${lo}`;
    let got = useMemo.get(mk);
    if (got === undefined) { got = l.slice(0, Math.min(lo, 64)).map((u) => u.text.slice(0, 2_000)).join("\n") + (lo > 64 ? "\nauthMaybe()" : ""); useMemo.set(mk, got); }
    return got;
  };
  // memoized per (key, depth); a result that touched a cycle depends on the walk's stack, so it is not memoized
  const memo = new Map<string, PrefixResult>();
  let steps = 0;
  const prefixes = (key: string, depth: number, stack: Set<string>): PrefixResult => {
    const k = canon(key);
    const ms = byTarget.get(k);
    if (!ms || ms.length === 0) return { list: kinds.get(k) === "router" ? null : [{ segs: [], wrap: "" }], overflow: false, cyclic: false };
    if (depth > 6) return { list: null, overflow: false, cyclic: false };
    if (stack.has(k)) return { list: null, overflow: false, cyclic: true };
    const mk = `${depth}|${k}`;
    const hit = memo.get(mk);
    if (hit) return hit;
    if (++steps > MAX_MOUNT_STEPS) return { list: null, overflow: true, cyclic: true };
    stack.add(k);
    const out: Prefix[] = [];
    const seen = new Map<string, Prefix>();
    let overflow = false, cyclic = false;
    for (const m of ms) {
      const up = prefixes(m.ownerKey, depth + 1, stack);
      overflow ||= up.overflow; cyclic ||= up.cyclic;
      if (!up.list) continue;
      for (const u of up.list) {
        const segs = [...u.segs, ...m.prefix];
        const wrap = [u.wrap, usesBefore(m.ownerKey, m.file, m.pos), m.wrap ?? ""].filter(Boolean).join("\n").slice(0, 16_384);
        const id = segs.join("\0");
        const old = seen.get(id);
        // the same place reached twice behind different middleware: neither set is certain, so it only blocks a "none"
        if (old) { if (old.wrap !== wrap) old.wrap = "authMaybe()"; continue; }
        if (out.length >= LIMITS.maxRoutes) { overflow = true; break; }
        const one = { segs, wrap };
        seen.set(id, one);
        out.push(one);
      }
    }
    stack.delete(k);
    const r: PrefixResult = { list: out.length ? out : null, overflow, cyclic };
    if (!cyclic) memo.set(mk, r);
    return r;
  };
  // app-level .use(): a mounted router is not middleware; anything else may guard or limit every route
  const routeOwners = new Set([...pending.map((p) => canon(p.ownerKey)), ...mounts.map((m) => canon(m.ownerKey))]);
  for (const u of useTexts) {
    if (u.targetKey && routeOwners.has(canon(u.targetKey))) continue; // a mounted router, not middleware
    if (SESSION_GUARD.test(u.text) || /\b[\w$]*(auth|Auth|session|Session|guard|Guard|protect|Protect|jwt|Jwt|clerk|Clerk)[\w$]*\b/.test(u.text)) signals.globalGuard = true;
    if (RATE_ANYWHERE.test(u.text) && !u.scoped) signals.globalRateLimit = true;
  }
  const found: FoundRoute[] = [];
  for (const p of pending) {
    const pre = prefixes(p.ownerKey, 0, new Set());
    const { path, ...rest } = p.route;
    if (!pre.list) { uncovered.push({ file: rest.file, line: rest.line, reason: "mount_unresolved", method: rest.method }); continue; }
    // the first mount always counts; extra combinations only while the finder is under MAX_EXPANDED
    let cut = pre.overflow;
    const own = usesBefore(p.ownerKey, rest.file, p.pos);
    pre.list.forEach((u, i) => {
      if (i > 0 && found.length >= MAX_EXPANDED) { cut = true; return; }
      const wrap = [u.wrap, own].filter(Boolean).join("\n");
      found.push({ ...rest, ...(wrap ? { wrappers: `${rest.wrappers}\n${wrap}` } : {}), segments: [...u.segs, ...path] });
    });
    if (cut) uncovered.push({ file: rest.file, line: rest.line, reason: "mount_unresolved", method: rest.method });
  }
  return { found, uncovered, signals };
}
