/**
 * What a JavaScript / TypeScript helper or middleware of the repo really does about sign-in, read from its code and never
 * taken from its name alone. One hop, through the file's own imports.
 *
 *   • a helper the handler calls (`await readRequest(request)`): it either refuses by itself (throws a 401 for every
 *     stranger), or hands back an answer the handler has to look at, or only has to do with sign-in ("weak"). Whether the
 *     handler looks at it, in the right direction and before the work, is judged by flow.ts;
 *   • a middleware in front of a route or router: `trusted` keeps the pieces that turn a stranger away for certain. That is
 *     a bare name or a simple call of a known check, and when the repo holds its code, that code must hold too.
 *
 * Text only. Bounded: 12 helpers per handler, 32 KB per helper, every file and name read once.
 */
import type { RepoFile } from "./files.ts";
import { importsOf, matchClose, splitArgs } from "./source.ts";
import type { Source } from "./source.ts";
import { resolveSpec } from "./node.ts";
import { holds } from "./flow.ts";
import type { FlowOptions } from "./flow.ts";

const SAYS_401 = /\b401\b|\b[\w$]*[uU]nauthori[sz]ed[\w$]*\s*\(|\bUnauthori[sz]edError\b/;
const THROWS_401 = /\bthrow\b[^;\n]{0,200}(?:401|[uU]nauthori[sz]ed)|(?:^|[;{}\n)])\s*(?:unauthorized|redirect)\s*\(/;
const WHO = /\b[\w$]*(?:[cC]heckAuth|[vV]erify(?:Auth|Session|Token|User|Jwt|JWT)|[gG]et(?:Server)?Session|[gG]etAuth|[cC]urrentUser|[gG]etUser|[aA]uthenticate|[vV]alidate(?:Session|Token)|jwtVerify)[\w$]*\s*\(/;
const WHO_NAMES = /\b([\w$]*(?:[cC]heckAuth|[vV]erify(?:Auth|Session|Token|User|Jwt|JWT)|[gG]et(?:Server)?Session|[gG]etAuth|[cC]urrentUser|[gG]etUser|[aA]uthenticate|[vV]alidate(?:Session|Token)|jwtVerify)[\w$]*)\s*\(/g;
/** an option that turns the check off or makes it optional, in the call's own arguments. */
const OFF = /\b(?:skip|no|without|optional|allow|public|anon)[\w$]*\s*:\s*(?!false\b)|\b[\w$]*(?:[oO]ptional|[aA]nonymous|[pP]ublic)[\w$]*\s*:\s*(?!false\b)|\b(?:auth|requireAuth|authRequired|required|credentialsRequired)\s*:\s*false\b/;
/** a middleware that turns strangers away, by the name libraries and teams give it. Never cors, helmet, a body parser, or
 *  one that only reads who is calling (`clerkMiddleware`). */
const CHECK_NAME = /^(?:require(?:Auth|User|Session|Login|Admin|Role|ApiKey|Authentication)|is(?:Authenticated|Admin)|adminOnly|assertAdmin|ensure(?:Admin|Authenticated|Auth|LoggedIn)|checkA(?:dmin|uth)|hasRole|(?:verify|check|validate)ApiKey|apiKey(?:Auth|Guard)|authenticate|withAuth|protect|protectedRoute|verify(?:Token|JWT|Jwt)|auth(?:Middleware|Guard)|requiresAuth|verifySignature|validateSignature|verifyWebhook\w*)$/;
const MAX_CALLS = 12;
const MAX_BODY = 32 * 1024;

interface Def { code: string; masked: string; fn: boolean }
/** what a helper turns out to be. "blind": it never looks at the caller at all. "unclear": its code should be in the repo and cannot be
 *  read (too long, written twice, an import that leads nowhere). null: a package that package.json names. */
type Helper = "enforce" | "read" | "weak" | "none" | "blind" | "unclear" | null;
/** packages that are about sign-in or signatures. Only these are trusted for the name of a check; any other package with a
 *  `requireUser` is "not known". */
const SIGN_IN_PACKAGE = /auth|clerk|passport|jwt|jose|jsonwebtoken|iron-session|lucia|supabase|firebase|workos|supertokens|kinde|keycloak|openid|oidc|stytch|descope|logto|svix|webhook|stripe|^node:crypto$|^crypto$|csrf|session/i;
const ASKS_CALLER = /cookie|header|session|token|auth|\breq\b|request|\bctx\b|context|jwt|user|principal|caller/i;
/** middleware that comes first in `.use(x, check)` and is no path. */
const PLAIN_MIDDLEWARE = /^(?:cors|helmet|compression|morgan|logger|cookieParser|csrf|session|cookieSession|(?:express|bodyParser)\.(?:json|urlencoded|text|raw|static)|json|urlencoded|\w*(?:[rR]ate)?[lL]imit\w*|\w*[mM]iddleware|passport\.(?:initialize|session|authenticate))\s*\(/;

export class JsGuards {
  private readonly byPath: ReadonlyMap<string, RepoFile>;
  private readonly paths: Set<string>;
  private readonly cache: (f: RepoFile) => Source;
  private imports = new Map<string, Map<string, string>>();
  private defs = new Map<string, Map<string, number>>();
  private helpers = new Map<string, Helper>();
  private named: Set<string> | null = null;
  private gates = new Map<string, boolean | null>();
  constructor(byPath: ReadonlyMap<string, RepoFile>, paths: Set<string>, cache: (f: RepoFile) => Source) { this.byPath = byPath; this.paths = paths; this.cache = cache; }

  /** the file a name used in `file` is written in: the one it is imported from, else the file itself; null = a package. */
  private home(file: string, name: string): string | null {
    let m = this.imports.get(file);
    if (!m) {
      m = new Map();
      const f = this.byPath.get(file);
      if (f) for (const i of importsOf(this.cache(f))) for (const n of [...i.names, ...(i.def ? [i.def] : [])]) if (!m.has(n)) m.set(n, i.spec);
      this.imports.set(file, m);
    }
    const spec = m.get(name);
    return spec === undefined ? file : resolveSpec(file, spec, this.paths);
  }
  /** is `name` imported from a package that a package.json of the repo names (or from Node itself)? */
  private packaged(file: string, name: string): boolean {
    const spec = (this.home(file, name), this.imports.get(file)?.get(name));
    if (spec === undefined || /^[.~#/]|^@\//.test(spec)) return false;
    if (!SIGN_IN_PACKAGE.test(spec)) return false;
    if (/^(?:node:)?crypto$/.test(spec)) return true;
    if (!this.named) {
      this.named = new Set();
      for (const [p, f] of this.byPath) if (/(?:^|\/)package\.json$/.test(p) && f.text.length < 1_000_000) for (const x of f.text.matchAll(/"((?:@[\w.-]{1,100}\/)?[\w.-]{1,100})"\s*:\s*"(?!workspace:|file:|link:|portal:)/g)) this.named.add(x[1]!);
    }
    return this.named.has(spec.split("/").slice(0, spec[0] === "@" ? 2 : 1).join("/"));
  }
  /** where every function-like name of a file is written, read in one pass. */
  private def(file: string, name: string): Def | null {
    const f = this.byPath.get(file);
    if (!f) return null;
    const src = this.cache(f), s = src.masked;
    let all = this.defs.get(file);
    if (!all) {
      all = new Map();
      for (const d of s.matchAll(/\bfunction(?:[ \t]{0,40}\*)?[ \t]{0,40}([A-Za-z_$][\w$]*)[ \t]*[(<]|\b(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?::[^=;\n]{0,200})?=(?![=>])|\bexports\.([A-Za-z_$][\w$]*)[ \t]*=(?![=>])|(?:^|[\n;{},])[ \t]*(?:async[ \t]+|static[ \t]+){0,2}([A-Za-z_$][\w$]*)[ \t]*(?:\([^()\n]{0,200}\)[ \t]*(?::[^{};\n]{0,120})?\{|:[ \t]*(?:async\b|function\b|\([^()\n]{0,200}\)[ \t]*=>))/g)) {
        const n = d[1] ?? d[2] ?? d[3] ?? d[4]!;
        if (/^(?:if|for|while|switch|catch|return|function)$/.test(n)) continue;
        const at = d.index! + d[0].indexOf(n);
        all.set(n, all.has(n) ? -1 : at); // written twice: neither is taken
      }
      this.defs.set(file, all);
    }
    const at = all.get(name);
    if (at === undefined || at < 0) return null;
    let end = at, d = 0;
    for (const stop = Math.min(s.length, at + MAX_BODY); end < stop; end++) {
      const c = s[end]!;
      if (c === "(" || c === "[" || c === "{") d++;
      else if (c === ")" || c === "]") { if (d === 0) break; d--; }
      else if (c === "}") { if (d === 0) break; if (--d === 0 && !/^\s*(?:>|\||&|\{|=>)/.test(s.slice(end + 1, end + 40))) { end++; break; } }
      else if (d === 0 && (c === ";" || c === ",")) break;
    }
    if (end - at >= MAX_BODY) return null;
    const masked = s.slice(at, end);
    return { code: src.code.slice(at, end), masked, fn: /\bfunction\b|=>|\)\s*(?::[^{};]{0,200})?\{/.test(masked) };
  }

  private helper(file: string, name: string): Helper {
    const home = this.home(file, name);
    if (!home) return this.packaged(file, name) ? null : "unclear";
    const key = `${home}#${name}`;
    const hit = this.helpers.get(key);
    if (hit !== undefined) return hit;
    this.helpers.set(key, "unclear");
    const d = this.def(home, name);
    let out: Helper = "unclear";
    if (d?.fn) {
      const read = new Set([...d.masked.matchAll(WHO_NAMES)].slice(0, 40).map((x) => x[1]!));
      const who = WHO.test(d.masked.slice(name.length)), says = SAYS_401.test(d.masked);
      out = THROWS_401.test(d.masked) && !/\breturn\b[^;\n]{0,200}(?:\b401\b|[uU]nauthori[sz]ed)/.test(d.masked) && holds(d.code, d.masked, "js", "filter", { read }) ? "enforce"
        : who && says ? (/\breturn\b/.test(d.masked) && !THROWS_401.test(d.masked) ? "read" : "weak") : who || says ? "weak" : ASKS_CALLER.test(d.masked.slice(name.length)) ? "none" : "blind";
    }
    this.helpers.set(key, out);
    return out;
  }

  /** the helpers of the repo a handler calls, for flow.ts. `weak` = one of them has to do with sign-in. */
  flowOf(route: { file: string; masked: string }): { flow: FlowOptions; weak: boolean; found: boolean } {
    const m = route.masked.slice(0, 64 * 1024);
    const enforce = new Set<string>(), read = new Set<string>(), distrust = new Set<string>(), seen = new Set<string>();
    let weak = false;
    for (const c of m.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(/g)) {
      const name = c[1]!;
      if (/^(?:if|for|while|switch|catch|function|return|async|await)$/.test(name)) continue;
      const check = CHECK_NAME.test(name);
      if (!check && !/\bawait\s+$/.test(m.slice(Math.max(0, c.index! - 12), c.index!))) continue;
      const open = c.index! + c[0].length - 1, close = OFF.test(m.slice(open, open + 600)) ? matchClose(m, open) : -1;
      if (close > 0 && OFF.test(m.slice(open + 1, close - 1))) { distrust.add(name); weak = true; continue; }
      if (seen.has(name)) continue;
      seen.add(name);
      // past the limit nothing more is read: a check-named helper there is not trusted for its name
      if (seen.size > MAX_CALLS) { if (check && !this.packaged(route.file, name)) { distrust.add(name); weak = true; } continue; }
      const h = this.helper(route.file, name);
      if (h === null) continue;
      if (h === "unclear") { if (check) { distrust.add(name); weak = true; } continue; }
      if (h === "blind") { if (check || WHO.test(name + "(")) { distrust.add(name); weak = true; } continue; }
      if (h === "enforce") enforce.add(name);
      else if (h === "read") { read.add(name); weak = true; }
      else { if (h === "weak") weak = true; if (check) distrust.add(name); }
    }
    for (const n of distrust) { enforce.delete(n); read.delete(n); }
    return { flow: { enforce, read, distrust }, weak, found: enforce.size + read.size > 0 };
  }

  /** does the middleware `name` of the repo let only known callers on? null = its code is not in the repo. */
  private gate(file: string, name: string, member: string | null, depth: number): boolean | null {
    const home = this.home(file, name);
    if (!home) return this.packaged(file, name) ? null : false;
    if (home === file && !this.byPath.has(file)) return null;
    const want = member ?? name, key = `${home}#${want}`;
    const hit = this.gates.get(key);
    if (hit !== undefined) return hit;
    this.gates.set(key, false);
    const d = this.def(home, want);
    let out: boolean | null = false;
    if (!d) out = home === file ? null : false;
    else if (d.fn) out = holds(d.code, d.masked, "js", "gate");
    else { const eq = d.masked.indexOf("="); out = eq > 0 && depth < 3 && this.piece(home, d.code.slice(eq + 1), d.masked.slice(eq + 1), depth + 1); }
    this.gates.set(key, out);
    return out;
  }
  private piece(file: string, code: string, masked: string, depth = 0): boolean {
    const lead = /^\s*/.exec(masked)![0].length;
    const m = masked.trim(), c = code.slice(lead, lead + m.length);
    const r = /^((?:[A-Za-z_$][\w$]*\.)*)([A-Za-z_$][\w$]*)\s*(\(|$)/.exec(m);
    if (!r || !CHECK_NAME.test(r[2]!)) return false;
    if (r[3] === "(") {
      const close = matchClose(m, r[0].length - 1);
      if (close < 0 || m.slice(close).trim() !== "") return false; // `.unless(...)`, `|| pass`, `? a : b`
      const args = m.slice(r[0].length, close - 1);
      if (/=>|\bfunction\b/.test(args) || OFF.test(args) || /anonymous|optional/i.test(c)) return false;
    }
    if (r[1] === "passport.") return r[2] === "authenticate" && r[3] === "(" && !/=>|\bfunction\b/.test(m);
    const parts = r[1]!.split(".").filter(Boolean);
    const known = this.gate(file, parts[0] ?? r[2]!, parts.length ? r[2]! : null, depth);
    return known !== false;
  }
  /** a handler with a name, of this repo, that answers by itself and never goes on: what stands behind it never runs. */
  answers(file: string, masked: string): boolean {
    const r = /^\s*(?:([A-Za-z_$][\w$]*)\.)?([A-Za-z_$][\w$]*)\s*$/.exec(masked);
    if (!r) return false;
    const home = this.home(file, r[1] ?? r[2]!), d = home ? this.def(home, r[2]!) : null;
    return !!d?.fn && !/\bnext\b/.test(d.masked);
  }
  /** is the first argument of `.use(x, check)` a middleware for certain, and no path (`PREFIX`, `/^.api/`, `[A, B]`)? */
  isMiddleware(file: string, code: string, masked: string): boolean {
    return /=>|\bfunction\b/.test(masked) || PLAIN_MIDDLEWARE.test(masked.trim()) || this.trusted(file, code, masked) !== "";
  }
  /** the pieces of a middleware argument that are a check for certain, as text; "" when none is. */
  trusted(file: string, code: string, masked: string, depth = 0): string {
    const m = masked.trim(), at = masked.indexOf(m);
    if (!m || masked.length > 16_384 || depth > 3) return "";
    if (m[0] === "[") {
      const args = splitArgs(masked, at);
      return args && matchClose(masked, at) === at + m.length ? args.slice(0, 32).map((a) => this.trusted(file, code.slice(a.start, a.end), masked.slice(a.start, a.end), depth + 1)).filter(Boolean).join("\n") : "";
    }
    if (m[0] === "{") { // Fastify: `{ preHandler: [app.authenticate] }`
      const h = /\b(?:preHandler|onRequest|preValidation)\s*:\s*/.exec(masked);
      if (!h) return "";
      const s = h.index + h[0].length;
      let e = s, d = 0;
      for (; e < masked.length; e++) { const c = masked[e]!; if (c === "(" || c === "[" || c === "{") d++; else if (c === ")" || c === "]" || c === "}") { if (d === 0) break; d--; } else if (c === "," && d === 0) break; }
      return this.trusted(file, code.slice(s, e), masked.slice(s, e), depth + 1);
    }
    return this.piece(file, code, masked) ? code.trim() : "";
  }
}
