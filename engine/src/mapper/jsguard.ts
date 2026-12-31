/**
 * Sign-in a JavaScript / TypeScript handler gets from a helper of the repo: `const { auth, error } = await
 * parseRequest(request); if (error) return error();`. One hop through the handler file's own imports, by what the helper
 * does, never by its name alone:
 *
 *   • "session": the helper checks who is calling and answers 401 (or throws it), and the handler stops on that answer;
 *   • "maybe":   the helper has to do with sign-in, but its answer is not used, or the call switches the check off
 *                (`{ skipAuth: true }`): it blocks a "none" and never gives a guard;
 *   • null:      nothing of the kind.
 *
 * Reads text only; bounded (12 calls per handler, 32 KB per helper).
 */
import type { RepoFile } from "./files.ts";
import { importsOf, matchClose } from "./source.ts";
import type { Source } from "./source.ts";
import { resolveSpec } from "./node.ts";

const SAYS_401 = /\b401\b|\b[\w$]*[uU]nauthori[sz]ed[\w$]*\s*\(|\bUnauthori[sz]edError\b/;
const WHO = /\b[\w$]*(?:[cC]heckAuth|[vV]erify(?:Auth|Session|Token|User|Jwt|JWT)|[gG]et(?:Server)?Session|[gG]etAuth|[cC]urrentUser|[gG]etUser|[aA]uthenticate|[vV]alidate(?:Session|Token)|jwtVerify)[\w$]*\s*\(/;
/** an option that turns the check off or makes it optional, in the call's own arguments. */
const OFF = /\b(?:skip|no|without|optional|allow|public|anon)[\w$]*\s*:\s*(?!false\b)|\b[\w$]*(?:[oO]ptional|[aA]nonymous|[pP]ublic)[\w$]*\s*:\s*(?!false\b)|\b(?:auth|requireAuth|authRequired|required)\s*:\s*false\b/;
const MAX_CALLS = 12;
const MAX_BODY = 32 * 1024;

export function helperGuard(route: { file: string; masked: string }, byPath: ReadonlyMap<string, RepoFile>, paths: Set<string>, cache: (f: RepoFile) => Source): "session" | "maybe" | null {
  const f = byPath.get(route.file);
  if (!f) return null;
  const m = route.masked;
  let imports: ReturnType<typeof importsOf> | null = null;
  let out: "maybe" | null = null, n = 0;
  for (const c of m.matchAll(/(?:\b(?:const|let|var)\s+(\{[^{}]{0,400}\}|[A-Za-z_$][\w$]*)\s*=\s*|(?:^|[;{}\n])\s*)await\s+([A-Za-z_$][\w$]*)\s*\(/g)) {
    if (++n > MAX_CALLS) break;
    const open = c.index! + c[0].length - 1, close = matchClose(m, open);
    if (close < 0) continue;
    const args = m.slice(open + 1, close - 1);
    if (!/^\s*(?:req|request|r|c|ctx|context|event)\b/.test(args)) continue;
    imports ??= importsOf(cache(f));
    const im = imports.find((i) => i.names.includes(c[2]) || i.def === c[2]);
    const file = im ? resolveSpec(route.file, im.spec, paths) : route.file;
    const g = file ? byPath.get(file) : undefined;
    if (!g) continue;
    const src = cache(g);
    const name = c[2].replace(/\$/g, "\\$");
    const d = new RegExp(`\\bfunction\\s+${name}\\s*[(<]|\\b(?:const|let)\\s+${name}\\s*(?::[^=;\\n]{0,200})?=\\s*async\\b`).exec(src.masked);
    if (!d) continue;
    const po = src.masked.indexOf("(", d.index), pc = po < 0 ? -1 : matchClose(src.masked, po);
    // the body's "{" stands after the parameters and any return type (`: Promise<{ auth: A }>` is jumped)
    let b = pc;
    for (let ang = 0; b > 0 && b < src.masked.length && b < pc + 1000; b++) { const ch = src.masked[b]; if (ch === "<") ang++; else if (ch === ">" && src.masked[b - 1] !== "=") ang--; else if (ch === "{" && ang <= 0) break; }
    const end = b > 0 && src.masked[b] === "{" ? matchClose(src.masked, b) : -1;
    if (end < 0 || end - b > MAX_BODY) continue;
    const body = src.masked.slice(b, end);
    if (!WHO.test(body)) continue;
    out = "maybe";
    if (OFF.test(args) || !SAYS_401.test(body)) continue;
    if (new RegExp(`\\bthrow\\b[^;\\n]{0,200}(?:401|[uU]nauthori[sz]ed)`).test(body)) return "session";
    const vars = !c[1] ? [] : c[1].startsWith("{") ? c[1].slice(1, -1).split(",").map((x) => x.split("=")[0].split(":").pop()!.trim()).filter((x) => /^[A-Za-z_$][\w$]*$/.test(x)) : [c[1]];
    const after = m.slice(close);
    if (vars.some((v) => new RegExp(`^[\\s;)]*(?:(?:const|let)[^;\\n]*;\\s*)?if\\s*\\(\\s*!?\\s*${v.replace(/\$/g, "\\$")}(?:\\s*(?:instanceof\\s+Response|[!=]==?\\s*null))?\\s*\\)\\s*\\{?\\s*(?:return|throw)\\b`).test(after))) return "session";
  }
  return out;
}
