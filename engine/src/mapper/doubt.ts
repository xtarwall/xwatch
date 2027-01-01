/**
 * "Is somebody there?" proves nothing in an app that puts somebody there itself. This file looks through a whole repo for
 * code that fills the place a later check looks at (`g.user`, `session[:user_id]`, `current_user`, a context value) with
 * what the caller wrote or with a guest. The names found are handed to flow.ts, which then no longer takes them for the
 * caller: the routes read "not known". JavaScript has its own reader (jsguard.ts), which follows the statements.
 *
 * Text only. Bounded: files up to 512 KB, 400 places per language, every pattern limited to one line or 2 KB. Past a limit every name
 * is doubted (limits.ts), never none.
 */
import type { RepoFile } from "./files.ts";
import { sentName } from "./flow.ts";
import { personKey } from "./known.ts";
import { EVERYBODY, NO_APP_CODE } from "./limits.ts";

const MAX_FILE = 512 * 1024, MAX_PLACES = 400;
const KEY = "(?:\\w*(?:user|account|member|auth|admin|login|logged_in|identity|principal)\\w*|uid)";
/** a value written out in the code: a guest. */
const LITERAL = /^\s*(?:["'`:\d{[]|True\b|true\b|dict\s*\(|\w*(?:[Gg]uest|[Aa]nonymous|[Dd]efault|[Dd]emo)\w*)/;
const NOTHING = /^\s*(?:None|nil|null|false|False|""|''|0|undefined)\s*$/;
const ASKED = /\bparams\b|\brequest\.(?:args|form|json|values|GET|POST|data|query_params|params|get_json)\b|\$_(?:GET|POST|REQUEST|COOKIE)\b|->(?:input|query|post|get|cookie)\s*\(|\.(?:FormValue|PostFormValue|PathValue)\s*\(|\.URL\.Query\s*\(|\b[cC](?:tx)?\.(?:Query|Param|FormValue|QueryParam|DefaultQuery|PostForm)\s*\(/;
const byCaller = (x: string): boolean => ASKED.test(x) || /^(?:person|other)$/.test(sentName(x) ?? "");

/** a token that was unpacked and never verified: what stands in it is the caller's own word. */
const UNVERIFIED = /\bJWT\.decode\s*\([^\n]{0,200},\s*false\b|\bJWT\.decode\s*\([^\n,]{0,200},\s*nil\b|["']verify_signature["']\s*:\s*False|\bunverified_|_unverified\b|\bloads_unsafe\b|(?:base64|b64)[^\n]{0,200}(?:split|explode)\s*\(?\s*["'][.]["']/i;
/** Go: `token, _ := jwt.Parse(...)` above, and nobody asks for `token.Valid`. */
const dropped = (name: string, above: string): boolean => new RegExp(`(?<![\\w.])${name}\\s*,\\s*_\\s*:?=\\s*[^\\n]{0,200}(?:\\bjwt\\w*\\.|(?:[pP]arse|[vV]erif|[vV]alidat)\\w*\\()`).test(above) && !new RegExp(`(?<![\\w.])${name}\\.Valid\\b`).test(above);
/** is this value the caller's own word or a guest? Names set in the lines above are followed, three deep. */
function empty(value: string, above: string, depth = 0): boolean {
  const v = value.trim();
  if (!v || NOTHING.test(v)) return false;
  if (LITERAL.test(v) || byCaller(v) || UNVERIFIED.test(v)) return true;
  if (/(?:\|\||\?\?|\bor\b|\?:|\belse\b)\s*(?!(?:None|nil|null|false|raise|abort|throw|halt|redirect)\b)[\w"'`:{[]/.test(v) && /guest|anonym|default|demo|\.new\b|["'`{]|\w\(\s*\)/i.test(v.replace(/^[\s\S]*?(?:\|\||\?\?|\bor\b|\?:|\belse\b)/, ""))) return true;
  const names = [...v.matchAll(/(?<![.\w"'>])(\$?[a-z_]\w*)(?![\w(])/g)];
  if (v.length >= 300 || names.length > 12) return true; // longer than is read
  // `def log_in(id)`, `session[:user_id] = id`: whoever calls it says who it is
  if (/^\$?\w+$/.test(v) && new RegExp(`^[^(\\n]{0,120}\\([^()]*(?<![\\w$])${v.replace("$", "\\$")}(?![\\w$])`).test(above.trimStart())) return true;
  for (const n of names) {
    const name = n[1]!.replace("$", "\\$");
    const last = [...above.matchAll(new RegExp(`(?:^|[\\n;{])[ \\t]*${name}(?:\\s*,\\s*\\w+)?\\s*:?=(?!=)\\s*([^\\n]{1,300})`, "g"))].pop();
    if (dropped(name, above)) return true;
    if (last && depth > 2) return true;
    if (last && empty(last[1]!, above.slice(0, last.index!), depth + 1)) return true;
  }
  return false;
}
/** the function a place stands in, from its head to the place. */
const since = (t: string, at: number, head: RegExp): string => { const from = Math.max(0, at - 2_000), x = t.slice(from, at); let cut = 0; for (const m of x.matchAll(head)) cut = m.index!; return x.slice(cut); };

const PY_HEAD = /(?:^|\n)[ \t]*(?:async[ \t]+)?def[ \t]/g, RB_HEAD = /(?:^|\n)[ \t]*def[ \t]/g, GO_HEAD = /\bfunc\b(?!\s*\(\s*\w+\s+\*?(?:\w+\.)?Token\b)/g, PHP_HEAD = /\bfunction\b/g;
const PLACES: Record<string, { head: RegExp; re: RegExp }[]> = {
  python: [
    { head: PY_HEAD, re: new RegExp(`\\b(g|request|request\\.state|self\\.request|flask\\.g)\\.(user|current_user|auth|account|role|is_admin|user_id)[ \\t]*=(?!=)[ \\t]*([^\\n]{1,300})`, "g") },
    { head: PY_HEAD, re: new RegExp(`\\b(session)[ \\t]*\\[[ \\t]*["']${KEY}["'][ \\t]*\\][ \\t]*=(?!=)[ \\t]*([^\\n]{1,300})`, "g") },
  ],
  ruby: [
    // `User.current = User.find(params[:id])`; `User.current = user` in a method hands on what its caller has found
    { head: RB_HEAD, re: /\b[A-Z]\w*\.(current|user)[ \t]*=(?!=)[ \t]*([^\n]{1,300})/g },
    { head: RB_HEAD, re: new RegExp(`\\b(session)[ \\t]*\\[[ \\t]*:?["']?${KEY}["']?[ \\t]*\\][ \\t]*(?:\\|\\|)?=(?!=)[ \\t]*([^\\n]{1,300})`, "g") },
  ],
  php: [
    // Laravel: whoever the caller says he is becomes the signed-in person
    { head: PHP_HEAD, re: /\b(?:Auth::|auth\s*\([^()]*\)\s*->\s*(?:guard\([^()]*\)\s*->\s*)?)(loginUsingId|onceUsingId|login|setUser)\s*\(\s*([^\n;]{1,300})/g },
    { head: PHP_HEAD, re: new RegExp(`(\\$_SESSION)[ \\t]*\\[[ \\t]*["']${KEY}["'][ \\t]*\\][ \\t]*(?:\\?\\?)?=(?!=)[ \\t]*([^\\n;]{1,300})`, "g") },
  ],
  go: [
    { head: GO_HEAD, re: /\b(WithValue)\s*\(\s*[^,\n]{1,80},\s*[^,\n]{0,60}(?:[uU]ser|[aA]uth|[aA]ccount|[sS]ession|[cC]laims|[rR]ole|[pP]rincipal|[iI]dentity)[^,\n]{0,40},\s*([^\n]{1,300})/g },
    { head: GO_HEAD, re: /\b\w{1,8}\.(Set|Locals)\s*\(\s*"?\w*(?:[uU]ser|[aA]uth|[aA]ccount|[sS]ession|[cC]laims|[rR]ole|[pP]rincipal|[iI]dentity)\w*"?\s*,\s*([^\n]{1,300})/g },
  ],
};
const MEANS: Record<string, string[]> = { WithValue: ["Value"], Set: ["Get", "MustGet", "GetString", "GetInt", "GetUint", "Value"], Locals: ["Locals"] };

export function filledByCaller(files: readonly RepoFile[], lang: "python" | "ruby" | "php" | "go"): ReadonlySet<string> {
  const ext = { python: ".py", ruby: ".rb", php: ".php", go: ".go" }[lang], out = new Set<string>();
  const mine = files.filter((f) => f.path.endsWith(ext) && !NO_APP_CODE.test(f.path));
  if (mine.some((f) => f.text.length > MAX_FILE)) return new Set([EVERYBODY]);
  let n = 0;
  for (const f of mine) {
    const t = lang === "python" || lang === "ruby" ? f.text.replace(/(^|\n)[ \t]*#[^\n]*/g, "$1") : f.text.replace(/(^|\n)[ \t]*\/\/[^\n]*/g, "$1");
    for (const { head, re } of PLACES[lang]!) for (const m of t.matchAll(re)) {
      if (++n > MAX_PLACES) return new Set([EVERYBODY]);
      const above = since(t, m.index!, head), value = m[m.length - 1]!.replace(/[;)]+\s*$/, "");
      // `session[:oauth_state] = params[:state]`: no place flow.ts takes for the person (known.ts)
      const key = /^(?:session|\$_SESSION)$/.test(m[1]!) ? /\[\s*:?["']?(\w+)/.exec(m[0])?.[1] : undefined;
      if (key && !personKey(key)) continue;
      // where people sign in, the name they typed goes into the session after their password was compared
      if (/^(?:session|\$_SESSION|login\w*)$/.test(m[1]!) && !LITERAL.test(value) && /passw|compare|verif|check|valid|authenticate/i.test(above)) continue;
      if (lang === "ruby" && m[1] !== "session" && (/^(?:@|self\.)?\w+$/.test(value.trim()) && !LITERAL.test(value) || /^[A-Z]\w*\.anonymous$/.test(value.trim()))) { if (/^\w+$/.test(value.trim()) && new RegExp(`\\b${value.trim()}[ \\t]*=(?!=)[^\\n]*(?:\\bparams\\b|\\brequest\\b|\\bcookies\\[|\\b[A-Z]\\w*\\.(?:first|new)\\b)`).test(above)) out.add(m[1]!); continue; }
      if (!empty(value, above)) continue;
      const place = lang === "python" && m[2] && m.length > 3 ? m[2] : m[1]!;
      // the framework's own sign-in checks look at these places, whatever they are called
      if (lang === "php" && place !== "$_SESSION" || lang === "python" && place === "user" && !/^(?:flask\.)?g$/.test(m[1]!)) return new Set([EVERYBODY]);
      for (const x of MEANS[place] ?? [place]) out.add(x);
    }
  }
  // Flask: the function a sign-in package asks for the person
  if (lang === "python") for (const f of mine) for (const m of f.text.matchAll(/(?:^|\n)([ \t]*)@\w+\.(?:verify_password|verify_token|request_loader|get_password|user_loader)\b[^\n]*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async[ \t]+)?def[ \t]([^\n]*)((?:\n[ \t]+[^\n]*|\n[ \t]*(?=\n)){1,80})/g)) {
    const body = m[3]!;
    if (!/user_loader\b/.test(m[0]) && byCaller(body) || /^[ \t]*return[ \t]+(?:True|["'{]|\w*(?:[Gg]uest|[Dd]efault)\w*)/m.test(body) && !/check|verif|compar|==|hash|decode|loads|\bin\b/.test(body)) return new Set([EVERYBODY]);
  }
  if (lang === "ruby") { currentUser(mine, out); logged(mine, out); }
  return out;
}

/** `User.current.logged?`: believed when the app's guest class answers false and nobody else asks the caller. */
function logged(files: readonly RepoFile[], out: Set<string>): void {
  let guest = false, seen = 0;
  for (const f of files) for (const m of f.text.matchAll(/(?:^|\n)[ \t]*def[ \t]+logged\?[ \t]*(?:;[ \t]*|\n[ \t]*)([^\n;]{0,80}?)[ \t]*(?:;[ \t]*|[ \t]|\n[ \t]*)end\b/g)) {
    seen++;
    if (m[1] === "false" && /\bclass[ \t]+\w*(?:Anonymous|Guest)\w*/.test(f.text)) guest = true;
    else if (m[1] !== "true") { out.add("logged?"); return; }
  }
  if (!guest || seen !== files.reduce((n, f) => n + (f.text.match(/\bdef[ \t]+logged\?/g)?.length ?? 0), 0)) out.add("logged?");
}
/** `current_user` and its friends, where the app writes them itself: believed when they look at a session, a signed cookie
 *  or a token, and doubted when they end in a guest or ask the caller. */
function currentUser(files: readonly RepoFile[], out: Set<string>): void {
  const bodies: [string, string][] = [];
  for (const f of files) {
    if (!/\bdef[ \t]+(?:current_|logged_in|signed_in|user_signed_in|authenticated)/.test(f.text)) continue;
    for (const m of f.text.matchAll(/(?:^|\n)([ \t]*)def[ \t]+(current_[a-z]\w{0,30}|logged_in\?|signed_in\?|user_signed_in\?|authenticated\?)(?![\w=])([^\n]{0,300})/g)) {
      if (bodies.length >= 200) { out.add(EVERYBODY); return; }
      const from = m.index! + m[0].length, end = f.text.indexOf(`\n${m[1]}end`, from);
      if (end < 0 || end - from > 2_000) { out.add(EVERYBODY); return; }
      bodies.push([m[2]!, (m[3]! + "\n" + f.text.slice(from, end)).replace(/\n[ \t]*#[^\n]*/g, "")]);
    }
  }
  const SEEN = /\bsession\b|\bcookies\.(?:signed|encrypted)\b|\bCurrent\.|\bwarden\b|\bsuper\b|token|jwt|credential|authenticat/i;
  for (const [name, b] of bodies) {
    const guest = /(?:\|\|(?!=)|\bor\b|:)\s*(?:::)?[A-Z]\w*(?:::\w+)*\.(?:new|guest|anonymous|first|create|build)\b|\|\|(?!=)\s*(?:["':{]|\w*(?:guest|anonymous)\w*)/i.test(b) || /\.(?:first|new)\b(?!\s*\()\s*$/.test(b.trim());
    const asked = /\bparams\b(?!\s*\[\s*:?["']?\w*(?:token|key|jwt))/.test(b) || /^(?:person|other)$/.test(sentName(b) ?? "");
    if (guest || asked || UNVERIFIED.test(b) || (/^(?:true|1)?$/.test(b.trim().split("\n").pop()!.trim()))) out.add(name);
    else if (!SEEN.test(b) && !bodies.some(([n]) => n !== name && b.includes(n)) && !/^[\s(]*@?\w+\s*$/.test(b.trim())) out.add(name);
  }
  // `logged_in?` that asks a doubted `current_user` says no more than that
  for (let hop = 0; hop < 3; hop++) for (const [name, b] of bodies) if (!out.has(name) && [...out].some((x) => b.includes(x) && x !== "session")) out.add(name);
}
