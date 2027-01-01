/**
 * Does a JavaScript / TypeScript handler really ask whose record it is? "yes" needs proof in the text: the record is looked
 * up by the signed-in person as well (`where: { id, userId: session.user.id }`), or its owner is compared with him and
 * everybody else is turned away. And it has to be the record the work is done on: every other database call that takes
 * something from the request must take the same thing, after that check. A word such as `userId` alone proves nothing.
 *
 * Text only, one pass over the handler per step. Bounded: 64 KB, 400 statements.
 */
const KEY = "(?:user_id|owner_id|userId|ownerId|createdBy|createdById|created_by|authorId|author_id|accountId|account_id|tenantId|tenant_id|orgId|org_id|workspaceId|workspace_id)";
const OWNER = new RegExp(`\\b${KEY}\\b`);
const DB = /\.(?:find\w*|get|delete\w*|update\w*|destroy|upsert|remove|query|execute|select|first|count|aggregate)\s*\(|\.from\s*\(|\bsql\s*`/;
const CHANGES = /\.(?:delete\w*|update\w*|destroy|upsert|remove|insert\w*|create\w*|findOneAnd\w+|findByIdAnd\w+|save)\s*\(|\b(?:delete\s+from|update\s+\S+\s+set|insert\s+into)\b/i;
/** the signed-in person, as the usual frameworks hand him over. */
const PERSON = "(?:(?:req|request|ctx|context|c|event|res)\\??\\.(?:state\\??\\.|locals\\??\\.)?(?:user|auth|session)|(?:c|ctx|context)\\.(?:get|var)\\s*[(.]\\s*[\"'`]?(?:user|session|auth|userId)[\"'`]?\\)?)(?:\\??\\.\\w+)*";
const WHO_CALL = /\b(?:auth|getAuth|getUser|getSession|getServerSession|currentUser|getCurrentUser|getIronSession|validateRequest|verifyToken|requireUser|requireAuth|requireSession|jwt\.verify|jwtVerify)\s*(?:<[^<>()]{0,80}>)?\s*\(/;
const INPUT = /\b(?:params|body|query|searchParams|param|formData)\b\)?\s*(?:\??\.\s*(?:get\s*\(\s*["'`]([\w-]+)|(\w+))|\(\s*["'`]([\w-]+)|\[\s*["'`]([\w-]+))/g;
const LEAVES = /^\s*\)?\s*\{?\s*(?:return\b|throw\b|(?:res|reply)\b[^;\n]{0,80}\b40[134]\b|redirect\s*\(|notFound\s*\(|forbidden\s*\()/;

/** turned round, or one of several: the owner is then no condition that always holds. */
const LOOSE = /\bOR\b|\bNOT\b|\bor\s*\(|\bnot\b|\$n(?:e|or|in)\b|\$or\b|\bne\s*\(|<>|!=|\|\||\?\?|\?\s*[^.]/;
/** the text from a bracket to its end. */
function inside(m: string, c: string, open: number): string { let d = 0, k = open; for (; k < m.length; k++) { const x = m[k]!; if (x === "(" || x === "[" || x === "{") d++; else if ((x === ")" || x === "]" || x === "}") && --d === 0) break; } return c.slice(open, k + 1); }
/** the conditions of a lookup or a write: what decides WHICH records it touches. What is written or read there
 *  (`data:`, `select:`, `$set`, `.set(...)`) decides nothing. `c` has the person blanked to `#`. */
function conditions(m: string, c: string): string[] {
  const out: string[] = [];
  for (const x of m.matchAll(/\bwhere\s*:\s*\{/g)) out.push(inside(m, c, x.index! + x[0].length - 1));
  for (const x of m.matchAll(/\.(?:where|andWhere|match)\s*\(/g)) out.push(inside(m, c, x.index! + x[0].length - 1));
  for (const x of m.matchAll(/\.eq\s*\(/g)) out.push("eq" + inside(m, c, x.index! + x[0].length - 1));
  // mongoose and the MongoDB driver: the first argument is the condition
  for (const x of m.matchAll(/\.(?:find|findOne|findOneAnd\w+|deleteOne|deleteMany|updateOne|updateMany|exists|countDocuments)\s*\(\s*\{/g)) { const t = inside(m, c, x.index! + x[0].length - 1); if (!/\b(?:where|data|select|include)\s*:/.test(t)) out.push(t); }
  return out;
}
/** SQL: `where ... user_id = ${person}`, or a placeholder whose value in the list is the person. */
function sqlAsks(m: string, c: string): boolean {
  const q = /\bwhere\b([\s\S]*)/i.exec(c);
  if (!q || /\bor\b|<>|!=|\bnot\b/i.test(q[1]!.split(/["'`]/)[0]!)) return false;
  const sql = new RegExp(`\\b${KEY}["]?\\s*=\\s*(?:\\$\\{\\s*#+\\s*\\}|\\$(\\d{1,2})|(\\?))`).exec(q[1]!);
  if (!sql) return false;
  if (!sql[1] && !sql[2]) return true;
  const list = /,\s*\[/.exec(m.slice(m.search(/\.(?:query|execute)\s*\(/) + 1)), at = list ? m.search(/\.(?:query|execute)\s*\(/) + 1 + list.index + list[0].length : -1;
  if (at < 0) return false;
  const values = inside(m, c, at - 1).slice(1, -1).split(","), before = c.slice(0, q.index + q[0].length - q[1]!.length + sql.index + sql[0].length);
  return /^\s*#+\s*$/.test(values[sql[1] ? Number(sql[1]) - 1 : (before.match(/\?/g) ?? []).length - 1] ?? "");
}

/** the statements of a handler: split at `;`, at blocks and at line ends outside brackets. */
function statements(m: string): { start: number; end: number }[] | null {
  const out: { start: number; end: number }[] = [], open: string[] = [];
  let from = 0;
  const cut = (to: number, next: number) => { if (m.slice(from, to).trim()) out.push({ start: from, end: to }); from = next; };
  for (let i = 0; i < m.length; i++) {
    if (out.length > 400) return null;
    const c = m[i]!, top = open[open.length - 1];
    if (c === "(" || c === "[") open.push(c);
    else if (c === ")" || c === "]") open.pop();
    else if (c === "{") { const block = /(?:\)|=>|\b(?:else|try|finally|do))\s*$/.test(m.slice(Math.max(0, i - 40), i)) || /\)\s*:\s*[^(){};]{1,80}$/.test(m.slice(Math.max(0, i - 100), i)); open.push(block ? "{" : "o"); if (block) cut(i, i + 1); }
    else if (c === "}") { if (open.pop() === "{") cut(i, i + 1); }
    else if (c === ";" && (top === undefined || top === "{")) cut(i, i + 1);
    else if (c === "\n" && (top === undefined || top === "{") && !/^\s*[.?:+&|]/.test(m.slice(i + 1, i + 40)) && !/[=+&|?:,(]\s*$/.test(m.slice(Math.max(0, i - 20), i))) cut(i, i + 1);
  }
  cut(m.length, m.length);
  return out;
}

export function provesOwner(code: string, masked: string): boolean {
  if (!OWNER.test(code) || code.length > 64 * 1024 || code.length !== masked.length) return false;
  const st = statements(masked);
  if (!st) return false;
  const me = new Set<string>(), from = new Map<string, string>(); // names that hold the person; names read from the request, by the key they were read with
  const isMe = () => new RegExp(`(?<![\\w$.])(?:${PERSON}${me.size ? `|(?:${[...me].map((x) => x.replace(/\$/g, "\\$")).join("|")})(?:\\??\\.\\w+)*` : ""})(?![\\w$(])`, "g");
  const inputs = (c: string, mk: string): Set<string> => {
    const out = new Set<string>();
    for (const x of c.matchAll(INPUT)) out.add(x[1] ?? x[2] ?? x[3] ?? x[4]!);
    for (const x of mk.matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*(?!\s*:)/g)) { const k = from.get(x[0]); if (k) out.add(k); }
    return out;
  };
  const madeBy = new Map<string, { in: Set<string>; at: number }>();
  // the first statement after which the owner of what this key names is known: a delete or an update before it is too late
  const since = new Map<string, number>();
  const ok = { add(x: string) { if (!since.has(x)) since.set(x, now); }, has: (x: string) => since.has(x) };
  let now = 0;
  const work: { in: Set<string>; at: number; own: boolean; writes: boolean }[] = [];
  const pending = new Map<string, Set<string>>(); // a record looked up by its owner as well: it counts once somebody looks whether it was found
  let asked = false;
  for (const [n, s] of st.entries()) {
    now = n;
    const c = code.slice(s.start, s.end), m = masked.slice(s.start, s.end), ME = isMe();
    const a = /^\s*(?:const|let|var)\s+(\{[^=]*\}|[A-Za-z_$][\w$]*)\s*(?::[^=]{1,120})?=(?!=)\s*([\s\S]*)$/.exec(m), rhs = a ? c.slice(c.length - a[2]!.length) : "";
    const db = DB.test(m), mine = inputs(a ? rhs : c, a ? a[2]! : m);
    // the same statement asks for the owner: `userId: session.user.id`, `eq(notes.userId, userId)`, `{ id, userId }`
    // (`session?.user?.id` may be nothing, and a filter with nothing in it filters nothing)
    const bare = c.replace(ME, (x) => (/\?\./.test(x) ? x : "#".repeat(x.length)));
    const scoped = db && (conditions(m, bare).some((x, k) => !LOOSE.test(x) && (new RegExp(`\\b${KEY}["'\`]?\\s*:\\s*#+\\s*(?=[,}\\n])|^eq\\(\\s*["'\`]${KEY}["'\`]\\s*,\\s*#+\\s*\\)|\\beq\\(\\s*[\\w.]*\\.${KEY}\\s*,\\s*#+\\s*\\)`).test(x)
      || [...conditions(m, c)[k]!.matchAll(new RegExp(`[{,]\\s*(${KEY})\\s*(?=[,}])`, "g"))].some((y) => me.has(y[1]!)))) || sqlAsks(m, bare));
    if (scoped) {
      asked = true;
      if (a && /^[A-Za-z_$]/.test(a[1]!) && !/OrThrow\s*\(/.test(m)) pending.set(a[1]!, mine); else if (!a || /OrThrow\s*\(/.test(m)) for (const x of mine) if (/OrThrow\s*\(/.test(m)) ok.add(x);
    }
    if (db && mine.size) work.push({ in: mine, at: n, own: scoped, writes: CHANGES.test(c) });
    // whether the record was found at all
    for (const [x, i] of pending) if (new RegExp(`^\\s*if\\s*\\(\\s*(?:!\\s*${x.replace(/\$/g, "\\$")}\\b\\s*\\)|${x.replace(/\$/g, "\\$")}\\s*={2,3}\\s*(?:null|undefined)\\s*\\))`).test(m) && LEAVES.test(code.slice(s.start + m.indexOf(")", m.indexOf("if")), s.end + 200))) { for (const k of i) ok.add(k); pending.delete(x); }
    // `if (note.userId !== session.user.id) return 403`: the record compared, the person, and everybody else leaves
    const cmp = /^\s*if\s*\(/.test(m) ? new RegExp(`(?:([A-Za-z_$][\\w$]*)(?:\\.\\w+){0,3}\\.${KEY}\\s*!==?\\s*(#+)|(#+)\\s*!==?\\s*([A-Za-z_$][\\w$]*)(?:\\.\\w+){0,3}\\.${KEY}\\b)`).exec(bare) : null;
    if (cmp) {
      const rec = madeBy.get(cmp[1] ?? cmp[4]!), rest = bare.slice(0, cmp.index).replace(/^\s*if\s*\(/, "") + bare.slice(cmp.index + cmp[0].length).split(/\)\s*(?:return|throw)\b/)[0]!;
      const sole = !/&&/.test(rest) || /&&\s*!?\(?\s*(?:#+|[\w.?]*(?:admin|Admin|role|staff))/.test(rest); // `&& !admin` widens it on purpose, a flag does not
      let d = 0, k = m.indexOf("("); for (; k < m.length; k++) { if (m[k] === "(") d++; else if (m[k] === ")" && --d === 0) break; }
      if (rec && sole && LEAVES.test(code.slice(s.start + k, s.end + 200))) { asked = true; for (const x of rec.in) ok.add(x); }
    }
    if (!a) continue;
    const names = a[1]![0] === "{" ? [...a[1]!.matchAll(/([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w$]*))?\s*(?=[,}=])/g)].map((x) => [x[1]!, x[2] ?? x[1]!] as const) : [[a[1]!, a[1]!] as const];
    const person = !/\?\.|\|\||\?\?/.test(a[2]!) && (WHO_CALL.test(a[2]!) && !db) || (isMe().test(rhs) && !db && !mine.size);
    for (const [key, name] of names) {
      me.delete(name); from.delete(name);
      if (person) { if (names.length === 1 && a[1]![0] !== "{" || /user|session|auth|account|claims|owner|sub|org|tenant|data/i.test(key + " " + name)) me.add(name); }
      else if (db) madeBy.set(name, { in: mine, at: n });
      else if (mine.size || /\b(?:params|body|query|searchParams)\b|\.json\s*\(\s*\)|\bformData\s*\(/.test(a[2]!)) from.set(name, a[1]![0] === "{" ? key : [...mine][0] ?? name);
    }
  }
  if (!asked) return false;
  return work.every((w) => w.own || w.writes && [...w.in].every((x) => (since.get(x) ?? Infinity) < w.at) || !w.writes && [...w.in].every((x) => ok.has(x)) || [...madeBy.values()].some((r) => r.at === w.at && [...r.in].every((x) => ok.has(x))));
}
