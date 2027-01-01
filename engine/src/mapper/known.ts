/**
 * What is known at one point of a function about its names, in ONE record. flow.ts splits it at a branch and brings it
 * together after it. Everything that can end in "this is the caller" lives here and nowhere else, so nothing a branch has
 * changed can be forgotten on the way out. A name keeps what it was only when it is the same on both ways; where one way
 * left it empty (`let user = null; if (token) user = verify(token)`) it keeps what the other way found, because asking
 * whether it is there is then still the right question.
 */
/** "list": rows, a query, an Optional. "result": an answer object around the rows. Both are there when nothing was found. */
export type Many = "list" | "result";
const EMPTY = /^\s*(?:null|undefined|nil|None|false|False)?\s*;?\s*$/;
/** in front of where a name comes from, when the two ways disagree: both follow, one per line. */
export const DIFFERS = "\u0000";

export class Known {
  ids = new Set<string>(); negs = new Set<string>(); raws = new Set<string>(); helped = new Set<string>();
  sent = new Set<string>();
  many = new Map<string, Many>(); boxes = new Map<string, string>(); from = new Map<string, string>();
  put: string[] = [];
  /** Go: what a call handed back next to an error nobody has asked about yet, and the error (or `ok`) that says so. Both hold
   *  the number of that call. Such a value proves nobody: jwt.Parse hands a token back for a forged one as well. */
  unsure = new Map<string, number>(); errOf = new Map<string, number>();
  /** Spring: the caller was found to be there; he was found not to be the anonymous one. */
  there = false; named = false;

  copy(): Known {
    const k = new Known();
    k.ids = new Set(this.ids); k.negs = new Set(this.negs); k.raws = new Set(this.raws); k.helped = new Set(this.helped); k.sent = new Set(this.sent);
    k.many = new Map(this.many); k.boxes = new Map(this.boxes); k.from = new Map(this.from); k.put = [...this.put];
    k.unsure = new Map(this.unsure); k.errOf = new Map(this.errOf);
    k.there = this.there; k.named = this.named;
    return k;
  }
  /** nothing is known of this name any more. */
  forget(n: string): void { this.ids.delete(n); this.negs.delete(n); this.raws.delete(n); this.helped.delete(n); this.sent.delete(n); this.many.delete(n); this.boxes.delete(n); this.from.delete(n); this.unsure.delete(n); this.errOf.delete(n); }
  /** these calls did not fail: what they handed back counts from here on. */
  passed(calls: readonly number[]): void { for (const [n, c] of [...this.unsure]) if (calls.includes(c)) { this.unsure.delete(n); this.ids.add(n); } }
  private blank(n: string): boolean { const f = this.from.get(n); return f !== undefined && EMPTY.test(f) && !this.sent.has(n) && !this.many.has(n) && !this.boxes.has(n); }

  /** both ways lead here. */
  static join(a: Known, b: Known): Known {
    const k = new Known();
    const both = (pick: (x: Known) => Set<string>): Set<string> => new Set([...new Set([...pick(a), ...pick(b)])].filter((n) => (pick(a).has(n) || a.blank(n)) && (pick(b).has(n) || b.blank(n))));
    k.ids = both((x) => x.ids); k.raws = both((x) => x.raws);
    k.negs = new Set([...a.negs].filter((n) => b.negs.has(n))); k.helped = new Set([...a.helped].filter((n) => b.helped.has(n)));
    k.sent = new Set([...a.sent, ...b.sent]);
    k.many = new Map([...a.many, ...b.many]); k.boxes = new Map([...a.boxes, ...b.boxes]);
    k.unsure = new Map([...a.unsure, ...b.unsure]); k.errOf = new Map([...a.errOf].filter(([n, c]) => b.errOf.get(n) === c));
    for (const n of [...k.sent, ...k.unsure.keys()]) k.ids.delete(n);
    for (const n of [...k.many.keys(), ...k.boxes.keys()]) { k.ids.delete(n); k.negs.delete(n); }
    for (const [n, f] of [...a.from, ...b.from]) { const x = a.from.get(n), y = b.from.get(n); k.from.set(n, x === y ? f : (DIFFERS + [x, y].filter((z) => z !== undefined).map((z) => z!.replace(DIFFERS, "")).join("\n")).slice(0, 2_000)); }
    k.put = [...new Set([...a.put, ...b.put])];
    k.there = a.there && b.there; k.named = a.named && b.named;
    return k;
  }
}

/** The names a session or a context keeps the signed-in person under. Whole names, one list for every language: `oauth_state`,
 *  `login_attempts`, `auth_next`, `pending_user_id` and a csrf token are there before anybody has signed in. */
const WHO = /^(?:is_|has_|my_|app_|_)?(?:(?:current|logged|logged_in|signed_in|auth|authed|authenticated|active|session)_)?(?:user|account|member|admin|customer|employee|staff|person|principal|identity|uid|userid|username)(?:_(?:id|uid|uuid|pk|name|email|data|info|object|role|key|claims))?$|^(?:is_)?(?:authenticated|authed|logged|logged_in|loggedin|signed_in|signedin|login_id|user_logged_in|user_is_authenticated)$|^(?:auth|auth_hash|passport|email|role|sub|claims|jwt|jwt_claims|jwt_payload|session|token|scopes)$/;
export function personKey(name: string): boolean {
  return WHO.test(name.replace(/^:|["'`]/g, "").replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]{2,})([A-Z][a-z])/g, "$1_$2").replace(/[-. ]/g, "_").toLowerCase());
}
/** a key read out of a session or a request context: `session["x"]`, `session.get(:x)`, `$_SESSION['x']`, `c.Get("x")`. */
const KEYS = /(?:\bsession|\$_SESSION|\bsessions\.Default\(\s*\w+\s*\)|\b\w*[sS]ess\w*|\b(?:c|ctx)|\.Context\(\)|\bsession\(\s*\))\s*(?:\??\.\s*(?:get|Get|MustGet|GetString|GetInt\w*|GetUint\w*|Locals|Values?|get_signed|has|fetch|dig|var)\s*|->\s*(?:get|has|exists)\s*)?[[(]\s*(?::([a-zA-Z_]\w*)|(["'])([^"'\n]{1,80})\2)/g;
/** do all the keys written in this expression name the person? true when none is written there. */
export function personKeys(code: string): boolean {
  let n = 0;
  for (const m of code.matchAll(KEYS)) if (++n > 20 || !personKey(m[1] ?? m[3]!)) return false;
  return true;
}
