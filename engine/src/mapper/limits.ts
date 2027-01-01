/**
 * One rule for every limit in the scanner: where reading stops early, nothing that depends on the unread part may be
 * called protected. A language pack that cuts something short calls `reached()`; mapFiles then takes every "signed in"
 * of that language back to "not known". A file of the app that was not read at all (too large, over the file count, a
 * link, a failed read) does the same. What each limit does: docs/COVERAGE.md, "Limits".
 */
/** in a set of doubted names: all of them. */
export const EVERYBODY = "*";
let cut = false;
/** a limit was reached and something was left unread. */
export function reached(): void { cut = true; }
/** the first `max` of a list; the rest is left out, and that is noted. */
export function first<T>(list: readonly T[], max: number): T[] { if (list.length <= max) return list as T[]; reached(); return list.slice(0, max); }
/** runs one reader; `cut` says whether it left something unread. */
export function watched<T>(read: () => T): { value: T; cut: boolean } {
  const before = cut;
  cut = false;
  try { const value = read(); return { value, cut }; } finally { cut = before; }
}
/** folders and files that never run when the app answers a request: a file left out there leaves nothing open. */
export const NO_APP_CODE = /(?:^|\/)(?:tests?|specs?|__tests__|__mocks__|mocks?|e2e|features|fixtures|testing|testdata|examples?|docs?|vendor|node_modules|dist|build|\.next|public|static|migrations|db\/seeds)\/|(?:^|\/)(?:test_[^/]*|conftest)\.py$|_(?:test|spec)\.(?:py|rb|go)$|Test\.(?:php|java|kt)$|Tests?\.cs$|\.(?:test|spec|d|min)\.[cm]?[jt]sx?$/;
