/**
 * XW33 (25 Dec 2026): follow request input into a helper defined in ANOTHER file of the same project. This module
 * resolves what a file imports from the project itself (never a library) and hands the follower in sinks.ts a `link`
 * per file. Local, deterministic, no network.
 *
 *   JS / TS   import { f, g as h } from ./db · import d from ./db · import * as db from ./db ·
 *             const { f } = require(./db) · const db = require(./db) · export { f } from / export * from (barrels) ·
 *             tsconfig / jsconfig `paths` aliases (`@/lib/db`); a `.js` specifier also finds the `.ts` file
 *   Python    from .db import f · from ..pkg.db import f as g · from . import db · from pkg.db import f (a package in
 *             the project) · import pkg.db as db · from .db import *
 *   Go        functions in the other files of the same package (folder), and `import "<module>/pkg"` packages of the
 *             same module (go.mod)
 *   PHP       functions from require / include / require_once / include_once of a literal project path
 *   Ruby      methods from require_relative "x"
 *
 * XW33B: tsconfig / jsconfig are JSONC with `extends`; Python `import a.b` (called `a.b.f(x)`); Go `.` dot imports and
 * names from the `package` clause; a wildcard / required file that is missing makes a name found nowhere "unresolved"
 * (never a built-in); wildcards of wildcards are followed; the JS import reader is a bounded scanner (linear).
 *
 * Fail closed (Rules.md rule 1): a project import whose file or name cannot be read is "unresolved" (the follower lists
 * the call when it carries input: calls_unread); past the scan's budget it is "over_budget". A library import
 * (`express`, `subprocess`, `requests`) stays undefined: unchanged behaviour.
 */
import { builtinModules } from "node:module";
import { definesName, type HelperFile, type SinkLang, type XLink, type XMiss } from "./sinks.ts";
import { PHP_BUILTIN_CLASSES } from "./php-builtins.gen.ts";
import { cutComment, isBuiltin, isExactPhpBuiltin, manifestLines, PY_STDLIB } from "./builtins.ts";
import { prepareCs } from "./lang/dotnet/source.ts";
import { composerVendorRoots, hasVendorSegment, inVendorRoots } from "./vendor.ts";

/** foreign files one scan may prepare for cross-file following, and their total size: past either, listed. */
export const MAX_XFILES = 256, MAX_XBYTES = 16 * 1024 * 1024;
/** W12C (list 55): the work all PHP autoload `files` searches of one scan may spend (their own budget: the shared one, and the
 *  file / byte counters, are restored after each search) */
const MAX_XWORK_FILES = 4 * 1024 * 1024;
/** XW33C item 4: the linker's own work budget: each file's declared-name pass costs its length, each file or target a
 *  lookup visits costs 1. Once spent, a lookup is "over_budget" (listed when the call carries input). */
export const MAX_XWORK = MAX_XBYTES + 4 * 1024 * 1024;
/** W11G-3 (AUTO-SEC 10): PSR map index caps (entries over all composer.json files; folders for one prefix) */
const MAX_PSR_ENTRIES = 2048, MAX_PSR_DIRS = 32;

/** XW33C item 4: every name a file declares other than as a function the index reads (a class, interface, type,
 *  struct, const / let / var, Python def, `exports.x =`, a top-level `x =`), in ONE pass over the file. A Ruby `def x!`
 *  also declares `x` (the old per-name check matched it). */
const DECL = /(?<![\w$.])(?:class|interface|type|struct|const|let|var|def)[ \t]+([A-Za-z_$][\w$]*)([!?])?|(?<![\w$.])exports\.([A-Za-z_$][\w$]*)[ \t]*=|^([A-Za-z_$][\w$]*)[ \t]*=(?!=)/gm;
/** XW39C (review PR42 M1): PHP keywords ignore case (`CLASS Pinger`, `INTERFACE I`, `CONST X`) */
const DECL_PHP = new RegExp(DECL.source, "gmi");
/** W11G-4 (AUTO-SEC 13, 15): the namespaces a PHP file declares, in order, deduplicated: a named `namespace X;` /
 *  `namespace X { }` (keyword in any case, the name exact-case) and the unnamed global block `namespace { }` as "". Past
 *  PHP_NS_CAP distinct names the scan stops (more than one already makes the file one of several namespaces) */
const PHP_NS_CAP = 8;
const PHP_BIND_CAP = 64;
export function phpNamespaces(masked: string): string[] {
  const seen = new Set<string>();
  for (const m of masked.matchAll(/(?:^|[;{}])[ \t\r\n]*[nN][aA][mM][eE][sS][pP][aA][cC][eE](?:[ \t]+\\?([A-Za-z_][\w\\]*)|[ \t\r\n]*(\{))/g)) {
    seen.add(m[1] ?? "");
    if (seen.size >= PHP_NS_CAP) break;
  }
  return [...seen];
}
export function declaredNames(masked: string, lang?: SinkLang): Set<string> {
  const out = new Set<string>();
  for (const m of masked.matchAll(lang === "php" ? DECL_PHP : DECL)) {
    const n = m[1] ?? m[3] ?? m[4];
    out.add(n);
    if (m[2]) out.add(n + m[2]);
  }
  return out;
}

/** XW37C (review item 7, HIGH): the heritage clause of each C# `class|struct|record Name<…>(…) : Bases {|;`, read by a
 *  hand scanner (the old single regex had three adjacent blank runs around its optional groups: cubic on a long blank
 *  run). One regex with a single blank run finds the keyword and name; every later step is bounded or skips one blank
 *  run that ends at the first non-blank, so the whole text is linear. */
const CS_HERITAGE_KW = /(?<![\w$.])(?:class|struct|record)[ \t]+([A-Za-z_]\w*)/g;
export function csHeritages(t: string): string[] {
  const out: string[] = [];
  const blanks = (i: number, nl: boolean) => {
    for (let c = t[i]; c === " " || c === "\t" || (nl && (c === "\r" || c === "\n")); c = t[++i]);
    return i;
  };
  /** the index of `close` after `open` at i, within `lim` characters, with none of `bad` before it; -1 otherwise */
  const group = (i: number, close: string, lim: number, bad: string) => {
    for (let j = i + 1, e = Math.min(t.length, i + 1 + lim); j < e; j++) { const c = t[j]; if (c === close) return j; if (bad.includes(c)) return -1; }
    return -1;
  };
  for (const m of t.matchAll(CS_HERITAGE_KW)) {
    let i = blanks(m.index! + m[0].length, false);
    if (t[i] === "<") { const e = group(i, ">", 201, "<{};"); if (e < 0) continue; i = blanks(e + 1, false); }
    if (t[i] === "(") { const e = group(i, ")", 401, "({};"); if (e < 0) continue; i = e + 1; }
    i = blanks(i, true);
    if (t[i] !== ":") continue;
    const s = i + 1;
    let e = s;
    for (const lim = Math.min(t.length, s + 400); e < lim && t[e] !== "{" && t[e] !== ";"; e++);
    if (e > s && (t[e] === "{" || t[e] === ";")) out.push(t.slice(s, e));
  }
  return out;
}

export interface Linker {
  /** add `link` / `nsNames` to a prepared file (lazily parsed on first use). */
  attach(hf: HelperFile, path: string, lang: SinkLang): void;
}

type Target = { path: string; name: string };
/** unresolvedStar (XW33 item 2): a wildcard / required / included project file that cannot be read: a name found
 *  nowhere else (and not a language built-in) is then "unresolved", never silently a library call. */
/** phpUses / phpNamespaced (XW39, 0.2.10 item 5): every `use` of a PHP file (lower-case local name -> fully qualified
 *  name) and whether the file declares a namespace: a base class is resolved the way PHP resolves it */
interface Links { bare: Map<string, Target[] | "unresolved">; ns: Map<string, string[] | "unresolved">; star: string[]; siblings: string[]; nsNames: Set<string>; unresolvedStar: boolean; libNames: Set<string>; phpUses: Map<string, string>; phpNamespaced: boolean; unknownNames: Set<string>; phpUseBad: boolean; phpCls: Map<string, string[]>; phpFn: Map<string, string[]>; phpFileNs: string; phpNsAll: string[]; phpUsesExact: Set<string>; phpFnLower: Set<string>; phpCaseOnly: Set<string>; phpCaseHead: Set<string>; phpOwnClasses: Set<string> }

/** XW39: the built-in name tables live in builtins.ts (a leaf module: sinks.ts reads them too, with no import cycle) */
export { isBuiltin };

/** XW37C (review items 6, 10): Python's built-in classes and exceptions (exact names: a base class is checked against
 *  these, never against a name suffix such as *Error). */
const PY_CLASSES = new Set("object dict list set frozenset tuple str bytes bytearray int float complex bool type property classmethod staticmethod memoryview range slice enumerate zip map filter reversed super BaseException BaseExceptionGroup Exception ExceptionGroup ArithmeticError AssertionError AttributeError BlockingIOError BrokenPipeError BufferError ChildProcessError ConnectionAbortedError ConnectionError ConnectionRefusedError ConnectionResetError EOFError EnvironmentError FileExistsError FileNotFoundError FloatingPointError GeneratorExit IOError ImportError IndentationError IndexError InterruptedError IsADirectoryError KeyError KeyboardInterrupt LookupError MemoryError ModuleNotFoundError NameError NotADirectoryError NotImplementedError OSError OverflowError PermissionError ProcessLookupError PythonFinalizationError RecursionError ReferenceError RuntimeError StopAsyncIteration StopIteration SyntaxError SystemError SystemExit TabError TimeoutError TypeError UnboundLocalError UnicodeDecodeError UnicodeEncodeError UnicodeError UnicodeTranslateError ValueError ZeroDivisionError Warning UserWarning DeprecationWarning PendingDeprecationWarning SyntaxWarning RuntimeWarning FutureWarning ImportWarning UnicodeWarning BytesWarning ResourceWarning EncodingWarning".split(" "));
/** XW37C (review items 6, 10): a CLASS the language itself provides (a base that runs no project code). Never the function
 *  list (a PHP base named `Count` or `Date` is not a built-in class) and never a name suffix (`*Error`, `*Exception`). */
export function isBuiltinClass(lang: SinkLang, name: string): boolean {
  if (lang === "php") return PHP_BUILTIN_CLASSES.has(name.toLowerCase());
  if (lang === "python") return PY_CLASSES.has(name);
  if (lang === "js") return /^[A-Z]/.test(name) && Object.hasOwn(globalThis, name) && typeof (globalThis as Record<string, unknown>)[name] === "function";
  return false;
}

/** JSONC (tsconfig / jsconfig): line and block comments and trailing commas removed, string-aware (a `"@/*"` key or a
 *  `"https://"` value is kept as written). */
export function stripJsonc(s: string): string {
  const out: string[] = [];
  let lastSig = -1; // index in `out` of the last significant (non-blank) piece
  for (let i = 0, n = s.length; i < n;) {
    const c = s[i];
    if (c === '"') {
      let j = i + 1;
      while (j < n && s[j] !== '"' && s[j] !== "\n") j += s[j] === "\\" ? 2 : 1;
      out.push(s.slice(i, j + 1)); lastSig = out.length - 1; i = j + 1; continue;
    }
    if (c === "/" && s[i + 1] === "/") { while (i < n && s[i] !== "\n") i++; continue; }
    if (c === "/" && s[i + 1] === "*") { const e = s.indexOf("*/", i + 2); out.push(" "); i = e < 0 ? n : e + 2; continue; }
    if ((c === "}" || c === "]") && lastSig >= 0 && out[lastSig] === ",") out[lastSig] = " ";
    out.push(c);
    if (c !== " " && c !== "\t" && c !== "\n" && c !== "\r") lastSig = out.length - 1;
    i++;
  }
  return out.join("");
}
type TsCfg = { base: string | null; paths: [string, string[]][] | null; pathsDir: string; broken: boolean };

const JS_EXT = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"];
const dirOf = (p: string) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
function norm(p: string): string | null {
  const out: string[] = [];
  for (const s of p.split("/")) {
    if (s === "" || s === ".") continue;
    if (s === "..") { if (!out.length) return null; out.pop(); } else out.push(s);
  }
  return out.join("/");
}
const join = (a: string, b: string) => norm(a ? `${a}/${b}` : b);

/** the specifier text at a masked-text match: the masked text blanks the string, the code text keeps it. */
const live = (masked: string, at: number) => masked[at] !== " " && masked[at] !== undefined;

/** XW33 item 5: `import <clause> from "<spec>"`, read by a bounded hand scanner (the old regex's overlapping
 *  whitespace parts went super-linear on an `import` followed by a long run of blanks). Each `import` keyword scans at
 *  most a fixed window past its own blanks, so the whole file is linear. Never `import type`. */
export function jsImports(code: string, masked: string): { clause: string; spec: string }[] {
  const out: { clause: string; spec: string }[] = [];
  const ws = (c: string | undefined) => c === " " || c === "\t" || c === "\n" || c === "\r";
  const word = (c: string | undefined) => c !== undefined && /[\w$]/.test(c);
  for (let at = code.indexOf("import"); at >= 0; at = code.indexOf("import", at + 6)) {
    if (word(code[at - 1]) || !live(masked, at)) continue;
    let i = at + 6;
    if (!ws(code[i])) continue;
    while (ws(code[i])) i++;
    if (code.startsWith("type", i) && ws(code[i + 4])) continue;
    // the clause: names, `*`, braces, commas, blanks; at most 2000 characters, ended by the `from` keyword
    const start = i, lim = Math.min(code.length, i + 2000);
    let fromAt = -1;
    for (; i < lim; i++) {
      const c = code[i];
      if (c === "f" && code.startsWith("from", i) && !word(code[i - 1]) && !word(code[i + 4]) && i > start) { fromAt = i; break; }
      if (!(word(c) || ws(c) || c === "*" || c === "{" || c === "}" || c === ",")) break;
    }
    if (fromAt < 0) continue;
    let j = fromAt + 4;
    const jl = Math.min(code.length, j + 2000);
    while (j < jl && ws(code[j])) j++;
    const q = code[j];
    if (q !== '"' && q !== "'") continue;
    const e = code.indexOf(q, j + 1);
    if (e < 0 || e - j - 1 > 500 || e - j - 1 < 1 || code.slice(j + 1, e).includes("\n")) continue;
    out.push({ clause: code.slice(start, fromAt), spec: code.slice(j + 1, e) });
  }
  return out;
}

/** XW39B (review XW39 7): the quoted strings of the bracketed list (`[` or `{`) that opens at `t[i]`, up to the bracket
 *  that closes it (nested lists and tables included; a `#` comment skipped; a string ends at its quote or the line's end).
 *  One forward pass: returns the index after the closing bracket, or the text's end. */
function listStrings(t: string, i: number, add: (s: string) => void): number {
  let depth = 0;
  for (let j = i; j < t.length; j++) {
    const c = t[j];
    if (c === "[" || c === "{") depth++;
    else if (c === "]" || c === "}") { if (--depth <= 0) return j + 1; }
    else if (c === "#") { const nl = t.indexOf("\n", j); if (nl < 0) return t.length; j = nl; }
    else if (c === '"' || c === "'") {
      let k = j + 1;
      while (k < t.length && t[k] !== c && t[k] !== "\n") k++;
      if (t[k] === c && k - j - 1 >= 1 && k - j - 1 <= 300) add(t.slice(j + 1, k));
      j = k;
    }
  }
  return t.length;
}

/** XW39B (review XW39 7): pyproject.toml / Pipfile requirements, line by line (anchored patterns, no `[` in a table
 *  name): the strings of any `...dependencies = [ ]` / `...requires = [ ]` list and of every list in a group table
 *  (`[project.optional-dependencies]`, `[dependency-groups]`, `[tool.pdm.dev-dependencies]`), and the keys of the
 *  package tables (Poetry `...dependencies`, Pipfile `[packages]` / `[dev-packages]`). Linear: a list is read once by
 *  listStrings and the line loop resumes after it. */
function tomlRequirements(t: string, add: (s: string) => void): void {
  const GROUP = /^(?:project\.optional-dependencies|dependency-groups|tool\.pdm\.dev-dependencies)$/;
  const KEYS = /(?:^|\.)(?:dependencies|dev-dependencies|packages|dev-packages)$/;
  let sec = "";
  for (let pos = 0; pos < t.length;) {
    const nl = t.indexOf("\n", pos), end = nl < 0 ? t.length : nl;
    const line = t.slice(pos, end);
    const h = /^[ \t]*\[\[?([^[\]\n]*)\]\]?[ \t\r]*(?:#.*)?$/.exec(line);
    if (h) { sec = h[1].trim().replace(/["']/g, ""); pos = end + 1; continue; }
    const kv = /^[ \t]*(?:"([^"\n]*)"|'([^'\n]*)'|([A-Za-z0-9_.-]+))[ \t]*=[ \t]*/.exec(line);
    if (kv) {
      const key = kv[1] ?? kv[2] ?? kv[3], at = pos + kv[0].length;
      if (t[at] === "[" && (/(?:^|[.-])(?:dependencies|requires)$/.test(key) || GROUP.test(sec))) {
        const after = listStrings(t, at, add), n2 = t.indexOf("\n", Math.max(after - 1, at));
        pos = n2 < 0 ? t.length : n2 + 1;
        continue;
      }
      if (KEYS.test(sec) && !GROUP.test(sec) && key.toLowerCase() !== "python") add(key);
    }
    pos = end + 1;
  }
}

/** XW39B (review XW39 5): the `{` at `i` opens a `namespace X {` block (read backwards over blanks and one name: each
 *  character is read by the next brace only, so a whole file stays linear) */
function nsBrace(t: string, i: number): boolean {
  const blank = (c: string | undefined) => c === " " || c === "\t" || c === "\r" || c === "\n";
  const kwEndsAt = (e: number) => e >= 8 && t.slice(e - 8, e + 1).toLowerCase() === "namespace" && !/[\w$\\]/.test(t[e - 9] ?? ""); // XW39C M1: any case
  let j = i - 1;
  while (j >= 0 && blank(t[j])) j--;
  let k = j;
  while (k >= 0 && /[\w\\]/.test(t[k])) k--;
  const tok = t.slice(k + 1, j + 1);
  if (!tok) return false;
  if (tok.toLowerCase() === "namespace") return kwEndsAt(j); // `namespace { }`: the global namespace block
  if (!blank(t[k])) return false;
  while (k >= 0 && blank(t[k])) k--;
  return kwEndsAt(k);
}

/** XW39C (review PR42 M3): lower-case PHP namespace prefixes (each ending in a backslash) as a segment trie: `has` walks
 *  the name's segments once, so a lookup costs the name's length, never the number of prefixes (a forged composer.lock
 *  or composer.json with 100k keys times a file of 40k `use` items was bilinear) */
class PfxTrie {
  private root = new Map<string, { end: boolean; kids: Map<string, unknown> }>();
  add(prefix: string): void {
    const segs = prefix.split("\\");
    segs.pop(); // the trailing "" after the final backslash
    let kids = this.root, node: { end: boolean; kids: Map<string, unknown> } | undefined;
    for (const g of segs) {
      node = kids.get(g);
      if (!node) kids.set(g, (node = { end: false, kids: new Map() }));
      kids = node.kids as typeof kids;
    }
    if (node) node.end = true;
  }
  /** some prefix starts `lower` (as `lower.startsWith(prefix)` for any prefix added) */
  has(lower: string): boolean {
    const segs = lower.split("\\");
    let kids = this.root;
    for (let i = 0; i < segs.length - 1; i++) {
      const node = kids.get(segs[i]);
      if (!node) return false;
      if (node.end) return true;
      kids = node.kids as typeof kids;
    }
    return false;
  }
}

/** W11G-3 (list item 50): one composer.json PSR-4 / PSR-0 entry: `base` the composer.json's folder, `prefix` the namespace
 *  prefix in its exact case (ending in a backslash, or "" for the fallback), `dirs` its folders in order */
type PsrEntry = { base: string; prefix: string; dirs: string[]; psr0: boolean };
/** W11G-3: the PSR-4 / PSR-0 entries and `files` of one composer.json `autoload` / `autoload-dev` section; a value of an
 *  unknown shape makes the map unknown (`psrBroken`: a class `use` is then listed) */
function psrMap(base: string, sec: unknown, info: { psr: PsrEntry[]; files: string[]; psrBroken: boolean; classmap: boolean }): void {
  if (sec === undefined || sec === null) return;
  if (typeof sec !== "object") { info.psrBroken = true; return; }
  const o = sec as Record<string, unknown>;
  // W11G-3 (AUTO-SEC 9): a `classmap` may place any class in any file: a class the PSR map cannot place is then unknown
  if (o.classmap !== undefined) info.classmap = true;
  for (const kind of ["psr-4", "psr-0"]) {
    const m = o[kind];
    if (m === undefined) continue;
    if (!m || typeof m !== "object" || Array.isArray(m)) { info.psrBroken = true; continue; }
    for (const [k, v] of Object.entries(m as Record<string, unknown>)) {
      const dirs = typeof v === "string" ? [v] : Array.isArray(v) && v.every((d) => typeof d === "string") ? (v as string[]) : null;
      if (!dirs) { info.psrBroken = true; continue; }
      const t = k.replace(/^\\+/, "");
      info.psr.push({ base, prefix: t && !t.endsWith("\\") ? `${t}\\` : t, dirs, psr0: kind === "psr-0" });
    }
  }
  if (o.files !== undefined) {
    if (!Array.isArray(o.files)) { info.psrBroken = true; return; }
    for (const f of o.files) { const j = typeof f === "string" ? join(base, f) : null; if (j === null) info.psrBroken = true; else info.files.push(j); }
  }
}

/** XW39B (review XW39 5): `s` split at its commas outside `{ }` (one pass) */
function splitTop(s: string): string[] {
  const out: string[] = [];
  let depth = 0, from = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "{") depth++;
    else if (c === "}") depth--;
    else if (c === "," && depth === 0) { out.push(s.slice(from, i)); from = i + 1; }
  }
  out.push(s.slice(from));
  return out;
}

/** XW39B (review XW39 10): XML text with its `<!-- -->` comments removed (one forward pass) */
function xmlNoComments(t: string): string {
  let out = "", i = 0;
  for (;;) {
    const a = t.indexOf("<!--", i);
    if (a < 0) return out + t.slice(i);
    out += t.slice(i, a);
    const b = t.indexOf("-->", a + 4);
    if (b < 0) return out;
    i = b + 3;
  }
}

/** XW39B (review XW39 7): the requirement specs of one Python manifest (`kind`: requirements.txt, setup.py, setup.cfg,
 *  pyproject.toml or Pipfile), each passed to `add`. Linear in the text: line-anchored patterns, listStrings and
 *  tomlRequirements (exported so the scanner's own time is tested apart from the packs that also read the file). */
export function pyManifestSpecs(kind: string, t: string, add: (s: string) => void): void {
  // XW39C (review PR42 H1): `\r` ends a line too; comments are cut by one forward scan (cutComment), never `#.*$`
  if (t.includes("\r")) t = manifestLines(t).join("\n");
  if (kind === "requirements.txt") { for (const line of t.split("\n")) { const l = cutComment(line).trim(); if (l && !l.startsWith("-")) add(l); } return; }
  if (kind === "setup.py") {
    const re = /\b(?:install_requires|extras_require|requires)[ \t]*=[ \t]*(?=[[{])/g;
    for (let m = re.exec(t); m; m = re.exec(t)) re.lastIndex = Math.max(re.lastIndex, listStrings(t, re.lastIndex, add));
    return;
  }
  if (kind === "setup.cfg") {
    const ir = /^[ \t]*install_requires[ \t]*=([^\n]*(?:\n[ \t]+[^\n]*)*)/m.exec(t)?.[1];
    if (ir) for (const l of ir.split("\n")) add(cutComment(l, true));
    const ex = /\[options\.extras_require\]([^[]*)/.exec(t)?.[1];
    if (ex) for (const l of ex.split("\n")) { const v = l.includes("=") ? l.slice(l.indexOf("=") + 1) : l; add(v); }
    return;
  }
  tomlRequirements(t, add);
}

/** W12C-2 (AUTO-SEC-W12C 3, REVIEW-XW-PR47 MEDIUM): the FUNCTIONS a PHP file declares (exact case), never a method: a named
 *  `function NAME(` with no class / trait / interface / enum body open around it (one pass over the masked text; a function
 *  inside `if (!function_exists(..)) { }`, a namespace block or another function body is still a function). A brace opens a
 *  class-like body when its statement (the text since the last `;` `{` `}`) holds one of those keywords: a doubtful brace is
 *  taken for a class (a function read as a method only keeps a call listed, never quiet). */
export function phpFunctions(m: string): Set<string> {
  const out = new Set<string>();
  const stack: boolean[] = [];
  let inClass = 0, stmt = 0;
  // W13A-F3: one whitespace run, then an optional `&` and a second run (`[ \t\r\n]+&?[ \t\r\n]*` backtracked quadratically
  // over a long blank run after `function`: a hang once the case-only walk reads every pool file's functions)
  const FN = /(?<![\w$:>])function[ \t\r\n]+(?:&[ \t\r\n]*)?([A-Za-z_]\w*)[ \t\r\n]*\(/giy;
  const CLASSY = /(?<![\w$:>\\])(?:class|trait|interface|enum)(?![\w$])/i;
  for (let i = 0; i < m.length; i++) {
    const c = m[i];
    if (c === "{") { const k = CLASSY.test(m.slice(stmt, i)); stack.push(k); if (k) inClass++; stmt = i + 1; }
    else if (c === "}") { if (stack.pop()) inClass--; stmt = i + 1; }
    else if (c === ";") stmt = i + 1;
    else if ((c === "f" || c === "F") && inClass === 0) { FN.lastIndex = i; const x = FN.exec(m); if (x) out.add(x[1]); }
  }
  return out;
}
export function makeLinker(paths: ReadonlySet<string>, textOf: (p: string) => string | undefined, prepared: (p: string, lang: SinkLang) => HelperFile | undefined, budget = MAX_XWORK, missing: { paths?: readonly string[]; truncated?: boolean } = {}): Linker {
  /** XW39B (review XW39 2): project files never read (the reader's caps / size limit / links) and a truncated listing */
  const skippedPaths = missing.paths ?? [], truncated = missing.truncated === true;
  const baseOf = (p: string) => p.slice(p.lastIndexOf("/") + 1);
  let files = 0, bytes = 0, work = budget, afWork = MAX_XWORK_FILES, pcWork = budget;
  const seenForeign = new Set<string>();
  /** a foreign file for the follower: counted against the scan budget the first time it is read */
  const open = (p: string, lang: SinkLang): HelperFile | "unresolved" | "over_budget" => {
    if (!seenForeign.has(p)) {
      const t = textOf(p);
      if (t === undefined) return "unresolved";
      if (files + 1 > MAX_XFILES || bytes + t.length > MAX_XBYTES) return "over_budget";
      files++; bytes += t.length; seenForeign.add(p);
    }
    return prepared(p, lang) ?? "unresolved";
  };
  const dirFiles = new Map<string, string[]>();
  for (const p of paths) { const d = dirOf(p); let l = dirFiles.get(d); if (!l) dirFiles.set(d, (l = [])); l.push(p); }
  // XW33 item 1: tsconfig / jsconfig (read in production since files.ts META_FILE lists them), JSONC, with `extends`
  const cfgs = new Map<string, TsCfg>();
  const inCfg = new Set<string>();
  const readCfg = (p: string, depth: number): TsCfg => {
    const hit = cfgs.get(p);
    if (hit) return hit;
    const dir = dirOf(p);
    const bad: TsCfg = { base: null, paths: null, pathsDir: dir, broken: true };
    if (inCfg.has(p) || depth > 8) return bad; // an `extends` loop, or too deep: the config is not fully known
    inCfg.add(p);
    let v: TsCfg = bad;
    try {
      const raw = JSON.parse(stripJsonc(textOf(p) ?? ""));
      if (raw && typeof raw === "object") {
        v = { base: null, paths: null, pathsDir: dir, broken: false };
        const ext = raw.extends;
        for (const e of typeof ext === "string" ? [ext] : Array.isArray(ext) ? ext : ext === undefined ? [] : [null]) {
          // a relative base config in the project is followed; a package (`@tsconfig/node20`) or a missing file is not
          // known: its `paths` may alias any specifier (broken)
          const s = typeof e === "string" && (e.startsWith("./") || e.startsWith("../")) ? join(dir, e) : null;
          const f = s === null ? null : [s, `${s}.json`, `${s}/tsconfig.json`].find((c) => paths.has(c));
          if (!f) { v.broken = true; continue; }
          const b = readCfg(f, depth + 1);
          v = { base: b.base ?? v.base, paths: b.paths ?? v.paths, pathsDir: b.paths ? b.pathsDir : v.pathsDir, broken: v.broken || b.broken };
        }
        const co = raw.compilerOptions && typeof raw.compilerOptions === "object" ? raw.compilerOptions : {};
        if (typeof co.baseUrl === "string") { const b = join(dir, co.baseUrl); if (b === null) v.broken = true; else v.base = b; }
        if (co.paths !== undefined) {
          if (co.paths && typeof co.paths === "object") { v.paths = Object.entries(co.paths).filter((e): e is [string, string[]] => Array.isArray(e[1])); v.pathsDir = dir; }
          else v.broken = true;
        }
      }
    } catch { v = bad; }
    inCfg.delete(p);
    cfgs.set(p, v);
    return v;
  };
  const tsconfigFor = (dir: string): TsCfg | null => {
    for (let d: string | null = dir; d !== null; d = d === "" ? null : dirOf(d)) {
      for (const n of ["tsconfig.json", "jsconfig.json"]) {
        const p = d ? `${d}/${n}` : n;
        if (paths.has(p)) return readCfg(p, 0);
      }
    }
    return null;
  };
  // npm names the project depends on or defines (workspaces): such a specifier is a library, never "unresolved"
  let deps: Set<string> | null = null;
  const isDep = (spec: string): boolean => {
    if (!deps) {
      deps = new Set();
      for (const p of paths) {
        if (!/(^|\/)package\.json$/.test(p)) continue;
        try {
          const j = JSON.parse(textOf(p) ?? "");
          if (typeof j?.name === "string") deps.add(j.name);
          for (const k of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) if (j?.[k] && typeof j[k] === "object") for (const n of Object.keys(j[k])) deps.add(n);
        } catch { /* an unreadable manifest adds nothing */ }
      }
    }
    const name = spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0];
    return deps.has(name);
  };
  /** a runtime built-in module: `node:fs`, `fs`, `bun:sqlite`, `cloudflare:workers` */
  const jsBuiltin = (spec: string) => /^[a-z][\w+.-]*:/.test(spec) || builtinModules.includes(spec.split("/")[0]);
  const jsFile = (stem: string): string | null => {
    const c = [stem, ...JS_EXT.map((e) => stem + e), ...JS_EXT.map((e) => `${stem}/index${e}`)];
    const m = /\.(m|c)?jsx?$/.exec(stem);
    if (m) { const s = stem.slice(0, -m[0].length); c.push(...[".ts", ".tsx", ".mts", ".cts"].map((e) => s + e)); }
    return c.find((p) => paths.has(p) && /\.[mc]?[jt]sx?$/.test(p)) ?? null;
  };
  /** a JS specifier: a project path, "unresolved" (a relative or alias path not found), or null (a library) */
  const jsResolve = (from: string, spec: string): string | "unresolved" | null => {
    if (spec.startsWith("./") || spec.startsWith("../") || spec === "." || spec === "..") {
      const s = join(dirOf(from), spec);
      return (s !== null && jsFile(s)) || "unresolved";
    }
    if (spec.startsWith("/")) return "unresolved";
    const tc = tsconfigFor(dirOf(from));
    if (tc) {
      const pbase = tc.base ?? tc.pathsDir;
      for (const [pat, subs] of tc.paths ?? []) {
        const star = pat.indexOf("*");
        const hit = star < 0 ? (spec === pat ? "" : null) : spec.startsWith(pat.slice(0, star)) && spec.endsWith(pat.slice(star + 1)) && spec.length >= pat.length - 1 ? spec.slice(star, spec.length - (pat.length - star - 1)) : null;
        if (hit === null) continue;
        for (const sub of subs) { if (typeof sub !== "string") continue; const s = join(pbase, sub.replace("*", hit)); const f = s !== null ? jsFile(s) : null; if (f) return f; }
        return "unresolved";
      }
      const s = join(tc.base ?? tc.pathsDir, spec); const f = s !== null ? jsFile(s) : null; if (f) return f;
      // a config that cannot be fully read may alias this specifier: a name that is neither a dependency nor a
      // built-in is listed (fail closed), a dependency stays a library
      if (tc.broken && !isDep(spec) && !jsBuiltin(spec)) return "unresolved";
    }
    // `@/x`, `~/x`, `#x`: a local alias that no config line resolves
    return /^(?:@\/|~\/|#)/.test(spec) ? "unresolved" : null;
  };
  const pyMod = (base: string, mod: string): string | null => {
    const s = join(base, mod.split(".").join("/"));
    if (s === null) return null;
    return paths.has(`${s}.py`) ? `${s}.py` : paths.has(`${s}/__init__.py`) ? `${s}/__init__.py` : null;
  };
  const firstSegs = new Set<string>();
  // XW39C (review PR42 M2): the .py files the reader skipped (size, caps, links) are project names too: the table is
  // partial, so a declared requirement of the same name may be the project's own module (pyOwnModule lists them too)
  const pySkipped = skippedPaths.filter((p) => p.endsWith(".py"));
  const pySkippedSet = new Set(pySkipped);
  for (const p of [...paths, ...pySkipped]) if (p.endsWith(".py")) for (const seg of p.split("/")) firstSegs.add(seg.replace(/\.py$/, ""));
  /** XW39 (0.2.10 item 6): the import names of the project's declared Python requirements (PEP 503-normalised to
   *  `a_b`), read once from requirements*.txt, pyproject.toml (PEP 621 / Poetry / PDM), setup.cfg, setup.py and Pipfile;
   *  a distribution whose import name differs (PyYAML -> yaml) through a small table. An unknown mismatch is not
   *  declared: a base class from it is listed (fail closed). */
  let pyDecl: Set<string> | null = null;
  const PY_DIST_IMPORT: Record<string, string[]> = { pyyaml: ["yaml"], beautifulsoup4: ["bs4"], pillow: ["pil"], scikit_learn: ["sklearn"], python_dateutil: ["dateutil"], opencv_python: ["cv2"], opencv_python_headless: ["cv2"], opencv_contrib_python: ["cv2"], python_dotenv: ["dotenv"], psycopg2_binary: ["psycopg2"], psycopg_binary: ["psycopg"], pyjwt: ["jwt"], attrs: ["attr", "attrs"], djangorestframework: ["rest_framework"], python_jose: ["jose"], mysqlclient: ["mysqldb"], protobuf: ["google"], pycryptodome: ["crypto"], pycryptodomex: ["cryptodome"], python_multipart: ["multipart"], websocket_client: ["websocket"], python_magic: ["magic"], setuptools: ["setuptools", "pkg_resources"], pymongo: ["pymongo", "bson", "gridfs"], python_socketio: ["socketio"], flask_sqlalchemy: ["flask_sqlalchemy"], google_cloud_storage: ["google"], google_api_python_client: ["googleapiclient"], django_cors_headers: ["corsheaders"], python_slugify: ["slugify"], email_validator: ["email_validator"], ruamel_yaml: ["ruamel"], msgpack_python: ["msgpack"], faiss_cpu: ["faiss"], pyopenssl: ["openssl"], pyserial: ["serial"], pyzmq: ["zmq"], pywin32: ["win32api", "win32con"] };
  const pyNorm = (n: string) => n.toLowerCase().replace(/[-_.]+/g, "_");
  const pyDeclared = (top: string): boolean => {
    if (!pyDecl) {
      const d = (pyDecl = new Set<string>());
      const add = (spec: string) => {
        const nm = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(spec)?.[1];
        if (!nm) return;
        const k = pyNorm(nm);
        d.add(k);
        for (const i of PY_DIST_IMPORT[k] ?? []) d.add(i);
        if (k.startsWith("google_")) d.add("google");
      };
      // XW39B (review XW39 7): every manifest is read by line-anchored patterns and one forward list scanner (the old
      // multi-line array regexes were quadratic on `dependencies = [` lines with no `]`); each manifest's text is charged
      // to the work budget, and past it the rest are not read: a requirement they hold is then undeclared (listed)
      for (const p of paths) {
        const b = p.slice(p.lastIndexOf("/") + 1);
        const isReq = /^requirements[^/]*\.txt$/.test(b) || /(^|\/)requirements\/[^/]+\.txt$/.test(p);
        if (!isReq && !["pyproject.toml", "setup.cfg", "setup.py", "Pipfile"].includes(b)) continue;
        const t = textOf(p);
        if (t === undefined) continue;
        work -= t.length;
        if (work < 0) break;
        pyManifestSpecs(isReq ? "requirements.txt" : b, t, add);
      }
    }
    return pyDecl.has(pyNorm(top));
  };
  /** XW39B (XW39 leftover): the project files that would be module `mod` on the path (`.../a/b.py`, `.../a/b/__init__.py`),
   *  once per module; and whether one of them defines `name` at top level (its text charged to the work budget once) */
  const pyOwnMods = new Map<string, string[]>(), pyDefCache = new Map<string, string>();
  const pyOwnModule = (mod: string): string[] => {
    let l = pyOwnMods.get(mod);
    if (l) return l;
    const s = mod.split(".").join("/"), tails = [`${s}.py`, `${s}/__init__.py`];
    // XW39C (review PR42 M2): a skipped file is a candidate too; it cannot be read, so pyDefines takes it as defining
    // every name (the name is "unresolved": listed)
    pyOwnMods.set(mod, (l = [...paths, ...pySkipped].filter((p) => tails.some((x) => p === x || p.endsWith(`/${x}`)))));
    return l;
  };
  const pyDefines = (p: string, name: string): boolean => {
    let t = pyDefCache.get(p);
    if (t === undefined) { t = textOf(p); if (t === undefined) return true; work -= t.length; pyDefCache.set(p, t); }
    if (new RegExp(`^(?:(?:async[ \\t]+)?def|class)[ \\t]+${name}\\b|^${name}[ \\t]*(?::[^=\\n]*)?=`, "m").test(t)) return true;
    const w = new RegExp(`\\b${name}\\b`);
    for (const m of t.matchAll(/^(?:from|import)[ \t][^\n]*/gm)) if (w.test(m[0])) return true;
    return false;
  };
  /** an absolute Python module: the file, "unresolved" (its package is in the project, the module is not), or null */
  const pyAbs = (from: string, mod: string): string | "unresolved" | null => {
    for (let d: string | null = dirOf(from); d !== null; d = d === "" ? null : dirOf(d)) { const f = pyMod(d, mod); if (f) return f; }
    for (const r of ["src", "app"]) { const f = pyMod(r, mod); if (f) return f; }
    if (firstSegs.has(mod.split(".")[0]) && dirFiles.has(mod.split(".")[0])) return "unresolved";
    // auto-review PR42 item 17: `import helpers` where helpers.py was skipped (cap / size) is a project module we
    // could not read: unresolved (listed), never silent
    return pySkippedSet.size && firstSegs.has(mod.split(".")[0]) && pyOwnModule(mod).some((p) => pySkippedSet.has(p)) ? "unresolved" : null;
  };
  const goModule = (dir: string): { root: string; name: string } | null => {
    for (let d: string | null = dir; d !== null; d = d === "" ? null : dirOf(d)) {
      const p = d ? `${d}/go.mod` : "go.mod";
      if (paths.has(p)) { const m = /^module\s+(\S+)/m.exec(textOf(p) ?? ""); return m ? { root: d, name: m[1] } : null; }
    }
    return null;
  };
  const goPkgFiles = (dir: string) => (dirFiles.get(dir) ?? []).filter((p) => p.endsWith(".go") && !p.endsWith("_test.go"));
  /** XW37 (0.2.9 item 27): C# has no per-file imports of project code: a type is reached through its name (`Net.RunPing(h)`)
   *  or a `using static App.Net;` line. Each project .cs file's declared type names are read once, on first use (the
   *  read is charged to the work budget; at most MAX_XFILES files). */
  let csTypes: Map<string, string[]> | null = null;
  /** XW37B (item 31): per base / interface name, the project files of the classes that derive from it (`class Svc : ISvc`):
   *  a field typed by a project interface reaches its implementations */
  const csImpl = new Map<string, string[]>();
  /** XW37B (review item 3): the type table is partial (past MAX_XFILES .cs files, the work budget, or a file that could not
   *  be read): a type missing from it may still be a project type */
  let csPartial = truncated || skippedPaths.some((p) => p.endsWith(".cs"));
  /** XW39 (0.2.10 item 2): the .cs files the table read, and the `global using` namespaces they declare */
  const csRead = new Set<string>();
  /** XW39B (review XW39 10): `global using` namespaces per project (the nearest .csproj's path; "" = no project), read
   *  from the comment- and string-masked text of each .cs file the table read */
  const csGlobalUsings = new Map<string, Set<string>>();
  /** XW39B (review XW39 10): the nearest ancestor .csproj of a folder: its path, "" when there is none, null when the
   *  nearest folder holding one holds two or more (ambiguous: no project usings at all) */
  const csProjOfDir = new Map<string, string | null>();
  const csProjectOf = (file: string): string | null => {
    const chain: string[] = [];
    let res: string | null = "";
    for (let d: string | null = dirOf(file); d !== null; d = d === "" ? null : dirOf(d)) {
      const hit = csProjOfDir.get(d);
      if (hit !== undefined) { res = hit; break; }
      chain.push(d);
      const ps = (dirFiles.get(d) ?? []).filter((p) => p.endsWith(".csproj"));
      if (ps.length) { res = ps.length === 1 ? ps[0] : null; break; }
    }
    for (const d of chain) csProjOfDir.set(d, res);
    return res;
  };
  const CS_TYPE = /(?<![\w$.])(?:class|struct|record|interface|enum)(?=[ \t]+([A-Za-z_]\w*))/g;
  const push = (map: Map<string, string[]>, k: string, p: string) => { let l = map.get(k); if (!l) map.set(k, (l = [])); if (l[l.length - 1] !== p) l.push(p); };
  const csTypeFiles = (name: string): string[] | undefined => {
    if (!csTypes) {
      csTypes = new Map();
      let n = 0;
      for (const p of paths) {
        if (!p.endsWith(".cs")) continue;
        if (++n > MAX_XFILES || work < 0) { csPartial = true; break; }
        const t = textOf(p);
        if (t === undefined) { csPartial = true; continue; }
        work -= t.length;
        csRead.add(p);
        if (/global[ \t]+using/.test(t)) {
          const proj = csProjectOf(p);
          if (proj !== null) {
            let g = csGlobalUsings.get(proj);
            if (!g) csGlobalUsings.set(proj, (g = new Set()));
            for (const m of prepareCs(t).masked.matchAll(/(?<=^|[;{}])[ \t\r\n]*global[ \t]+using[ \t]+(?!static\b)(?:global::)?([A-Za-z_][\w.]*)[ \t]*;/g)) g.add(m[1]);
          }
        }
        for (const m of t.matchAll(CS_TYPE)) push(csTypes, m[1], p);
        for (const h of csHeritages(t)) for (const b of h.replace(/<[^<>]*>/g, "").split(",")) { const bn = /([A-Za-z_]\w*)\s*$/.exec(b.replace(/\bwhere\b[\s\S]*$/, ""))?.[1]; if (bn) push(csImpl, bn, p); }
      }
    }
    return csTypes.get(name);
  };
  /** framework / BCL types a C# file names without declaring them (never taken for a project type the table missed) */
  const CS_FRAMEWORK = new Set("Console Math Convert String Int16 Int32 Int64 UInt32 UInt64 Byte Char Boolean Decimal Double Single Object Guid DateTime DateTimeOffset DateOnly TimeOnly TimeSpan Path File Directory FileInfo DirectoryInfo Process ProcessStartInfo Task ValueTask Enumerable Queryable Encoding Regex Environment JsonSerializer JsonConvert JsonDocument Uri HttpUtility WebUtility Activator Array Enum Buffer BitConverter Debug Trace Thread Interlocked Results TypedResults StatusCodes Request Response HttpContext User Url ModelState Assembly Type Nullable Random Stream StringBuilder Marshal Lazy Tuple ValueTuple KeyValuePair List Dictionary HashSet Queue Stack ImmutableArray Ensure Assert ArgumentNullException ArgumentException ArgumentOutOfRangeException ObjectDisposedException InvalidOperationException Base64Url SHA256 SHA1 MD5 HMACSHA256 RandomNumberGenerator Aes RSA CultureInfo StringComparer Comparer EqualityComparer Expression Parallel Monitor Volatile GC Unsafe MemoryMarshal Span ReadOnlySpan Memory HttpClient Logger LoggerFactory Options Configuration Services Ok BadRequest NotFound Content Json View Redirect ILogger IConfiguration IOptions IOptionsSnapshot IOptionsMonitor IHttpClientFactory IMemoryCache IDistributedCache IHostEnvironment IWebHostEnvironment IServiceProvider IServiceScopeFactory IHttpContextAccessor IMediator IMapper DbContext DbSet UserManager SignInManager RoleManager CancellationToken IFormFile IFormCollection ClaimsPrincipal Exception IEnumerable IList ICollection IDictionary IReadOnlyList IQueryable IActionResult ActionResult".split(" "));
  /** XW39 (0.2.10 item 2, review XW37 12): the namespace(s) of each CS_FRAMEWORK type. While the type table is partial, a
   *  framework-named type counts as the framework's only when the file can see that namespace (a `using`, a `global using`
   *  in a file the table read, a csproj `<Using Include>`, or the SDK's implicit usings when `<ImplicitUsings>` is on)
   *  and no project file named `<Type>.cs` went unread; otherwise it may be the project's own type: "unresolved". Names
   *  that are controller / builder MEMBERS (`Request.Query`, `Ok(...)`) need no using as a qualifier. */
  const CS_FW_NS = new Map<string, string[]>();
  for (const part of ("System:Console Math Convert String Int16 Int32 Int64 UInt32 UInt64 Byte Char Boolean Decimal Double Single Object Guid DateTime DateTimeOffset DateOnly TimeOnly TimeSpan Activator Array Enum Buffer BitConverter Nullable Random Lazy Tuple ValueTuple Uri Environment Type GC Span ReadOnlySpan Memory Exception ArgumentNullException ArgumentException ArgumentOutOfRangeException ObjectDisposedException InvalidOperationException StringComparer IServiceProvider" +
    "|System.IO:Path File Directory FileInfo DirectoryInfo Stream|System.Diagnostics:Process ProcessStartInfo Debug Trace|System.Threading.Tasks:Task ValueTask Parallel" +
    "|System.Threading:Thread Interlocked Monitor Volatile CancellationToken|System.Linq:Enumerable Queryable IQueryable|System.Linq.Expressions:Expression|System.Text:Encoding StringBuilder" +
    "|System.Text.RegularExpressions:Regex|System.Text.Json:JsonSerializer JsonDocument|Newtonsoft.Json:JsonConvert|System.Web:HttpUtility|System.Net:WebUtility|System.Reflection:Assembly" +
    "|System.Runtime.InteropServices:Marshal MemoryMarshal|System.Runtime.CompilerServices:Unsafe|System.Buffers.Text:Base64Url" +
    "|System.Collections.Generic:KeyValuePair List Dictionary HashSet Queue Stack IEnumerable IList ICollection IDictionary IReadOnlyList Comparer EqualityComparer" +
    "|System.Collections.Immutable:ImmutableArray|System.Security.Cryptography:SHA256 SHA1 MD5 HMACSHA256 RandomNumberGenerator Aes RSA|System.Globalization:CultureInfo" +
    "|System.Net.Http:HttpClient IHttpClientFactory|Microsoft.Extensions.Http:IHttpClientFactory|Microsoft.AspNetCore.Http:Results TypedResults StatusCodes HttpContext IFormFile IFormCollection IHttpContextAccessor" +
    "|Microsoft.Extensions.Logging:ILogger Logger LoggerFactory|Microsoft.Extensions.Options:IOptions IOptionsSnapshot IOptionsMonitor Options|Microsoft.Extensions.Configuration:IConfiguration" +
    "|Microsoft.Extensions.Caching.Memory:IMemoryCache|Microsoft.Extensions.Caching.Distributed:IDistributedCache|Microsoft.Extensions.Hosting:IHostEnvironment|Microsoft.AspNetCore.Hosting:IWebHostEnvironment" +
    "|Microsoft.Extensions.DependencyInjection:IServiceScopeFactory|MediatR:IMediator|AutoMapper:IMapper|Microsoft.EntityFrameworkCore:DbContext DbSet" +
    "|Microsoft.AspNetCore.Identity:UserManager SignInManager RoleManager|System.Security.Claims:ClaimsPrincipal|Microsoft.AspNetCore.Mvc:IActionResult ActionResult Ok BadRequest NotFound Content Json View Redirect" +
    "|Xunit:Assert|NUnit.Framework:Assert").split("|")) {
    const [ns, names] = part.split(":");
    for (const n of names.split(" ")) { const l = CS_FW_NS.get(n); if (l) l.push(ns); else CS_FW_NS.set(n, [ns]); }
  }
  const CS_MEMBERS = new Set("Request Response User Url ModelState HttpContext Ok BadRequest NotFound Content Json View Redirect Services Configuration Ensure Assert Logger Options".split(" "));
  const CS_IMPLICIT = "System System.Collections.Generic System.IO System.Linq System.Net.Http System.Threading System.Threading.Tasks".split(" ");
  const CS_IMPLICIT_WEB = "System.Net.Http.Json Microsoft.AspNetCore.Builder Microsoft.AspNetCore.Hosting Microsoft.AspNetCore.Http Microsoft.AspNetCore.Routing Microsoft.Extensions.Configuration Microsoft.Extensions.DependencyInjection Microsoft.Extensions.Hosting Microsoft.Extensions.Logging".split(" ");
  /** XW39B (review XW39 10): the usings a project gives each of its files: the SDK's implicit usings when
   *  `<ImplicitUsings>` is on (the .csproj's own setting, else the nearest Directory.Build.props above it), and every
   *  `<Using Include>` (less `<Using Remove>`) of both; XML comments masked. Once per project. */
  const csProjUsings = new Map<string, Set<string>>();
  const projUsings = (proj: string): Set<string> => {
    let u = csProjUsings.get(proj);
    if (u) return u;
    csProjUsings.set(proj, (u = new Set<string>()));
    const t = xmlNoComments(textOf(proj) ?? "");
    let props = "";
    for (let d: string | null = dirOf(proj); d !== null; d = d === "" ? null : dirOf(d)) {
      const pp = d ? `${d}/Directory.Build.props` : "Directory.Build.props";
      if (paths.has(pp)) { props = xmlNoComments(textOf(pp) ?? ""); break; }
    }
    const iu = (x: string) => /<ImplicitUsings>\s*(enable|true|disable|false)\s*</i.exec(x)?.[1]?.toLowerCase();
    if (/^(?:enable|true)$/.test(iu(t) ?? iu(props) ?? "")) {
      for (const n of CS_IMPLICIT) u.add(n);
      if (/Sdk="Microsoft\.NET\.Sdk\.(?:Web|Razor|BlazorWebAssembly)"/.test(t)) for (const n of CS_IMPLICIT_WEB) u.add(n);
      if (/Sdk="Microsoft\.NET\.Sdk\.Worker"/.test(t)) for (const n of CS_IMPLICIT_WEB.slice(5)) u.add(n);
    }
    for (const x of [props, t]) for (const m of x.matchAll(/<Using[ \t\r\n]+(Include|Remove)="([A-Za-z_][\w.]*)"/g)) { if (m[1] === "Include") u.add(m[2]); else u.delete(m[2]); }
    return u;
  };
  let csUnread: Set<string> | null = null;
  /** XW39B (review XW39 8, 9, 10): what one C# file can see, built once per file: every namespace in view (its own
   *  usings, its project's usings and `global using`s; nothing more when its project is ambiguous), whether it derives
   *  from ControllerBase / Controller with the Mvc namespace in view (the only evidence for CS_MEMBERS), and a memo */
  type CsView = { usings: Set<string>; ctl: boolean; memo: Map<string, boolean> };
  const csView = (path: string, masked: string, fileUsings: Set<string>): CsView => {
    const usings = new Set(fileUsings), proj = csProjectOf(path);
    if (proj !== null) {
      if (proj) for (const n of projUsings(proj)) usings.add(n);
      for (const n of csGlobalUsings.get(proj) ?? []) usings.add(n);
    }
    const ctl = usings.has("Microsoft.AspNetCore.Mvc") && csHeritages(masked).some((h) => h.replace(/<[^<>]*>/g, "").split(",").some((b) => /(?:^|[\s.])(?:ControllerBase|Controller)\s*$/.test(b)));
    return { usings, ctl, memo: new Map() };
  };
  /** a CS_FRAMEWORK name `t` is the framework's in this file (see CS_FW_NS); `qualifier`: it stands before `.Method(` */
  const csFramework = (t: string, view: CsView, qualifier: boolean): boolean => {
    if (!CS_FRAMEWORK.has(t)) return false;
    if (!csPartial) return true;
    const key = qualifier ? `q:${t}` : t, hit = view.memo.get(key);
    if (hit !== undefined) return hit;
    // the basenames of the .cs files the table did not read (and the reader skipped), built once
    if (!csUnread) { csUnread = new Set(); for (const p of [...paths, ...skippedPaths]) if (p.endsWith(".cs") && !csRead.has(p)) csUnread.add(baseOf(p)); }
    const v = !csUnread.has(`${t}.cs`) && ((qualifier && CS_MEMBERS.has(t) && view.ctl)
      // a `using static NS.T;` of this very type names its namespace too (recorded as `NS.T`)
      || (CS_FW_NS.get(t) ?? []).some((ns) => view.usings.has(ns) || view.usings.has(`${ns}.${t}`)));
    view.memo.set(key, v);
    return v;
  };
  /** XW37C (review item 5): what is known about PHP namespaces, read once. `project`: namespaces the project declares
   *  (its composer.json PSR-4 / PSR-0 keys and every `namespace X;` line of its own .php files, within the .php file cap
   *  and the work budget). `lib`: positive evidence of library code (composer.lock package autoload keys, the vendors and
   *  package names of composer.json require / require-dev). All lower-case (PHP names are case-insensitive), each
   *  prefix ending in a backslash.
   *  XW39 (0.2.10 item 4): only the VENDOR half of a require is evidence (`acme/widgets` says nothing about a `Widgets\`
   *  namespace). `partial`: a .php file past the cap or the work budget, or one that could not be read, was not scanned
   *  for its `namespace` line, so the project list may miss a namespace: phpLib then trusts only exact composer.lock
   *  package prefixes (no vendor heuristics). */
  /** W11G-3 (list item 50): `psr` is every composer.json `autoload` / `autoload-dev` PSR-4 and PSR-0 entry (the prefix in
   *  its exact case, its folders relative to the project root), `files` every `autoload.files` path, `psrBroken` a
   *  composer.json that could not be read (skipped, past the work budget, unparsable): its map is unknown */
  let phpNsInfo: { project: PfxTrie; lib: PfxTrie; vendors: Set<string>; partial: boolean; unscanned: Set<string>; skippedOwn: boolean; psr: PsrEntry[]; files: string[]; psrBroken: boolean; classmap: boolean } | null = null;
  const pfx = (k: string) => { const t = k.replace(/^\\+/, "").toLowerCase(); return t && !t.endsWith("\\") ? `${t}\\` : t; };
  /** W12C (list 51, REVIEW-XW-PR45 LOW): Composer's vendor folder, anchored: `<folder of a composer.json>/vendor/` plus the
   *  root `vendor/` (a subset of main's `(^|/)vendor/`: never quieter; `config.vendor-dir` is not read, so such a folder is
   *  still project code, as on main). A project folder named vendor anywhere else (`app/vendor/helpers.php`) is
   *  project code: skipped, it voids the lock prefixes and lists, as any other project file. Was quiet */
  // W12C-2 (AUTO-SEC-W12C 5): the same anchored rule as the reader (vendor.ts, shared with files.ts), over the read AND the
  // skipped paths (a skipped package composer.json still makes its vendor folder Composer's, as in the reader)
  let vendorRoots: string[] | null = null;
  const isVendor = (p: string): boolean => inVendorRoots(p, (vendorRoots ??= composerVendorRoots([...paths, ...skippedPaths], textOf)));
  const phpNs = () => {
    if (phpNsInfo) return phpNsInfo;
    // XW39B (review XW39 2, 3): `unscanned` holds the lower-case basenames of project .php files whose `namespace` line was
    // never read (skipped by the reader, past the cap or the budget, unreadable)
    const info = (phpNsInfo = { project: new PfxTrie(), lib: new PfxTrie(), vendors: new Set<string>(), partial: truncated, unscanned: new Set<string>(), skippedOwn: truncated, psr: [] as PsrEntry[], files: [] as string[], classmap: false, psrBroken: skippedPaths.some((p) => /(^|\/)composer\.json$/.test(p) && !hasVendorSegment(p)) });
    // W11G (list item 14, decided): a project .php file the reader never read (outside vendor/) may declare any
    // namespace under any file name (`lib/helpers.php` holding `namespace Evil; class Base`): composer.lock prefixes then
    // carry no weight. Files the namespace scan passed over for its cap or budget keep the basename rule (their text
    // exists; voiding the lock for every app over the scan cap would list every framework base)
    // W11G-2 (c) (AUTO-SEC 3): a truncated listing certainly hides project files: the same rule (`skippedOwn: truncated`,
    // like item 15's Python rule for declared requirements). Was quiet
    for (const p of skippedPaths) if (p.endsWith(".php")) { info.partial = true; info.unscanned.add(baseOf(p).toLowerCase()); if (!isVendor(p)) info.skippedOwn = true; }
    const keys = (sec: unknown, out: PfxTrie) => { for (const kind of ["psr-4", "psr-0"]) { const o = (sec as Record<string, unknown> | null | undefined)?.[kind]; if (o && typeof o === "object") for (const k of Object.keys(o)) { const t = pfx(k); if (t) out.add(t); } } };
    // W11G-3 (c) (list item 8): the `namespace` scan has its own file and byte counters (MAX_XFILES / MAX_XBYTES): it no
    // longer spends the linker's work budget, so a big repo's later cross-file reads are not over_budget for it
    let n = 0, nsBytes = 0;
    for (const p of paths) {
      if (isVendor(p)) continue;
      // W12C-2 (AUTO-SEC-W12C 5): a composer.json / composer.lock inside ANY folder named vendor (a copied package's manifest,
      // `app/vendor/acme/composer.lock`) is no library evidence and no autoload map (as on main); own .php there is scanned
      if (/(^|\/)composer\.(json|lock)$/.test(p) && hasVendorSegment(p)) continue;
      if (p === "composer.json" || p.endsWith("/composer.json")) {
        // XW39C (review PR42 M3): each composer file's text is charged to the work budget; a composer.json past it may
        // hold project namespaces: the project list is then partial (no vendor heuristics)
        const ct = textOf(p) ?? "";
        work -= ct.length;
        if (work < 0) { info.partial = true; info.psrBroken = true; continue; }
        try {
          const j = JSON.parse(ct);
          keys(j?.autoload, info.project); keys(j?.["autoload-dev"], info.project);
          psrMap(dirOf(p), j?.autoload, info); psrMap(dirOf(p), j?.["autoload-dev"], info);
          for (const sec of [j?.require, j?.["require-dev"]]) for (const pkg of Object.keys(sec ?? {})) {
            const [v, nm] = pkg.toLowerCase().split("/");
            if (nm === undefined || !v) continue; // php, ext-*
            info.vendors.add(v.replace(/[-_.]/g, ""));
          }
        } catch { info.psrBroken = true; /* unparsable: no evidence, and no autoload map */ }
      } else if (p === "composer.lock" || p.endsWith("/composer.lock")) {
        // XW39C (review PR42 M3): a lock past the work budget is not read (less library evidence: listed, never quiet)
        const lt = textOf(p) ?? "";
        work -= lt.length;
        if (work < 0) continue;
        try {
          const j = JSON.parse(lt);
          // XW39B (review XW39 3): a `path` package is in-repo code: its prefixes are no library evidence
          for (const list of [j?.packages, j?.["packages-dev"]]) if (Array.isArray(list)) for (const pk of list) if (pk?.dist?.type !== "path") keys(pk?.autoload, info.lib);
        } catch { /* unparsable: no evidence */ }
      } else if (p.endsWith(".php")) {
        if (++n > MAX_XFILES || nsBytes > MAX_XBYTES) { info.partial = true; info.unscanned.add(baseOf(p).toLowerCase()); continue; }
        const t = textOf(p);
        if (t === undefined) { info.partial = true; info.unscanned.add(baseOf(p).toLowerCase()); continue; }
        nsBytes += t.length;
        for (const m of t.matchAll(/(?:^[ \t]*|[;{}][ \t\r\n]*)namespace[ \t]+\\?([A-Za-z_][\w\\]*)[ \t\r\n]*[;{]/gim)) info.project.add(pfx(m[1])); // XW39C M1: `NAMESPACE X;` too
      }
    }
    return info;
  };
  /** known vendor namespaces (first segment, lower-case): positive evidence of library code with no composer files */
  const PHP_VENDORS = new Set("illuminate symfony laravel doctrine guzzlehttp psr monolog carbon league composer phpunit mockery faker ramsey twig slim laminas zend cake yii livewire inertia spatie predis aws google stripe firebase nette pest sentry psy nunomaduro filament barryvdh intervention maatwebsite tymon lcobucci webmozart egulias brick nyholm".split(" "));
  /** a `use`d class name is library code only on positive evidence; a namespace the project declares is project code */
  const phpLib = (fq: string): boolean => {
    const lower = fq.replace(/^\\+/, "").toLowerCase(), info = phpNs();
    if (info.project.has(lower)) return false;
    // XW39B (review XW39 3): while partial, a composer.lock prefix covers the class only when no unscanned project file is
    // named after it (PSR-4 may map any folder: `<Class>.php` anywhere may be the project's own class)
    if (info.lib.has(lower)) return !(info.partial && (info.skippedOwn || info.unscanned.has(`${lower.slice(lower.lastIndexOf("\\") + 1)}.php`)));
    if (info.partial) return false;
    const seg = lower.split("\\")[0];
    return lower.includes("\\") && (PHP_VENDORS.has(seg) || info.vendors.has(seg.replace(/[-_.]/g, "")));
  };
  const skippedSet = new Set(skippedPaths);
  /** W11G-3 (AUTO-SEC 10): the PSR map indexed once per scan: per composer.json folder, PSR-4 and PSR-0 prefix -> folders
   *  (deduplicated). Past MAX_PSR_ENTRIES entries or MAX_PSR_DIRS folders for one prefix, the map is unknown (psrBroken:
   *  listed, never quiet). `files` (autoload files the listing holds) is filtered once */
  let psrIdx: { bases: { base: string; m4: Map<string, string[]>; m0: Map<string, string[]> }[]; files: string[] } | null = null;
  const psrIndex = () => {
    if (psrIdx) return psrIdx;
    const info = phpNs();
    const by = new Map<string, { base: string; m4: Map<string, string[]>; m0: Map<string, string[]> }>();
    let n = 0;
    for (const e of info.psr) {
      if (++n > MAX_PSR_ENTRIES) { info.psrBroken = true; break; }
      let b = by.get(e.base);
      if (!b) by.set(e.base, (b = { base: e.base, m4: new Map(), m0: new Map() }));
      const m = e.psr0 ? b.m0 : b.m4;
      let l = m.get(e.prefix);
      if (!l) m.set(e.prefix, (l = []));
      for (const d of e.dirs) { if (l.includes(d)) continue; if (l.length >= MAX_PSR_DIRS) { info.psrBroken = true; break; } l.push(d); }
    }
    return (psrIdx = { bases: [...by.values()], files: info.files.filter((p) => paths.has(p) || skippedSet.has(p)) });
  };
  /** W11G-3 (list item 50, HIGH): the project file(s) of a PHP class reached through Composer's autoloader (no require),
   *  the way Composer's ClassLoader finds it, per composer.json: PSR-4 prefixes longest first (each folder in order), the
   *  PSR-4 fallback, then PSR-0; prefixes match in their exact case (PHP names are never folded here: list item 52).
   *  AUTO-SEC 7 (HIGH): each composer.json (a monorepo's packages) is asked on its own and every distinct file found is
   *  followed: one package's harmless class never hides another's of the same name. Never quiet: an unreadable map
   *  (psrBroken: a skipped / unparsable / over-budget composer.json, a value of an unknown shape, past the index caps), a
   *  candidate the reader skipped, or, in a truncated listing, a candidate absent before the one found is "unresolved"
   *  (AUTO-SEC 9). Each probe is charged to the work budget ("over_budget" once spent, AUTO-SEC 10). A class found nowhere
   *  is "unresolved" when `strict`; not strict (an unqualified name of the file's own namespace) it is "unresolved" when the
   *  listing is truncated, a `classmap` may hold it or the file declares more than one namespace (`multiNs`), else null
   *  (the usual reading) */
  const phpClassFile = (fq: string, strict: boolean, multiNs = false): Target[] | "unresolved" | "over_budget" | null => {
    const info = phpNs(), idx = psrIndex();
    if (work < 0) return "over_budget";
    if (info.psrBroken) return "unresolved";
    const cls = fq.replace(/^\\+/, ""), i = cls.lastIndexOf("\\"), name = cls.slice(i + 1);
    const pre: string[] = [];
    for (let k = cls.indexOf("\\"); k >= 0 && k <= i; k = cls.indexOf("\\", k + 1)) pre.push(cls.slice(0, k + 1));
    pre.reverse().push("");
    const out: Target[] = [];
    for (const b of idx.bases) {
      // W11G-4 (review F4, LOW): each base costs its prefix probes (PSR-4 and PSR-0, one Map get per prefix)
      if ((work -= 1 + 2 * pre.length) < 0) return "over_budget";
      let got: string | null = null;
      probe: for (const psr0 of [false, true]) for (const p of pre) {
        const dirs = (psr0 ? b.m0 : b.m4).get(p);
        if (!dirs) continue;
        const rel = psr0 ? `${cls.slice(0, i + 1).replace(/\\/g, "/")}${name.replace(/_/g, "/")}.php` : `${cls.slice(p.length).replace(/\\/g, "/")}.php`;
        for (const d of dirs) {
          if (--work < 0) return "over_budget";
          const c = join(b.base, `${d}/${rel}`);
          if (c === null) continue;
          if (paths.has(c)) { got = c; break probe; }
          if (skippedSet.has(c) || truncated) return "unresolved";
        }
      }
      if (got !== null && !out.some((t) => t.path === got)) out.push({ path: got, name });
    }
    if (out.length) return out;
    return strict || truncated || info.classmap || multiNs ? "unresolved" : null;
  };

  function parse(hf: HelperFile, path: string, lang: SinkLang): Links {
    const L: Links = { bare: new Map(), ns: new Map(), star: [], siblings: [], nsNames: new Set(), unresolvedStar: false, libNames: new Set(), phpUses: new Map(), phpNamespaced: false, unknownNames: new Set(), phpUseBad: false, phpCls: new Map(), phpFn: new Map(), phpFileNs: "", phpNsAll: [], phpUsesExact: new Set(), phpFnLower: new Set(), phpCaseOnly: new Set(), phpCaseHead: new Set(), phpOwnClasses: new Set() };
    const { code, masked } = hf;
    const addBare = (local: string, t: Target[] | "unresolved") => { if (/^[A-Za-z_$][\w$]*$/.test(local)) { L.bare.set(local, t); L.nsNames.add(local); } };
    const addNs = (local: string, t: string[] | "unresolved") => { if (/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/.test(local)) { L.ns.set(local, t); L.nsNames.add(local); } };
    if (lang === "js") {
      const names = (clause: string, file: string | "unresolved") => {
        for (const part of clause.split(",")) {
          const m = /^\s*(?:type\s+)?([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(part);
          if (m && !/^\s*type\s/.test(part)) addBare(m[2] ?? m[1], file === "unresolved" ? file : [{ path: file, name: m[1] }]);
        }
      };
      const reqNames = (clause: string, file: string | "unresolved") => {
        for (const part of clause.split(",")) {
          const m = /^\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*$/.exec(part);
          if (m) addBare(m[2] ?? m[1], file === "unresolved" ? file : [{ path: file, name: m[1] }]);
        }
      };
      /** XW37B (review item 1): the names a library (dependency / Node built-in) import binds: a base class named by one
       *  runs library code (`extends EventEmitter`), never listed */
      const libClause = (clause: string) => {
        for (const n of clause.replace(/\b(?:type|as)\b|[{}*,:]/g, " ").split(/\s+/)) if (/^[A-Za-z_$][\w$]*$/.test(n)) L.libNames.add(n);
      };
      for (const m of jsImports(code, masked)) {
        const f = jsResolve(path, m.spec);
        if (f === null) { libClause(m.clause); continue; }
        let clause = m.clause.trim();
        const br = /\{([^}]*)\}/.exec(clause);
        if (br) { names(br[1], f); clause = clause.replace(br[0], ""); }
        const ns = /\*\s*as\s+([A-Za-z_$][\w$]*)/.exec(clause);
        if (ns) { addNs(ns[1], f === "unresolved" ? f : [f]); clause = clause.replace(ns[0], ""); }
        const d = /^\s*([A-Za-z_$][\w$]*)\s*,?\s*$/.exec(clause);
        if (d) addBare(d[1], f === "unresolved" ? f : [{ path: f, name: "default" }]);
      }
      for (const m of code.matchAll(/\bexport\s+(?:\{([^}]{0,2000})\}|\*(?:\s+as\s+([A-Za-z_$][\w$]*))?)\s*from\s*(["'])([^"'\n]{1,500})\3/g)) {
        if (!live(masked, m.index!)) continue;
        const f = jsResolve(path, m[4]);
        if (f === null) continue;
        if (m[1] !== undefined) names(m[1], f);
        else if (m[2]) addNs(m[2], f === "unresolved" ? f : [f]);
        else if (f !== "unresolved") L.star.push(f);
        else L.unresolvedStar = true;
      }
      for (const m of code.matchAll(/\b(?:const|let|var)\s+(\{[^}]{0,2000}\}|[A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*(["'])([^"'\n]{1,500})\2\s*\)/g)) {
        if (!live(masked, m.index!)) continue;
        const f = jsResolve(path, m[3]);
        if (f === null) { libClause(m[1]); continue; }
        if (m[1].startsWith("{")) reqNames(m[1].slice(1, -1), f);
        else { addNs(m[1], f === "unresolved" ? f : [f]); addBare(m[1], f === "unresolved" ? f : [{ path: f, name: "default" }]); }
      }
    } else if (lang === "python") {
      for (const m of masked.matchAll(/^[ \t]*from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(\([^)]{0,4000}\)|[^\n#]{1,2000})/gm)) {
        const dots = m[1].length, mod = m[2];
        let base: string | null = dirOf(path);
        for (let i = 1; i < dots && base !== null; i++) base = base === "" ? null : dirOf(base);
        const file = dots ? (base === null ? "unresolved" : mod ? (pyMod(base, mod) ?? "unresolved") : (pyMod(base, "__init__") ?? null)) : mod ? pyAbs(path, mod) : null;
        // XW37C: `from flask.views import MethodView` (no project module): the names it binds are library code
        // XW39 (0.2.10 item 6): only when the module is in the standard library or a declared requirement
        // (requirements*.txt, pyproject.toml, setup.cfg, setup.py, Pipfile); a module whose first segment is a name of the
        // project's own files or folders is project code that could not be found: its names are "unresolved" (listed)
        // XW39B (XW39 leftover): stdlib / declared first; a project file or folder of the same name makes a name
        // "unresolved" only when the project module itself defines it. XW39B (review XW39 4): `*` from such a module is
        // an unresolved wildcard. XW39B (review XW39 6): names from an unknown module (neither) are never built-ins.
        if (file === null && !dots) {
          const top = mod.split(".")[0];
          const kind = PY_STDLIB.has(top) || pyDeclared(top) ? "lib" : firstSegs.has(top) ? "unresolved" : null;
          const own = kind === "lib" && firstSegs.has(top) ? pyOwnModule(mod) : [];
          for (const part of m[3].replace(/[()]/g, "").split(",")) {
            const n = /^\s*([A-Za-z_]\w*|\*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
            if (!n) continue;
            if (n[1] === "*") { if (kind === "unresolved" || own.length) L.unresolvedStar = true; continue; }
            const local = n[2] ?? n[1];
            if (kind === null) L.unknownNames.add(local);
            else if (kind === "lib" && !own.some((p) => pyDefines(p, n[1]))) {
              L.libNames.add(local);
              // W11G (list item 15, decided): past a truncated listing (> 20k files) a declared requirement may be the
              // project's own unlisted module: a base class from it is listed (never a built-in / library base); calls
              // keep the library reading (listing every library call that carries input would flood big repos)
              if (truncated && !PY_STDLIB.has(top)) L.unknownNames.add(local);
            }
            else addBare(local, "unresolved");
          }
          continue;
        }
        if (file === null && !(dots && !mod)) continue;
        const pkgDir = dots ? (base === null ? null : join(base, mod.split(".").join("/"))) : file && file !== "unresolved" && file.endsWith("/__init__.py") ? dirOf(file) : null;
        for (const part of m[3].replace(/[()]/g, "").split(",")) {
          const n = /^\s*([A-Za-z_]\w*|\*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
          if (!n) continue;
          if (n[1] === "*") { if (file && file !== "unresolved") L.star.push(file); else if (file === "unresolved") L.unresolvedStar = true; continue; }
          const local = n[2] ?? n[1];
          // `from . import db` / `from .pkg import mod`: a submodule is a module, called as `db.find(x)`
          const sub = pkgDir !== null ? pyMod(pkgDir, n[1]) : null;
          if (sub) { addNs(local, [sub]); continue; }
          if (file === null) continue;
          addBare(local, file === "unresolved" ? file : [{ path: file, name: n[1] }]);
        }
      }
      for (const m of masked.matchAll(/^[ \t]*import[ \t]+([\w.]+)(?:[ \t]+as[ \t]+([A-Za-z_]\w*))?[ \t]*$/gm)) {
        // XW33 item 3: `import a.b` is called as `a.b.f(x)`: the dotted name is the qualifier (and `a` the package)
        const f = pyAbs(path, m[1]);
        if (f === null) continue;
        addNs(m[2] ?? m[1], f === "unresolved" ? f : [f]);
        if (!m[2] && m[1].includes(".")) { const top = m[1].split(".")[0]; const t = pyAbs(path, top); if (t && t !== "unresolved" && !L.ns.has(top)) addNs(top, [t]); }
      }
    } else if (lang === "go") {
      L.siblings.push(...goPkgFiles(dirOf(path)).filter((p) => p !== path));
      const mod = goModule(dirOf(path));
      if (mod) {
        const block = (s: string) => { for (const m of s.matchAll(/(?:^|\n)[ \t]*(?:([A-Za-z_]\w*|\.)[ \t]+)?"([^"\n]{1,300})"/g)) one(m[1], m[2]); };
        const one = (alias: string | undefined, spec: string) => {
          if (spec !== mod.name && !spec.startsWith(mod.name + "/")) return;
          if (alias === "_") return; // a blank import binds no name
          const dir = join(mod.root, spec.slice(mod.name.length + 1));
          const fs = dir === null ? [] : goPkgFiles(dir);
          // XW33 item 4: a dot import puts the package's names in scope, like a wildcard
          if (alias === ".") { if (fs.length) L.star.push(...fs); else L.unresolvedStar = true; return; }
          // no alias: the name is the target's `package X` clause (`.../v2` or `go-utils` may declare `package utils`)
          let local = alias;
          if (!local) for (const p of fs) { const pk = /^[ \t]*package[ \t]+([A-Za-z_]\w*)/m.exec(textOf(p) ?? "")?.[1]; if (pk) { local = pk; break; } }
          if (!local) {
            // unreadable: the last path segment, and (Go's convention for `/v2`) the one before a version suffix
            const segs = spec.split("/"), last = segs[segs.length - 1];
            local = /^v\d+$/.test(last) && segs.length > 1 ? segs[segs.length - 2] : last;
            local = local.replace(/^go-/, "").replace(/[^\w]/g, "_");
          }
          addNs(local, fs.length ? fs : "unresolved");
        };
        for (const m of code.matchAll(/\bimport[ \t]*\(([^)]{0,20000})\)/g)) if (live(masked, m.index!)) block("\n" + m[1]);
        for (const m of code.matchAll(/\bimport[ \t]+(?:([A-Za-z_]\w*|\.)[ \t]+)?"([^"\n]{1,300})"/g)) if (live(masked, m.index!)) one(m[1], m[2]);
      }
    } else if (lang === "php") {
      for (const m of code.matchAll(/\b(?:require|include)(?:_once)?\b[ \t(]*(?:__DIR__[ \t]*\.[ \t]*)?(["'])([^"'\n]{1,300})\1/g)) {
        if (!live(masked, m.index!)) continue;
        const rel = m[2].replace(/^\//, "");
        const f = [join(dirOf(path), rel), norm(rel)].find((p) => p !== null && paths.has(p));
        if (f) L.siblings.push(f);
        // XW33 item 2: a project file that cannot be read (never Composer's vendor/ autoloader: a library)
        // W12C-2 (AUTO-SEC-W12C 5): Composer's vendor folder by the anchored rule (vendor.ts): a skipped or missing
        // `app/vendor/helpers.php` is project code that cannot be read (was: any path with vendor/ in it, quiet)
        else if (!/autoload/.test(rel)) {
          const rp = join(dirOf(path), rel);
          if (!(rp !== null ? isVendor(rp) : /(^|\/)vendor\//.test(rel))) L.unresolvedStar = true;
        }
      }
      // XW37B (review item 1) + XW37C (item 5): `use Vendor\Pkg\Base;` names a library class only on positive evidence
      // (phpLib): a base class imported so runs library code, never listed. Any other namespace (a project namespace, or
      // one nothing shows to be a dependency) stays unknown: listed when it cannot be read
      // XW39B (review XW39 5): the whole clause of every statement-level `use` (brace depth 0, or 1 inside a braced
      // `namespace X { }`; never a trait `use A, B { ... }` in a class body, never a closure's `use ($x)`): comma lists,
      // `as` aliases, brace groups (a trailing comma allowed), `use function` / `use const` (bind no class). A clause
      // that cannot be parsed sets phpUseBad: an unqualified base in this file is then never taken for a library or
      // built-in class
      // W11G-3 (list item 50, HIGH): a class or function `use`d from a namespace that is not library code (phpLib) is
      // bound for Composer's autoloader (phpCls / phpFn, resolved on first use: PSR-4 / PSR-0 for a class, autoload
      // `files` for a function). Classes and functions are separate symbol tables in PHP: a class binding is read only
      // after `new`, before `::` and for a base class, never for a plain call. A global class (`use Exception;`) is left
      // to the built-in / library reading. Was silent (no require: nothing resolved the name)
      // W11G-4 (AUTO-SEC 19): at most PHP_BIND_CAP candidates per short name (the includes() check stays bounded). W11G-5
      // (PARKED, XWATCH list 55): past the cap a name is no longer marked "unresolved" (that silenced a zero-arg call main
      // follows through a require, REVIEW-XW-PR46-R2 R4); the extra names are not bound and the pool still answers
      const bindPhp = (map: Map<string, string[]>, local: string, fq: string) => {
        const g = fq.replace(/^\\+/, ""); const l = map.get(local);
        if (!l) map.set(local, [g]);
        // W12C (list 55): past the cap the short name is marked (phpCaseOnly): it keeps its own reading (the pool, the names
        // bound so far) and is listed too when the call carries input, never answered "unresolved" in place of the pool
        else if (!l.includes(g)) { if (l.length >= PHP_BIND_CAP) L.phpCaseOnly.add(`${map === L.phpCls ? "class" : ""}\0${local}`); else l.push(g); }
      };
      const one = (fq: string, alias?: string) => {
        const local = alias ?? fq.split("\\").pop()!;
        if (local) { L.phpUses.set(local.toLowerCase(), fq.replace(/^\\+/, "")); L.phpUsesExact.add(local); }
        if (!phpLib(fq)) { if (local && fq.replace(/^\\+/, "").includes("\\")) bindPhp(L.phpCls, local, fq); return; } // XW37C (review item 5): positive evidence only
        if (local) L.libNames.add(local);
      };
      const fn = (fq: string, alias?: string) => {
        const local = alias ?? fq.split("\\").pop()!;
        if (local) { L.phpFnLower.add(local.toLowerCase()); L.phpUsesExact.add(`\0${local}`); }
        if (local && fq.replace(/^\\+/, "").includes("\\") && !phpLib(fq)) bindPhp(L.phpFn, local, fq);
      };
      const ITEM = /^\\?([A-Za-z_][\w\\]*?)(?:[ \t\r\n]+as[ \t\r\n]+([A-Za-z_]\w*))?$/i; // XW39C (review PR42 M1): PHP keywords ignore case (`AS`)
      const stack: boolean[] = []; // per open brace: opened by `namespace X {`
      let at = 0;
      // the regex only finds the keyword; the clause is read by hand up to its `;` (one level of `{ }`; past it, or with
      // no `;`, the use is unparsable) and the search resumes after it: each character is read at most twice (a pattern
      // that read the clause too was quadratic on `use{}use{}...` with no `;`). XW39C (review PR42 H2): no length cap (a
      // valid 8k-character group was unparsable, and the scan is linear)
      const USE = /(?<=^|[;{}])[ \t\r\n]*use(?![\w$])/gi; // XW39C (review PR42 M1): `USE`, `Use` too
      for (let m = USE.exec(masked); m; m = USE.exec(masked)) {
        const kw = USE.lastIndex - 3;
        for (; at < kw; at++) {
          const c = masked[at];
          if (c === "{") stack.push(nsBrace(masked, at));
          else if (c === "}") stack.pop();
        }
        if (stack.length > 1 || (stack.length === 1 && !stack[0])) continue;
        const from = USE.lastIndex, lim = masked.length;
        let e = from, depth = 0, ok = false;
        for (; e < lim; e++) {
          const c = masked[e];
          if (c === "{") { if (++depth > 1) break; }
          else if (c === "}") { if (--depth < 0) break; }
          else if (c === ";" && depth === 0) { ok = true; break; }
        }
        USE.lastIndex = Math.max(from, ok ? e + 1 : e);
        if (!ok) { L.phpUseBad = true; continue; }
        let clause = masked.slice(from, e).trim();
        // W11G-3: `use function A\f;` (and `use function A\{f, g}`) binds functions for the autoloader; `use const` nothing
        const uk = /^(function|const)(?![\w$])/i.exec(clause);
        const kind = uk ? uk[1].toLowerCase() : "class";
        if (kind === "const") continue;
        if (uk) clause = clause.slice(uk[0].length).trim();
        const bind = (k: string, fq: string, alias?: string) => { if (k === "class") one(fq, alias); else if (k === "function") fn(fq, alias); };
        for (const raw of splitTop(clause)) {
          const s = raw.trim();
          const g = /^\\?([A-Za-z_][\w\\]*?)\\[ \t\r\n]*\{([^{}]*)\}$/.exec(s);
          if (g) {
            for (const part of g[2].split(",")) {
              let p = part.trim();
              if (!p) continue; // a trailing comma
              // a function / const inside a class group (`use A\{B, function f}`) binds no class
              const pk = /^(function|const)[ \t\r\n]+/i.exec(p);
              const k = pk ? pk[1].toLowerCase() : kind;
              if (pk) p = p.slice(pk[0].length);
              const q = ITEM.exec(p);
              if (q) bind(k, `${g[1]}\\${q[1]}`, q[2]); else if (k === "class") L.phpUseBad = true;
            }
            continue;
          }
          const q = ITEM.exec(s);
          if (q) bind(kind, q[1], q[2]); else if (kind === "class") L.phpUseBad = true;
        }
      }
      L.phpNamespaced = /(?:^|[;{}])[ \t\r\n]*namespace[ \t]+\\?[A-Za-z_]/i.test(masked); // XW39C M1: any case
      // W11G-3 (AUTO-SEC 9): every namespace the file declares (a file with two sets phpNsAll.length > 1: its unqualified
      // and relative names are not placed by the first one alone) and the classes it declares itself (exact-case names)
      // W11G-4 (AUTO-SEC 13): the unnamed global block `namespace { }` counts as the namespace "" (a file holding it and a
      // named namespace is a file of two namespaces); AUTO-SEC 15: deduplicated with a Set and capped (two are enough)
      L.phpNsAll = phpNamespaces(masked);
      L.phpFileNs = L.phpNsAll[0] ?? "";
      for (const m of masked.matchAll(/(?<![\w$:>])(?:class|trait|interface|enum)[ \t\r\n]+([A-Za-z_]\w*)/gi)) L.phpOwnClasses.add(m[1]);
      // W11G-3 (list item 50): a qualified name (`new \App\Pinger($h)`, `\App\Pinger::run($h)`, `Models\User::find($h)`,
      // `\App\run_ping($h)`) is bound under its last name (the follower asks for that name), resolved as PHP does: a
      // leading `\` is global, a first segment the file `use`s is that namespace, `namespace\X` and any other name are
      // relative to the file's own namespace
      // Qualified parents keep their full lookup name, so a bare alias cannot stand for another parent.
      for (const pattern of [
        /(?<![\w$\\>:])(?:([nN][eE][wW])[ \t\r\n]+)?(\\?[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)+)[ \t\r\n]*(\(|::)/g,
        /\b(extends)[ \t\r\n]+(\\[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)*|[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)+)(?![\w\\])/gi,
      ]) for (const m of masked.matchAll(pattern)) {
        const n = m[2];
        const isBase = m[1]?.toLowerCase() === "extends";
        let fq: string;
        if (n.startsWith("\\")) fq = n.slice(1);
        else {
          const [h, ...rest] = n.split("\\");
          // W11G-3 (AUTO-SEC 8): the first segment matches a `use` in its exact case (names are never folded, list item
          // 52); one that matches a `use` only in another case is left unbound (main's reading). W11G-5 (PARKED, XWATCH list
          // 55): it no longer marks the short name "unresolved" for the whole file (REVIEW-XW-PR46-R2 R2)
          const nsKw = h.toLowerCase() === "namespace";
          const u = nsKw ? L.phpFileNs : L.phpUsesExact.has(h) ? L.phpUses.get(h.toLowerCase()) : undefined;
          // W12C (list 55): it marks the short name (phpCaseOnly: its own reading is kept, the call is listed too when it
          // carries input), never "unresolved" in place of the pool
          if (u === undefined && !nsKw && L.phpUses.has(h.toLowerCase())) { const ck = `${m[1] || m[3] === "::" ? "class" : ""}\0${isBase ? n : n.slice(n.lastIndexOf("\\") + 1)}`; L.phpCaseOnly.add(ck); L.phpCaseHead.add(ck); continue; }
          // W11G-4 (AUTO-SEC 12-15): a file of several namespaces is listed whole by phpAuto (each call's section is not
          // tracked): nothing is bound here (no per-namespace expansion to charge)
          if (L.phpNsAll.length > 1) { const mp = m[1] || m[3] === "::" ? L.phpCls : L.phpFn, sn = isBase ? n : n.slice(n.lastIndexOf("\\") + 1); if (!mp.has(sn)) mp.set(sn, [n]); continue; } // AUTO-SEC 19: the lookup name once
          fq = u !== undefined ? [u, ...rest].filter(Boolean).join("\\") : L.phpFileNs ? `${L.phpFileNs}\\${n}` : n;
        }
        if ((!isBase && !fq.includes("\\")) || phpLib(fq)) continue;
        // A qualified parent must not borrow a bare `use` alias with the same short name.
        bindPhp(m[1] || m[3] === "::" ? L.phpCls : L.phpFn, isBase ? n : fq.slice(fq.lastIndexOf("\\") + 1), fq);
      }
    } else if (lang === "dotnet") {
      // XW37 (item 27): `using static App.Net;` puts Net's members in scope like a wildcard; a project type named before
      // a call (`Net.RunPing(h)`) is a namespace to its files. A type this file declares itself is left to the same-file
      // reader (a partial class elsewhere is then not read: its calls stay with the same-file rules)
      const own = new Set<string>();
      for (const m of masked.matchAll(CS_TYPE)) own.add(m[1]);
      const fileUsings = new Set<string>();
      for (const m of masked.matchAll(/(?<=^|[;{}])[ \t\r\n]*(?:global[ \t]+)?using[ \t]+(?:static[ \t]+)?(?:global::)?([A-Za-z_][\w.]*)[ \t]*;/g)) fileUsings.add(m[1]);
      for (const m of masked.matchAll(/\busing[ \t]+static[ \t]+(?:global::)?([A-Za-z_][\w.]*)[ \t]*;/g)) {
        const t = m[1].split(".").pop()!;
        const fs = own.has(t) ? undefined : csTypeFiles(t)?.filter((p) => p !== path);
        if (fs?.length) L.star.push(...fs);
        // XW37B (review item 3): a type the partial table does not hold may be a project type whose members are now in
        // scope: a name found nowhere is listed (never a System / Microsoft type)
        // XW39 (item 2): a framework type only when the `using static` names its framework namespace
        else if (!own.has(t) && !fs && csPartial && !/^(?:System|Microsoft)\./.test(m[1]) && !(CS_FW_NS.get(t) ?? []).includes(m[1].slice(0, Math.max(0, m[1].lastIndexOf("."))))) L.unresolvedStar = true;
      }
      // XW37B (item 31): a partial class this file declares has its other parts in other files: their members are in scope
      for (const m of masked.matchAll(/(?<![\w$.])partial[ \t]+(?:class|struct|record|interface)[ \t]+([A-Za-z_]\w*)/g)) {
        for (const p of csTypeFiles(m[1]) ?? []) if (p !== path && !L.star.includes(p)) L.star.push(p);
      }
      // XW37B (item 31): a field, property, constructor or primary-constructor parameter typed by a project type
      // (`private readonly Svc _svc;`, `public C(ISvc svc)`): calls on it (`_svc.RunPing(h)`) reach that type's files and,
      // for an interface or base, the files of the classes deriving from it; a method found in none is listed
      // XW37C (review items 4, 8, 9): every type a name is declared with (a set: `Other s` in one method, `Svc s` a field)
      // is looked up in the project's type table FIRST (a project class named `Logger` / `Options` is project code; the
      // framework list only keeps a type the table does not hold from being listed); the union of the project types'
      // files is linked. A type the table does not hold while the table is partial (past the .cs cap, the work budget, an
      // unreadable file) may be a project type: the name is "unresolved" (listed), unless a known framework type
      csTypeFiles(""); // the table (and csPartial) is read before any decision below
      let view: CsView | undefined;
      const fw = (t: string, qualifier: boolean) => csFramework(t, (view ??= csView(path, masked, fileUsings)), qualifier);
      const vars = new Map<string, Set<string>>();
      for (const m of masked.matchAll(/(?<![\w$.])([A-Z]\w*)(?:[ \t]*<[^<>;{}()]{0,200}>)?\??[ \t]+(_?[A-Za-z_]\w*)[ \t]*(?=[;=,){])/g)) {
        if (m[1] === m[2]) continue;
        let s = vars.get(m[2]); if (!s) vars.set(m[2], (s = new Set())); s.add(m[1]);
      }
      for (const [v, ts] of vars) {
        const all: string[] = [];
        let unres = false;
        for (const t of ts) {
          if (own.has(t)) continue;
          const fs = csTypeFiles(t);
          if (fs) { for (const p of [...fs, ...(csImpl.get(t) ?? [])]) if (p !== path && !all.includes(p)) all.push(p); continue; }
          if (fw(t, false)) continue;
          if (csPartial) unres = true;
        }
        // XW39 (0.2.10 item 1): a type the partial table missed beside known project types: the call is listed
        // ("unresolved" on the receiver) AND the known types' files join the wildcard pool, so a method they define is
        // still followed (the known files were dropped)
        if (unres) { if (!L.ns.has(v)) addNs(v, "unresolved"); for (const f of all) if (!L.star.includes(f)) L.star.push(f); continue; }
        if (!all.length) continue;
        if (!L.ns.has(v)) addNs(v, all);
        for (const f of all) if (!L.star.includes(f)) L.star.push(f);
      }
      // a fully qualified (`App.Net.RunPing(h)`, `global::App.Net.RunPing(h)`) or generic (`Net.Run<string>(h)`) call
      // is reached by its method name: the type's files join the wildcard pool (a same-named method elsewhere is
      // followed too: fail closed, as for same-file C# names)
      const pooled = new Set<string>();
      for (const m of masked.matchAll(/(?<![\w$])([A-Za-z_]\w*)[ \t]*\.[ \t]*[A-Za-z_]\w*[ \t]*[(<]/g)) {
        if (own.has(m[1])) continue;
        const fs = csTypeFiles(m[1])?.filter((p) => p !== path);
        if (!fs?.length) continue;
        const pre = masked[m.index! - 1];
        if (pre !== "." && pre !== ":" && pre !== ">" && !L.ns.has(m[1]) && masked[m.index! + m[0].length - 1] === "(") addNs(m[1], fs);
        if (!pooled.has(m[1])) { pooled.add(m[1]); for (const f of fs) if (!L.star.includes(f)) L.star.push(f); }
      }
      // XW37B (review item 3): the type table is partial: a PascalCase qualifier `Type.Method(` that is not in it, not a
      // type of this file, not a variable and not a framework type may be a project type the table missed: listed
      if (csPartial) for (const m of masked.matchAll(/(?<![\w$.>:])([A-Z]\w*)[ \t]*\.[ \t]*[A-Za-z_]\w*[ \t]*\(/g)) {
        if (own.has(m[1]) || vars.has(m[1]) || L.ns.has(m[1]) || fw(m[1], true) || csTypeFiles(m[1])) continue;
        addNs(m[1], "unresolved");
      }
    } else if (lang === "ruby") {
      for (const m of code.matchAll(/\brequire_relative[ \t(]*(["'])([^"'\n]{1,300})\1/g)) {
        if (!live(masked, m.index!)) continue;
        const s = join(dirOf(path), m[2]);
        const f = s === null ? undefined : [s, `${s}.rb`].find((p) => paths.has(p));
        if (f) L.siblings.push(f);
        else L.unresolvedStar = true; // XW33 item 2

      }
    }
    return L;
  }

  const linked = new WeakSet<HelperFile>();
  const linksOf = new WeakMap<HelperFile, () => Links>();
  /** a name declared in a file other than as a function the index reads (a class, a type, a value binding): the
   *  follower decides (a type is inert, a value is listed) */
  const declCache = new WeakMap<HelperFile, Set<string>>();
  /** W13A-2 (AUTO-SEC-W13A 3): per pool file, lower-cased class-like and top-level function names -> their exact spellings */
  const declares = (f: HelperFile, name: string, lang?: SinkLang): boolean => {
    let set = declCache.get(f);
    if (!set) { work -= f.masked.length; declCache.set(f, (set = declaredNames(f.masked, lang))); }
    return set.has(name);
  };
  /** W11G-4 (AUTO-SEC 11): what a PHP file opened for an autoload match declares: its namespaces (phpNamespaces) and its
   *  class-like names (class / trait / interface / enum, exact case), read once per file and charged to the work budget */
  const phpDeclCache = new WeakMap<HelperFile, { ns: string[]; classes: Set<string>; fns: Set<string> }>();
  const phpDecl = (f: HelperFile): { ns: string[]; classes: Set<string>; fns: Set<string> } => {
    let d = phpDeclCache.get(f);
    if (!d) {
      work -= f.masked.length;
      const classes = new Set<string>();
      for (const m of f.masked.matchAll(/(?<![\w$:>])(?:class|trait|interface|enum)[ \t\r\n]+([A-Za-z_]\w*)/gi)) classes.add(m[1]);
      phpDeclCache.set(f, (d = { ns: phpNamespaces(f.masked), classes, fns: phpFunctions(f.masked) }));
    }
    return d;
  };
  /** W13A-F3 (AUTO-SEC-W13A A13): a file's class-like and function declarations lower-cased (lower -> exact spellings),
   *  built once per file for the scan (each declaration charged one work unit, on top of phpDecl's one read) */
  const lowDeclCache = new WeakMap<HelperFile, { cls: Map<string, string[]>; fn: Map<string, string[]> }>();
  const lowDecl = (f: HelperFile): { cls: Map<string, string[]>; fn: Map<string, string[]> } => {
    let e = lowDeclCache.get(f);
    if (!e) {
      const d = phpDecl(f), put = (m: Map<string, string[]>, x: string) => { const k = x.toLowerCase(); let a = m.get(k); if (!a) m.set(k, (a = [])); if (!a.includes(x)) a.push(x); };
      e = { cls: new Map(), fn: new Map() };
      for (const x of d.classes) put(e.cls, x);
      for (const x of d.fns) put(e.fn, x);
      work -= d.classes.size + d.fns.size;
      lowDeclCache.set(f, e);
    }
    return e;
  };
  /** XW33 item 2: the files reachable through wildcards / same-package / required files that hold `name`, following
   *  their own wildcards (a barrel of barrels, an include of an include), each file once. */
  const poolSearch = (pool: string[], name: string, lang: SinkLang, seen: Set<string>, depth: number, acc: { found: { file: HelperFile; name: string }[]; unres: boolean }): "over_budget" | "unresolved" | null => {
    for (const p of pool) {
      if (seen.has(p)) continue;
      seen.add(p);
      if (--work < 0) return "over_budget";
      const f = open(p, lang);
      if (typeof f === "string") return f;
      if (definesName(f, lang, name) || declares(f, name, lang)) { acc.found.push({ file: f, name }); continue; }
      if (work < 0) return "over_budget";
      const sub = linksOf.get(f)?.();
      if (!sub) continue;
      // re-exported by name from yet another file: the follower takes that hop through this file's own link
      if (sub.bare.has(name)) { acc.found.push({ file: f, name }); continue; }
      if (sub.unresolvedStar) acc.unres = true;
      const next = [...sub.star, ...sub.siblings];
      if (next.length) {
        if (depth >= 6) { acc.unres = true; continue; }
        const r = poolSearch(next, name, lang, seen, depth + 1, acc);
        if (r) return r;
      }
    }
    return null;
  };
  return {
    attach(hf, path, lang) {
      if (linked.has(hf) || !["js", "python", "go", "php", "ruby", "dotnet"].includes(lang)) return;
      linked.add(hf);
      let L: Links | null = null;
      const get = () => (L ??= parse(hf, path, lang));
      linksOf.set(hf, get);
      // nsNames is read before any link call: parse now (cheap, linear regexes over one file)
      hf.nsNames = get().nsNames;
      // XW37B (review item 1): a base class known to be library code: a name a library import binds (with
      // `extends ns.Base`, the namespace)
      // XW37C (review items 6, 10): a built-in CLASS (never the function list, never a name suffix) or a verified library
      // import; a project-declared class of any name is followed / listed
      hf.libBase = (name: string, ns?: string) => ns !== undefined ? get().libNames.has(ns)
        : lang === "php" ? phpLibBase(name)
        // XW39B (review XW39 6): a name an unknown Python import binds is never a built-in class
        : lang === "python" && get().unknownNames.has(name) ? false
        : isBuiltinClass(lang, name) || get().libNames.has(name);
      /** XW39 (0.2.10 item 5): a PHP base resolved as PHP does: `\\Name` is the global class (a built-in class, or a
       *  library on positive evidence); a name the file `use`s is that class (a built-in class only by a single-segment
       *  `use Name;`, else library only when phpLib accepts it); any other name in a namespaced file is a class of that
       *  (project) namespace, never a built-in; in a file with no namespace, a built-in class */
      const phpLibBase = (name: string): boolean => {
        const l = get();
        if (name.startsWith("\\")) { const g = name.replace(/^\\+/, ""); return g.includes("\\") ? phpLib(g) : isBuiltinClass("php", g); }
        // XW39B (review XW39 5) + XW39C (review PR42 H2): a `use` that could not be parsed may alias ANY first segment
        // (`use App\Helpers as Illuminate;` then `extends Illuminate\Routing\Controller`): only a fully qualified name
        // (above) is known
        if (l.phpUseBad) return false;
        const [head, ...rest] = name.split("\\");
        const u = l.phpUses.get(head.toLowerCase());
        if (u !== undefined) { const fq = [u, ...rest].join("\\"); return fq.includes("\\") ? phpLib(fq) : isBuiltinClass("php", fq); }
        if (l.phpNamespaced) return false;
        return rest.length ? phpLib(name) : isBuiltinClass("php", name);
      };
      /** the files in `ps` that define `name`; "over_budget" / "unresolved" when one cannot be opened */
      const definers = (ps: string[], name: string): HelperFile[] | "over_budget" | "unresolved" => {
        const out: HelperFile[] = [];
        for (const p of ps) {
          if (--work < 0) return "over_budget";
          const f = open(p, lang);
          if (typeof f === "string") return f;
          if (definesName(f, lang, name)) out.push(f);
        }
        return out;
      };
      /** W12C (list 54): targets that are followed AND listed when the call carries input (a fresh array: links are cached) */
      const mark = (t: { file: HelperFile; name: string }[], m: XMiss): XLink => Object.assign([...t], { unres: (t as { unres?: XMiss }).unres ?? m });
      /** W12C (list 55): a PHP name phpCaseOnly marks (past PHP_BIND_CAP qualified names, or a qualified head that matches a
       *  `use` only in another case) keeps its own reading and is listed too when the call carries input */
      const caseOnly = (v: XLink | undefined): XLink | undefined => v === undefined ? "unresolved" : typeof v === "string" ? v : mark(v, "unresolved");
      // cached per name: each import is resolved once per file (a handler with many calls stays linear)
      const cache = new Map<string, XLink | undefined>();
      hf.link = (name: string, ns?: string, kind?: "class"): XLink | undefined => {
        const k = `${kind ?? ""}\0${ns ?? ""}\0${name}`;
        if (cache.has(k)) return cache.get(k);
        let v = resolve(name, ns, kind);
        if (lang === "php" && ns === undefined && get().phpCaseOnly.has(`${kind ?? ""}\0${name}`)) v = caseOnly(v);
        // W13A (list 56): a qualified head that matches a `use` only in another case, with nothing found: listed even for a
        // zero-argument call
        if (v === "unresolved" && lang === "php" && ns === undefined && get().phpCaseHead.has(`${kind ?? ""}\0${name}`)) v = "case_only";
        // W13A (list 56, item 52): a PHP name found nowhere that a required / included file declares only in another case
        // (`RUN_PING()` next to `function run_ping`, `new pinger()` next to `class Pinger`): PHP binds it there, so it is
        // listed, even for a zero-argument call. The name is never folded to follow a target (REVIEW-XW-PR45-R2)
        // W13A-2 (AUTO-SEC-W13A 2): an "unresolved" name too (a case variant makes it listed even for a zero-argument call)
        if ((v === undefined || v === "unresolved") && lang === "php" && ns === undefined) { const pc = poolCase(name, kind); if (pc === "case_only" || (pc === "over_budget" && v === undefined)) v = pc; }
        // W13A-F (REVIEW-XW-PR51 A2): targets of which none declares the name in the asked kind (`new pinger()` next to a
        // required `function pinger` and a `class Pinger`): a case variant of that kind makes the call listed (targets still
        // followed: they are exact names, of the wrong kind)
        else if (Array.isArray(v) && v.length && (v.unres === undefined || v.unres === "unresolved") && lang === "php" && ns === undefined && v.every((t) => t.name === name)) {
          if (poolCase(name, kind, v) === "case_only") v = Object.assign([...v], { unres: "case_only" as XMiss });
        }
        cache.set(k, v);
        return v;
      };
      /** W13A-2 (list 56, AUTO-SEC-W13A 1 + 3): does a file the required / included pool reaches declare `name` only in another
       *  case, by kind (a class-like name for `new` / `X::`, a top-level function for a plain call)? Each pool file's
       *  lower-cased declarations are read once per pool (poolWalk); the walk is the pool's (depth 6, 256 files). A spent
       *  shared budget answers "over_budget" (listed when the call carries input, as main), a case variant or a walk cut
       *  short "case_only" (W13A-F2 A7) */
      const poolCase = (name: string, kind?: "class", targets?: { file: HelperFile; name: string }[]): "case_only" | "over_budget" | undefined => {
        // W13A-F (REVIEW-XW-PR51 A3, HIGH): the walk runs on its own scan-level budget (pcWork) with the shared work / file /
        // byte counters restored after it, as the autoload `files` search does (afWork); a spent shared budget stays over_budget.
        // W13A-F2 (AUTO-SEC-W13A A6): no walk only for a name PHP owns exactly (never an extension prefix: `mb_run_ping`
        // is a project name) and only in a file with no namespace (in a namespaced file `STRLEN()` / `new datetime()` may
        // be the namespace's own function or class, declared in any case)
        if (!get().phpNamespaced && (kind === "class" ? isBuiltinClass(lang, name) : isExactPhpBuiltin(name))) return undefined;
        if (work < 0) return "over_budget";
        return onCaseBudget(() => {
          // A2: a target that declares the name in the asked kind answers the call (no case question); read on pcWork
          if (targets?.some((t) => { const d = phpDecl(t.file); return kind === "class" ? d.classes.has(t.name) : d.fns.has(t.name); })) return undefined;
          const w = poolWalk(), low = name.toLowerCase();
          let found = false;
          // W13A-F3 (AUTO-SEC-W13A A13): each reached file's lower-cased index (built once per file, lowDecl) is asked for
          // this one name, one work unit per file; a spent budget is a walk cut short (listed, below)
          for (const f of w.files) {
            if (--work < 0) { w.incomplete = true; break; }
            // W13A-F4: the first variant answers (a case-only call is always listed: no file is read for proof)
            if ((kind === "class" ? lowDecl(f).cls : lowDecl(f).fn).get(low)?.some((x) => x !== name)) { found = true; break; }
          }
          // W13A-F2 (AUTO-SEC-W13A A7): a walk cut short (past 256 files, deeper than 6 levels, a spent budget) proves
          // nothing: fail CLOSED, listed even for a zero-argument call
          if (w.incomplete) return "case_only";
          return found ? "case_only" : undefined;
        });
      };
      /** W13A-F (A3): run `fn` on the case-only budget (pcWork); the shared work / file / byte counters are restored after it */
      const onCaseBudget = <T,>(fn: () => T): T => {
        const w0 = work, f0 = files, b0 = bytes;
        work = pcWork;
        try { return fn(); } finally { pcWork = work; work = w0; files = f0; bytes = b0; }
      };
      /** W13A-2 (list 56, AUTO-SEC-W13A 1 + 3): the declarations of every file the required / included pool reaches (and
       *  the file's own: W13A-F A5), lower-cased by kind (class / trait / interface / enum, newline-separated too: A1, and
       *  top-level functions), built from phpDecl (its one read of each file is the only byte charge).
       *  W13A-F2 (AUTO-SEC-W13A A9 / A7): walked ONCE per file, not once per name (a handler with many distinct names stays
       *  linear), and `incomplete` when the walk could not see the whole pool */
      /*  W13A-F3 (AUTO-SEC-W13A A13): the walk keeps only the files it reached; their lower-cased declarations come from
       *  lowDecl (one index per file for the whole scan, never rebuilt per walk).
       *  W13A-F3 (AUTO-SEC-W13A A12): ANY file of the pool the walk cannot read in full (missing, skipped, too large, past
       *  the caps, a blind file over 1 MiB) and any require / include that could not be placed (unresolvedStar, here or in
       *  a reached file) makes the walk incomplete: a variant may hide there, so nothing is proved (listed) */
      type PoolIx = { files: HelperFile[]; incomplete: boolean };
      let pw: PoolIx | undefined;
      const poolWalk = (): PoolIx => {
        if (pw) return pw;
        const w: PoolIx = (pw = { files: [], incomplete: false });
        const add = (f: HelperFile) => { if (f.blind) w.incomplete = true; else { lowDecl(f); w.files.push(f); } };
        if (hf.blind) w.incomplete = true; else add(hf);
        const l = get(), seen = new Set<string>([path]);
        if (l.unresolvedStar) w.incomplete = true;
        let q = [...l.star, ...l.siblings];
        for (let d = 0, n = 0; ; d++) {
          q = q.filter((p) => !seen.has(p));
          if (!q.length) break;
          // deeper than 6 levels with files still unseen (a require cycle leaves none): not the whole pool
          if (d > 6) { w.incomplete = true; break; }
          const next: string[] = [];
          for (const p of q) {
            if (seen.has(p)) continue;
            seen.add(p);
            if (++n > 256 || --work < 0) { w.incomplete = true; return w; }
            const f = open(p, lang);
            // a file past the scan's file / byte caps may declare the variant: not the whole pool
            if (typeof f === "string") { w.incomplete = true; continue; }
            add(f);
            if (work < 0) { w.incomplete = true; return w; }
            const sub = linksOf.get(f)?.();
            if (sub) { if (sub.unresolvedStar) w.incomplete = true; next.push(...sub.star, ...sub.siblings); }
          }
          q = next;
        }
        return w;
      };
      /** the files a wildcard / same-package / required file pool reaches that hold `name` */
      const poolFind = (name: string): XLink | undefined => {
        const l = get();
        const pool = [...l.star, ...l.siblings];
        if (!pool.length && !l.unresolvedStar) return undefined;
        const acc = { found: [] as { file: HelperFile; name: string }[], unres: l.unresolvedStar };
        const r = poolSearch(pool, name, lang, new Set([path]), 0, acc);
        // W12C (XWATCH list 54): PHP: a required file that holds the name is followed even when another required file
        // cannot be read (or the budget ran out after it), and the call is listed too when it carries input
        if (lang === "php" && acc.found.length && (r || acc.unres)) return mark(acc.found, r ?? "unresolved");
        if (r) return r;
        if (acc.found.length) return acc.found;
        return acc.unres && !isBuiltin(lang, name) ? "unresolved" : undefined;
      };
      /** W11G-3 (list item 50, HIGH): a PHP name bound for Composer's autoloader (a class or function `use`, a qualified
       *  name; for a class, an unqualified name of the file's own namespace whose PSR-4 file exists): its files. A name the
       *  autoload map cannot place may still be declared by a required / included file (the pool); found nowhere, it is
       *  "unresolved" (listed when the call carries input), never quiet. null: not bound, the usual reading */
      const phpAuto = (name: string, kind?: "class"): XLink | undefined | null => {
        const l = get();
        const fqs = (kind === "class" ? l.phpCls : l.phpFn).get(name);
        // W11G-4 (AUTO-SEC 12-15): in a file of several namespaces (the global `namespace { }` block counts) the section a
        // call sits in, and which section's `use` or qualified name applies to it, is not tracked: every class call and
        // every bound function call is listed, never answered by one section's binding
        // W11G-4 (AUTO-SEC 17): the require'd / included pool is searched first (main's reading: a required helper of that
        // name is followed); found nowhere, listed
        const useCase = !fqs && (kind === "class" ? !l.phpUsesExact.has(name) && l.phpUses.has(name.toLowerCase()) : l.phpFnLower.has(name.toLowerCase()) && !l.phpUsesExact.has(`\0${name}`));
        if (l.phpNsAll.length > 1 && (kind === "class" || fqs || l.phpFnLower.has(name.toLowerCase()))) {
          const pr = poolFind(name);
          // W13A-2 (AUTO-SEC-W13A 2): a name that matches a `use` only in another case is "case_only" here too
          return pr === "over_budget" || (Array.isArray(pr) && pr.length) ? pr : work < 0 ? "over_budget" : useCase ? "case_only" : "unresolved";
        }
        // W11G-3 (AUTO-SEC 8): names compare in their exact case on both sides (never folded: list item 52). A name that
        // matches a `use` only in another case is a name PHP may bind to that `use`: listed, never quiet.
        // W11G-6 (VERIFY-XW-PR46-R3 X2..X9b): the require'd / included pool is searched first (main's reading: a required
        // helper of that exact name is followed); only when the pool has no hit is the case-only name listed
        // W13A (XWATCH list 56, item 52): found nowhere, the case-only name is "case_only": listed even for a zero-argument
        // call (a helper that reads the request itself was quiet). Names are never folded to follow (REVIEW-XW-PR45-R2)
        if (useCase) {
          const pr = poolFind(name);
          // W13A-2 (AUTO-SEC 18): past the work budget the answer stays "over_budget" (listed when the call carries input)
          return pr === "over_budget" || (Array.isArray(pr) && pr.length) ? pr : work < 0 ? "over_budget" : "case_only";
        }
        // W11G-4 (F2, F3): the candidates are the bound names (a `use`, every qualified name of that short name) PLUS the
        // unqualified call's own resolution: the own-namespace class when no exact `use` names it (F3: `Sub\Pinger::run()`
        // no longer hides `new Pinger` of the file's namespace), and the require'd / included pool (below, always: F2's
        // global `new Pinger` next to `\Other\Pinger::run()`). Qualified targets are added, never used in its place
        const list: { fq: string; strict: boolean }[] = (fqs ?? []).map((fq) => ({ fq, strict: true }));
        if (kind === "class" && !name.includes("\\") && l.phpFileNs && !l.phpUsesExact.has(name) && !l.phpOwnClasses.has(name)) {
          const fq = `${l.phpFileNs}\\${name}`;
          if (!list.some((c) => c.fq === fq)) list.push({ fq, strict: false });
        }
        if (!list.length) return null;
        const out: { file: HelperFile; name: string }[] = [];
        const add = (file: HelperFile, n: string) => { if (!out.some((o) => o.file === file && o.name === n)) out.push({ file, name: n }); };
        /** W12C (list 54): set when a candidate cannot be placed or a file cannot be read: every target found is still
         *  followed, and the call is listed too when it carries input */
        let miss: XMiss | undefined;
        /** fq of a candidate the autoload map could not place, still waiting for an exact FQCN match (AUTO-SEC 11) */
        const pending: string[] = [];
        const reals = new Set<string>();
        /** W12C (list 55): the candidates Composer's autoload `files` entries are searched for, after the pool */
        const viaFiles: { fq: string; real: string; fns: string; placed: boolean }[] = [];
        for (const { fq, strict } of list) {
          const real = fq.slice(fq.lastIndexOf("\\") + 1), fns = fq.slice(0, Math.max(0, fq.lastIndexOf("\\")));
          reals.add(real);
          if (kind === "class") {
            let exact = false;
            const t = phpClassFile(fq, strict, l.phpNsAll.length > 1);
            if (t === "over_budget") return t;
            if (t !== "unresolved" && t !== null) for (const x of t) {
              if (--work < 0) return "over_budget";
              const f = open(x.path, lang);
              if (typeof f === "string") return f;
              add(f, x.name); exact = true;
            }
            viaFiles.push({ fq, real, fns, placed: exact || t !== "unresolved" });
          } else viaFiles.push({ fq, real, fns, placed: false });
        }
        // W11G-4 (F1, F5): the require'd / included pool is always searched too, never only when the autoload map found
        // nothing: PHP binds the class (or function) a required file defined first, and the autoloader is then never asked.
        // A pool hit is followed; it clears an unplaceable candidate only with an exact FQCN match (AUTO-SEC 11).
        // W12C (list 55): the pool is searched BEFORE the autoload `files` entries, on the budget main gives it
        const clears = (file: HelperFile, real: string, fqs: string[]) => {
          const d = phpDecl(file);
          // W12C-2 (AUTO-SEC-W12C 3): a function is cleared only by a file declaring that FUNCTION (a method of the name is not it)
          const has = kind === "class" ? d.classes.has(real) : d.fns.has(real);
          for (let i = fqs.length - 1; i >= 0; i--) {
            const fq = fqs[i];
            if (fq.slice(fq.lastIndexOf("\\") + 1) === real && has && d.ns.length <= 1 && (d.ns[0] ?? "") === fq.slice(0, Math.max(0, fq.lastIndexOf("\\")))) fqs.splice(i, 1);
          }
        };
        const poolFiles: { file: HelperFile; real: string }[] = [];
        for (const real of reals) {
          const pr = poolFind(real);
          if (pr === "over_budget") { if (!out.length) return pr; miss ??= pr; continue; }
          if (pr === "unresolved") { miss ??= "unresolved"; continue; }
          if (pr?.unres) miss ??= pr.unres;
          for (const x of pr ?? []) { add(x.file, x.name); poolFiles.push({ file: x.file, real }); }
        }
        // W12C (list 55): Composer's autoload `files` entries are always loaded and may declare the class or function. An entry
        // is an exact match only when it declares the name in fq's own namespace (exact case; a file of several namespaces
        // never matches); one declaring the short name elsewhere is still followed (more is read, never less). An entry that
        // cannot be read, a composer.json that cannot be read (functions), or a budget spent here only marks the call
        // (listed when it carries input): it never takes the place of what the autoload map or the pool found. This search
        // runs on its own budget (the shared work budget is restored after it), so later calls read as on main
        const fns0: string[] = [];
        if (viaFiles.length) {
          // its own scan-level budget (afWork) and the shared file / byte counters restored after it: the search never
          // makes a later read over_budget (a zero-arg helper there would go quiet)
          const idx = psrIndex(), info = phpNs();
          const w0 = work, f0 = files, b0 = bytes;
          work = afWork;
          for (const c of viaFiles) {
            let exact = c.placed;
            if (kind !== "class" && info.psrBroken) { miss ??= "unresolved"; continue; }
            for (const p of idx.files) {
              if (--work < 0) { miss ??= "over_budget"; break; }
              const file = open(p, lang);
              if (typeof file === "string") { miss ??= file; continue; }
              if (kind === "class") {
                const d = phpDecl(file);
                if (!d.classes.has(c.real) && !declares(file, c.real, lang)) continue;
                // followed, but it never clears an unplaceable class: main lists that call (no new quiet vs main)
                add(file, c.real);
              } else {
                if (!definesName(file, lang, c.real)) continue;
                add(file, c.real);
                // W12C-2 (AUTO-SEC-W12C 3, REVIEW-XW-PR47 MEDIUM): exact only for a FUNCTION of the name in c's namespace; a
                // class / trait / interface / enum method of the name is followed but leaves the candidate listed (was quiet)
                const dd = phpDecl(file);
                if (dd.fns.has(c.real) && dd.ns.length <= 1 && (dd.ns[0] ?? "") === c.fns) exact = true;
              }
            }
            if (!exact) (kind === "class" ? pending : fns0).push(c.fq);
          }
          afWork = work; work = w0; files = f0; bytes = b0;
        }
        // a pool hit clears an unplaceable candidate only with an exact FQCN match (AUTO-SEC 11)
        for (const { file, real } of poolFiles) { clears(file, real, pending); clears(file, real, fns0); }
        // W12C (list 54): a candidate still unplaceable marks the call (listed when it carries input) and never drops a target
        // the pool or the autoload map found: one link key serves both the qualified and the unqualified call
        // (`\App\run('x') . run('x')`), so the pool's file (main's reading) is always followed
        if (pending.length || fns0.length) miss ??= "unresolved";
        if (!out.length) return miss ?? null;
        return miss ? Object.assign(out, { unres: miss }) : out;
      };
      const resolve = (name: string, ns?: string, kind?: "class"): XLink | undefined => {
        const l = get();
        // W11G-4 (AUTO-SEC 18): past the budget a PHP name phpAuto would answer (a binding, a case-mismatched `use`, a file
        // of several namespaces, the own-namespace class) is answered by phpAuto itself (over_budget or listed), one predicate
        if (work < 0 && lang === "php" && ns === undefined) { const a = phpAuto(name, kind); if (a !== null) return a; }
        if (work < 0) return l.bare.has(name) || (ns !== undefined && (l.ns.has(ns) || l.bare.has(ns))) || l.star.length || l.siblings.length || l.unresolvedStar || (lang === "php" && (l.phpCls.has(name) || l.phpFn.has(name) || (kind === "class" && (l.phpFileNs !== "" || l.phpNsAll.length > 1)))) ? "over_budget" : undefined;
        if (lang === "php" && ns === undefined) { const a = phpAuto(name, kind); if (a !== null) return a; }
        if (ns !== undefined) {
          const t = l.ns.get(ns);
          if (t === undefined) {
            // a method on an imported project object or class (`userRepo.findById(id)`, `UserRepo.find(uid)`): followed
            // when that file defines it, else listed (an object literal's method, an inherited ORM method)
            const b = l.bare.get(ns);
            if (b === undefined) return undefined;
            if (b === "unresolved") return b;
            const out: { file: HelperFile; name: string }[] = [];
            for (const t2 of b) {
              if (--work < 0) return "over_budget";
              const f = open(t2.path, lang);
              if (typeof f === "string") return f;
              if (definesName(f, lang, name)) out.push({ file: f, name });
            }
            return out.length ? out : "unresolved";
          }
          if (t === "unresolved") return t;
          if (lang === "go" || lang === "dotnet") { const d = definers(t, name); return typeof d === "string" ? d : d.length ? d.map((file) => ({ file, name })) : "unresolved"; }
          const f = open(t[0], lang);
          return typeof f === "string" ? f : [{ file: f, name }];
        }
        const b = l.bare.get(name);
        if (b !== undefined) {
          if (b === "unresolved") return b;
          const out: { file: HelperFile; name: string }[] = [];
          for (const t of b) {
            if (--work < 0) return "over_budget";
            const f = open(t.path, lang);
            if (typeof f === "string") return f;
            let n = t.name;
            if (n === "default") {
              const raw = textOf(t.path) ?? "";
              n = /\bexport\s+default\s+(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/.exec(raw)?.[1]
                ?? /\bexport\s+default\s+(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)/.exec(raw)?.[1]
                ?? /\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*;?\s*(?:$|\n)/.exec(raw)?.[1]
                ?? /\bmodule\.exports\s*=\s*([A-Za-z_$][\w$]*)\s*;?\s*(?:$|\n)/.exec(raw)?.[1] ?? "default";
            }
            out.push({ file: f, name: n });
          }
          return out;
        }
        // a wildcard (`export * from`, `from .x import *`, a Go dot import) or a same-package / required file: only when
        // it (or a file it pulls in the same way) holds the name; when one of them cannot be read, a name found nowhere
        // that is not a built-in is "unresolved" (listed when it carries input)
        return poolFind(name);
      };
    },
  };
}
