/**
 * Source text helpers for the mapper. Deterministic, no parsing library.
 *
 *   • `code`   = the file with comments blanked (same length, newlines kept);
 *   • `masked` = `code` with every string, template and regex body blanked to "x"
 *                (quotes kept), so regexes over it never match inside text;
 *   • `literals` = each string/template literal: offsets, raw value, and whether it has `${`.
 *
 * Offsets are identical in all three, so a match in `masked` maps back to a line, and a
 * literal can be read back only where the mapper deliberately asks (route paths, import
 * sources). Values read this way stay in the local handle map; they never enter the summary.
 */

export interface Literal {
  start: number; // index of the opening quote
  end: number;   // index just past the closing quote
  quote: "'" | '"' | "`";
  value: string;
  hasExpr: boolean;
}

export interface Source {
  code: string;
  masked: string;
  literals: Literal[];
  lineStarts: number[];
}

const REGEX_PREV = new Set(["(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "+", "-", "*", "%", "<", ">", "~", "^", ""]);

export function prepare(text: string): Source {
  const n = text.length;
  const code = text.split("");
  const masked = text.split("");
  const literals: Literal[] = [];
  const blank = (i: number, both: boolean) => {
    if (text[i] === "\n") return;
    masked[i] = both ? " " : "x";
    if (both) code[i] = " ";
  };
  // template nesting: each entry is the brace depth at which the `${` opened
  const tplStack: { depth: number; lit: Literal; parts: string[] }[] = [];
  let depth = 0;
  let lastSig = "";
  let i = 0;
  const readTemplate = (from: number, lit: Literal, parts: string[]): number => {
    // scan template body from `from` until closing backtick or `${`
    let j = from;
    while (j < n) {
      const c = text[j];
      if (c === "\\") { blank(j, false); if (j + 1 < n) blank(j + 1, false); parts.push(text.slice(j, j + 2)); j += 2; continue; }
      if (c === "`") { lit.end = j + 1; lit.value = parts.join(""); literals.push(lit); return j + 1; }
      if (c === "$" && text[j + 1] === "{") {
        lit.hasExpr = true;
        tplStack.push({ depth, lit, parts });
        depth++;
        return j + 2;
      }
      blank(j, false);
      parts.push(c);
      j++;
    }
    lit.end = n; lit.value = parts.join(""); literals.push(lit);
    return n;
  };
  while (i < n) {
    const c = text[i];
    const d = text[i + 1];
    if (c === "/" && d === "/") {
      while (i < n && text[i] !== "\n") { blank(i, true); i++; }
      continue;
    }
    if (c === "/" && d === "*") {
      blank(i, true); blank(i + 1, true); i += 2;
      while (i < n && !(text[i] === "*" && text[i + 1] === "/")) { blank(i, true); i++; }
      if (i < n) { blank(i, true); blank(i + 1, true); i += 2; }
      continue;
    }
    if (c === "'" || c === '"') {
      const lit: Literal = { start: i, end: i, quote: c, value: "", hasExpr: false };
      let j = i + 1;
      const parts: string[] = [];
      while (j < n && text[j] !== c && text[j] !== "\n") {
        if (text[j] === "\\") { blank(j, false); if (j + 1 < n) blank(j + 1, false); parts.push(text[j + 1] ?? ""); j += 2; continue; }
        blank(j, false); parts.push(text[j]); j++;
      }
      lit.end = Math.min(n, j + 1); lit.value = parts.join("");
      literals.push(lit);
      i = lit.end; lastSig = "s";
      continue;
    }
    if (c === "`") {
      const lit: Literal = { start: i, end: i, quote: "`", value: "", hasExpr: false };
      i = readTemplate(i + 1, lit, []); lastSig = "s";
      continue;
    }
    if (c === "/" && REGEX_PREV.has(lastSig)) {
      // regex literal
      let j = i + 1, inClass = false;
      while (j < n && text[j] !== "\n") {
        const ch = text[j];
        if (ch === "\\") { blank(j, false); blank(j + 1, false); j += 2; continue; }
        if (ch === "[") inClass = true; else if (ch === "]") inClass = false;
        else if (ch === "/" && !inClass) break;
        blank(j, false); j++;
      }
      i = j + 1; lastSig = "s";
      continue;
    }
    if (c === "{") depth++;
    if (c === "}") {
      const top = tplStack[tplStack.length - 1];
      if (top && depth - 1 === top.depth) {
        tplStack.pop();
        depth--;
        i = readTemplate(i + 1, top.lit, top.parts); lastSig = "s";
        continue;
      }
      depth--;
    }
    if (!/\s/.test(c)) {
      lastSig = /[A-Za-z0-9_$)\]]/.test(c) ? "w" : c;
      // keywords after which a slash starts a regex
      if (lastSig === "w") {
        const m = /(?:^|[^\w$])(?:return|typeof|case|do|else|in|of|yield|await)$/.exec(text.slice(Math.max(0, i - 7), i + 1));
        if (m && !/[A-Za-z0-9_$]/.test(text[i + 1] ?? "")) lastSig = "";
      }
    }
    i++;
  }
  literals.sort((a, b) => a.start - b.start);
  const lineStarts = [0];
  for (let k = 0; k < n; k++) if (text[k] === "\n") lineStarts.push(k + 1);
  return { code: code.join(""), masked: masked.join(""), literals, lineStarts };
}

export function lineAt(src: Source, idx: number): number {
  let lo = 0, hi = src.lineStarts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (src.lineStarts[mid] <= idx) lo = mid; else hi = mid - 1;
  }
  return lo + 1;
}

/** The literal that starts at `idx` (after skipping whitespace), or null. */
export function literalAt(src: Source, idx: number): Literal | null {
  let k = idx;
  while (k < src.masked.length && /\s/.test(src.masked[k])) k++;
  let lo = 0, hi = src.literals.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const s = src.literals[mid].start;
    if (s === k) return src.literals[mid];
    if (s < k) lo = mid + 1; else hi = mid - 1;
  }
  return null;
}

/** Index just past the bracket matching the opener at `open` (in masked text), or -1. */
export function matchClose(masked: string, open: number): number {
  const pairs: Record<string, string> = { "(": ")", "{": "}", "[": "]" };
  const stack: string[] = [];
  for (let k = open; k < masked.length; k++) {
    const c = masked[k];
    if (c in pairs) stack.push(pairs[c]);
    else if (c === ")" || c === "}" || c === "]") {
      if (stack.pop() !== c) return -1;
      if (stack.length === 0) return k + 1;
    }
  }
  return -1;
}

/** Split the arguments of a call whose "(" is at `open`: [start, end) ranges at depth 1. */
export function splitArgs(masked: string, open: number): { start: number; end: number }[] | null {
  const close = matchClose(masked, open);
  if (close < 0) return null;
  const out: { start: number; end: number }[] = [];
  let depth = 0, start = open + 1;
  for (let k = open + 1; k < close - 1; k++) {
    const c = masked[k];
    if (c === "(" || c === "{" || c === "[") depth++;
    else if (c === ")" || c === "}" || c === "]") depth--;
    else if (c === "," && depth === 0) { out.push({ start, end: k }); start = k + 1; }
  }
  if (masked.slice(start, close - 1).trim() !== "") out.push({ start, end: close - 1 });
  return out;
}

/** Module specifiers imported or required by this file (raw values; local use only). */
export function importsOf(src: Source): { spec: string; names: string[]; def: string | null }[] {
  const out: { spec: string; names: string[]; def: string | null }[] = [];
  const re = /\bimport\s+(type\s+)?([^;]*?)\s*\bfrom\s*(?=["'])|\bimport\s*(?=["'])|\brequire\s*\(\s*(?=["'])|\bimport\s*\(\s*(?=["'])/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src.masked))) {
    const lit = literalAt(src, m.index + m[0].length);
    if (!lit || lit.quote === "`") continue;
    if (m[1]) continue; // import type
    const clause = m[2] ?? "";
    let def: string | null = null;
    const names: string[] = [];
    const dm = /^\s*([A-Za-z_$][\w$]*)/.exec(clause);
    if (dm && dm[1] !== "type") def = dm[1];
    const bm = /\{([^}]*)\}/.exec(clause);
    if (bm) for (const part of bm[1].split(",")) {
      const p = part.trim().replace(/^type\s+/, "");
      const as = /(?:[\w$]+\s+as\s+)?([A-Za-z_$][\w$]*)$/.exec(p);
      if (as) names.push(as[1]);
    }
    const ns = /\*\s*as\s+([A-Za-z_$][\w$]*)/.exec(clause);
    if (ns) def = ns[1];
    if (m[0].startsWith("require")) {
      const before = src.masked.slice(Math.max(0, m.index - 80), m.index);
      const v = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*$/.exec(before);
      if (v) def = v[1];
    }
    out.push({ spec: lit.value, names, def });
  }
  return out;
}

/** Does the file (or its first statement) carry the given directive, e.g. "use server"? */
export function hasTopDirective(src: Source, directive: string): boolean {
  const first = src.literals[0];
  if (!first) return false;
  if (src.masked.slice(0, first.start).trim() !== "") return false;
  return first.value === directive;
}
