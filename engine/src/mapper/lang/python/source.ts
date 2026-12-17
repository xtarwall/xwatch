/**
 * Python source text for the mapper, in the same shape as the JS helper (../../source.ts), so `lineAt`,
 * `literalAt`, `matchClose` and `splitArgs` work unchanged. One linear pass, no parsing library.
 *
 *   • `code`   = the file with `#` comments blanked (same length, newlines kept);
 *   • `masked` = `code` with every string body blanked to "x" (quotes and prefixes kept), so regexes over it never
 *                match inside text: docstrings, triple-quoted strings, r/b/u/f prefixes and f-strings included;
 *   • `literals` = each string literal: offsets, value, and `hasExpr` for an f-string (its value is never a
 *                plain path).
 *
 * Values read back from `literals` (route paths, module names) stay in the local handle map; they never enter the
 * summary.
 */
import type { Literal, Source } from "../../source.ts";

/** Extra per-file facts the Python finders need: which lines start inside a multi-line string. */
export interface PySource extends Source {
  /** 1-based line numbers whose first character is inside a string that began on an earlier line. */
  contLines: Set<number>;
}

const PREFIX = /^[rRbBuUfF]{1,2}$/;

export function preparePy(text: string): PySource {
  const n = text.length;
  const code = text.split("");
  const masked = text.split("");
  const literals: Literal[] = [];
  const contLines = new Set<number>();
  const lineStarts = [0];
  for (let k = 0; k < n; k++) if (text[k] === "\n") lineStarts.push(k + 1);
  let line = 1;
  let i = 0;
  while (i < n) {
    const c = text[i];
    if (c === "\n") { line++; i++; continue; }
    if (c === "#") {
      while (i < n && text[i] !== "\n") { code[i] = " "; masked[i] = " "; i++; }
      continue;
    }
    if (c !== "'" && c !== '"') { i++; continue; }
    // string prefix: up to two letters right before the quote, not part of a longer name
    let p = i;
    while (p > 0 && p > i - 2 && /[rRbBuUfF]/.test(text[p - 1])) p--;
    let prefix = text.slice(p, i);
    if (prefix && (p > 0 && /[\w]/.test(text[p - 1]) || !PREFIX.test(prefix))) prefix = "";
    const raw = /[rR]/.test(prefix);
    const isF = /[fF]/.test(prefix);
    const triple = text.startsWith(c + c + c, i);
    const qlen = triple ? 3 : 1;
    const start = i;
    let j = i + qlen;
    const parts: string[] = [];
    let closed = false;
    while (j < n) {
      const d = text[j];
      if (d === "\\") {
        const nx = j + 1 < n ? text[j + 1] : "";
        parts.push(raw ? d + nx : nx === "n" ? "\n" : nx === "t" ? "\t" : nx);
        masked[j] = "x";
        if (j + 1 < n) { if (nx === "\n") { line++; contLines.add(line); } else masked[j + 1] = "x"; }
        j += 2;
        continue;
      }
      if (d === "\n") {
        if (!triple) break; // unterminated single-line string: stop at the line end
        line++;
        contLines.add(line);
        parts.push(d);
        j++;
        continue;
      }
      if (d === c && (!triple || text.startsWith(c + c + c, j))) { closed = true; break; }
      masked[j] = "x";
      parts.push(d);
      j++;
    }
    const end = closed ? j + qlen : j;
    literals.push({ start, end, quote: c as "'" | '"', value: parts.join(""), hasExpr: isF });
    i = end;
  }
  const m = masked.join("");
  return { code: code.join(""), masked: m, literals, lineStarts, contLines, closeAt: closeTable(m) };
}

/**
 * One stack pass over masked text: closeAt[open] = index just past its matching closer, -1 when it never closes or a
 * mismatched closer comes first. Same answers as the JS `matchClose` from every opener (a mismatched closer fails every
 * bracket still open at that point), in linear time instead of a rescan per opener.
 */
export function closeTable(masked: string): BracketTable {
  let n = 0;
  for (let k = 0; k < masked.length; k++) { const c = masked[k]; if (c === "(" || c === "[" || c === "{") n++; }
  const at = new Int32Array(n);
  const close = new Int32Array(n).fill(-1);
  const stack: number[] = [];
  const want: string[] = [];
  for (let k = 0, i = 0; k < masked.length; k++) {
    const c = masked[k];
    if (c === "(" || c === "[" || c === "{") { at[i] = k; stack.push(i++); want.push(c === "(" ? ")" : c === "[" ? "]" : "}"); }
    else if (c === ")" || c === "]" || c === "}") {
      if (stack.length && want[want.length - 1] === c) { close[stack.pop()!] = k + 1; want.pop(); }
      else { stack.length = 0; want.length = 0; }
    }
  }
  return { at, close };
}

/** Sparse bracket table: openers' offsets (ascending) and each one's close (index past the closer, or -1). Memory is
 *  proportional to the number of openers, not the file size. */
export interface BracketTable { at: Int32Array; close: Int32Array }

function closeOf(t: BracketTable, open: number): number {
  let lo = 0, hi = t.at.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const v = t.at[mid];
    if (v === open) return t.close[mid];
    if (v < open) lo = mid + 1; else hi = mid - 1;
  }
  return -1;
}

/** Index just past the bracket matching the opener at `open`, or -1 (a binary search in the table, never a scan). */
export function pyMatchClose(src: PySource, open: number): number {
  return closeOf(src.closeAt, open);
}

/** Split the arguments of a call whose "(" is at `open`: [start, end) ranges at depth 1. Nested brackets are jumped
 *  over through the table, so the work is the number of top-level characters, never the nested ones again. */
export function pySplitArgs(src: PySource, open: number): { start: number; end: number }[] | null {
  const close = pyMatchClose(src, open);
  if (close < 0) return null;
  const m = src.masked;
  const out: { start: number; end: number }[] = [];
  let start = open + 1;
  for (let k = open + 1; k < close - 1; k++) {
    const c = m[k];
    if (c === "(" || c === "{" || c === "[") { const e = closeOf(src.closeAt, k); if (e < 0) return null; k = e - 1; }
    else if (c === ",") { out.push({ start, end: k }); start = k + 1; }
  }
  if (m.slice(start, close - 1).trim() !== "") out.push({ start, end: close - 1 });
  return out;
}

/** Column of the first non-blank character of a line in masked text, or -1 for a blank line. */
export function indentOf(masked: string, lineStart: number): number {
  let k = lineStart;
  while (k < masked.length && (masked[k] === " " || masked[k] === "\t")) k++;
  if (k >= masked.length || masked[k] === "\n" || masked[k] === "\r") return -1;
  return k - lineStart;
}

/**
 * The block that belongs to a statement header ending at `colon` (the ":" of `def`/`class`), as [start, end).
 * A one-line body (`def f(): return 1`) is the rest of that line. Otherwise the block is every following line indented
 * deeper than `baseIndent`, skipping blank lines and lines that start inside a multi-line string.
 */
export function blockAfter(src: PySource, colon: number, baseIndent: number): { start: number; end: number } {
  const m = src.masked;
  let k = colon + 1;
  while (k < m.length && (m[k] === " " || m[k] === "\t")) k++;
  if (k < m.length && m[k] !== "\n" && m[k] !== "\r") {
    let e = k;
    while (e < m.length && m[e] !== "\n") e++;
    return { start: colon + 1, end: e };
  }
  let lineNo = lineOf(src, colon) + 1;
  let end = colon + 1;
  while (lineNo <= src.lineStarts.length) {
    const ls = src.lineStarts[lineNo - 1];
    const ind = indentOf(m, ls);
    if (ind >= 0 && !src.contLines.has(lineNo) && ind <= baseIndent) break;
    let e = ls;
    while (e < m.length && m[e] !== "\n") e++;
    if (ind >= 0 || src.contLines.has(lineNo)) end = e;
    lineNo++;
  }
  return { start: colon + 1, end };
}

export function lineOf(src: Source, idx: number): number {
  let lo = 0, hi = src.lineStarts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (src.lineStarts[mid] <= idx) lo = mid; else hi = mid - 1;
  }
  return lo + 1;
}
