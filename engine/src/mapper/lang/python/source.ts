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
  return { code: code.join(""), masked: masked.join(""), literals, lineStarts, contLines };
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
