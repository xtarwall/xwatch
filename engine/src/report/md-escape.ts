/**
 * Markdown/HTML escaping for untrusted finding text rendered into a PR comment.
 *
 * Finding fields (hypothesis, PoC, suggested patch, target, change ref) are
 * derived from model output and from the target's own responses — attacker-
 * influenced. Rendered raw into a GitHub comment they could inject HTML, links
 * or images, break the layout, or plant a fake `<!-- marker -->` to confuse the
 * comment-upsert matcher. A security product must make its OWN output safe.
 *
 * `mdText` neutralizes a single-line prose field; `mdInlineCode` wraps a value in
 * an inline code span with a backtick fence longer than any run inside it, so the
 * content cannot break out of the span.
 */

/** Escape a prose field: collapse to one line, entity-encode HTML, backslash-
 *  escape markdown punctuation. No raw HTML, links, or comment markers survive. */
export function mdText(s: string | undefined | null): string {
  return String(s ?? "")
    .replace(/\r?\n/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    // break @mentions (no GitHub ping) and URL schemes (no bare-URL autolink)
    .replace(/@/g, "&#64;")
    .replace(/:/g, "&#58;")
    // backslash-escape markdown punctuation (not <,>,&,@,: — already entities)
    .replace(/[\\`*_{}\[\]()#+\-.!|~]/g, (c) => "\\" + c);
}

/** Render a value as an inline code span that content cannot escape. Inside a
 *  code span GitHub does not parse HTML or the `<!--` comment opener. */
export function mdInlineCode(s: string | undefined | null): string {
  const str = String(s ?? "").replace(/\r?\n/g, " ");
  const runs = str.match(/`+/g);
  const longest = runs ? Math.max(...runs.map((r) => r.length)) : 0;
  const fence = "`".repeat(longest + 1);
  const pad = str.startsWith("`") || str.endsWith("`") || str.trim() === "" ? " " : "";
  return `${fence}${pad}${str}${pad}${fence}`;
}
