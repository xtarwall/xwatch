/**
 * PR-comment renderer.
 *
 * The continuous engine re-assesses a change and posts back ONE comment. The
 * comment leads with what was proven (Confirmed, with its executed proof), and
 * is honest about the rest: it says how many were only suspected and how many it
 * could not assess, but it never dresses those up as alerts. If nothing was
 * confirmed, it says so plainly — "no exploit, no alert" is a feature, not a gap.
 *
 * Pure function: findings in, markdown string out. No network, no deps.
 */
import type { Confirmed, Finding } from "../findings/state.ts";
import { PRODUCT_NAME, NAME_IS_PROVISIONAL, WIRE_PREFIX } from "../brand.ts";
import { mdText, mdInlineCode } from "./md-escape.ts";

const MARK = `<!-- ${WIRE_PREFIX}:scan -->`;

function tally(findings: readonly Finding[]) {
  let confirmed = 0, suspected = 0, noIssue = 0, notAssessed = 0;
  for (const f of findings) {
    if (f.state === "confirmed") confirmed++;
    else if (f.state === "suspected") suspected++;
    else if (f.state === "no_issue") noIssue++;
    else notAssessed++;
  }
  return { confirmed, suspected, noIssue, notAssessed };
}

function confirmedBlock(f: Confirmed, redactProof: boolean): string {
  const cls = f.class ? ` ${mdInlineCode(f.class)}` : "";
  const lines = [
    `#### 🔴 Confirmed${cls}`,
    ``,
    `**${mdText(f.hypothesis)}**`,
  ];
  if (f.moneyDataImpact) lines.push(``, `- **Impact:** ${mdText(f.moneyDataImpact)}`);
  if (redactProof) {
    // untrusted reader (e.g. a fork PR author): never hand them the exploit.
    lines.push(`- **Proof:** executed against an ephemeral copy — full PoC in the access-controlled code-scanning alert.`);
  } else {
    lines.push(`- **Proof:** executed PoC — ${mdInlineCode(f.proof.poc)}`);
    lines.push(`- **Artifact:** ${mdInlineCode("sha256:" + f.proof.digest.slice(0, 24) + "…")} against ${mdInlineCode(f.proof.target)}`);
  }
  if (f.suggestedPatch) lines.push(`- **Suggested fix:** ${mdText(f.suggestedPatch)}`);
  return lines.join("\n");
}

export interface PrCommentOptions {
  /** e.g. "abc1234" — the change the scan ran against. */
  changeRef?: string;
  /** number of source paths the change touched (shown for context). */
  changedPaths?: number;
  /** redact the exploit PoC/target from the comment (untrusted reader, e.g. a
   *  fork PR author). Full detail stays in the access-controlled SARIF alert. */
  redactProof?: boolean;
}

/**
 * Render the PR comment for a scan result. Begins with a hidden marker so a
 * poster can find-and-update its own previous comment instead of stacking.
 */
export function renderPrComment(findings: readonly Finding[], opts: PrCommentOptions = {}): string {
  const t = tally(findings);
  const name = PRODUCT_NAME + (NAME_IS_PROVISIONAL ? " (working name)" : "");
  const confirmed = findings.filter((f): f is Confirmed => f.state === "confirmed");

  const head: string[] = [MARK, `### ${name} — change scan`];
  const ctx: string[] = [];
  if (opts.changeRef) ctx.push(mdInlineCode(opts.changeRef));
  if (opts.changedPaths != null) ctx.push(`${Number(opts.changedPaths) | 0} path(s) changed`);
  if (ctx.length) head.push(ctx.join(" · "));

  const body: string[] = [];
  if (confirmed.length === 0) {
    body.push(
      `✅ **No exploit, no alert.** Nothing was proven exploitable in this change.`,
    );
  } else {
    body.push(
      `🔴 **${confirmed.length} confirmed** — each backed by an executed proof-of-concept:`,
      ``,
      confirmed.map((f) => confirmedBlock(f, opts.redactProof ?? false)).join("\n\n"),
    );
  }

  // Honest footer: context states, never dressed up as alerts.
  const notes: string[] = [];
  if (t.suspected) notes.push(`${t.suspected} suspected (reachable, not yet proven)`);
  if (t.notAssessed) notes.push(`${t.notAssessed} not assessed (out of scope this run)`);
  if (t.noIssue) notes.push(`${t.noIssue} checked, control held`);
  const footer = notes.length
    ? `\n---\n_Context (not alerts): ${notes.join(" · ")}._`
    : "";

  return [head.join("\n"), body.join("\n"), footer].filter(Boolean).join("\n\n");
}

/** The hidden marker, so a poster can locate+replace its prior comment. */
export const COMMENT_MARKER = MARK;
