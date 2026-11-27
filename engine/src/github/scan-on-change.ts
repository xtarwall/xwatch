/**
 * scan-on-change — the continuous loop, as one function.
 *
 * A change arrives (a PR / push with its diff). We re-assess ONLY the candidates
 * the change can actually reach (change-impact), run each through the real
 * verification engine (injected as a Scanner), and deliver the result two ways:
 *   • a SARIF log for code-scanning dashboards, and
 *   • one upserted PR comment for the developer.
 *
 * Everything that touches the outside world (the scanner, the comment poster, the
 * SARIF sink) is injected, so the GitHub App is a thin adapter over this and the
 * whole loop is testable offline with fakes. No network or GitHub SDK in here.
 */
import { affectedCandidates, type WatchedCandidate } from "../triggers/change-impact.ts";
import { notAssessed, type Finding } from "../findings/state.ts";
import { toSarifString, sarifCategory, type SarifOptions } from "../report/sarif.ts";
import { renderPrComment, COMMENT_MARKER } from "../report/pr-comment.ts";
import { mdInlineCode } from "../report/md-escape.ts";
import { pathHit } from "../triggers/change-impact.ts";
import { contentKey, type ReassessmentCache, type SkippedCandidate, type Verdict } from "../triggers/skip-cache.ts";

export interface ChangeEvent {
  /** files the PR / push touched (repo-relative). */
  changedPaths: string[];
  /** short ref for display, e.g. the head sha. */
  changeRef?: string;
  /** when the trigger (webhook delivery) was received, ISO. Recorded on each
   *  assessment's audit trail so freshness (received → verdict) is measurable. */
  receivedAt?: string;
}

/** Per-assessment context handed to the scanner. */
export interface AssessContext {
  /** when the trigger was received (ISO), if known. */
  receivedAt?: string;
}

/** Assess ONE candidate and return its four-state finding. In production this is
 *  a closure over the real `assessCandidate` pipeline + a scope grant. */
export interface Scanner {
  assess(candidate: WatchedCandidate, ctx?: AssessContext): Promise<Finding>;
}

/** Upsert a single comment: replace the prior one carrying `marker`, else create.
 *  The marker is guaranteed to be the FIRST line of `body`; implementations must
 *  match it anchored at the start of a candidate comment, never with a bare
 *  substring search — finding text is escaped but a code span could still contain
 *  the literal marker string. */
export interface CommentPoster {
  upsert(marker: string, body: string): Promise<void>;
}

export interface SarifSink {
  write(sarif: string): Promise<void>;
}

export interface ScanOnChangeDeps {
  scanner: Scanner;
  poster?: CommentPoster;
  sarifSink?: SarifSink;
  sarif?: SarifOptions;
  /** redact the exploit PoC/target from the PR comment (untrusted reader, e.g. a
   *  fork PR author). Full detail stays in the access-controlled SARIF. */
  redactProof?: boolean;
  /** P1-06 re-assessment skip cache. Absent → every affected candidate is assessed
   *  (the original behaviour, unchanged). */
  skip?: SkipDeps;
}

export interface SkipDeps {
  cache: ReassessmentCache;
  /** delivery scope, e.g. `${org}/${app}/${ref}`. A verdict is reused ONLY within
   *  the same scope: code scanning keeps analyses per ref, so PR #1's verdict must
   *  never stand in for PR #2. */
  scope: string;
  /** the org these skips belong to (stamped on each skip record so SLO coverage
   *  never counts another org's skips). */
  orgId?: string;
  /** version of the technique set the scanner runs; a change re-assesses everything. */
  techniqueSetVersion: string;
  /** contents of every file the candidate watches, at the change's head. null (or a
   *  throw, or any missing file) → the candidate cannot be proven unchanged → assessed. */
  watchedContent(candidate: WatchedCandidate): Promise<Record<string, string | null> | null>;
  now?: () => number;
}

export interface ScanOnChangeResult {
  /** candidates the change can reach (change-impact). */
  affected: number;
  /** of those, how many were actually run this time (affected − skipped). */
  assessed: number;
  /** affected candidates NOT re-run: content + technique set unchanged since an
   *  earlier conclusive verdict. Each carries that verdict and its age. */
  skipped: SkippedCandidate[];
  findings: Finding[];
  confirmed: number;
  comment: string;
  sarif: string;
  /** set if the comment upsert failed (non-fatal — SARIF still uploaded). */
  commentError?: string;
}

/**
 * Run the loop for one change. Returns the computed artifacts even when no
 * poster/sink is wired, so callers can inspect, test, or deliver elsewhere.
 */
export async function scanOnChange(
  event: ChangeEvent,
  candidates: WatchedCandidate[],
  deps: ScanOnChangeDeps,
): Promise<ScanOnChangeResult> {
  const affected = affectedCandidates(event.changedPaths, candidates);

  // P1-06: drop candidates whose watched content + technique set are unchanged
  // since an earlier conclusive verdict. Without deps.skip, toAssess === affected.
  const toAssess: WatchedCandidate[] = [];
  const keys = new Map<WatchedCandidate, string | null>();
  const skipped: SkippedCandidate[] = [];
  const now = deps.skip?.now ?? Date.now;
  for (const cand of affected) {
    if (!deps.skip) { toAssess.push(cand); continue; }
    let key: string | null = null;
    try {
      const content = await deps.skip.watchedContent(cand);
      // every watch must be backed by real file content; a provider that leaves a
      // watched path out (or returns null for it) can't prove "unchanged" → assess.
      // (Codex review #4)
      const files = content ? Object.entries(content) : [];
      const covered = cand.watches.length > 0 && cand.watches.every((w) => files.some(([p, c]) => typeof c === "string" && pathHit(p, w)));
      key = covered ? contentKey(content) : null;
    } catch { key = null; }
    keys.set(cand, key);
    const t = now();
    const d = deps.skip.cache.decide(deps.skip.scope, cand, key, deps.skip.techniqueSetVersion, t);
    if (d.skip) {
      skipped.push({ orgId: deps.skip.orgId, candidateId: cand.id, priorVerdict: d.prior.verdict, verdictAt: d.prior.verdictAt, skippedAt: new Date(t).toISOString(), ageMs: d.ageMs });
    } else toAssess.push(cand);
  }

  // Assess each affected candidate through the real engine. Sequential keeps
  // ephemeral-env usage bounded and the audit log ordered; a change rarely
  // touches many candidates because change-impact already narrowed it.
  const findings: Finding[] = [];
  for (const cand of toAssess) {
    // A scanner failure (env spin-up, timeout, a bug) must not drop the whole PR;
    // the candidate is simply "not assessed this time" — which the SARIF gate
    // below then leaves alone (never resolving a real alert as if it were fixed).
    let verdict: Verdict;
    try {
      const f = await deps.scanner.assess(cand, event.receivedAt ? { receivedAt: event.receivedAt } : undefined);
      findings.push(f);
      verdict = f.state;
    } catch (e) {
      findings.push(notAssessed(
        { orgId: "", runId: "", applicationId: "" },
        `scanner failed for ${cand.id}: ${e instanceof Error ? e.message : String(e)}`,
      ));
      verdict = "failed";
    }
    // only a conclusion is cached; anything else drops the entry (never skip on it).
    deps.skip?.cache.record(deps.skip.scope, cand.id, keys.get(cand) ?? null, deps.skip.techniqueSetVersion, verdict, new Date(now()).toISOString());
  }

  const confirmed = findings.filter((f) => f.state === "confirmed").length;
  const comment = renderPrComment(findings, {
    changeRef: event.changeRef,
    changedPaths: event.changedPaths.length,
    redactProof: deps.redactProof,
  }) + skipNote(skipped);
  // Combined SARIF returned as a preview; what we UPLOAD is one SARIF per affected
  // candidate under a stable per-candidate category (below).
  const sarif = toSarifString(findings, deps.sarif);

  // Stay silent when the change reached nothing we watch. `changedPaths` is the
  // PR's whole diff against base (GET /pulls/{n}/files), so affected=0 means this
  // PR never touched a watched candidate at all — there is genuinely nothing to
  // report. A security bot that comments on every unrelated (docs-only, etc.) PR
  // trains developers to ignore it, so we neither comment nor upload a SARIF.
  let commentError: string | undefined;
  if (affected.length > 0) {
    // SARIF first: it is the durable, access-controlled record. Upload ONE SARIF
    // per affected candidate, each under a stable per-candidate category, so
    // GitHub replaces only that candidate's analysis — a change that re-assesses
    // a subset never marks an un-reassessed candidate "fixed", and a re-checked,
    // now-clean candidate resolves its own prior alert. findings[i] ↔ affected[i].
    if (deps.sarifSink) {
      // findings[i] ↔ toAssess[i]. A SKIPPED candidate gets no upload: its earlier
      // analysis stays in place under its category, which is exactly right.
      for (let i = 0; i < toAssess.length; i++) {
        // Upload a candidate's SARIF ONLY when it was actually tested to a
        // conclusion: confirmed (raises its alert) or no_issue (resolves its own
        // prior alert). A suspected or not_assessed candidate was NOT conclusively
        // tested, so uploading its empty SARIF would make GitHub resolve a real
        // prior alert as "fixed" — the exact inverse of "no exploit, no alert".
        const state = findings[i].state;
        if (state !== "confirmed" && state !== "no_issue") continue;
        const category = sarifCategory(toAssess[i].id);
        await deps.sarifSink.write(toSarifString([findings[i]], { ...deps.sarif, category }));
      }
    }
    // A failed comment post must never drop the alert, so the upsert is non-fatal.
    // All affected candidates skipped → nothing new to say; leave the earlier
    // comment (with its full detail) in place rather than overwrite it.
    if (deps.poster && toAssess.length > 0) {
      try {
        await deps.poster.upsert(COMMENT_MARKER, comment);
      } catch (e) {
        commentError = e instanceof Error ? e.message : String(e);
      }
    }
  }

  return { affected: affected.length, assessed: toAssess.length, skipped, findings, confirmed, comment, sarif, commentError };
}

/** Footer for skipped candidates. An earlier CONFIRMED that still stands is said
 *  loudly, so "no exploit in this change" never reads as "all clear". */
function skipNote(skipped: SkippedCandidate[]): string {
  if (skipped.length === 0) return "";
  const days = (ms: number) => `${Math.floor(ms / 86_400_000)}d`;
  const still = skipped.filter((s) => s.priorVerdict === "confirmed");
  const lines: string[] = ["", ""];
  if (still.length) lines.push(`🔴 **${still.length} earlier confirmed finding(s) still stand** (code unchanged, not re-run): ${still.map((s) => mdInlineCode(s.candidateId)).join(", ")}.`, "");
  lines.push(`_Unchanged since their last conclusive verdict, not re-run: ${skipped.map((s) => `${mdInlineCode(s.candidateId)} (${s.priorVerdict === "no_issue" ? "control held" : "confirmed"}, ${days(s.ageMs)} ago)`).join(" · ")}._`);
  return lines.join("\n");
}
