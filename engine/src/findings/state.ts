/**
 * Four-state findings + "no exploit, no alert" (P0-02), in code.
 *
 * The whole product is named for one rule: a finding is only ever `confirmed`
 * when an executed proof-of-concept produced a captured, replayable artifact.
 * Here that rule is both a TYPE guarantee (you cannot construct a Confirmed
 * finding without a ProofArtifact) and a RUNTIME guarantee (the constructor
 * re-checks). The database enforces the same invariant (0001_init.sql).
 */

export type FindingState = "confirmed" | "suspected" | "no_issue" | "not_assessed";

/** A deterministic, replayable proof. Without one, nothing is Confirmed. */
export interface ProofArtifact {
  /** the executed PoC (script / request sequence), enough to replay. */
  readonly poc: string;
  /** what we captured: request/response, state delta, screenshot ref, etc. */
  readonly evidence: Readonly<Record<string, unknown>>;
  /** sha256 of (poc + canonical evidence); identity + tamper check. */
  readonly digest: string;
  /** the ephemeral env it ran against (never production). */
  readonly target: string;
  readonly capturedAt: string;
}

export interface FindingBase {
  readonly orgId: string;
  readonly runId: string;
  readonly applicationId: string;
  readonly hypothesis: string;
  /** CWE id or business-logic class. */
  readonly class?: string;
  /** CVSS vector/score, if applicable. */
  readonly severity?: string;
  /** plain-language money/data cost — the wedge. */
  readonly moneyDataImpact?: string;
  readonly suggestedPatch?: string;
}

export interface Confirmed extends FindingBase {
  readonly state: "confirmed";
  readonly proof: ProofArtifact; // REQUIRED — the invariant, at the type level.
}
export interface Suspected extends FindingBase {
  readonly state: "suspected";
  /** why we think it's reachable, and what would prove it. */
  readonly whatWouldProveIt: string;
  readonly proof?: undefined;
}
export interface NoIssue extends FindingBase {
  readonly state: "no_issue";
  /** the PoC we ran that failed / the control that held. */
  readonly checkedBy: string;
}
export interface NotAssessed {
  readonly state: "not_assessed";
  readonly orgId: string;
  readonly runId: string;
  readonly applicationId: string;
  /** why it was out of this run's coverage — honesty about scope. */
  readonly reason: string;
}

export type Finding = Confirmed | Suspected | NoIssue | NotAssessed;

export class NoExploitNoAlertError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = "NoExploitNoAlertError";
  }
}

/**
 * The ONLY path to a Confirmed finding. A hypothesis is promoted to Confirmed
 * exclusively by presenting a verified ProofArtifact whose digest matches its
 * contents. There is no setter, no `state = "confirmed"`, no LLM opinion.
 */
export function confirmWithProof(
  base: FindingBase,
  proof: ProofArtifact,
  verifyDigest: (p: ProofArtifact) => boolean,
): Confirmed {
  if (!proof || !proof.poc || !proof.evidence) {
    throw new NoExploitNoAlertError(
      "Cannot confirm: no executed proof-of-concept artifact.",
    );
  }
  if (!verifyDigest(proof)) {
    throw new NoExploitNoAlertError(
      "Cannot confirm: proof artifact digest does not match its contents.",
    );
  }
  if (proof.target.toLowerCase().includes("prod")) {
    // defence in depth: proofs run against ephemeral/staging, never production.
    throw new NoExploitNoAlertError(
      "Refusing to confirm against a production-looking target.",
    );
  }
  return { ...base, state: "confirmed", proof };
}

export function suspected(base: FindingBase, whatWouldProveIt: string): Suspected {
  return { ...base, state: "suspected", whatWouldProveIt, proof: undefined };
}
export function noIssue(base: FindingBase, checkedBy: string): NoIssue {
  return { ...base, state: "no_issue", checkedBy };
}
export function notAssessed(
  ids: Pick<FindingBase, "orgId" | "runId" | "applicationId">,
  reason: string,
): NotAssessed {
  return { ...ids, state: "not_assessed", reason };
}

/** A report never lets silence imply safety. */
export function isAlertable(f: Finding): boolean {
  // Only Confirmed findings become alerts. Everything else is context.
  return f.state === "confirmed";
}
