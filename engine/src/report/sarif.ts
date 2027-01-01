/**
 * SARIF 2.1.0 export.
 *
 * The whole point of the engine is a report you can trust. SARIF is the OASIS
 * standard GitHub code scanning, Azure DevOps and most dashboards ingest, and
 * every SARIF `result` they show becomes an ALERT. So the "no exploit, no alert"
 * rule has to hold here too: ONLY Confirmed findings — the ones with an executed,
 * digest-verified proof — become `error` results. Suspected / No-issue / Not-assessed
 * are never emitted as results; a reader is never shown an alert we can't prove.
 *
 * The one exception, opt-in by the caller (PLAN 2.4; `xwatch scan --include-detected`,
 * off by default, so the default SARIF stays proven-only): settings detected on the machine
 * (infrastructure as code, `opts.detected`) are written at the LOWEST level, `note`,
 * each message opening "Detected, not proven", with no security-severity, so they
 * never read as a proven alert, and the run's `discipline` property then says
 * "detected-notes-included".
 *
 * Each result carries the proof digest as a partialFingerprint, so the same
 * confirmed exploit dedupes across runs instead of re-alerting. Pure function,
 * zero dependencies, deterministic output (stable ordering + key order).
 */
import { createHash } from "node:crypto";
import type { Confirmed, Finding } from "../findings/state.ts";
import { isAlertable } from "../findings/state.ts";
import { generalize } from "../corpus/corpus.ts";
import { PRODUCT_NAME, WIRE_PREFIX } from "../brand.ts";
import { PACKAGE_VERSION } from "../version.ts";
import { runNotes, type NotAssessedSummary } from "../export/sarif.ts";

/** Where a confirmed finding lives, for the report. Physical if we can point at
 *  a file+line; otherwise a logical location keyed by the application. */
export interface FindingLocation {
  /** repo-relative file path, e.g. "src/app/api/orders/[id]/route.ts". */
  uri?: string;
  startLine?: number;
  endLine?: number;
  /** a human name for a non-file location (endpoint, handler, flow). */
  logicalName?: string;
}

export interface SarifOptions {
  /** routes of the change that could not be assessed: notes of the run, never results, so no alert. */
  notAssessed?: NotAssessedSummary;
  toolVersion?: string;
  informationUri?: string;
  /** map a confirmed finding to a location; omit → logical location by app id. */
  locate?: (f: Confirmed) => FindingLocation | undefined;
  /** code-scanning category = `runAutomationDetails.id` (text before the last
   *  slash). GitHub keys each analysis by category: an upload replaces ONLY its
   *  own category's results, so a change that re-assesses a subset of watched
   *  candidates must upload one SARIF PER candidate under a STABLE per-candidate
   *  category (e.g. `xtarwall/<candidateId>/`, built by `sarifCategory`). A changing or shared category
   *  makes alerts never resolve, or wrongly marks un-reassessed ones "fixed". */
  category?: string;
  /** local, unproven findings to write as `note` results (engine/src/iac toDetectedNotes). */
  detected?: readonly DetectedNoteIn[];
}

/** structurally the same as engine/src/iac DetectedNote (kept here so the report module imports nothing from iac). */
/** `tag` names the check family in SARIF (default "infrastructure-as-code"; "local-code-check" for the code checks). */
export interface DetectedNoteIn { ruleId: string; title: string; cwe: string; fix: string[]; uri: string; startLine: number; resource: string; detail?: string; tag?: string }

function detectedRules(notes: readonly DetectedNoteIn[]): Json[] {
  const byId = new Map<string, DetectedNoteIn>();
  for (const n of notes) if (!byId.has(n.ruleId)) byId.set(n.ruleId, n);
  return [...byId.values()].map((n) => ({
    id: n.ruleId,
    name: n.ruleId.replace(/[^A-Za-z0-9]+/g, ""),
    shortDescription: { text: `${n.title} (detected, not proven)` },
    fullDescription: { text: `${n.title} Detected by reading files on the machine; nothing was attacked or proven.` },
    help: { text: `Fix: ${n.fix.join(" ")}` },
    defaultConfiguration: { level: "note" },
    properties: { tags: ["security", "detected-not-proven", n.tag ?? "infrastructure-as-code", n.cwe] },
  }));
}

function detectedResult(n: DetectedNoteIn): Json {
  return {
    ruleId: n.ruleId,
    level: "note",
    message: { text: `Detected, not proven: ${n.title}${n.detail ? ` (${n.detail})` : ""} Resource: ${n.resource}. Fix: ${n.fix.join(" ")}` },
    locations: [{ physicalLocation: { artifactLocation: { uri: n.uri }, region: { startLine: Math.max(1, n.startLine) } }, logicalLocations: [{ name: n.resource, kind: "resource" }] }],
    partialFingerprints: { xwDetectedId: createHash("sha256").update(`${n.ruleId}\n${n.uri}\n${n.resource}\n${n.detail ?? ""}`).digest("hex") },
    properties: { proven: false, detection: "local", cwe: n.cwe },
  };
}

type Json = Record<string, unknown>;

function ruleIdOf(f: Confirmed): string {
  return f.class ?? "DH-UNCLASSIFIED";
}

/** GitHub reads `security-severity` (0–10) to bucket alerts. Map from CVSS-ish
 *  severity if present; otherwise a confirmed money/data exploit is High (8.0). */
export function securitySeverity(f: Confirmed): string {
  if (f.severity) {
    const m = f.severity.match(/(\d+(?:\.\d+)?)\s*$/);
    if (m) return m[1];
  }
  return "8.0";
}

/** A STABLE identity for dedup: class + application + generalized PoC. The raw
 *  proof digest hashes volatile evidence (timestamps, request-ids), so it would
 *  change every run and GitHub would re-alert; this stays constant for the same
 *  weakness. The raw digest is still emitted as a property for traceability. */
export function stableFingerprint(f: Confirmed): string {
  const basis = `${ruleIdOf(f)}\n${f.applicationId}\n${generalize(f.proof.poc)}`;
  return createHash("sha256").update(basis).digest("hex");
}

/** The stable per-candidate code-scanning category: `xtarwall/<candidateId>/`. */
export function sarifCategory(candidateId: string): string {
  return `${WIRE_PREFIX}/${candidateId}/`;
}

/** Code scanning needs a physicalLocation.artifactLocation.uri to display a
 *  result, so we ALWAYS emit one — the real file path when the caller can locate
 *  it, else a synthetic per-application uri — and add a logicalLocation too. */
function locationOf(f: Confirmed, loc: FindingLocation | undefined): Json {
  const uri = loc?.uri ?? `${WIRE_PREFIX}/${f.applicationId || "unknown"}`;
  const region: Json = {};
  if (loc?.startLine != null) region.startLine = loc.startLine;
  if (loc?.endLine != null) region.endLine = loc.endLine;
  return {
    physicalLocation: {
      artifactLocation: { uri },
      ...(Object.keys(region).length ? { region } : {}),
    },
    logicalLocations: [{ name: loc?.logicalName ?? f.applicationId, kind: "resource" }],
  };
}

function buildRules(confirmed: Confirmed[]): Json[] {
  const byId = new Map<string, Confirmed>();
  for (const f of confirmed) if (!byId.has(ruleIdOf(f))) byId.set(ruleIdOf(f), f);
  return [...byId.values()].map((f) => ({
    id: ruleIdOf(f),
    name: ruleIdOf(f).replace(/[^A-Za-z0-9]+/g, ""),
    shortDescription: { text: `${ruleIdOf(f)} — confirmed by executed proof` },
    fullDescription: {
      text: `A weakness of class ${ruleIdOf(f)} that ${PRODUCT_NAME} confirmed by executing a proof-of-concept against an ephemeral copy of the target and capturing a replayable artifact.`,
    },
    defaultConfiguration: { level: "error" },
    properties: {
      tags: ["security", "proven-exploit", ruleIdOf(f)],
      "security-severity": securitySeverity(f),
    },
  }));
}

function buildResult(f: Confirmed, opts: SarifOptions): Json {
  const loc = opts.locate?.(f);
  const impact = f.moneyDataImpact ? ` Impact: ${f.moneyDataImpact}.` : "";
  const patch = f.suggestedPatch ? ` Suggested fix: ${f.suggestedPatch}.` : "";
  return {
    ruleId: ruleIdOf(f),
    level: "error",
    message: {
      text: `Confirmed: ${f.hypothesis}.${impact}${patch} Proof executed against ${f.proof.target} (sha256:${f.proof.digest}).`,
    },
    locations: [locationOf(f, loc)],
    // Stable dedup key (class+app+generalized PoC): same weakness → same
    // fingerprint → one alert, not a new one every run. Raw digest is a property.
    partialFingerprints: { dhStableId: stableFingerprint(f) },
    properties: {
      moneyDataImpact: f.moneyDataImpact ?? null,
      suggestedPatch: f.suggestedPatch ?? null,
      proofDigest: f.proof.digest,
      proofTarget: f.proof.target,
      proofCapturedAt: f.proof.capturedAt,
      runId: f.runId,
    },
  };
}

/**
 * Build a SARIF 2.1.0 log from a set of findings. Only Confirmed findings are
 * emitted as results (the alert discipline). Returns a plain object; callers
 * JSON.stringify it. Deterministic given the same findings in the same order.
 */
export function toSarif(findings: readonly Finding[], opts: SarifOptions = {}): Json {
  const confirmed = findings.filter(isAlertable) as Confirmed[];
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "XWatch",
            informationUri: opts.informationUri ?? "https://github.com/xtarwall/xwatch",
            version: opts.toolVersion ?? PACKAGE_VERSION,
            rules: [...buildRules(confirmed), ...detectedRules(opts.detected ?? [])],
          },
        },
        // stable per-category identity so GitHub resolves fixed alerts and never
        // overwrites another category's analysis (see SarifOptions.category).
        ...(opts.category ? { automationDetails: { id: opts.category } } : {}),
        ...(opts.notAssessed?.routes ? runNotes(opts.notAssessed) : {}),
        results: [...confirmed.map((f) => buildResult(f, opts)), ...(opts.detected ?? []).map(detectedResult)],
        // every error result we emit is proof-backed; record that as a run property, and say so when the caller
        // opted in to detected notes (they are `note` level, never proven).
        properties: {
          discipline: opts.detected && opts.detected.length ? "no-exploit-no-alert; detected-notes-included" : "no-exploit-no-alert",
          confirmed: confirmed.length,
          assessed: findings.length,
          ...(opts.notAssessed ? { notAssessed: opts.notAssessed.routes, signInNotKnown: opts.notAssessed.signInUnknown } : {}),
          ...(opts.detected && opts.detected.length ? { detectedNotProven: opts.detected.length } : {}),
        },
      },
    ],
  };
}

export function toSarifString(findings: readonly Finding[], opts: SarifOptions = {}): string {
  return JSON.stringify(toSarif(findings, opts), null, 2);
}
