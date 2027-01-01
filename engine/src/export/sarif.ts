/**
 * SARIF 2.1.0 from the export list (`--format sarif`), for `scan` AND `check` results.
 *
 * Proven findings are written exactly as `scan --sarif` (report/sarif.ts) has always written them: level "error",
 * rule `security-severity`, and the same `dhStableId` fingerprint, so code scanning keeps one alert per weakness.
 * Unproven findings ("detected, not proven") are level "note" on SEPARATE rules (`<rule>/detected`) that carry no
 * `security-severity` and no proof tag: GitHub buckets alerts by the rule's security-severity, which would otherwise
 * lift a note into a high alert.
 */
import { createHash } from "node:crypto";
import { PRODUCT_NAME } from "../brand.ts";
import { PACKAGE_VERSION } from "../version.ts";
import { NOT_PROVEN_LABEL, describe, type ExportFinding } from "./model.ts";

type Json = Record<string, unknown>;

export interface ExportSarifOptions {
  toolVersion?: string;
  /** code-scanning category (runAutomationDetails.id). */
  category?: string;
  notAssessed?: NotAssessedSummary;
}

/** What a check could not assess: how many routes, how many of them because their sign-in is not known, and which. */
export interface NotAssessedSummary { routes: number; signInUnknown: number; list: readonly { method: string; path: string; file: string; line: number; reason: string; signIn?: true }[] }
const MAX_NOTES = 1_000;
const noteText = (x: string): string => x.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, " ").slice(0, 600);
/** the run's own notes (SARIF "notifications"): a reader sees what was left open, and no tool turns them into alerts. */
export function runNotes(n: NotAssessedSummary): Json {
  return {
    invocations: [{
      executionSuccessful: true,
      toolExecutionNotifications: n.list.slice(0, MAX_NOTES).map((a) => ({
        level: "note",
        descriptor: { id: a.signIn ? "xwatch/sign-in-not-known" : "xwatch/not-assessed" },
        message: { text: noteText(`Not assessed: ${[a.method, a.path].filter(Boolean).join(" ") || a.file}. ${a.reason}.`) },
        ...(a.file && a.file !== "." ? { locations: [{ physicalLocation: { artifactLocation: { uri: sarifUri(a.file) }, ...(a.line > 0 ? { region: { startLine: a.line } } : {}) } }] } : {}),
      })),
    }],
  };
}

/** Rule ids are limited to [A-Za-z0-9_.-] (anything else becomes "_", plus 8 hex of the original so "A/B" and "A:B"
 *  stay two rules), so a proven rule id never holds a "/" and can never equal an unproven `<rule>/detected` id: the two
 *  namespaces stay apart by construction. */
const ruleSafe = (s: string): string => {
  const c = s.replace(/[^A-Za-z0-9_.-]/g, "_");
  return c === s && c ? c : `${c}_${createHash("sha256").update(s).digest("hex").slice(0, 8)}`;
};

export function sarifRuleId(f: ExportFinding): string {
  return f.proven ? ruleSafe(f.ruleId) : `${ruleSafe(f.ruleId)}/detected`;
}

/** A repo-relative path as a SARIF artifact URI: each segment percent-encoded (RFC 3986), so "#", "%", spaces and
 *  Next.js "[id]" segments are read as the file name, never as a fragment or an escape. */
export const sarifUri = (path: string): string => path.split("/").map(encodeURIComponent).join("/");

function rule(f: ExportFinding): Json {
  const id = sarifRuleId(f);
  if (f.proven) {
    return {
      id,
      name: f.ruleId.replace(/[^A-Za-z0-9]+/g, ""),
      shortDescription: { text: `${f.ruleId} — confirmed by executed proof` },
      fullDescription: { text: `A weakness of class ${f.ruleId} that ${PRODUCT_NAME} confirmed by executing a proof-of-concept against an ephemeral copy of the target and capturing a replayable artifact.` },
      defaultConfiguration: { level: "error" },
      properties: { tags: ["security", "proven-exploit", f.ruleId], "security-severity": f.securitySeverity ?? "8.0" },
    };
  }
  return {
    id,
    name: `${f.ruleId.replace(/[^A-Za-z0-9]+/g, "")}Detected`,
    shortDescription: { text: `${f.ruleId} — ${NOT_PROVEN_LABEL}` },
    fullDescription: { text: `A possible weakness of class ${f.ruleId} found by reading the code on this machine or by the free Xtarwall brain. Nothing was attacked or proven.` },
    defaultConfiguration: { level: "note" },
    properties: { tags: ["security", "detected-not-proven", f.ruleId] },
  };
}

function location(f: ExportFinding): Json {
  const l = f.location;
  const uri = l.file ? sarifUri(l.file) : `xwatch/${encodeURIComponent(l.resource ?? "app")}`;
  const logical = [l.method, l.route].filter(Boolean).join(" ") || l.resource;
  return {
    physicalLocation: { artifactLocation: { uri }, ...(l.line ? { region: { startLine: l.line } } : {}) },
    ...(logical ? { logicalLocations: [{ name: logical, kind: "resource" }] } : {}),
  };
}

export function exportSarif(list: readonly ExportFinding[], opts: ExportSarifOptions = {}): Json {
  const rules = new Map<string, Json>();
  for (const f of list) if (!rules.has(sarifRuleId(f))) rules.set(sarifRuleId(f), rule(f));
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
      tool: { driver: { name: "XWatch", informationUri: "https://github.com/xtarwall/xwatch", version: opts.toolVersion ?? PACKAGE_VERSION, rules: [...rules.values()] } },
      ...(opts.category ? { automationDetails: { id: opts.category } } : {}),
      ...(opts.notAssessed ? runNotes(opts.notAssessed) : {}),
      results: list.map((f) => ({
        ruleId: sarifRuleId(f),
        level: f.proven ? "error" : "note",
        message: { text: f.proven ? `Confirmed: ${describe(f)}${f.proofDigest ? ` Proof sha256:${f.proofDigest}.` : ""}` : describe(f) },
        locations: [location(f)],
        partialFingerprints: { dhStableId: f.fingerprint },
        properties: {
          status: f.status, proven: f.proven, origin: f.origin, checkSeverity: f.checkSeverity, findingId: f.id,
          fix: f.fix, ...(f.impact ? { moneyDataImpact: f.impact } : {}), ...(f.proofDigest ? { proofDigest: f.proofDigest } : {}),
        },
      })),
      properties: { discipline: "no-exploit-no-alert", proven: list.filter((f) => f.proven).length, detectedNotProven: list.filter((f) => !f.proven).length, ...(opts.notAssessed ? { notAssessed: opts.notAssessed.routes, signInNotKnown: opts.notAssessed.signInUnknown } : {}) },
    }],
  };
}
