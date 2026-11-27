/**
 * Evidence pack (tracker P1-03): an auditor-ready record of continuous testing.
 *
 * From a StoragePort, an org id and a time window this builds ONE pack (JSON +
 * a self-contained HTML render) holding:
 *   - assessment runs in the window, counted by state;
 *   - confirmed (exploit-proven) findings with their sha256 proof digests;
 *   - remediation per finding: open, closed after a recorded re-verification,
 *     or closed with no re-verification recorded (never called "verified" then);
 *   - the audit-ledger slice for those runs, with the FULL org chain verified
 *     against the org public key (a slice cannot be verified on its own: the
 *     chain starts at seq 1 with an empty prevHash), plus the hashes an auditor
 *     needs to re-check the slice against a full ledger download;
 *   - coverage and limits: what was NOT tested or not proven (publish the misses).
 *
 * Each section names the controls it is evidence RELEVANT TO (control-map.ts).
 * It is evidence for an auditor, never an attestation.
 *
 * Redaction by default: no PoC, target, response evidence, hypothesis, impact
 * text, suggested patch or ledger payload. Ledger payloads are replaced by
 * sha256(canonical(payload)) so they can still be matched to the full ledger (for an event
 * retention compacted, the STORED payload digest; PW-04 6a).
 * `includeExploitDetail: true` (CLI only; the API never sets it) adds them back.
 *
 * Window rule: the store keeps no per-event timestamps, so a run is IN the
 * window when its startedAt falls in [from, to]; findings and ledger events
 * are selected through their runId. A date-only `to` means the end of that day.
 */
import type { KeyObject } from "node:crypto";
import type { StoragePort, RunRecord, FindingRecord, AuditRecord } from "../store/port.ts";
import { storeAuditToLog } from "../store/persist.ts";
import { chainSummary, chainSummaryLine, ledgerPayloadSha256, type ChainSummary } from "../audit/log.ts";
import { PRODUCT_NAME, WIRE_PREFIX } from "../brand.ts";
import {
  CONTROL_SOURCES, DISCLAIMER, SECTION_WHY, controlsFor,
  type ControlRef, type PackSection,
} from "./control-map.ts";

export interface EvidencePackOptions {
  orgId: string;
  from: string;
  to: string;
  /** org public key; omit → the ledger is reported as not verified (null). */
  auditPublicKey?: KeyObject;
  /** add PoCs, targets, evidence, hypotheses, patches and ledger payloads. Default false. */
  includeExploitDetail?: boolean;
  /** clock for generatedAt (tests). */
  now?: Date;
}

export interface PackFinding {
  id: string | null;
  runId: string;
  applicationId: string;
  class: string | null;
  severity: string | null;
  proofDigest: string | null;
  detectedAt: string | null;
  remediation: {
    state: string;
    /** verified = closed after a recorded re-run of the same exploit failed. */
    status: "open" | "verified" | "closed_unverified";
    verifiedAt: string | null;
    note: string;
  };
  detail?: {
    hypothesis: string | null;
    moneyDataImpact: string | null;
    poc: string | null;
    target: string | null;
    evidence: Record<string, unknown> | null;
    suggestedPatch: string | null;
  };
}

export interface PackLedgerEvent {
  seq: number;
  runId: string | null;
  action: string;
  /** the stored payloadDigest for a compacted event (null if none), else sha256(canonical(payload)). */
  payloadSha256: string | null;
  /** retention removed this event's payload; its digest, hash and signature are kept. */
  compacted: boolean;
  prevHash: string | null;
  thisHash: string;
  signature: string;
  payload?: Record<string, unknown>;
}

/** The pack's `kind`: `xtarwall.evidence-pack`. */
export const EVIDENCE_PACK_KIND = `${WIRE_PREFIX}.evidence-pack` as const;

export interface EvidencePack {
  kind: typeof EVIDENCE_PACK_KIND;
  version: 1;
  product: string;
  orgId: string;
  generatedAt: string;
  window: { from: string; to: string; rule: string };
  disclaimer: string;
  exploitDetailIncluded: boolean;
  sections: {
    assessments: { evidenceFor: ControlRef[]; why: string; total: number; byStatus: Record<string, number>; byTrigger: Record<string, number>; applications: string[] };
    findings: { evidenceFor: ControlRef[]; why: string; confirmed: number; bySeverity: Record<string, number>; byClass: Record<string, number>; items: PackFinding[] };
    remediation: { evidenceFor: ControlRef[]; why: string; open: number; verified: number; closedUnverified: number };
    ledger: {
      evidenceFor: ControlRef[]; why: string;
      chainVerified: boolean | null; chainBreak: string | null;
      /** counts behind chainVerified: content-checked vs compacted events, and any break
       *  (link-only when no public key was supplied). Never a bare "valid". */
      chainReport: ChainSummary & { line: string };
      fullChainEvents: number; chainHead: { seq: number; thisHash: string } | null;
      slice: { events: number; seqFrom: number | null; seqTo: number | null; firstPrevHash: string | null; lastThisHash: string | null };
      publicKeyPem: string | null;
      events: PackLedgerEvent[];
    };
    coverage: {
      evidenceFor: ControlRef[]; why: string;
      notAssessed: { runId: string; applicationId: string; class: string | null }[];
      suspectedNotProven: number;
      testedNoExploitWorked: number;
      runsNotCompleted: { runId: string; status: string }[];
      runsWithoutStartTime: number;
      limits: string[];
    };
  };
  sources: { key: string; title: string; url: string; verified: string }[];
}

const DAY_ONLY = /^\d{4}-\d{2}-\d{2}$/;

/** Parse the window bounds; a date-only `to` is the end of that day (UTC). */
export function parseWindow(from: string, to: string): { from: Date; to: Date } {
  const f = new Date(DAY_ONLY.test(from) ? `${from}T00:00:00.000Z` : from);
  const t = new Date(DAY_ONLY.test(to) ? `${to}T23:59:59.999Z` : to);
  if (Number.isNaN(f.getTime()) || Number.isNaN(t.getTime())) throw new Error(`bad window: --from ${from} --to ${to} (use YYYY-MM-DD or an ISO timestamp)`);
  if (f > t) throw new Error(`bad window: --from is after --to`);
  return { from: f, to: t };
}

const tally = (xs: (string | null | undefined)[]) => {
  const out: Record<string, number> = {};
  for (const x of xs) { const k = x ?? "unspecified"; out[k] = (out[k] ?? 0) + 1; }
  return out;
};
/** a driver may hand back timestamptz as a Date or a string: accept both. */
const isoOrNull = (v: unknown) => {
  const t = v instanceof Date ? v.getTime() : typeof v === "string" ? Date.parse(v) : NaN;
  return Number.isNaN(t) ? null : new Date(t).toISOString();
};

const LIMITS = [
  "Only candidates the engine selected for each application were assessed. This is not an exhaustive test of the application.",
  "Only applications with a signed scope grant were tested; anything outside that scope was not tested.",
  "Weakness classes outside the engine's current attack classes were not tested.",
  "'Tested, no exploit worked' means the exploit failed in that run on an ephemeral copy. It does not show that no weakness exists.",
  "A 'suspected' lead was not proven by an executed exploit and is not counted as a finding.",
];

export async function buildEvidencePack(store: StoragePort, opts: EvidencePackOptions): Promise<EvidencePack> {
  const win = parseWindow(opts.from, opts.to);
  const detail = opts.includeExploitDetail === true;
  const [allRuns, allFindings, audit] = await Promise.all([
    store.listRuns(opts.orgId), store.listFindings(opts.orgId), store.listAudit(opts.orgId),
  ]);
  const chain = [...audit].sort((a, b) => a.seq - b.seq);

  const inWindow = (r: RunRecord) => {
    const iso = isoOrNull(r.startedAt);
    if (!iso) return false;
    const t = Date.parse(iso);
    return t >= win.from.getTime() && t <= win.to.getTime();
  };
  const runs = allRuns.filter(inWindow);
  const runIds = new Set(runs.map((r) => r.id));
  const runById = new Map(allRuns.map((r) => [r.id, r]));
  const findings = allFindings.filter((f) => runIds.has(f.runId));
  const confirmed = findings.filter((f) => f.state === "confirmed");

  // re-verification facts: ONLY a fix.verified event naming this exact finding.
  // (A run-level event must not mark every closed finding in a multi-finding run
  // as verified — that would overstate remediation. Codex review #2.)
  const fixEvents = chain.filter((e) => e.action === "fix.verified");
  const fixFor = (f: FindingRecord) => f.id ? fixEvents.find((e) => (e.payload as any)?.findingId === f.id) : undefined;

  const items: PackFinding[] = confirmed.map((f) => {
    const state = f.remediationState ?? "open";
    const fx = fixFor(f);
    let status: PackFinding["remediation"]["status"] = "open";
    let verifiedAt: string | null = null;
    let note: string;
    if (state === "closed" && fx) {
      status = "verified";
      verifiedAt = isoOrNull((fx.payload as any)?.at) ?? isoOrNull(fx.runId ? runById.get(fx.runId)?.finishedAt : null);
      note = `Fix re-tested with the same exploit (ledger #${fx.seq})${verifiedAt ? "" : "; date not recorded"}.`;
    } else if (state === "closed") {
      status = "closed_unverified";
      note = "Closed, but no re-verification is recorded in the ledger.";
    } else {
      note = state === "open" ? "Open." : `Open (${state.replace(/_/g, " ")}).`;
    }
    const a = f.exploitArtifact ?? null;
    const run = runById.get(f.runId);
    const out: PackFinding = {
      id: f.id ?? null, runId: f.runId, applicationId: f.applicationId,
      class: f.class ?? null, severity: f.severity ?? null,
      proofDigest: a?.digest ?? null,
      detectedAt: isoOrNull(a?.capturedAt) ?? isoOrNull(run?.startedAt),
      remediation: { state, status, verifiedAt, note },
    };
    if (detail) {
      out.detail = {
        hypothesis: f.hypothesis ?? null, moneyDataImpact: f.moneyDataImpact ?? null,
        poc: a?.poc ?? null, target: a?.target ?? null, evidence: a?.evidence ?? null, suggestedPatch: f.suggestedPatch ?? null,
      };
    }
    return out;
  });

  // ledger: verify the FULL chain; ship the slice for the window's runs (+ their fix events).
  const summary = chainSummary(chain.map(storeAuditToLog), opts.auditPublicKey ?? null);
  const chainReport = { ...summary, line: chainSummaryLine(summary) };
  let chainVerified: boolean | null = null;
  let chainBreak: string | null = summary.break;
  if (opts.auditPublicKey) chainVerified = summary.break === null;
  const fixSeqs = new Set(confirmed.map(fixFor).filter(Boolean).map((e) => (e as AuditRecord).seq));
  const slice = chain.filter((e) => (e.runId != null && runIds.has(e.runId)) || fixSeqs.has(e.seq));
  const events: PackLedgerEvent[] = slice.map((e) => {
    const ev: PackLedgerEvent = {
      seq: e.seq, runId: e.runId ?? null, action: e.action,
      payloadSha256: ledgerPayloadSha256(e), compacted: e.compacted === true,
      prevHash: e.prevHash ?? null, thisHash: e.thisHash, signature: e.signature,
    };
    if (detail && e.compacted !== true) ev.payload = e.payload;
    return ev;
  });
  const head = chain.length ? { seq: chain[chain.length - 1].seq, thisHash: chain[chain.length - 1].thisHash } : null;

  const sec = (s: PackSection) => ({ evidenceFor: controlsFor(s), why: SECTION_WHY[s] });
  return {
    kind: EVIDENCE_PACK_KIND,
    version: 1,
    product: PRODUCT_NAME,
    orgId: opts.orgId,
    generatedAt: (opts.now ?? new Date()).toISOString(),
    window: {
      from: win.from.toISOString(), to: win.to.toISOString(),
      rule: "A run is in the window when its start time falls between from and to (inclusive). Findings and ledger events are selected through their run.",
    },
    disclaimer: DISCLAIMER,
    exploitDetailIncluded: detail,
    sections: {
      assessments: {
        ...sec("assessments"), total: runs.length,
        byStatus: tally(runs.map((r) => r.status ?? "queued")),
        byTrigger: tally(runs.map((r) => r.trigger)),
        applications: [...new Set(runs.map((r) => r.applicationId))].sort(),
      },
      findings: {
        ...sec("findings"), confirmed: confirmed.length,
        bySeverity: tally(confirmed.map((f) => f.severity)),
        byClass: tally(confirmed.map((f) => f.class)),
        items,
      },
      remediation: {
        ...sec("remediation"),
        open: items.filter((i) => i.remediation.status === "open").length,
        verified: items.filter((i) => i.remediation.status === "verified").length,
        closedUnverified: items.filter((i) => i.remediation.status === "closed_unverified").length,
      },
      ledger: {
        ...sec("ledger"), chainVerified, chainBreak, chainReport,
        fullChainEvents: chain.length, chainHead: head,
        slice: {
          events: slice.length,
          seqFrom: slice.length ? slice[0].seq : null,
          seqTo: slice.length ? slice[slice.length - 1].seq : null,
          firstPrevHash: slice.length ? slice[0].prevHash ?? null : null,
          lastThisHash: slice.length ? slice[slice.length - 1].thisHash : null,
        },
        publicKeyPem: opts.auditPublicKey ? String(opts.auditPublicKey.export({ type: "spki", format: "pem" })) : null,
        events,
      },
      coverage: {
        ...sec("coverage"),
        notAssessed: findings.filter((f) => f.state === "not_assessed").map((f) => ({ runId: f.runId, applicationId: f.applicationId, class: f.class ?? null })),
        suspectedNotProven: findings.filter((f) => f.state === "suspected").length,
        testedNoExploitWorked: findings.filter((f) => f.state === "no_issue").length,
        runsNotCompleted: runs.filter((r) => r.status && r.status !== "done").map((r) => ({ runId: r.id, status: r.status as string })),
        runsWithoutStartTime: allRuns.filter((r) => !isoOrNull(r.startedAt)).length,
        limits: LIMITS,
      },
    },
    sources: Object.values(CONTROL_SOURCES).map((s) => ({ ...s })),
  };
}

/* ── HTML render: self-contained, no scripts, no external URLs ─────────── */

export function escapeHtml(v: unknown): string {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c] as string));
}
const e = escapeHtml;
const FW: Record<string, string> = { "SOC2-TSC-2017": "SOC 2 TSC 2017", "ISO27001-2022-AnnexA": "ISO/IEC 27001:2022 Annex A" };
const dash = (v: unknown) => (v === null || v === undefined || v === "" ? "—" : e(v));
const day = (iso: string | null) => (iso ? e(iso.slice(0, 10)) : "date not recorded");
const kv = (o: Record<string, number>) => Object.entries(o).length ? Object.entries(o).map(([k, n]) => `<span class="kv"><b>${e(n)}</b> ${e(k.replace(/_/g, " "))}</span>`).join("") : `<span class="kv">none</span>`;
const short = (h: string | null) => (h ? `${e(h.slice(0, 12))}…${e(h.slice(-8))}` : "—");

function controls(refs: ControlRef[]): string {
  return `<div class="ctl"><span class="lbl">Evidence relevant to</span><ul>${refs.map((c) =>
    `<li><span class="mono">${e(FW[c.framework] ?? c.framework)} ${e(c.id)}</span> ${e(c.title)}</li>`).join("")}</ul></div>`;
}

export function renderEvidencePackHtml(p: EvidencePack): string {
  const S = p.sections;
  const L = S.ledger;
  const seal = (L.chainVerified === true ? `<span class="dot ok"></span>Chain verified against the org public key`
    : L.chainVerified === false ? `<span class="dot bad"></span>Chain verification FAILED: ${e(L.chainBreak)}`
    : `<span class="dot"></span>Not verified: no org public key was supplied`) + ` <span class="note">(${e(L.chainReport.line)})</span>`;
  const stCls = (s: string) => (s === "verified" ? "ok" : s === "open" ? "bad" : "warn");
  const stTxt = (s: string) => (s === "verified" ? "Fix verified" : s === "open" ? "Open" : "Closed, not re-verified");

  const findingRows = S.findings.items.map((f) => `<tr>
      <td>${dash(f.severity)}</td><td class="mono">${dash(f.class)}</td><td class="mono">${dash(f.applicationId)}</td>
      <td class="mono">${f.proofDigest ? "sha256:" + short(f.proofDigest) : "—"}</td><td>${day(f.detectedAt)}</td>
      <td><span class="dot ${stCls(f.remediation.status)}"></span>${e(stTxt(f.remediation.status))}<div class="note">${e(f.remediation.note)}${f.remediation.verifiedAt ? " Verified " + day(f.remediation.verifiedAt) + "." : ""}</div></td>
    </tr>${f.detail ? `<tr class="detail"><td colspan="6"><div class="lbl">Exploit detail (included on request)</div><pre>${e(JSON.stringify(f.detail, null, 2))}</pre></td></tr>` : ""}`).join("");

  const ledgerRows = L.events.slice(0, 200).map((ev) => `<tr><td class="mono">#${e(ev.seq)}</td><td>${e(ev.action)}</td><td class="mono">${dash(ev.runId)}</td><td class="mono">${ev.compacted ? "compacted · " : ""}${short(ev.payloadSha256)}</td><td class="mono">${short(ev.thisHash)}</td></tr>`).join("");
  const C = S.coverage;

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${e(p.product)} evidence pack · ${e(p.orgId)} · ${e(p.window.from.slice(0, 10))} to ${e(p.window.to.slice(0, 10))}</title>
<style>
:root{--bg:#fff;--fg:#17171a;--mute:#5c5c66;--line:#e2e2e6;--ok:#2f8f6b;--bad:#c4373d;--warn:#b7861d}
@media (prefers-color-scheme:dark){:root{--bg:#09090b;--fg:#ededf0;--mute:#9a9aa4;--line:#2a2a31;--ok:#43b98c;--bad:#f0555b;--warn:#e0b043}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-variant-numeric:tabular-nums}
main{max-width:1040px;margin:0 auto;padding:32px 16px 64px}h1{font-size:24px;margin:4px 0 8px;font-weight:600}h2{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--mute);margin:0 0 10px;font-weight:600}
section{border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:16px 0}.mono,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-ligatures:none}
.note{color:var(--mute);font-size:13px}.lbl{font-size:12px;text-transform:uppercase;letter-spacing:.07em;color:var(--mute)}
.kv{display:inline-block;margin:0 16px 4px 0}.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--mute);margin-right:7px;vertical-align:1px}.dot.ok{background:var(--ok)}.dot.bad{background:var(--bad)}.dot.warn{background:var(--warn)}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:7px 8px;border-top:1px solid var(--line);vertical-align:top}th{font-weight:500;color:var(--mute);border-top:0}
.ctl ul{margin:6px 0 0;padding-left:18px}.ctl li{margin:2px 0}.ctl{margin-top:12px;padding-top:10px;border-top:1px solid var(--line)}
pre{white-space:pre-wrap;word-break:break-all;font-size:12px;margin:6px 0 0}.disc{font-size:13px}.wrap{overflow-x:auto}
@media print{section{break-inside:avoid}}
</style></head><body><main>
<div class="lbl">${e(p.product)} · evidence pack</div>
<h1>Continuous security testing evidence for ${e(p.orgId)}</h1>
<p class="note">Window ${e(p.window.from)} to ${e(p.window.to)} · generated ${e(p.generatedAt)}. ${e(p.window.rule)}</p>
<p class="disc">${e(p.disclaimer)}</p>
${p.exploitDetailIncluded ? `<p class="disc"><span class="dot bad"></span>This copy includes exploit detail (PoCs, targets, responses). Handle it as sensitive.</p>` : `<p class="note">Exploit detail (PoCs, targets, responses, hypotheses, patches, ledger payloads) is left out. Ledger payloads are shown as sha256 digests.</p>`}

<section><h2>1 · Assessment runs</h2><p class="note">${e(S.assessments.why)}</p>
<div><span class="kv"><b>${e(S.assessments.total)}</b> runs</span>${kv(S.assessments.byStatus)}</div>
<div class="note">By trigger: ${Object.entries(S.assessments.byTrigger).map(([k, n]) => `${e(k)} ${e(n)}`).join(" · ") || "none"} · Applications: ${S.assessments.applications.map(e).join(", ") || "none"}</div>
${controls(S.assessments.evidenceFor)}</section>

<section><h2>2 · Proven findings</h2><p class="note">${e(S.findings.why)}</p>
<div><span class="kv"><b>${e(S.findings.confirmed)}</b> confirmed</span>${kv(S.findings.bySeverity)}</div>
<div class="wrap"><table><thead><tr><th>Severity</th><th>Class</th><th>Application</th><th>Proof digest</th><th>Detected</th><th>Remediation</th></tr></thead><tbody>${findingRows || `<tr><td colspan="6" class="note">No confirmed findings in this window.</td></tr>`}</tbody></table></div>
${controls(S.findings.evidenceFor)}</section>

<section><h2>3 · Remediation and re-verification</h2><p class="note">${e(S.remediation.why)}</p>
<div><span class="kv"><span class="dot ok"></span><b>${e(S.remediation.verified)}</b> fix verified</span><span class="kv"><span class="dot warn"></span><b>${e(S.remediation.closedUnverified)}</b> closed, not re-verified</span><span class="kv"><span class="dot bad"></span><b>${e(S.remediation.open)}</b> open</span></div>
${controls(S.remediation.evidenceFor)}</section>

<section><h2>4 · Signed audit ledger</h2><p class="note">${e(L.why)}</p>
<p>${seal}</p>
<div class="note">Full chain: ${e(L.fullChainEvents)} events, head #${dash(L.chainHead?.seq)} <span class="mono">${short(L.chainHead?.thisHash ?? null)}</span>. This window: ${e(L.slice.events)} events, #${dash(L.slice.seqFrom)} to #${dash(L.slice.seqTo)}; first prevHash <span class="mono">${short(L.slice.firstPrevHash)}</span>, last thisHash <span class="mono">${short(L.slice.lastThisHash)}</span>. Re-check: verify the full ledger download with the key below, then match these hashes.</div>
${L.publicKeyPem ? `<div class="lbl" style="margin-top:10px">Org public key (Ed25519, SPKI PEM)</div><pre>${e(L.publicKeyPem)}</pre>` : ""}
<div class="wrap"><table><thead><tr><th>Seq</th><th>Action</th><th>Run</th><th>Payload sha256</th><th>thisHash</th></tr></thead><tbody>${ledgerRows || `<tr><td colspan="5" class="note">No ledger events in this window.</td></tr>`}</tbody></table></div>
${L.events.length > 200 ? `<p class="note">First 200 of ${e(L.events.length)} events shown; the JSON pack holds all of them.</p>` : ""}
${controls(L.evidenceFor)}</section>

<section><h2>5 · Coverage and limits: what was NOT tested</h2><p class="note">${e(C.why)}</p>
<div><span class="kv"><b>${e(C.notAssessed.length)}</b> not assessed</span><span class="kv"><b>${e(C.suspectedNotProven)}</b> suspected, not proven</span><span class="kv"><b>${e(C.testedNoExploitWorked)}</b> tested, no exploit worked</span><span class="kv"><b>${e(C.runsNotCompleted.length)}</b> runs not completed</span></div>
${C.notAssessed.length ? `<div class="note">Not assessed: ${C.notAssessed.map((n) => `${e(n.applicationId)} (${e(n.class ?? "class unspecified")}, run ${e(n.runId)})`).join("; ")}</div>` : ""}
${C.runsNotCompleted.length ? `<div class="note">Runs not completed: ${C.runsNotCompleted.map((r) => `${e(r.runId)} ${e(r.status)}`).join("; ")}</div>` : ""}
${C.runsWithoutStartTime ? `<div class="note">${e(C.runsWithoutStartTime)} run(s) have no start time and fall in no window.</div>` : ""}
<ul>${C.limits.map((l) => `<li>${e(l)}</li>`).join("")}</ul>
${controls(C.evidenceFor)}</section>

<section><h2>Control references: sources</h2>
<p class="note">Each control id and title was checked against these documents; the JSON pack carries the links.</p>
<ul>${p.sources.map((s) => `<li>${e(s.title)} <span class="note">(${e(s.verified)})</span></li>`).join("")}</ul></section>
</main></body></html>
`;
}
