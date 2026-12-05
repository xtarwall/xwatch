/**
 * XWatch, the local MCP front door (P2-04): the logic behind the four tools,
 * kept apart from the MCP SDK so it can be tested directly.
 *
 * Authority comes ONLY from the user's environment, set when they add the server to
 * their coding agent. Tool arguments can only narrow a scan, never widen it:
 *   • the target, grants file, candidates module, org and key dir are env-only;
 *   • an ACTIVE test (executing a PoC) needs all of: the agent asks (`active: true`),
 *     the user allowed it for this exact target (DH_MCP_ACTIVE_CONSENT = DH_TARGET, the
 *     per-target "authorization signed + backup exists" confirmation), and an active
 *     scope grant for it in DH_GRANTS. Otherwise every grant is downgraded to passive,
 *     so the engine's own gate (`authorize()` in assessCandidate) refuses execution and
 *     the finding stays Suspected. With no grant at all it is Not assessed.
 *   • assessments go through createEngineScanner → assessCandidate, so the tier gate,
 *     the production-target abort and the env-binding check all run unchanged.
 *
 * Model (F8): when the user put their OWN model key in the env, the real vendor adapters
 * (model/factory.ts: Anthropic, OpenAI, Gemini) are registered on every scan's router; with
 * no key every model call is the offline mock ($0), as before. Paid calls still need
 * DH_RUN_BUDGET_CENTS (SEC-10). `status` reports the vendor, model and which variable the
 * key came from, never a value.
 *
 * Every scan seals a run record onto the org's Ed25519 hash-chained ledger (even a scan
 * with nothing to assess), the assessments add their own events through
 * recordAssessment, and the chain is verified before the result is returned.
 */
import { randomUUID, type KeyObject } from "node:crypto";
import { mkdir, realpath, writeFile } from "node:fs/promises";
import { isAbsolute, join, relative, sep } from "node:path";
import { createHash } from "node:crypto";
import { MemoryStore } from "../store/memory.ts";
import { logAuditToStore, storeAuditToLog } from "../store/persist.ts";
import { AuditLog, chainSummary, chainSummaryLine, sealEvents } from "../audit/log.ts";
import { publicToPem } from "../keys/provider.ts";
import { FileKeyProvider } from "../keys/file-provider.ts";
import { ModelRouter, withRunBudget } from "../model/router.ts";
import { modelsFromEnv, ModelConfigError, MODEL_KEY_VARS, type ModelSetup } from "../model/factory.ts";
import { IntelSession } from "../triggers/intel-hook.ts";
import { MemoryIntelStore } from "../store/intel-memory.ts";
import type { IntelPort } from "../store/intel-port.ts";
import { withProfileWriter } from "../github/profile-writer.ts";
import { runBudgetCentsFromEnv, RUN_BUDGET_ENV } from "../economics/budget-args.ts";
import { affectedCandidates } from "../triggers/change-impact.ts";
import { createEngineScanner, type EngineCandidate } from "../github/engine-scanner.ts";
import type { ScopeGrant } from "../core/gate.ts";
import type { Finding } from "../findings/state.ts";
import { changedFiles, containPath, resolveRepo, RepoRefusal, within, type ResolvedRepo } from "./repo.ts";
import { PACKAGE_VERSION } from "../version.ts";

/** The Watch product's public name (P2-04; LATEST-BRAINSTORM §5: the product is Xtarwall). Kept in this ONE
 *  constant because the tool names are fixed as `xtarwall_*`; engine/src/brand.ts still carries the engine's
 *  working name and is renamed separately. */
export const WATCH_NAME = "XWatch";
/** Read from package.json at runtime (engine/src/version.ts): never a hard-coded string. */
export const WATCH_VERSION = PACKAGE_VERSION;

/** env variables whose PRESENCE marks "the user brought their own model key" (model/factory.ts). Values are never read out. */
export { MODEL_KEY_VARS };

const MAX_TEXT = 300;
const MAX_LIST = 50;

/** Repo- or engine-supplied text going back to the agent: one line, no control chars, capped. */
export function clean(s: unknown, max = MAX_TEXT): string {
  const t = String(s ?? "").replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, " ").trim();
  return t.length > max ? t.slice(0, max - 1) + "…" : t;
}

export interface WatchEnv {
  [k: string]: string | undefined;
}

export interface WatchConfig {
  orgId: string;
  applicationId: string;
  target?: string;
  grants: ScopeGrant[];
  candidates: EngineCandidate[];
  allowedRoots: string[];
  /** DH_MCP_ACTIVE_CONSENT === target: the user's per-target active-test confirmation. */
  activeConsent: boolean;
  budgetCents: number | undefined;
  modelKeyVars: string[];
  /** F8: the real model adapters built from the env (empty = offline mock). Holds keys in #private fields only. */
  models: ModelSetup;
  keySource: "file" | "ephemeral";
  signingKey: KeyObject;
  publicKey: KeyObject;
  /** optional dir (outside any scanned repo) where each run's sealed records are written, 0600. */
  ledgerDir?: string;
  warnings: string[];
}

export class WatchConfigError extends Error {}

function validGrant(g: unknown): g is ScopeGrant {
  const x = g as ScopeGrant;
  return !!x && typeof x.orgId === "string" && typeof x.target === "string" && (x.tier === "passive" || x.tier === "active") && typeof x.expiresAt === "number";
}

function validCandidate(c: unknown): c is EngineCandidate {
  const x = c as EngineCandidate;
  return !!x && typeof x.id === "string" && Array.isArray(x.watches) && x.watches.every((w) => typeof w === "string") && !!x.plan && !!x.provisioner && !!x.runner;
}

/** Build the config from the user's env. Throws WatchConfigError on anything malformed
 *  (the server refuses to start, as `dh` does on a bad budget). */
export async function loadWatchConfig(env: WatchEnv, seams: { candidates?: EngineCandidate[]; grants?: ScopeGrant[]; readFile?: (p: string) => Promise<string>; models?: Parameters<typeof modelsFromEnv>[1] } = {}): Promise<WatchConfig> {
  const warnings: string[] = [];
  let budgetCents: number | undefined;
  try { budgetCents = runBudgetCentsFromEnv(env); } catch (e) { throw new WatchConfigError(e instanceof Error ? e.message : String(e)); }

  const orgId = env.DH_ORG_ID?.trim() || "local";
  const applicationId = env.DH_APPLICATION_ID?.trim() || "local-repo";
  const target = env.DH_TARGET?.trim() || undefined;

  let grants: ScopeGrant[] = seams.grants ?? [];
  if (!seams.grants && env.DH_GRANTS) {
    if (!isAbsolute(env.DH_GRANTS)) throw new WatchConfigError("DH_GRANTS must be an absolute path");
    const rf = seams.readFile ?? (async (p: string) => (await import("node:fs/promises")).readFile(p, "utf8"));
    let parsed: unknown;
    try { parsed = JSON.parse(await rf(env.DH_GRANTS)); } catch { throw new WatchConfigError("DH_GRANTS could not be read as JSON"); }
    if (!Array.isArray(parsed) || !parsed.every(validGrant)) throw new WatchConfigError("DH_GRANTS must be a JSON array of {orgId, target, tier, expiresAt}");
    grants = parsed;
  }

  let candidates: EngineCandidate[] = seams.candidates ?? [];
  if (!seams.candidates && env.DH_CANDIDATES) {
    if (!isAbsolute(env.DH_CANDIDATES)) throw new WatchConfigError("DH_CANDIDATES must be an absolute path");
    let mod: { default?: unknown };
    try { mod = await import(env.DH_CANDIDATES); } catch { throw new WatchConfigError("DH_CANDIDATES module could not be loaded"); }
    if (!Array.isArray(mod.default) || !mod.default.every(validCandidate)) {
      throw new WatchConfigError("DH_CANDIDATES must 'export default' an EngineCandidate[] (id, watches[], plan, provisioner, runner)");
    }
    candidates = mod.default;
  }
  if (candidates.length > 0 && !target) throw new WatchConfigError("DH_TARGET is required when DH_CANDIDATES is set (the scope target the grants name)");

  let signingKey: KeyObject, publicKey: KeyObject, keySource: "file" | "ephemeral";
  if (env.DH_KEY_DIR) {
    if (!isAbsolute(env.DH_KEY_DIR)) throw new WatchConfigError("DH_KEY_DIR must be an absolute path");
    const kp = new FileKeyProvider(env.DH_KEY_DIR);
    signingKey = await kp.signingKey(orgId);
    const pub = await kp.publicKey(orgId);
    if (!pub) throw new WatchConfigError("DH_KEY_DIR holds no usable key for the org");
    publicKey = pub;
    keySource = "file";
  } else {
    const kp = AuditLog.newKeypair();
    signingKey = kp.privateKey; publicKey = kp.publicKey; keySource = "ephemeral";
    warnings.push("no DH_KEY_DIR: the ledger is signed with a key that lives only as long as this server process");
  }

  const ledgerDir = env.DH_MCP_LEDGER_DIR?.trim() || undefined;
  if (ledgerDir && !isAbsolute(ledgerDir)) throw new WatchConfigError("DH_MCP_LEDGER_DIR must be an absolute path");

  const allowedRoots = (env.DH_MCP_ALLOWED_ROOTS ?? "").split(":").map((s) => s.trim()).filter(Boolean);
  if (allowedRoots.some((r) => !isAbsolute(r))) throw new WatchConfigError("DH_MCP_ALLOWED_ROOTS must list absolute paths, separated by ':'");

  const activeConsent = !!target && env.DH_MCP_ACTIVE_CONSENT === target;
  let models: ModelSetup;
  try { models = await modelsFromEnv(env, seams.models); } catch (e) {
    throw new WatchConfigError(e instanceof ModelConfigError ? e.message : "model configuration could not be loaded");
  }
  warnings.push(...models.warnings);
  if (models.adapters.length > 0 && budgetCents === undefined) {
    // a key with no run budget: every paid call would be refused (SEC-10), so the scan would assess nothing.
    // Keep the offline mock instead and say why; the tiers stay visible in status.
    warnings.push(`a model key is set but ${RUN_BUDGET_ENV} is not: real model calls are off, the offline mock is used ($0)`);
    models = { ...models, adapters: [] };
  }
  const modelKeyVars = models.keyVars;

  return { orgId, applicationId, target, grants, candidates, allowedRoots, activeConsent, budgetCents, modelKeyVars, models, keySource, signingKey, publicKey, ledgerDir, warnings };
}

/** One finding as the agent sees it: redacted like the PR comment for an untrusted reader
 *  (no PoC, no target, no evidence), only the proof digest prefix. */
export interface FindingView {
  id: string;
  state: Finding["state"];
  candidate?: string;
  class?: string;
  summary: string;
  impact?: string;
  fix?: string;
  /** confirmed only: first 16 hex chars of the sha256 proof digest. */
  proof?: string;
  /** suspected: what would prove it; not assessed: why. */
  note?: string;
}

/** Engine text can carry an exception message or the ephemeral target; the agent gets a fixed
 *  reason + code, the full text goes to stderr only (never back over the channel). */
const SAFE_NOT_ASSESSED = /^no scope grant \([a-z_]+\)$/;
function suspectedNote(raw: string): string {
  if (/needs an active scope grant/.test(raw)) return "needs an active scope grant (and your consent) to execute the PoC";
  if (/production-looking/.test(raw)) return "refused: the environment looked like production";
  if (/not a sanctioned copy/.test(raw)) return "refused: the ephemeral environment is not a sanctioned copy of the authorised target";
  if (/could not be executed/.test(raw)) return "the PoC could not be executed; the result is inconclusive";
  return "not proven; an authorised active test on an ephemeral copy would settle it";
}
function notAssessedNote(reason: string, candidate?: string): { note: string; code: string } {
  if (SAFE_NOT_ASSESSED.test(reason)) return { note: reason, code: "no_scope" };
  process.stderr.write(`xwatch: candidate ${candidate ?? "?"} not assessed: ${clean(reason, 1000)}\n`);
  return { note: "assessment failed (details in the server log)", code: "assessment_failed" };
}

function view(f: Finding, id: string, candidate?: string): FindingView & { code?: string } {
  if (f.state === "not_assessed") return { id, state: f.state, candidate, summary: "not assessed", ...notAssessedNote(f.reason, candidate) };
  const v: FindingView = { id, state: f.state, candidate, class: f.class ? clean(f.class, 80) : undefined, summary: clean(f.hypothesis) };
  if (f.moneyDataImpact) v.impact = clean(f.moneyDataImpact);
  if (f.suggestedPatch) v.fix = clean(f.suggestedPatch);
  if (f.state === "confirmed") v.proof = "sha256:" + f.proof.digest.slice(0, 16);
  // fixed MCP-safe sentences only: engine notes can name the ephemeral target.
  if (f.state === "suspected") v.note = suspectedNote(f.whatWouldProveIt);
  if (f.state === "no_issue") v.note = "a PoC was executed against an ephemeral copy; the control held";
  return v;
}

const STATE_MEANING: Record<Finding["state"], string> = {
  confirmed: "Confirmed: a proof of concept was executed against an ephemeral copy and worked. The proof digest is in the signed ledger.",
  suspected: "Suspected: reasoned about but not proven. Not an alert. The note says what would prove it.",
  no_issue: "No issue: a proof of concept was executed and the control held.",
  not_assessed: "Not assessed: outside this run's coverage. Nothing is claimed either way.",
};

export interface ScanArgs {
  repoPath: unknown;
  baseRef?: unknown;
  paths?: unknown;
  active?: unknown;
}

interface LastRun {
  runId: string;
  at: string;
  findings: FindingView[];
}

/** N3 / P3-03: the app-intelligence hook on local Watch. ON by default with an in-memory profile that lives as long as
 *  the server process; `false` = the old path, byte for byte. */
export interface WatchIntelOptions {
  port?: IntelPort | false;
  /** the technique-set version proofs are keyed by (default "engine", as the hosted PR path). */
  techniqueSetVersion?: string;
}

export class XtarwallWatch {
  readonly cfg: WatchConfig;
  private store = new MemoryStore();
  private last: LastRun | null = null;
  /** the last scan's UNREDACTED findings, for the local CLI's SARIF / PR-comment writers only (cli/scan.ts).
   *  Never part of any MCP or A2A answer: those carry the redacted FindingView only. */
  private lastRaw: Finding[] = [];
  private busy = false;
  /** one profile per server (not per scan), so history builds up across scans. */
  private readonly intelPort: IntelPort | null;
  private readonly techniqueSetVersion: string;
  /** candidate ids in the order the last scan assessed them (tests / status). */
  lastAssessedOrder: string[] = [];

  constructor(cfg: WatchConfig, intel: WatchIntelOptions = {}) {
    this.cfg = cfg;
    const base = intel.port === false ? null : intel.port ?? new MemoryIntelStore();
    // P1-05c follow-up: local Watch scans the operator's own checkout (a trusted ref), so its saves also fill the app's
    // LEARNED surfaces (fixed vocabulary only, never a target or secret) in this server's in-memory store
    this.intelPort = base ? withProfileWriter(base, this.store) : null;
    this.techniqueSetVersion = intel.techniqueSetVersion || "engine";
  }

  /** a live, unrevoked active grant for this org naming exactly DH_TARGET (authorize() still decides). */
  private liveActiveGrant(): boolean {
    const c = this.cfg, now = Date.now();
    return c.grants.some((g) => g.tier === "active" && g.orgId === c.orgId && g.target === c.target && !g.revokedAt && g.expiresAt > now);
  }

  /** DH_MCP_ALLOWED_ROOTS: the app check honours the same roots as the scan. */
  get allowedRoots(): string[] { return this.cfg.allowedRoots; }

  status() {
    const c = this.cfg;
    return {
      product: WATCH_NAME,
      version: WATCH_VERSION,
      transport: "stdio (local only, no network listener)",
      model: {
        mode: c.models.adapters.length > 0 ? "provider" : "mock",
        keyPresent: c.modelKeyVars.length > 0,
        keyVars: c.modelKeyVars,
        tiers: c.models.tiers,
        note: c.models.adapters.length > 0
          ? `your own key: ${c.models.tiers.map((t) => `${t.tier} = ${t.adapter}`).join(", ")}; the offline mock is the last fallback. Paid calls need ${RUN_BUDGET_ENV}`
          : c.modelKeyVars.length > 0
            ? "a model key variable is set but no provider tier could use it (see warnings): offline mock ($0)"
            : "no model key set: mock/static mode, $0. Add your own key (e.g. ANTHROPIC_API_KEY_FILE) to the server's env to use a real model",
      },
      budget: c.budgetCents === undefined ? `none (${RUN_BUDGET_ENV} unset): every paid model call is refused` : `${c.budgetCents} cents per run`,
      candidates: c.candidates.length,
      grants: { total: c.grants.length, active: c.grants.filter((g) => g.tier === "active").length },
      target: c.target ? "sha256:" + createHash("sha256").update(c.target).digest("hex").slice(0, 12) : null,
      activeTests: c.activeConsent && this.liveActiveGrant() ? "allowed when a scan asks for active: true" : "off (passive only)",
      ledger: { key: c.keySource, events: this.store.auditFor(c.orgId).length, file: !!c.ledgerDir },
      lastRun: this.last ? { runId: this.last.runId, at: this.last.at, findings: this.last.findings.length } : null,
      warnings: c.warnings,
    };
  }

  async scan(a: ScanArgs) {
    if (this.busy) throw new RepoRefusal("busy", "a scan is already running; try again when it finishes");
    this.busy = true;
    try { return await this.scanInner(a); } finally { this.busy = false; }
  }

  private async scanInner(a: ScanArgs) {
    const c = this.cfg;
    if (a.active !== undefined && typeof a.active !== "boolean") throw new RepoRefusal("bad_arg", "active must be a boolean");
    if (a.baseRef !== undefined && typeof a.baseRef !== "string") throw new RepoRefusal("bad_arg", "baseRef must be a string");
    const repo: ResolvedRepo = await resolveRepo(a.repoPath, c.allowedRoots);
    if (c.ledgerDir) {
      // the ledger file must never land inside the repo being scanned (read-only by default);
      // realpath'd so a symlinked ledger dir cannot point back into it.
      await mkdir(c.ledgerDir, { recursive: true, mode: 0o700 });
      const ld = await realpath(c.ledgerDir);
      if (within(repo.top, ld)) throw new RepoRefusal("ledger_in_repo", "DH_MCP_LEDGER_DIR is inside the repo being scanned; point it outside");
    }
    let scope: string[] | null = null;
    if (a.paths !== undefined) {
      if (!Array.isArray(a.paths) || a.paths.length === 0 || a.paths.length > 100) throw new RepoRefusal("bad_arg", "paths must be a list of 1 to 100 repo-relative paths");
      scope = [];
      for (const p of a.paths) scope.push(await containPath(repo, p));
    }
    const cs = await changedFiles(repo, a.baseRef as string | undefined);
    let changed = cs.paths;
    if (scope) changed = changed.filter((p) => scope!.some((s) => p === s || p.startsWith(s.replace(/\/$/, "") + "/")));

    const wantActive = a.active === true;
    const activeAllowed = wantActive && c.activeConsent && this.liveActiveGrant();
    const notes: string[] = [];
    if (wantActive && !activeAllowed) {
      notes.push("active test refused: needs DH_MCP_ACTIVE_CONSENT set to DH_TARGET by the user and an active scope grant in DH_GRANTS; ran passive");
    }
    // passive = every grant capped at passive, so the engine's gate refuses PoC execution.
    const grants: ScopeGrant[] = activeAllowed ? c.grants : c.grants.map((g) => ({ ...g, tier: "passive" as const }));
    const mode = activeAllowed ? "active" : c.candidates.length === 0 ? "static" : "passive";
    if (c.candidates.length === 0) notes.push("no candidates configured (DH_CANDIDATES): change summary only, nothing assessed");
    notes.push(c.models.adapters.length > 0 ? `model: your key, ${c.models.tiers.map((t) => t.adapter).join(" + ")} (mock last)`
      : c.modelKeyVars.length > 0 ? "model: key present but unused (see status warnings), offline mock ($0)" : "model: no key, offline mock ($0)");

    const runId = randomUUID();
    const at = new Date().toISOString();
    const repoTag = createHash("sha256").update(repo.root).digest("hex").slice(0, 12);
    await this.seal(runId, "mcp.scan.started", { scanId: runId, repo: `sha256:${repoTag}`, against: cs.against, changed: changed.length, mode });

    const affected = affectedCandidates(changed, c.candidates) as EngineCandidate[];
    const views: FindingView[] = [];
    const found: Finding[] = [];
    this.lastAssessedOrder = [];
    this.lastRaw = [];
    if (affected.length > 0) {
      // SEC-10 per run: one shared router with NO budget of its own; every candidate is its own run (engine-scanner's
      // meterRun) and gets its OWN budget of c.budgetCents (withRunBudget meters nothing), so one candidate's spend
      // never refuses another and no run passes its own budget.
      const base = createEngineScanner({
        orgId: c.orgId, applicationId: c.applicationId, target: c.target!, grants,
        signingKey: c.signingKey, router: c.models.adapters.reduce((r, a) => r.register(a), new ModelRouter()), store: this.store,
      });
      // the cap is applied FIRST, so the intel hook only reorders inside the capped set: it never changes which
      // candidates run, and (no skip cache on this path) it can never skip one. A confirmed finding is re-proven
      // on every scan (and goes first). An intel failure is non-fatal, as on the PR path.
      const capped = affected.slice(0, MAX_LIST);
      let session: IntelSession | null = null;
      if (this.intelPort) {
        try {
          session = await IntelSession.open(this.intelPort, {
            orgId: c.orgId, applicationId: c.applicationId, scope: `mcp-watch/${c.orgId}/${c.applicationId}/${repoTag}`,
            techniqueSetVersion: this.techniqueSetVersion,
          });
        } catch { session = null; }
      }
      const ordered = session ? session.prioritise(capped) : capped;
      const scanner = session ? session.wrap(base) : base;
      let i = 0;
      for (const cand of ordered) {
        i++;
        this.lastAssessedOrder.push(cand.id);
        let f: Finding;
        try { f = await withRunBudget(c.budgetCents, () => scanner.assess(cand, { receivedAt: at })); } catch (e) {
          // the full message goes to stderr via notAssessedNote; the agent sees a fixed reason.
          f = { state: "not_assessed", orgId: c.orgId, runId, applicationId: c.applicationId, reason: `scanner failed: ${e instanceof Error ? e.message : String(e)}` };
        }
        found.push(f);
        views.push(view(f, `f${i}`, clean(cand.id, 80)));
      }
      if (session) {
        const confirmed = found.filter((f) => f.state === "confirmed").length;
        const result = { affected: affected.length, assessed: ordered.length, skipped: [], findings: found, confirmed, comment: "", sarif: "" };
        try { await session.commit(result, capped, at); } catch { /* non-fatal: the scan result is still returned */ }
      }
      if (affected.length > MAX_LIST) notes.push(`${affected.length - MAX_LIST} more affected candidates not run (cap ${MAX_LIST} per scan)`);
    }
    const counts = { confirmed: 0, suspected: 0, no_issue: 0, not_assessed: 0 };
    for (const v of views) counts[v.state]++;
    await this.seal(runId, "mcp.scan.finished", { scanId: runId, affected: affected.length, ...counts });

    const chain = this.store.auditFor(c.orgId).map(storeAuditToLog).sort((x, y) => x.seq - y.seq);
    const summary = chainSummary(chain, c.publicKey);
    let ledgerFile: string | undefined;
    if (c.ledgerDir) ledgerFile = await this.writeLedger(runId, chain);

    this.last = { runId, at, findings: views };
    this.lastRaw = found;
    return {
      runId,
      mode,
      against: cs.against === "HEAD" || cs.against === "empty" ? cs.against : cs.against.slice(0, 12),
      changed: { count: changed.length, files: changed.slice(0, MAX_LIST).map((p) => clean(p, 200)), more: Math.max(0, changed.length - MAX_LIST) + (cs.truncated ? 1 : 0), droppedOutsideRoot: cs.dropped },
      affectedCandidates: affected.length,
      counts,
      findings: views,
      ledger: { events: chain.length, valid: summary.break === null, line: chainSummaryLine(summary), key: c.keySource, file: ledgerFile ? "written" : undefined },
      notes,
    };
  }

  /** The last scan's raw findings (PoC, target, evidence included), for the local CLI that writes SARIF and the
   *  PR comment (which redacts the proof itself). NOT exposed over MCP/A2A: server.ts never calls this. */
  rawFindings(): readonly Finding[] {
    return this.lastRaw;
  }

  findings() {
    if (!this.last) return { runId: null, findings: [], note: "no scan yet in this session: call xtarwall_scan_changes first" };
    return { runId: this.last.runId, at: this.last.at, findings: this.last.findings, note: "redacted: no PoC, target or evidence; the full record is in the signed ledger" };
  }

  explain(id: unknown) {
    if (typeof id !== "string" || !/^f[0-9]{1,3}$/.test(id)) throw new RepoRefusal("bad_arg", "id must be a finding id from the last scan, like f1");
    const f = this.last?.findings.find((x) => x.id === id);
    if (!f) throw new RepoRefusal("not_found", "no such finding in the last scan");
    const next: Record<Finding["state"], string> = {
      confirmed: f.fix ? `Fix: ${f.fix} Then scan again: the same proof is re-run to verify the fix.` : "Fix the access check the summary names, then scan again to re-run the proof.",
      suspected: "Nothing to fix yet. An authorised active test on an ephemeral copy is what would settle it.",
      no_issue: "Nothing to do.",
      not_assessed: "Nothing is claimed. Widen coverage (candidates, grants) to assess it.",
    };
    return { ...f, meaning: STATE_MEANING[f.state], cwe: f.class?.match(/CWE-\d+/)?.[0], next: next[f.state] };
  }

  private async seal(runId: string, action: string, payload: Record<string, unknown>) {
    const c = this.cfg;
    const head = await this.store.auditHead(c.orgId);
    for (const r of sealEvents(c.signingKey, c.orgId, head, [{ runId: null, action, payload }])) {
      await this.store.appendAudit(logAuditToStore(r));
    }
  }

  private async writeLedger(runId: string, chain: ReturnType<typeof storeAuditToLog>[]): Promise<string> {
    const dir = this.cfg.ledgerDir!;
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const file = join(dir, `${runId}.json`);
    if (relative(dir, file).includes("..")) throw new Error("ledger path escaped");
    const body = { product: WATCH_NAME, runId, orgId: this.cfg.orgId, publicKeyPem: publicToPem(this.cfg.publicKey), chain };
    await writeFile(file, JSON.stringify(body, null, 2) + "\n", { mode: 0o600, flag: "wx" });
    return file;
  }
}
