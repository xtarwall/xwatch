/**
 * The zero-config app check (plan section 3): ONE code path behind the MCP tool `xtarwall_check_app`, the MCP prompt
 * `xwatch` and the CLI `xwatch check`.
 *
 *   map the repo (L2, local) → buildSummary (L1: only coded facts, random handles) → consent? → brain (signed) or
 *   offline public checks → findings re-attached to route + file:line LOCALLY from the handle map → report.
 *
 * Findings are only ever Suspected (nothing is attacked). Coverage is accounted: every route is checked or listed as
 * Not assessed with its reason; the report never says "nothing missed". Brain text is data: it is escaped by the
 * caller's `esc` (Markdown for MCP, plain-safe for a terminal) and never executed.
 */
import { resolve } from "node:path";
import { buildSummary, type AppMapper, type HandleTarget, type RawAppFacts } from "../brain/payload.ts";
import { loadOrCreateInstall, repoTagFor, rootCommit } from "../brain/identity.ts";
import { assertOutsideRepos, writeSentLog, xwatchHome } from "../brain/sent-log.ts";
import { BRAIN_TERMS_VERSION, CONSENT_FALLBACK, consentStatus, consentText, readConsent, writeConsent, type ConsentStatus } from "../brain/consent.ts";
import { BrainClient, NO_ANSWER_TEXT, brainEndpoint, type BrainEndpoint, type FetchLike, type NoAnswer } from "../brain/client.ts";
import { METHODS, type Severity, type Summary } from "../brain/schema-v1.ts";
import { createAppMapper } from "../mapper/adapter.ts";
import type { CoverageEntry } from "../mapper/types.ts";
import { RepoRefusal, within } from "../mcp/repo.ts";

export type ConsentAnswer = "allow" | "not_now" | "dismissed";

export interface AppCheckDeps {
  env: { [k: string]: string | undefined };
  homedir?: () => string;
  mapper?: AppMapper & { last?: { coverage: CoverageEntry[] } | null };
  /** Ask the HUMAN (MCP elicitation). Absent = cannot ask here; the report says how to allow. */
  ask?: (message: string) => Promise<ConsentAnswer>;
  fetch?: FetchLike;
  /** Test seam: a brain endpoint with its own key (production uses the pinned key + XWATCH_BRAIN_URL). */
  endpoint?: BrainEndpoint;
  now?: () => number;
}

export interface ReportFinding { sev: Severity; cwe: string; title: string; fix: string[]; xguardKind: boolean; method: string; path: string; file: string; line: number }
export interface NotAssessed { method: string; path: string; file: string; line: number; reason: string }

export interface AppCheckResult {
  mode: "online" | "offline";
  offlineWhy: NoAnswer | "consent" | null;
  consent: ConsentStatus;
  picture: { framework: string; signIn: string; routes: number; money: number; ai: number; customerData: number; admin: number };
  checked: number;
  areas: number | null;
  findings: ReportFinding[];
  notAssessed: NotAssessed[];
  closing: string[];
  sentLog: string | null;
}

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low"];

const REASONS: Record<string, string> = {
  dynamic_path: "the path is built at run time", dynamic_method: "the method is built at run time",
  unsupported_method: "this method (HEAD, OPTIONS or all) has no slot in the summary", any_method: "the handler answers every method",
  unparsed_export: "its handlers could not be read", no_handler: "no handler export was found",
  server_action: "a server action (no slot in the summary yet)", mount_unresolved: "the router's mount prefix could not be followed",
  over_cap: "over the summary's route or size cap", file_too_large: "the file is too large to read", file_cap: "past the file-count cap",
  symlink: "a linked file (never followed)", unreadable: "the file could not be read",
};

const FRAMEWORK_NAMES: Record<string, string> = {
  "next-app": "Next.js (app router)", "next-pages": "Next.js (pages router)", express: "Express", hono: "Hono", fastify: "Fastify",
  koa: "Koa", nest: "NestJS", remix: "Remix", sveltekit: "SvelteKit", nuxt: "Nuxt", astro: "Astro", unknown: "framework not recognised",
};
const SIGN_IN_NAMES: Record<string, string> = {
  supabase: "Supabase sign-in", clerk: "Clerk sign-in", "next-auth": "NextAuth sign-in", auth0: "Auth0 sign-in", firebase: "Firebase sign-in",
  lucia: "Lucia sign-in", "better-auth": "Better Auth sign-in", custom: "custom sign-in", unknown: "sign-in not recognised",
};

/** Offline: the small PUBLIC baseline (plan 9.1), well-known checks only. The brain's rules stay private. */
export function baselineFindings(s: Summary): { h: string; sev: Severity; cwe: string; title: string; fix: string[] }[] {
  const out: { h: string; sev: Severity; cwe: string; title: string; fix: string[] }[] = [];
  for (const r of s.routes) {
    if (r.guard !== "none") continue;
    const sensitive = r.touches.some((t) => ["money", "credits", "personal_data", "admin", "credentials"].includes(t));
    if (r.method !== "GET" && sensitive) {
      out.push({ h: r.h, sev: "high", cwe: "CWE-306", title: "This route changes sensitive data and has no sign-in check.", fix: [
        "Check for a signed-in user at the top of the handler and return 401 when there is none.",
        "Then check that this user may change this record (owner or role) before writing.",
      ] });
    } else if (r.shape.includes("lit:admin") || r.touches.includes("admin")) {
      out.push({ h: r.h, sev: "high", cwe: "CWE-285", title: "An admin route answers without any sign-in check.", fix: [
        "Require a signed-in user with an admin role before the handler does anything.",
        "Return 403 for signed-in users without that role.",
      ] });
    }
  }
  return out;
}

/** "What the other Xtarwall products would do for this app" (plan 8): built from THIS app's facts, truth-first
 *  (no hosted XGuard runner, XShield or XDefeat on the free path yet, so each says "coming"). Online only. */
export function closingLines(facts: RawAppFacts, findings: ReportFinding[]): string[] {
  const lines: string[] = [];
  const prove = findings.filter((f) => f.xguardKind).length;
  if (prove > 0) lines.push(`XGuard (prove, coming): ${prove} of these ${findings.length} are kinds of weak spot XGuard is built to prove on a safe copy of your app.`);
  const routes = facts.routes ?? [];
  const exposed = routes.filter((r) => (r.touches ?? []).some((t) => t === "money" || t === "credits" || t === "ai_call") && r.rateLimited === false).length;
  if (facts.deployHint && facts.deployHint !== "unknown" && exposed > 0) {
    lines.push(`XShield (protect, coming): ${exposed} of your money or AI routes have no rate limit; XShield is built to guard the live app in front of them, blocking known attacks and slowing repeat sources.`);
  }
  const admin = routes.filter((r) => (r.touches ?? []).some((t) => t === "admin" || t === "credentials")).length;
  if (admin > 0) lines.push(`XDefeat (defeat, coming): your ${admin} admin or key-handling routes are a good place for decoy keys that alert the moment someone touches them.`);
  return lines.slice(0, 3);
}

function count(facts: RawAppFacts, pred: (t: readonly string[]) => boolean): number {
  return (facts.routes ?? []).filter((r) => pred(r.touches ?? [])).length;
}

export async function runAppCheck(repoTop: string, deps: AppCheckDeps): Promise<AppCheckResult> {
  const home = xwatchHome(deps.env, deps.homedir);
  if (within(repoTop, resolve(home))) throw new RepoRefusal("bad_output", "the xwatch home must be outside the scanned repo (set XWATCH_HOME)");
  await assertOutsideRepos(home, repoTop);
  const install = await loadOrCreateInstall(home);
  const tag = repoTagFor(install.secret, await rootCommit(repoTop));
  const mapper = deps.mapper ?? createAppMapper();
  const facts = await mapper.map(repoTop);
  const built = buildSummary(facts, { repoTag: tag });

  // Coverage: the mapper's not-understood list (minus its own cap entries: buildSummary applies the caps and lists
  // those routes itself) + what buildSummary left out.
  const notAssessed: NotAssessed[] = [];
  const seen = new Set<string>();
  const add = (n: NotAssessed) => { const k = `${n.file}:${n.line}:${n.method}`; if (!seen.has(k)) { seen.add(k); notAssessed.push(n); } };
  for (const c of mapper.last?.coverage ?? []) {
    if (c.reason === "over_route_cap" || c.reason === "over_size_cap") continue;
    add({ method: c.method ?? "", path: "", file: c.file, line: c.line, reason: REASONS[c.reason] ?? c.reason });
  }
  for (const t of built.notAssessed) {
    const m = t.method.toUpperCase();
    add({ method: m, path: t.path, file: t.file, line: t.line, reason: (METHODS as readonly string[]).includes(m) ? REASONS.over_cap! : REASONS.unsupported_method! });
  }

  const picture = {
    framework: (FRAMEWORK_NAMES[built.summary.app.framework] ?? "framework not recognised") + (built.summary.app.frameworkMajor > 0 ? ` ${built.summary.app.frameworkMajor}` : ""),
    signIn: SIGN_IN_NAMES[built.summary.app.authProvider] ?? SIGN_IN_NAMES.unknown!,
    routes: (facts.routes ?? []).length + notAssessed.filter((n) => !n.path).length,
    money: count(facts, (t) => t.includes("money") || t.includes("credits")),
    ai: count(facts, (t) => t.includes("ai_call")),
    customerData: count(facts, (t) => t.includes("personal_data")),
    admin: count(facts, (t) => t.includes("admin")),
  };

  const reattach = (h: string): HandleTarget | undefined => built.handles.get(h);
  const toReport = (f: { h: string; sev: Severity; cwe: string; title: string; fix: string[]; xguardKind?: boolean }): ReportFinding | null => {
    const t = reattach(f.h);
    return t ? { sev: f.sev, cwe: f.cwe, title: f.title, fix: [...f.fix], xguardKind: f.xguardKind === true, method: t.method, path: t.path, file: t.file, line: t.line } : null;
  };
  const sortF = (a: ReportFinding, b: ReportFinding) => SEV_ORDER.indexOf(a.sev) - SEV_ORDER.indexOf(b.sev) || a.file.localeCompare(b.file) || a.line - b.line;

  // Consent and the brain. Nothing leaves the machine unless the endpoint is real AND the human said yes.
  const endpoint = deps.endpoint ?? brainEndpoint(deps.env);
  let consent = consentStatus(await readConsent(home));
  let why: AppCheckResult["offlineWhy"] = null;
  let sentLog: string | null = null;
  if (typeof endpoint === "string") {
    why = endpoint;
  } else {
    if ((consent === "not_asked" || consent === "stale") && deps.ask) {
      const a = await deps.ask(consentText());
      if (a === "allow") { await writeConsent(home, "allowed", new Date(), BRAIN_TERMS_VERSION); consent = "allowed"; }
      else if (a === "not_now") { await writeConsent(home, "not_now", new Date(), BRAIN_TERMS_VERSION); consent = "not_now"; }
    }
    if (consent !== "allowed") {
      why = "consent";
    } else if (built.summary.routes.length === 0) {
      why = null; // nothing to send: offline public checks cover an app with no summarised routes
    } else {
      sentLog = await writeSentLog(built.body, { home, repoTop });
      const client = new BrainClient({ home, endpoint, install, fetch: deps.fetch, now: deps.now });
      const res = await client.check(built.body, new Set(built.handles.keys()));
      if (res.ok) {
        const findings = res.answer.findings.map(toReport).filter((f): f is ReportFinding => f !== null).sort(sortF);
        return {
          mode: "online", offlineWhy: null, consent, picture, checked: res.answer.coverage.routesChecked, areas: res.answer.coverage.areas,
          findings, notAssessed, closing: closingLines(facts, findings), sentLog,
        };
      }
      why = res.why;
    }
  }
  const findings = baselineFindings(built.summary).map(toReport).filter((f): f is ReportFinding => f !== null).sort(sortF);
  return { mode: "offline", offlineWhy: why, consent, picture, checked: built.summary.routes.length, areas: null, findings, notAssessed, closing: [], sentLog };
}

// ---- rendering ----

/** Terminal-safe: no control, bidi or zero-width characters survive; one line. */
export function plainSafe(s: string): string {
  return String(s ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff]/g, " ").replace(/\s+/g, " ").trim();
}

export interface Escapers { text: (s: string) => string; code: (s: string) => string }
export const PLAIN: Escapers = { text: plainSafe, code: plainSafe };

const NA_SHOWN = 50;

export function renderReport(r: AppCheckResult, esc: Escapers = PLAIN): string {
  const L: string[] = ["XWatch: checking your app (no attacks are run)", ""];
  const p = r.picture;
  L.push("1. Understood your app");
  L.push(`   ${p.framework} · ${p.signIn} · ${p.routes} routes`);
  L.push(`   ${p.money} touch money or credits · ${p.ai} call an AI model · ${p.customerData} read customer data`);
  L.push(`   Checked: ${r.checked} routes · Not understood: ${r.notAssessed.length}${r.notAssessed.length ? ' (listed under "Not assessed", with why)' : ""}`);
  L.push("");
  if (r.mode === "online") {
    L.push(`2. Picked ${r.areas} check areas for this app (free Xtarwall brain)`);
  } else {
    L.push("2. Offline: public checks only. The free Xtarwall brain checks more.");
    if (r.offlineWhy && r.offlineWhy !== "consent") L.push(`   Why offline: ${NO_ANSWER_TEXT[r.offlineWhy]}.`);
    else if (r.offlineWhy === "consent" && r.consent === "off") L.push("   Why offline: the free Xtarwall brain is off on this machine (`xwatch brain allow` turns it on).");
  }
  L.push("");
  const n = (s: Severity) => r.findings.filter((f) => f.sev === s).length;
  const counts = SEV_ORDER.filter((s) => n(s) > 0).map((s) => `${n(s)} ${s}`).join(", ");
  L.push(`3. Suspected weak spots: ${r.findings.length}${counts ? `  (${counts})` : ""}`);
  if (r.findings.length === 0) L.push("   None found by these checks. That is not proof there are none (see what was not assessed).");
  for (const f of r.findings) {
    L.push(`   [${f.sev}]  ${esc.code(`${f.method} ${f.path}`)}   ${esc.code(`${f.file}:${f.line}`)}`);
    L.push(`           ${esc.text(f.title)} (${f.cwe})`);
    L.push("           Fix:");
    f.fix.forEach((s, i) => L.push(`             ${i + 1}. ${esc.text(s)}`));
    L.push("           Ask me to apply it.");
  }
  L.push("");
  L.push(`4. Not assessed: ${r.notAssessed.length} route${r.notAssessed.length === 1 ? "" : "s"}${r.notAssessed.length ? " (with why)" : ""}`);
  for (const a of r.notAssessed.slice(0, NA_SHOWN)) {
    const what = [a.method, a.path].filter(Boolean).join(" ");
    L.push(`   ${what ? esc.code(what) + "  " : ""}${esc.code(`${a.file}${a.line ? `:${a.line}` : ""}`)}  ${a.reason}`);
  }
  if (r.notAssessed.length > NA_SHOWN) L.push(`   ... and ${r.notAssessed.length - NA_SHOWN} more`);
  L.push("");
  L.push("Suspected means it looks weak in the code; nothing was attacked or proven.");
  if (r.closing.length) {
    L.push("", "What the other Xtarwall products would do for this app");
    for (const c of r.closing) L.push(`   ${esc.text(c)}`);
  }
  if (r.sentLog) L.push("", `What was sent to the brain: ${esc.code(r.sentLog)} (no code, no file names, no route names)`);
  if (r.mode === "offline" && r.offlineWhy === "consent" && r.consent !== "off") L.push("", CONSENT_FALLBACK);
  return L.join("\n") + "\n";
}
