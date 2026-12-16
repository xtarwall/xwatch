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
import { XDEFEND_OFFER } from "../defend/add-xdefend.ts";
import { F7_LINE, pruneReportRecords, reportLinkDecision, reportUrl, writeReportRecord } from "../report/link.ts";

export type ConsentAnswer = "allow" | "not_now" | "dismissed";

export interface AppCheckDeps {
  env: { [k: string]: string | undefined };
  homedir?: () => string;
  mapper?: AppMapper & { last?: { coverage: CoverageEntry[]; localChecks?: LocalCheck[] } | null };
  /** Ask the HUMAN (MCP elicitation). Absent = cannot ask here; the report says how to allow. */
  ask?: (message: string) => Promise<ConsentAnswer>;
  fetch?: FetchLike;
  /** Test seam: a brain endpoint with its own key (production uses the pinned key + XWATCH_BRAIN_URL). */
  endpoint?: BrainEndpoint;
  now?: () => number;
  /** Test seam: proof-of-work bits for the one-time install (default 20, the brain contract). */
  powBits?: number;
  /** One-line notices for the human (e.g. "setting up your free brain key…"); stderr or the MCP log, never stdout. */
  onNotice?: (line: string) => void;
  /** CLI `xwatch check` only: whether stdout is a terminal (the report-link backstop). Absent on the MCP path. */
  cliStdoutIsTTY?: boolean;
}

/** A route a local code check flagged (mapper `localChecks`): read from code on this machine, never sent. */
export interface LocalCheck { kind: "sql_concat"; method: string; path: string; file: string; line: number }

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
  /** The one closing block "When you need more": the brain's signed closing lines when it sent some, else lines built
   *  here from this result. Empty when XWATCH_NO_TIPS is set. */
  tips: string[];
  sentLog: string | null;
  /** XWatch 0.3.0 "top" answer (K7 report: 1 and the brain's report store on): suspected weak spots by severity, the
   *  brain's counts plus the local findings. null for today's full answer (every finding is in `findings`). */
  counts?: { critical: number; high: number; medium: number; low: number } | null;
  /** The private report (K1): its link (no fragment, no route names) and when it is deleted (Unix seconds). */
  report?: { id: string; url: string; expires: number } | null;
  /** One line saying why there is no report link (CI, no terminal, XWATCH_REPORT_LINK=0), when the brain was used. */
  reportNote?: string | null;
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
  koa: "Koa", nestjs: "NestJS", "cloudflare-workers": "Cloudflare Workers", remix: "Remix", sveltekit: "SvelteKit", nuxt: "Nuxt", astro: "Astro", unknown: "framework not recognised",
};
const SIGN_IN_NAMES: Record<string, string> = {
  supabase: "Supabase sign-in", clerk: "Clerk sign-in", "next-auth": "NextAuth sign-in", auth0: "Auth0 sign-in", firebase: "Firebase sign-in",
  lucia: "Lucia sign-in", "better-auth": "Better Auth sign-in", custom: "custom sign-in", none: "no sign-in found", unknown: "no known sign-in library found",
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
    } else if (r.method === "GET" && r.shape.includes("param") && (r.touches.includes("personal_data") || r.touches.includes("credentials"))) {
      out.push({ h: r.h, sev: "high", cwe: "CWE-306", title: "This route returns a person's record picked by the id in the path, and no sign-in check was found, so anyone who tries other ids may read other people's records.", fix: [
        "Check for a signed-in user at the top of the handler and return 401 when there is none.",
        "Return the record only when it belongs to that user: put their user id in the query, next to the record id.",
        "Answer 404, not 403, for records that are not theirs, so ids cannot be probed.",
      ] });
    }
  }
  return out;
}

/** Local code checks (public, well-known): they read code on this machine, so they run in both modes and are never sent. */
export function localFindings(checks: readonly LocalCheck[]): ReportFinding[] {
  return checks.filter((c) => c.kind === "sql_concat").map((c) => ({
    sev: "high" as const, cwe: "CWE-89", xguardKind: true, method: c.method, path: c.path, file: c.file, line: c.line,
    title: "This route builds its database query by joining request input into the SQL text, so a caller may be able to change the query (SQL injection).",
    fix: [
      "Pass request values as query parameters ($1 or ?) with the values in a separate array, never joined into the SQL text.",
      "Or use your query builder or ORM methods, which send values apart from the query.",
      "Check the input is the type you expect (for example a whole-number id) before the query runs.",
    ],
  }));
}

/** XWATCH_NO_TIPS=1 (or true/yes) hides the closing "When you need more" block. */
export function tipsHidden(env: { [k: string]: string | undefined }): boolean {
  return /^(1|true|yes|on)$/i.test((env.XWATCH_NO_TIPS ?? "").trim());
}

export const TIPS_HEADING = "When you need more (separate hosted products, from xtarwall.com)";
export const TIPS_FOOTER = "Details: xtarwall.com/products/ · set XWATCH_NO_TIPS=1 to hide this block.";

const XGUARD_GENERIC = "XGuard (prove, early access): attacks every push on a short-lived copy of your app, never production, and alerts only when the attack gets through, with the proof and the fix.";

/**
 * The XGuard line, counted the way the brain counts it (brain/src/rules.ts closingLines): "low" notes are not suspected
 * weak spots, and only kinds of weak spot XGuard is built to prove are claimed ("k of these n"). With none of those,
 * the generic line, which makes no claim about this result.
 */
export function xguardTip(findings: readonly ReportFinding[]): string {
  const shown = findings.filter((f) => f.sev !== "low");
  const n = shown.length;
  const k = shown.filter((f) => f.xguardKind).length;
  if (k === 0) return XGUARD_GENERIC;
  const lead = n === 1 ? "this one is a kind" : k === n ? `all ${n} of these are kinds` : `${k} of these ${n} ${k === 1 ? "is a kind" : "are kinds"}`;
  return `XGuard (prove, early access): ${lead} of weak spot XGuard is built to prove by running the real attack on a short-lived copy of your app, never production.`;
}

/**
 * The client's closing lines (offline, or when the brain sent none): what each paid product would do for THIS result,
 * in the live site's words (xtarwall.com/products/*, 16 Dec 2026: all three "Request early access"). No prices, no
 * numbers beyond this app's own counts, never "finds every" anything. At most one line per product. `liveRoutes` is
 * the number of distinct routes that touch money, credits, AI or customer data (a route touching two counts once).
 */
export function clientTips(findings: readonly ReportFinding[], p: AppCheckResult["picture"], liveRoutes?: number): string[] {
  const out: string[] = [xguardTip(findings)];
  const live = liveRoutes ?? p.money + p.ai + p.customerData;
  if (live > 0) out.push(`XShield (protect, early access): a wall around your live app for your ${live === 1 ? "route that touches" : `${live} routes that touch`} money, AI or customer data. It starts in observe mode; once you switch blocking on, known attacks are blocked, decoy keys alert when touched, and after an incident you hold a signed evidence pack.`);
  if (p.admin > 0) out.push(`XDefeat (defeat, early access): the trap layer inside your own app, for your admin ${p.admin === 1 ? "route" : "routes"}: whoever gets past the wall is slowed by tarpits, cut off by your app's own hooks and put on the record. Every trap action is off until you switch it on.`);
  return out;
}

function count(facts: RawAppFacts, pred: (t: readonly string[]) => boolean): number {
  return (facts.routes ?? []).filter((r) => pred(r.touches ?? [])).length;
}

export async function runAppCheck(repoTop: string, deps: AppCheckDeps): Promise<AppCheckResult> {
  const home = xwatchHome(deps.env, deps.homedir);
  if (within(repoTop, resolve(home))) throw new RepoRefusal("bad_output", "the xwatch home must be outside the scanned repo (set XWATCH_HOME)");
  await assertOutsideRepos(home, repoTop);
  const install = await loadOrCreateInstall(home);
  const nowMs = (deps.now ?? Date.now)();
  await pruneReportRecords(home, nowMs).catch(() => 0); // each local report record is deleted at its expiry
  const tag = repoTagFor(install.secret, await rootCommit(repoTop));
  const mapper = deps.mapper ?? createAppMapper();
  const facts = await mapper.map(repoTop);
  const link = await reportLinkDecision(deps.env, { cliStdoutIsTTY: deps.cliStdoutIsTTY }); // K7 / R2 (+ the CLI terminal backstop)
  const built = buildSummary(facts, { repoTag: tag, report: link.report });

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
  const liveRoutes = count(facts, (t) => t.some((x) => x === "money" || x === "credits" || x === "ai_call" || x === "personal_data"));

  const reattach = (h: string): HandleTarget | undefined => built.handles.get(h);
  const toReport = (f: { h: string; sev: Severity; cwe: string; title: string; fix: string[]; xguardKind?: boolean }): ReportFinding | null => {
    const t = reattach(f.h);
    return t ? { sev: f.sev, cwe: f.cwe, title: f.title, fix: [...f.fix], xguardKind: f.xguardKind === true, method: t.method, path: t.path, file: t.file, line: t.line } : null;
  };
  const local = localFindings(mapper.last?.localChecks ?? []);
  const noTips = tipsHidden(deps.env);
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
      const client = new BrainClient({ home, endpoint, install, fetch: deps.fetch, now: deps.now, powBits: deps.powBits, onNotice: deps.onNotice });
      const res = await client.check(built.body, new Set(built.handles.keys()));
      if (res.ok) {
        const findings = [...res.answer.findings.map(toReport).filter((f): f is ReportFinding => f !== null), ...local].sort(sortF);
        const closing = res.answer.closing.map((l) => (l.text.startsWith(l.product) ? l.text : `${l.product}: ${l.text}`)); // brain-int's lines already open with the product name
        let tips = closing.length ? closing : clientTips(findings, picture, liveRoutes);
        // 0.3.0 "top" answer: counts + the top finding; every finding is in the private report (B3, R4). Local findings
        // (read on this machine, never sent) stay in full (Q-A a). Today's full answer (no counts) renders as before.
        const top = res.answer.counts !== undefined;
        let counts: AppCheckResult["counts"] = null;
        let report: AppCheckResult["report"] = null;
        if (top) {
          const c = res.answer.counts!;
          counts = { critical: c.critical, high: c.high, medium: c.medium, low: c.low };
          for (const f of local) counts[f.sev]++;
          const ref = res.answer.report;
          if (ref && link.report === 1 && ref.expires * 1000 > (deps.now ?? Date.now)()) {
            // the label → route map stays on this machine, for `xwatch report send` only. Never in CI: `report send`
            // refuses a CI report anyway, and a persistent runner would keep every route path for later jobs to read.
            if (!link.ci) {
              const routes: Record<string, string> = {};
              for (const [h, t] of built.handles) routes[h] = t.path;
              await writeReportRecord(home, { v: 1, id: ref.id, expires: ref.expires, ci: false, routes }, repoTop);
            }
            report = { id: ref.id, url: reportUrl(ref.id), expires: ref.expires };
          }
        }
        if (!top && closing.length && local.length) {
          // the brain counted only the findings it returned; the report also holds the local ones, so the XGuard line
          // is counted here over the whole list (same wording), and the brain's other lines stay as signed
          const at = res.answer.closing.findIndex((l) => l.product === "XGuard");
          tips = at >= 0 ? closing.map((l, i) => (i === at ? xguardTip(findings) : l)) : [xguardTip(findings), ...closing];
        }
        return {
          mode: "online", offlineWhy: null, consent, picture, checked: res.answer.coverage.routesChecked, areas: res.answer.coverage.areas,
          findings, notAssessed, closing, tips: noTips ? [] : tips, sentLog, counts, report, reportNote: link.why,
        };
      }
      why = res.why;
    }
  }
  const findings = [...baselineFindings(built.summary).map(toReport).filter((f): f is ReportFinding => f !== null), ...local].sort(sortF);
  return { mode: "offline", offlineWhy: why, consent, picture, checked: built.summary.routes.length, areas: null, findings, notAssessed, closing: [], tips: noTips ? [] : clientTips(findings, picture, liveRoutes), sentLog };
}

// ---- rendering ----

/** Terminal-safe: no control, bidi or zero-width characters survive; one line. */
export function plainSafe(s: string): string {
  return String(s ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff]/g, " ").replace(/\s+/g, " ").trim();
}

export interface Escapers { text: (s: string) => string; code: (s: string) => string; /** a URL we built (K1 link); default as is */ link?: (url: string) => string }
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
  const c = r.counts ?? null;
  const n = (s: Severity) => (c ? c[s] : r.findings.filter((f) => f.sev === s).length);
  const total = SEV_ORDER.reduce((a, s) => a + n(s), 0);
  const counts = SEV_ORDER.filter((s) => n(s) > 0).map((s) => `${n(s)} ${s}`).join(", ");
  L.push(`3. Suspected weak spots: ${total}${counts ? `  (${counts})` : ""}`);
  if (total === 0) L.push("   None found by these checks. That is not proof there are none (see what was not assessed).");
  else if (c && total > r.findings.length) {
    L.push(r.report
      ? `   Shown here: the top ${r.findings.length === 1 ? "one" : r.findings.length}, with ${r.findings.length === 1 ? "its fix" : "their fixes"}. Every weak spot and its fix is in the full report (link at the end).`
      : `   Shown here: the top ${r.findings.length === 1 ? "one" : r.findings.length}, with ${r.findings.length === 1 ? "its fix" : "their fixes"}. No report link was made for this check, so the rest are not shown.`);
  }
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
  if (r.sentLog) L.push("", `What was sent to the brain: ${esc.code(r.sentLog)} (no code, no file names, no route names)`);
  if (r.mode === "offline" && r.offlineWhy === "consent" && r.consent !== "off") L.push("", CONSENT_FALLBACK);
  L.push("", XDEFEND_OFFER);
  // ONE closing block, last: what the paid products would do for this result (never per finding)
  const tips = r.tips ?? [];
  if (tips.length) {
    L.push("", TIPS_HEADING);
    for (const t of tips) L.push(`   ${esc.text(t)}`);
    L.push(`   ${esc.text(TIPS_FOOTER)}`);
  }
  // F7: the last line of each check. The link carries the report id only: no fragment, no route names (K1, R3).
  if (r.report) L.push("", F7_LINE((esc.link ?? ((u: string) => u))(r.report.url)));
  else if (r.mode === "online" && r.reportNote) L.push("", r.reportNote);
  return L.join("\n") + "\n";
}
