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
import { BRAIN_TERMS_VERSION, CONSENT_FALLBACK, SHARE_CLEARED_NOTE, consentStatus, consentText, markEverShared, readConsent, sharing, writeConsentNoting, type ConsentStatus } from "../brain/consent.ts";
import { BrainClient, NO_ANSWER_TEXT, brainEndpoint, type BrainEndpoint, type FetchLike, type NoAnswer } from "../brain/client.ts";
import { METHODS, type Severity, type Summary } from "../brain/schema-v1.ts";
import { createAppMapper } from "../mapper/adapter.ts";
import type { CoverageEntry } from "../mapper/types.ts";
import { RepoRefusal, resolveRepo, within } from "../mcp/repo.ts";
import { IAC_REASONS, RULES as IAC_RULES, findingText, scanIac, type IacReport } from "../iac/index.ts";
import { AI_RULES, AI_KIND_LABEL, AI_REASONS, scanAiSurface, type AiSurfaceReport, type SurfaceKind } from "../aisurface/index.ts";
import { XDEFEND_OFFER } from "../defend/add-xdefend.ts";

export type ConsentAnswer = "allow" | "not_now" | "dismissed";

export interface AppCheckDeps {
  env: { [k: string]: string | undefined };
  homedir?: () => string;
  mapper?: AppMapper & { last?: { coverage: CoverageEntry[]; localChecks?: LocalCheck[]; localSkipped?: { method: string; path: string; file: string; line: number; reason: string }[]; anyMethod?: { file: string; line: number }[]; frameworkLabel?: string | null } | null };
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
  /** Infrastructure as code (engine/src/iac): local only, never sent. false = skip; a function = test seam. */
  iac?: false | ((repoTop: string) => Promise<IacReport>);
  /** The AI attack surface (engine/src/aisurface): local only, never sent. false = skip; a function = test seam. */
  aiSurface?: false | ((repoTop: string) => Promise<AiSurfaceReport>);
}

/** A route a local code check flagged (mapper `localChecks`): read from code on this machine, never sent. */
export interface LocalCheck { kind: "sql_concat" | "cmd_injection" | "ssrf" | "path_traversal"; method: string; path: string; file: string; line: number; anyMethod?: boolean; weak?: boolean; guard?: string }

/** origin (for exports only; the terminal report does not print it): "local" = a code check on this machine,
 *  "baseline" = the offline public checks, "brain" = suspected by the free Xtarwall brain. */
export interface ReportFinding { sev: Severity; cwe: string; title: string; fix: string[]; xguardKind: boolean; method: string; path: string; file: string; line: number; origin?: "local" | "baseline" | "brain" }
/** `signIn`: the handler itself was read, but not whether a visitor has to sign in first. */
export interface NotAssessed { method: string; path: string; file: string; line: number; reason: string; signIn?: true }

export interface AppCheckResult {
  mode: "online" | "offline";
  offlineWhy: NoAnswer | "consent" | null;
  consent: ConsentStatus;
  picture: { framework: string; signIn: string; routes: number; money: number; ai: number; customerData: number; admin: number };
  checked: number;
  /** routes put in the summary (sent to the brain when online): checked < routesSent = a partial check. */
  routesSent?: number;
  areas: number | null;
  findings: ReportFinding[];
  notAssessed: NotAssessed[];
  /** how many of the checked routes stand in `notAssessed` because their sign-in is not known. */
  signInUnknown?: number;
  closing: string[];
  /** The one closing block "When you need more": the brain's signed closing lines when it sent some, else lines built
   *  here from this result. Empty when XWATCH_NO_TIPS is set. */
  tips: string[];
  sentLog: string | null;
  /** Infrastructure as code read on this machine: "detected, not proven", never sent (null = not run or failed). */
  infra?: IacReport | null;
  /** The AI attack surface read on this machine (engine/src/aisurface): local only, never sent. */
  ai?: AiSurfaceReport | null;
}

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low"];

const REASONS: Record<string, string> = {
  dynamic_path: "the path is built at run time", dynamic_method: "the method is built at run time",
  unsupported_method: "this method (HEAD, OPTIONS or all) has no slot in the summary", any_method: "the handler answers every method",
  unparsed_export: "its handlers could not be read", no_handler: "no handler export was found",
  server_action: "a server action (no slot in the summary yet)", mount_unresolved: "the router's mount prefix could not be followed",
  framework_owned: "routes the framework serves itself (such as the Django admin site)",
  over_cap: "over the summary's route or size cap", file_too_large: "the file is too large to read", file_cap: "past the file-count cap",
  symlink: "a linked file (never followed)", unreadable: "the file could not be read",
  sign_in: "whether a visitor has to sign in first is not known: XWatch saw something that may be a check and cannot prove that it holds",
  local_too_large: "the local code checks (command injection, SSRF, path traversal, SQL) did not read this handler: it is over 256 KB",
  local_unreadable: "the local code checks (command injection, SSRF, path traversal, SQL) could not read this handler's text",
  local_calls_unread: "the local code checks (command injection, SSRF, path traversal, SQL) could not read a call in this handler to its end, so it was not fully checked",
  local_over_budget: "the local code checks (command injection, SSRF, path traversal, SQL) stopped at their fixed reading budget for this handler (helper calls followed, or SQL built over many statements), so it was not fully checked",
  local_body_not_read: "the local code checks (command injection, SSRF, path traversal, SQL) did not read this handler: its body is in another file or over the read cap",
};

/** listed for its sign-in alone: the local code checks did read the handler. */
export const onlySignIn = (n: NotAssessed): boolean => n.signIn === true && n.reason === REASONS.sign_in;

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

/** What each local code check says (public, well-known weak-spot kinds; "looks like": a simple same-handler flow). */
export const LOCAL_TEXT: Record<LocalCheck["kind"], { cwe: string; title: string; fix: string[] }> = {
  sql_concat: { cwe: "CWE-89", title: "This route builds its database query by joining request input into the SQL text, so a caller may be able to change the query (SQL injection).", fix: [
    "Pass request values as query parameters ($1 or ?) with the values in a separate array, never joined into the SQL text.",
    "Or use your query builder or ORM methods, which send values apart from the query.",
    "Check the input is the type you expect (for example a whole-number id) before the query runs.",
  ] },
  cmd_injection: { cwe: "CWE-78", title: "This route looks like it passes request input to a shell command, so a caller may be able to run their own commands on your server (command injection).", fix: [
    "Do not build a shell command string from request input: call the program directly with an argument list (execFile / spawn without shell, subprocess.run([...]) without shell=True, exec.Command(\"ping\", host)).",
    "Check the input against a strict pattern first (for example a host name or an IP address) and reject anything else.",
    "If a library does the job (DNS lookup, image resize), use it instead of a command.",
  ] },
  ssrf: { cwe: "CWE-918", title: "This route looks like it fetches a URL taken from the request, so a caller may make your server call internal addresses such as cloud metadata or admin ports (server-side request forgery).", fix: [
    "Parse the URL and allow only the hosts you expect (an allow-list), with https only.",
    "Resolve the host and refuse private, loopback and link-local addresses (10.x, 127.x, 169.254.x, ::1) before connecting, and do not follow redirects to them.",
    "Better still, take an id from the caller and look the URL up on your side.",
  ] },
  path_traversal: { cwe: "CWE-22", title: "This route looks like it opens a file path built from request input, so a caller may read or write files outside the folder you meant (path traversal).", fix: [
    "Keep only the file name (basename) of the input, or map an id to a file name on your side.",
    "Resolve the full path and check it still starts with your base folder before opening it.",
    "Refuse names with \"..\", slashes or a leading drive or slash.",
  ] },
};

export const ANY_METHOD_NOTE = "This handler answers every method, including POST.";
/** a weak (Possible) finding: a guard-like check was seen; XWatch does not decide whether it covers the call. */
export const weakNote = (guard?: string) => `Possible: a check was seen ${guard ? `at ${guard}` : "in this handler"}; confirm it covers this call.`;

/** Local code checks (public, well-known): they read code on this machine, so they run in both modes and are never sent. */
export function localFindings(checks: readonly LocalCheck[]): ReportFinding[] {
  return checks.filter((c) => c.kind in LOCAL_TEXT).map((c) => {
    const t = LOCAL_TEXT[c.kind];
    return {
      sev: c.weak ? "medium" as const : "high" as const, cwe: t.cwe, xguardKind: true, origin: "local" as const, method: c.method, path: c.path, file: c.file, line: c.line,
      title: [t.title, c.anyMethod ? ANY_METHOD_NOTE : "", c.weak ? weakNote(c.guard) : ""].filter(Boolean).join(" "), fix: [...t.fix],
    };
  });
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
  const tag = repoTagFor(install.secret, await rootCommit(repoTop));
  const mapper = deps.mapper ?? createAppMapper();
  const facts = await mapper.map(repoTop);
  // shared threat brain: the flag rides in the summary only while its own yes is in force (read before the check runs,
  // so only checks that end after the yes contribute)
  let built = buildSummary(facts, { repoTag: tag, share: sharing(await readConsent(home).catch(() => null)) });
  // infrastructure as code: read locally after the summary is built, from its own module; it never touches `built`
  const ai = deps.aiSurface === false ? null : await (deps.aiSurface ?? (async (top: string) => scanAiSurface(await resolveRepo(top))))(repoTop)
    .catch((): AiSurfaceReport => ({ filesRead: 0, entries: [], findings: [], notUnderstood: [{ file: ".", reason: "reader_failed" }] }));
  const infra = deps.iac === false ? null : await (deps.iac ?? (async (top: string) => scanIac(await resolveRepo(top))))(repoTop).catch(() => null);

  // Coverage: the mapper's not-understood list (minus its own cap entries: buildSummary applies the caps and lists
  // those routes itself) + what buildSummary left out.
  const notAssessed: NotAssessed[] = [];
  const seen = new Set<string>();
  const add = (n: NotAssessed) => { const k = `${n.file}:${n.line}:${n.method}`; if (!seen.has(k)) { seen.add(k); notAssessed.push(n); } };
  for (const c of mapper.last?.coverage ?? []) {
    if (c.reason === "over_route_cap" || c.reason === "over_size_cap") continue;
    add({ method: c.method ?? "", path: "", file: c.file, line: c.line, reason: REASONS[c.reason] ?? c.reason });
  }
  // routes the local code checks could not read: summarised (path set, so the route count is not doubled), but listed
  for (const k of mapper.last?.localSkipped ?? []) add({ method: k.method, path: k.path, file: k.file, line: k.line, reason: REASONS[`local_${k.reason}`] ?? k.reason });
  for (const t of built.notAssessed) {
    const m = t.method.toUpperCase();
    add({ method: m, path: t.path, file: t.file, line: t.line, reason: (METHODS as readonly string[]).includes(m) ? REASONS.over_cap! : REASONS.unsupported_method! });
  }

  // "not known" is no all-clear: every route whose sign-in could not be proven either way is listed and counted
  let signInUnknown = 0;
  const unreadBy = new Map(notAssessed.map((n) => [`${n.file}:${n.line}:${n.method}:${n.path}`, n]));
  for (const r of facts.routes ?? []) {
    if (r.guard !== "unknown") continue;
    signInUnknown++;
    const at = { method: String(r.method).toUpperCase(), path: r.path, file: r.file, line: r.line };
    const had = unreadBy.get(`${at.file}:${at.line}:${at.method}:${at.path}`);
    if (had) { had.reason += `; also, ${REASONS.sign_in}`; had.signIn = true; } else notAssessed.push({ ...at, reason: REASONS.sign_in!, signIn: true });
  }

  const picture = {
    // a language pack's framework has no name in schema v1 (the summary says "unknown"): the local label names it here
    framework: built.summary.app.framework === "unknown" && mapper.last?.frameworkLabel ? mapper.last.frameworkLabel
      : (FRAMEWORK_NAMES[built.summary.app.framework] ?? "framework not recognised") + (built.summary.app.frameworkMajor > 0 ? ` ${built.summary.app.frameworkMajor}` : ""),
    signIn: SIGN_IN_NAMES[built.summary.app.authProvider] ?? SIGN_IN_NAMES.unknown!,
    routes: (facts.routes ?? []).length + notAssessed.filter((n) => !n.path).length,
    money: count(facts, (t) => t.includes("money") || t.includes("credits")),
    ai: count(facts, (t) => t.includes("ai_call")),
    customerData: count(facts, (t) => t.includes("personal_data")),
    admin: count(facts, (t) => t.includes("admin")),
  };
  const liveRoutes = count(facts, (t) => t.some((x) => x === "money" || x === "credits" || x === "ai_call" || x === "personal_data"));

  const reattach = (h: string): HandleTarget | undefined => built.handles.get(h);
  const anyMethod = new Set((mapper.last?.anyMethod ?? []).map((a) => `${a.file}:${a.line}`));
  const toReport = (f: { h: string; sev: Severity; cwe: string; title: string; fix: string[]; xguardKind?: boolean }, origin: "brain" | "baseline"): ReportFinding | null => {
    const t = reattach(f.h);
    const any = !!t && t.method === "POST" && anyMethod.has(`${t.file}:${t.line}`);
    // an any-method route is summarised as POST, but it may only read: say "reads or changes", not "changes"
    const title = any ? `${f.title.replace(/^This route changes sensitive data/, "This route reads or changes sensitive data")} ${ANY_METHOD_NOTE}` : f.title;
    return t ? { sev: f.sev, cwe: f.cwe, title, fix: [...f.fix], xguardKind: f.xguardKind === true, method: t.method, path: t.path, file: t.file, line: t.line, origin } : null;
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
      if (a === "allow" || a === "not_now") {
        const w = await writeConsentNoting(home, a === "allow" ? "allowed" : "not_now", new Date(), BRAIN_TERMS_VERSION);
        consent = a === "allow" ? "allowed" : "not_now";
        if (w.shareCleared) deps.onNotice?.(SHARE_CLEARED_NOTE);
      }
    }
    if (consent !== "allowed") {
      why = "consent";
    } else if (built.summary.routes.length === 0) {
      why = null; // nothing to send: offline public checks cover an app with no summarised routes
    } else {
      // fix round M3 (R10 "off stops contributions immediately"): the share yes is read again right before anything is
      // written or sent. Switched off (or the brain yes changed) while this check was mapping = the flag is dropped, never
      // added; the sent log and the bytes on the wire stay the same. L7: the g2-shared marker is written BEFORE the first
      // flagged send; if it cannot be written, the flag is dropped too.
      if (built.summary.share === 1) {
        let keep = sharing(await readConsent(home).catch(() => null));
        if (keep) keep = await markEverShared(home).then(() => true, () => false);
        if (!keep) built = buildSummary(facts, { repoTag: tag, share: false });
      }
      sentLog = await writeSentLog(built.body, { home, repoTop });
      const client = new BrainClient({ home, endpoint, install, fetch: deps.fetch, now: deps.now, powBits: deps.powBits, onNotice: deps.onNotice });
      const res = await client.check(built.body, new Set(built.handles.keys()));
      if (res.ok) {
        const findings = [...res.answer.findings.map((f) => toReport(f, "brain")).filter((f): f is ReportFinding => f !== null), ...local].sort(sortF);
        const closing = res.answer.closing.map((l) => (l.text.startsWith(l.product) ? l.text : `${l.product}: ${l.text}`)); // brain-int's lines already open with the product name
        let tips = closing.length ? closing : clientTips(findings, picture, liveRoutes);
        if (closing.length && local.length) {
          // the brain counted only the findings it returned; the report also holds the local ones, so the XGuard line
          // is counted here over the whole list (same wording), and the brain's other lines stay as signed
          const at = res.answer.closing.findIndex((l) => l.product === "XGuard");
          tips = at >= 0 ? closing.map((l, i) => (i === at ? xguardTip(findings) : l)) : [xguardTip(findings), ...closing];
        }
        return {
          mode: "online", offlineWhy: null, consent, picture, checked: res.answer.coverage.routesChecked, routesSent: built.summary.routes.length, areas: res.answer.coverage.areas,
          findings, notAssessed, signInUnknown, closing, tips: noTips ? [] : tips, sentLog, infra, ai,
        };
      }
      why = res.why;
    }
  }
  const findings = [...baselineFindings(built.summary).map((f) => toReport(f, "baseline")).filter((f): f is ReportFinding => f !== null), ...local].sort(sortF);
  return { mode: "offline", offlineWhy: why, consent, picture, checked: built.summary.routes.length, routesSent: built.summary.routes.length, areas: null, findings, notAssessed, signInUnknown, closing: [], tips: noTips ? [] : clientTips(findings, picture, liveRoutes), sentLog, infra, ai };
}

// ---- rendering ----

/** Terminal-safe: no control, bidi or zero-width characters survive; one line. */
export function plainSafe(s: string): string {
  return String(s ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff]/g, " ").replace(/\s+/g, " ").trim();
}

export interface Escapers { text: (s: string) => string; code: (s: string) => string }
export const PLAIN: Escapers = { text: plainSafe, code: plainSafe };

const NA_SHOWN = 50;

/** THE findings the terminal shows for this run. renderReport and every export (`xwatch check --format`) read this
 *  one function, so a future trim of the free terminal can never silently leave the exports wider (his 17 Dec 2026
 *  pick: an export carries exactly what the terminal shows; the free-tier line is his call). */
export function shownFindings(r: Pick<AppCheckResult, "findings">): readonly ReportFinding[] {
  return r.findings;
}

export function renderReport(r: AppCheckResult, esc: Escapers = PLAIN): string {
  const L: string[] = ["XWatch: checking your app (no attacks are run)", ""];
  const p = r.picture;
  L.push("1. Understood your app");
  L.push(`   ${p.framework} · ${p.signIn} · ${p.routes} routes`);
  L.push(`   ${p.money} touch money or credits · ${p.ai} call an AI model · ${p.customerData} read customer data`);
  const noSignIn = r.signInUnknown ?? 0, notUnderstood = r.notAssessed.filter((n) => !onlySignIn(n)).length;
  L.push(`   Checked: ${r.checked} routes · Not understood: ${notUnderstood}${notUnderstood ? ' (listed under "Not assessed", with why)' : ""}`);
  if (noSignIn) L.push(`   Sign-in not known: ${noSignIn} route${noSignIn === 1 ? "" : "s"} (neither open nor safe; listed under "Not assessed")`);
  L.push("");
  if (r.mode === "online") {
    L.push(`2. Picked ${r.areas} check areas for this app (free Xtarwall brain)`);
  } else {
    L.push("2. Offline: public checks only. The free Xtarwall brain checks more.");
    if (r.offlineWhy && r.offlineWhy !== "consent") L.push(`   Why offline: ${NO_ANSWER_TEXT[r.offlineWhy]}.`);
    else if (r.offlineWhy === "consent" && r.consent === "off") L.push("   Why offline: the free Xtarwall brain is off on this machine (`xwatch brain allow` turns it on).");
  }
  L.push("");
  const shown = shownFindings(r);
  const n = (s: Severity) => shown.filter((f) => f.sev === s).length;
  const counts = SEV_ORDER.filter((s) => n(s) > 0).map((s) => `${n(s)} ${s}`).join(", ");
  L.push(`3. Suspected weak spots: ${shown.length}${counts ? `  (${counts})` : ""}`);
  if (shown.length === 0) L.push("   None found by these checks. That is not proof there are none (see what was not assessed).");
  if (noSignIn) L.push(`   This says nothing about who may reach ${noSignIn === 1 ? "the 1 route" : `the ${noSignIn} routes`} whose sign-in is not known.`);
  for (const f of shown) {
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
  const inf = r.infra;
  if (inf && (inf.filesRead > 0 || inf.notUnderstood.length > 0)) {
    const fm = Object.entries(inf.formats).map(([k, n]) => `${n} ${k}`).join(", ");
    L.push(`5. Infrastructure as code: ${inf.findings.length} detected, not proven  (${inf.filesRead} file${inf.filesRead === 1 ? "" : "s"} read${fm ? `: ${fm}` : ""})`);
    if (inf.findings.length === 0 && inf.filesRead > 0) L.push("   Nothing found by these checks. That is not proof there is nothing (see what was not understood).");
    for (const f of inf.findings) {
      const rule = IAC_RULES[f.rule];
      L.push(`   [detected]  ${esc.code(f.resource)}   ${esc.code(`${f.file}:${f.line}`)}`);
      L.push(`           ${esc.text(findingText(f))} (${rule.cwe}, ${f.rule})`);
      L.push("           Fix:");
      rule.fix.forEach((s, i) => L.push(`             ${i + 1}. ${esc.text(s)}`));
    }
    if (inf.notUnderstood.length) {
      L.push(`   Not understood: ${inf.notUnderstood.length}`);
      for (const a of inf.notUnderstood.slice(0, NA_SHOWN)) L.push(`   ${esc.code(`${a.file}${a.line ? `:${a.line}` : ""}`)}  ${IAC_REASONS[a.reason] ?? a.reason}`);
      if (inf.notUnderstood.length > NA_SHOWN) L.push(`   ... and ${inf.notUnderstood.length - NA_SHOWN} more`);
    }
    L.push("");
  }
  const ai = r.ai;
  if (ai && (ai.entries.length > 0 || ai.notUnderstood.length > 0)) {
    const n = (k: SurfaceKind) => ai.entries.filter((e) => e.kind === k).length;
    L.push(`6. AI attack surface: ${n("model_call")} model call(s), ${n("agent_tool")} agent tool(s), ${n("retrieval")} retrieval source(s); ${ai.findings.length} possible`);
    for (const f of ai.findings) {
      const rule = AI_RULES[f.rule];
      L.push(`   [possible]  ${esc.code(`${f.file}:${f.line}`)}  ${f.sink} at line ${f.sinkLine}${f.guarded ? " (a guard was seen: rated lower, still listed)" : ""}`);
      L.push(`           ${esc.text(rule.title)} (${rule.cwe}, ${f.rule})`);
      L.push("           Fix:");
      rule.fix.forEach((x, i) => L.push(`             ${i + 1}. ${esc.text(x)}`));
    }
    for (const e of ai.entries.slice(0, NA_SHOWN)) L.push(`   ${AI_KIND_LABEL[e.kind]} (${e.family})  ${esc.code(`${e.file}:${e.line}`)}`);
    if (ai.entries.length > NA_SHOWN) L.push(`   ... and ${ai.entries.length - NA_SHOWN} more (all of them are in the export files)`);
    if (ai.notUnderstood.length) {
      L.push(`   Not understood: ${ai.notUnderstood.length}`);
      for (const a of ai.notUnderstood.slice(0, NA_SHOWN)) L.push(`   ${esc.code(`${a.file}${a.line ? `:${a.line}` : ""}`)}  ${AI_REASONS[a.reason] ?? a.reason}`);
      if (ai.notUnderstood.length > NA_SHOWN) L.push(`   ... and ${ai.notUnderstood.length - NA_SHOWN} more`);
    }
    L.push("");
  }
  L.push("Suspected means it looks weak in the code; nothing was attacked or proven.");
  if (ai && ai.findings.length) L.push("Possible (AI) means an AI tool, retrieval or model call shares a file with a dangerous call; nothing was attacked or proven, and nothing about it was sent.");
  if (inf && inf.findings.length) L.push("Detected (infrastructure) means a setting in a file looks exposed; nothing was attacked or proven, and nothing about it was sent.");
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
  return L.join("\n") + "\n";
}
