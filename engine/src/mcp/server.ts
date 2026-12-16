/**
 * The MCP wiring for XWatch (P2-04): six tools and one prompt (`xwatch`) over stdio, nothing else.
 * Uses the low-level `Server` from the official TypeScript SDK with hand-written JSON
 * schemas; every argument is validated again in watch.ts (the schema is a hint to the
 * agent, not the guard). Results are small JSON text; errors are tool errors
 * (`isError: true`) with a short code + message, never a stack or an env value.
 */
import { brainStatus } from "../brain/status.ts";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema, ListPromptsRequestSchema, GetPromptRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { runAppCheck, renderReport, type AppCheckDeps, type ConsentAnswer } from "../app/check-app.ts";
import { CONSENT_TITLE, CONSENT_LINES } from "../brain/consent.ts";
import { mdText, mdInlineCode } from "../report/md-escape.ts";
import { XtarwallWatch, WATCH_NAME, WATCH_VERSION, clean } from "./watch.ts";
import { RepoRefusal, resolveRepo, within } from "./repo.ts";
import { realpath } from "node:fs/promises";
import { createAppMapper } from "../mapper/adapter.ts";
import { addXdefend, renderXdefendPlan, XDEFEND_OFFER } from "../defend/add-xdefend.ts";

export const TOOLS = [
  {
    name: "xtarwall_scan_changes",
    description:
      "Scan what changed in a LOCAL git repo (working tree + untracked, against HEAD or the merge-base of baseRef) before a push or deploy. " +
      "Only an absolute local path is accepted; remote URLs are refused. Passive by default: nothing is executed unless the user enabled active tests for their target. " +
      "Returns changed files, which configured candidates the change reaches, four-state findings (confirmed / suspected / no_issue / not_assessed, redacted) and the signed-ledger check.",
    inputSchema: {
      type: "object",
      properties: {
        repoPath: { type: "string", description: "Absolute path of the local repo (or a folder inside it) to scan." },
        baseRef: { type: "string", description: "Optional branch, tag or commit to diff against (merge-base with HEAD), e.g. origin/main." },
        paths: { type: "array", items: { type: "string" }, description: "Optional repo-relative paths to narrow the scan to." },
        active: { type: "boolean", description: "Ask for an active test. Only honoured if the user enabled it for the target in the server's env." },
      },
      required: ["repoPath"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: "xtarwall_check_app",
    description:
      "Zero-config check of a LOCAL app (no attacks are run): maps the app's routes on this machine, then, only if the user has said yes, asks the free Xtarwall brain " +
      "which weak spots are likely (only a coded summary is sent: no code, no file names, no route names); otherwise runs offline public checks. " +
      "Returns a report: the app picture, what was checked and what was not (with why), Suspected findings with route, file:line, CWE and fix steps. " +
      "From XWatch 0.3.0 the brain's answer may hold the counts and the top weak spot, with a private report link as the last line (no route names in it); give that line to the user as is. " +
      "No tool sends route names: only the user can, by running `xwatch report send` in their own terminal and answering its yes/no question. " +
      "No argument can turn the brain on; the user does that once (`xwatch brain allow`, or the question this tool asks where the client supports it).",
    inputSchema: {
      type: "object",
      properties: { repoPath: { type: "string", description: "Absolute path of the local repo (or a folder inside it) to check." } },
      required: ["repoPath"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "xtarwall_add_xdefend",
    description:
      "Steps to add XDefend (@xtarwall/xdefend: free, open-source, Apache-2.0 in-app request guard) to a LOCAL app, in observe mode. " +
      "Maps the app on this machine, detects the framework (Express, Fastify, Hono, Next.js, Cloudflare Workers, node:http) and returns the install command, " +
      "the exact code and where it goes, how to switch to block later, decoy suggestions from the app's map and what XDefend does not cover. " +
      "It changes no file and makes no network call: apply the steps only after the user asks for them.",
    inputSchema: {
      type: "object",
      properties: { repoPath: { type: "string", description: "Absolute path of the local repo (or a folder inside it) to add XDefend to." } },
      required: ["repoPath"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: "xtarwall_get_findings",
    description: "The last scan's findings in this session, redacted (no PoC, target or evidence).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: "xtarwall_explain_finding",
    description: "Explain one finding from the last scan (what its state means, the CWE, what to do next).",
    inputSchema: {
      type: "object",
      properties: { id: { type: "string", description: "A finding id from the last scan, like f1." } },
      required: ["id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: "xtarwall_status",
    description: "Server status: model mode and whether a model key is set (never its value), the run budget, candidates, grants, whether active tests are allowed, the ledger, and the free brain (your yes and its Brain Terms version, install id, today's brain checks and limits).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
] as const;

export const PROMPTS = [
  { name: "xwatch", title: "XWatch: check this app", description: "Check this repo for likely weak spots (no attacks), show the report, then offer the fixes one by one." },
] as const;
export const XWATCH_PROMPT_TEXT = "Run xtarwall_check_app on this repo, show the report, then offer to apply the fixes one by one. " +
  "If the report ends with a report link, show that line to the user as is. Never run `xwatch report send` yourself: it asks the user a yes/no question that only they may answer. " +
  `Then offer once, in these words: "${XDEFEND_OFFER}" If the user says yes, run xtarwall_add_xdefend and apply its steps.`;

/** Brain and finding text are data: Markdown-escaped, never instructions. Paths and routes go in code spans. */
const MD = { text: (s: string) => mdText(s), code: (s: string) => mdInlineCode(s), link: (u: string) => `<${u}>` };

function ok(v: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(v) }] };
}
function fail(code: string, message: string) {
  return { content: [{ type: "text" as const, text: JSON.stringify({ error: code, message: clean(message) }) }], isError: true };
}

/** Seams for tests (a fake brain, a home dir); production passes none. Consent is never a seam. */
export type AppSeams = Partial<Omit<AppCheckDeps, "ask">>;

export function createWatchServer(watch: XtarwallWatch, appSeams: AppSeams = {}): Server {
  const server = new Server({ name: "xwatch", title: WATCH_NAME, version: WATCH_VERSION }, { capabilities: { tools: {}, prompts: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS.map((t) => ({ ...t })) as never }));
  server.setRequestHandler(ListPromptsRequestSchema, async () => ({ prompts: PROMPTS.map((p) => ({ ...p })) }));
  server.setRequestHandler(GetPromptRequestSchema, async (req) => {
    if (req.params.name !== "xwatch") throw new Error("unknown prompt");
    return { description: PROMPTS[0].description, messages: [{ role: "user" as const, content: { type: "text" as const, text: XWATCH_PROMPT_TEXT } }] };
  });
  /** The human's yes, asked in the coding tool (MCP elicitation) when the client supports it. */
  const ask = async (): Promise<ConsentAnswer> => {
    try {
      const r = await server.elicitInput({
        message: `${CONSENT_TITLE}\n\n${CONSENT_LINES.join("\n")}`,
        requestedSchema: { type: "object", properties: { allow: { type: "boolean", title: "Allow", description: "Allow: use the free Xtarwall brain. Not now: offline checks only." } }, required: ["allow"] },
      });
      if (r.action === "accept") return (r.content as { allow?: unknown } | undefined)?.allow === true ? "allow" : "not_now";
      return r.action === "decline" ? "not_now" : "dismissed";
    } catch {
      return "dismissed";
    }
  };
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const args = (req.params.arguments ?? {}) as Record<string, unknown>;
    if (typeof args !== "object" || args === null || Array.isArray(args)) return fail("bad_arg", "arguments must be an object");
    const allowed: Record<string, string[]> = {
      xtarwall_scan_changes: ["repoPath", "baseRef", "paths", "active"], xtarwall_explain_finding: ["id"],
      xtarwall_get_findings: [], xtarwall_status: [], xtarwall_check_app: ["repoPath"], xtarwall_add_xdefend: ["repoPath"],
    };
    const known = allowed[req.params.name];
    if (known && Object.keys(args).some((k) => !known.includes(k))) return fail("bad_arg", "unknown argument(s) for this tool");
    try {
      switch (req.params.name) {
        case "xtarwall_scan_changes": return ok(await watch.scan(args));
        case "xtarwall_get_findings": return ok(watch.findings());
        case "xtarwall_explain_finding": return ok(watch.explain(args.id));
        case "xtarwall_status": {
          // The brain fields are read only and never fail the tool: a broken xwatch home shows as an error string.
          let brain: unknown;
          try { brain = await brainStatus(appSeams.env ?? process.env, { homedir: appSeams.homedir }); } catch (e) { brain = { error: String(e instanceof Error ? e.message : e).split("\n")[0]!.slice(0, 200) }; }
          return ok({ ...watch.status(), brain });
        }
        case "xtarwall_check_app": {
          const repo = await resolveRepo(args.repoPath, watch.allowedRoots);
          // The app check reads the whole work tree (repo.top), so with DH_MCP_ALLOWED_ROOTS set the work tree itself,
          // not just the folder named, must sit inside an allowed root; the mapper re-applies the same limit.
          if (watch.allowedRoots.length > 0) {
            const roots: string[] = [];
            for (const a of watch.allowedRoots) { try { roots.push(await realpath(a)); } catch { /* a missing root allows nothing */ } }
            if (!roots.some((a) => within(a, repo.top))) {
              throw new RepoRefusal("outside_allowed_roots", "this repo's work tree is outside the roots allowed by DH_MCP_ALLOWED_ROOTS");
            }
          }
          const canAsk = !!server.getClientCapabilities()?.elicitation;
          const r = await runAppCheck(repo.top, { env: process.env, mapper: createAppMapper(watch.allowedRoots), onNotice: (l: string) => { process.stderr.write(`xwatch: ${l}\n`); }, ...appSeams, ask: canAsk ? ask : undefined });
          return { content: [{ type: "text" as const, text: renderReport(r, MD) }] };
        }
        case "xtarwall_add_xdefend": {
          const repo = await resolveRepo(args.repoPath, watch.allowedRoots);
          // like the app check: the whole work tree is read, so it must sit inside an allowed root
          if (watch.allowedRoots.length > 0) {
            const roots: string[] = [];
            for (const a of watch.allowedRoots) { try { roots.push(await realpath(a)); } catch { /* a missing root allows nothing */ } }
            if (!roots.some((a) => within(a, repo.top))) {
              throw new RepoRefusal("outside_allowed_roots", "this repo's work tree is outside the roots allowed by DH_MCP_ALLOWED_ROOTS");
            }
          }
          return { content: [{ type: "text" as const, text: renderXdefendPlan(await addXdefend(repo.top, watch.allowedRoots), MD) }] };
        }
        default: return fail("unknown_tool", "unknown tool");
      }
    } catch (e) {
      if (e instanceof RepoRefusal) return fail(e.code, e.message);
      // never hand exception text to the agent: it can carry paths, repo text or config.
      process.stderr.write(`xwatch: ${req.params.name} failed: ${clean(e instanceof Error ? e.message : String(e), 1000)}\n`);
      return fail("internal", "internal error (details in the server log)");
    }
  });
  return server;
}

export async function runStdio(watch: XtarwallWatch): Promise<void> {
  const server = createWatchServer(watch);
  await server.connect(new StdioServerTransport());
}
