/**
 * The MCP wiring for Xtarwall Watch (P2-04): four tools over stdio, nothing else.
 * Uses the low-level `Server` from the official TypeScript SDK with hand-written JSON
 * schemas; every argument is validated again in watch.ts (the schema is a hint to the
 * agent, not the guard). Results are small JSON text; errors are tool errors
 * (`isError: true`) with a short code + message, never a stack or an env value.
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { XtarwallWatch, WATCH_NAME, WATCH_VERSION, clean } from "./watch.ts";
import { RepoRefusal } from "./repo.ts";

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
    description: "Server status: model mode and whether a model key is set (never its value), the run budget, candidates, grants, whether active tests are allowed, and the ledger.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
] as const;

function ok(v: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(v) }] };
}
function fail(code: string, message: string) {
  return { content: [{ type: "text" as const, text: JSON.stringify({ error: code, message: clean(message) }) }], isError: true };
}

export function createWatchServer(watch: XtarwallWatch): Server {
  const server = new Server({ name: "xtarwall-watch", title: WATCH_NAME, version: WATCH_VERSION }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS.map((t) => ({ ...t })) as never }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const args = (req.params.arguments ?? {}) as Record<string, unknown>;
    if (typeof args !== "object" || args === null || Array.isArray(args)) return fail("bad_arg", "arguments must be an object");
    const allowed: Record<string, string[]> = {
      xtarwall_scan_changes: ["repoPath", "baseRef", "paths", "active"], xtarwall_explain_finding: ["id"],
      xtarwall_get_findings: [], xtarwall_status: [],
    };
    const known = allowed[req.params.name];
    if (known && Object.keys(args).some((k) => !known.includes(k))) return fail("bad_arg", "unknown argument(s) for this tool");
    try {
      switch (req.params.name) {
        case "xtarwall_scan_changes": return ok(await watch.scan(args));
        case "xtarwall_get_findings": return ok(watch.findings());
        case "xtarwall_explain_finding": return ok(watch.explain(args.id));
        case "xtarwall_status": return ok(watch.status());
        default: return fail("unknown_tool", "unknown tool");
      }
    } catch (e) {
      if (e instanceof RepoRefusal) return fail(e.code, e.message);
      // never hand exception text to the agent: it can carry paths, repo text or config.
      process.stderr.write(`xtarwall-watch: ${req.params.name} failed: ${clean(e instanceof Error ? e.message : String(e), 1000)}\n`);
      return fail("internal", "internal error (details in the server log)");
    }
  });
  return server;
}

export async function runStdio(watch: XtarwallWatch): Promise<void> {
  const server = createWatchServer(watch);
  await server.connect(new StdioServerTransport());
}
