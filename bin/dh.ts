#!/usr/bin/env node
/**
 * XWatch command line: the two front doors onto the same XWatch logic.
 *
 *   xwatch mcp          XWatch as a local stdio MCP server for coding agents.
 *   xwatch a2a serve    XWatch as an A2A 1.0 agent (loopback HTTP, bearer auth).
 *                       Options: [--host h] [--port p] [--allow-remote]
 *
 * Config comes from the environment only; XWatch is passive by default (README.md).
 */
import { runBudgetCentsFromEnv } from "../engine/src/economics/budget-args.ts";

const cmd = process.argv[2];

// The run budget has one source (DH_RUN_BUDGET_CENTS). A bad value refuses to start, before any command runs.
try {
  runBudgetCentsFromEnv(process.env);
} catch (e) {
  console.error(`xwatch: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(2);
}
if (cmd === "mcp") {
  // stdout is the JSON-RPC channel: nothing else may print to it.
  await (await import("../engine/src/mcp/entry.ts")).startMcp();
} else if (cmd === "a2a") {
  await (await import("../engine/src/a2a/entry.ts")).startA2a(process.argv.slice(3));
} else {
  console.log("XWatch: local, change-aware security checks for coding agents.\nusage: xwatch mcp | xwatch a2a serve [--host h] [--port p] [--allow-remote]\n(also installed as xtarwall-watch)");
  process.exit(cmd === "help" || cmd === "--help" ? 0 : 1);
}
