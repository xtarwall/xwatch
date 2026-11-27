#!/usr/bin/env node
/**
 * Xtarwall Watch command line: the two front doors onto the same Watch logic.
 *
 *   dh mcp          Watch as a local stdio MCP server for coding agents.
 *   dh a2a serve    Watch as an A2A 1.0 agent (loopback HTTP, bearer auth).
 *                   Options: [--host h] [--port p] [--allow-remote]
 *
 * Config comes from the environment only; Watch is passive by default (README.md).
 */
import { runBudgetCentsFromEnv } from "../engine/src/economics/budget-args.ts";

const cmd = process.argv[2];

// The run budget has one source (DH_RUN_BUDGET_CENTS). A bad value refuses to start, before any command runs.
try {
  runBudgetCentsFromEnv(process.env);
} catch (e) {
  console.error(`dh: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(2);
}
if (cmd === "mcp") {
  // stdout is the JSON-RPC channel: nothing else may print to it.
  await (await import("../engine/src/mcp/entry.ts")).startMcp();
} else if (cmd === "a2a") {
  await (await import("../engine/src/a2a/entry.ts")).startA2a(process.argv.slice(3));
} else {
  console.log("usage: dh mcp | dh a2a serve [--host h] [--port p] [--allow-remote]");
  process.exit(cmd === "help" || cmd === "--help" ? 0 : 1);
}
