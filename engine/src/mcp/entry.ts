/**
 * `dh mcp`: start Xtarwall Watch as a local stdio MCP server.
 *
 * Stdout is the JSON-RPC channel, so every console.log/info/debug is pointed at
 * stderr BEFORE anything else runs: one stray log line from an engine module would
 * corrupt the session. Config comes from the user's env only (watch.ts); a bad
 * value (e.g. DH_RUN_BUDGET_CENTS) stops the server with a one-line error, as `dh` does.
 */
const toErr = (...a: unknown[]) => { process.stderr.write(a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ") + "\n"); };
console.log = toErr;
console.info = toErr;
console.debug = toErr;

export async function startMcp(): Promise<void> {
  const { loadWatchConfig, XtarwallWatch, WatchConfigError, WATCH_NAME } = await import("./watch.ts");
  const { runStdio } = await import("./server.ts");
  let cfg;
  try {
    cfg = await loadWatchConfig(process.env);
  } catch (e) {
    process.stderr.write(`dh mcp: ${e instanceof WatchConfigError ? e.message : "could not start"}\n`);
    process.exit(1);
  }
  await runStdio(new XtarwallWatch(cfg));
  process.stderr.write(`${WATCH_NAME}: MCP server on stdio · ${cfg.candidates.length} candidate(s) · model ${cfg.models.adapters.length ? cfg.models.tiers.map((t) => t.adapter).join(" + ") : cfg.modelKeyVars.length ? "key set but unused, mock" : "mock (no key)"}\n`);
}
