/**
 * `dh a2a serve [--host h] [--port p] [--allow-remote] [--public-url u]`: Xtarwall Watch as an A2A 1.0 agent (P2-05;
 * README.md). Watch config comes from the same env as `dh mcp` (watch.ts); auth from DH_A2A_* (auth.ts). Any bad
 * value stops the server with a one-line error, as `dh` does. Logs go to stderr; the bound URL is printed there.
 */
export async function startA2a(argv: string[]): Promise<void> {
  const { loadWatchConfig, WatchConfigError, WATCH_NAME } = await import("../mcp/watch.ts");
  const { loadAuth, A2aConfigError } = await import("./auth.ts");
  const { startA2aServer, A2aStartError, DEFAULT_MAX_BODY } = await import("./server.ts");
  const { AGENT_CARD_PATH } = await import("./protocol.ts");
  const die = (m: string): never => { process.stderr.write(`dh a2a: ${m}\n`); process.exit(1); };
  if (argv[0] !== "serve") die("usage: dh a2a serve [--host 127.0.0.1] [--port 0] [--allow-remote] [--public-url https://…]");
  const flag = (n: string) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
  const known = new Set(["serve", "--host", "--port", "--allow-remote", "--public-url"]);
  for (let i = 0; i < argv.length; i++) {
    if (!known.has(argv[i])) die(`unknown argument: ${argv[i].slice(0, 40)}`);
    if (argv[i] === "--host" || argv[i] === "--port" || argv[i] === "--public-url") i++;
  }
  const port = Number(flag("--port") ?? "8787");
  if (!Number.isInteger(port) || port < 0 || port > 65535) die("--port must be 0-65535");
  const publicUrl = flag("--public-url");
  if (publicUrl !== undefined && !/^https?:\/\/[^\s/]+/.test(publicUrl)) die("--public-url must be an http(s) URL");
  const num = (k: string, d: number) => { const v = process.env[k]; if (v === undefined || v === "") return d; const n = Number(v); if (!Number.isInteger(n) || n <= 0) die(`${k} must be a positive integer`); return n; };
  try {
    const cfg = await loadWatchConfig(process.env);
    const { auth, mode } = await loadAuth(process.env, cfg);
    const s = await startA2aServer({
      watchCfg: cfg, auth, host: flag("--host") ?? "127.0.0.1", port, allowRemote: argv.includes("--allow-remote"), publicUrl,
      maxBodyBytes: num("DH_A2A_MAX_BODY_BYTES", DEFAULT_MAX_BODY), taskTimeoutMs: num("DH_A2A_TASK_TIMEOUT_MS", 120_000),
    });
    process.stderr.write(`${WATCH_NAME}: A2A agent on ${s.url} · card ${AGENT_CARD_PATH} · auth ${mode} · ${cfg.candidates.length} candidate(s)\n`);
  } catch (e) {
    if (e instanceof WatchConfigError || e instanceof A2aConfigError || e instanceof A2aStartError) die(e.message);
    die("could not start");
  }
}
