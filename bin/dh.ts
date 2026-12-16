#!/usr/bin/env node
/**
 * XWatch command line: the two front doors onto the same XWatch logic.
 *
 *   xwatch mcp          XWatch as a local stdio MCP server for coding agents.
 *   xwatch a2a serve    XWatch as an A2A 1.0 agent (loopback HTTP, bearer auth).
 *                       Options: [--host h] [--port p] [--allow-remote]
 *   xwatch scan         One change scan from the command line or CI (the same logic as the MCP scan tool):
 *                       writes SARIF and the PR-comment markdown; exit 1 on a Confirmed finding.
 *   xwatch check [--repo dir]
 *                       Zero-config app check: maps the app, uses the free Xtarwall brain after your yes, else offline checks.
 *   xwatch check --show-payload [--repo dir]
 *                       Print exactly what would be sent to the free Xtarwall brain; sends nothing.
 *   xwatch brain allow | off | status
 *                       Your yes for the free Xtarwall brain (asked once), take it back, or see its state.
 *   xwatch sent --last  Print exactly what was last sent to the free Xtarwall brain (byte for byte).
 *   xwatch report send <id> <token>
 *                       From the report page: shows exactly which route paths would be sent for that one emailed
 *                       report and to which address, and sends them only after your y. Terminal only, never in CI.
 *   xwatch defend [--repo dir]
 *                       Steps to add XDefend (free, open-source in-app guard) to this app in observe mode.
 *                       Local only: changes no file, makes no network call.
 *
 *   xwatch --version | -v
 *                       Print the installed XWatch version (package.json's, built in) and exit.
 *
 * Config comes from the environment only; XWatch is passive by default (README.md).
 */
import { runBudgetCentsFromEnv } from "../engine/src/economics/budget-args.ts";

const cmd = process.argv[2];

if (cmd === "--version" || cmd === "-v" || cmd === "version") {
  console.log((await import("../engine/src/version.ts")).PACKAGE_VERSION);
  process.exit(0);
}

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
} else if (cmd === "scan") {
  // stdout carries only the scan's own output (--json is machine-read): engine logs go to stderr.
  const toErr = (...a: unknown[]) => { process.stderr.write(a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ") + "\n"); };
  console.log = toErr;
  console.info = toErr;
  console.debug = toErr;
  const { runScan } = await import("../engine/src/cli/scan.ts");
  const code = await runScan(process.argv.slice(3), process.env, {
    stdout: (s) => { process.stdout.write(s); },
    stderr: (s) => { process.stderr.write(s); },
    cwd: process.cwd(),
  });
  process.exitCode = code;
} else if (cmd === "check") {
  // stdout carries only the payload bytes or the report: engine logs go to stderr.
  const toErr = (...a: unknown[]) => { process.stderr.write(a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ") + "\n"); };
  console.log = toErr;
  console.info = toErr;
  console.debug = toErr;
  const { runCheck } = await import("../engine/src/cli/check.ts");
  process.exitCode = await runCheck(process.argv.slice(3), process.env, {
    stdout: (s) => { process.stdout.write(s); },
    stderr: (s) => { process.stderr.write(s); },
    cwd: process.cwd(),
    isTTY: !!process.stdout.isTTY, // no terminal (a build log, a pipe): no report link unless XWATCH_REPORT_LINK=1
  });
} else if (cmd === "defend") {
  const toErr = (...a: unknown[]) => { process.stderr.write(a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ") + "\n"); };
  console.log = toErr;
  console.info = toErr;
  console.debug = toErr;
  const { runDefend } = await import("../engine/src/cli/defend.ts");
  process.exitCode = await runDefend(process.argv.slice(3), {
    stdout: (s) => { process.stdout.write(s); },
    stderr: (s) => { process.stderr.write(s); },
    cwd: process.cwd(),
  });
} else if (cmd === "brain") {
  const { runBrain } = await import("../engine/src/cli/brain.ts");
  const isTTY = !!process.stdin.isTTY && !!process.stdout.isTTY;
  const prompt = async (q: string) => {
    const { createInterface } = await import("node:readline/promises");
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try { return await rl.question(q); } catch { return null; } finally { rl.close(); }
  };
  process.exitCode = await runBrain(process.argv.slice(3), process.env, {
    stdout: (s) => { process.stdout.write(s); },
    stderr: (s) => { process.stderr.write(s); },
    isTTY,
    prompt: isTTY ? prompt : undefined,
  });
} else if (cmd === "sent") {
  const { runSent } = await import("../engine/src/cli/sent.ts");
  process.exitCode = await runSent(process.argv.slice(3), process.env, {
    stdout: (s) => { process.stdout.write(s); },
    stderr: (s) => { process.stderr.write(s); },
  });
} else if (cmd === "report") {
  const { runReport } = await import("../engine/src/report/send.ts");
  const isTTY = !!process.stdin.isTTY && !!process.stdout.isTTY;
  const prompt = async (q: string) => {
    const { createInterface } = await import("node:readline/promises");
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try { return await rl.question(q); } catch { return null; } finally { rl.close(); }
  };
  process.exitCode = await runReport(process.argv.slice(3), process.env, {
    stdout: (s) => { process.stdout.write(s); },
    stderr: (s) => { process.stderr.write(s); },
    isTTY,
    prompt: isTTY ? prompt : undefined,
  });
} else if (cmd === "a2a") {
  await (await import("../engine/src/a2a/entry.ts")).startA2a(process.argv.slice(3));
} else {
  console.log("XWatch: local, change-aware security checks for coding agents.\nusage: xwatch mcp | xwatch a2a serve [--host h] [--port p] [--allow-remote]\n       xwatch scan [--repo dir] [--base ref] [--sarif file] [--comment file] [--json] [--fail-on confirmed|never]\n       xwatch check [--show-payload] [--repo dir]\n       xwatch brain allow | off | status\n       xwatch sent --last\n       xwatch report send <report id> <token>\n       xwatch defend [--repo dir]\n       xwatch --version\n(also installed as xtarwall-watch)");
  process.exit(cmd === "help" || cmd === "--help" ? 0 : 1);
}
