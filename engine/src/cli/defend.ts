/**
 * `xwatch defend [--repo <dir>]`: print the steps to add XDefend (@xtarwall/xdefend, the open-source in-app guard) to
 * this app, in observe mode. The same code path as the MCP tool `xtarwall_add_xdefend` (engine/src/defend/add-xdefend.ts).
 * Purely local: maps the repo on this machine, changes no file, makes no network call.
 *
 * Exit codes: 0 steps printed (also for a framework we cannot place: the output says so) · 2 error or bad arguments.
 */
import { resolve } from "node:path";
import { RepoRefusal } from "../mcp/repo.ts";
import { addXdefend, renderXdefendPlan } from "../defend/add-xdefend.ts";
import { PLAIN } from "../app/check-app.ts";

export const DEFEND_USAGE = "usage: xwatch defend [--repo <dir>]";

export function parseDefendArgs(argv: readonly string[], cwd: string): { repo: string } {
  let repo: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]!;
    if (raw === "--repo" || raw.startsWith("--repo=")) {
      if (repo !== undefined) throw new Error("--repo given twice");
      const v = raw === "--repo" ? argv[++i] : raw.slice("--repo=".length);
      if (v === undefined || v === "" || v.startsWith("--") || v.includes("\0")) throw new Error("--repo needs a value");
      repo = resolve(cwd, v);
    } else {
      throw new Error(`unknown argument: ${String(raw).slice(0, 40).replace(/[^\x20-\x7e]/g, "?")}`);
    }
  }
  return { repo: repo ?? resolve(cwd) };
}

export async function runDefend(argv: readonly string[], io: { stdout: (s: string) => void; stderr: (s: string) => void; cwd: string }): Promise<number> {
  let repo: string;
  try { repo = parseDefendArgs(argv, io.cwd).repo; } catch (e) {
    io.stderr(`xwatch defend: ${e instanceof Error ? e.message : String(e)}\n${DEFEND_USAGE}\n`);
    return 2;
  }
  try {
    // the terminal shows code fences as they are; file paths and repo text go through the plain-safe escaper
    io.stdout(renderXdefendPlan(await addXdefend(repo), PLAIN));
    return 0;
  } catch (e) {
    if (e instanceof RepoRefusal) io.stderr(`xwatch defend: ${e.code}: ${e.message}\n`);
    else io.stderr(`xwatch defend: failed: ${String(e instanceof Error ? e.message : e).split("\n")[0]!.slice(0, 200)}\n`);
    return 2;
  }
}
