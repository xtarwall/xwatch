/**
 * `xwatch sent --last`: print, byte for byte, the last summary XWatch sent to the free Xtarwall brain (the newest file
 * in <xwatch home>/sent/, plan 4.4). Read only; sends nothing.
 *
 * Exit codes: 0 printed · 1 nothing has been sent yet · 2 error or bad arguments.
 */
import { open, readdir } from "node:fs/promises";
import { constants as FS } from "node:fs";
import { join } from "node:path";
import { SENT_NAME_RE, xwatchHome } from "../brain/sent-log.ts";
import { MAX_SUMMARY_BYTES } from "../brain/schema-v1.ts";

export const SENT_USAGE = "usage: xwatch sent --last";

export interface SentIo { stdout: (s: string) => void; stderr: (s: string) => void }

export async function runSent(argv: readonly string[], env: { [k: string]: string | undefined }, io: SentIo, seams: { homedir?: () => string } = {}): Promise<number> {
  if (argv.length !== 1 || argv[0] !== "--last") { io.stderr(`${SENT_USAGE}\n`); return 2; }
  try {
    const dir = join(xwatchHome(env, seams.homedir), "sent");
    let names: string[];
    try { names = (await readdir(dir)).filter((n) => SENT_NAME_RE.test(n)).sort(); } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      names = [];
    }
    const last = names.at(-1);
    if (!last) { io.stderr("xwatch sent: nothing has been sent to the free Xtarwall brain from this machine yet.\n"); return 1; }
    const file = join(dir, last);
    const fh = await open(file, FS.O_RDONLY | FS.O_NOFOLLOW);
    try {
      const st = await fh.stat();
      if (!st.isFile() || st.size > MAX_SUMMARY_BYTES) throw new Error("the last sent-log file is not a regular file of the expected size");
      io.stdout(await fh.readFile("utf8"));
    } finally { await fh.close(); }
    io.stderr(`\nxwatch sent: above, the exact body sent at ${last.slice(0, 23)} UTC (${file}).\n`);
    return 0;
  } catch (e) {
    io.stderr(`xwatch sent: ${String(e instanceof Error ? e.message : e).split("\n")[0]!.slice(0, 200)}\n`);
    return 2;
  }
}
