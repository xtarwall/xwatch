/**
 * The sent log (plan 4.4): every summary that leaves the machine is first written, byte for byte, to
 * <xwatch home>/sent/<UTC time>-<random>.json (mode 0600, directories 0700), and only the newest SENT_KEEP files are
 * kept. The user can read exactly what was sent, after the fact.
 *
 * Safety: the xwatch home and sent/ must be real directories (never links) owned by this user; the log must sit
 * outside the scanned repo and outside any git work tree (so it can never be committed by accident); each file is an
 * atomic, no-follow write (engine/src/util/safe-write.ts); pruning deletes only files that match this module's own
 * name pattern.
 *
 * The xwatch home is $XWATCH_HOME when it is an absolute path, else ~/.xwatch.
 */
import { readdir, unlink, realpath, lstat } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { within } from "../mcp/repo.ts";
import { ensurePrivateDir, writeFileAtomic } from "../util/safe-write.ts";

export const SENT_KEEP = 20;
export const SENT_NAME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-[0-9a-f]{8}\.json$/;

export class SentLogError extends Error {}

export function xwatchHome(env: { [k: string]: string | undefined }, home: () => string = homedir): string {
  const v = env.XWATCH_HOME;
  if (typeof v === "string" && v !== "") {
    if (!isAbsolute(v)) throw new SentLogError("XWATCH_HOME must be an absolute path");
    return resolve(v);
  }
  return join(home(), ".xwatch");
}

/** Refuse a location inside `repoTop` or inside any git work tree (a `.git` entry in it or any parent). A path that
 *  does not exist yet is judged by its nearest existing parent, so this runs BEFORE anything is created. */
export async function assertOutsideRepos(dir: string, repoTop?: string): Promise<void> {
  let probe = resolve(dir);
  let real: string;
  for (;;) {
    try { real = await realpath(probe); break; } catch {
      const up = dirname(probe);
      if (up === probe) throw new SentLogError("the xwatch home has no existing parent");
      probe = up;
    }
  }
  if (repoTop && within(await realpath(repoTop), real)) throw new SentLogError("the xwatch home must be outside the scanned repo");
  let cur = real;
  for (;;) {
    const hit = await lstat(join(cur, ".git")).then(() => true, () => false);
    if (hit) throw new SentLogError("the xwatch home must be outside every git work tree (set XWATCH_HOME to move it)");
    const up = dirname(cur);
    if (up === cur) return;
    cur = up;
  }
}

export interface SentLogOptions {
  /** The xwatch home (see xwatchHome). */
  home: string;
  repoTop?: string;
  now?: Date;
  keep?: number;
}

/** Write `body` (the exact bytes sent) to the log and prune to the newest `keep`. Returns the file path. */
export async function writeSentLog(body: string, opts: SentLogOptions): Promise<string> {
  await assertOutsideRepos(opts.home, opts.repoTop);
  await ensurePrivateDir(opts.home);
  const dir = join(opts.home, "sent");
  await ensurePrivateDir(dir);
  await assertOutsideRepos(dir, opts.repoTop); // again after creation: the home itself may be a link-free path now
  const stamp = (opts.now ?? new Date()).toISOString().replace(/[:.]/g, "-");
  const file = join(dir, `${stamp}-${randomBytes(4).toString("hex")}.json`);
  await writeFileAtomic(file, body, 0o600);
  const mine = (await readdir(dir)).filter((n) => SENT_NAME_RE.test(n)).sort();
  const keep = Math.max(1, opts.keep ?? SENT_KEEP);
  for (const old of mine.slice(0, Math.max(0, mine.length - keep))) await unlink(join(dir, old)).catch(() => {});
  return file;
}
