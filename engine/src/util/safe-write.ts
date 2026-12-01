/**
 * Atomic, no-follow file writes and private directories, shared by `xwatch scan` (SARIF and PR-comment outputs) and
 * the brain sent log (~/.xwatch/sent).
 *
 * writeFileAtomic: a fresh temp file is created with O_EXCL|O_NOFOLLOW in the target's directory and renamed over the
 * target, so a symlink planted at the output path is replaced, never followed, and the check and the write act on the
 * same file (no lstat-then-write race). The file is created with `mode`, which the umask can only narrow. O_NOFOLLOW guards the LAST path component only; callers that need the
 * directories checked too use ensurePrivateDir on each of them first.
 */
import { open, rename, unlink, lstat, mkdir, chmod } from "node:fs/promises";
import { constants as FS } from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, basename, join } from "node:path";

export async function writeFileAtomic(file: string, body: string | Uint8Array, mode: number): Promise<void> {
  const tmp = join(dirname(file), `.${basename(file)}.${randomBytes(8).toString("hex")}.tmp`);
  const fh = await open(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, mode);
  try {
    await fh.writeFile(body);
  } catch (e) {
    await fh.close().catch(() => {});
    await unlink(tmp).catch(() => {});
    throw e;
  }
  await fh.close();
  try {
    await rename(tmp, file);
  } catch (e) {
    await unlink(tmp).catch(() => {});
    throw e;
  }
}

export class PrivateDirError extends Error {}

/** Make `dir` (one level; its parent must exist) a real directory, never a symlink, with mode 0700. An existing
 *  directory with wider permissions is narrowed to 0700. Anything else at that path is refused. */
export async function ensurePrivateDir(dir: string): Promise<void> {
  try {
    await mkdir(dir, { mode: 0o700 });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
  }
  const st = await lstat(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new PrivateDirError(`${basename(dir)} must be a real directory, not a link or a file`);
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) throw new PrivateDirError(`${basename(dir)} is owned by another user`);
  if ((st.mode & 0o777) !== 0o700) await chmod(dir, 0o700);
}
