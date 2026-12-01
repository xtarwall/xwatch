/**
 * The install identity and the repo tag (plan 4.1). Local only; nothing here touches the network.
 *
 *   installId  32 hex: the install key's public id; travels as a request header.
 *   secret     64 hex: never leaves the machine (later it signs requests; lane L3/L6).
 *   repoTag    HMAC-SHA256(secret, "xwatch.repoTag.v1:" + root commit id), first 32 hex. Keyed per install, so the
 *              brain can count repos per install but cannot match a tag to a public repo or link two installs.
 *
 * Kept in <xwatch home>/install.json, mode 0600, in a 0700 directory, created atomically on first use.
 * OPEN (L3/L6): whether the brain issues install keys (proof-of-work minting) instead; then this file stores the
 * issued pair and `loadOrCreateInstall` stops minting locally.
 */
import { createHmac, randomBytes } from "node:crypto";
import { open, lstat } from "node:fs/promises";
import { constants as FS } from "node:fs";
import { join } from "node:path";
import { git } from "../mcp/repo.ts";
import { ensurePrivateDir, writeFileAtomic } from "../util/safe-write.ts";

export interface InstallIdentity {
  id: string;
  secret: string;
}

export class IdentityError extends Error {}

const ID_RE = /^[0-9a-f]{32}$/;
const SECRET_RE = /^[0-9a-f]{64}$/;
const COMMIT_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;

/** Tag for a repo with no commits yet (every such repo of one install shares it). */
export const NO_COMMIT = "none";

export function repoTagFor(secret: string, rootCommit: string): string {
  if (!SECRET_RE.test(secret)) throw new IdentityError("install secret is malformed");
  return createHmac("sha256", Buffer.from(secret, "hex")).update(`xwatch.repoTag.v1:${rootCommit}`).digest("hex").slice(0, 32);
}

/** The repo's root commit through the hardened git wrapper: the lexically first of `rev-list --max-parents=0 HEAD`,
 *  or NO_COMMIT for an empty repo. A shallow clone reports its boundary commit as a root, so its tag differs from a
 *  full clone's (known; noted for the brain's repo counting). */
export async function rootCommit(top: string): Promise<string> {
  let out: string;
  try {
    out = await git(top, ["rev-list", "--max-parents=0", "HEAD"]);
  } catch {
    const has = await git(top, ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]).then(() => true, () => false);
    if (!has) return NO_COMMIT;
    throw new IdentityError("could not read the repo's first commit");
  }
  const roots = out.split("\n").map((s) => s.trim()).filter((s) => COMMIT_RE.test(s)).sort();
  if (roots.length === 0) return NO_COMMIT;
  return roots[0]!;
}

async function readInstall(file: string): Promise<InstallIdentity | null> {
  let fh;
  try {
    fh = await open(file, FS.O_RDONLY | FS.O_NOFOLLOW);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    if (code === "ELOOP") throw new IdentityError("install.json is a link; refusing to read it");
    throw e;
  }
  try {
    const st = await fh.stat();
    if (!st.isFile()) throw new IdentityError("install.json is not a regular file");
    if ((st.mode & 0o077) !== 0) throw new IdentityError("install.json is readable by other users; run: chmod 600 on it");
    if (st.size > 4096) throw new IdentityError("install.json is malformed");
    let x: unknown;
    try { x = JSON.parse(await fh.readFile("utf8")); } catch { throw new IdentityError("install.json is malformed"); }
    const o = x as Record<string, unknown>;
    if (!o || typeof o !== "object" || o.v !== 1 || typeof o.id !== "string" || !ID_RE.test(o.id) || typeof o.secret !== "string" || !SECRET_RE.test(o.secret)) {
      throw new IdentityError("install.json is malformed");
    }
    return { id: o.id, secret: o.secret };
  } finally {
    await fh.close();
  }
}

/** Load the install identity from `home` (the xwatch home, e.g. ~/.xwatch), creating it on first use. */
export async function loadOrCreateInstall(home: string): Promise<InstallIdentity> {
  await ensurePrivateDir(home);
  const file = join(home, "install.json");
  const have = await readInstall(file);
  if (have) return have;
  const fresh = { id: randomBytes(16).toString("hex"), secret: randomBytes(32).toString("hex") };
  await writeFileAtomic(file, JSON.stringify({ v: 1, ...fresh }) + "\n", 0o600);
  // Re-read: if two runs raced, both end with whichever file won the rename.
  const st = await lstat(file);
  if (!st.isFile()) throw new IdentityError("install.json is not a regular file");
  return (await readInstall(file)) ?? fresh;
}
