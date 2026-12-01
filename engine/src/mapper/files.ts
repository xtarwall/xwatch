/**
 * Read the repo's files for the mapper, through the same confinement as the MCP front door
 * (engine/src/mcp/repo.ts): the repo is resolved by `resolveRepo` (realpath'd, git work tree,
 * risky git config refused), files are listed by hardened git, every path is checked with
 * `within`, symlinks are skipped (never followed), and size and count are capped.
 * Read-only, local only, no network.
 */
import { lstat, readFile } from "node:fs/promises";
import { join } from "node:path";
import { git, within, MAX_PATH_LEN } from "../mcp/repo.ts";
import type { ResolvedRepo } from "../mcp/repo.ts";

export const MAX_FILES_LISTED = 20_000;
export const MAX_FILES_READ = 4_000;
export const MAX_FILE_BYTES = 512 * 1024;

const CODE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs|mts|cts)$/;
const META_FILE = /(^|\/)(package\.json|wrangler\.(toml|json|jsonc)|vercel\.json|Dockerfile|netlify\.toml|fly\.toml)$/;
/** denied at any depth: dependencies and tool caches. */
const DENY_ANY = /(^|\/)(node_modules|\.next|\.git|\.turbo|\.output|\.wrangler|\.vercel)(\/|$)/;
/** denied only at the repo top or a package root, so `app/api/test/route.ts` is still read. */
const DENY_TOP = /^(?:(?:packages|apps)\/[^/]+\/)?(dist|build|out|coverage|vendor|test|tests|e2e|cypress|playwright)\//;
const TEST_FILE = /(^|\/)(__tests__|__mocks__)\/|\.(test|spec|stories)\.[a-z]+$|\.d\.ts$/;

export interface RepoFile {
  /** root-relative path (local only; never enters the summary). */
  path: string;
  text: string;
}

export interface SkippedFile {
  path: string;
  reason: "file_too_large" | "file_cap" | "symlink" | "unreadable";
}

export interface RepoFiles {
  files: RepoFile[];
  skipped: SkippedFile[];
  /** true when git listed more files than MAX_FILES_LISTED. */
  listTruncated: boolean;
}

export async function readRepoFiles(repo: ResolvedRepo): Promise<RepoFiles> {
  const out = await git(repo.top, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
  const listed = out.split("\0").filter((s) => s !== "");
  const listTruncated = listed.length > MAX_FILES_LISTED;
  const rootRel = repo.root === repo.top ? "" : repo.root.slice(repo.top.length + 1) + "/";
  const files: RepoFile[] = [];
  const skipped: SkippedFile[] = [];
  const wanted = [...new Set(listed.slice(0, MAX_FILES_LISTED))]
    .filter((p) => p.length <= MAX_PATH_LEN && !/[\u0000-\u001f\u007f]/.test(p))
    .filter((p) => within(repo.root, join(repo.top, p)))
    .map((p) => p.slice(rootRel.length))
    .filter((p) => !DENY_ANY.test(p) && !DENY_TOP.test(p) && !TEST_FILE.test(p) && (CODE_EXT.test(p) || META_FILE.test(p)))
    .sort();
  for (const p of wanted) {
    if (files.length >= MAX_FILES_READ) { skipped.push({ path: p, reason: "file_cap" }); continue; }
    const abs = join(repo.root, p);
    try {
      const st = await lstat(abs);
      if (st.isSymbolicLink()) { skipped.push({ path: p, reason: "symlink" }); continue; }
      if (!st.isFile()) continue; // deleted in the work tree, or not a regular file
      if (st.size > MAX_FILE_BYTES) { skipped.push({ path: p, reason: "file_too_large" }); continue; }
      files.push({ path: p, text: await readFile(abs, "utf8") });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") continue; // deleted in the work tree
      skipped.push({ path: p, reason: "unreadable" });
    }
  }
  return { files, skipped, listTruncated };
}
