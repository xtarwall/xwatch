/**
 * Read the repo's files for the mapper, through the same confinement as the MCP front door
 * (engine/src/mcp/repo.ts): the repo is resolved by `resolveRepo` (realpath'd, git work tree,
 * risky git config refused), files are listed by hardened git, every path is checked with
 * `within`, symlinks are skipped (never followed), and size and count are capped. Each candidate is
 * realpath'd and must still resolve inside the repo root, so a symlinked PARENT directory (an indexed
 * `a/b.ts` whose `a` was later swapped for a link) can never redirect a read outside the repo; the
 * read itself opens the resolved path with O_NOFOLLOW and re-checks it is a regular file.
 * Read-only, local only, no network.
 */
import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { join } from "node:path";
import { git, within, MAX_PATH_LEN } from "../mcp/repo.ts";
import type { ResolvedRepo } from "../mcp/repo.ts";

export const MAX_FILES_LISTED = 20_000;
export const MAX_FILES_READ = 4_000;
/** the Python pack's own budget: Python sources never push JS / TS files out of MAX_FILES_READ (mixed monorepos keep
 *  exactly the JS facts they had before the pack existed). */
export const MAX_PY_FILES_READ = 4_000;
export const MAX_FILE_BYTES = 512 * 1024;

/** source files of the language packs: JavaScript / TypeScript, and Python (engine/src/mapper/lang/python). */
export const CODE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs|mts|cts|py)$/;
const META_FILE = /(^|\/)(package\.json|wrangler\.(toml|json|jsonc)|vercel\.json|Dockerfile|netlify\.toml|fly\.toml|pyproject\.toml|requirements[^/]*\.txt|Pipfile|setup\.cfg)$|(^|\/)requirements\/[^/]+\.txt$/;
/** denied at any depth: dependencies, virtual environments, tool caches and database migrations. */
const DENY_ANY = /(^|\/)(node_modules|\.next|\.git|\.turbo|\.output|\.wrangler|\.vercel|\.venv|venv|__pycache__|site-packages|\.tox|\.nox|\.mypy_cache|\.pytest_cache|\.ruff_cache|\.eggs|[^/]+\.egg-info)(\/|$)|(^|\/)migrations\/[^/]+\.py$/;
/** denied only at the repo top or a package root, so `app/api/test/route.ts` is still read. */
const DENY_TOP = /^(?:(?:packages|apps)\/[^/]+\/)?(dist|build|out|coverage|vendor|test|tests|e2e|cypress|playwright)\//;
/** Python sources and manifests: read by the Python pack only (engine/src/mapper/lang/python). */
export const PY_ONLY = /\.py$|(^|\/)(pyproject\.toml|requirements[^/]*\.txt|Pipfile|setup\.cfg)$|(^|\/)requirements\/[^/]+\.txt$/;
const TEST_FILE = /(^|\/)(__tests__|__mocks__)\/|\.(test|spec|stories)\.[a-z]+$|\.d\.ts$|(^|\/)(test_[^/]*|[^/]*_test|conftest|tests)\.py$|(^|\/)tests\/[^/]+\.py$/;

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
    .filter((p) => !DENY_ANY.test(p) && !DENY_TOP.test(p) && !TEST_FILE.test(p) && (CODE_EXT.test(p) || META_FILE.test(p)));
  const plan = planReads(wanted);
  for (const p of plan.capped) skipped.push({ path: p, reason: "file_cap" });
  for (const p of plan.read) {
    const abs = join(repo.root, p);
    try {
      const st = await lstat(abs);
      if (st.isSymbolicLink()) { skipped.push({ path: p, reason: "symlink" }); continue; }
      if (!st.isFile()) continue; // deleted in the work tree, or not a regular file
      // a symlinked parent directory: the final component is a file, but the path resolves elsewhere
      const real = await realpath(abs);
      if (real !== abs || !within(repo.root, real)) { skipped.push({ path: p, reason: "symlink" }); continue; }
      const text = await readContained(real);
      if (text === null) { skipped.push({ path: p, reason: "file_too_large" }); continue; }
      if (text === undefined) { skipped.push({ path: p, reason: "symlink" }); continue; }
      files.push({ path: p, text });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") continue; // deleted in the work tree
      skipped.push({ path: p, reason: "unreadable" });
    }
  }
  return { files, skipped, listTruncated };
}

/**
 * Which wanted paths are read, in order, and which fall past a cap: JS / TS and their manifests first under
 * MAX_FILES_READ (the same set as before the Python pack), then Python manifests and sources under their own cap,
 * manifests first. Pure, so the caps are testable without thousands of files.
 */
export function planReads(wanted: string[], cap = MAX_FILES_READ, pyCap = MAX_PY_FILES_READ): { read: string[]; capped: string[] } {
  const uniq = [...new Set(wanted)];
  const js = uniq.filter((p) => !PY_ONLY.test(p)).sort();
  const pyMeta = uniq.filter((p) => PY_ONLY.test(p) && !p.endsWith(".py")).sort();
  const py = uniq.filter((p) => p.endsWith(".py")).sort();
  const pyAll = [...pyMeta, ...py];
  return { read: [...js.slice(0, cap), ...pyAll.slice(0, pyCap)], capped: [...js.slice(cap), ...pyAll.slice(pyCap)] };
}

/** read a resolved, contained path without following a link swapped in after the check; null = over the size cap,
 * undefined = not a regular file any more. */
async function readContained(real: string): Promise<string | null | undefined> {
  const fh = await open(real, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const st = await fh.stat();
    if (!st.isFile()) return undefined;
    if (st.size > MAX_FILE_BYTES) return null;
    return await fh.readFile("utf8");
  } finally {
    await fh.close();
  }
}
