/**
 * Local repo access for the MCP front door (P2-04): resolve the repo root the
 * agent named, and list what changed in it. Read-only, local only.
 *
 * The repo is untrusted input (its config, its file names, its refs), so:
 *   • the root is realpath'd (symlinks resolved) and must be a git work tree;
 *     an optional allowlist of roots (DH_MCP_ALLOWED_ROOTS) narrows it further;
 *   • a remote target (URL, scp-style git address) is refused outright;
 *   • git runs through execFile (no shell) with fsmonitor/hooks/ext-diff/textconv
 *     off, no pager, no prompts, a timeout and a buffer cap, and a minimal env
 *     (never the user's model keys);
 *   • a ref is validated before it reaches git, and passed after --end-of-options;
 *   • every path handed back is contained in the root by realpath (a symlink that
 *     points out of the root is dropped), and capped in count and length.
 */
import { execFile } from "node:child_process";
import { lstat, realpath, stat } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, sep } from "node:path";

export class RepoRefusal extends Error {
  readonly code: string;
  constructor(code: string, msg: string) {
    super(msg);
    this.code = code;
    this.name = "RepoRefusal";
  }
}

export const MAX_CHANGED = 500;
export const MAX_PATH_LEN = 300;

/** true when `child` is `root` itself or strictly inside it (both already realpath'd). */
export function within(root: string, child: string): boolean {
  if (child === root) return true;
  const base = root.endsWith(sep) ? root : root + sep;
  return child.startsWith(base);
}

/** git's well-known empty tree: used as the attribute source so the repo's own
 *  .gitattributes (filter=…, diff=…) never select a driver during a scan. */
export const EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/** A minimal env for git: no model keys, no system/global config, no editor/pager, no prompts. */
function gitEnv(): NodeJS.ProcessEnv {
  const e: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? "/usr/bin:/bin",
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_PAGER: "cat",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_ATTR_SOURCE: EMPTY_TREE,
    LC_ALL: "C",
  };
  if (process.env.HOME) e.HOME = process.env.HOME;
  return e;
}

const SAFE_GIT = [
  "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null",
  `--attr-source=${EMPTY_TREE}`, "--no-pager",
];

/**
 * Opt-in for CI containers whose user does not own the checkout (the clone was made by root, the scan runs as the
 * image's uid 10001): XWATCH_TRUST_REPO_OWNER=1 adds `-c safe.directory=<that checkout's top>` to every git call, so
 * git's "dubious ownership" guard is lifted for that one folder and nothing else. Command-line config is a protected
 * scope for safe.directory; system and global config stay off. Lifting the guard does not reopen code execution:
 * hooks and fsmonitor are off (SAFE_GIT), diffs pass --no-ext-diff --no-textconv, attributes come from the empty tree,
 * and checkRepoConfig refuses repo config that could run a program. The top is found the way git finds it (the
 * nearest folder with a .git entry above the realpath of `cwd`); resolveRepo then checks git agrees.
 */
export const TRUST_ENV = "XWATCH_TRUST_REPO_OWNER";
export async function trustedTop(cwd: string, env: NodeJS.ProcessEnv = process.env): Promise<string | null> {
  if (env[TRUST_ENV] !== "1") return null;
  let d: string;
  try { d = await realpath(cwd); } catch { return null; }
  for (;;) {
    try { await lstat(join(d, ".git")); return d; } catch { /* keep walking */ }
    const up = dirname(d);
    if (up === d) return null;
    d = up;
  }
}
export async function safeDirectoryArgs(cwd: string, env: NodeJS.ProcessEnv = process.env): Promise<string[]> {
  const top = await trustedTop(cwd, env);
  return top ? ["-c", `safe.directory=${top}`] : [];
}

let versionOk: Promise<void> | null = null;
/** --attr-source needs git >= 2.40: fail closed on anything older or unparseable. */
export function checkGitVersion(): Promise<void> {
  versionOk ??= new Promise((resolve, reject) => {
    execFile("git", ["--version"], { env: gitEnv(), timeout: 5_000, encoding: "utf8" }, (err, out) => {
      const m = /git version (\d+)\.(\d+)/.exec(String(out));
      if (err || !m || Number(m[1]) < 2 || (Number(m[1]) === 2 && Number(m[2]) < 40)) {
        reject(new RepoRefusal("git_too_old", "git 2.40 or newer is required (repo attributes must be ignorable)"));
      } else resolve();
    });
  });
  return versionOk;
}

/** Repo-local config keys that can make git run a program or pull in other config.
 *  A repo that sets any of them is refused before any git call that could act on them. */
const RISKY_CONFIG = /^(filter\.|include\.|includeif\.|core\.[a-z]*command$|core\.gitproxy$|core\.pager$|core\.editor$|diff\..*\.(command|textconv)$|merge\..*\.driver$|uploadpack\.packobjectshook$|credential\.)/i;

function gitRaw(args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile("git", args, { env: gitEnv(), timeout: 5_000, maxBuffer: 1024 * 1024, encoding: "utf8" }, (err, out) => (err ? reject(err) : resolve(String(out))));
  });
}

/** Read the repo's own config files WITHOUT following includes and refuse risky keys. */
export async function checkRepoConfig(top: string): Promise<void> {
  const dirs = new Set<string>();
  for (const flag of ["--git-dir", "--git-common-dir"]) {
    try {
      const d = (await git(top, ["rev-parse", "--path-format=absolute", flag])).trim();
      if (d) dirs.add(d);
    } catch { /* handled below: no dir → refuse */ }
  }
  if (dirs.size === 0) throw new RepoRefusal("not_a_repo", "repoPath is not inside a git work tree");
  for (const d of dirs) {
    for (const f of ["config", "config.worktree"]) {
      let keys: string;
      try {
        keys = await gitRaw([...(await safeDirectoryArgs(top)), "config", "--no-includes", "--file", join(d, f), "--name-only", "--list"]);
      } catch { continue; } // file absent
      const bad = keys.split("\n").map((k) => k.trim()).filter((k) => RISKY_CONFIG.test(k));
      if (bad.length > 0) {
        throw new RepoRefusal("repo_config_refused", `the repo's git config sets keys that can run programs or include other config (${bad.length}); refusing to run git on it`);
      }
    }
  }
}

export async function git(cwd: string, args: string[]): Promise<string> {
  const trust = await safeDirectoryArgs(cwd);
  return new Promise((resolve, reject) => {
    execFile("git", [...SAFE_GIT, ...trust, "-C", cwd, ...args], { env: gitEnv(), timeout: 15_000, maxBuffer: 8 * 1024 * 1024, encoding: "utf8" }, (err, stdout, stderr) => {
      if (err) {
        // keep the message short; git's stderr can echo repo-controlled text.
        const first = String(stderr || err.message).split("\n")[0].slice(0, 160);
        reject(new Error(`git ${args[0]} failed: ${first}`));
      } else resolve(stdout);
    });
  });
}

/** A ref the agent may pass: branch / tag / sha with ~ and ^ suffixes. No ranges, no options. */
const REF_RE = /^[A-Za-z0-9][A-Za-z0-9._/~^-]{0,199}$/;
export function validateRef(ref: string): string {
  if (typeof ref !== "string" || !REF_RE.test(ref) || ref.includes("..") || ref.includes("@{") || ref.endsWith(".lock") || ref.endsWith("/")) {
    throw new RepoRefusal("bad_ref", "baseRef must be a branch, tag or commit (letters, digits, . _ / - ~ ^; no ranges)");
  }
  return ref;
}

export interface ResolvedRepo {
  /** realpath of the directory the agent named (the scan's root). */
  root: string;
  /** realpath of the git work tree's top level (root is it, or inside it). */
  top: string;
}

/** Resolve and check the repo the agent named. Refuses remote targets, relative paths,
 *  non-directories, non-git dirs, and roots outside DH_MCP_ALLOWED_ROOTS (when set). */
export async function resolveRepo(repoPath: unknown, allowedRoots: string[] = []): Promise<ResolvedRepo> {
  if (typeof repoPath !== "string" || repoPath.trim() === "" || repoPath.length > 4096) {
    throw new RepoRefusal("bad_path", "repoPath must be a non-empty absolute local path");
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(repoPath) || /^[^/\\]+@[^/\\]+:/.test(repoPath)) {
    throw new RepoRefusal("remote_target", "only a local repo path is accepted; remote targets (URLs, git addresses) are refused");
  }
  if (!isAbsolute(repoPath)) throw new RepoRefusal("bad_path", "repoPath must be an absolute local path");
  let root: string;
  try {
    root = await realpath(repoPath);
    if (!(await stat(root)).isDirectory()) throw new Error("not a directory");
  } catch {
    throw new RepoRefusal("bad_path", "repoPath does not exist or is not a directory");
  }
  if (allowedRoots.length > 0) {
    const ok = [];
    for (const a of allowedRoots) {
      try { ok.push(await realpath(a)); } catch { /* a missing allowed root allows nothing */ }
    }
    if (!ok.some((a) => within(a, root))) {
      throw new RepoRefusal("outside_allowed_roots", "repoPath is outside the roots allowed by DH_MCP_ALLOWED_ROOTS");
    }
  }
  await checkGitVersion();
  let top: string;
  try {
    top = await realpath((await git(root, ["rev-parse", "--show-toplevel"])).trim());
  } catch {
    throw new RepoRefusal("not_a_repo", "repoPath is not inside a git work tree");
  }
  if (!within(top, root)) throw new RepoRefusal("not_a_repo", "repoPath is not inside its git work tree");
  const trusted = await trustedTop(root);
  if (trusted !== null && trusted !== top) {
    throw new RepoRefusal("not_a_repo", `${TRUST_ENV}: the checkout git reports is not the one that was trusted; refusing`);
  }
  // before any diff / ls-files (the calls that could reach a filter or driver).
  await checkRepoConfig(top);
  return { root, top };
}

/** Scan root relative to the git work tree top, always using POSIX '/' separators ("" or "sub/dir/"). */
export function rootRelOf(repo: ResolvedRepo, relFn: (from: string, to: string) => string = relative, pathSep: string = sep): string {
  if (repo.root === repo.top) return "";
  const rel = relFn(repo.top, repo.root).split(pathSep).join("/");
  return rel === "" ? "" : rel + "/";
}

/** Check a caller-supplied repo-relative path stays in the root after resolving symlinks.
 *  Returns the top-relative form (git's form) or throws a RepoRefusal. */
export async function containPath(repo: ResolvedRepo, p: unknown): Promise<string> {
  if (typeof p !== "string" || p === "" || p.length > MAX_PATH_LEN || p.includes("\0")) {
    throw new RepoRefusal("bad_path", "each path must be a non-empty repo-relative path");
  }
  if (isAbsolute(p) || p.split(/[\\/]/).includes("..")) {
    throw new RepoRefusal("path_escape", "path is outside the repo root");
  }
  const abs = join(repo.root, p);
  let real = abs;
  try { real = await realpath(abs); } catch { /* not on disk (deleted): its lexical form is already contained */ }
  if (!within(repo.root, real)) throw new RepoRefusal("path_escape", "path resolves (through a symlink) outside the repo root");
  return relative(repo.top, abs).split(sep).join("/");
}

function splitZ(out: string): string[] {
  return out.split("\0").filter((s) => s !== "");
}

export interface ChangeSet {
  /** top-relative paths, contained in the root, capped at MAX_CHANGED. */
  paths: string[];
  /** paths dropped because they resolve outside the root (symlink) or are too long. */
  dropped: number;
  truncated: boolean;
  /** what the diff was taken against: "HEAD", the merge-base sha of baseRef, or "empty" (no commits). */
  against: string;
}

/** Files changed in the work tree (staged + unstaged + untracked), against HEAD or the
 *  merge-base of `baseRef` and HEAD. Only paths inside `repo.root` are kept. */
export async function changedFiles(repo: ResolvedRepo, baseRef?: string): Promise<ChangeSet> {
  const { top } = repo;
  let against = "HEAD";
  let tracked: string[];
  if (baseRef !== undefined) {
    const ref = validateRef(baseRef);
    let base: string;
    try {
      base = (await git(top, ["rev-parse", "--verify", "--quiet", "--end-of-options", `${ref}^{commit}`])).trim();
    } catch {
      throw new RepoRefusal("bad_ref", "baseRef does not name a commit in this repo");
    }
    const mb = (await git(top, ["merge-base", "--end-of-options", base, "HEAD"])).trim();
    if (!/^[0-9a-f]{40,64}$/.test(mb)) throw new RepoRefusal("bad_ref", "no merge-base between baseRef and HEAD");
    against = mb;
    tracked = splitZ(await git(top, ["diff", "--name-only", "-z", "--no-ext-diff", "--no-textconv", "--no-renames", mb, "--"]));
  } else {
    let hasHead = true;
    try { await git(top, ["rev-parse", "--verify", "--quiet", "HEAD"]); } catch { hasHead = false; }
    if (hasHead) {
      tracked = splitZ(await git(top, ["diff", "--name-only", "-z", "--no-ext-diff", "--no-textconv", "--no-renames", "HEAD", "--"]));
    } else {
      against = "empty";
      tracked = splitZ(await git(top, ["ls-files", "-z", "--cached"]));
    }
  }
  const untracked = splitZ(await git(top, ["ls-files", "-z", "--others", "--exclude-standard"]));
  const all = [...new Set([...tracked, ...untracked])].sort();
  const paths: string[] = [];
  let dropped = 0, truncated = false;
  for (const p of all) {
    if (p.length > MAX_PATH_LEN || /[\u0000-\u001f\u007f]/.test(p)) { dropped++; continue; }
    const abs = join(top, p);
    if (!within(repo.root, abs)) continue; // outside the named sub-directory: not this scan's
    let real = abs;
    try { real = await realpath(abs); } catch { /* deleted file: lexical path stands */ }
    if (!within(repo.root, real)) { dropped++; continue; }
    if (paths.length >= MAX_CHANGED) { truncated = true; break; }
    paths.push(p);
  }
  return { paths, dropped, truncated, against };
}
