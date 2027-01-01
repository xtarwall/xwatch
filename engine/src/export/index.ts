/**
 * Write the asked-for export files into one directory. Files only: no cloud SDK, no credentials, no network. The one
 * exception is opt-in: `--upload` (upload.ts) sends the same records with the customer's own cloud login.
 *
 *   sarif     xwatch.sarif
 *   asff      xwatch-asff-001.json, -002.json, … (≤100 findings each; none when there are no findings)
 *   ocsf      xwatch.ocsf.json
 *   scc       xwatch.scc.json
 *   sentinel  xwatch-sentinel-001.json, -002.json, … (each ≤ ~900 KB: the Logs Ingestion API takes ≤1 MB per call)
 *
 * The directory must be outside the scanned repo (checked by the caller before the run, and again here after it is
 * created). Writes are atomic and never follow a symlink at the file name (util/safe-write.ts).
 */
import { mkdir, readdir, unlink, lstat, chmod, realpath } from "node:fs/promises";
import { join, resolve } from "node:path";
import { createHash } from "node:crypto";
import { writeFileAtomic } from "../util/safe-write.ts";
import { refuseOutputsInside } from "../util/outside-repo.ts";
import { RepoRefusal, git } from "../mcp/repo.ts";
import { rootCommit } from "../brain/identity.ts";
import { onlyProven, type ExportFinding } from "./model.ts";
import { exportSarif, type NotAssessedSummary } from "./sarif.ts";
import { exportAsff, asffBatches } from "./asff.ts";
import { exportOcsf } from "./ocsf.ts";
import { exportScc } from "./scc.ts";
import { exportSentinel, sentinelChunks } from "./sentinel.ts";
import type { ExportArgs } from "./args.ts";

export interface WriteExportOptions {
  repoTop: string;
  repoId: string;
  now?: Date;
  toolVersion?: string;
  sarifCategory?: string;
  /** "check" or "scan": stamped on ASFF / SCC records so `--upload` closes only findings of the same kind of run. */
  run?: "check" | "scan";
  /** `check`: what was not assessed. Written into SARIF as counts and notes of the run, never as results (no alert). */
  notAssessed?: NotAssessedSummary;
}

export const ASFF_FILE_RE = /^xwatch-asff-\d{3}\.json$/;
export const SENTINEL_FILE_RE = /^xwatch-sentinel-\d{3}\.json$/;
const nth = (i: number) => String(i + 1).padStart(3, "0");

/** Render every asked-for format in memory: { file name → body }. Pure (no disk), used by the tests too. */
export function renderExports(all: readonly ExportFinding[], a: ExportArgs, o: Omit<WriteExportOptions, "repoTop">): Map<string, string> {
  const list = a.onlyProven ? onlyProven(all) : [...all];
  const now = o.now ?? new Date();
  const files = new Map<string, string>();
  const j = (x: unknown) => JSON.stringify(x, null, 2) + "\n";
  for (const f of a.formats) {
    if (f === "sarif") files.set("xwatch.sarif", j(exportSarif(list, { toolVersion: o.toolVersion, category: o.sarifCategory, notAssessed: o.notAssessed })));
    else if (f === "asff") {
      const all = exportAsff(list, { ...a.asff!, repoId: o.repoId, now, toolVersion: o.toolVersion, run: o.run });
      asffBatches(all).forEach((b, i) => files.set(`xwatch-asff-${nth(i)}.json`, j(b)));
    } else if (f === "ocsf") files.set("xwatch.ocsf.json", j(exportOcsf(list, { repoId: o.repoId, now, toolVersion: o.toolVersion })));
    else if (f === "scc") files.set("xwatch.scc.json", j(exportScc(list, { ...a.scc!, repoId: o.repoId, now, run: o.run })));
    else if (f === "sentinel") sentinelChunks(exportSentinel(list, { repoId: o.repoId, now, toolVersion: o.toolVersion }), j).forEach((body, i) => files.set(`xwatch-sentinel-${nth(i)}.json`, body));
  }
  return files;
}

/** Write the exports; returns the file names written. */
export async function writeExports(all: readonly ExportFinding[], a: ExportArgs, o: WriteExportOptions): Promise<string[]> {
  await refuseOutputsInside(o.repoTop, [a.out]);
  const existed = await lstat(a.out).then(() => true, () => false);
  await mkdir(a.out, { recursive: true, mode: 0o755 });
  const st = await lstat(a.out);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new RepoRefusal("bad_output", "--out must be a real directory, not a link or a file");
  // Another local user must not be able to drop an extra file the README upload loop would send with YOUR cloud
  // login: an existing --out must be yours and not group/other-writable (POSIX; Windows has no uid/mode bits here).
  if (typeof process.getuid === "function") {
    if (st.uid !== process.getuid()) throw new RepoRefusal("bad_output", "--out is owned by another user; use a directory of your own (for example under $RUNNER_TEMP)");
    if (st.mode & 0o022) {
      if (existed) throw new RepoRefusal("bad_output", "--out is writable by other users (group/other); chmod go-w it or use a new directory");
      await chmod(a.out, 0o755); // we just made it: a 002 umask gave it 0775
    }
  }
  await refuseOutputsInside(o.repoTop, [a.out]); // again, now that it exists (a planted link would show here)
  // write through the resolved directory and check it is still the same directory afterwards (dev/ino), so a
  // parent swapped for a link between the checks and the writes is caught
  const dir = await realpath(a.out);
  const before = await lstat(dir);
  const files = renderExports(all, a, o);
  const stale = (n: string) => (a.formats.includes("asff") && ASFF_FILE_RE.test(n)) || (a.formats.includes("sentinel") && SENTINEL_FILE_RE.test(n));
  // an earlier run's extra batch files would be uploaded again by the README loops: remove only our own names
  for (const n of await readdir(dir)) if (stale(n) && !files.has(n)) await unlink(join(dir, n)).catch(() => {});
  for (const [name, body] of files) await writeFileAtomic(join(dir, name), body, 0o644);
  const after = await lstat(dir).catch(() => null);
  if (!after || after.dev !== before.dev || after.ino !== before.ino || (await realpath(a.out)) !== dir) {
    throw new RepoRefusal("bad_output", "--out changed while the files were being written; nothing should be uploaded from it");
  }
  await refuseOutputsInside(o.repoTop, [dir]);
  return [...files.keys()];
}

export { fromScan, fromCheck, fromLocal, onlyProven, type ExportFinding, type LocalFinding } from "./model.ts";
export { uploadExports, describeUpload, UploadError, type UploadResult, type ClosePolicy } from "./upload.ts";
export { exportArgsFrom, ExportArgsError, EXPORT_USAGE, EXPORT_VALUE_FLAGS, EXPORT_BOOL_FLAGS, type ExportArgs } from "./args.ts";

type Env = { [k: string]: string | undefined };

/** The CI's repository name, and the directory that CI checked it out to. */
function ciRepo(env: Env): { name: string; workspace: string | undefined } | undefined {
  if (env.GITHUB_REPOSITORY) return { name: env.GITHUB_REPOSITORY, workspace: env.GITHUB_WORKSPACE };
  if (env.CI_PROJECT_PATH) return { name: env.CI_PROJECT_PATH, workspace: env.CI_PROJECT_DIR };
  if (env.BITBUCKET_REPO_FULL_NAME) return { name: env.BITBUCKET_REPO_FULL_NAME, workspace: env.BITBUCKET_CLONE_DIR };
  if (env.BUILD_REPOSITORY_NAME) {
    // Azure's repository name is the bare name: two projects (or organisations) can share it, so the organisation
    // (collection URI) and project go in too, or the CI name is not used at all
    if (!env.SYSTEM_COLLECTIONURI || !env.SYSTEM_TEAMPROJECT) return undefined;
    const org = env.SYSTEM_COLLECTIONURI.replace(/^[a-z]+:\/\//i, "").replace(/\/+$/, "");
    return { name: `azure:${org}/${env.SYSTEM_TEAMPROJECT}/${env.BUILD_REPOSITORY_NAME}`, workspace: env.BUILD_SOURCESDIRECTORY };
  }
  if (env.CIRCLE_PROJECT_USERNAME && env.CIRCLE_PROJECT_REPONAME) {
    const w = env.CIRCLE_WORKING_DIRECTORY;
    const home = env.HOME;
    return { name: `${env.CIRCLE_PROJECT_USERNAME}/${env.CIRCLE_PROJECT_REPONAME}`, workspace: w && w.startsWith("~") ? (home ? join(home, w.slice(1)) : undefined) : w };
  }
  return undefined;
}

const sameDir = async (a: string, b: string): Promise<boolean> => {
  try { return (await realpath(resolve(a))) === (await realpath(resolve(b))); } catch { return false; }
};

/** The repo identity the stable ids are built on: --repo-id / XWATCH_REPO_ID, else the CI's repository name ONLY when
 *  the scanned repo IS the CI's checkout (a central workflow scanning `--repo ./r1` and `./r2` must not give both the
 *  workflow repo's name), else the repo's root commit. Never the per-install repo tag (CI runs with a fresh HOME, so
 *  that changes every run). */
export async function exportRepoId(a: ExportArgs, top: string, env: Env, note: (s: string) => void): Promise<string> {
  if (a.repoId) return a.repoId;
  const ci = ciRepo(env);
  if (ci && ci.workspace && (await sameDir(ci.workspace, top))) {
    if (/^[A-Za-z0-9][A-Za-z0-9_.:@/+-]{0,199}$/.test(ci.name)) return ci.name;
    return `ci:${createHash("sha256").update(ci.name).digest("hex").slice(0, 40)}`; // e.g. an Azure project name with spaces
  }
  if (ci) note("the scanned repo is not the CI checkout, so its id comes from its first commit; set --repo-id (or XWATCH_REPO_ID) to name it");
  const root = await rootCommit(top);
  const shallow = await git(top, ["rev-parse", "--is-shallow-repository"]).then((s) => s.trim() === "true", () => false);
  if (shallow) note("this is a shallow clone, so its first commit changes between runs; set --repo-id (or XWATCH_REPO_ID) to keep export ids stable");
  return `root:${root}`;
}
