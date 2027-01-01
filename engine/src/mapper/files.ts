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
import { join, sep } from "node:path";
import { git, within, MAX_PATH_LEN } from "../mcp/repo.ts";
import type { ResolvedRepo } from "../mcp/repo.ts";
import { MAX_ASIDE_BYTES, aside } from "./aside.ts";
import { composerVendorRoots, hasVendorSegment, inVendorRoots } from "./vendor.ts";

export const MAX_FILES_LISTED = 20_000;
export const MAX_FILES_READ = 4_000;
/** the Python pack's own budget: Python sources never push JS / TS files out of MAX_FILES_READ (mixed monorepos keep
 *  exactly the JS facts they had before the pack existed). */
export const MAX_PY_FILES_READ = 4_000;
/** the JVM pack's own budget (manifests first), for the same reason. */
export const MAX_JVM_FILES_READ = 4_000;
/** the Go pack's own budget (engine/src/mapper/lang/go): Go sources never push JS / TS or Python files out of theirs. */
export const MAX_GO_FILES_READ = 4_000;
/** the PHP pack's own budget (engine/src/mapper/lang/php), for the same reason. */
export const MAX_PHP_FILES_READ = 4_000;
/** W13A-2 (XWATCH list 57): PHP files under a folder named vendor that is not Composer's (vendor.ts) are read under their own
 *  cap, so a copied library never pushes the project's own PHP past MAX_PHP_FILES_READ; past it they are file_cap (listed) */
export const MAX_PHP_VENDOR_FILES_READ = 1_000;
/** W13A-2: composer.json files below the scan root whose text is read to tell whether they declare packages */
export const MAX_NESTED_COMPOSER = 256;
/** the Rust pack's own budget (engine/src/mapper/lang/rust), for the same reason. */
export const MAX_RS_FILES_READ = 4_000;
/** the .NET pack's own budget (engine/src/mapper/lang/dotnet), for the same reason. */
export const MAX_NET_FILES_READ = 4_000;
/** the Ruby pack's own budget (manifests first), for the same reason. */
export const MAX_RB_FILES_READ = 4_000;
export const MAX_FILE_BYTES = 512 * 1024;
/** XW39: composer.lock's own size cap (its package autoload prefixes are the PHP linker's exact library evidence) */
export const MAX_LOCK_BYTES = 4 * 1024 * 1024;

/** source files of the language packs: JavaScript / TypeScript, Python (engine/src/mapper/lang/python), Java / Kotlin
 *  (engine/src/mapper/lang/jvm), Go (engine/src/mapper/lang/go), PHP (engine/src/mapper/lang/php), Rust (engine/src/mapper/lang/rust)
 *  C# (engine/src/mapper/lang/dotnet) and Ruby (engine/src/mapper/lang/ruby). */
export const CODE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs|mts|cts|py|java|kt|kts|go|php|rs|cs|rb)$/;
/** XW33 item 1: tsconfig / jsconfig (and the `tsconfig.base.json` they extend) are read so `paths` aliases resolve. */
const META_FILE = /(^|\/)(package\.json|wrangler\.(toml|json|jsonc)|vercel\.json|Dockerfile|netlify\.toml|fly\.toml|pyproject\.toml|requirements[^/]*\.txt|Pipfile|setup\.cfg|pom\.xml|(build|settings)\.gradle(\.kts)?|go\.mod|Cargo\.toml|[^/]+\.csproj|Directory\.Build\.props|Gemfile(\.lock)?|config\.ru|[tj]sconfig[^/]*\.json)$|(^|\/)requirements\/[^/]+\.txt$|(^|\/)gradle\/[^/]+\.versions\.toml$|(^|\/)composer\.(json|lock)$|(^|\/)config\/(routes(\/[^/]+){0,2}|packages\/security)\.ya?ml$/;
/** denied at any depth: dependencies, virtual environments, tool caches and database migrations. */
const DENY_ANY = /(^|\/)(node_modules|\.next|\.git|\.turbo|\.output|\.wrangler|\.vercel|\.venv|venv|__pycache__|site-packages|\.tox|\.nox|\.mypy_cache|\.pytest_cache|\.ruff_cache|\.eggs|[^/]+\.egg-info)(\/|$)|(^|\/)migrations\/[^/]+\.py$/;
/** .NET build output and generated code: denied at any depth, for .NET files only (a JS `bin/cli.js` is still read). */
const NET_DENY = /(^|\/)(bin|obj)\/.*\.(cs|csproj)$|(^|\/)Migrations\/[^/]+\.cs$|\.(Designer|g|g\.i|AssemblyInfo)\.cs$/;
/** denied only at the repo top or a package root, so `app/api/test/route.ts` is still read. */
const DENY_TOP = /^(?:(?:packages|apps)\/[^/]+\/)?(dist|build|out|coverage|vendor|test|tests|e2e|cypress|playwright)\//;
/** W12C-2 (AUTO-SEC-W12C 5): PHP paths take DENY_TOP without `vendor`: Composer's vendor folder is decided by the one anchored
 *  rule (vendor.ts), so `packages/a/vendor/x.php` with no `packages/a/composer.json` is read */
const DENY_TOP_PHP = /^(?:(?:packages|apps)\/[^/]+\/)?(dist|build|out|coverage|test|tests|e2e|cypress|playwright)\//;
/** Python sources and manifests: read by the Python pack only (engine/src/mapper/lang/python). */
export const PY_ONLY = /\.py$|(^|\/)(pyproject\.toml|requirements[^/]*\.txt|Pipfile|setup\.cfg)$|(^|\/)requirements\/[^/]+\.txt$/;
/** Java / Kotlin sources and their build manifests: read by the JVM pack only (engine/src/mapper/lang/jvm). */
export const JVM_ONLY = /\.(java|kt|kts)$|(^|\/)(pom\.xml|(build|settings)\.gradle(\.kts)?)$|(^|\/)gradle\/[^/]+\.versions\.toml$/;
/** JVM build output and tool caches (only as module folders BEFORE any `src/` segment, any case: a production
 *  package named `build`, `out`, `bin` or `generated` under `src/` is read), test source sets, and test-named files
 *  outside a `src/main/` source set (a `*Test.java` under src/main is compiled into the app, so it is read). */
const JVM_BUILD_ROOT = /^(target|build|out|bin|generated|\.gradle|\.idea|\.kotlin)$/i;
const JVM_TEST_SET = /(^|\/)src\/(test|testFixtures|integrationTest|it|androidTest)\//;
export function jvmDenied(p: string): boolean {
  if (JVM_TEST_SET.test(p)) return true;
  if (/(Test|Tests|IT)\.(java|kt)$/.test(p) && !/(^|\/)src\/main\//.test(p)) return true;
  const segs = p.split("/");
  for (let i = 0; i < segs.length - 1; i++) { if (segs[i] === "src") break; if (JVM_BUILD_ROOT.test(segs[i])) return true; }
  return false;
}
/** Go sources and go.mod: read by the Go pack only (engine/src/mapper/lang/go). */
export const GO_ONLY = /\.go$|(^|\/)go\.mod$/;
/** Go only: vendored modules and testdata/ (never compiled into the app) at any depth. JS paths are not affected. */
const DENY_GO = /(^|\/)(vendor|testdata)\/.*\.go$|(^|\/)testdata\/.*(^|\/)go\.mod$|(^|\/)vendor\/.*(^|\/)go\.mod$/;
/** PHP sources, composer.json and the Symfony route / security YAML: read by the PHP pack only (engine/src/mapper/lang/php).
 *  XW39: composer.lock too (its package autoload prefixes are the cross-file linker's exact library evidence). */
export const PHP_ONLY = /\.php$|(^|\/)composer\.(json|lock)$|(^|\/)config\/(routes(\/[^/]+){0,2}|packages\/security)\.ya?ml$/;
/** denied for PHP paths only (a JS app's `app/api/storage/route.ts` is still read): dependencies, caches, compiled
 *  templates, migrations and tests. */
/** W12C-2 (AUTO-SEC-W12C 5): only the ROOT `vendor/` is here (it was `vendor/` at any depth: `app/vendor/helpers.php`, own code,
 *  was dropped and never recorded); readRepoFiles applies the anchored rule of vendor.ts, shared with the linker, for the rest.
 *  PHP files never read: dependencies, runtime storage, caches, migrations, compiled templates, and test suites (a lower-case
 *  `tests/` dir at the top or up to three levels down, never under `src/` or `app/`; `ABTest.php` or `Controller/Test/` in
 *  real code are read). */
export const PHP_DENY = /^vendor\/|(^|\/)(storage|node_modules)\/|^(?:(?!src\/|app\/)[^/]{1,200}\/){0,3}tests?\/|(^|\/)bootstrap\/cache\/|(^|\/)database\/migrations\/|\.blade\.php$/;
/** Rust sources and Cargo.toml: read by the Rust pack only (engine/src/mapper/lang/rust). */
export const RS_ONLY = /\.rs$|(^|\/)Cargo\.toml$/;
/** Rust only: build output (target/), integration tests (tests/) and benchmarks (benches/) at any depth. JS paths are not affected. */
const DENY_RS = /(^|\/)(target|tests|benches)\/(.*\/)?([^/]+\.rs|Cargo\.toml)$/;
/** .NET sources and manifests: read by the .NET pack only (engine/src/mapper/lang/dotnet). */
export const NET_ONLY = /\.cs$|(^|\/)[^/]+\.csproj$|(^|\/)Directory\.Build\.props$/;
/** Ruby sources and their manifests (config.ru is Ruby too): read by the Ruby pack only (engine/src/mapper/lang/ruby). */
export const RB_ONLY = /\.rb$|(^|\/)(Gemfile(\.lock)?|config\.ru)$/;
/** bundled gems and migrations are denied at any depth for Ruby files; specs, tests, logs and temp files only OUTSIDE an app's `app/`, `config/` or `lib/` folder, so `app/controllers/test/` (a
 *  `namespace :test`) or `config/routes/test.rb` is still read; `*_spec.rb` / `*_test.rb` at any depth. A JS `test/` folder keeps the old rules. */
const RB_DENY_ANY = /(^|\/)(vendor|db\/migrate)\//;
const RB_SOURCE_SEG = /^(app|config|lib)$/;
const RB_TEST_SEG = /^(tmp|log|spec|test)$/;
export function rbDenied(p: string): boolean {
  if (RB_DENY_ANY.test(p) || /_(spec|test)\.rb$/.test(p)) return true;
  const segs = p.split("/");
  for (let i = 0; i < segs.length; i++) {
    if (RB_SOURCE_SEG.test(segs[i]) && i < segs.length - 1) return false;
    if (i < segs.length - 1 && RB_TEST_SEG.test(segs[i])) return true;
  }
  return false;
}
const TEST_FILE = /(^|\/)(__tests__|__mocks__)\/|\.(test|spec|stories)\.[a-z]+$|\.d\.ts$|(^|\/)(test_[^/]*|[^/]*_test|conftest|tests)\.py$|(^|\/)tests\/[^/]+\.py$|_test\.go$/;
/** .NET test projects by folder name; a test project named otherwise is found by its csproj (Microsoft.NET.Test.Sdk /
 *  IsTestProject) in the .NET pack. File names ending in Test(s).cs are read: a route file may be called LabTests.cs. */
const NET_TEST = /(^|\/)[^/]+\.(Tests|UnitTests|IntegrationTests|FunctionalTests|Specs)\//;

export interface RepoFile {
  /** root-relative path (local only; never enters the summary). */
  path: string;
  text: string;
}

export interface SkippedFile {
  path: string;
  reason: "file_too_large" | "file_cap" | "symlink" | "unreadable";
  /** nothing in it can touch a sign-in check (aside.ts), or it is a link to a file that is read: it is listed as not read
   *  and puts no other route in doubt. */
  aside?: true;
}

export interface RepoFiles {
  files: RepoFile[];
  skipped: SkippedFile[];
  /** true when git listed more files than MAX_FILES_LISTED. */
  listTruncated: boolean;
  /** true when the read stopped at its time or byte budget (ReadOptions): the files after it were never read. */
  budgetExhausted?: boolean;
}

/** A total budget for one read (detect-gap 30 Dec, automated review 14:22): `deadline` (a Date.now() value) and
 *  `maxBytes` (text read, summed). Checked between files; the read stops at the first one past either. */
export interface ReadOptions { deadline?: number; maxBytes?: number }

export async function readRepoFiles(repo: ResolvedRepo, opts: ReadOptions = {}): Promise<RepoFiles> {
  const out = await git(repo.top, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
  const listed = out.split("\0").filter((s) => s !== "");
  const listTruncated = listed.length > MAX_FILES_LISTED;
  const rootRel = repo.root === repo.top ? "" : repo.root.slice(repo.top.length + 1) + "/";
  const files: RepoFile[] = [];
  const skipped: SkippedFile[] = [];
  // W12C-2: Composer's vendor roots (vendor.ts) from every listed composer.json inside the scan root
  // W13A-2 (XWATCH list 57): a composer.json below the root counts only when it declares packages: its text is read first
  // (at most MAX_NESTED_COMPOSER of them; one not read declares nothing, so its folder named vendor is read as project code)
  const inRoot = listed.slice(0, MAX_FILES_LISTED).filter((p) => p.startsWith(rootRel)).map((p) => p.slice(rootRel.length));
  const composerText = new Map<string, string>();
  for (const p of inRoot.filter((x) => x.endsWith("/composer.json") && !hasVendorSegment(x)).slice(0, MAX_NESTED_COMPOSER)) {
    try {
      const abs = join(repo.root, p);
      if (!(await lstat(abs)).isFile()) continue;
      const real = await realpath(abs);
      if (real !== abs || !within(repo.root, real)) continue;
      const t = await readContained(real);
      if (typeof t === "string") composerText.set(p, t);
    } catch { /* unreadable: declares nothing */ }
  }
  const vendorRoots = composerVendorRoots(inRoot, (p) => composerText.get(p));
  const wanted = [...new Set(listed.slice(0, MAX_FILES_LISTED))]
    .filter((p) => p.length <= MAX_PATH_LEN && !/[\u0000-\u001f\u007f]/.test(p))
    .filter((p) => within(repo.root, join(repo.top, p)))
    .map((p) => p.slice(rootRel.length))
    .filter((p) => !DENY_ANY.test(p) && !NET_DENY.test(p) && !(PHP_ONLY.test(p) ? DENY_TOP_PHP : DENY_TOP).test(p) && !TEST_FILE.test(p) && !NET_TEST.test(p) && !(JVM_ONLY.test(p) && jvmDenied(p)) && !DENY_GO.test(p) && !DENY_RS.test(p) && !(RB_ONLY.test(p) && rbDenied(p)) && (CODE_EXT.test(p) || META_FILE.test(p)))
    .filter((p) => !(PHP_ONLY.test(p) && (PHP_DENY.test(p) || inVendorRoots(p, vendorRoots))));
  const plan = planReads(wanted);
  for (const p of plan.capped) skipped.push({ path: p, reason: "file_cap" });
  let bytes = 0, budgetExhausted = false;
  const reads = new Set(plan.read);
  for (const p of plan.read) {
    if ((opts.deadline !== undefined && Date.now() >= opts.deadline) || (opts.maxBytes !== undefined && bytes >= opts.maxBytes)) { budgetExhausted = true; break; }
    const abs = join(repo.root, p);
    try {
      const st = await lstat(abs);
      if (st.isSymbolicLink()) {
        const to = await realpath(abs).catch(() => "");
        skipped.push({ path: p, reason: "symlink", ...(to && within(repo.root, to) && reads.has(to.slice(repo.root.length + 1).split(sep).join("/")) ? { aside: true as const } : {}) });
        continue;
      }
      if (!st.isFile()) continue; // deleted in the work tree, or not a regular file
      // a symlinked parent directory: the final component is a file, but the path resolves elsewhere
      const real = await realpath(abs);
      if (real !== abs || !within(repo.root, real)) { skipped.push({ path: p, reason: "symlink" }); continue; }
      // XW39: a large app's composer.lock often passes 512 KiB; it is read up to its own cap (library evidence only)
      const text = await readContained(real, /(^|\/)composer\.lock$/.test(p) ? MAX_LOCK_BYTES : MAX_FILE_BYTES);
      if (text === null) {
        const raw = CODE_EXT.test(p) ? await readContained(real, MAX_ASIDE_BYTES) : null;
        skipped.push({ path: p, reason: "file_too_large", ...(typeof raw === "string" && aside(raw) ? { aside: true as const } : {}) });
        continue;
      }
      if (text === undefined) { skipped.push({ path: p, reason: "symlink" }); continue; }
      files.push({ path: p, text });
      bytes += text.length;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") continue; // deleted in the work tree
      skipped.push({ path: p, reason: "unreadable" });
    }
  }
  return { files, skipped, listTruncated, ...(budgetExhausted ? { budgetExhausted } : {}) };
}

/**
 * Which wanted paths are read, in order, and which fall past a cap: JS / TS and their manifests first under
 * MAX_FILES_READ (the same set as before the Python pack), then Python manifests and sources under their own cap,
 * manifests first. Pure, so the caps are testable without thousands of files.
 */
export function planReads(wanted: string[], cap = MAX_FILES_READ, pyCap = MAX_PY_FILES_READ, jvmCap = MAX_JVM_FILES_READ, goCap = MAX_GO_FILES_READ, phpCap = MAX_PHP_FILES_READ, rsCap = MAX_RS_FILES_READ, netCap = MAX_NET_FILES_READ, rbCap = MAX_RB_FILES_READ, phpVendorCap = MAX_PHP_VENDOR_FILES_READ): { read: string[]; capped: string[] } {
  const all = [...new Set(wanted)];
  // Go: go.mod first, then sources, under the Go pack's own cap
  const goAll = [...all.filter((p) => GO_ONLY.test(p) && !p.endsWith(".go")).sort(), ...all.filter((p) => p.endsWith(".go")).sort()];
  // PHP: composer.json and route / security YAML first, then sources, under the PHP pack's own cap
  const phpAll = all.filter((p) => PHP_ONLY.test(p)).sort((x, y) => Number(x.endsWith(".php")) - Number(y.endsWith(".php")) || (x < y ? -1 : x > y ? 1 : 0));
  // W13A-2 (list 57): non-Composer vendor .php (Composer's own vendor/ never reaches here) under its own cap
  const phpVendor = phpAll.filter((p) => p.endsWith(".php") && hasVendorSegment(p)), php = phpAll.filter((p) => !(p.endsWith(".php") && hasVendorSegment(p)));
  // Rust: Cargo.toml first, then sources, under the Rust pack's own cap
  const rsAll = [...all.filter((p) => RS_ONLY.test(p) && !p.endsWith(".rs")).sort(), ...all.filter((p) => p.endsWith(".rs")).sort()];
  // .NET: .csproj first, then sources, under the .NET pack's own cap
  const netAll = [...all.filter((p) => p.endsWith(".csproj") || p.endsWith("/Directory.Build.props") || p === "Directory.Build.props").sort(), ...all.filter((p) => p.endsWith(".cs")).sort()];
  // Ruby: Gemfile(.lock) / config.ru first, then sources, under the Ruby pack's own cap
  const rbAll = [...all.filter((p) => RB_ONLY.test(p) && !p.endsWith(".rb")).sort(), ...all.filter((p) => p.endsWith(".rb")).sort()];
  const uniq = all.filter((p) => !GO_ONLY.test(p) && !PHP_ONLY.test(p) && !RS_ONLY.test(p) && !NET_ONLY.test(p) && !RB_ONLY.test(p));
  const js = uniq.filter((p) => !PY_ONLY.test(p) && !JVM_ONLY.test(p)).sort();
  const jvmAll = [...uniq.filter((p) => JVM_ONLY.test(p) && !/\.(java|kt)$/.test(p)).sort(), ...uniq.filter((p) => /\.(java|kt)$/.test(p)).sort()];
  const pyMeta = uniq.filter((p) => PY_ONLY.test(p) && !p.endsWith(".py")).sort();
  const py = uniq.filter((p) => p.endsWith(".py")).sort();
  const pyAll = [...pyMeta, ...py];
  return { read: [...js.slice(0, cap), ...pyAll.slice(0, pyCap), ...jvmAll.slice(0, jvmCap), ...goAll.slice(0, goCap), ...php.slice(0, phpCap), ...phpVendor.slice(0, phpVendorCap), ...rsAll.slice(0, rsCap), ...netAll.slice(0, netCap), ...rbAll.slice(0, rbCap)], capped: [...js.slice(cap), ...pyAll.slice(pyCap), ...jvmAll.slice(jvmCap), ...rsAll.slice(rsCap), ...goAll.slice(goCap), ...php.slice(phpCap), ...phpVendor.slice(phpVendorCap), ...netAll.slice(netCap), ...rbAll.slice(rbCap)] };
}

/** read a resolved, contained path without following a link swapped in after the check; null = over the size cap,
 * undefined = not a regular file any more. */
async function readContained(real: string, max = MAX_FILE_BYTES): Promise<string | null | undefined> {
  const fh = await open(real, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const st = await fh.stat();
    if (!st.isFile()) return undefined;
    if (st.size > max) return null;
    return await fh.readFile("utf8");
  } finally {
    await fh.close();
  }
}
