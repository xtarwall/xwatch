/**
 * XWatch app mapper (lane L2): reads a local repo and produces the coded app summary of
 * schema v1 (section 4.2) plus a LOCAL handle map and a LOCAL coverage list.
 *
 *   • summary  — enums, small integers and opaque handles only (what may leave the machine);
 *   • handles  — r17 -> { file, line, method, path }: kept in memory on the machine, never sent;
 *   • coverage — every route candidate the mapper could not summarise, with a reason.
 *
 * Invariant (checked here and in the tests): every route candidate is either summarised or
 * in coverage. Deterministic, no AI calls, no network.
 */
import { resolveRepo } from "../mcp/repo.ts";
import { readRepoFiles } from "./files.ts";
import type { RepoFile, SkippedFile } from "./files.ts";
import { prepare } from "./source.ts";
import type { Source } from "./source.ts";
import { readPackages, layout, detectApp, detectDeps } from "./detect.ts";
import { findNextApp, findNextPages, findServerActions } from "./next.ts";
import { findNode } from "./node.ts";
import { buildsSqlFromInput, handlerFacts, shapeOf, RATE_ANYWHERE, SESSION_GUARD } from "./facts.ts";
import { mapPython } from "./lang/python/index.ts";
import { CODE_EXT } from "./files.ts";
import type { RepoSignals } from "./facts.ts";
import type { CoverageEntry, FoundRoute, HandleEntry } from "./types.ts";
import type { AppSummary, RouteFacts } from "./summary-v1.ts";
import { DEPS, LIMITS, METHODS } from "./summary-v1.ts";
import type { Dep } from "./summary-v1.ts";

export interface MapResult {
  summary: AppSummary;
  /** LOCAL ONLY: handle -> where the route lives. Never serialise into a payload. */
  handles: Map<string, HandleEntry>;
  /** LOCAL ONLY: candidates not summarised, with the reason. */
  coverage: CoverageEntry[];
  stats: { candidates: number; summarised: number; notUnderstood: number; filesRead: number; filesSkipped: number };
  /** LOCAL ONLY: every route found, with its facts, before any cap (input for the brain payload builder). */
  allRoutes: { method: string; path: string; file: string; line: number; facts: RouteFacts }[];
  /** LOCAL ONLY: npm package names from package.json files, plus the dependency TAGS a language pack worked out
   *  (Python); the payload builder reduces both to tags. */
  rawDeps: string[];
  /** LOCAL ONLY: routes a local code check flagged (they read code, so they never enter the summary or the payload). */
  localChecks: { kind: "sql_concat"; method: string; path: string; file: string; line: number }[];
}

export class MapperInvariantError extends Error {}

function skippedToCoverage(s: SkippedFile): CoverageEntry {
  return { file: s.path, line: 0, reason: s.reason };
}

/** Python sources and manifests: read by the Python pack only. */
const PY_ONLY = /\.py$|(^|\/)(pyproject\.toml|requirements[^/]*\.txt|Pipfile|setup\.cfg)$|(^|\/)requirements\/[^/]+\.txt$/;

/** Pure core: map already-read files (tests call this directly with fixture files). */
export function mapFiles(allFiles: RepoFile[], skipped: SkippedFile[] = []): MapResult {
  // the JS finders see only JS / TS and their manifests; a language pack reads its own files (a Next.js or Express app
  // next to a Python backend keeps exactly the facts it had alone)
  const files = allFiles.filter((f) => !PY_ONLY.test(f.path));
  const cacheMap = new Map<string, Source>();
  const cache = (f: RepoFile) => {
    let s = cacheMap.get(f.path);
    if (!s) { s = prepare(f.text); cacheMap.set(f.path, s); }
    return s;
  };
  const pkg = readPackages(files);
  const lay = layout(files, pkg);
  const jsApp = detectApp(files, pkg, lay);
  const py = mapPython(allFiles);
  // a JS framework wins the app facts; a Python-only app takes the Python pack's (framework "unknown" on schema v1)
  const app = jsApp.framework === "unknown" && py.app ? {
    ...py.app,
    authProvider: py.app.authProvider !== "unknown" ? py.app.authProvider : jsApp.authProvider,
    auth: py.app.authProvider !== "unknown" ? py.app.auth : jsApp.auth,
    dataStore: py.app.dataStore !== "unknown" ? py.app.dataStore : jsApp.dataStore,
    deployHint: py.app.deployHint !== "unknown" ? py.app.deployHint : jsApp.deployHint,
  } : jsApp;
  const deps = [...new Set([...detectDeps(pkg), ...(DEPS as readonly string[]).filter((d) => py.depTags.includes(d)) as Dep[]])]
    .sort((a, b) => DEPS.indexOf(a) - DEPS.indexOf(b)).slice(0, LIMITS.maxDeps);

  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = skipped.filter((s) => CODE_EXT.test(s.path)).map(skippedToCoverage);
  let nodeSignals = { globalGuard: false, globalRateLimit: false };
  let nextGuard = false;
  if (lay.nextApp || lay.nextPages) {
    if (lay.nextApp) {
      const d = findNextApp(files, cache);
      found.push(...d.found); uncovered.push(...d.uncovered);
      uncovered.push(...findServerActions(files, cache));
    }
    if (lay.nextPages) {
      const d = findNextPages(files, cache);
      found.push(...d.found); uncovered.push(...d.uncovered);
    }
    // a middleware/proxy file with any auth call may guard routes by a matcher we do not evaluate
    for (const f of files) {
      if (!/^(src\/)?(middleware|proxy)\.(ts|js|mjs)$/.test(f.path)) continue;
      const src = cache(f);
      if (SESSION_GUARD.test(src.code) || /\b[\w$]*(auth|Auth|session|Session|clerk|Clerk|protect|Protect)[\w$]*\s*\(/.test(src.masked)) nextGuard = true;
      if (RATE_ANYWHERE.test(src.code)) nodeSignals = { ...nodeSignals, globalRateLimit: true };
    }
  }
  if (lay.express || lay.hono || lay.fastify) {
    const d = findNode(files, cache);
    found.push(...d.found); uncovered.push(...d.uncovered);
    nodeSignals = { globalGuard: d.signals.globalGuard, globalRateLimit: nodeSignals.globalRateLimit || d.signals.globalRateLimit };
  }

  found.push(...py.found); uncovered.push(...py.uncovered);

  const rateDep = [...pkg.deps.keys()].some((k) => /^(@upstash\/ratelimit|express-rate-limit|@fastify\/rate-limit|hono-rate-limiter|rate-limiter-flexible|express-slow-down|limiter)$/.test(k));
  const sig: RepoSignals = {
    globalGuard: nextGuard || nodeSignals.globalGuard,
    globalRateLimit: nodeSignals.globalRateLimit,
    rateLimitAnywhere: rateDep || files.some((f) => RATE_ANYWHERE.test(f.text)),
    supabaseData: app.dataStore === "supabase",
  };

  // facts, then a stable order: (file, line, method)
  const rows = found.map((r) => {
    const shape = shapeOf(r.segments);
    const facts = r.facts ?? handlerFacts({ method: r.method, shape, code: r.code, masked: r.masked, wrappers: r.wrappers, imports: r.imports, bodyKnown: r.bodyKnown, segments: r.segments }, sig);
    return { r, shape: shape.slice(0, LIMITS.maxTagsPerRoute), facts };
  });
  rows.sort((a, b) => (a.r.file < b.r.file ? -1 : a.r.file > b.r.file ? 1 : 0) || a.r.line - b.r.line
    || METHODS.indexOf(a.r.method) - METHODS.indexOf(b.r.method) || a.r.segments.join("/").localeCompare(b.r.segments.join("/")));

  // over the route cap: keep the routes with the most touchpoints (stable), drop the rest to coverage
  let kept = rows;
  if (rows.length > LIMITS.maxRoutes) {
    const ranked = rows.map((x, i) => ({ x, i })).sort((a, b) => b.x.facts.touches.length - a.x.facts.touches.length || a.i - b.i);
    const keep = new Set(ranked.slice(0, LIMITS.maxRoutes).map((y) => y.i));
    kept = rows.filter((_, i) => keep.has(i));
    rows.forEach((x, i) => { if (!keep.has(i)) uncovered.push({ file: x.r.file, line: x.r.line, reason: "over_route_cap", method: x.r.method }); });
  }

  const build = (list: typeof rows) => {
    const handles = new Map<string, HandleEntry>();
    const routes: RouteFacts[] = list.map((x, i) => {
      const h = `r${i + 1}`;
      handles.set(h, { file: x.r.file, line: x.r.line, method: x.r.method, path: "/" + x.r.segments.join("/") });
      return { h, method: x.r.method, shape: x.shape, ...x.facts };
    });
    return { handles, summary: { app, routes, deps } as AppSummary };
  };
  let out = build(kept);
  // 128 KB body cap (brain contract): drop the lowest-ranked routes until it fits
  while (Buffer.byteLength(JSON.stringify(out.summary)) > LIMITS.maxBodyBytes - 1024 && kept.length > 0) {
    let worst = 0;
    for (let i = 1; i < kept.length; i++) if (kept[i].facts.touches.length <= kept[worst].facts.touches.length) worst = i;
    const [gone] = kept.splice(worst, 1);
    uncovered.push({ file: gone.r.file, line: gone.r.line, reason: "over_size_cap", method: gone.r.method });
    out = build(kept);
  }

  uncovered.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) || a.line - b.line || a.reason.localeCompare(b.reason));
  const candidates = found.length + uncovered.filter((u) => u.reason !== "over_route_cap" && u.reason !== "over_size_cap").length;
  if (out.summary.routes.length + uncovered.length !== candidates) {
    throw new MapperInvariantError("route accounting mismatch: a route was neither summarised nor listed");
  }
  return {
    summary: out.summary,
    handles: out.handles,
    coverage: uncovered,
    stats: { candidates, summarised: out.summary.routes.length, notUnderstood: uncovered.length, filesRead: allFiles.length, filesSkipped: skipped.length },
    allRoutes: rows.map((x) => ({ method: x.r.method, path: "/" + x.r.segments.join("/"), file: x.r.file, line: x.r.line, facts: { h: "", method: x.r.method, shape: x.shape, ...x.facts } })),
    rawDeps: [...new Set([...pkg.deps.keys(), ...py.depTags])].sort(),
    localChecks: rows.filter((x) => x.r.bodyKnown && !x.r.lang && buildsSqlFromInput(x.r.code, x.r.masked))
      .map((x) => ({ kind: "sql_concat" as const, method: x.r.method, path: "/" + x.r.segments.join("/"), file: x.r.file, line: x.r.line })),
  };
}

/** Map a local repo. Same confinement as the MCP front door (resolveRepo + hardened git). */
export async function mapRepo(repoPath: string, allowedRoots: string[] = []): Promise<MapResult> {
  const repo = await resolveRepo(repoPath, allowedRoots);
  const { files, skipped } = await readRepoFiles(repo);
  return mapFiles(files, skipped);
}
