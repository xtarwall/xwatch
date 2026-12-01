/**
 * The real mapper behind lane L1's `AppMapper` seam (engine/src/brain/payload.ts): it reads the repo
 * on the machine and returns RawAppFacts; L1's `buildSummary` reduces them to schema v1, assigns the
 * random handles, applies the caps and re-validates fail-closed. Routes the mapper could not
 * understand are kept in `coverage` (local), so the report can list them as Not assessed.
 */
import type { AppMapper, RawAppFacts, RawRoute } from "../brain/payload.ts";
import { mapRepo } from "./map.ts";
import type { MapResult } from "./map.ts";
import type { Tri } from "./summary-v1.ts";

const bool = (t: Tri): boolean | null => (t === "yes" ? true : t === "no" ? false : null);

export function toRawAppFacts(r: MapResult): RawAppFacts {
  const routes: RawRoute[] = r.allRoutes.map((x) => ({
    method: x.method,
    path: x.path,
    file: x.file,
    line: x.line,
    guard: x.facts.guard,
    ownerCheck: bool(x.facts.ownerCheck),
    touches: x.facts.touches,
    validatesInput: bool(x.facts.validatesInput),
    rateLimited: bool(x.facts.rateLimited),
    idempotency: bool(x.facts.idempotency),
    clientOnlyCheck: bool(x.facts.clientOnlyCheck),
  }));
  const a = r.summary.app;
  return {
    framework: a.framework,
    frameworkMajor: a.frameworkMajor,
    auth: a.auth,
    authProvider: a.authProvider,
    dataStore: a.dataStore,
    deployHint: a.deployHint,
    routes,
    deps: r.rawDeps,
  };
}

/** Plug-in for `xwatch check` (L5 wires it in place of `stubMapper`). `last` holds the last MapResult (its `coverage` is the not-understood list). */
export function createAppMapper(allowedRoots: string[] = []): AppMapper & { last: MapResult | null } {
  const m = {
    last: null as MapResult | null,
    async map(repoTop: string): Promise<RawAppFacts> {
      const r = await mapRepo(repoTop, allowedRoots);
      m.last = r;
      return toRawAppFacts(r);
    },
  };
  return m;
}
