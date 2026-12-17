/** Local-only shapes shared by the route finders. None of these ever enters the summary. */
import type { Method } from "./summary-v1.ts";
import type { HandlerFacts } from "./facts.ts";

export const COVERAGE_REASONS = [
  "dynamic_path",        // the path is not a plain literal (variable, template with ${}, array)
  "dynamic_method",      // the method is not a plain literal (Fastify route({ method: [...] }), app.on(var, ...))
  "unsupported_method",  // HEAD, OPTIONS, all(): no slot in schema v1
  "any_method",          // a Pages API handler with no method check (answers every method)
  "unparsed_export",     // a route file whose handlers are re-exported or not recognised
  "no_handler",          // a route file with no handler export at all
  "server_action",       // a Next.js "use server" action: a real POST endpoint, no slot in schema v1
  "mount_unresolved",    // a router whose mount prefix could not be followed
  "framework_owned",     // routes the framework serves itself (the Django admin site): not the app's own handlers
  "over_route_cap",      // past the 500-route cap (lowest-ranked routes dropped)
  "over_size_cap",       // past the 128 KB body cap
  "file_too_large",      // a source file over the size cap: not read
  "file_cap",            // past the file-count cap: not read
  "symlink",             // a symlinked source file: never followed
  "unreadable",          // could not be read
] as const;
export type CoverageReason = (typeof COVERAGE_REASONS)[number];

export interface FoundRoute {
  file: string;
  line: number;
  method: Method;
  /** raw path segments (local only). */
  segments: string[];
  code: string;
  masked: string;
  wrappers: string;
  imports: string[];
  bodyKnown: boolean;
  /** set by a language pack that works out its own facts (Python); the JS extractor is used when absent. */
  facts?: HandlerFacts;
  /** the language pack that found it; absent = JavaScript / TypeScript. */
  lang?: "python";
}

export interface CoverageEntry {
  file: string;
  line: number;
  reason: CoverageReason;
  method?: string;
}

export interface Discovery {
  found: FoundRoute[];
  uncovered: CoverageEntry[];
}

export interface HandleEntry {
  file: string;
  line: number;
  method: Method;
  /** the raw route path (local only). */
  path: string;
}
