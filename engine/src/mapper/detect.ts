/**
 * App-level detection: framework (+ major), auth provider, data store, deploy hint and the
 * dependency enum, all from package.json files and a few well-known config files.
 * Every output is an enum member; nothing read here is copied out.
 */
import type { RepoFile } from "./files.ts";
import type { AppFacts, AuthKind, AuthProvider, DataStore, Dep, DeployHint, Framework } from "./summary-v1.ts";
import { DEPS } from "./summary-v1.ts";

export interface PkgInfo {
  /** dependency name -> version range (local only). */
  deps: Map<string, string>;
}

export function readPackages(files: RepoFile[]): PkgInfo {
  const deps = new Map<string, string>();
  for (const f of files) {
    if (!/(^|\/)package\.json$/.test(f.path)) continue;
    let j: unknown;
    try { j = JSON.parse(f.text); } catch { continue; }
    if (!j || typeof j !== "object") continue;
    for (const key of ["dependencies", "devDependencies", "peerDependencies"]) {
      const block = (j as Record<string, unknown>)[key];
      if (!block || typeof block !== "object") continue;
      for (const [name, ver] of Object.entries(block as Record<string, unknown>)) {
        if (typeof ver === "string" && !deps.has(name)) deps.set(name, ver);
      }
    }
  }
  return { deps };
}

const has = (p: PkgInfo, name: string | RegExp) =>
  typeof name === "string" ? p.deps.has(name) : [...p.deps.keys()].some((k) => name.test(k));

function major(range: string | undefined): number {
  const m = /(\d{1,2})(?:\.|$|\s)/.exec(range ?? "");
  const n = m ? Number(m[1]) : 0;
  return Number.isInteger(n) && n >= 0 && n <= 99 ? n : 0;
}

export interface Layout {
  nextApp: boolean;
  nextPages: boolean;
  express: boolean;
  hono: boolean;
  fastify: boolean;
}

export function layout(files: RepoFile[], pkg: PkgInfo): Layout {
  const next = has(pkg, "next");
  return {
    nextApp: next && files.some((f) => /^(src\/)?app\/(.*\/)?(route|page|layout)\.(ts|tsx|js|jsx|mjs)$/.test(f.path)),
    nextPages: next && files.some((f) => /^(src\/)?pages\//.test(f.path)),
    express: has(pkg, "express"),
    hono: has(pkg, "hono"),
    fastify: has(pkg, "fastify"),
  };
}

export function detectApp(files: RepoFile[], pkg: PkgInfo, lay: Layout): AppFacts {
  let framework: Framework = "unknown";
  let fmVer: string | undefined;
  if (lay.nextApp) { framework = "next-app"; fmVer = pkg.deps.get("next"); }
  else if (lay.nextPages || has(pkg, "next")) { framework = "next-pages"; fmVer = pkg.deps.get("next"); }
  else if (lay.hono) { framework = "hono"; fmVer = pkg.deps.get("hono"); }
  else if (lay.fastify) { framework = "fastify"; fmVer = pkg.deps.get("fastify"); }
  else if (lay.express) { framework = "express"; fmVer = pkg.deps.get("express"); }

  let authProvider: AuthProvider = "unknown";
  if (has(pkg, /^@clerk\//)) authProvider = "clerk";
  else if (has(pkg, "next-auth") || has(pkg, /^@auth\//)) authProvider = "next-auth";
  else if (has(pkg, /^@supabase\/(ssr|auth-helpers)/) || has(pkg, "@supabase/supabase-js")) authProvider = "supabase";
  else if (has(pkg, /^(passport|express-session|iron-session|lucia|jsonwebtoken|jose|better-auth|@fastify\/(jwt|session|auth))$/)) authProvider = "custom";

  const auth: AuthKind = authProvider === "unknown" ? "unknown" : "session";

  let dataStore: DataStore = "unknown";
  if (has(pkg, "@supabase/supabase-js")) dataStore = "supabase";
  else if (has(pkg, /^(pg|postgres|@neondatabase\/serverless|@vercel\/postgres)$/)) dataStore = "postgres";
  else if (has(pkg, /^(mongoose|mongodb)$/)) dataStore = "mongo";
  else if (has(pkg, /^(better-sqlite3|sqlite3|@libsql\/client|sqlite)$/)) dataStore = "sqlite";

  let deployHint: DeployHint = "unknown";
  const paths = files.map((f) => f.path);
  if (paths.some((p) => /(^|\/)wrangler\.(toml|json|jsonc)$/.test(p)) || has(pkg, /^@opennextjs\/cloudflare$/)) deployHint = "cloudflare";
  else if (paths.some((p) => /(^|\/)vercel\.json$/.test(p))) deployHint = "vercel";
  else if (paths.some((p) => /(^|\/)Dockerfile$/.test(p))) deployHint = "docker";
  else if (framework === "express" || framework === "fastify") deployHint = "node";

  return { framework, frameworkMajor: major(fmVer), auth, authProvider, dataStore, deployHint };
}

const DEP_RULES: [Dep, RegExp][] = [
  ["stripe", /^(stripe|@stripe\/.+)$/],
  ["paddle", /^@paddle\/.+$/],
  ["openai", /^openai$/],
  ["anthropic", /^@anthropic-ai\/sdk$/],
  ["ai-sdk", /^(ai|@ai-sdk\/.+)$/],
  ["supabase", /^@supabase\/.+$/],
  ["clerk", /^@clerk\/.+$/],
  ["next-auth", /^(next-auth|@auth\/.+)$/],
  ["prisma", /^(prisma|@prisma\/client)$/],
  ["drizzle", /^drizzle-orm$/],
  ["zod", /^zod$/],
  ["upstash-ratelimit", /^@upstash\/ratelimit$/],
  ["express-rate-limit", /^express-rate-limit$/],
  ["multer", /^multer$/],
  ["jsonwebtoken", /^(jsonwebtoken|jose)$/],
  ["bcrypt", /^(bcrypt|bcryptjs|argon2)$/],
  ["passport", /^passport$/],
  ["mongoose", /^(mongoose|mongodb)$/],
  ["pg", /^(pg|postgres)$/],
];

export function detectDeps(pkg: PkgInfo): Dep[] {
  const out = new Set<Dep>();
  for (const name of pkg.deps.keys()) for (const [dep, re] of DEP_RULES) if (re.test(name)) out.add(dep);
  return DEPS.filter((d) => out.has(d));
}
