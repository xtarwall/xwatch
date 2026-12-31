/**
 * Cargo.toml -> crate names (local only) -> the existing dependency TAGS, and the app-level facts. A small line reader
 * (no TOML library): `[dependencies]`, `[workspace.dependencies]`, `[target.'cfg(..)'.dependencies]`, the
 * `[dependencies.<name>]` table form, inline tables and renames (`stripe = { package = "async-stripe" }`). Dev and build
 * dependencies are not the app. Every output is an enum member or a tag from a fixed list; nothing read is copied out.
 */
import type { RepoFile } from "../../files.ts";
import type { AppFacts, AuthProvider, DataStore, DeployHint } from "../../summary-v1.ts";

/** crate names compare with - and _ as the same character, lower case. */
export function normCrate(s: string): string {
  return s.trim().toLowerCase().replace(/_/g, "-");
}

/** crate name -> the text of its entry (features, version), local only: used for `postgres` / `sqlite` features. */
export type Crates = Map<string, string>;

const DEPS_TABLE = /^(?:workspace\.)?dependencies$|^target\..{1,200}\.dependencies$/;
const ONE_DEP_TABLE = /^(?:workspace\.|target\..{1,200}\.)?dependencies\.["']?([A-Za-z0-9_-]{1,64})["']?$/;
const KEY = /^\s*["']?([A-Za-z0-9_-]{1,64})["']?\s*=(.*)$/;
const RENAME = /\bpackage\s*=\s*["']([A-Za-z0-9_-]{1,64})["']/;

export function readCargo(files: RepoFile[]): Crates {
  const out: Crates = new Map();
  const add = (name: string, rest: string) => { const k = normCrate(name); out.set(k, (out.get(k) ?? "") + " " + rest.slice(0, 2000)); };
  for (const f of files) {
    if (!/(^|\/)Cargo\.toml$/.test(f.path)) continue;
    let mode: "none" | "deps" | "one" = "none";
    let one = "";
    // a CRLF checkout leaves "\r" at the end of every line, which `$` in KEY never matches
    for (const l of f.text.split(/\r?\n/).slice(0, 5000)) {
      const line = l.replace(/\s#.*$/, "");
      const t = /^\s*\[\[?\s*([^\]]{1,300}?)\s*\]\]?\s*$/.exec(line);
      if (t) {
        const name = t[1].replace(/\s+/g, "");
        const o = ONE_DEP_TABLE.exec(name);
        if (o) { mode = "one"; one = o[1]; add(one, ""); }
        else mode = DEPS_TABLE.test(name) ? "deps" : "none";
        continue;
      }
      if (mode === "deps") {
        const k = KEY.exec(line);
        if (!k) continue;
        const r = RENAME.exec(k[2]);
        add(r ? r[1] : k[1], k[2]);
      } else if (mode === "one") {
        const r = RENAME.exec(line);
        if (r) { const prev = out.get(normCrate(one)) ?? ""; out.delete(normCrate(one)); one = r[1]; add(one, prev); }
        else add(one, line);
      }
    }
  }
  return out;
}

/**
 * crate name -> a dependency TAG. Every value is a member of the brain's wire list (brain/schema-v1.ts DEPS) or of the
 * mapper's local summary list (summary-v1.ts DEPS); a test checks it. Anything not here is never sent. Rust crates never
 * map to JS-only tags (prisma, drizzle, mongoose, zod).
 */
export const RS_DEP_TAGS: Readonly<Record<string, string>> = {
  "async-stripe": "stripe", "stripe-rust": "stripe",
  "async-openai": "openai", "openai-api-rs": "openai",
  "anthropic": "anthropic", "anthropic-sdk": "anthropic",
  "jsonwebtoken": "jsonwebtoken",
  "bcrypt": "bcrypt",
  "tokio-postgres": "pg", "postgres": "pg", "deadpool-postgres": "pg", "bb8-postgres": "pg",
};
const PG_FEATURE_CRATES = ["sqlx", "diesel", "sea-orm", "sqlx-core"];

export function rsDepTags(crates: Crates): string[] {
  const got = new Set<string>();
  for (const n of crates.keys()) { const t = RS_DEP_TAGS[n]; if (t) got.add(t); }
  if (PG_FEATURE_CRATES.some((c) => /\bpostgres\b|"postgres"|runtime-tokio-postgres|sqlx-postgres/.test(crates.get(c) ?? ""))) got.add("pg");
  return [...got].sort();
}

export interface RsLayout { axum: boolean; actix: boolean }

/** a framework counts when Cargo.toml names it OR any .rs file uses it (a crate in a workspace whose manifest is elsewhere). */
export function rsLayout(files: RepoFile[], crates: Crates): RsLayout {
  const rs = files.filter((f) => f.path.endsWith(".rs"));
  const uses = (re: RegExp) => rs.some((f) => re.test(f.text));
  return {
    axum: crates.has("axum") || uses(/^\s*(pub\s+)?use\s+axum\b/m),
    actix: crates.has("actix-web") || uses(/^\s*(pub\s+)?use\s+actix_web\b/m),
  };
}

const AUTH_CRATES = /^(jsonwebtoken|axum-login|actix-identity|actix-web-httpauth|actix-web-grants|tower-sessions|axum-sessions|actix-session|oauth2|openidconnect|biscuit-auth|axum-jwt-auth|jwt-authorizer|axum-keycloak-auth)$/;
/** rate-limit crates: their presence means a route's "no limit" cannot be said for sure (the brain only knows JS ones). */
export const RS_RATE_CRATES = /^(tower-governor|governor|actix-governor|actix-limitation|actix-extensible-rate-limit|axum-governor)$/;

export function rsAppFacts(files: RepoFile[], crates: Crates): AppFacts {
  const names = [...crates.keys()];
  const authProvider: AuthProvider = names.some((n) => AUTH_CRATES.test(n)) ? "custom" : "unknown";
  let dataStore: DataStore = "unknown";
  const feat = (c: string, re: RegExp) => re.test(crates.get(c) ?? "");
  if (rsDepTags(crates).includes("pg")) dataStore = "postgres";
  else if (names.includes("mongodb")) dataStore = "mongo";
  else if (names.includes("rusqlite") || PG_FEATURE_CRATES.some((c) => feat(c, /\bsqlite\b/))) dataStore = "sqlite";
  let deployHint: DeployHint = "unknown";
  const paths = files.map((f) => f.path);
  if (paths.some((p) => /(^|\/)wrangler\.(toml|json|jsonc)$/.test(p))) deployHint = "cloudflare";
  else if (paths.some((p) => /(^|\/)vercel\.json$/.test(p))) deployHint = "vercel";
  else if (paths.some((p) => /(^|\/)Dockerfile$/.test(p))) deployHint = "docker";
  return { framework: "unknown", frameworkMajor: 0, auth: authProvider === "unknown" ? "unknown" : "session", authProvider, dataStore, deployHint };
}
