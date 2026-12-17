/**
 * Python manifests -> package names (local only) -> the existing dependency TAGS, and the app-level facts.
 * Reads pyproject.toml (PEP 621 `dependencies`, optional-dependencies, Poetry tables), requirements*.txt (and
 * requirements/*.txt), Pipfile and setup.cfg `install_requires`. No TOML library: a small line reader that only
 * looks for package names. Every output is an enum member or a tag from a fixed list; nothing read is copied out.
 */
import type { RepoFile } from "../../files.ts";
import type { AppFacts, AuthProvider, DataStore, DeployHint } from "../../summary-v1.ts";

/** PEP 503 normalised name: lower case, runs of - _ . become "-". */
export function normName(s: string): string {
  return s.trim().toLowerCase().replace(/[-_.]+/g, "-");
}

const REQ_FILE = /(^|\/)(requirements[^/]*\.txt|requirements\/[^/]+\.txt)$/;
const NAME_AT_START = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/;

function addReqLine(out: Set<string>, raw: string): void {
  const l = raw.replace(/\s+#.*$/, "").trim();
  if (!l || l.startsWith("#") || l.startsWith("-")) return; // options (-r, -e, --index-url) are never followed
  if (/^(git\+|https?:|file:|\.|\/)/.test(l)) return;
  const m = NAME_AT_START.exec(l);
  if (m) out.add(normName(m[1]));
}

/** Names in a TOML/INI array or list value: each quoted string's leading name. */
function addQuoted(out: Set<string>, text: string): void {
  for (const m of text.matchAll(/["']([^"'\n]{1,200})["']/g)) addReqLine(out, m[1]);
}

export function readPyManifests(files: RepoFile[]): Set<string> {
  const out = new Set<string>();
  for (const f of files) {
    if (REQ_FILE.test(f.path)) { for (const l of f.text.split("\n").slice(0, 5000)) addReqLine(out, l); continue; }
    if (/(^|\/)pyproject\.toml$/.test(f.path)) {
      let table = "";
      let inArray = false;
      for (const l of f.text.split("\n").slice(0, 5000)) {
        const t = /^\s*\[([^\]]+)\]\s*$/.exec(l);
        if (t) { table = t[1].trim(); inArray = false; continue; }
        if (inArray) { addQuoted(out, l); if (/\]/.test(l)) inArray = false; continue; }
        if ((table === "project" && /^\s*dependencies\s*=/.test(l)) || table === "project.optional-dependencies"
          || (table === "tool.pdm.dev-dependencies") || table.startsWith("dependency-groups")) {
          const after = l.slice(l.indexOf("=") + 1);
          addQuoted(out, after);
          if (/\[/.test(after) && !/\]/.test(after)) inArray = true;
          continue;
        }
        if (/^tool\.poetry(\.group\.[^.]+)?\.(dev-)?dependencies$/.test(table)) {
          const k = /^\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=/.exec(l);
          if (k && k[1].toLowerCase() !== "python") out.add(normName(k[1]));
        }
      }
      continue;
    }
    if (/(^|\/)Pipfile$/.test(f.path)) {
      let table = "";
      for (const l of f.text.split("\n").slice(0, 5000)) {
        const t = /^\s*\[([^\]]+)\]\s*$/.exec(l);
        if (t) { table = t[1].trim(); continue; }
        if (table !== "packages" && table !== "dev-packages") continue;
        const k = /^\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=/.exec(l);
        if (k) out.add(normName(k[1]));
      }
      continue;
    }
    if (/(^|\/)setup\.cfg$/.test(f.path)) {
      let inReq = false;
      for (const l of f.text.split("\n").slice(0, 5000)) {
        if (/^\s*install_requires\s*=/.test(l)) { inReq = true; addReqLine(out, l.slice(l.indexOf("=") + 1)); continue; }
        if (inReq && /^\s+\S/.test(l)) { addReqLine(out, l); continue; }
        inReq = false;
      }
    }
  }
  return out;
}

/**
 * Python package name -> a dependency TAG. Every value is a member of the brain's wire list (brain/schema-v1.ts DEPS,
 * filtered again by payload.ts) or of the mapper's local summary list (summary-v1.ts DEPS, filtered in map.ts); a test
 * checks it. Anything not here is never sent. (bcrypt and pg exist only in the local list: they never reach the wire.)
 */
export const PY_DEP_TAGS: Readonly<Record<string, string>> = {
  "stripe": "stripe",
  "paddle-python-sdk": "paddle", "paddle-billing": "paddle", "paddle-billing-client": "paddle",
  "lemonsqueezy": "lemonsqueezy", "lemonsqueezy-py": "lemonsqueezy",
  "openai": "openai", "anthropic": "anthropic",
  "google-generativeai": "google-ai", "google-genai": "google-ai",
  "groq": "groq", "mistralai": "mistral",
  "langchain": "langchain", "langchain-core": "langchain", "langchain-openai": "langchain", "langchain-anthropic": "langchain",
  "supabase": "supabase",
  "upstash-ratelimit": "upstash-ratelimit",
  "resend": "resend", "twilio": "twilio",
  "pyjwt": "jsonwebtoken",
  "bcrypt": "bcrypt",
  "psycopg": "pg", "psycopg2": "pg", "psycopg2-binary": "pg", "psycopg-binary": "pg",
};

export function pyDepTags(names: Set<string>): string[] {
  const got = new Set<string>();
  for (const n of names) { const t = PY_DEP_TAGS[n]; if (t) got.add(t); }
  return [...got].sort();
}

export interface PyLayout { fastapi: boolean; flask: boolean; django: boolean }

/** A framework counts when the manifest names it OR any .py file imports it (many apps have no manifest in git). */
export function pyLayout(files: RepoFile[], names: Set<string>): PyLayout {
  const py = files.filter((f) => f.path.endsWith(".py"));
  const imports = (re: RegExp) => py.some((f) => re.test(f.text));
  return {
    fastapi: names.has("fastapi") || names.has("starlette") || imports(/^\s*(from|import)\s+(fastapi|starlette)\b/m),
    flask: names.has("flask") || imports(/^\s*(from|import)\s+flask\b/m),
    django: names.has("django") || imports(/^\s*(from|import)\s+django\b/m),
  };
}

const AUTH_PKGS = /^(django-allauth|djangorestframework-simplejwt|dj-rest-auth|django-rest-knox|django-oauth-toolkit|flask-login|flask-jwt-extended|flask-security(-too)?|flask-httpauth|fastapi-users|fastapi-jwt-auth|authlib|pyjwt|python-jose|itsdangerous)$/;

export function pyAppFacts(files: RepoFile[], names: Set<string>, lay: PyLayout): AppFacts {
  const settings = files.filter((f) => /(^|\/)settings(\/[^/]+)?\.py$|(^|\/)settings\.py$/.test(f.path)).map((f) => f.text).join("\n");
  let authProvider: AuthProvider = "unknown";
  if (names.has("supabase")) authProvider = "supabase";
  else if ([...names].some((n) => AUTH_PKGS.test(n)) || (lay.django && /["']django\.contrib\.auth["']/.test(settings))) authProvider = "custom";

  let dataStore: DataStore = "unknown";
  if (names.has("supabase")) dataStore = "supabase";
  else if (["psycopg", "psycopg2", "psycopg2-binary", "asyncpg", "pg8000"].some((n) => names.has(n)) || /django\.db\.backends\.postgresql/.test(settings)) dataStore = "postgres";
  else if (["pymongo", "motor", "mongoengine", "beanie", "djongo"].some((n) => names.has(n))) dataStore = "mongo";
  else if (names.has("aiosqlite") || /django\.db\.backends\.sqlite3/.test(settings)) dataStore = "sqlite";

  let deployHint: DeployHint = "unknown";
  const paths = files.map((f) => f.path);
  if (paths.some((p) => /(^|\/)wrangler\.(toml|json|jsonc)$/.test(p))) deployHint = "cloudflare";
  else if (paths.some((p) => /(^|\/)vercel\.json$/.test(p))) deployHint = "vercel";
  else if (paths.some((p) => /(^|\/)Dockerfile$/.test(p))) deployHint = "docker";

  return { framework: "unknown", frameworkMajor: 0, auth: authProvider === "unknown" ? "unknown" : "session", authProvider, dataStore, deployHint };
}

/** Rate-limit packages: their presence means a route's "no limit" cannot be said for sure. */
export const PY_RATE_PKGS = /^(slowapi|flask-limiter|django-ratelimit|fastapi-limiter|django-axes|limits|upstash-ratelimit|django-defender)$/;
