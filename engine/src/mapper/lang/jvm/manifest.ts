/**
 * JVM manifests -> "group:artifact" names (local only) -> the existing dependency TAGS, and the app-level facts.
 * Reads pom.xml (dependencies and parent), build.gradle / build.gradle.kts (string coordinates, `group = / name =` maps,
 * plugin ids) and gradle/libs.versions.toml (version catalogs). No XML or TOML library: small readers that only look
 * for coordinates. Every output is an enum member or a tag from a fixed list; nothing read is copied out.
 */
import type { RepoFile } from "../../files.ts";
import type { AppFacts, AuthProvider, DataStore, DeployHint } from "../../summary-v1.ts";

const POM = /(^|\/)pom\.xml$/;
const GRADLE = /(^|\/)(build|settings)\.gradle(\.kts)?$|(^|\/)gradle\/[^/]+\.versions\.toml$/;
const COORD = /^[A-Za-z0-9][\w.-]{0,200}:[A-Za-z0-9][\w.-]{0,200}$/;

/** Drop every `open ... close` block (each becomes one space) in one linear pass: indexOf from the current position
 *  only, never a lazy regex (a file of unterminated openers made `<!--[\s\S]*?-->` quadratic). An unterminated
 *  block runs to the end of the file (the rest is comment). */
export function stripBlocks(text: string, open: string, close: string): string {
  const out: string[] = [];
  let i = 0;
  for (;;) {
    const a = text.indexOf(open, i);
    if (a < 0) { out.push(text.slice(i)); break; }
    out.push(text.slice(i, a), " ");
    const b = text.indexOf(close, a + open.length);
    if (b < 0) break;
    i = b + close.length;
  }
  return out.join("");
}

const tag = (s: string) => /<(\w+)>\s*([^<\s]{1,200})\s*<\/\1>/g;

const POM_OPEN = /<(dependency|parent|plugin)>/g;
const POM_BODY_MAX = 4000;

/** Every `<dependency|parent|plugin>body</same>` block with a body of at most 4,000 characters, as [name, body], in
 *  one linear pass (0.2.8 item 12). Same result as `/<(dependency|parent|plugin)>([\s\S]{0,4000}?)<\/\1>/g`, which
 *  tried up to 4,000 characters at every opener (a 512 KB `<dependency>` flood took 200 ms locally, up to 1 s on CI).
 *  Each name's next close is found with indexOf and kept until the scan passes it ("none left" is kept too), so the
 *  text is searched about once per name. */
export function pomBlocks(xml: string): [string, string][] {
  const out: [string, string][] = [];
  const next = new Map<string, number>();
  const re = new RegExp(POM_OPEN.source, "g");
  for (let m = re.exec(xml); m; m = re.exec(xml)) {
    const name = m[1], s = m.index + m[0].length, close = `</${name}>`;
    let c = next.get(name);
    if (c === undefined || (c >= 0 && c < s)) { c = xml.indexOf(close, s); next.set(name, c); }
    if (c >= 0 && c - s <= POM_BODY_MAX) { out.push([name, xml.slice(s, c)]); re.lastIndex = c + close.length; }
    else re.lastIndex = m.index + 1;
  }
  return out;
}

export function readJvmManifests(files: RepoFile[]): Set<string> {
  const out = new Set<string>();
  for (const f of files) {
    if (POM.test(f.path)) {
      const xml = stripBlocks(f.text, "<!--", "-->");
      for (const [kind, body] of pomBlocks(xml)) {
        let g = "", a = "";
        for (const t of body.matchAll(tag(""))) { if (t[1] === "groupId") g = t[2]; else if (t[1] === "artifactId") a = t[2]; }
        if (a && !g && kind === "plugin") g = "org.apache.maven.plugins";
        const c = `${g}:${a}`;
        if (COORD.test(c)) out.add(c.toLowerCase());
      }
      continue;
    }
    if (GRADLE.test(f.path)) {
      // block comments first (linear), then line comments: the `//` regex is linear (one try per position, a match
      // runs to the end of its line and never backtracks)
      const text = stripBlocks(f.text, "/*", "*/").replace(/(^|[^:"'])\/\/[^\n]*/g, "$1");
      for (const m of text.matchAll(/["']([A-Za-z0-9][\w.-]{0,200}:[A-Za-z0-9][\w.-]{0,200})(?::[^"'\s]{0,100})?["']/g)) out.add(m[1].toLowerCase());
      for (const m of text.matchAll(/\bgroup\s*[:=]\s*["']([\w.-]{1,200})["']\s*,\s*name\s*[:=]\s*["']([\w.-]{1,200})["']/g)) out.add(`${m[1]}:${m[2]}`.toLowerCase());
      for (const m of text.matchAll(/\bid\s*(?:\(\s*|=\s*)["']([\w.-]{1,200})["']/g)) out.add(`plugin:${m[1]}`.toLowerCase());
    }
  }
  return out;
}

/**
 * Artifact -> a dependency TAG. Every value is a member of the brain's wire list (brain/schema-v1.ts DEPS, filtered again
 * by payload.ts) or of the mapper's local list (summary-v1.ts DEPS, filtered in map.ts); a test checks it. Anything not
 * here is never sent.
 */
export const JVM_DEP_TAGS: readonly (readonly [RegExp, string])[] = [
  [/^com\.stripe:stripe-java$/, "stripe"],
  [/^com\.openai:openai-java(-[\w-]+)?$/, "openai"], [/^com\.theokanning\.openai-gpt3-java:/, "openai"],
  [/^org\.springframework\.ai:spring-ai-(starter-model-)?openai/, "openai"], [/^dev\.langchain4j:langchain4j-open-ai/, "openai"],
  [/^com\.anthropic:anthropic-java(-[\w-]+)?$/, "anthropic"], [/^org\.springframework\.ai:spring-ai-(starter-model-)?anthropic/, "anthropic"],
  [/^dev\.langchain4j:langchain4j-anthropic/, "anthropic"],
  [/^com\.google\.genai:google-genai$/, "google-ai"], [/^com\.google\.cloud:google-cloud-vertexai$/, "google-ai"],
  [/^dev\.langchain4j:langchain4j(-core)?$/, "langchain"],
  [/^io\.github\.jan-tennert\.supabase:/, "supabase"],
  [/^com\.twilio\.sdk:twilio$/, "twilio"], [/^com\.resend:resend-java$/, "resend"],
  [/^io\.jsonwebtoken:jjwt(-api|-impl|-jackson)?$/, "jsonwebtoken"], [/^com\.auth0:java-jwt$/, "jsonwebtoken"],
  [/^org\.mindrot:jbcrypt$/, "bcrypt"], [/^at\.favre\.lib:bcrypt$/, "bcrypt"],
  [/^org\.postgresql:postgresql$/, "pg"],
];

export function jvmDepTags(names: Set<string>): string[] {
  const got = new Set<string>();
  for (const n of names) for (const [re, t] of JVM_DEP_TAGS) if (re.test(n)) got.add(t);
  return [...got].sort();
}

export interface JvmLayout { spring: boolean; ktor: boolean; springSecurity: boolean; ktorAuth: boolean }

const has = (names: Set<string>, re: RegExp) => [...names].some((n) => re.test(n));

/** A server framework counts when a manifest names it OR a source file imports it. Client-only code (Retrofit,
 *  Android, Feign, the Ktor client) never counts. */
export function jvmLayout(names: Set<string>, imports: string[]): JvmLayout {
  const imp = (re: RegExp) => imports.some((s) => re.test(s));
  return {
    spring: has(names, /^org\.springframework\.boot:spring-boot-starter-(web|webflux)$|^org\.springframework:spring-(webmvc|webflux)$/)
      || imp(/^org\.springframework\.web\.bind\.annotation\b|^org\.springframework\.stereotype\.Controller$|^org\.springframework\.web\.(reactive|servlet)\.function\b/),
    ktor: has(names, /^io\.ktor:ktor-server-/) || imp(/^io\.ktor\.server\.(routing|application|engine)\b/),
    springSecurity: has(names, /^org\.springframework\.boot:spring-boot-starter-(security|oauth2-resource-server|oauth2-client)$|^org\.springframework\.security:/)
      || imp(/^org\.springframework\.security\b/),
    ktorAuth: has(names, /^io\.ktor:ktor-server-auth/) || imp(/^io\.ktor\.server\.auth\b/),
  };
}

export const JVM_RATE_PKGS = /^(com\.bucket4j:|com\.github\.vladimir-bukhtoyarov:bucket4j|com\.giffing\.bucket4j|io\.github\.resilience4j:resilience4j-(ratelimiter|spring-boot\d?)$|io\.ktor:ktor-server-rate-limit)/;

export function jvmAppFacts(files: RepoFile[], names: Set<string>, lay: JvmLayout): AppFacts {
  let authProvider: AuthProvider = "unknown";
  if (has(names, /^io\.github\.jan-tennert\.supabase:/)) authProvider = "supabase";
  else if (lay.springSecurity || lay.ktorAuth || has(names, /^io\.jsonwebtoken:|^com\.auth0:java-jwt$|^com\.nimbusds:/)) authProvider = "custom";

  let dataStore: DataStore = "unknown";
  if (has(names, /^io\.github\.jan-tennert\.supabase:postgrest/)) dataStore = "supabase";
  else if (has(names, /^org\.postgresql:|^io\.r2dbc:r2dbc-postgresql$|^com\.impossibl\.pgjdbc/)) dataStore = "postgres";
  else if (has(names, /^org\.springframework\.boot:spring-boot-starter-data-mongodb|^org\.mongodb:|^org\.litote\.kmongo:/)) dataStore = "mongo";
  else if (has(names, /^org\.xerial:sqlite-jdbc$/)) dataStore = "sqlite";

  let deployHint: DeployHint = "unknown";
  const paths = files.map((f) => f.path);
  if (paths.some((p) => /(^|\/)wrangler\.(toml|json|jsonc)$/.test(p))) deployHint = "cloudflare";
  else if (paths.some((p) => /(^|\/)vercel\.json$/.test(p))) deployHint = "vercel";
  else if (paths.some((p) => /(^|\/)Dockerfile$/.test(p))) deployHint = "docker";

  return { framework: "unknown", frameworkMajor: 0, auth: authProvider === "unknown" ? "unknown" : "session", authProvider, dataStore, deployHint };
}
