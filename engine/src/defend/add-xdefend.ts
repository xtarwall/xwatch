/**
 * "Add XDefend to this app": ONE code path behind the MCP tool `xtarwall_add_xdefend` and the CLI `xwatch defend`.
 *
 * XDefend (@xtarwall/xdefend, Apache-2.0) is the open-source in-app request guard that XShield builds on. This module
 * never edits the user's code and never touches the network: it maps the repo on this machine (the same mapper as the
 * app check), detects the framework and returns the steps the user's coding agent applies after the user asks:
 * the install command, the exact lines for that framework in OBSERVE mode and where they go (file paths from the
 * local map; nothing is sent anywhere), how to switch to block later, 2-3 decoy suggestions from the app map, and
 * what XDefend does not cover.
 *
 * Every snippet uses only names that XDefend 0.1.x exports (createLiveGuard, createDecoyGuard and the LiveGuard /
 * DecoyGuard members in its index.d.ts; a test checks this). The snippets call `decide()` rather than the
 * `express()` / `worker()` adapters on purpose: with no console plug-in, an observe-mode match is otherwise silent,
 * and observe mode is only useful when you can see what it would have blocked. Each snippet logs one line per match:
 * the rule id, the method and the path WITHOUT the query string (what XDefend's own events carry). Never the body.
 */
import { resolveRepo } from "../mcp/repo.ts";
import { readRepoFiles, type RepoFile } from "../mapper/files.ts";
import { mapFiles, type MapResult } from "../mapper/map.ts";

export const XDEFEND_PACKAGE = "@xtarwall/xdefend";
export const XDEFEND_INSTALL = "npm install @xtarwall/xdefend";
/** The one soft line the check report and the `xwatch` prompt carry. No upsell beyond it. */
export const XDEFEND_OFFER = "Add XDefend (free, open source) to guard this app in observe mode: ask me to add it.";

/** documented = an XDefend adapter shape its README shows (Node: Express/Connect/node:http; Cloudflare Workers);
 *  untested = XDefend's public decide() in a runtime its README does not list; none = no setup we can write. */
export type Support = "documented" | "untested" | "none";
export type Target = "express" | "fastify" | "hono-workers" | "hono-node" | "hono" | "next" | "workers" | "node-http" | "unknown";

export interface Decoy {
  kind: "route" | "canary" | "record";
  title: string;
  why: string;
  steps: string[];
  /** user values ({route}, {at}) substituted, escaped, at render time; never inlined raw */
  where?: Record<string, string>;
}

export interface XdefendPlan {
  target: Target;
  frameworkName: string;
  support: Support;
  supportNote: string;
  install: string;
  /** repo-relative file the guard goes in (local only), or null when we could not find one */
  file: string | null;
  /** true when the file does not exist yet and the agent creates it */
  createFile: boolean;
  /** text with {file}, {at}, {after} tokens: filled from `where` and escaped at render time (repo text is data) */
  placement: string;
  where: Record<string, string>;
  code: string;
  blockLater: string[];
  decoys: Decoy[];
  decoyCode: string;
  notCovered: string[];
}

// ---------- detection ----------

const SRC = /\.(ts|tsx|js|jsx|mjs|cjs|mts|cts)$/;
const TESTISH = /(^|\/)(test|tests|__tests__|spec|e2e|fixtures?|node_modules|dist|build)\//;
const ROOT_RE: Record<"express" | "hono" | "fastify", RegExp> = {
  express: /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{0,200})?=\s*express\s*\(\s*\)/,
  hono: /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{0,200})?=\s*new\s+(?:Open[Aa][Pp][Ii])?Hono\b/,
  fastify: /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{0,200})?=\s*(?:await\s+)?[Ff]astify\s*\(/,
};

interface Entry { file: string; line: number; name: string; text: string; cjs: boolean; ts: boolean }

const lineOf = (text: string, idx: number) => text.slice(0, idx).split("\n").length;

/** repo-relative paths (without extension, and their folder for an index file) that another source file imports */
function importedPaths(files: RepoFile[]): Set<string> {
  const out = new Set<string>();
  for (const f of files) {
    if (!SRC.test(f.path)) continue;
    const dir = f.path.includes("/") ? f.path.slice(0, f.path.lastIndexOf("/")) : "";
    for (const m of f.text.matchAll(/(?:from\s*|require\s*\(\s*|import\s*\(\s*)["'](\.{1,2}\/[^"'\n]{1,200})["']/g)) {
      const parts = (dir ? dir.split("/") : []);
      for (const seg of m[1]!.split("/")) { if (seg === "..") parts.pop(); else if (seg !== ".") parts.push(seg); }
      out.add(parts.join("/").replace(SRC, ""));
    }
  }
  return out;
}

function findEntry(files: RepoFile[], kind: "express" | "hono" | "fastify"): Entry | null {
  const hits: (Entry & { score: number })[] = [];
  const imported = importedPaths(files);
  for (const f of files) {
    if (!SRC.test(f.path) || TESTISH.test(f.path)) continue;
    const m = ROOT_RE[kind].exec(f.text);
    if (!m) continue;
    const name = m[1]!;
    const bare = f.path.replace(SRC, "");
    const child = imported.has(bare) || (/\/index$/.test(bare) && imported.has(bare.replace(/\/index$/, "")));
    const score = (child ? -4 : 0) + (new RegExp(`\\b${name.replace(/\$/g, "\\$")}\\s*\\.\\s*listen\\s*\\(`).test(f.text) ? 2 : 0) + (/\bexport\s+default\b/.test(f.text) ? 1 : 0);
    hits.push({ file: f.path, line: lineOf(f.text, m.index), name, text: f.text, score,
      cjs: /\brequire\s*\(/.test(f.text) && !/^\s*import\s/m.test(f.text), ts: /\.(ts|tsx|mts|cts)$/.test(f.path) });
  }
  hits.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file));
  return hits[0] ?? null;
}

/** Express: after the last body parser that comes before the first mount or route, else right after `express()`. */
function expressInsertLine(e: Entry): { line: number; after: string } {
  const lines = e.text.split("\n");
  const n = e.name.replace(/\$/g, "\\$");
  const routeOrMount = new RegExp(`\\b${n}\\s*\\.\\s*(?:use\\s*\\(\\s*["'\`/]|(?:get|post|put|patch|delete|all|route)\\s*\\()`);
  const parser = new RegExp(`\\b${n}\\s*\\.\\s*use\\s*\\(\\s*(?:express\\s*\\.\\s*(?:json|urlencoded|text|raw)|bodyParser|body_parser)`);
  let at = e.line, after = `const ${e.name} = express()`;
  for (let i = e.line; i < lines.length; i++) {
    const l = lines[i]!;
    if (routeOrMount.test(l)) break;
    if (parser.test(l)) { at = i + 1; after = l.trim().slice(0, 80); }
  }
  return { line: at, after };
}

function workerEntry(files: RepoFile[]): Entry | null {
  const wr = files.find((f) => /(^|\/)wrangler\.(toml|json|jsonc)$/.test(f.path));
  let main: string | undefined;
  if (wr) {
    const m = /(?:^|\n)\s*"?main"?\s*[=:]\s*"([^"\n]{1,200})"/.exec(wr.text);
    if (m) main = (wr.path.includes("/") ? wr.path.slice(0, wr.path.lastIndexOf("/") + 1) : "") + m[1]!.replace(/^\.\//, "");
  }
  const cand = files.filter((f) => SRC.test(f.path) && !TESTISH.test(f.path) && /\bexport\s+default\s*\{[\s\S]{0,400}?\bfetch\b/.test(f.text));
  const f = (main && cand.find((c) => c.path === main)) || cand.sort((a, b) => a.path.localeCompare(b.path))[0];
  if (!f) return wr && main ? { file: main, line: 1, name: "fetch", text: "", cjs: false, ts: /\.ts$/.test(main) } : null;
  return { file: f.path, line: lineOf(f.text, f.text.search(/\bexport\s+default\b/)), name: "fetch", text: f.text, cjs: false, ts: /\.(ts|mts)$/.test(f.path) };
}

function nodeHttpEntry(files: RepoFile[]): Entry | null {
  for (const f of [...files].sort((a, b) => a.path.localeCompare(b.path))) {
    if (!SRC.test(f.path) || TESTISH.test(f.path)) continue;
    if (!/["'](?:node:)?http["']/.test(f.text)) continue;
    const m = /\bcreateServer\s*\(/.exec(f.text);
    if (m) return { file: f.path, line: lineOf(f.text, m.index), name: "createServer", text: f.text, cjs: /\brequire\s*\(/.test(f.text) && !/^\s*import\s/m.test(f.text), ts: /\.(ts|mts|cts)$/.test(f.path) };
  }
  return null;
}

// ---------- decoys ----------

type Seg = { lit: string } | { wild: "one" | "rest" };
function segs(path: string): Seg[] {
  return path.split("/").filter(Boolean).map((s): Seg => {
    if (/^\[\[?\.\.\./.test(s) || s === "*" || /^:[\w$]+\*$/.test(s) || /^\*/.test(s)) return { wild: "rest" };
    if (/^\[.*\]$/.test(s) || s.startsWith(":") || s.startsWith("{")) return { wild: "one" };
    return { lit: s.toLowerCase() };
  });
}
/** true when a request to `decoy` could reach the app path `route` (exact, by wildcard, or under a catch-all). */
export function collides(decoy: string, route: string): boolean {
  const d = segs(decoy), r = segs(route);
  for (let i = 0; i < r.length; i++) {
    const rs = r[i]!;
    if ("wild" in rs && rs.wild === "rest") return true;
    const ds = d[i];
    if (!ds || !("lit" in ds)) return false;
    if ("lit" in rs && rs.lit !== ds.lit) return false;
  }
  return r.length === d.length;
}

/** Page paths a Next.js app serves (the mapper maps API handlers only; a decoy must not shadow a page either). */
function nextPagePaths(files: RepoFile[]): string[] {
  const out: string[] = [];
  for (const f of files) {
    let m = /^(?:src\/)?app\/((?:.*\/)?)page\.(?:tsx|ts|jsx|js|mdx)$/.exec(f.path);
    if (m) { out.push("/" + m[1]!.split("/").filter((s) => s && !s.startsWith("(") && !s.startsWith("@")).join("/")); continue; }
    m = /^(?:src\/)?pages\/(?!api\/)(.+)\.(?:tsx|ts|jsx|js|mdx)$/.exec(f.path);
    if (m && !/^_(app|document|error)$/.test(m[1]!)) out.push("/" + m[1]!.replace(/(^|\/)index$/, ""));
  }
  return out;
}

const DECOY_ROUTES = ["/admin-old", "/api/internal/export-users", "/api/v0/admin/backup", "/old-admin/login", "/internal/debug/config"];

export function pickDecoyRoutes(appPaths: string[], count: number, preferApi: boolean): string[] {
  const order = preferApi ? [DECOY_ROUTES[1]!, DECOY_ROUTES[0]!, ...DECOY_ROUTES.slice(2)] : DECOY_ROUTES;
  return order.filter((d) => !appPaths.some((p) => collides(d, p))).slice(0, count);
}

// ---------- snippets ----------

const LOG = (method: string, path: string) =>
  `if (d.rule || d.respond) console.warn(\`[xdefend] \${d.respond ? "answered " + d.respond.status : "observed"} \${d.rule ?? "decoy or blocked source"}: \${${method}} \${${path}}\`);`;

function importLine(cjs: boolean, names: string): string {
  return cjs ? `const { ${names} } = require("${XDEFEND_PACKAGE}");` : `import { ${names} } from "${XDEFEND_PACKAGE}";`;
}

function snippet(t: Target, e: Entry | null, nextFn: string): string {
  const cjs = e?.cjs ?? false;
  const guard = `// XDefend: every request is checked inside this process. Observe mode: nothing is blocked; matches are logged.\nconst xdefend = createLiveGuard({ mode: "observe" });`;
  const resp = `new Response(d.respond.text, { status: d.respond.status, headers: { "content-type": "text/plain", ...d.respond.headers } })`;
  const app = e?.name ?? "app";
  switch (t) {
    case "express":
      return [importLine(cjs, "createLiveGuard"), "", guard,
        `${app}.use((req, res, next) => {`,
        `  const info = { method: req.method, url: req.originalUrl || req.url, headers: req.headers, ip: req.ip ?? req.socket?.remoteAddress, body: req.body };`,
        `  xdefend.decide(info).then((d) => {`,
        `    ${LOG("req.method", "req.path")}`,
        `    if (!d.respond) return next();`,
        `    res.status(d.respond.status).set({ "content-type": "text/plain", ...d.respond.headers }).send(d.respond.text);`,
        `  }, () => next());`,
        `});`].join("\n");
    case "node-http":
      return [importLine(cjs, "createLiveGuard"), "", guard,
        `// wrap your request handler: createServer((req, res) => withXdefend(req, res, () => yourHandler(req, res)))`,
        `function withXdefend(req, res, next) {`,
        `  xdefend.decide({ method: req.method, url: req.url, headers: req.headers, ip: req.socket?.remoteAddress }).then((d) => {`,
        `    ${LOG("req.method", "(req.url || \"/\").split(\"?\")[0]")}`,
        `    if (!d.respond) return next();`,
        `    res.writeHead(d.respond.status, { "content-type": "text/plain", ...d.respond.headers });`,
        `    res.end(d.respond.text);`,
        `  }, () => next());`,
        `}`].join("\n");
    case "fastify":
      return [importLine(cjs, "createLiveGuard"), "", guard,
        `// onRequest runs for every request, unknown paths included, before the body is parsed.`,
        `${app}.addHook("onRequest", async (request, reply) => {`,
        `  const d = await xdefend.decide({ method: request.method, url: request.url, headers: request.headers, ip: request.ip });`,
        `  ${LOG("request.method", "request.url.split(\"?\")[0]")}`,
        `  if (d.respond) return reply.code(d.respond.status).headers({ "content-type": "text/plain", ...d.respond.headers }).send(d.respond.text);`,
        `});`].join("\n");
    case "hono-workers":
    case "hono-node":
    case "hono": {
      const ip = t === "hono-workers" ? `, ip: c.req.header("cf-connecting-ip")` : t === "hono-node" ? `, ip: getConnInfo(c).remote.address` : "";
      return [importLine(false, "createLiveGuard"), ...(t === "hono-node" ? [`import { getConnInfo } from "@hono/node-server/conninfo";`] : []), "", guard,
        `${app}.use("*", async (c, next) => {`,
        `  const d = await xdefend.decide({ method: c.req.method, url: c.req.url, headers: c.req.raw.headers${ip} });`,
        `  ${LOG("c.req.method", "c.req.path")}`,
        `  if (d.respond) return ${resp};`,
        `  await next();`,
        `});`].join("\n");
    }
    case "next":
      return [e?.ts === false ? `import { NextResponse } from "next/server";` : `import { NextResponse, type NextRequest } from "next/server";`, importLine(false, "createLiveGuard"), "", guard, "",
        `export async function ${nextFn}(request${e?.ts === false ? "" : ": NextRequest"}) {`,
        `  // x-real-ip is set by Vercel; on another host use its client-IP header (only block mode needs the IP)`,
        `  const d = await xdefend.decide({ method: request.method, url: request.url, headers: request.headers, ip: request.headers.get("x-real-ip") ?? undefined });`,
        `  ${LOG("request.method", "request.nextUrl.pathname")}`,
        `  if (d.respond) return new NextResponse(d.respond.text, { status: d.respond.status, headers: { "content-type": "text/plain", ...d.respond.headers } });`,
        `  return NextResponse.next();`,
        `}`,
        ``,
        `export const config = { matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"] };`].join("\n");
    case "workers":
      return [importLine(false, "createLiveGuard"), "", guard,
        `// wrap your handler: export default { fetch: (request, env, ctx) => withXdefend(request, env, ctx, yourFetch) }`,
        `async function withXdefend(request, env, ctx, handler) {`,
        `  const d = await xdefend.decide({ method: request.method, url: request.url, headers: request.headers, ip: request.headers.get("cf-connecting-ip") ?? undefined, asn: request.cf?.asn, country: request.cf?.country });`,
        `  ${LOG("request.method", "new URL(request.url).pathname")}`,
        `  if (d.respond) return ${resp};`,
        `  return handler(request, env, ctx);`,
        `}`].join("\n");
    default:
      return "";
  }
}

const NOT_COVERED = [
  "The rules are a best-effort layer: they recognise known shapes of attack (SQL injection, path traversal, cloud-metadata SSRF, script tags, unsigned JWTs, secret-file probes, scanner user agents, negative amounts); an attacker who studies them can find a new spelling.",
  "It does not replace your own fixes: an allowlist of outbound hosts for anything that fetches a URL, output encoding for HTML, a JWT library that refuses alg none, and the sign-in and owner checks XWatch reports.",
  "Blocks and rate-limit holds live in memory, per process: several instances or serverless isolates do not share them, and a restart clears them.",
  "Without the optional @xtarwall/xdefend-console plug-in (an XShield console) nothing leaves your app: no alerts, no shared blocklist, no incident history. Matches show only in your own logs.",
];

// ---------- plan ----------

const NAMES: Record<Target, [string, string]> = {
  express: ["Express", ""], fastify: ["Fastify", ""], "hono-workers": ["Hono", " on Cloudflare Workers"], "hono-node": ["Hono", " on Node"], hono: ["Hono", ""],
  next: ["Next.js", ""], workers: ["Cloudflare Workers", ""], "node-http": ["Node (node:http)", ""], unknown: ["framework not recognised", ""],
};

/** Pure: plan XDefend for already-read files and their map (tests call this with fixture files). */
export function planXdefend(files: RepoFile[], map: MapResult): XdefendPlan {
  const app = map.summary.app;
  const fw = app.framework;
  const paths = new Set(files.map((f) => f.path));
  const usesTs = paths.has("tsconfig.json") || files.some((f) => /\.(ts|tsx)$/.test(f.path) && !TESTISH.test(f.path));
  let target: Target = "unknown";
  let entry: Entry | null = null;
  if (fw === "next-app" || fw === "next-pages") target = "next";
  else if (fw === "hono") { entry = findEntry(files, "hono"); target = app.deployHint === "cloudflare" ? "hono-workers" : map.rawDeps.includes("@hono/node-server") ? "hono-node" : "hono"; }
  else if (fw === "fastify") { entry = findEntry(files, "fastify"); target = "fastify"; }
  else if (fw === "express") { entry = findEntry(files, "express"); target = "express"; }
  else if (app.deployHint === "cloudflare" && (entry = workerEntry(files))) target = "workers";
  else if ((entry = nodeHttpEntry(files))) target = "node-http";

  let file: string | null = entry?.file ?? null;
  let createFile = false;
  let placement = "";
  let nextFn = "middleware";
  const where: Record<string, string> = {};
  if (entry) { where.file = entry.file; where.at = `${entry.file}:${entry.line}`; }
  switch (target) {
    case "express": {
      if (entry) {
        const ins = expressInsertLine(entry);
        where.at = `${entry.file}:${ins.line}`; where.after = ins.after;
        placement = `In {file}: the import at the top; the rest right after {at} ({after}), before the first router or route, so every route is guarded and parsed bodies are checked.`;
      }
      break;
    }
    case "fastify": if (entry) placement = `In {file}: the import at the top; the rest right after \`${entry.name}\` is created ({at}), before any plugin or route is registered.`; break;
    case "hono-workers":
    case "hono-node":
    case "hono": if (entry) placement = `In {file}: the import at the top; the rest right after \`${entry.name}\` is created ({at}), before the first route or \`.route()\`.`; break;
    case "workers": if (entry) placement = `In {file} (your Worker's main file): the import at the top, the guard and \`withXdefend\` above \`export default\`, then call your existing fetch logic through \`withXdefend\`.`; break;
    case "node-http": if (entry) placement = `In {file}: the import at the top, the guard above \`createServer\` ({at}), and pass every request through \`withXdefend\` before your handler.`; break;
    case "next": {
      nextFn = app.frameworkMajor >= 16 ? "proxy" : "middleware";
      const existing = files.find((f) => /^(src\/)?(middleware|proxy)\.(ts|js|mjs)$/.test(f.path));
      if (existing) {
        file = existing.path;
        where.file = existing.path;
        placement = `{file} already exists: do not create a second one. Add the import and the guard at the top of the file, and the \`xdefend.decide(...)\` lines at the top of your existing function (return its answer when \`d.respond\` is set, else carry on with your own logic). Widen your \`matcher\` only if you want more paths checked.`;
      } else {
        const base = [...paths].some((p) => /^src\/(app|pages)\//.test(p)) ? "src/" : "";
        file = `${base}${nextFn}.${usesTs ? "ts" : "js"}`;
        createFile = true;
        where.file = file;
        placement = `Create {file} (Next.js ${app.frameworkMajor >= 16 ? "16+ calls this file proxy" : "runs this middleware before every matched request"}) with the code below.`;
      }
      entry = entry ?? { file: file!, line: 1, name: nextFn, text: "", cjs: false, ts: usesTs };
      entry.ts = existing ? existing.path.endsWith(".ts") : usesTs;
      break;
    }
    default: break;
  }

  const code = snippet(target, entry, nextFn);
  if (target !== "unknown" && !entry) { file = null; placement = "We could not find where the app object is created: put the import at the top of your server's entry file and the rest right after the app is created, before any route."; }

  let support: Support = "documented";
  let supportNote = "XDefend's README documents this runtime.";
  if (target === "hono") {
    supportNote = "We could not tell which runtime this Hono app runs on (no wrangler file, no @hono/node-server). XDefend documents Node 20+ and Cloudflare Workers; on either, this calls its public decide(). The snippet passes no client IP, so per-request matching works but the 429 limits and the blocklist (block mode) need you to add the IP your runtime gives you as `ip`.";
  } else if (target === "fastify" || target === "hono-node") {
    supportNote = "Node is a documented XDefend runtime; this uses the guard's public decide() from a hook, since XDefend ships adapters for Express/Connect/node:http and Workers only.";
  } else if (target === "hono-workers") {
    supportNote = "Cloudflare Workers is a documented XDefend runtime; this calls the guard's public decide() from a Hono middleware.";
  } else if (target === "next") {
    support = "untested";
    supportNote = "XDefend does not document Next.js: its README lists Node (Express, Connect, node:http) and Cloudflare Workers. The guard is plain JavaScript using only web-standard APIs, so its public decide() runs in Next.js middleware, but this setup is not tested by XDefend. In it: only paths your matcher covers are checked, no request body is checked, and blocks and limits live per instance or edge isolate, so they do not persist. For full coverage, run the app behind a custom Node server (Express) or a Cloudflare Worker and use that setup.";
  } else if (target === "unknown") {
    support = "none";
    supportNote = "We could not recognise this app's server framework. XDefend runs in Node 20+ (Express, Connect, node:http) and Cloudflare Workers: if your app serves requests through one of those, call `createLiveGuard().decide({ method, url, headers, ip })` at the top of the request path and answer `d.respond` when it is set (see the XDefend README). We did not write a snippet we cannot place.";
  }
  if ((target === "express" || target === "node-http" || target === "fastify") && entry?.cjs) {
    supportNote += " This file uses require(): XDefend is an ES module, so this needs Node 20.19+ or 22.12+ (or use `await import(\"@xtarwall/xdefend\")`).";
  }

  const blockLater = target === "unknown" ? [] : [
    "Run in observe mode first and read the `[xdefend]` lines in your logs for a few days of real traffic.",
    "If a rule matches your own legitimate traffic, leave it out: `createLiveGuard({ mode: \"observe\", disable: [\"<rule id>\"] })`" +
      (map.allRoutes.some((r) => r.facts.touches.includes("money") || r.facts.touches.includes("credits")) ? " (this app moves money: if any API takes signed adjustments, disable `money.negative-amount`)." : "."),
    "Then change `mode: \"observe\"` to `mode: \"block\"`: a match is answered 403 before your handler runs, a source that keeps matching gets 429, a decoy toucher gets 403 for 10 minutes. `allowBlock: false` keeps a guard in observe mode for good.",
    ...(target === "express" ? ["Behind a proxy or load balancer, set `app.set(\"trust proxy\", 1)` (your proxy count) first, so `req.ip` is the client and not your proxy."] : []),
    ...(target === "fastify" ? ["Behind a proxy, create Fastify with `{ trustProxy: 1 }` (your proxy count) first, so `request.ip` is the client."] : []),
  ];

  // decoys, from the app map (local)
  const appPaths = [...map.allRoutes.map((r) => r.path), ...nextPagePaths(files)];
  const preferApi = appPaths.some((p) => p === "/api" || p.startsWith("/api/"));
  const personal = map.allRoutes.find((r) => r.method === "GET" && r.facts.touches.includes("personal_data"));
  const routes = pickDecoyRoutes(appPaths, personal ? 1 : 2, preferApi);
  const unread = map.coverage.filter((c) => ["dynamic_path", "mount_unresolved", "file_too_large", "file_cap", "symlink", "unreadable"].includes(c.reason)).length;
  const unreadNote = unread ? [`XWatch could not read the path of ${unread} route${unread === 1 ? "" : "s"} or file${unread === 1 ? "" : "s"} (listed as Not assessed by \`xwatch check\`): confirm none of them serves this path before you add it.`] : [];
  const decoys: Decoy[] = [];
  for (const p of routes) {
    decoys.push({ kind: "route", title: `Decoy route ${p}`, why: "An admin-looking path no page of yours links to and no route of yours serves (checked against this app's map). Only someone probing for hidden endpoints will request it.",
      steps: [`Add \`{ decoyId: "decoy-${p.split("/").filter(Boolean).join("-")}", path: "${p}" }\` to \`routes\` below.`, "Link it from nowhere. A request to it is answered 404 (even in observe mode) and logged; in block mode the source is then blocked for 10 minutes.", ...unreadNote] });
  }
  decoys.push({ kind: "canary", title: "Canary key", why: "A fake credential placed where an intruder looks for keys. Your app never uses it, so anyone presenting it in an `Authorization` or `x-api-key` header has read something they should not have.",
    steps: [
      "Make a fresh random value on your own machine and print its sha256: `node -e \"const c=require('node:crypto');const v='ak_live_'+c.randomBytes(24).toString('hex');console.log(v);console.log(c.createHash('sha256').update(v).digest('hex'))\"`",
      "Put the VALUE (first line) where an intruder would look and your app never reads, for example a `LEGACY_ADMIN_API_KEY=` line in an old config or backup env file on the server. Never reuse a real key.",
      "Put only the sha256 (second line) in your code, as `canaries` below; the value itself never needs to be in your config. A request presenting it is answered 401.",
    ] });
  if (personal) {
    decoys.push({ kind: "record", title: "Honey record", why: "A fake customer row that no real user ever owns. Your route {route} ({at}) reads customer data, so a read of that row means someone is enumerating records.",
      where: { route: `${personal.method} ${personal.path}`, at: `${personal.file}:${personal.line}` },
      steps: [
        "Insert one fake row (a made-up customer) and note its id. Never return it to a real user.",
        "In that handler, after the row is loaded: `if (await decoys.recordRead(row.id)) console.warn(\"[xdefend] honey record read\", row.id);`",
        "Add `{ decoyId: \"honey-customer\", ref: \"<the fake row's id>\" }` to `records` below.",
      ] });
  }
  const decoyCode = target === "unknown" ? "" : [
    importLine(entry?.cjs ?? false, "createDecoyGuard, createLiveGuard"),
    "",
    "const decoys = createDecoyGuard({",
    `  routes: [${routes.map((p) => `{ decoyId: "decoy-${p.split("/").filter(Boolean).join("-")}", path: "${p}" }`).join(", ")}],`,
    `  canaries: [{ decoyId: "canary-legacy-key", sha256: "<sha256 of your canary value>" }],`,
    ...(personal ? [`  records: [{ decoyId: "honey-customer", ref: "<the fake row's id>" }],`] : []),
    "});",
    "// replace the import and the createLiveGuard line above with these (export `decoys` if a honey-record handler lives in another file);",
    "// decoy touchers are then blocked too, in block mode",
    `const xdefend = createLiveGuard({ mode: "observe", decoys });`,
  ].join("\n");

  return {
    target, frameworkName: NAMES[target][0] + (app.frameworkMajor > 0 && target !== "workers" && target !== "node-http" && target !== "unknown" ? ` ${app.frameworkMajor}` : "") + NAMES[target][1],
    support, supportNote, install: XDEFEND_INSTALL, file, createFile, placement, where, code, blockLater, decoys: target === "unknown" ? [] : decoys, decoyCode, notCovered: NOT_COVERED,
  };
}

/** Map a local repo (same confinement as the app check) and plan XDefend for it. No network. */
export async function addXdefend(repoPath: unknown, allowedRoots: string[] = []): Promise<XdefendPlan> {
  const repo = await resolveRepo(repoPath, allowedRoots);
  const { files, skipped, listTruncated } = await readRepoFiles(repo);
  return planXdefend(files, mapFiles(files, skipped, listTruncated));
}

// ---------- rendering ----------

export interface DefendEscapers { text: (s: string) => string; code: (s: string) => string }
const fence = (lang: string, body: string) => "```" + lang + "\n" + body + "\n```";
/** fill {tokens} with user values, each escaped as code; the template itself is ours */
const fill = (tpl: string, where: Record<string, string> | undefined, esc: DefendEscapers) =>
  tpl.replace(/\{(file|at|after|route)\}/g, (m, k: string) => (where && where[k] !== undefined ? esc.code(where[k]!) : m));

export function renderXdefendPlan(p: XdefendPlan, esc: DefendEscapers): string {
  const lang = /\.(ts|tsx|mts|cts)$/.test(p.file ?? "") ? "ts" : "js";
  const L: string[] = ["XDefend for this app (free, open source, Apache-2.0): steps for your coding agent", ""];
  L.push("XWatch did not change any file. Apply these steps only if you want XDefend; your coding agent can do it when you ask.", "");
  L.push(`App: ${p.frameworkName} · XDefend support: ${p.support}`);
  L.push(p.supportNote, "");
  if (p.support === "none") {
    L.push("1. Install (when you know where it goes)", fence("sh", p.install), "");
  } else {
    L.push("1. Install", fence("sh", p.install), "");
    L.push(`2. Add the guard in observe mode${p.file ? `: ${esc.code(p.file)}${p.createFile ? " (new file)" : ""}` : ""}`);
    L.push(fill(p.placement, p.where, esc));
    L.push(fence(lang, p.code), "");
    L.push("3. Switch to block later");
    p.blockLater.forEach((s, i) => L.push(`   ${i + 1}. ${s}`));
    L.push("");
    L.push("4. Decoys from your app's map (optional)");
    for (const d of p.decoys) {
      L.push(`   - ${d.title}: ${fill(d.why, d.where, esc)}`);
      d.steps.forEach((s) => L.push(`     ${s}`));
    }
    L.push(fence(lang, p.decoyCode), "");
  }
  L.push(`${p.support === "none" ? "2" : "5"}. What XDefend does not cover`);
  for (const n of p.notCovered) L.push(`   - ${n}`);
  L.push("", "Nothing here was sent anywhere: XWatch read your repo on this machine and made no network call.");
  return L.join("\n") + "\n";
}
