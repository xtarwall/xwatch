/**
 * Next.js route finders: the app router (route.ts handlers), the pages router (pages/api),
 * and "use server" actions (listed as not understood: schema v1 has no slot for them).
 */
import type { RepoFile } from "./files.ts";
import { prepare, matchClose, importsOf, hasTopDirective, lineAt } from "./source.ts";
import type { Source } from "./source.ts";
import type { Discovery, FoundRoute, CoverageEntry } from "./types.ts";
import type { Method } from "./summary-v1.ts";
import { METHODS } from "./summary-v1.ts";

const APP_ROUTE = /^(src\/)?app\/((?:.*\/)?)route\.(ts|js|mjs|tsx|jsx)$/;
const PAGES_API = /^(src\/)?pages\/api\/(.+)\.(ts|js|mjs|tsx|jsx)$/;
const SUPPORTED = new Set<string>(METHODS);
const ALL_METHODS = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/;

function appSegments(dir: string): string[] | null {
  const out: string[] = [];
  for (const s of dir.split("/").filter(Boolean)) {
    if (s.startsWith("_")) return null; // private folder: not routable
    if (s.startsWith("(") || s.startsWith("@")) continue; // route group / parallel slot
    out.push(s);
  }
  return out;
}

function region(src: Source, from: number, to: number) {
  return { code: src.code.slice(from, to), masked: src.masked.slice(from, to) };
}

export function findNextApp(files: RepoFile[], cache: (f: RepoFile) => Source): Discovery {
  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  for (const f of files) {
    const m = APP_ROUTE.exec(f.path);
    if (!m) continue;
    const segments = appSegments(m[2]);
    if (!segments) continue;
    const src = cache(f);
    const imports = importsOf(src).map((i) => i.spec);
    const seen = new Set<string>();
    const add = (name: string, idx: number, r: { code: string; masked: string }, wrappers: string) => {
      if (!ALL_METHODS.test(name) || seen.has(name)) return;
      seen.add(name);
      const line = lineAt(src, idx);
      if (!SUPPORTED.has(name)) { uncovered.push({ file: f.path, line, reason: "unsupported_method", method: name }); return; }
      found.push({ file: f.path, line, method: name as Method, segments, ...r, wrappers, imports, bodyKnown: true });
    };
    const s = src.masked;
    let mm: RegExpExecArray | null;
    const fnRe = /\bexport\s+(?:async\s+)?function\s*\*?\s*([A-Z]+)\s*\(/g;
    while ((mm = fnRe.exec(s))) {
      const paramsOpen = mm.index + mm[0].length - 1;
      const pc = matchClose(s, paramsOpen);
      const bodyOpen = pc < 0 ? -1 : s.indexOf("{", pc);
      const end = bodyOpen < 0 ? s.length : matchClose(s, bodyOpen);
      add(mm[1], mm.index, region(src, mm.index, end < 0 ? s.length : end), "");
    }
    const constRe = /\bexport\s+(?:const|let|var)\s+([A-Z]+)\s*(?::[^=]+)?=/g;
    while ((mm = constRe.exec(s))) {
      const next = s.slice(mm.index + mm[0].length).search(/\bexport\b/);
      const end = next < 0 ? s.length : mm.index + mm[0].length + next;
      const r = region(src, mm.index, end);
      add(mm[1], mm.index, r, "");
    }
    const listRe = /\bexport\s*\{([^}]*)\}/g;
    while ((mm = listRe.exec(s))) {
      for (const part of mm[1].split(",")) {
        const as = /(?:([\w$]+)\s+as\s+)?([\w$]+)\s*$/.exec(part.trim());
        if (as) add(as[2], mm.index, region(src, 0, s.length), "");
      }
    }
    if (seen.size === 0) {
      const reason = /\bexport\s*\*|\bexport\s+default\b/.test(s) ? "unparsed_export" : "no_handler";
      uncovered.push({ file: f.path, line: 1, reason });
    }
  }
  return { found, uncovered };
}

export function findNextPages(files: RepoFile[], cache: (f: RepoFile) => Source): Discovery {
  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  for (const f of files) {
    const m = PAGES_API.exec(f.path);
    if (!m) continue;
    const segs = m[2].split("/").filter(Boolean);
    if (segs.some((x) => x.startsWith("_"))) continue;
    if (segs[segs.length - 1] === "index") segs.pop();
    segs.unshift("api");
    const src = cache(f);
    const def = /\bexport\s+default\b/.exec(src.masked);
    if (!def) { uncovered.push({ file: f.path, line: 1, reason: "unparsed_export" }); continue; }
    const line = lineAt(src, def.index);
    const methods = new Set<string>();
    const re = /\bmethod\s*(?:===|==|!==|!=)\s*["']([A-Z]+)["']|\bcase\s*["']([A-Z]+)["']\s*:|\[\s*((?:["'][A-Z]+["']\s*,?\s*)+)\]\s*\.includes\s*\(\s*[\w$.]*method\b/g;
    let mm: RegExpExecArray | null;
    while ((mm = re.exec(src.code))) {
      const names = mm[3] ? [...mm[3].matchAll(/["']([A-Z]+)["']/g)].map((x) => x[1]) : [mm[1] ?? mm[2]];
      for (const n of names) if (ALL_METHODS.test(n)) methods.add(n);
    }
    if (methods.size === 0) { uncovered.push({ file: f.path, line, reason: "any_method" }); continue; }
    const imports = importsOf(src).map((i) => i.spec);
    for (const name of [...methods].sort()) {
      if (!SUPPORTED.has(name)) { uncovered.push({ file: f.path, line, reason: "unsupported_method", method: name }); continue; }
      found.push({ file: f.path, line, method: name as Method, segments: segs, code: src.code, masked: src.masked, wrappers: "", imports, bodyKnown: true });
    }
  }
  return { found, uncovered };
}

/** "use server" actions anywhere in the code: each is a POST endpoint schema v1 cannot describe. */
export function findServerActions(files: RepoFile[], cache: (f: RepoFile) => Source): CoverageEntry[] {
  const out: CoverageEntry[] = [];
  for (const f of files) {
    if (!/\.(ts|tsx|js|jsx|mjs)$/.test(f.path) || !f.text.includes("use server")) continue;
    const src = cache(f);
    if (hasTopDirective(src, "use server")) {
      const re = /\bexport\s+(?:default\s+)?async\s+function\b|\bexport\s+const\s+[\w$]+\s*=\s*async\b/g;
      let mm: RegExpExecArray | null;
      while ((mm = re.exec(src.masked))) out.push({ file: f.path, line: lineAt(src, mm.index), reason: "server_action" });
      continue;
    }
    for (const lit of src.literals) {
      if (lit.value !== "use server" || lit.quote === "`") continue;
      const before = src.masked.slice(Math.max(0, lit.start - 40), lit.start);
      if (/\{\s*$/.test(before)) out.push({ file: f.path, line: lineAt(src, lit.start), reason: "server_action" });
    }
  }
  return out;
}
