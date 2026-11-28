#!/usr/bin/env node
/**
 * Compile Watch's TypeScript sources to plain JavaScript in dist/, for the npm package.
 *
 *   node scripts/build-dist.mjs        (also runs on `npm pack` / `npm publish` through "prepack")
 *
 * Node refuses to strip types from .ts files inside node_modules, so the installed package must ship
 * JavaScript. This uses Node's own type stripper (node:module stripTypeScriptTypes, strip mode): types
 * become whitespace, so line and column numbers match the .ts source. No compiler dependency.
 * Relative ".ts" import specifiers become ".js". Every relative import in dist/ must resolve inside dist/.
 */
import { readFileSync, writeFileSync, mkdirSync, readdirSync, rmSync, existsSync, lstatSync, chmodSync } from "node:fs";
import { join, dirname, resolve, relative, isAbsolute } from "node:path";
import { fileURLToPath } from "node:url";
import { stripTypeScriptTypes } from "node:module";

const SOURCE_DIRS = ["bin", "engine/src"];
const IMPORT_RE = /(?:^|[^\w$.])(?:import|export)\s+(?:type\s+)?(?:[^'";]*?\sfrom\s*)?["']([^"']+)["']|\bimport\(\s*["']([^"']+)["']\s*[,)]/g;

function sources(root) {
  const out = [];
  const walk = (rel) => {
    for (const name of readdirSync(join(root, rel)).sort()) {
      const r = `${rel}/${name}`;
      const st = lstatSync(join(root, r));
      if (st.isSymbolicLink()) throw new Error(`build-dist: ${r} is a symlink`);
      if (st.isDirectory()) walk(r);
      else if (r.endsWith(".ts") && !r.endsWith(".d.ts")) out.push(r);
    }
  };
  for (const d of SOURCE_DIRS) if (existsSync(join(root, d))) walk(d);
  return out;
}

/** Rewrite relative "./x.ts" specifiers in import/export/import() to "./x.js". */
export function rewriteSpecifiers(js) {
  return js.replace(IMPORT_RE, (full, a, b) => {
    const spec = a ?? b;
    if (!spec || !spec.startsWith(".") || !spec.endsWith(".ts")) return full;
    const at = full.lastIndexOf(spec);
    return full.slice(0, at) + spec.slice(0, -3) + ".js" + full.slice(at + spec.length);
  });
}

export function relativeSpecifiers(src) {
  const out = [];
  for (const m of src.matchAll(IMPORT_RE)) { const s = m[1] ?? m[2]; if (s && s.startsWith(".")) out.push(s); }
  return out;
}

/** Build dist/ under `root` (the package folder). Returns the list of written files (root-relative). */
export function buildDist(root) {
  root = resolve(root);
  const dist = join(root, "dist");
  rmSync(dist, { recursive: true, force: true });
  const written = [];
  for (const rel of sources(root)) {
    const ts = readFileSync(join(root, rel), "utf8");
    let js;
    try { js = stripTypeScriptTypes(ts, { mode: "strip" }); } catch (e) { throw new Error(`build-dist: ${rel}: ${e instanceof Error ? e.message : String(e)}`); }
    js = rewriteSpecifiers(js);
    const outRel = `dist/${rel.slice(0, -3)}.js`;
    mkdirSync(dirname(join(root, outRel)), { recursive: true });
    writeFileSync(join(root, outRel), js);
    if (js.startsWith("#!")) chmodSync(join(root, outRel), 0o755);
    written.push(outRel);
  }
  // closure: no ".ts" specifier left, and every relative import resolves to a file inside dist/
  const bad = [];
  for (const rel of written) {
    const js = readFileSync(join(root, rel), "utf8");
    for (const s of relativeSpecifiers(js)) {
      const target = resolve(dirname(join(root, rel)), s);
      const r = relative(dist, target);
      if (s.endsWith(".ts") || r.startsWith("..") || isAbsolute(r) || !existsSync(target)) bad.push(`${rel} -> ${s}`);
    }
  }
  if (bad.length) throw new Error(`build-dist: unresolved imports in dist/:\n  ${bad.join("\n  ")}`);
  return written;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const files = buildDist(root);
  console.error(`build-dist: ${files.length} files in dist/`);
}
