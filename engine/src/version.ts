/**
 * XWatch's version, read at runtime from the package's own package.json: the ONE source of truth. `xwatch --version`,
 * the MCP server, the A2A agent card and SARIF output all use it, so a release bumps one file (package.json) and
 * server.json, never a string in the code. engine/test/version.test.ts fails if any of them differ.
 *
 * Works from the TypeScript sources (engine/src/version.ts, package.json two folders up) and from the compiled npm
 * package (dist/engine/src/version.js, three folders up): it walks up from this file to the first package.json whose
 * name is @xtarwall/xwatch. A JSON import is not used because scripts/build-dist.mjs rewrites only ".ts" specifiers.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const PACKAGE_NAME = "@xtarwall/xwatch";

/** The version in the nearest @xtarwall/xwatch package.json above `fromUrl` (default: this file). Throws if none. */
export function readPackageVersion(fromUrl: string = import.meta.url): string {
  let dir = dirname(fileURLToPath(fromUrl));
  for (let i = 0; i < 6; i++) {
    try {
      const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as { name?: unknown; version?: unknown };
      if (pkg.name === PACKAGE_NAME && typeof pkg.version === "string" && /^\d+\.\d+\.\d+$/.test(pkg.version)) return pkg.version;
    } catch {
      // no package.json here (or not ours): keep walking up
    }
    const up = dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  throw new Error(`XWatch: could not find the ${PACKAGE_NAME} package.json to read its version`);
}

export const PACKAGE_VERSION = readPackageVersion();
