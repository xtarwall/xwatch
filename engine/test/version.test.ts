/**
 * One source of truth for XWatch's version: package.json. Fails if the CLI, the MCP server, the A2A card, SARIF,
 * server.json (MCP Registry) or the brain wire field drift from it.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { PACKAGE_VERSION, readPackageVersion } from "../src/version.ts";
import { WATCH_VERSION } from "../src/mcp/watch.ts";
import { toSarifString } from "../src/report/sarif.ts";
import { wireClientVersion } from "../src/brain/payload.ts";
import { CLIENT_VERSION, CLIENT_VERSIONS } from "../src/brain/schema-v1.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const DH = join(ROOT, "bin", "dh.ts");
const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const server = JSON.parse(readFileSync(join(ROOT, "server.json"), "utf8"));

test("the runtime version is package.json's", () => {
  assert.equal(PACKAGE_VERSION, pkg.version);
  assert.equal(WATCH_VERSION, pkg.version);
});

test("server.json (MCP Registry) carries the same version, top level and npm package", () => {
  assert.equal(server.version, pkg.version);
  for (const p of server.packages) assert.equal(p.version, pkg.version);
});

test("the version is found from a deeper folder too (the compiled dist/engine/src layout)", () => {
  assert.equal(readPackageVersion(pathToFileURL(join(ROOT, "dist", "engine", "src", "version.js")).href), pkg.version);
});

test("SARIF reports the package version when no tool version is passed", () => {
  const sarif = JSON.parse(toSarifString([]));
  assert.equal(sarif.runs[0].tool.driver.version, pkg.version);
});

for (const flag of ["--version", "-v"]) {
  test(`xwatch ${flag} prints the package version and exits 0`, () => {
    const r = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", DH, flag], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, pkg.version + "\n");
  });
}

test("the brain wire field: the package version when the shared list accepts it, else the newest accepted one", () => {
  assert.ok((CLIENT_VERSIONS as readonly string[]).includes(wireClientVersion()), "the wire value must be one the brain accepts");
  assert.equal(wireClientVersion(pkg.version, [...CLIENT_VERSIONS, pkg.version]), pkg.version);
  assert.equal(wireClientVersion("9.9.9"), CLIENT_VERSION);
  if ((CLIENT_VERSIONS as readonly string[]).includes(pkg.version)) assert.equal(wireClientVersion(), pkg.version);
});
