/**
 * Subdirectory scans must produce POSIX '/' prefixes in rootRelOf even on Windows so they match
 * git's forward-slash paths across mapper, IaC, AI surface, and change-scan code checks.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, win32 } from "node:path";
import { resolveRepo, rootRelOf } from "../src/mcp/repo.ts";
import { readRepoFiles } from "../src/mapper/files.ts";
import { scanIac } from "../src/iac/index.ts";
import { scanAiSurface } from "../src/aisurface/index.ts";

test("rootRelOf emits POSIX forward-slash prefixes for Windows subdirectory paths", () => {
  assert.equal(rootRelOf({ top: "E:\\mono", root: "E:\\mono" }, win32.relative, win32.sep), "");
  assert.equal(rootRelOf({ top: "E:\\mono", root: "E:\\mono\\apps\\api" }, win32.relative, win32.sep), "apps/api/");
  assert.equal(rootRelOf({ top: "C:\\", root: "C:\\sub" }, win32.relative, win32.sep), "sub/");
});

test("subdirectory scan reads app, IaC, and AI surface files on the current OS", async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "xw-rootrel-")));
  try {
    const sub = join(dir, "apps", "api");
    mkdirSync(sub, { recursive: true });
    writeFileSync(join(sub, "server.ts"), 'import OpenAI from "openai";\nconst c = new OpenAI();\nc.responses.create({ input: "hi" });\n');
    writeFileSync(join(sub, "main.tf"), 'resource "aws_s3_bucket_acl" "b" { acl = "public-read" }\n');
    const g = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", dir, ...a], { encoding: "utf8" });
    g("init", "-q", "-b", "main");
    g("add", ".");
    g("commit", "-q", "-m", "init");

    const repo = await resolveRepo(sub);
    const rf = await readRepoFiles(repo);
    assert.ok(rf.files.some((f) => f.path === "server.ts"), "mapper reads subdirectory file");
    const iac = await scanIac(repo);
    assert.equal(iac.filesRead, 1);
    const ai = await scanAiSurface(repo);
    assert.equal(ai.filesRead, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
