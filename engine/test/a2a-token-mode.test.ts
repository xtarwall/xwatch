/**
 * DH_A2A_TOKEN_SHA256_FILE skips the POSIX 0o022 mode-bit check on win32 (where Node reports 0o666
 * for normal writable files), while keeping the refusal on POSIX platforms.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { A2aConfigError, loadAuth, sha256Hex } from "../src/a2a/auth.ts";

const TOKEN = "a".repeat(40);
const CFG = { orgId: "local", applicationId: "local-repo" };

test("DH_A2A_TOKEN_SHA256_FILE allows a normal writable file on win32 and still refuses 0o022 on POSIX", async () => {
  const dir = mkdtempSync(join(tmpdir(), "xw-a2a-mode-"));
  try {
    const file = join(dir, "tokens.sha256");
    writeFileSync(file, `sha256:${sha256Hex(TOKEN)}\n`, "utf8");
    if (process.platform !== "win32") chmodSync(file, 0o666);

    const win = await loadAuth({ DH_A2A_TOKEN_SHA256_FILE: file }, CFG, { platform: "win32" });
    assert.equal(win.mode, "token-file");
    const principal = await win.auth(`Bearer ${TOKEN}`);
    assert.ok(principal && principal.id.startsWith("tok:"));

    await assert.rejects(
      () => loadAuth({ DH_A2A_TOKEN_SHA256_FILE: file }, CFG, { platform: "linux" }),
      (e: unknown) => e instanceof A2aConfigError && /group- or world-writable/.test(e.message),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
