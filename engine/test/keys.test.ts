import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { InMemoryKeyProvider } from "../src/keys/provider.ts";
import { FileKeyProvider } from "../src/keys/file-provider.ts";
import { sealEvents, verifyChain } from "../src/audit/log.ts";

async function signAndVerify(signing: any, pub: any) {
  const sealed = sealEvents(signing, "o", null, [{ action: "a", payload: {} }, { action: "b", payload: {} }]);
  return verifyChain(sealed, pub);
}

test("InMemoryKeyProvider: a signed chain verifies with the same org's public key", async () => {
  const kp = new InMemoryKeyProvider();
  const signing = await kp.signingKey("org-a");
  const pub = await kp.publicKey("org-a");
  assert.ok(pub);
  assert.equal(await signAndVerify(signing, pub), null, "verifies");
  // a different org's key does NOT verify org-a's chain
  const other = await kp.publicKey("org-b");
  assert.equal(other, null, "org-b has no key until used");
  const otherSigning = await kp.signingKey("org-b");
  const sealed = sealEvents(signing, "o", null, [{ action: "a", payload: {} }]);
  assert.notEqual(verifyChain(sealed, (await kp.publicKey("org-b"))!), null, "org-b key rejects org-a chain");
  assert.ok(otherSigning);
});

test("InMemoryKeyProvider returns a STABLE key per org", async () => {
  const kp = new InMemoryKeyProvider();
  const a1 = await kp.signingKey("o");
  const a2 = await kp.signingKey("o");
  assert.equal(a1.export({ type: "pkcs8", format: "pem" }).toString(), a2.export({ type: "pkcs8", format: "pem" }).toString());
});

test("FileKeyProvider persists keys and survives a 'restart' (new instance)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "dh-keys-"));
  const first = new FileKeyProvider(dir);
  const signing = await first.signingKey("org-x");
  const sealed = sealEvents(signing, "o", null, [{ action: "a", payload: {} }]);

  // a fresh provider (simulating a restart) loads the SAME key from disk
  const second = new FileKeyProvider(dir);
  const pub = await second.publicKey("org-x");
  assert.ok(pub);
  assert.equal(verifyChain(sealed, pub!), null, "chain signed before restart still verifies");
});

test("FileKeyProvider writes the private key 0600", async () => {
  const dir = await mkdtemp(join(tmpdir(), "dh-keys-"));
  const kp = new FileKeyProvider(dir);
  await kp.signingKey("org-x");
  const files = await readFile(join(dir, "org-x.pub.pem"), "utf8");
  assert.match(files, /BEGIN PUBLIC KEY/);
  const st = await stat(join(dir, "org-x.key.pem"));
  assert.equal(st.mode & 0o777, 0o600, "private key is owner-only");
});
