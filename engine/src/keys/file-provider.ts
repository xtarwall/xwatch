/**
 * File-backed KeyProvider — the self-host default (DEC-4).
 *
 * Each org's Ed25519 keypair lives in a directory as two PEM files: the private
 * key written 0600 (owner-only), the public key 0644. On first use for an org a
 * keypair is generated and persisted, so a chain signed today still verifies
 * after a restart. Swap this for a KMS/HSM adapter in production — same interface.
 */
import { mkdir, readFile, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import type { KeyObject } from "node:crypto";
import {
  type KeyProvider, newOrgKeypair, privateToPem, publicToPem,
  privateKeyFromPem, publicKeyFromPem, derivePublicKey,
} from "./provider.ts";

/** Keep an org id to a safe filename; distinct ids never collide (hex-escape). */
function safeName(orgId: string): string {
  return orgId.replace(/[^A-Za-z0-9._-]/g, (c) => "~" + c.charCodeAt(0).toString(16));
}

export class FileKeyProvider implements KeyProvider {
  private readonly dir: string;
  private cache = new Map<string, { priv: KeyObject; pub: KeyObject }>();
  constructor(dir: string) { this.dir = dir; }

  async signingKey(orgId: string): Promise<KeyObject> {
    return (await this.ensure(orgId)).priv;
  }

  async publicKey(orgId: string): Promise<KeyObject | null> {
    const cached = this.cache.get(orgId);
    if (cached) return cached.pub;
    const pub = await this.readPub(orgId);
    if (pub) return pub;
    // fall back to deriving from a stored private key, if present
    const priv = await this.readPriv(orgId);
    return priv ? (await this.ensure(orgId)).pub : null;
  }

  /** SEC-4 checkpoints: the org's EXISTING signing key, or null. Never creates one (a
   *  checkpoint signed by a fresh key would not match the chain it vouches for). */
  async existingSigningKey(orgId: string): Promise<KeyObject | null> {
    return this.cache.get(orgId)?.priv ?? (await this.readPriv(orgId));
  }

  /** PW-04 erasure: remove the org's key files (and cache). True if any file existed. */
  async destroy(orgId: string): Promise<boolean> {
    this.cache.delete(orgId);
    const p = this.paths(orgId);
    let any = false;
    for (const f of [p.priv, p.pub]) {
      try { await readFile(f); any = true; } catch { continue; }
      await rm(f, { force: true });
    }
    return any;
  }

  private paths(orgId: string) {
    const base = join(this.dir, safeName(orgId));
    return { priv: base + ".key.pem", pub: base + ".pub.pem" };
  }

  private async readPriv(orgId: string): Promise<KeyObject | null> {
    try { return privateKeyFromPem(await readFile(this.paths(orgId).priv, "utf8")); } catch { return null; }
  }
  private async readPub(orgId: string): Promise<KeyObject | null> {
    try { return publicKeyFromPem(await readFile(this.paths(orgId).pub, "utf8")); } catch { return null; }
  }

  private async ensure(orgId: string): Promise<{ priv: KeyObject; pub: KeyObject }> {
    const cached = this.cache.get(orgId);
    if (cached) return cached;

    const priv = await this.readPriv(orgId);
    if (priv) {
      const pub = (await this.readPub(orgId)) ?? derivePublicKey(priv);
      const kp = { priv, pub };
      this.cache.set(orgId, kp);
      return kp;
    }

    // first use: generate + persist (private 0600).
    await mkdir(this.dir, { recursive: true });
    const { privateKey, publicKey } = newOrgKeypair();
    const p = this.paths(orgId);
    await writeFile(p.priv, privateToPem(privateKey), { mode: 0o600 });
    await writeFile(p.pub, publicToPem(publicKey), { mode: 0o644 });
    const kp = { priv: privateKey, pub: publicKey };
    this.cache.set(orgId, kp);
    return kp;
  }
}
