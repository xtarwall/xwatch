/**
 * Per-org audit signing keys.
 *
 * The audit ledger is per-org and signed with Ed25519. To BUILD the chain you
 * need the org's private key; to VERIFY it you need the public key — which has to
 * live somewhere durable, or a stored chain can never be checked. A KeyProvider
 * is that place, behind one interface so the storage vendor is swappable (no lock
 * in): in-memory for tests, files for self-host, a KMS/HSM in production — each a
 * drop-in adapter. The engine only ever sees KeyObjects, never raw bytes.
 */
import {
  generateKeyPairSync, createPrivateKey, createPublicKey,
  type KeyObject,
} from "node:crypto";

export interface KeyProvider {
  /** the org's Ed25519 signing (private) key, created on first use. */
  signingKey(orgId: string): Promise<KeyObject>;
  /** the org's public key for verifyChain, or null if the org has none yet. */
  publicKey(orgId: string): Promise<KeyObject | null>;
}

/** PEM serialization used by every durable adapter (pkcs8 private, spki public). */
export function privateToPem(k: KeyObject): string {
  return k.export({ type: "pkcs8", format: "pem" }).toString();
}
export function publicToPem(k: KeyObject): string {
  return k.export({ type: "spki", format: "pem" }).toString();
}
export function newOrgKeypair() {
  return generateKeyPairSync("ed25519");
}

/** In-memory provider — tests and ephemeral demos. Keys vanish with the process. */
export class InMemoryKeyProvider implements KeyProvider {
  private keys = new Map<string, { priv: KeyObject; pub: KeyObject }>();

  async signingKey(orgId: string): Promise<KeyObject> {
    return this.ensure(orgId).priv;
  }
  async publicKey(orgId: string): Promise<KeyObject | null> {
    return this.keys.get(orgId)?.pub ?? null;
  }
  private ensure(orgId: string) {
    let kp = this.keys.get(orgId);
    if (!kp) {
      const { privateKey, publicKey } = newOrgKeypair();
      kp = { priv: privateKey, pub: publicKey };
      this.keys.set(orgId, kp);
    }
    return kp;
  }
}

/** Load keys from PEM (e.g. a FileKeyProvider or a KMS adapter). */
export function privateKeyFromPem(pem: string): KeyObject {
  return createPrivateKey(pem);
}
export function publicKeyFromPem(pem: string): KeyObject {
  return createPublicKey(pem);
}
/** Derive the public key from a private KeyObject. */
export function derivePublicKey(priv: KeyObject): KeyObject {
  return createPublicKey(priv);
}
