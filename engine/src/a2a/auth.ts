/**
 * Bearer auth for the A2A front door (P2-05). Two modes, chosen from the user's env; the server will not start
 * without one of them (loopback included: any local process can reach loopback, and DNS rebinding can too).
 *
 *   • token-file (local): DH_A2A_TOKEN_SHA256_FILE is an absolute path to a file holding one or more lines
 *     `sha256:<64 hex>` (the hex sha256 of a bearer token). The token itself is never stored by the server.
 *     A presented token is hashed and compared to every line with timingSafeEqual.
 *   • capability (hosted, org-scoped): DH_A2A_CAP_KEYS (the F2 keyring binding, same format as DH_CAP_KEYS) plus
 *     DH_A2A_GRANT_RECORDS (absolute path, JSON GrantRecord[]: the control plane's live scope_grant rows). The token
 *     is an F2 `dhcap1.` capability token. It must verify (MAC, strict claims, lifetime), belong to DH_ORG_ID /
 *     DH_APPLICATION_ID, cover DH_TARGET, and its grant must still be live and unchanged (checkLiveGrant).
 *     The run id in an F2 token binds a dispatched run; an A2A session is not one, so the run binding is the token's
 *     own (under its MAC) and is used only as the principal's name. A token can only NARROW: a passive token never
 *     allows an active test, and an active token still needs DH_MCP_ACTIVE_CONSENT + an active grant (watch.ts).
 *
 * Every refusal is a fixed code; the presented token never reaches a log or a response.
 */
import { createHash, timingSafeEqual } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { keyringFromBinding, verifyCapability, checkLiveGrant, CapabilityRefusal, type CapabilityKeyring, type GrantRecord } from "../core/capability.ts";
import type { Tier } from "../core/gate.ts";

export class A2aConfigError extends Error {}

export interface Principal {
  /** stable, non-secret name: "tok:<12 hex of the token hash>" or "cap:<grant id>:<run id>". */
  id: string;
  /** the most this caller may ask for. token-file callers are bounded only by the env (watch.ts). */
  maxTier: Tier;
}

export type Authenticator = (authorization: string | undefined) => Promise<Principal | null>;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const MAX_AUTH_HEADER = 4200;

export function sha256Hex(s: string): string {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

/** the bearer credential from an Authorization header, or null (scheme is case-insensitive per RFC 9110). */
export function bearer(h: string | undefined): string | null {
  if (typeof h !== "string" || h.length > MAX_AUTH_HEADER) return null;
  const m = /^Bearer ([A-Za-z0-9\-._~+/]+=*)$/i.exec(h.trim());
  return m ? m[1] : null;
}

async function tokenFileAuth(path: string, platform: NodeJS.Platform = process.platform): Promise<Authenticator> {
  if (!isAbsolute(path)) throw new A2aConfigError("DH_A2A_TOKEN_SHA256_FILE must be an absolute path");
  let raw: string;
  try {
    const st = await stat(path);
    if (!st.isFile()) throw new Error("not a file");
    // Windows derives st.mode from the read-only attribute alone (0o666 for normal writable files), so skip POSIX mode bits there.
    if (platform !== "win32" && (st.mode & 0o022) !== 0) throw new A2aConfigError("DH_A2A_TOKEN_SHA256_FILE must not be group- or world-writable");
    raw = await readFile(path, "utf8");
  } catch (e) {
    if (e instanceof A2aConfigError) throw e;
    throw new A2aConfigError("DH_A2A_TOKEN_SHA256_FILE could not be read");
  }
  const hashes: Buffer[] = [];
  for (const line of raw.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"))) {
    const m = /^sha256:([0-9a-f]{64})$/.exec(line);
    if (!m) throw new A2aConfigError("DH_A2A_TOKEN_SHA256_FILE lines must be sha256:<64 lowercase hex> (the hash, never the token)");
    hashes.push(Buffer.from(m[1], "hex"));
  }
  if (hashes.length === 0 || hashes.length > 16) throw new A2aConfigError("DH_A2A_TOKEN_SHA256_FILE must hold 1 to 16 token hashes");
  return async (h) => {
    const t = bearer(h);
    if (!t || t.length < 32) return null;
    const d = createHash("sha256").update(t, "utf8").digest();
    let hit = false;
    for (const x of hashes) hit = timingSafeEqual(d, x) || hit; // no early exit
    return hit ? { id: "tok:" + d.toString("hex").slice(0, 12), maxTier: "active" } : null;
  };
}

function validRecord(g: unknown): g is GrantRecord {
  const x = g as GrantRecord;
  return !!x && typeof x.id === "string" && typeof x.orgId === "string" && typeof x.applicationId === "string" && typeof x.target === "string" &&
    (x.tier === "passive" || x.tier === "active") && typeof x.expiresAt === "number" && (x.revokedAt === null || typeof x.revokedAt === "number");
}

/** the token's own claims, read WITHOUT trust, only to name which run/grant the verifier must then bind to. */
function peekClaims(t: string): { run?: unknown; grant?: unknown } | null {
  const p = t.split(".");
  if (p.length !== 4 || !/^[A-Za-z0-9_-]+$/.test(p[2])) return null;
  try { return JSON.parse(Buffer.from(p[2], "base64url").toString("utf8")); } catch { return null; }
}

export async function capabilityAuth(o: { keyring: CapabilityKeyring; records: () => Promise<GrantRecord[]>; orgId: string; applicationId: string; target: string; now?: () => number }): Promise<Authenticator> {
  return async (h) => {
    const t = bearer(h);
    if (!t) return null;
    const peek = peekClaims(t);
    if (!peek || typeof peek.run !== "string" || typeof peek.grant !== "string") return null;
    const now = o.now ? o.now() : Date.now();
    try {
      const c = await verifyCapability(o.keyring, t, { orgId: o.orgId, applicationId: o.applicationId, runId: peek.run, grantId: peek.grant, now, tool: "read", target: o.target });
      const live = (await o.records()).find((g) => g.id === c.grant) ?? null;
      await checkLiveGrant(c, live, now);
      // keyed by the VERIFIED grant + run: two tokens from one grant are two callers.
      return { id: `cap:${c.grant}:${c.run}`, maxTier: c.tier };
    } catch (e) {
      if (e instanceof CapabilityRefusal) return null;
      throw e;
    }
  };
}

/** Build the authenticator from env. Throws A2aConfigError when none (or both) is configured. */
export async function loadAuth(env: Record<string, string | undefined>, w: { orgId: string; applicationId: string; target?: string }, seam: { platform?: NodeJS.Platform } = {}): Promise<{ auth: Authenticator; mode: "token-file" | "capability" }> {
  const file = env.DH_A2A_TOKEN_SHA256_FILE?.trim();
  const keys = env.DH_A2A_CAP_KEYS?.trim();
  if (file && keys) throw new A2aConfigError("set DH_A2A_TOKEN_SHA256_FILE or DH_A2A_CAP_KEYS, not both");
  if (file) return { auth: await tokenFileAuth(file, seam.platform), mode: "token-file" };
  if (keys) {
    const keyring = await keyringFromBinding(keys);
    if (!keyring.signingKid) throw new A2aConfigError("DH_A2A_CAP_KEYS is not a valid keyring (JSON array of 1-2 base64url secrets, >= 32 bytes)");
    if (!UUID_RE.test(w.orgId) || !UUID_RE.test(w.applicationId)) throw new A2aConfigError("capability auth needs DH_ORG_ID and DH_APPLICATION_ID as lowercase uuids");
    if (!w.target) throw new A2aConfigError("capability auth needs DH_TARGET (the scope a token must cover)");
    const recPath = env.DH_A2A_GRANT_RECORDS?.trim();
    if (!recPath || !isAbsolute(recPath)) throw new A2aConfigError("capability auth needs DH_A2A_GRANT_RECORDS (absolute path to the live grant records)");
    // re-read on each call so a revocation written to the file takes effect at once (small file, local disk).
    const records = async (): Promise<GrantRecord[]> => {
      try {
        const v = JSON.parse(await readFile(recPath, "utf8"));
        return Array.isArray(v) ? v.filter(validRecord) : [];
      } catch { return []; }
    };
    return { auth: await capabilityAuth({ keyring, records, orgId: w.orgId, applicationId: w.applicationId, target: w.target }), mode: "capability" };
  }
  throw new A2aConfigError("no auth configured: set DH_A2A_TOKEN_SHA256_FILE (hashed bearer tokens) or DH_A2A_CAP_KEYS + DH_A2A_GRANT_RECORDS");
}
