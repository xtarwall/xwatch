/**
 * F2: scope grant → capability token. A live, own-repo-proven scope grant MINTS a short-lived token; every
 * dispatch, every run step and every tool call VERIFIES it. No valid token = no tool runs.
 *
 * WebCrypto only (no node: imports), so the same module runs in workerd (the control plane) and in node (the engine).
 *
 * Token: `dhcap1.<kid>.<claims-b64url>.<mac-b64url>`
 *   mac    = HMAC-SHA256(key[kid], every byte before the last ".")
 *   kid    = first 16 hex of sha256("dh-cap-kid:" || key) — derived, never configured (the 0005 tenant-context pattern,
 *            in its own kid domain so a tenant-context key can never verify a capability token or the other way round)
 *   claims = {v, org, app, tgt, tier, tools, run, grant, gv, iat, exp}   (exact key set; anything else is refused)
 * Keyring: at most TWO keys; the first signs, both verify (rotation overlap); a retired key stops verifying at once.
 * Lifetime: exp - iat <= 1 h and never past the grant's own expiry.
 *
 * Why HMAC and not the per-org Ed25519 KeyProvider (engine/src/keys): that provider holds node:crypto KeyObjects,
 * which workerd cannot load without nodejs_compat, and the minter and the verifier are the same trust domain (the
 * control plane). The keys still come from a provider binding, never from source.
 *
 * Own-repo proof (scope_grant.auth_proof, 0001): an object with kind "own-repo" (the shape the DB tests store).
 * Active tier: the grant's tier is "active" AND auth_proof.activeConsent equals the grant's target exactly — the same
 * per-target "authorization signed + backup exists" confirmation as DH_MCP_ACTIVE_CONSENT = DH_TARGET (mcp/watch.ts).
 */
import { targetMatches } from "./gate.ts";
import type { Capability, Tier } from "./gate.ts";

export const CAP_PREFIX = "dhcap1";
export const CAP_MAX_TTL_MS = 60 * 60 * 1000;
const CAP_MAX_LEN = 4096;
const CLOCK_SKEW_MS = 60_000;
const KID_RE = /^[0-9a-f]{16}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export const PASSIVE_TOOLS: readonly Capability[] = ["read", "map", "flag"];
export const ACTIVE_TOOLS: readonly Capability[] = ["read", "map", "flag", "execute_poc", "write", "mutate"];
export const toolsForTier = (t: Tier): readonly Capability[] => (t === "active" ? ACTIVE_TOOLS : PASSIVE_TOOLS);

/** a scope_grant row as the control plane sees it (times in epoch ms). */
export interface GrantRecord {
  id: string;
  orgId: string;
  applicationId: string;
  target: string;
  tier: Tier;
  authProof: unknown;
  expiresAt: number;
  revokedAt: number | null;
}

export interface CapClaims {
  v: 1; org: string; app: string; tgt: string; tier: Tier; tools: Capability[];
  run: string; grant: string; gv: string; iat: number; exp: number;
}

export class CapabilityRefusal extends Error {
  readonly code: string;
  constructor(code: string, msg: string) { super(msg); this.code = code; this.name = "CapabilityRefusal"; }
}
const refuse = (code: string, msg: string): never => { throw new CapabilityRefusal(code, msg); };

// ---- encoding ---------------------------------------------------------------------------------------------------
const enc = new TextEncoder();
function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function unb64url(s: string): Uint8Array | null {
  if (!B64URL_RE.test(s) || s.length % 4 === 1) return null;
  try {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    // canonical only: re-encoding must give the same text (no alternative spellings of one token)
    return b64url(out) === s ? out : null;
  } catch { return null; }
}
async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---- keyring (the provider binding) -------------------------------------------------------------------------------
export interface CapabilityKeyring {
  /** the kid that signs new tokens, or null (no key → nothing can be minted). */
  readonly signingKid: string | null;
  key(kid: string): CryptoKey | null;
}

/**
 * Build the keyring from the provider binding DH_CAP_KEYS: a JSON array of 1-2 base64url secrets of >= 32 bytes,
 * first = signing key. Anything malformed (or 3+ keys, or a duplicate) = an EMPTY keyring: fail closed.
 */
export async function keyringFromBinding(raw: string | undefined): Promise<CapabilityKeyring> {
  const empty: CapabilityKeyring = { signingKid: null, key: () => null };
  if (!raw) return empty;
  let v: unknown;
  try { v = JSON.parse(raw); } catch { return empty; }
  if (!Array.isArray(v) || v.length < 1 || v.length > 2) return empty;
  const keys = new Map<string, CryptoKey>();
  const kids: string[] = [];
  for (const s of v) {
    if (typeof s !== "string") return empty;
    const bytes = unb64url(s);
    if (!bytes || bytes.length < 32 || bytes.length > 128) return empty;
    const kid = (await sha256Hex(new Uint8Array([...enc.encode("dh-cap-kid:"), ...bytes]))).slice(0, 16);
    if (keys.has(kid)) return empty;
    keys.set(kid, await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]));
    kids.push(kid);
  }
  return { signingKid: kids[0], key: (kid) => keys.get(kid) ?? null };
}

/** a fresh random signing secret for DH_CAP_KEYS (base64url, 32 bytes). */
export function newCapabilitySecret(): string {
  return b64url(crypto.getRandomValues(new Uint8Array(32)));
}

// ---- grants -------------------------------------------------------------------------------------------------------
/** own-repo proof present (scope_grant.auth_proof.kind === "own-repo"). */
export function hasOwnRepoProof(g: GrantRecord): boolean {
  const p = g.authProof as Record<string, unknown> | null;
  return !!p && typeof p === "object" && !Array.isArray(p) && p.kind === "own-repo";
}
/** the per-target active confirmation: auth_proof.activeConsent is EXACTLY the grant's target. */
export function hasActiveConsent(g: GrantRecord): boolean {
  const p = g.authProof as Record<string, unknown> | null;
  return hasOwnRepoProof(g) && typeof p!.activeConsent === "string" && p!.activeConsent === g.target;
}
/** why a grant cannot mint/back a token right now, or null when it is live. */
export function grantProblem(g: GrantRecord, now: number): string | null {
  if (g.revokedAt !== null && g.revokedAt !== undefined) return "grant_revoked";
  if (!Number.isFinite(g.expiresAt) || g.expiresAt <= now) return "grant_expired";
  if (!hasOwnRepoProof(g)) return "no_own_repo_proof";
  return null;
}

function canonical(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  const o = v as Record<string, unknown>;
  return "{" + Object.keys(o).sort().map((k) => JSON.stringify(k) + ":" + canonical(o[k])).join(",") + "}";
}
/** the grant version: a digest of everything that defines the grant. Any change (target, tier, proof, expiry,
 *  revocation) gives a new version, so a token minted from the old grant stops verifying against it. */
export async function grantVersion(g: GrantRecord): Promise<string> {
  const material = canonical([g.id, g.orgId, g.applicationId, g.target, g.tier, g.expiresAt, g.revokedAt ?? null, g.authProof]);
  return (await sha256Hex(enc.encode("dh-grant-v1:" + material))).slice(0, 32);
}

// ---- mint ---------------------------------------------------------------------------------------------------------
export interface MintInput {
  grant: GrantRecord; orgId: string; applicationId: string; runId: string; tier: Tier; now: number; ttlMs?: number;
}

/** mint a token from a live grant. Throws CapabilityRefusal on anything the grant does not back. */
export async function mintCapability(keyring: CapabilityKeyring, i: MintInput): Promise<{ token: string; claims: CapClaims }> {
  const kid = keyring.signingKid;
  const key = kid ? keyring.key(kid) : null;
  if (!kid || !key) refuse("no_signing_key", "no capability signing key is configured");
  const g = i.grant;
  if (g.orgId !== i.orgId) refuse("wrong_org", "the grant belongs to another org");
  if (g.applicationId !== i.applicationId) refuse("wrong_app", "the grant does not cover this application");
  if (!UUID_RE.test(i.runId) || !UUID_RE.test(g.id)) refuse("malformed", "run and grant ids must be lowercase uuids");
  const p = grantProblem(g, i.now);
  if (p) refuse(p, `the grant cannot back a token (${p})`);
  if (i.tier !== "passive" && i.tier !== "active") refuse("malformed", "tier must be passive or active");
  if (i.tier === "active") {
    if (g.tier !== "active") refuse("tier_escalation", "an active token needs an active grant");
    if (!hasActiveConsent(g)) refuse("no_active_consent", "an active token needs the per-target active confirmation");
  }
  const ttl = Math.min(i.ttlMs ?? CAP_MAX_TTL_MS, CAP_MAX_TTL_MS);
  if (!(ttl > 0)) refuse("malformed", "ttl must be positive");
  const iat = Math.floor(i.now);
  const claims: CapClaims = {
    v: 1, org: i.orgId, app: i.applicationId, tgt: g.target, tier: i.tier, tools: [...toolsForTier(i.tier)],
    run: i.runId, grant: g.id, gv: await grantVersion(g), iat, exp: Math.min(iat + ttl, Math.floor(g.expiresAt)),
  };
  const head = `${CAP_PREFIX}.${kid}.${b64url(enc.encode(JSON.stringify(claims)))}`;
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key!, enc.encode(head)));
  return { token: `${head}.${b64url(mac)}`, claims };
}

// ---- verify -------------------------------------------------------------------------------------------------------
export interface VerifyExpect {
  orgId: string; applicationId: string; runId: string; grantId: string; now: number;
  /** the tier the run was dispatched at: a token of another tier is refused. Optional ON PURPOSE: a tier-agnostic
   *  caller (engine/src/a2a/auth.ts) reads the tier FROM the verified token as its ceiling. Every run-bound caller
   *  (control-plane capabilityGuard) passes it. A value that is not a tier is refused, never ignored. */
  tier?: Tier;
  /** the tool about to run: it must be one of the token's tool classes (passive token + active tool = escalation). */
  tool?: Capability;
  /** the target the tool will touch: it must be inside the token's target. */
  target?: string;
}

const CLAIM_KEYS = ["app", "exp", "grant", "gv", "iat", "org", "run", "tgt", "tier", "tools", "v"].join(",");

/** verify a token: shape → kid → MAC (constant time, WebCrypto) → strict claims → bindings. Throws CapabilityRefusal. */
export async function verifyCapability(keyring: CapabilityKeyring, token: unknown, x: VerifyExpect): Promise<CapClaims> {
  if (typeof token !== "string" || token.length === 0) refuse("no_token", "no capability token");
  const t = token as string;
  if (t.length > CAP_MAX_LEN) refuse("malformed", "token too long");
  const parts = t.split(".");
  if (parts.length !== 4 || parts[0] !== CAP_PREFIX || !KID_RE.test(parts[1])) refuse("malformed", "not a capability token");
  const key = keyring.key(parts[1]);
  if (!key) refuse("unknown_kid", "the token's key is unknown or retired");
  const mac = unb64url(parts[3]);
  if (!mac || mac.length !== 32) refuse("malformed", "bad signature encoding");
  const ok = await crypto.subtle.verify("HMAC", key!, mac!, enc.encode(t.slice(0, t.lastIndexOf("."))));
  if (!ok) refuse("bad_signature", "the token's signature does not verify");
  // only now is the payload trusted enough to parse
  const body = unb64url(parts[2]);
  let c: CapClaims;
  try { c = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body!)); } catch { return refuse("malformed", "bad claims"); }
  if (!c || typeof c !== "object" || Array.isArray(c) || Object.keys(c).sort().join(",") !== CLAIM_KEYS || c.v !== 1) refuse("malformed", "bad claims");
  if (c.tier !== "passive" && c.tier !== "active") refuse("malformed", "bad tier");
  // every field's type and format, before any binding logic sees it (Codex review)
  for (const k of ["org", "app", "run", "grant"] as const) if (typeof c[k] !== "string" || !UUID_RE.test(c[k])) refuse("malformed", `bad ${k}`);
  if (typeof c.tgt !== "string" || c.tgt.length === 0 || c.tgt.length > 512) refuse("malformed", "bad target");
  if (typeof c.gv !== "string" || !/^[0-9a-f]{32}$/.test(c.gv)) refuse("malformed", "bad grant version");
  if (!Array.isArray(c.tools) || canonical(c.tools) !== canonical(toolsForTier(c.tier))) refuse("malformed", "tool classes do not match the tier");
  if (!Number.isSafeInteger(c.iat) || !Number.isSafeInteger(c.exp)) refuse("malformed", "bad times");
  if (c.exp - c.iat > CAP_MAX_TTL_MS || c.exp <= c.iat) refuse("lifetime", "the token lives longer than 1 h");
  if (c.iat > x.now + CLOCK_SKEW_MS) refuse("not_yet_valid", "the token is from the future");
  if (c.exp <= x.now) refuse("expired", "the token has expired");
  if (c.org !== x.orgId) refuse("wrong_org", "the token belongs to another org");
  if (c.app !== x.applicationId) refuse("wrong_app", "the token is for another application");
  if (c.run !== x.runId) refuse("wrong_run", "the token is for another run");
  if (c.grant !== x.grantId) refuse("wrong_grant", "the token was minted from another grant");
  if (x.tier !== undefined && x.tier !== "passive" && x.tier !== "active") refuse("malformed", "the expected tier is not a tier");
  if (x.tier !== undefined && c.tier !== x.tier) refuse("tier_escalation", `the run is ${x.tier}; the token is ${c.tier}`);
  // a tool check: either field present makes it one, and then BOTH must be valid. A target with a missing or unknown
  // tool class would otherwise skip the class check entirely (Codex review, follow-up).
  if (x.tool !== undefined || x.target !== undefined) {
    if (typeof x.tool !== "string" || !ACTIVE_TOOLS.includes(x.tool)) refuse("unknown_tool", "a tool call must name a known tool class");
    // a tool check always names the tool's target: no target = no proof the tool stays in scope (Codex review)
    if (typeof x.target !== "string" || x.target.length === 0) refuse("out_of_scope", "a tool call must name its target");
    if (!c.tools.includes(x.tool!)) refuse("tier_escalation", `tool class ${x.tool} is not allowed by a ${c.tier} token`);
    if (!targetMatches(c.tgt, x.target!)) refuse("out_of_scope", "the target is outside the token's scope");
  }
  return c;
}

/** the live-grant re-check: the token's grant still exists for the token's org, is live, and is the same version. */
export async function checkLiveGrant(c: CapClaims, live: GrantRecord | null, now: number): Promise<void> {
  if (!live || live.id !== c.grant || live.orgId !== c.org || live.applicationId !== c.app) refuse("grant_missing", "the grant no longer exists");
  const p = grantProblem(live!, now);
  if (p) refuse(p, `the grant no longer backs this token (${p})`);
  if ((await grantVersion(live!)) !== c.gv) refuse("grant_changed", "the grant changed after the token was minted");
  if (c.tier === "active" && (live!.tier !== "active" || !hasActiveConsent(live!))) refuse("tier_escalation", "the grant no longer allows active steps");
}
