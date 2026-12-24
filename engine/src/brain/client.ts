/**
 * The brain client: the ONLY module in XWatch that talks to the free Xtarwall brain (wire format = brain-l3 core.ts).
 *
 *   POST /v1/install  {v:1, pub, ts, nonce, pow, sig} → {v:1, installId}  (once per install key; the brain keeps the PUBLIC key;
 *                     a fresh 16-byte nonce per attempt and a 20-bit proof-of-work, brain/OPS-L6.md section 1)
 *   POST /v1/check    summary body + x-xw-install / x-xw-ts / x-xw-sig → signed answer (schema-v1 BrainResponse)
 *
 * Every request is signed with the install's Ed25519 key; x-xw-ts is strictly increasing (kept in state.json).
 * Every answer must: parse strictly and canonically, carry the pinned brain key id, answer THIS body (req = first 32
 * hex of sha256(body)), not be expired (exp, at most 300 s after iat), name only handles we sent, carry a run id we
 * have not seen before, and verify against the pinned brain public key. Anything else, any HTTP error, a timeout or
 * a network failure is "no answer": the caller runs the offline checks and says why. Nothing the brain sends is ever
 * executed; its text is data for the report.
 */
import { createHash, createPublicKey, randomBytes, verify as edVerify } from "node:crypto";
import { open } from "node:fs/promises";
import { constants as FS } from "node:fs";
import { join } from "node:path";
import { ensurePrivateDir, writeFileAtomic } from "../util/safe-write.ts";
import { signWithInstall, type InstallIdentity } from "./identity.ts";
import { PACKAGE_VERSION } from "../version.ts";
import { MAX_RESPONSE_BYTES, parseResponse, responseSigningBytes, type BrainResponse } from "./schema-v1.ts";

/** The free Xtarwall brain's raw Ed25519 public key, base64url (BRAIN_SIGNING_PUB; deployed 1 Dec 2026). Every answer
 *  must verify against it; an empty key means XWatch never calls the brain (offline checks only). */
export const BRAIN_PUBLIC_KEY = "FXMxiAh2kVTLfWOy-vN2kzB7LzJsSekN_q1l0rxfpXw";
/** The free Xtarwall brain (its own isolated Cloudflare account). Override with XWATCH_BRAIN_URL. */
export const DEFAULT_BRAIN_URL = "https://xtarwall-brain.xtarwall.workers.dev";
export const BRAIN_TIMEOUT_MS = 10_000;
/** Clock slack allowed for an answer's iat being ahead of this machine. */
export const IAT_SKEW_SEC = 300;
const RECENT_RUNS = 64;

export interface BrainEndpoint { url: string; pub: string }

export type NoAnswer =
  | "unavailable"   // no pinned key / placeholder URL yet
  | "bad_url"       // XWATCH_BRAIN_URL is not https (or http on loopback)
  | "network"       // could not reach it / timed out
  | "unauthorized"  // 401
  | "quota"         // 429: over today's free limits
  | "busy"          // 503, or a signed busy / offline answer
  | "refused"       // 400 on /v1/check: the brain refused the summary (most often a client version it does not accept yet)
  | "bad_answer";   // unsigned, wrong key, expired, replayed, not for this body, unknown handle, malformed

export const NO_ANSWER_TEXT: Record<NoAnswer, string> = {
  unavailable: "the free Xtarwall brain is not available yet",
  bad_url: "XWATCH_BRAIN_URL must be an https address (http only on this machine)",
  network: "the free Xtarwall brain could not be reached",
  unauthorized: "the free Xtarwall brain did not accept this install's signature",
  quota: "this install is over today's free brain limits",
  busy: "the free Xtarwall brain is busy",
  refused: `the free Xtarwall brain refused this check; it may not accept XWatch ${PACKAGE_VERSION} yet`,
  bad_answer: "the brain's answer failed XWatch's checks (signature, expiry or content) and was not used",
};

export type BrainResult =
  | { ok: true; answer: BrainResponse }
  | { ok: false; why: NoAnswer };

export type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal }) => Promise<{
  status: number;
  text(): Promise<string>;
}>;

export function brainEndpoint(env: { [k: string]: string | undefined }, pub = BRAIN_PUBLIC_KEY): BrainEndpoint | NoAnswer {
  const raw = env.XWATCH_BRAIN_URL && env.XWATCH_BRAIN_URL !== "" ? env.XWATCH_BRAIN_URL : DEFAULT_BRAIN_URL;
  let u: URL;
  try { u = new URL(raw); } catch { return "bad_url"; }
  const loop = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
  if (u.username || u.password || u.search || u.hash || !(u.protocol === "https:" || (u.protocol === "http:" && loop))) return "bad_url";
  if (!/^[A-Za-z0-9_-]{43}$/.test(pub) || u.hostname.endsWith(".invalid")) return "unavailable";
  return { url: u.origin + u.pathname.replace(/\/+$/, ""), pub };
}

export const kidFor = (pub: string) => createHash("sha256").update(Buffer.from(pub, "base64url")).digest("hex").slice(0, 16);
export const sha256Hex = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
export const checkSigMessage = (id: string, ts: string, bodySha: string) => `xwatch-check-v1\n${id}\n${ts}\n${bodySha}`;
export const installSigMessage = (pub: string, ts: number, nonce: string) => `xwatch-install-v2\n${pub}\n${ts}\n${nonce}`;
/** Shared threat brain: leaving (`xwatch brain share off`) = POST /v1/g2/leave, body exactly {"v":1}, signed over this line. */
export const g2LeaveSigMessage = (id: string, ts: string, bodySha: string) => `xwatch-g2-leave-v1\n${id}\n${ts}\n${bodySha}`;
export const G2_LEAVE_BODY = '{"v":1}';
/** What a leave came to: removed = the brain answered and removed this week's counts (0 or more); else why not. */
export type LeaveResult = { ok: true; removed: number } | { ok: false; why: NoAnswer | "not_registered" };

/** Proof-of-work bits the brain asks for on every install (brain contract; ~1 s on a laptop, geometric). */
export const POW_BITS = 20;
/** Shown (on stderr / the MCP log, never stdout) while the one-time proof-of-work runs. */
export const POW_NOTICE = "setting up your free brain key… (one time, about a second)";
const powDigest = (pub: string, ts: number, nonce: string, pow: string) =>
  createHash("sha256").update(`xwatch-pow-v1\n${pub}\n${ts}\n${nonce}\n${pow}`, "utf8").digest();

/** Leading zero bits of a digest. */
export function leadingZeroBits(d: Uint8Array): number {
  let n = 0;
  for (const b of d) { if (b === 0) { n += 8; continue; } return n + Math.clz32(b) - 24; }
  return n;
}

/** Count i.toString(36) from 0 until sha256("xwatch-pow-v1\n"+pub+"\n"+ts+"\n"+nonce+"\n"+pow) has `bits` leading
 *  zero bits (the brain's solvePowSync). Synchronous on purpose: one SHA-256 per try, no network. */
export function solvePow(pub: string, ts: number, nonce: string, bits = POW_BITS): string {
  for (let i = 0; ; i++) {
    const pow = i.toString(36);
    if (pow.length > 16) throw new Error("proof-of-work not found");
    if (leadingZeroBits(powDigest(pub, ts, nonce, pow)) >= bits) return pow;
  }
}

/** The exact install body, keys in contract order: {v, pub, ts, nonce, pow, sig}. */
export function installBody(install: InstallIdentity, ts: number, opts: { bits?: number; nonce?: string } = {}): string {
  const nonce = opts.nonce ?? randomBytes(16).toString("base64url");
  const pow = solvePow(install.pub, ts, nonce, opts.bits ?? POW_BITS);
  return JSON.stringify({ v: 1, pub: install.pub, ts, nonce, pow, sig: signWithInstall(install, installSigMessage(install.pub, ts, nonce)) });
}

// ---- local state: registration, last ts, recent run ids (0600, in the xwatch home) ----

interface ClientState { v: 1; registered: string | null; lastTs: number; runs: string[] }

async function readState(home: string): Promise<ClientState> {
  const empty: ClientState = { v: 1, registered: null, lastTs: 0, runs: [] };
  let fh;
  try { fh = await open(join(home, "state.json"), FS.O_RDONLY | FS.O_NOFOLLOW); } catch { return empty; }
  try {
    const st = await fh.stat();
    if (!st.isFile() || st.size > 8192) return empty;
    const o = JSON.parse(await fh.readFile("utf8")) as ClientState;
    if (o?.v !== 1 || !Number.isSafeInteger(o.lastTs) || !Array.isArray(o.runs)) return empty;
    return { v: 1, registered: typeof o.registered === "string" ? o.registered : null, lastTs: o.lastTs, runs: o.runs.filter((r) => typeof r === "string").slice(-RECENT_RUNS) };
  } catch { return empty; } finally { await fh.close(); }
}

async function writeState(home: string, s: ClientState): Promise<void> {
  await ensurePrivateDir(home);
  await writeFileAtomic(join(home, "state.json"), JSON.stringify(s) + "\n", 0o600);
}

/** Read at most `max` bytes of a response; null when it is longer. */
async function cappedText(res: { text(): Promise<string> }, max: number): Promise<string | null> {
  const t = await res.text();
  return t.length > max || Buffer.byteLength(t, "utf8") > max ? null : t;
}

export interface BrainClientOptions {
  home: string;
  endpoint: BrainEndpoint;
  install: InstallIdentity;
  fetch?: FetchLike;
  now?: () => number;
  timeoutMs?: number;
  /** Proof-of-work bits for the install (default POW_BITS; tests against a fake brain use fewer). */
  powBits?: number;
  /** One-line notices for the human (the proof-of-work message). Never stdout: stdout is the report or JSON-RPC. */
  onNotice?: (line: string) => void;
}

function verifyAnswer(text: string, body: string, sent: ReadonlySet<string>, pub: string, nowMs: number, seen: readonly string[]): BrainResponse | null {
  let r: BrainResponse;
  try { r = parseResponse(text, { sentHandles: sent }); } catch { return null; }
  if (r.kid !== kidFor(pub)) return null;
  if (r.req !== sha256Hex(body).slice(0, 32)) return null;
  const nowSec = Math.floor(nowMs / 1000);
  if (r.exp < nowSec || r.iat > nowSec + IAT_SKEW_SEC) return null;
  if (seen.includes(r.run)) return null; // replayed answer
  const { sig, ...unsigned } = r;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: pub }, format: "jwk" });
    if (!edVerify(null, Buffer.from(responseSigningBytes(unsigned)), key, Buffer.from(sig, "base64url"))) return null;
  } catch { return null; }
  return r;
}

export class BrainClient {
  private readonly o: BrainClientOptions;
  private readonly fetchImpl: FetchLike;
  private readonly now: () => number;
  constructor(o: BrainClientOptions) {
    this.o = o;
    this.fetchImpl = o.fetch ?? (globalThis.fetch as unknown as FetchLike);
    this.now = o.now ?? Date.now;
  }

  private async post(path: string, headers: Record<string, string>, body: string): Promise<{ status: number; text: string | null } | null> {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), this.o.timeoutMs ?? BRAIN_TIMEOUT_MS);
    try {
      const res = await this.fetchImpl(this.o.endpoint.url + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body, signal: ctl.signal });
      return { status: res.status, text: await cappedText(res, MAX_RESPONSE_BYTES) };
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  private async nextTs(st: ClientState): Promise<number> {
    const ts = Math.max(this.now(), st.lastTs + 1);
    st.lastTs = ts;
    await writeState(this.o.home, st); // saved before sending: a crash never reuses a ts
    return ts;
  }

  /** Register the install's public key once (the brain caps key mints per IP per day). */
  private async ensureRegistered(st: ClientState): Promise<NoAnswer | null> {
    const inst = this.o.install;
    if (st.registered === inst.id) return null;
    const ts = await this.nextTs(st);
    this.o.onNotice?.(POW_NOTICE);
    const body = installBody(inst, ts, { bits: this.o.powBits }); // a fresh nonce per attempt: a refused install retries with a new one
    const res = await this.post("/v1/install", {}, body);
    if (!res) return "network";
    if (res.status === 429) return "quota";
    if (res.status === 503) return "busy";
    if (res.status !== 200 || res.text === null) return res.status === 400 || res.status === 401 ? "unauthorized" : "bad_answer";
    let o: Record<string, unknown>;
    try { o = JSON.parse(res.text); } catch { return "bad_answer"; }
    if (!o || o.v !== 1 || o.installId !== inst.id) return "bad_answer";
    st.registered = inst.id;
    await writeState(this.o.home, st);
    return null;
  }

  /** Shared threat brain: ask the brain to remove this install's counts of the weeks still open (Brain API Terms 8A.4).
   *  Never registers a key: an install the brain has never seen has nothing in the pool. The brain's text is not used. */
  async leave(o: { force?: boolean } = {}): Promise<LeaveResult> {
    const st = await readState(this.o.home);
    const inst = this.o.install;
    // fix round L7: `force` (this install ever sent the share flag) sends the leave even when the local state says it is
    // not registered (e.g. cleared after a 401): only the brain can say whether anything of it is held
    if (st.registered !== inst.id && !o.force) return { ok: false, why: "not_registered" };
    for (let attempt = 0; attempt < 2; attempt++) {
      const ts = String(await this.nextTs(st));
      const sig = signWithInstall(inst, g2LeaveSigMessage(inst.id, ts, sha256Hex(G2_LEAVE_BODY)));
      const res = await this.post("/v1/g2/leave", { "x-xw-install": inst.id, "x-xw-ts": ts, "x-xw-sig": sig }, G2_LEAVE_BODY);
      if (!res) return { ok: false, why: "network" };
      // a line signed just before the weekly rollover is refused as stale: sign again with a fresh ts, once
      if (res.status === 401 && attempt === 0 && res.text !== null && /"stale_week"/.test(res.text)) continue;
      if (res.status === 401) return { ok: false, why: "unauthorized" };
      if (res.status === 429) return { ok: false, why: "quota" };
      if (res.status === 503) return { ok: false, why: "busy" };
      if (res.status === 404) return { ok: false, why: "unavailable" };
      if (res.status !== 200 || res.text === null) return { ok: false, why: "bad_answer" };
      let o: Record<string, unknown>;
      try { o = JSON.parse(res.text); } catch { return { ok: false, why: "bad_answer" }; }
      if (!o || o.v !== 1 || !Number.isSafeInteger(o.removed) || (o.removed as number) < 0) return { ok: false, why: "bad_answer" };
      return { ok: true, removed: o.removed as number };
    }
    return { ok: false, why: "unauthorized" };
  }

  /** whether the brain has registered this home's install key (local state only) */
  static async isRegistered(home: string): Promise<boolean> { return (await readState(home)).registered !== null; }

  /** Send one summary body (already written to the sent log by the caller). */
  async check(body: string, sentHandles: ReadonlySet<string>): Promise<BrainResult> {
    const st = await readState(this.o.home);
    const reg = await this.ensureRegistered(st);
    if (reg) return { ok: false, why: reg };
    const inst = this.o.install;
    const ts = String(await this.nextTs(st));
    const sig = signWithInstall(inst, checkSigMessage(inst.id, ts, sha256Hex(body)));
    const res = await this.post("/v1/check", { "x-xw-install": inst.id, "x-xw-ts": ts, "x-xw-sig": sig }, body);
    if (!res) return { ok: false, why: "network" };
    if (res.status === 401) {
      st.registered = null; // re-register next time (the brain may have lost the key)
      await writeState(this.o.home, st);
      return { ok: false, why: "unauthorized" };
    }
    if (res.status === 429) return { ok: false, why: "quota" };
    if (res.status === 503) return { ok: false, why: "busy" };
    if (res.status === 400) return { ok: false, why: "refused" }; // a strict-schema refusal, e.g. a version released before the brain knew it
    if (res.status !== 200 || res.text === null) return { ok: false, why: "bad_answer" };
    const answer = verifyAnswer(res.text, body, sentHandles, this.o.endpoint.pub, this.now(), st.runs);
    if (!answer) return { ok: false, why: "bad_answer" };
    st.runs = [...st.runs, answer.run].slice(-RECENT_RUNS);
    await writeState(this.o.home, st);
    if (answer.mode !== "online") return { ok: false, why: "busy" };
    return { ok: true, answer };
  }
}
