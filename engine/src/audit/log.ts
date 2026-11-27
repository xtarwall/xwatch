/**
 * Signed, hash-chained, append-only audit log (SEC-4).
 *
 * Every action the engine takes is recorded as an event that is:
 *  - hash-chained: this_hash = sha256(prev_hash ‖ canonical(event)), so any
 *    insertion, deletion or edit anywhere in the chain is detectable;
 *  - signed with Ed25519 over this_hash, so an owner/auditor can verify the log
 *    was produced by the holder of the signing key and not forged.
 *
 * The database makes the table append-only (a trigger blocks UPDATE/DELETE); this
 * module makes the content tamper-evident. Neither trusts the other.
 */
import {
  createHash,
  generateKeyPairSync,
  sign as edSign,
  verify as edVerify,
  type KeyObject,
} from "node:crypto";

export interface AuditInput {
  orgId: string;
  runId?: string | null;
  action: string;
  payload: unknown;
}
export interface AuditRecord extends AuditInput {
  seq: number;
  prevHash: string; // hex ("" for the genesis event)
  thisHash: string; // hex
  signature: string; // hex (Ed25519)
  /** hash scheme: 1 = payload hashed inline (rows sealed before 0006); 2 = payload
   *  hashed through payloadDigest (PW-04 retention). Absent = 1. */
  hashVersion?: 1 | 2;
  /** v2: hex sha256(canonical(payload)). Kept when the payload is compacted. */
  payloadDigest?: string | null;
  /** retention removed the payload; only seq, links, hashes, digest and signature remain. */
  compacted?: boolean;
}

/** The scheme every new event is sealed with. */
export const HASH_VERSION = 2 as const;

/** Deterministic JSON — stable key order — so the hash is reproducible. */
export function canonical(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  const keys = Object.keys(v as Record<string, unknown>).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical((v as any)[k])).join(",") + "}";
}

/** v2 payload digest: hex sha256 of the canonical payload. Computed in TS only
 *  (jsonb does not keep canonical()'s key order, so SQL must never recompute it). */
export function payloadDigest(payload: unknown): string {
  return createHash("sha256").update(canonical(payload ?? null)).digest("hex");
}

/** v1 (pre-0006): this_hash = sha256(prev ‖ canonical({seq, orgId, runId, action, payload})). */
function hashV1(prevHex: string, seq: number, inp: AuditInput): string {
  const body = canonical({ seq, orgId: inp.orgId, runId: inp.runId ?? null, action: inp.action, payload: inp.payload });
  return createHash("sha256").update(prevHex, "hex").update(body).digest("hex");
}

/** v2: this_hash = sha256(prev ‖ canonical({v:2, seq, orgId, runId, action, payloadDigest})).
 *  The payload enters only through its digest, so an event whose payload was later
 *  compacted still has every other field bound to its hash and signature. */
function hashV2(prevHex: string, seq: number, inp: Omit<AuditInput, "payload">, digest: string): string {
  const body = canonical({ v: 2, seq, orgId: inp.orgId, runId: inp.runId ?? null, action: inp.action, payloadDigest: digest });
  return createHash("sha256").update(prevHex, "hex").update(body).digest("hex");
}

function seal(signingKey: KeyObject, prev: string, seq: number, inp: AuditInput): AuditRecord {
  const digest = payloadDigest(inp.payload);
  const thisHash = hashV2(prev, seq, inp, digest);
  const signature = edSign(null, Buffer.from(thisHash, "hex"), signingKey).toString("hex");
  return { ...inp, runId: inp.runId ?? null, seq, prevHash: prev, thisHash, signature, hashVersion: HASH_VERSION, payloadDigest: digest };
}

export class AuditLog {
  private seq = 0;
  private prevHash = ""; // genesis
  private signingKey: KeyObject;
  private records: AuditRecord[] = [];
  constructor(signingKey: KeyObject) {
    this.signingKey = signingKey;
  }

  static newKeypair() {
    return generateKeyPairSync("ed25519");
  }

  /** Append an event; returns the sealed record. Monotonic per log instance. */
  append(inp: AuditInput): AuditRecord {
    const seq = ++this.seq;
    const rec = seal(this.signingKey, this.prevHash, seq, inp);
    this.prevHash = rec.thisHash;
    this.records.push(rec);
    return rec;
  }

  /** The sealed records appended so far, in order — for persistence and for
   *  verifyChain(). A copy, so a caller cannot mutate the chain. */
  all(): AuditRecord[] {
    return [...this.records];
  }
}

/** The head of an org's persisted chain: the last seq and its hash (hex). */
export interface ChainHead {
  seq: number;
  thisHash: string;
}

/** The raw content of one event, before it is sealed onto a chain. */
export interface AuditEventInput {
  runId?: string | null;
  action: string;
  payload: unknown;
}

/**
 * Seal a batch of events onto an org's EXISTING chain (or genesis when head is
 * null), producing per-org records whose seq continues from the head.
 *
 * The DB enforces UNIQUE(org_id, seq) and the design is one tamper-evident
 * ledger per org — so a run's in-memory AuditLog (which restarts at seq 1) is a
 * buffer; the authoritative chain is sealed here against the org's real head at
 * persist time. Uses the same hash+sign as AuditLog.append, so verifyChain holds.
 */
export function sealEvents(
  signingKey: KeyObject,
  orgId: string,
  head: ChainHead | null,
  events: AuditEventInput[],
): AuditRecord[] {
  let seq = head ? head.seq : 0;
  let prev = head ? head.thisHash : "";
  const out: AuditRecord[] = [];
  for (const e of events) {
    seq += 1;
    const rec = seal(signingKey, prev, seq, { orgId, runId: e.runId ?? null, action: e.action, payload: e.payload });
    out.push(rec);
    prev = rec.thisHash;
  }
  return out;
}

/** What a chain walk found. `break` is the first failure (null = intact). */
export interface ChainReport {
  break: string | null;
  events: number;
  /** v2 events whose payload retention removed (a contiguous prefix of the v2 events). */
  compacted: number;
  /** events whose payload was re-hashed and matched. */
  contentChecked: number;
  /** true when signatures were checked (a public key was given). */
  signaturesChecked: boolean;
}

const HEX64 = /^[0-9a-f]{64}$/;

/** The sha256 shown for an event's payload where the payload itself is withheld (viewer
 *  ledger, evidence pack): the STORED payloadDigest for a compacted event (null if it has
 *  none: never the hash of `{}`), else sha256(canonical(payload)) — which equals the v2
 *  payloadDigest, so full and compacted events match the full ledger alike. */
export function ledgerPayloadSha256(e: { payload?: unknown; payloadDigest?: string | null; compacted?: boolean }): string | null {
  if (e.compacted === true) return typeof e.payloadDigest === "string" && HEX64.test(e.payloadDigest) ? e.payloadDigest : null;
  return createHash("sha256").update(canonical(e.payload ?? {})).digest("hex");
}

/** What every surface reports about a chain (API, evidence pack, CLI): never a bare
 *  "valid" — how many events were content-checked, how many were compacted (their
 *  payload is gone: only link, metadata hash and signature were checked), and any break. */
export interface ChainSummary {
  events: number; contentChecked: number; compacted: number; break: string | null; signaturesChecked: boolean;
}
export function chainSummary(records: AuditRecord[], publicKey: KeyObject | null): ChainSummary {
  const r = inspectChain(records, publicKey);
  return { events: r.events, contentChecked: r.contentChecked, compacted: r.compacted, break: r.break, signaturesChecked: r.signaturesChecked };
}
/** one line for people: "12 events: 9 content-checked, 3 compacted (payload removed by retention), signatures checked". */
export function chainSummaryLine(s: ChainSummary): string {
  const sig = s.signaturesChecked ? "signatures checked" : "signatures NOT checked (no public key)";
  const head = `${s.events} events: ${s.contentChecked} content-checked, ${s.compacted} compacted (payload removed by retention), ${sig}`;
  return s.break ? `${head}; BROKEN: ${s.break}` : head;
}
/** what a compacted event may carry as its payload: nothing (the store maps NULL to {}). */
const isEmptyPayload = (p: unknown) =>
  p === null || p === undefined || (typeof p === "object" && !Array.isArray(p) && Object.keys(p as object).length === 0);

/**
 * Walk a chain: seq runs 1..n, each event links to the previous hash, and per event:
 *  - full v1: hash recomputed from the inline payload;
 *  - full v2: the payload digest is recomputed, then the hash from the metadata + digest;
 *  - compacted v2: the hash is recomputed from the metadata + the kept digest (the payload
 *    itself is gone, so it is reported as compacted, never as content-checked);
 *  - compacted v1: a BREAK. v1 hashed the payload inline, so nothing could bind its
 *    metadata; retention never compacts v1 events (0006), and accepting one would let a
 *    compacted v2 event be relabelled v1 to dodge the metadata check (Codex review).
 * Structural rules: no v1 event after a v2 one (no downgrade); compacted events form a
 * prefix of the v2 events (retention compacts the oldest; a compacted event after a full
 * v2 one means someone hid a newer event); a compacted event carries no payload. With a
 * public key, every signature over this_hash is
 * checked too, compacted ones included.
 */
export function inspectChain(records: AuditRecord[], publicKey: KeyObject | null): ChainReport {
  const rep: ChainReport = { break: null, events: records.length, compacted: 0, contentChecked: 0, signaturesChecked: !!publicKey };
  const fail = (m: string) => ({ ...rep, break: m });
  let prev = "";
  let sawV2 = false, sawFull = false;
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    if (r.seq !== i + 1) return fail(`seq gap at index ${i}: expected ${i + 1}, got ${r.seq}`);
    if (r.prevHash !== prev) return fail(`broken link at seq ${r.seq}`);
    const v = r.hashVersion ?? 1;
    if (v !== 1 && v !== 2) return fail(`unknown hash version at seq ${r.seq}`);
    if (v === 1 && sawV2) return fail(`hash version downgrade at seq ${r.seq}`);
    if (v === 2) sawV2 = true;
    if (typeof r.thisHash !== "string" || !HEX64.test(r.thisHash)) return fail(`malformed hash at seq ${r.seq}`);
    if (r.compacted === true) {
      if (v !== 2) return fail(`compacted v1 event at seq ${r.seq}: its metadata cannot be verified`);
      if (sawFull) return fail(`compacted event after a full one at seq ${r.seq}`);
      if (!isEmptyPayload(r.payload)) return fail(`compacted event still carries a payload at seq ${r.seq}`);
      if (typeof r.payloadDigest !== "string" || !HEX64.test(r.payloadDigest)) return fail(`compacted event without a payload digest at seq ${r.seq}`);
      if (hashV2(prev, r.seq, r, r.payloadDigest) !== r.thisHash) return fail(`metadata tampered at seq ${r.seq}`);
      rep.compacted++;
    } else {
      if (v === 2) sawFull = true;
      if (v === 2) {
        const d = payloadDigest(r.payload);
        if (r.payloadDigest !== d) return fail(`content tampered at seq ${r.seq}`);
        if (hashV2(prev, r.seq, r, d) !== r.thisHash) return fail(`content tampered at seq ${r.seq}`);
      } else if (hashV1(prev, r.seq, { orgId: r.orgId, runId: r.runId, action: r.action, payload: r.payload }) !== r.thisHash) {
        return fail(`content tampered at seq ${r.seq}`);
      }
      rep.contentChecked++;
    }
    if (publicKey) {
      let ok = false;
      try { ok = edVerify(null, Buffer.from(r.thisHash, "hex"), publicKey, Buffer.from(String(r.signature), "hex")); } catch { ok = false; }
      if (!ok) return fail(`bad signature at seq ${r.seq}`);
    }
    prev = r.thisHash;
  }
  return rep;
}

/**
 * Verify a full chain against a public key. Returns the first break, or null if
 * the chain is intact, correctly linked, and every signature is valid. Compacted
 * events pass when their link, (v2) metadata hash and signature hold; use
 * inspectChain() to see how many were compacted.
 */
export function verifyChain(records: AuditRecord[], publicKey: KeyObject): string | null {
  return inspectChain(records, publicKey).break;
}

/**
 * The structural half of verifyChain, for when no public key is at hand (PW-04
 * export without DH_AUDIT_PUBKEY_FILE): seq, links, and each hash against its
 * content (or, compacted, its kept metadata). It does NOT prove who wrote the
 * chain (no signature check); returns the first break, or null.
 */
export function verifyChainLinks(records: AuditRecord[]): string | null {
  return inspectChain(records, null).break;
}
