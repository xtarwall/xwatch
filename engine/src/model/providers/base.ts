/**
 * F8: the shared shape of a real model-provider adapter (one subclass per vendor: anthropic.ts, openai.ts, google.ts).
 *
 * Rules every vendor adapter keeps:
 *   • the key lives in a #private field: it is never enumerable, never in JSON.stringify / util.inspect of a config,
 *     never in a log line, never in an error message (errors carry the HTTP status + a mapped kind, never the body);
 *   • outbound only to the vendor's fixed host. A different base URL is accepted ONLY as a constructor option and only
 *     when it is a loopback test server (http://127.0.0.1:<port>); the env factory never passes one;
 *   • no redirects (fetch `redirect: "error"`), a 60 s timeout, a request-size cap, a response-size cap;
 *   • only `system` and `prompt` go on the wire, never the routing hint, org, target or any id;
 *   • nothing is kept after the call returns (no prompt or response is stored by the adapter);
 *   • a refusal is returned as `refused: true` (billed, the router tries the next adapter); 429, 5xx, 3xx, timeouts
 *     and network errors throw, which the router treats as a provider error and falls back;
 *   • the per-call estimate (the router's money gate, checked BEFORE the call) is an upper bound: input tokens are
 *     bounded by the UTF-8 byte length of system + prompt (+ overhead) and output by max output tokens, priced from
 *     the dated table and rounded UP to whole cents. The real cost comes from the usage tokens the vendor returns;
 *     a reply with no usable usage is charged the estimate, never 0.
 */
import type { ModelAdapter, ModelKind, ModelRequest, ModelResult } from "../router.ts";
import { centsFor, type ModelPrice, type Vendor } from "./prices.ts";

export const DEFAULT_TIMEOUT_MS = 60_000;
/** system + prompt, UTF-8 bytes. Also keeps every request inside the short-context price tiers (<= 272K tokens). */
export const MAX_REQUEST_BYTES = 256 * 1024;
/** the whole JSON body (escaping can grow the text; Codex review). */
export const MAX_BODY_BYTES = 2 * MAX_REQUEST_BYTES + 16 * 1024;
export const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
export const DEFAULT_MAX_OUTPUT_TOKENS = 4096;
/** per-request framing tokens added to the byte bound (role markers, system wrapper). */
const INPUT_OVERHEAD_TOKENS = 64;

export type ProviderErrorKind = "rate_limit" | "server" | "auth" | "bad_request" | "redirect" | "timeout" | "network" | "bad_response" | "too_large" | "key_in_prompt";

/** A provider failure. The message is built from the vendor name, status and kind ONLY (never the response body,
 *  which can echo part of the key, and never the URL). */
export class ModelProviderError extends Error {
  readonly status: number | undefined;
  readonly kind: ProviderErrorKind;
  constructor(vendor: Vendor, kind: ProviderErrorKind, status?: number) {
    super(`${vendor}: ${status !== undefined ? `HTTP ${status} ` : ""}(${kind})`);
    this.name = "ModelProviderError";
    this.kind = kind;
    this.status = status;
  }
}

/** What a vendor's reply parses to. `inputTokens`/`outputTokens` undefined = usage missing (charged the estimate). */
export interface ParsedReply { text: string; refused: boolean; inputTokens?: number; outputTokens?: number }

export interface VendorAdapterOptions {
  model: string;
  tier: "cheap" | "frontier";
  apiKey: string;
  price: ModelPrice;
  maxOutputTokens?: number;
  timeoutMs?: number;
  /** tests only: a loopback fake server (http://127.0.0.1:<port>). Anything else is refused. */
  baseUrl?: string;
}

const LOOPBACK = /^http:\/\/127\.0\.0\.1:\d{1,5}$/;

const tokenCount = (v: unknown): number | undefined => (typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : undefined);
export { tokenCount };

export abstract class VendorAdapter implements ModelAdapter {
  abstract readonly vendor: Vendor;
  readonly name: string;
  readonly kind: ModelKind;
  readonly hasKey = true;
  readonly model: string;
  readonly price: ModelPrice;
  readonly maxOutputTokens: number;
  protected readonly timeoutMs: number;
  protected readonly origin: string;
  #key: string;

  constructor(vendor: Vendor, defaultOrigin: string, o: VendorAdapterOptions) {
    if (typeof o.apiKey !== "string" || o.apiKey.trim() === "") throw new Error(`${vendor}: no API key (spend is gated)`);
    if (o.baseUrl !== undefined && o.baseUrl !== defaultOrigin && !LOOPBACK.test(o.baseUrl)) {
      throw new Error(`${vendor}: base URL must be the vendor's own host`);
    }
    const mot = o.maxOutputTokens ?? DEFAULT_MAX_OUTPUT_TOKENS;
    if (!Number.isInteger(mot) || mot < 16 || mot > 64_000) throw new Error(`${vendor}: maxOutputTokens must be an integer 16..64000`);
    this.name = `${vendor}:${o.model}`;
    // the router routes "open-weight" cheap-first; the cheap tier uses that kind even for a closed cheap model.
    this.kind = o.tier === "cheap" ? "open-weight" : "frontier";
    this.model = o.model;
    this.price = o.price;
    this.maxOutputTokens = mot;
    this.timeoutMs = o.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.origin = o.baseUrl ?? defaultOrigin;
    this.#key = o.apiKey.trim();
  }

  /** worst case for one call at the request-size cap (display only; the router uses estimateFor). */
  get estimatedCents(): number {
    return Math.ceil(centsFor(this.price, MAX_REQUEST_BYTES + INPUT_OVERHEAD_TOKENS, this.maxOutputTokens));
  }

  /** the per-request upper bound, whole cents rounded up (checked and reserved by the router BEFORE the call). */
  estimateFor(req: ModelRequest): number {
    return Math.ceil(centsFor(this.price, inputBytes(req) + INPUT_OVERHEAD_TOKENS, this.maxOutputTokens));
  }

  protected abstract path(): string;
  protected abstract headers(key: string): Record<string, string>;
  protected abstract body(req: { system?: string; prompt: string }): unknown;
  protected abstract parse(json: unknown): ParsedReply;

  async complete(req: ModelRequest): Promise<ModelResult> {
    if (inputBytes(req) > MAX_REQUEST_BYTES) throw new ModelProviderError(this.vendor, "too_large");
    const key = this.#key;
    if ((req.system ?? "").includes(key) || req.prompt.includes(key)) throw new ModelProviderError(this.vendor, "key_in_prompt");
    // only system + prompt leave the process (never hint / ids)
    const wire = { system: req.system, prompt: req.prompt };
    const body = JSON.stringify(this.body(wire));
    if (Buffer.byteLength(body, "utf8") > MAX_BODY_BYTES) throw new ModelProviderError(this.vendor, "too_large");
    let res: Response;
    try {
      res = await fetch(this.origin + this.path(), {
        method: "POST",
        headers: { "content-type": "application/json", ...this.headers(key) },
        body,
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (e) {
      const n = (e as { name?: string; cause?: { name?: string } })?.name;
      throw new ModelProviderError(this.vendor, n === "TimeoutError" || n === "AbortError" ? "timeout" : "network");
    }
    if (res.status >= 300 && res.status < 400) { await discard(res); throw new ModelProviderError(this.vendor, "redirect", res.status); }
    if (res.status === 429) { await discard(res); throw new ModelProviderError(this.vendor, "rate_limit", 429); }
    if (res.status >= 500) { await discard(res); throw new ModelProviderError(this.vendor, "server", res.status); }
    if (res.status === 401 || res.status === 403) { await discard(res); throw new ModelProviderError(this.vendor, "auth", res.status); }
    if (res.status !== 200) { await discard(res); throw new ModelProviderError(this.vendor, "bad_request", res.status); }
    let json: unknown;
    try {
      json = JSON.parse(await readCapped(res, MAX_RESPONSE_BYTES));
    } catch (e) {
      if (e instanceof ModelProviderError) throw e;
      const n = (e as { name?: string })?.name;
      throw new ModelProviderError(this.vendor, n === "TimeoutError" || n === "AbortError" ? "timeout" : "bad_response", 200);
    }
    const p = this.parse(json);
    const costCents = p.inputTokens !== undefined && p.outputTokens !== undefined
      ? centsFor(this.price, p.inputTokens, p.outputTokens)
      : this.estimateFor(req); // usage missing: charge the bound, never 0
    return { text: p.refused ? "" : p.text, adapter: this.name, kind: this.kind, costCents, refused: p.refused || undefined };
  }

  /** never print the key (util.inspect / console.log of the adapter). */
  [Symbol.for("nodejs.util.inspect.custom")](): string { return `${this.constructor.name}(${this.name})`; }
  toJSON(): unknown { return { adapter: this.name, kind: this.kind }; }
}

function inputBytes(req: ModelRequest): number {
  return Buffer.byteLength(req.system ?? "", "utf8") + Buffer.byteLength(req.prompt, "utf8");
}

async function discard(res: Response): Promise<void> {
  try { await res.body?.cancel(); } catch { /* ignore */ }
}

async function readCapped(res: Response, cap: number): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.byteLength;
    if (n > cap) { try { await reader.cancel(); } catch { /* ignore */ } throw new Error("response too large"); }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}
