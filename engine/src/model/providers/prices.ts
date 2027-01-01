/**
 * F8: the dated model price table (US dollars per 1,000,000 tokens, standard tier, no batch, no cache discount).
 *
 * Every row was read from the vendor's own pricing page on PRICES_READ_ON (and matches the internal dated price
 * study of 27 Nov 2026). A model that is NOT in this table has no price, so its adapter is refused by the
 * router's money gate (an unpriced keyed adapter must never read as free) unless the user declares a price explicitly
 * (XTARWALL_MODEL_CHEAP_PRICE / XTARWALL_MODEL_FRONTIER_PRICE = "<in $/M>,<out $/M>", see factory.ts).
 *
 * Re-read the pages before relying on a row: prices change (Gemini 4 Carbon doubles on 1 Dec 2026; the table already
 * carries the 1 Dec price, the higher one, so a run is never under-budgeted).
 */

export type Vendor = "anthropic" | "openai" | "google" | "groq";
/** XW-MODEL: providers with NO row in this table and no default models. They are never auto-picked (only an explicit
 *  XTARWALL_MODEL_CHEAP / _FRONTIER names one) and are never priced here: the user declares the price, or the tier is
 *  refused. No price is ever invented for them. */
export type OpenProvider = "openai-compatible" | "ollama" | "azure-openai" | "vertex" | "bedrock";
export type ProviderId = Vendor | OpenProvider;

export interface ModelPrice {
  /** $ per 1M input tokens */
  inUsdPerM: number;
  /** $ per 1M output tokens (thinking / reasoning tokens are billed here) */
  outUsdPerM: number;
  /** a dearer rate once the prompt passes `overInputTokens` (Haiku 5.5: over 100k) */
  long?: { overInputTokens: number; inUsdPerM: number; outUsdPerM: number };
  /** the provider's own page the row was read from */
  source: string;
  /** the date the row was read (YYYY-MM-DD) */
  readOn: string;
  note?: string;
}

export const PRICES_READ_ON = "2026-11-27";

const ANTHROPIC_SRC = "https://platform.claude.com/docs/en/about-claude/pricing";
const OPENAI_SRC = "https://developers.openai.com/api/docs/pricing";
const OPENAI_LUNA_SRC = "https://developers.openai.com/api/docs/models/gpt-6-luna";
const GOOGLE_SRC = "https://aistudio.google.com/docs/pricing";
// Groq lists each model's price on its own model page (groq.com/pricing showed no gpt-oss rows on 2026-11-27).
const GROQ_SRC_20B = "https://console.groq.com/docs/model/openai/gpt-oss-20b";
const GROQ_SRC_120B = "https://console.groq.com/docs/model/openai/gpt-oss-120b";
const GROQ_UNIT = "per-1M unit inferred from the page's '13M / $1'-style figures";

export const PRICE_TABLE: Readonly<Record<Vendor, Readonly<Record<string, ModelPrice>>>> = Object.freeze({
  anthropic: Object.freeze({
    "claude-opus-5-5": { inUsdPerM: 4, outUsdPerM: 20, source: ANTHROPIC_SRC, readOn: PRICES_READ_ON },
    "claude-sonnet-5-5": { inUsdPerM: 2, outUsdPerM: 10, source: ANTHROPIC_SRC, readOn: PRICES_READ_ON },
    "claude-haiku-5-5": {
      inUsdPerM: 0.1, outUsdPerM: 0.5, long: { overInputTokens: 100_000, inUsdPerM: 0.5, outUsdPerM: 2.5 },
      source: ANTHROPIC_SRC, readOn: PRICES_READ_ON,
    },
  }),
  openai: Object.freeze({
    "gpt-6.2-astra": { inUsdPerM: 8, outUsdPerM: 40, source: OPENAI_SRC, readOn: PRICES_READ_ON, note: "short-context price (<=272K); the adapter's input cap keeps every request inside it" },
    "gpt-6-luna": {
      inUsdPerM: 0.1, outUsdPerM: 0.5, long: { overInputTokens: 272_000, inUsdPerM: 0.2, outUsdPerM: 0.75 },
      source: OPENAI_LUNA_SRC, readOn: "2027-01-02", note: "replaces gpt-5-nano, which OpenAI shut down on 11 Dec 2026",
    },
  }),
  google: Object.freeze({
    "gemini-4-carbon": { inUsdPerM: 4, outUsdPerM: 20, source: GOOGLE_SRC, readOn: PRICES_READ_ON, note: "the price from 1 Dec 2026 ($2/$10 until 30 Nov): the higher one is used" },
    "gemini-3.5-flash-lite": { inUsdPerM: 0.3, outUsdPerM: 2.5, source: GOOGLE_SRC, readOn: PRICES_READ_ON },
  }),
  groq: Object.freeze({
    "openai/gpt-oss-20b": { inUsdPerM: 0.075, outUsdPerM: 0.3, source: GROQ_SRC_20B, readOn: PRICES_READ_ON, note: GROQ_UNIT },
    "openai/gpt-oss-120b": { inUsdPerM: 0.15, outUsdPerM: 0.6, source: GROQ_SRC_120B, readOn: PRICES_READ_ON, note: GROQ_UNIT },
  }),
});

/** the model each tier uses when the user brought a key but named no model. */
export const DEFAULT_MODELS: Readonly<Record<Vendor, { cheap: string; frontier: string }>> = Object.freeze({
  anthropic: { cheap: "claude-haiku-5-5", frontier: "claude-opus-5-5" },
  openai: { cheap: "gpt-6-luna", frontier: "gpt-6.2-astra" },
  google: { cheap: "gemini-3.5-flash-lite", frontier: "gemini-4-carbon" },
  groq: { cheap: "openai/gpt-oss-20b", frontier: "openai/gpt-oss-120b" },
});

export function priceOf(vendor: Vendor, model: string): ModelPrice | undefined {
  return Object.hasOwn(PRICE_TABLE[vendor], model) ? PRICE_TABLE[vendor][model] : undefined;
}

/** "<in>,<out>" in $ per 1M tokens (a user override). Throws on anything else. */
export function parsePriceOverride(s: string, what: string, opts: { allowFree?: boolean } = {}): ModelPrice {
  const m = /^\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*$/.exec(s);
  if (!m) throw new Error(`${what} must be "<input $ per 1M tokens>,<output $ per 1M tokens>", e.g. "3,15"`);
  const inUsdPerM = Number(m[1]), outUsdPerM = Number(m[2]);
  // XW-MODEL: "0,0" is the USER's declaration that a model on THIS machine's loopback (Ollama, LM Studio, a local vLLM
  // or llama.cpp server) bills nothing. Never a default (a loopback URL can be a proxy to a paid API), never for a
  // remote endpoint, never for the four priced vendors.
  if (opts.allowFree && inUsdPerM === 0 && outUsdPerM === 0) return { inUsdPerM: 0, outUsdPerM: 0, source: `user declared free (${what}, loopback endpoint)`, readOn: "user" };
  // > 0: a zero price would read as free and let a real call skip the run budget
  if (!(inUsdPerM > 0 && outUsdPerM > 0 && inUsdPerM <= 1000 && outUsdPerM <= 1000)) throw new Error(`${what}: each price must be > 0 and <= 1000`);
  return { inUsdPerM, outUsdPerM, source: `user override (${what})`, readOn: "user" };
}

/** cents for a number of input and output tokens (fractional: the run meter rounds the run total UP). */
export function centsFor(p: ModelPrice, inputTokens: number, outputTokens: number): number {
  const tier = p.long && inputTokens > p.long.overInputTokens ? p.long : p;
  return ((inputTokens * tier.inUsdPerM + outputTokens * tier.outUsdPerM) / 1_000_000) * 100;
}
