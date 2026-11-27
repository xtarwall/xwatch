/**
 * F8: build the real model adapters from the user's environment (Xtarwall Watch and `dh a2a serve`; the user's OWN key,
 * so a Watch call costs Xtarwall nothing). With no key the list is empty and every call stays on the offline mock.
 *
 * Env (names only are ever reported; values are never logged, echoed or put in an error):
 *   XTARWALL_MODEL_CHEAP / XTARWALL_MODEL_FRONTIER   "[vendor:]model", e.g. "claude-haiku-5-5" or "openai:gpt-5-nano".
 *       The vendor is inferred from the prefix (claude- → anthropic, gpt- / o<digit> → openai, gemini- → google).
 *       Groq is never inferred: its ids look like "openai/gpt-oss-20b", so write "groq:openai/gpt-oss-20b". A "/" in a
 *       model id is accepted ONLY with the groq: prefix (one "org/model" segment; other vendors put the id in a URL path).
 *       A tier left unset takes the default of the other tier's vendor; both unset = the defaults of the first vendor
 *       that has its own key (anthropic, openai, google, groq).
 *   XTARWALL_MODEL_CHEAP_PRICE / XTARWALL_MODEL_FRONTIER_PRICE   "<in $/1M>,<out $/1M>": a price for a model the dated
 *       table does not know. Without it an unknown model is refused (no price = no paid call).
 *   Keys, files preferred: ANTHROPIC_API_KEY_FILE / OPENAI_API_KEY_FILE / GEMINI_API_KEY_FILE / GROQ_API_KEY_FILE (absolute
 *       paths), then ANTHROPIC_API_KEY / OPENAI_API_KEY / GEMINI_API_KEY / GROQ_API_KEY, then the vendor-neutral XTARWALL_MODEL_KEY_FILE or
 *       DH_MODEL_API_KEY, used only when every configured tier names the SAME vendor (a key is never sent to another
 *       vendor's host).
 *   XTARWALL_MODEL_MAX_OUTPUT_TOKENS   output cap per call (default 4096); it also sizes the per-call estimate.
 * There is deliberately NO base-URL variable: the hosts are fixed in the adapters.
 */
import type { ModelAdapter } from "./router.ts";
import { AnthropicAdapter } from "./providers/anthropic.ts";
import { OpenAIAdapter } from "./providers/openai.ts";
import { GeminiAdapter } from "./providers/google.ts";
import { GroqAdapter } from "./providers/groq.ts";
import type { VendorAdapter, VendorAdapterOptions } from "./providers/base.ts";
import { DEFAULT_MODELS, parsePriceOverride, priceOf, type ModelPrice, type Vendor } from "./providers/prices.ts";

export class ModelConfigError extends Error {}

// groq last: the "first vendor with its own key" default order for existing users is unchanged
const VENDORS: Vendor[] = ["anthropic", "openai", "google", "groq"];
const KEY_FILE_VAR: Record<Vendor, string> = { anthropic: "ANTHROPIC_API_KEY_FILE", openai: "OPENAI_API_KEY_FILE", google: "GEMINI_API_KEY_FILE", groq: "GROQ_API_KEY_FILE" };
const KEY_ENV_VAR: Record<Vendor, string> = { anthropic: "ANTHROPIC_API_KEY", openai: "OPENAI_API_KEY", google: "GEMINI_API_KEY", groq: "GROQ_API_KEY" };
const GENERIC_FILE = "XTARWALL_MODEL_KEY_FILE";
const GENERIC_ENV = "DH_MODEL_API_KEY";

/** every variable whose PRESENCE marks "the user brought a model key" (status lists the names, never a value). */
export const MODEL_KEY_VARS = [GENERIC_FILE, GENERIC_ENV, ...VENDORS.flatMap((v) => [KEY_FILE_VAR[v], KEY_ENV_VAR[v]])] as const;

type Tier = "cheap" | "frontier";
export interface TierView { tier: Tier; vendor: Vendor; model: string; adapter: string; keyFrom: string; price: { inUsdPerM: number; outUsdPerM: number; source: string; readOn: string }; maxOutputTokens: number }
export interface ModelSetup {
  adapters: ModelAdapter[];
  /** what status shows: vendor, model, price source, which VARIABLE the key came from. Never the key. */
  tiers: TierView[];
  keyVars: string[];
  warnings: string[];
}

type Env = Record<string, string | undefined>;
const set = (env: Env, k: string) => typeof env[k] === "string" && env[k]!.trim() !== "";

export function vendorOf(model: string): Vendor | undefined {
  if (model.startsWith("claude-")) return "anthropic";
  if (model.startsWith("gpt-") || /^o\d/.test(model)) return "openai";
  if (model.startsWith("gemini-")) return "google";
  return undefined;
}

function parseSpec(spec: string, what: string): { vendor: Vendor; model: string } {
  const m = /^(?:(anthropic|openai|google|groq):)?([A-Za-z0-9][A-Za-z0-9._\-]{0,99}(?:\/[A-Za-z0-9][A-Za-z0-9._\-]{0,99})?)$/.exec(spec);
  if (!m) throw new ModelConfigError(`${what} must be "[vendor:]model" (vendor anthropic, openai, google or groq)`);
  const model = m[2]!;
  // "/" only for Groq ("org/model" ids, sent in the JSON body). Google puts the model in its URL path, and a bare or
  // openai:-prefixed "openai/gpt-oss-20b" must never be sent to OpenAI by mistake.
  if (model.includes("/")) {
    if (m[1] !== "groq") throw new ModelConfigError(`${what}: "${model}" looks like a Groq model id; write it as groq:${model}`);
    if (model.split("/").some((seg) => seg === "." || seg === ".." || /^\.+$/.test(seg))) throw new ModelConfigError(`${what}: bad model id`);
  }
  const vendor = (m[1] as Vendor | undefined) ?? vendorOf(model);
  if (!vendor) throw new ModelConfigError(`${what}: cannot tell the vendor of "${model}"; write it as anthropic:<model>, openai:<model>, google:<model> or groq:<model>`);
  return { vendor, model };
}

async function readKeyFile(path: string, varName: string, readFile: (p: string) => Promise<string>): Promise<string> {
  if (!path.startsWith("/")) throw new ModelConfigError(`${varName} must be an absolute path`);
  let raw: string;
  try { raw = await readFile(path); } catch { throw new ModelConfigError(`${varName}: the key file could not be read`); }
  const k = raw.trim();
  if (k === "" || k.length > 4096 || /\s/.test(k)) throw new ModelConfigError(`${varName}: the key file must hold one key on one line`);
  return k;
}

const ADAPTERS: Record<Vendor, new (o: VendorAdapterOptions) => VendorAdapter> = { anthropic: AnthropicAdapter, openai: OpenAIAdapter, google: GeminiAdapter, groq: GroqAdapter };

export async function modelsFromEnv(
  env: Env,
  seams: { readFile?: (p: string) => Promise<string>; baseUrls?: Partial<Record<Vendor, string>>; timeoutMs?: number } = {},
): Promise<ModelSetup> {
  const readFile = seams.readFile ?? (async (p: string) => (await import("node:fs/promises")).readFile(p, "utf8"));
  const warnings: string[] = [];
  const keyVars = MODEL_KEY_VARS.filter((k) => set(env, k));

  let maxOutputTokens: number | undefined;
  if (set(env, "XTARWALL_MODEL_MAX_OUTPUT_TOKENS")) {
    const n = Number(env.XTARWALL_MODEL_MAX_OUTPUT_TOKENS!.trim());
    if (!Number.isInteger(n) || n < 16 || n > 64_000) throw new ModelConfigError("XTARWALL_MODEL_MAX_OUTPUT_TOKENS must be an integer 16..64000");
    maxOutputTokens = n;
  }

  const ownKey = (v: Vendor) => set(env, KEY_FILE_VAR[v]) || set(env, KEY_ENV_VAR[v]);
  const picked: Partial<Record<Tier, { vendor: Vendor; model: string }>> = {};
  if (set(env, "XTARWALL_MODEL_CHEAP")) picked.cheap = parseSpec(env.XTARWALL_MODEL_CHEAP!.trim(), "XTARWALL_MODEL_CHEAP");
  if (set(env, "XTARWALL_MODEL_FRONTIER")) picked.frontier = parseSpec(env.XTARWALL_MODEL_FRONTIER!.trim(), "XTARWALL_MODEL_FRONTIER");
  if (!picked.cheap && !picked.frontier) {
    const v = VENDORS.find(ownKey);
    if (!v) {
      if (set(env, GENERIC_FILE) || set(env, GENERIC_ENV)) warnings.push(`a vendor-neutral model key is set but no XTARWALL_MODEL_CHEAP / XTARWALL_MODEL_FRONTIER names a model: staying on the offline mock`);
      return { adapters: [], tiers: [], keyVars, warnings };
    }
    picked.cheap = { vendor: v, model: DEFAULT_MODELS[v].cheap };
    picked.frontier = { vendor: v, model: DEFAULT_MODELS[v].frontier };
  } else if (!picked.cheap) {
    picked.cheap = { vendor: picked.frontier!.vendor, model: DEFAULT_MODELS[picked.frontier!.vendor].cheap };
  } else if (!picked.frontier) {
    picked.frontier = { vendor: picked.cheap.vendor, model: DEFAULT_MODELS[picked.cheap.vendor].frontier };
  }
  const oneVendor = picked.cheap!.vendor === picked.frontier!.vendor;

  const keyCache = new Map<string, string>();
  const keyFor = async (v: Vendor): Promise<{ key: string; from: string } | undefined> => {
    const tryFile = async (name: string) => {
      if (!keyCache.has(name)) keyCache.set(name, await readKeyFile(env[name]!.trim(), name, readFile));
      return { key: keyCache.get(name)!, from: name };
    };
    if (set(env, KEY_FILE_VAR[v])) return tryFile(KEY_FILE_VAR[v]);
    if (set(env, KEY_ENV_VAR[v])) return { key: env[KEY_ENV_VAR[v]]!.trim(), from: KEY_ENV_VAR[v] };
    if (set(env, GENERIC_FILE) || set(env, GENERIC_ENV)) {
      if (!oneVendor) throw new ModelConfigError(`the cheap and frontier tiers name different vendors, so the vendor-neutral key (${GENERIC_FILE} / ${GENERIC_ENV}) cannot be used for ${v}: set ${KEY_FILE_VAR[v]}`);
      if (set(env, GENERIC_FILE)) return tryFile(GENERIC_FILE);
      return { key: env[GENERIC_ENV]!.trim(), from: GENERIC_ENV };
    }
    return undefined;
  };

  const adapters: ModelAdapter[] = [];
  const tiers: TierView[] = [];
  for (const tier of ["cheap", "frontier"] as const) {
    const { vendor, model } = picked[tier]!;
    const priceVar = tier === "cheap" ? "XTARWALL_MODEL_CHEAP_PRICE" : "XTARWALL_MODEL_FRONTIER_PRICE";
    let price: ModelPrice | undefined;
    try { price = set(env, priceVar) ? parsePriceOverride(env[priceVar]!, priceVar) : priceOf(vendor, model); } catch (e) { throw new ModelConfigError((e as Error).message); }
    if (!price) {
      throw new ModelConfigError(`no price for ${vendor}:${model} in the dated price table (an unpriced model is refused): pick a listed model or set ${priceVar}`);
    }
    const k = await keyFor(vendor);
    if (!k) { warnings.push(`${tier} tier (${vendor}:${model}): no key for ${vendor} (${KEY_FILE_VAR[vendor]} or ${KEY_ENV_VAR[vendor]}): tier off`); continue; }
    let a: VendorAdapter;
    try {
      a = new ADAPTERS[vendor]({ model, tier, apiKey: k.key, price, maxOutputTokens, baseUrl: seams.baseUrls?.[vendor], timeoutMs: seams.timeoutMs });
    } catch (e) { throw new ModelConfigError(String((e as Error).message)); }
    adapters.push(a);
    tiers.push({ tier, vendor, model, adapter: a.name, keyFrom: k.from, price: { inUsdPerM: price.inUsdPerM, outUsdPerM: price.outUsdPerM, source: price.source, readOn: price.readOn }, maxOutputTokens: a.maxOutputTokens });
  }
  return { adapters, tiers, keyVars, warnings };
}
