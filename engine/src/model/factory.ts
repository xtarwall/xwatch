/**
 * F8: build the real model adapters from the user's environment (XWatch and `dh a2a serve`; the user's OWN key,
 * so a Watch call costs Xtarwall nothing). With no key the list is empty and every call stays on the offline mock.
 *
 * Env (names only are ever reported; values are never logged, echoed or put in an error):
 *   XTARWALL_MODEL_CHEAP / XTARWALL_MODEL_FRONTIER   "[vendor:]model", e.g. "claude-haiku-5-5" or "openai:gpt-6-luna".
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
 * The four vendors above keep fixed hosts (no base-URL variable reaches them).
 *
 * XW-MODEL (17 Dec 2026): any other provider, ONLY when a tier names it explicitly (never auto-picked, never inferred,
 * no default models, no dated prices: the tier needs XTARWALL_MODEL_*_PRICE or it is refused; a tier left unset takes the
 * SAME provider:model as the other tier). The generic key (XTARWALL_MODEL_KEY_FILE / DH_MODEL_API_KEY) is never used
 * for them, and no other vendor's key ever is.
 *   openai-compatible:<model>  XWATCH_MODEL_BASE_URL (required; https, or http to 127.0.0.1 / localhost / [::1]);
 *       key XWATCH_MODEL_API_KEY_FILE, then XWATCH_MODEL_API_KEY, else no key (a local server).
 *   ollama:<model>             XWATCH_OLLAMA_BASE_URL (default http://127.0.0.1:11434/v1); no key.
 *       A model on a loopback URL may be declared free with XTARWALL_MODEL_*_PRICE="0,0" (the user's declaration; a
 *       remote endpoint can never be "0,0").
 *   azure-openai:<deployment>  AZURE_OPENAI_ENDPOINT (https://<resource>.openai.azure.com), AZURE_OPENAI_API_VERSION
 *       (default 2024-10-21); key AZURE_OPENAI_API_KEY_FILE / AZURE_OPENAI_API_KEY (api-key header), else an Entra ID
 *       token AZURE_OPENAI_AD_TOKEN_FILE (read again before every call) / AZURE_OPENAI_AD_TOKEN (Bearer).
 *   vertex:<gemini model>      XWATCH_VERTEX_PROJECT or GOOGLE_CLOUD_PROJECT, XWATCH_VERTEX_LOCATION or
 *       GOOGLE_CLOUD_LOCATION (default global); token XWATCH_VERTEX_ACCESS_TOKEN_FILE (read again before every call) /
 *       XWATCH_VERTEX_ACCESS_TOKEN (e.g. `gcloud auth print-access-token`).
 *   bedrock:<modelId>          AWS_REGION or AWS_DEFAULT_REGION; AWS_BEARER_TOKEN_BEDROCK (a Bedrock API key), else
 *       AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY (+ AWS_SESSION_TOKEN), else the AWS_PROFILE (default "default") section
 *       of AWS_SHARED_CREDENTIALS_FILE or ~/.aws/credentials. credential_process and SSO are never run.
 *   Key and token files of these providers must be absolute paths and not readable by group or others (skipped on
 *   Windows, which has no such mode bits).
 */
import type { ModelAdapter } from "./router.ts";
import { AnthropicAdapter } from "./providers/anthropic.ts";
import { OpenAIAdapter } from "./providers/openai.ts";
import { GeminiAdapter } from "./providers/google.ts";
import { GroqAdapter } from "./providers/groq.ts";
import { OpenAICompatibleAdapter, OLLAMA_DEFAULT_BASE_URL } from "./providers/openai-compatible.ts";
import { AzureOpenAIAdapter } from "./providers/azure-openai.ts";
import { VertexAdapter } from "./providers/vertex.ts";
import { BedrockAdapter } from "./providers/bedrock.ts";
import { credentialsFromIni, type AwsCredentials } from "./providers/sigv4.ts";
import { checkUserEndpoint } from "./providers/endpoint.ts";
import type { VendorAdapter, VendorAdapterOptions } from "./providers/base.ts";
import { DEFAULT_MODELS, parsePriceOverride, priceOf, type ModelPrice, type OpenProvider, type ProviderId, type Vendor } from "./providers/prices.ts";
import { isAbsolute, join } from "node:path";

export class ModelConfigError extends Error {}

// groq last: the "first vendor with its own key" default order for existing users is unchanged
const VENDORS: Vendor[] = ["anthropic", "openai", "google", "groq"];
const KEY_FILE_VAR: Record<Vendor, string> = { anthropic: "ANTHROPIC_API_KEY_FILE", openai: "OPENAI_API_KEY_FILE", google: "GEMINI_API_KEY_FILE", groq: "GROQ_API_KEY_FILE" };
const KEY_ENV_VAR: Record<Vendor, string> = { anthropic: "ANTHROPIC_API_KEY", openai: "OPENAI_API_KEY", google: "GEMINI_API_KEY", groq: "GROQ_API_KEY" };
const GENERIC_FILE = "XTARWALL_MODEL_KEY_FILE";
const GENERIC_ENV = "DH_MODEL_API_KEY";

const OPEN_PROVIDERS: OpenProvider[] = ["openai-compatible", "ollama", "azure-openai", "vertex", "bedrock"];
/** XW-MODEL: model-specific key variables of the open providers (never AWS_ACCESS_KEY_ID & co: those are not model keys). */
const OPEN_KEY_VARS = [
  "XWATCH_MODEL_API_KEY_FILE", "XWATCH_MODEL_API_KEY", "AZURE_OPENAI_API_KEY_FILE", "AZURE_OPENAI_API_KEY",
  "AZURE_OPENAI_AD_TOKEN_FILE", "AZURE_OPENAI_AD_TOKEN", "XWATCH_VERTEX_ACCESS_TOKEN_FILE", "XWATCH_VERTEX_ACCESS_TOKEN",
  "AWS_BEARER_TOKEN_BEDROCK",
] as const;

/** every variable whose PRESENCE marks "the user brought a model key" (status lists the names, never a value). */
export const MODEL_KEY_VARS = [GENERIC_FILE, GENERIC_ENV, ...VENDORS.flatMap((v) => [KEY_FILE_VAR[v], KEY_ENV_VAR[v]]), ...OPEN_KEY_VARS] as const;

type Tier = "cheap" | "frontier";
export interface TierView { tier: Tier; vendor: ProviderId; model: string; adapter: string; keyFrom: string; price: { inUsdPerM: number; outUsdPerM: number; source: string; readOn: string }; maxOutputTokens: number }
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

const isOpen = (p: ProviderId): p is OpenProvider => (OPEN_PROVIDERS as string[]).includes(p);
// XW-MODEL model ids. openai-compatible / ollama ids go in the JSON body only ("org/model", "hf.co/org/model:tag",
// "llama3.1:8b"). bedrock, vertex and azure-openai ids go in a URL path, so they keep a strict charset (no "/").
const OPEN_MODEL: Record<OpenProvider, RegExp> = {
  "openai-compatible": /^[A-Za-z0-9][A-Za-z0-9._:\-]{0,99}(?:\/[A-Za-z0-9][A-Za-z0-9._:\-]{0,99}){0,3}$/,
  ollama: /^[A-Za-z0-9][A-Za-z0-9._:\-]{0,99}(?:\/[A-Za-z0-9][A-Za-z0-9._:\-]{0,99}){0,3}$/,
  "azure-openai": /^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$/,
  vertex: /^[a-z0-9][a-z0-9.\-]{0,80}$/,
  bedrock: /^[A-Za-z0-9][A-Za-z0-9._:\-]{0,199}$/,
};
const SPEC_HELP = `"[provider:]model" (provider anthropic, openai, google, groq, openai-compatible, ollama, azure-openai, vertex or bedrock)`;

function parseSpec(spec: string, what: string): { vendor: ProviderId; model: string } {
  // an open provider must be named; the prefix is split at the FIRST ":" only (ollama tags and bedrock ids hold ":")
  const c = spec.indexOf(":");
  const prefix = c > 0 ? spec.slice(0, c) : "";
  if ((OPEN_PROVIDERS as string[]).includes(prefix)) {
    const p = prefix as OpenProvider, model = spec.slice(c + 1);
    if (!OPEN_MODEL[p].test(model) || model.split(/[/:]/).some((seg) => /^\.+$/.test(seg))) throw new ModelConfigError(`${what}: "${p}:" needs a model id of letters, digits and . _ - ${p === "openai-compatible" || p === "ollama" ? ": /" : p === "bedrock" ? ":" : ""} only`);
    return { vendor: p, model };
  }
  const m = /^(?:(anthropic|openai|google|groq):)?([A-Za-z0-9][A-Za-z0-9._\-]{0,99}(?:\/[A-Za-z0-9][A-Za-z0-9._\-]{0,99})?)$/.exec(spec);
  if (!m) throw new ModelConfigError(`${what} must be ${SPEC_HELP}`);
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
  if (!isAbsolute(path)) throw new ModelConfigError(`${varName} must be an absolute path`);
  let raw: string;
  try { raw = await readFile(path); } catch { throw new ModelConfigError(`${varName}: the key file could not be read`); }
  const k = raw.trim();
  if (k === "" || k.length > 4096 || /\s/.test(k)) throw new ModelConfigError(`${varName}: the key file must hold one key on one line`);
  return k;
}

const ADAPTERS: Record<Vendor, new (o: VendorAdapterOptions) => VendorAdapter> = { anthropic: AnthropicAdapter, openai: OpenAIAdapter, google: GeminiAdapter, groq: GroqAdapter };

export async function modelsFromEnv(
  env: Env,
  seams: ModelSeams = {},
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
  const picked: Partial<Record<Tier, { vendor: ProviderId; model: string; copied?: boolean }>> = {};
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
    const f = picked.frontier!;
    // XW-MODEL: an open provider has no default models: the unset tier runs the SAME model
    picked.cheap = isOpen(f.vendor) ? { ...f, copied: true } : { vendor: f.vendor, model: DEFAULT_MODELS[f.vendor].cheap };
  } else if (!picked.frontier) {
    const ch = picked.cheap;
    picked.frontier = isOpen(ch.vendor) ? { ...ch, copied: true } : { vendor: ch.vendor, model: DEFAULT_MODELS[ch.vendor].frontier };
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
    if (isOpen(vendor)) {
      // a tier that copied the other tier's model also takes its price, unless it has its own
      const otherPriceVar = tier === "cheap" ? "XTARWALL_MODEL_FRONTIER_PRICE" : "XTARWALL_MODEL_CHEAP_PRICE";
      const pv = picked[tier]!.copied && !set(env, priceVar) ? otherPriceVar : priceVar;
      const built = await openTier(env, seams, readFile, tier, vendor, model, pv, maxOutputTokens, warnings);
      if (built) { adapters.push(built.adapter); tiers.push(built.view); }
      continue;
    }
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

export interface ModelSeams {
  readFile?: (p: string) => Promise<string>;
  /** tests: the file mode check of the open providers' key files (default fs.stat). */
  stat?: (p: string) => Promise<{ mode: number }>;
  /** tests: "win32" skips the mode check (Windows has no Unix mode bits). */
  platform?: string;
  /** tests: the home directory for ~/.aws/credentials. */
  homedir?: string;
  /** tests only: loopback fake servers (http://127.0.0.1:<port>) per provider. */
  baseUrls?: Partial<Record<ProviderId, string>>;
  timeoutMs?: number;
}

/** below this many $ per 1M tokens (in or out), a remote endpoint's declared price gets a status warning. */
export const LOW_PRICE_USD_PER_M = 0.01;
/** a key / token / credentials file exists but other users can read it (kept apart from "missing" for the warning). */
export class SecretFileTooOpenError extends ModelConfigError {}
const SECRET_FILE_MAX = 64 * 1024;

/** XW-MODEL: read a key / token / credentials file: absolute path, not group- or world-readable (except on win32).
 *  Real filesystem: opened ONCE with O_NOFOLLOW (a symbolic link is refused) and O_NONBLOCK (a FIFO cannot hang
 *  startup); the checks (regular file, mode, size <= 64 KB) run on that descriptor and the bytes come from it, so there
 *  is no gap between the check and the read; at most 64 KB + 1 bytes are ever read. Tests inject `readFile` / `stat`. */
async function readSecretFile(path: string, varName: string, readFile: (p: string) => Promise<string>, seams: ModelSeams, multiline = false): Promise<string> {
  if (!isAbsolute(path)) throw new ModelConfigError(`${varName} must be an absolute path`);
  const win = (seams.platform ?? process.platform) === "win32";
  const tooOpen = () => new SecretFileTooOpenError(`${varName}: the file is readable by other users; run: chmod 600 on it`);
  const tooLarge = () => new ModelConfigError(`${varName}: the file is too large`);
  let raw: string;
  if (seams.readFile || seams.stat) {
    if (!win) {
      let mode: number;
      try { mode = (await (seams.stat ?? (async (p: string) => (await import("node:fs/promises")).stat(p)))(path)).mode; } catch { throw new ModelConfigError(`${varName}: the file could not be read`); }
      if ((mode & 0o077) !== 0) throw tooOpen();
    }
    try { raw = await readFile(path); } catch { throw new ModelConfigError(`${varName}: the file could not be read`); }
    if (raw.length > SECRET_FILE_MAX) throw tooLarge();
  } else {
    const { open } = await import("node:fs/promises");
    const { constants: C } = await import("node:fs");
    let fh: Awaited<ReturnType<typeof open>>;
    try { fh = await open(path, C.O_RDONLY | (C.O_NOFOLLOW ?? 0) | (C.O_NONBLOCK ?? 0)); } catch {
      throw new ModelConfigError(`${varName}: the file could not be read (missing, unreadable or a symbolic link)`);
    }
    try {
      const st = await fh.stat();
      if (!st.isFile()) throw new ModelConfigError(`${varName}: not a regular file`);
      if (!win && (st.mode & 0o077) !== 0) throw tooOpen();
      if (st.size > SECRET_FILE_MAX) throw tooLarge();
      const buf = Buffer.alloc(SECRET_FILE_MAX + 1);
      let n = 0;
      for (;;) {
        const { bytesRead } = await fh.read(buf, n, buf.length - n, n);
        if (bytesRead === 0) break;
        n += bytesRead;
        if (n > SECRET_FILE_MAX) throw tooLarge();
      }
      raw = buf.subarray(0, n).toString("utf8");
    } catch (e) {
      throw e instanceof ModelConfigError ? e : new ModelConfigError(`${varName}: the file could not be read`);
    } finally { await fh.close(); }
  }
  if (multiline) return raw;
  const k = raw.trim();
  if (k === "" || k.length > 8192 || /\s/.test(k)) throw new ModelConfigError(`${varName}: the file must hold one key or token on one line`);
  return k;
}

const val = (env: Env, ...names: string[]): { v: string; from: string } | undefined => {
  for (const n of names) if (set(env, n)) return { v: env[n]!.trim(), from: n };
  return undefined;
};

/** one tier of an open provider, or undefined (tier off, with a warning) when its credentials are absent. */
async function openTier(
  env: Env, seams: ModelSeams, readFile: (p: string) => Promise<string>, tier: Tier, vendor: OpenProvider, model: string,
  priceVar: string, maxOutputTokens: number | undefined, warnings: string[],
): Promise<{ adapter: VendorAdapter; view: TierView } | undefined> {
  const common = { model, tier, maxOutputTokens, baseUrl: seams.baseUrls?.[vendor], timeoutMs: seams.timeoutMs };
  const secretFile = (name: string) => readSecretFile(env[name]!.trim(), name, readFile, seams);
  const fail = (e: unknown): never => { throw e instanceof ModelConfigError ? e : new ModelConfigError(String((e as Error).message)); };

  // price first: no price = refused before any credential is read. "0,0" only for a loopback endpoint.
  let loopback = false;
  let endpoint: string | undefined;
  if (vendor === "openai-compatible" || vendor === "ollama") {
    const ep = vendor === "ollama" ? (val(env, "XWATCH_OLLAMA_BASE_URL")?.v ?? OLLAMA_DEFAULT_BASE_URL) : val(env, "XWATCH_MODEL_BASE_URL")?.v;
    if (!ep) throw new ModelConfigError(`${tier} tier (openai-compatible:${model}) needs XWATCH_MODEL_BASE_URL, e.g. http://127.0.0.1:1234/v1 or https://openrouter.ai/api/v1`);
    try { ({ url: endpoint, loopback } = checkUserEndpoint(ep, vendor === "ollama" ? "XWATCH_OLLAMA_BASE_URL" : "XWATCH_MODEL_BASE_URL")); } catch (e) { fail(e); }
  }
  if (!set(env, priceVar)) {
    throw new ModelConfigError(`no price for ${vendor}:${model} (XWatch never guesses one): set ${priceVar} to "<in $/1M>,<out $/1M>"${loopback ? ` or, for a free model on this machine, "0,0"` : ""}`);
  }
  let price: ModelPrice;
  try { price = parsePriceOverride(env[priceVar]!, priceVar, { allowFree: loopback }); } catch (e) { return fail(e); }
  // a remote endpoint declared at a near-zero price is "free" by another name: the run budget would barely bite.
  // Not refused (it is the user's own declaration), but said in status: a real hosted model is not priced this low.
  if (!loopback && (price.inUsdPerM < LOW_PRICE_USD_PER_M || price.outUsdPerM < LOW_PRICE_USD_PER_M)) {
    warnings.push(`${tier} tier (${vendor}:${model}): ${priceVar} is below ${LOW_PRICE_USD_PER_M} $ per 1M tokens for a remote endpoint: the run budget will barely limit spend; check the price`);
  }

  let adapter: VendorAdapter, keyFrom: string;
  try {
    if (vendor === "openai-compatible" || vendor === "ollama") {
      let key = "";
      keyFrom = "none (no key sent)";
      if (vendor === "openai-compatible") {
        if (set(env, "XWATCH_MODEL_API_KEY_FILE")) { key = await secretFile("XWATCH_MODEL_API_KEY_FILE"); keyFrom = "XWATCH_MODEL_API_KEY_FILE"; }
        else if (set(env, "XWATCH_MODEL_API_KEY")) { key = env.XWATCH_MODEL_API_KEY!.trim(); keyFrom = "XWATCH_MODEL_API_KEY"; }
        else if (!loopback) warnings.push(`${tier} tier (openai-compatible:${model}): no XWATCH_MODEL_API_KEY_FILE / XWATCH_MODEL_API_KEY: calling a remote endpoint with no key`);
      }
      adapter = new OpenAICompatibleAdapter({ ...common, apiKey: key, price, endpoint: endpoint!, provider: vendor });
    } else if (vendor === "azure-openai") {
      const ep = val(env, "XWATCH_AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_ENDPOINT");
      if (!ep) throw new ModelConfigError(`${tier} tier (azure-openai:${model}) needs AZURE_OPENAI_ENDPOINT (https://<resource>.openai.azure.com)`);
      const apiVersion = val(env, "XWATCH_AZURE_OPENAI_API_VERSION", "AZURE_OPENAI_API_VERSION")?.v;
      const az = { ...common, price, endpoint: ep.v, apiVersion };
      if (set(env, "AZURE_OPENAI_API_KEY_FILE")) { adapter = new AzureOpenAIAdapter({ ...az, apiKey: await secretFile("AZURE_OPENAI_API_KEY_FILE") }); keyFrom = "AZURE_OPENAI_API_KEY_FILE"; }
      else if (set(env, "AZURE_OPENAI_API_KEY")) { adapter = new AzureOpenAIAdapter({ ...az, apiKey: env.AZURE_OPENAI_API_KEY!.trim() }); keyFrom = "AZURE_OPENAI_API_KEY"; }
      else if (set(env, "AZURE_OPENAI_AD_TOKEN_FILE")) {
        const first = await secretFile("AZURE_OPENAI_AD_TOKEN_FILE");
        adapter = new AzureOpenAIAdapter({ ...az, auth: "bearer", apiKey: first, keyProvider: () => secretFile("AZURE_OPENAI_AD_TOKEN_FILE") });
        keyFrom = "AZURE_OPENAI_AD_TOKEN_FILE";
      } else if (set(env, "AZURE_OPENAI_AD_TOKEN")) { adapter = new AzureOpenAIAdapter({ ...az, auth: "bearer", apiKey: env.AZURE_OPENAI_AD_TOKEN!.trim() }); keyFrom = "AZURE_OPENAI_AD_TOKEN"; }
      else { warnings.push(`${tier} tier (azure-openai:${model}): no AZURE_OPENAI_API_KEY_FILE / AZURE_OPENAI_API_KEY / AZURE_OPENAI_AD_TOKEN_FILE / AZURE_OPENAI_AD_TOKEN: tier off`); return undefined; }
    } else if (vendor === "vertex") {
      const project = val(env, "XWATCH_VERTEX_PROJECT", "GOOGLE_CLOUD_PROJECT");
      if (!project) throw new ModelConfigError(`${tier} tier (vertex:${model}) needs XWATCH_VERTEX_PROJECT or GOOGLE_CLOUD_PROJECT`);
      const location = val(env, "XWATCH_VERTEX_LOCATION", "GOOGLE_CLOUD_LOCATION")?.v ?? "global";
      const vx = { ...common, price, project: project.v, location };
      if (set(env, "XWATCH_VERTEX_ACCESS_TOKEN_FILE")) {
        const first = await secretFile("XWATCH_VERTEX_ACCESS_TOKEN_FILE");
        adapter = new VertexAdapter({ ...vx, apiKey: first, keyProvider: () => secretFile("XWATCH_VERTEX_ACCESS_TOKEN_FILE") });
        keyFrom = "XWATCH_VERTEX_ACCESS_TOKEN_FILE";
      } else if (set(env, "XWATCH_VERTEX_ACCESS_TOKEN")) { adapter = new VertexAdapter({ ...vx, apiKey: env.XWATCH_VERTEX_ACCESS_TOKEN!.trim() }); keyFrom = "XWATCH_VERTEX_ACCESS_TOKEN"; }
      else { warnings.push(`${tier} tier (vertex:${model}): no XWATCH_VERTEX_ACCESS_TOKEN_FILE / XWATCH_VERTEX_ACCESS_TOKEN: tier off`); return undefined; }
    } else {
      const region = val(env, "AWS_REGION", "AWS_DEFAULT_REGION");
      if (!region) throw new ModelConfigError(`${tier} tier (bedrock:${model}) needs AWS_REGION`);
      const bd = { ...common, price, region: region.v };
      if (set(env, "AWS_BEARER_TOKEN_BEDROCK")) { adapter = new BedrockAdapter({ ...bd, bearerToken: env.AWS_BEARER_TOKEN_BEDROCK!.trim() }); keyFrom = "AWS_BEARER_TOKEN_BEDROCK"; }
      else if (set(env, "AWS_ACCESS_KEY_ID") && set(env, "AWS_SECRET_ACCESS_KEY")) {
        const credentials: AwsCredentials = { accessKeyId: env.AWS_ACCESS_KEY_ID!.trim(), secretAccessKey: env.AWS_SECRET_ACCESS_KEY!.trim(), ...(set(env, "AWS_SESSION_TOKEN") ? { sessionToken: env.AWS_SESSION_TOKEN!.trim() } : {}) };
        adapter = new BedrockAdapter({ ...bd, credentials }); keyFrom = "AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY";
      } else {
        const fileVar = set(env, "AWS_SHARED_CREDENTIALS_FILE") ? "AWS_SHARED_CREDENTIALS_FILE" : undefined;
        const home = seams.homedir ?? (await import("node:os")).homedir();
        const path = fileVar ? env[fileVar]!.trim() : join(home, ".aws", "credentials");
        const profile = val(env, "AWS_PROFILE")?.v ?? "default";
        let text: string;
        try { text = await readSecretFile(path, fileVar ?? "~/.aws/credentials", readFile, seams, true); } catch (e) {
          if (fileVar) throw e;
          if (e instanceof SecretFileTooOpenError) {
            warnings.push(`${tier} tier (bedrock:${model}): ~/.aws/credentials is readable by other users, so it is not used; run: chmod 600 ~/.aws/credentials (tier off)`);
            return undefined;
          }
          warnings.push(`${tier} tier (bedrock:${model}): no AWS_BEARER_TOKEN_BEDROCK, AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY or readable ~/.aws/credentials: tier off`);
          return undefined;
        }
        const credentials = credentialsFromIni(text, profile);
        if (!credentials) { warnings.push(`${tier} tier (bedrock:${model}): the AWS credentials file has no access key for profile "${profile}": tier off`); return undefined; }
        adapter = new BedrockAdapter({ ...bd, credentials }); keyFrom = `${fileVar ?? "~/.aws/credentials"} [${profile}]`;
      }
    }
  } catch (e) { return fail(e); }
  return {
    adapter,
    view: { tier, vendor, model, adapter: adapter.name, keyFrom, price: { inUsdPerM: price.inUsdPerM, outUsdPerM: price.outUsdPerM, source: price.source, readOn: price.readOn }, maxOutputTokens: adapter.maxOutputTokens },
  };
}
