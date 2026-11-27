/**
 * F8: Anthropic Messages API adapter (the ONE file that knows Anthropic's wire format).
 * Read 2026-11-27: https://platform.claude.com/docs/en/api/messages , https://platform.claude.com/docs/en/api/errors
 *   POST https://api.anthropic.com/v1/messages ; headers x-api-key, anthropic-version ;
 *   body { model, max_tokens, system?, messages: [{ role: "user", content }] } ;
 *   reply content[] of { type: "text", text } ; stop_reason "refusal" = refused ;
 *   usage { input_tokens, output_tokens, cache_creation_input_tokens, cache_read_input_tokens } ;
 *   errors 429 rate_limit_error, 500 api_error, 504 timeout_error, 529 overloaded_error.
 * No request option controls training or retention: commercial API data is not used for training, and zero data
 * retention is by agreement with Anthropic.
 */
import { tokenCount, VendorAdapter, type ParsedReply, type VendorAdapterOptions } from "./base.ts";

export const ANTHROPIC_ORIGIN = "https://api.anthropic.com";
/** the version value shown on the errors page (read 2026-11-27). */
export const ANTHROPIC_VERSION = "2026-10-21";

export class AnthropicAdapter extends VendorAdapter {
  readonly vendor = "anthropic" as const;
  constructor(o: VendorAdapterOptions) { super("anthropic", ANTHROPIC_ORIGIN, o); }
  protected path(): string { return "/v1/messages"; }
  protected headers(key: string): Record<string, string> { return { "x-api-key": key, "anthropic-version": ANTHROPIC_VERSION }; }
  protected body(r: { system?: string; prompt: string }): unknown {
    return {
      model: this.model, max_tokens: this.maxOutputTokens,
      ...(r.system ? { system: r.system } : {}),
      messages: [{ role: "user", content: r.prompt }],
    };
  }
  protected parse(json: unknown): ParsedReply {
    const j = (json ?? {}) as { content?: unknown; stop_reason?: unknown; usage?: Record<string, unknown> };
    const blocks = Array.isArray(j.content) ? j.content as { type?: unknown; text?: unknown }[] : [];
    const text = blocks.filter((b) => b && b.type === "text" && typeof b.text === "string").map((b) => b.text as string).join("");
    const u = j.usage ?? {};
    const inp = tokenCount(u.input_tokens), out = tokenCount(u.output_tokens);
    // cache tokens are charged at the input rate x2 (the dearest cache-write rate), conservative; Watch sets no cache.
    const cache = (tokenCount(u.cache_creation_input_tokens) ?? 0) * 2 + (tokenCount(u.cache_read_input_tokens) ?? 0);
    return { text, refused: j.stop_reason === "refusal", inputTokens: inp === undefined ? undefined : inp + cache, outputTokens: out };
  }
}
