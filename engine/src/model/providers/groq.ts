/**
 * F8-GROQ: Groq chat completions adapter (OpenAI-compatible wire format; the ONE file that knows Groq's format).
 * Read 2026-11-27: https://console.groq.com/docs/api-reference , https://console.groq.com/docs/errors ,
 * https://console.groq.com/docs/your-data
 *   POST https://api.groq.com/openai/v1/chat/completions ; `Authorization: Bearer <key>` (the page's curl examples) ;
 *   body { model, messages: [{ role: "system" }, { role: "user" }], temperature (0..2), max_completion_tokens }
 *   (`max_tokens` is "Deprecated in favor of `max_completion_tokens`") ;
 *   reply choices[].message.content + choices[].finish_reason ; usage { prompt_tokens, completion_tokens, total_tokens } ;
 *   errors 400/401/403/404/413/422/429, 498 (flex capacity), 500/502/503; Groq does not bill 5xx.
 *   Not read on the page (verify): finish_reason values other than "stop" (OpenAI-compatible "length",
 *   "content_filter"), and whether gpt-oss reasoning tokens are counted inside completion_tokens (assumed; the output
 *   cap max_completion_tokens bounds them either way, so the per-call estimate stays an upper bound).
 * Model ids are "<org>/<model>" (e.g. "openai/gpt-oss-20b"), so the env spec must name the vendor: "groq:openai/gpt-oss-20b".
 * The model goes in the JSON body only, never in the URL.
 */
import { tokenCount, VendorAdapter, type ParsedReply, type VendorAdapterOptions } from "./base.ts";

export const GROQ_ORIGIN = "https://api.groq.com";

export class GroqAdapter extends VendorAdapter {
  readonly vendor = "groq" as const;
  constructor(o: VendorAdapterOptions) { super("groq", GROQ_ORIGIN, o); }
  protected path(): string { return "/openai/v1/chat/completions"; }
  protected headers(key: string): Record<string, string> { return { authorization: `Bearer ${key}` }; }
  protected body(r: { system?: string; prompt: string }): unknown {
    const messages = [...(r.system ? [{ role: "system", content: r.system }] : []), { role: "user", content: r.prompt }];
    return { model: this.model, messages, temperature: 0, max_completion_tokens: this.maxOutputTokens };
  }
  protected parse(json: unknown): ParsedReply {
    const j = (json ?? {}) as { choices?: unknown; usage?: Record<string, unknown> };
    const c = (Array.isArray(j.choices) ? j.choices[0] : undefined) as { message?: { content?: unknown; refusal?: unknown }; finish_reason?: unknown } | undefined;
    const content = c?.message?.content;
    const text = typeof content === "string" ? content : ""; // null when reasoning used the whole cap
    const refused = c?.finish_reason === "content_filter" || (typeof c?.message?.refusal === "string" && c.message.refusal !== "");
    const u = j.usage ?? {};
    return { text, refused, inputTokens: tokenCount(u.prompt_tokens), outputTokens: tokenCount(u.completion_tokens) };
  }
}
