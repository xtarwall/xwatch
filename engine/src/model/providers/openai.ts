/**
 * F8: OpenAI Responses API adapter (the ONE file that knows OpenAI's wire format).
 * Read 2026-11-27: https://developers.openai.com/api/reference/resources/responses/methods/create ,
 * https://developers.openai.com/api/docs/guides/error-codes
 *   POST https://api.openai.com/v1/responses ; body { model, input, instructions?, max_output_tokens, store: false } ;
 *   reply output[] of { type: "message", content: [{ type: "output_text", text } | { type: "refusal", refusal }] } ;
 *   errors 429 (rate limit, quota), 500, 503.
 *   Not read on the page (verify): the `Authorization: Bearer` header, `usage.input_tokens` / `usage.output_tokens`,
 *   status "incomplete" with incomplete_details.reason "content_filter".
 * `store: false` is always sent: no stored response outlives the call.
 */
import { tokenCount, VendorAdapter, type ParsedReply, type VendorAdapterOptions } from "./base.ts";

export const OPENAI_ORIGIN = "https://api.openai.com";

export class OpenAIAdapter extends VendorAdapter {
  readonly vendor = "openai" as const;
  constructor(o: VendorAdapterOptions) { super("openai", OPENAI_ORIGIN, o); }
  protected path(): string { return "/v1/responses"; }
  protected headers(key: string): Record<string, string> { return { authorization: `Bearer ${key}` }; }
  protected body(r: { system?: string; prompt: string }): unknown {
    return {
      model: this.model, input: r.prompt, ...(r.system ? { instructions: r.system } : {}),
      max_output_tokens: this.maxOutputTokens, store: false,
    };
  }
  protected parse(json: unknown): ParsedReply {
    const j = (json ?? {}) as { output?: unknown; status?: unknown; incomplete_details?: { reason?: unknown }; usage?: Record<string, unknown> };
    let text = "", refused = false;
    for (const item of Array.isArray(j.output) ? j.output as { type?: unknown; content?: unknown }[] : []) {
      if (!item || item.type !== "message" || !Array.isArray(item.content)) continue;
      for (const c of item.content as { type?: unknown; text?: unknown }[]) {
        if (c?.type === "output_text" && typeof c.text === "string") text += c.text;
        if (c?.type === "refusal") refused = true;
      }
    }
    if (j.status === "incomplete" && j.incomplete_details?.reason === "content_filter") refused = true;
    const u = j.usage ?? {};
    return { text, refused, inputTokens: tokenCount(u.input_tokens), outputTokens: tokenCount(u.output_tokens) };
  }
}
