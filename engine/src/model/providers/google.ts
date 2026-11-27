/**
 * F8: Google Gemini API (generateContent) adapter (the ONE file that knows Gemini's wire format).
 * Read 2026-11-27: https://aistudio.google.com/api-reference/generate-content , https://aistudio.google.com/docs/pricing ,
 * https://aistudio.google.com/docs/troubleshooting
 *   POST /v1beta/models/{model}:generateContent ; reply candidates[].content.parts[].text ;
 *   finishReason SAFETY / RECITATION / BLOCKLIST / PROHIBITED_CONTENT / SPII / IMAGE_SAFETY / OTHER and
 *   promptFeedback.blockReason = blocked (refused) ; usageMetadata { promptTokenCount, candidatesTokenCount,
 *   thoughtsTokenCount } (thinking is billed at the output rate) ; errors 429 RESOURCE_EXHAUSTED, 503 UNAVAILABLE.
 *   Not read on the page (verify): the host generativelanguage.googleapis.com, the `x-goog-api-key` header, and the
 *   request field names contents / systemInstruction / generationConfig.maxOutputTokens.
 * The key goes in a header, never in the URL (`?key=`), so no error or log line that carries a URL can carry it.
 * No request option controls training: only a billing-enabled (paid) project keeps prompts out of training.
 */
import { tokenCount, VendorAdapter, type ParsedReply, type VendorAdapterOptions } from "./base.ts";

export const GOOGLE_ORIGIN = "https://generativelanguage.googleapis.com";
const BLOCKED = new Set(["SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "IMAGE_SAFETY", "OTHER"]);

export class GeminiAdapter extends VendorAdapter {
  readonly vendor = "google" as const;
  constructor(o: VendorAdapterOptions) {
    if (!/^[a-z0-9][a-z0-9.\-]{0,80}$/.test(o.model)) throw new Error("google: model id has characters not allowed in a URL path");
    super("google", GOOGLE_ORIGIN, o);
  }
  protected path(): string { return `/v1beta/models/${this.model}:generateContent`; }
  protected headers(key: string): Record<string, string> { return { "x-goog-api-key": key }; }
  protected body(r: { system?: string; prompt: string }): unknown {
    return {
      ...(r.system ? { systemInstruction: { parts: [{ text: r.system }] } } : {}),
      contents: [{ role: "user", parts: [{ text: r.prompt }] }],
      generationConfig: { maxOutputTokens: this.maxOutputTokens },
    };
  }
  protected parse(json: unknown): ParsedReply {
    const j = (json ?? {}) as { candidates?: unknown; promptFeedback?: { blockReason?: unknown }; usageMetadata?: Record<string, unknown> };
    const cands = Array.isArray(j.candidates) ? j.candidates as { finishReason?: unknown; content?: { parts?: unknown } }[] : [];
    const first = cands[0];
    const parts = Array.isArray(first?.content?.parts) ? first!.content!.parts as { text?: unknown; thought?: unknown }[] : [];
    const text = parts.filter((p) => typeof p?.text === "string" && p.thought !== true).map((p) => p.text as string).join("");
    const refused = !!j.promptFeedback?.blockReason || !first || (typeof first.finishReason === "string" && BLOCKED.has(first.finishReason));
    const u = j.usageMetadata ?? {};
    // both counts must be present, else usage is "missing" and the call is charged the estimate (Codex review)
    const inp = tokenCount(u.promptTokenCount), cand = tokenCount(u.candidatesTokenCount);
    const out = cand === undefined ? undefined : cand + (tokenCount(u.thoughtsTokenCount) ?? 0);
    return { text, refused, inputTokens: inp, outputTokens: out };
  }
}
