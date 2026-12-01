import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";
import Anthropic from "@anthropic-ai/sdk";

const ai = new Hono();
const anthropic = new Anthropic();

ai.post("/complete", zValidator("json", z.object({ q: z.string() })), async (c) => { // @route
  const { q } = c.req.valid("json");
  const msg = await anthropic.messages.create({ model: "claude", max_tokens: 100, messages: [{ role: "user", content: q }] });
  return c.json(msg);
});

export default ai;
