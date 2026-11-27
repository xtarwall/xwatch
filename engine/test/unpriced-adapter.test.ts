// An adapter that holds a key but declares no price must never read as free (Codex review of SEC-10, closed 27 Nov 2026).
import { test } from "node:test";
import assert from "node:assert/strict";
import { ModelRouter, ProviderAdapter, BudgetExhaustedError } from "../src/model/router.ts";

const req = { task: "hard" as const, prompt: "p" };

test("a keyed adapter with no declared price is refused before the provider is called, even with a budget", async () => {
  let calls = 0;
  const unpriced = new ProviderAdapter("unpriced", "frontier", { apiKey: "k", call: async () => { calls++; return { text: "ok" }; } });
  assert.equal(unpriced.estimatedCents, undefined);
  const r = new ModelRouter(undefined, { budgetCents: 1000 }).register(unpriced);
  await assert.rejects(r.run(req), (e: unknown) => e instanceof BudgetExhaustedError && /not a number of cents/.test(e.message));
  assert.equal(calls, 0, "provider never called");
});
