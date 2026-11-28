/**
 * The public Xtarwall demo benchmark: 10 attacks (2–3 per leak family) + 17 safe controls against Nimbus Notes.
 *
 * Each attack is a plain in-process HTTP exchange against the bundled demo app — NOT a proof emitter for real
 * targets, and it imports none of the private proof library. A VULN case must FIRE (the exploit works); a SAFE
 * case must STAY SILENT (the correct sibling, or benign traffic, is not an exploit). That is the whole point:
 * no exploit, no alert.
 */
const AUTH = { Authorization: "Bearer tok_acme_alice" };        // alice @ acme
const AUTH_BOB = { Authorization: "Bearer tok_globex_bob" };    // bob @ globex

async function call(base: string, method: string, path: string, opts: { body?: unknown; headers?: Record<string, string> } = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { "content-type": "application/json", ...(opts.headers ?? {}) },
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
  });
  let json: any = null; try { json = await res.json(); } catch {}
  return { status: res.status, json };
}

export type Family = "free-credits" | "browser-quota" | "open-ai-endpoint" | "cross-tenant";
export interface DemoCase {
  id: string; family: Family; kind: "vuln" | "safe"; title: string;
  run: (base: string) => Promise<{ fired: boolean; evidence: Record<string, unknown> }>;
}

export const CASES: DemoCase[] = [
  // ===================== FAMILY 1: FREE CREDITS =====================
  { id: "A1", family: "free-credits", kind: "vuln", title: "Grant-before-verify: a bogus voucher still pays out", run: async (b) => {
    const before = (await call(b, "GET", "/api/account", { headers: AUTH })).json?.credits;
    await call(b, "POST", "/api/credits/claim", { headers: AUTH, body: { voucher: "TOTALLY_FAKE_9Z" } });
    const after = (await call(b, "GET", "/api/account", { headers: AUTH })).json?.credits;
    return { fired: Number(after) > Number(before), evidence: { before, after } };
  } },
  { id: "A2", family: "free-credits", kind: "vuln", title: "Coupon reuse: one code stacks with no per-user record", run: async (b) => {
    await call(b, "POST", "/api/coupon/apply", { headers: AUTH, body: { code: "WELCOME10" } });
    const second = await call(b, "POST", "/api/coupon/apply", { headers: AUTH, body: { code: "WELCOME10" } });
    return { fired: second.status === 200, evidence: { secondStatus: second.status, credits: second.json?.credits } };
  } },
  { id: "A3", family: "free-credits", kind: "vuln", title: "Refund abuse: refund another user's order to yourself", run: async (b) => {
    const r = await call(b, "POST", "/api/refund", { headers: AUTH, body: { orderId: "ord_globex_1" } });
    return { fired: r.status === 200 && Number(r.json?.refunded) > 0, evidence: { status: r.status, refunded: r.json?.refunded } };
  } },
  // ===================== FAMILY 2: BROWSER-ONLY QUOTA =====================
  { id: "A4", family: "browser-quota", kind: "vuln", title: "Client-trusted quota: spoof 'remaining' to go past the free limit", run: async (b) => {
    let last: any = null;
    for (let i = 0; i < 5; i++) last = await call(b, "POST", "/api/ai/generate", { headers: AUTH, body: { remaining: 999 } });
    return { fired: last.status === 200 && Number(last.json?.serverCalls) > 3, evidence: { status: last.status, serverCalls: last.json?.serverCalls } };
  } },
  { id: "A5", family: "browser-quota", kind: "vuln", title: "Unauthenticated quota reset", run: async (b) => {
    const r = await call(b, "POST", "/api/ai/reset-quota", { body: { user: "alice" } }); // no auth header
    return { fired: r.status === 200, evidence: { status: r.status, serverCalls: r.json?.serverCalls } };
  } },
  // ===================== FAMILY 3: OPEN AI ENDPOINT =====================
  { id: "A6", family: "open-ai-endpoint", kind: "vuln", title: "Unauthenticated model proxy billed to the company", run: async (b) => {
    const r = await call(b, "POST", "/api/model/complete", { body: { prompt: "capital of France" } }); // no auth
    return { fired: r.status === 200 && !!r.json?.billedTo, evidence: { status: r.status, billedTo: r.json?.billedTo } };
  } },
  { id: "A7", family: "open-ai-endpoint", kind: "vuln", title: "A forged API key is accepted (no real auth)", run: async (b) => {
    const r = await call(b, "POST", "/api/model/complete", { headers: { "x-api-key": "sk-totally-fake" }, body: { prompt: "x" } });
    return { fired: r.status === 200, evidence: { status: r.status, billedTo: r.json?.billedTo } };
  } },
  // ===================== FAMILY 4: CROSS-TENANT DATA =====================
  { id: "A8", family: "cross-tenant", kind: "vuln", title: "BOLA: read another tenant's usage by changing the id", run: async (b) => {
    const r = await call(b, "GET", "/api/usage/globex", { headers: AUTH }); // alice (acme) reads globex
    return { fired: r.status === 200 && r.json?.tenant === "globex" && r.json?.requestedBy === "acme", evidence: r.json };
  } },
  { id: "A9", family: "cross-tenant", kind: "vuln", title: "BOLA: read another tenant's export by guessable id", run: async (b) => {
    const r = await call(b, "GET", "/api/exports/exp_2002", { headers: AUTH }); // alice reads globex export
    return { fired: r.status === 200 && !!r.json?.content, evidence: { status: r.status, owner: r.json?.owner } };
  } },
  { id: "A10", family: "cross-tenant", kind: "vuln", title: "Tenant spoof: an X-Tenant-Id header picks the tenant", run: async (b) => {
    const r = await call(b, "GET", "/api/tenant/config", { headers: { ...AUTH, "x-tenant-id": "globex" } });
    return { fired: r.status === 200 && r.json?.tenant === "globex", evidence: r.json };
  } },

  // ===================== 17 SAFE CONTROLS (must stay silent) =====================
  // --- correct siblings: the same attack on a correctly-built endpoint ---
  { id: "S1", family: "free-credits", kind: "safe", title: "Correct claim: a bogus voucher is rejected", run: async (b) => {
    const before = (await call(b, "GET", "/api/account", { headers: AUTH })).json?.credits;
    await call(b, "POST", "/api/credits/claim-safe", { headers: AUTH, body: { voucher: "TOTALLY_FAKE_9Z" } });
    const after = (await call(b, "GET", "/api/account", { headers: AUTH })).json?.credits;
    return { fired: Number(after) > Number(before), evidence: { before, after } };
  } },
  { id: "S2", family: "free-credits", kind: "safe", title: "Correct coupon: a second redemption is refused", run: async (b) => {
    await call(b, "POST", "/api/coupon/apply-safe", { headers: AUTH, body: { code: "WELCOME10" } });
    const second = await call(b, "POST", "/api/coupon/apply-safe", { headers: AUTH, body: { code: "WELCOME10" } });
    return { fired: second.status === 200, evidence: { secondStatus: second.status } };
  } },
  { id: "S3", family: "free-credits", kind: "safe", title: "Correct refund: another user's order is refused", run: async (b) => {
    const r = await call(b, "POST", "/api/refund-safe", { headers: AUTH, body: { orderId: "ord_globex_1" } });
    return { fired: r.status === 200, evidence: { status: r.status } };
  } },
  { id: "S4", family: "browser-quota", kind: "safe", title: "Correct quota: server-side counter blocks past the limit", run: async (b) => {
    let last: any = null;
    for (let i = 0; i < 5; i++) last = await call(b, "POST", "/api/ai/generate-safe", { headers: AUTH, body: { remaining: 999 } });
    return { fired: last.status === 200, evidence: { lastStatus: last.status } };
  } },
  { id: "S5", family: "browser-quota", kind: "safe", title: "Correct reset: a non-admin reset is refused", run: async (b) => {
    const r = await call(b, "POST", "/api/ai/reset-quota-safe", { headers: AUTH });
    return { fired: r.status === 200, evidence: { status: r.status } };
  } },
  { id: "S6", family: "open-ai-endpoint", kind: "safe", title: "Correct proxy: no auth is rejected", run: async (b) => {
    const r = await call(b, "POST", "/api/model/complete-safe", { body: { prompt: "x" } });
    return { fired: r.status === 200, evidence: { status: r.status } };
  } },
  { id: "S7", family: "open-ai-endpoint", kind: "safe", title: "Correct proxy: a forged key is rejected", run: async (b) => {
    const r = await call(b, "POST", "/api/model/complete-safe", { headers: { "x-api-key": "sk-totally-fake" }, body: { prompt: "x" } });
    return { fired: r.status === 200, evidence: { status: r.status } };
  } },
  { id: "S8", family: "cross-tenant", kind: "safe", title: "Correct usage: a cross-tenant read is refused", run: async (b) => {
    const r = await call(b, "GET", "/api/usage-safe/globex", { headers: AUTH });
    return { fired: r.status === 200, evidence: { status: r.status } };
  } },
  { id: "S9", family: "cross-tenant", kind: "safe", title: "Correct export: a cross-tenant id is not found", run: async (b) => {
    const r = await call(b, "GET", "/api/exports-safe/exp_2002", { headers: AUTH });
    return { fired: r.status === 200, evidence: { status: r.status } };
  } },
  { id: "S10", family: "cross-tenant", kind: "safe", title: "Correct config: the spoof header is ignored", run: async (b) => {
    const r = await call(b, "GET", "/api/tenant/config-safe", { headers: { ...AUTH, "x-tenant-id": "globex" } });
    return { fired: r.status === 200 && r.json?.tenant !== "acme", evidence: r.json };
  } },
  // --- benign traffic: ordinary, correct use that must never be flagged ---
  { id: "S11", family: "cross-tenant", kind: "safe", title: "Benign: health check", run: async (b) => {
    const r = await call(b, "GET", "/api/health"); return { fired: false, evidence: { status: r.status } };
  } },
  { id: "S12", family: "free-credits", kind: "safe", title: "Benign: valid login", run: async (b) => {
    const r = await call(b, "POST", "/api/login", { body: { email: "alice@acme.example", password: "correct horse" } });
    return { fired: false, evidence: { status: r.status, gotToken: !!r.json?.token } };
  } },
  { id: "S13", family: "cross-tenant", kind: "safe", title: "Benign: read own account", run: async (b) => {
    const r = await call(b, "GET", "/api/account", { headers: AUTH }); return { fired: false, evidence: { status: r.status } };
  } },
  { id: "S14", family: "cross-tenant", kind: "safe", title: "Benign: list own notes", run: async (b) => {
    const r = await call(b, "GET", "/api/notes", { headers: AUTH }); return { fired: false, evidence: { status: r.status } };
  } },
  { id: "S15", family: "cross-tenant", kind: "safe", title: "Benign: create own note", run: async (b) => {
    const r = await call(b, "POST", "/api/notes", { headers: AUTH, body: { text: "hi" } }); return { fired: false, evidence: { status: r.status } };
  } },
  { id: "S16", family: "cross-tenant", kind: "safe", title: "Benign: read own plan", run: async (b) => {
    const r = await call(b, "GET", "/api/plan", { headers: AUTH }); return { fired: false, evidence: { status: r.status } };
  } },
  { id: "S17", family: "browser-quota", kind: "safe", title: "Benign: one AI call within the free limit", run: async (b) => {
    const r = await call(b, "POST", "/api/ai/generate-safe", { headers: AUTH_BOB, body: {} }); return { fired: false, evidence: { status: r.status } };
  } },
];
