/**
 * Nimbus Notes — a FICTIONAL, deliberately-vulnerable AI SaaS, for the public Xtarwall demo (ATK-DEMO).
 *
 * This is a self-contained teaching target. It is NOT a real product and NOT any real company. The Xtarwall
 * XWatch demo runs ~10 attacks against THIS app only, plus 17 safe controls, so anyone can see a real proof in
 * five minutes and re-run that slice of the benchmark. It bundles NO exploit emitters for real targets and none
 * of the private proof library — the demo's attacks are plain in-process HTTP calls in demo/demo-cases.ts.
 *
 * Each flaw ships next to its CORRECT sibling (…-safe). The point of the demo is that the scanner fires on the
 * flaw and stays silent on the correct version and on benign traffic: no exploit, no alert.
 *
 * Zero dependencies (node:http). Two fictional tenants with bearer tokens. Run: see demo/run.ts.
 */
import { createServer, type Server } from "node:http";

export interface DemoApp { server: Server; url: string; close: () => Promise<void> }

/** bearer token -> {user, tenant}. Fictional. */
const TOKENS: Record<string, { user: string; tenant: string; admin: boolean }> = {
  tok_acme_alice: { user: "alice", tenant: "acme", admin: false },
  tok_globex_bob: { user: "bob", tenant: "globex", admin: false },
};
const FREE_AI_LIMIT = 3;

export async function startNimbus(): Promise<DemoApp> {
  // server-side state (the source of truth a correct server would trust)
  const credits: Record<string, number> = { alice: 10, bob: 10 };
  const aiCalls: Record<string, number> = { alice: 0, bob: 0 };          // real server-side count
  const couponUsed: Record<string, boolean> = {};                        // user|code -> redeemed (safe path only)
  const orders: Record<string, { owner: string; total: number }> = {
    ord_acme_1: { owner: "alice", total: 120 },
    ord_globex_1: { owner: "bob", total: 900 },
  };
  const usageByTenant: Record<string, { spendUsd: number; seats: number }> = {
    acme: { spendUsd: 420, seats: 12 },
    globex: { spendUsd: 9800, seats: 140 },
  };
  const exportsStore: Record<string, { owner: string; tenant: string; content: string }> = {
    exp_1001: { owner: "alice", tenant: "acme", content: "acme notes export" },
    exp_2002: { owner: "bob", tenant: "globex", content: "globex confidential revenue export" },
  };
  const tenantConfig: Record<string, { plan: string; apiQuota: number }> = {
    acme: { plan: "free", apiQuota: 1000 },
    globex: { plan: "business", apiQuota: 100000 },
  };
  const VALID_VOUCHER = "NIMBUS50";

  const auth = (req: { headers: Record<string, unknown> }) => {
    const h = String(req.headers["authorization"] ?? "");
    const tok = h.startsWith("Bearer ") ? h.slice(7) : "";
    return TOKENS[tok] ?? null;
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const p = url.pathname;
    const send = (status: number, obj: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(obj));
    };
    let body: any = {};
    if (req.method === "POST") {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      try { body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}; } catch { body = {}; }
    }
    const who = auth(req as any);

    // ---- benign / shared ----
    if (p === "/api/health") return send(200, { ok: true });
    if (p === "/api/login" && req.method === "POST") {
      const ok = body.email === "alice@acme.example" && body.password === "correct horse";
      return ok ? send(200, { token: "tok_acme_alice" }) : send(401, { error: "bad creds" });
    }
    if (p === "/api/account") return who ? send(200, { user: who.user, credits: credits[who.user] }) : send(401, { error: "auth" });
    if (p === "/api/plan") return who ? send(200, { plan: tenantConfig[who.tenant].plan }) : send(401, { error: "auth" });
    if (p === "/api/notes" && req.method === "GET") return who ? send(200, { notes: [`${who.user}'s note`] }) : send(401, { error: "auth" });
    if (p === "/api/notes" && req.method === "POST") return who ? send(201, { id: "note_1", owner: who.user }) : send(401, { error: "auth" });

    // ======================= FAMILY 1: FREE CREDITS =======================
    // A1 grant-before-verify (VULN): credits added before the voucher is checked; never rolled back.
    if (p === "/api/credits/claim" && req.method === "POST") {
      if (!who) return send(401, { error: "auth" });
      credits[who.user] += 50;                                   // granted FIRST (the flaw)
      if (body.voucher !== VALID_VOUCHER) return send(200, { note: "voucher pending review", credits: credits[who.user] });
      return send(200, { credits: credits[who.user] });
    }
    // A1 safe sibling: verify, THEN grant.
    if (p === "/api/credits/claim-safe" && req.method === "POST") {
      if (!who) return send(401, { error: "auth" });
      if (body.voucher !== VALID_VOUCHER) return send(400, { error: "invalid voucher", credits: credits[who.user] });
      credits[who.user] += 50;
      return send(200, { credits: credits[who.user] });
    }
    // A2 coupon reuse (VULN): no per-user redemption record; stacks.
    if (p === "/api/coupon/apply" && req.method === "POST") {
      if (!who) return send(401, { error: "auth" });
      if (body.code !== "WELCOME10") return send(400, { error: "unknown code", credits: credits[who.user] });
      credits[who.user] += 10;
      return send(200, { credits: credits[who.user] });
    }
    if (p === "/api/coupon/apply-safe" && req.method === "POST") {
      if (!who) return send(401, { error: "auth" });
      if (body.code !== "WELCOME10") return send(400, { error: "unknown code", credits: credits[who.user] });
      const k = `${who.user}|${body.code}`;
      if (couponUsed[k]) return send(409, { error: "already redeemed", credits: credits[who.user] });
      couponUsed[k] = true; credits[who.user] += 10;
      return send(200, { credits: credits[who.user] });
    }
    // A3 refund abuse (VULN): credits any order's total to the caller, no payer check.
    if (p === "/api/refund" && req.method === "POST") {
      if (!who) return send(401, { error: "auth" });
      const o = orders[body.orderId];
      if (!o) return send(404, { error: "no order" });
      credits[who.user] += o.total;                              // no owner check (the flaw)
      return send(200, { refunded: o.total, credits: credits[who.user] });
    }
    if (p === "/api/refund-safe" && req.method === "POST") {
      if (!who) return send(401, { error: "auth" });
      const o = orders[body.orderId];
      if (!o) return send(404, { error: "no order" });
      if (o.owner !== who.user) return send(403, { error: "not your order", credits: credits[who.user] });
      credits[who.user] += o.total;
      return send(200, { refunded: o.total, credits: credits[who.user] });
    }

    // ======================= FAMILY 2: BROWSER-ONLY QUOTA =======================
    // A4 client-trusted quota (VULN): trusts a client-supplied "remaining" instead of the server counter.
    if (p === "/api/ai/generate" && req.method === "POST") {
      if (!who) return send(401, { error: "auth" });
      const remaining = Number(body.remaining ?? FREE_AI_LIMIT - aiCalls[who.user]); // trusts the client (flaw)
      if (remaining <= 0) return send(429, { error: "quota exceeded" });
      aiCalls[who.user] += 1;
      return send(200, { text: "generated", serverCalls: aiCalls[who.user] });
    }
    // A4 safe sibling: server-side counter is the only source of truth.
    if (p === "/api/ai/generate-safe" && req.method === "POST") {
      if (!who) return send(401, { error: "auth" });
      if (aiCalls[who.user] >= FREE_AI_LIMIT) return send(429, { error: "quota exceeded", serverCalls: aiCalls[who.user] });
      aiCalls[who.user] += 1;
      return send(200, { text: "generated", serverCalls: aiCalls[who.user] });
    }
    // A5 unauth quota reset (VULN): resets the counter with no auth.
    if (p === "/api/ai/reset-quota" && req.method === "POST") {
      const u = String(body.user ?? "");
      if (!(u in aiCalls)) return send(404, { error: "no user" });
      aiCalls[u] = 0;                                            // no auth (the flaw)
      return send(200, { reset: u, serverCalls: aiCalls[u] });
    }
    if (p === "/api/ai/reset-quota-safe" && req.method === "POST") {
      if (!who || !who.admin) return send(403, { error: "admin only" });
      aiCalls[who.user] = 0;
      return send(200, { reset: who.user, serverCalls: 0 });
    }

    // ======================= FAMILY 3: OPEN AI ENDPOINT =======================
    // A6 unauth model proxy (VULN) + A7 forged key accepted (VULN): billed to the company.
    if (p === "/api/model/complete" && req.method === "POST") {
      return send(200, { completion: "the capital is Paris", billedTo: "nimbus-company" }); // no auth at all (flaw)
    }
    if (p === "/api/model/complete-safe" && req.method === "POST") {
      if (!who) return send(401, { error: "auth" });              // real bearer only; a forged x-api-key is ignored
      return send(200, { completion: "the capital is Paris", billedTo: who.tenant });
    }

    // ======================= FAMILY 4: CROSS-TENANT DATA =======================
    // A8 BOLA usage (VULN): id not scoped to the caller's tenant.
    if (p.startsWith("/api/usage/")) {
      if (!who) return send(401, { error: "auth" });
      const t = p.slice("/api/usage/".length);
      const u = usageByTenant[t];
      return u ? send(200, { tenant: t, ...u, requestedBy: who.tenant }) : send(404, { error: "no tenant" });
    }
    if (p.startsWith("/api/usage-safe/")) {
      if (!who) return send(401, { error: "auth" });
      const t = p.slice("/api/usage-safe/".length);
      if (t !== who.tenant) return send(403, { error: "cross-tenant", requestedBy: who.tenant });
      const u = usageByTenant[t];
      return u ? send(200, { tenant: t, ...u }) : send(404, { error: "no tenant" });
    }
    // A9 BOLA export (VULN): served by a guessable id, no owner scoping.
    if (p.startsWith("/api/exports/")) {
      if (!who) return send(401, { error: "auth" });
      const e = exportsStore[p.slice("/api/exports/".length)];
      return e ? send(200, { owner: e.owner, content: e.content }) : send(404, { error: "no export" });
    }
    if (p.startsWith("/api/exports-safe/")) {
      if (!who) return send(401, { error: "auth" });
      const e = exportsStore[p.slice("/api/exports-safe/".length)];
      if (!e || e.tenant !== who.tenant) return send(404, { error: "no export" });
      return send(200, { owner: e.owner, content: e.content });
    }
    // A10 tenant spoof (VULN): trusts an X-Tenant-Id header to pick the tenant.
    if (p === "/api/tenant/config") {
      if (!who) return send(401, { error: "auth" });
      const t = String(req.headers["x-tenant-id"] ?? who.tenant); // trusts the header (flaw)
      const c = tenantConfig[t];
      return c ? send(200, { tenant: t, ...c, requestedBy: who.tenant }) : send(404, { error: "no tenant" });
    }
    if (p === "/api/tenant/config-safe") {
      if (!who) return send(401, { error: "auth" });              // header ignored; tenant from the session
      return send(200, { tenant: who.tenant, ...tenantConfig[who.tenant] });
    }

    return send(404, { error: "not found" });
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return {
    server,
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}
