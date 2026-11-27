/**
 * Xtarwall Watch over A2A 1.0: a small, spec-exact JSON-RPC server on node:http that lets
 * another AI agent ask Watch for a security check. It adds a transport only: every skill is a call into the SAME
 * XtarwallWatch the MCP server uses (watch.ts), so path confinement, the risky-git-config refusal, passive-by-default,
 * the consent + grant rule for active tests and the redacted finding views are all unchanged.
 *
 * Local-first: binds 127.0.0.1 by default. A non-loopback bind needs --allow-remote AND DH_MCP_ALLOWED_ROOTS (a
 * remote agent is choosing paths on this disk). Bearer auth is ALWAYS required (auth.ts), loopback included, and is
 * checked before the body is read. The Host header must name this server (DNS-rebinding guard). Bodies are capped
 * (Content-Length and streamed bytes), headers/requests time out, batches are refused, every task has a deadline.
 *
 * Each authenticated principal gets its own Watch instance (its own last findings and ledger) and sees only its own
 * tasks: another caller's task id answers TaskNotFound, exactly like an unknown one.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { randomUUID } from "node:crypto";
import type { AddressInfo } from "node:net";
import { XtarwallWatch, WATCH_NAME, WATCH_VERSION, clean, type WatchConfig } from "../mcp/watch.ts";
import { RepoRefusal } from "../mcp/repo.ts";
import type { Authenticator, Principal } from "./auth.ts";
import {
  AGENT_CARD_PATH, RPC_PATH, VERSION_HEADER, A2A_PROTOCOL_VERSION, M, UNSUPPORTED, PUSH_METHODS, S, TERMINAL, E,
  ROLE_USER, ROLE_AGENT, SKILLS, agentCard, type Adapter, type Message, type Part, type TaskState, type TaskView, type SkillId,
} from "./protocol.ts";

export const LOOPBACK = new Set(["127.0.0.1", "::1", "localhost"]);
export const DEFAULT_MAX_BODY = 64 * 1024;
const MAX_TASKS = 200;
const TASK_TTL_MS = 60 * 60 * 1000;
const MAX_PRINCIPALS = 32;

export class A2aStartError extends Error {}

export interface A2aOptions {
  watchCfg: WatchConfig;
  auth: Authenticator;
  host?: string;
  port?: number;
  allowRemote?: boolean;
  /** the URL other agents use (behind a proxy); defaults to http://<host>:<port>. */
  publicUrl?: string;
  maxBodyBytes?: number;
  /** a task that runs longer ends FAILED (timeout). */
  taskTimeoutMs?: number;
  /** how long SendMessage waits for the task before returning it non-terminal (poll GetTask after). */
  waitMs?: number;
}

class RpcError extends Error {
  readonly code: number;
  constructor(code: number, msg: string) { super(msg); this.code = code; }
}

interface Stored { owner: string; view: TaskView; at: number }

const now = () => new Date().toISOString();
const agentMsg = (parts: Part[], taskId: string, contextId: string): Message => ({ messageId: randomUUID(), role: ROLE_AGENT, parts, taskId, contextId });

/** The A2A adapter: JSON-RPC body → skill call on the caller's Watch. Kept apart from HTTP so a second protocol
 *  (none today: ACP merged into A2A) could reuse the same skill dispatch. */
export class A2aAdapter implements Adapter {
  readonly name = "a2a";
  private tasks = new Map<string, Stored>();
  private watches = new Map<string, XtarwallWatch>();
  private readonly o: { cfg: WatchConfig; timeoutMs: number; waitMs: number };
  constructor(o: { cfg: WatchConfig; timeoutMs: number; waitMs: number }) { this.o = o; }

  private running = new Map<string, number>();

  /** a caller's Watch. Only an IDLE caller's Watch is ever evicted, so a caller cannot dodge its own busy guard by
   *  getting a fresh instance while a scan runs (Codex review); with every slot busy, a new caller is refused. */
  private watchFor(p: Principal): XtarwallWatch {
    let w = this.watches.get(p.id);
    if (!w) {
      if (this.watches.size >= MAX_PRINCIPALS) {
        const idle = [...this.watches.keys()].find((k) => !this.running.get(k));
        if (idle === undefined) throw new RepoRefusal("busy", "too many callers with scans running; try again shortly");
        this.watches.delete(idle);
      }
      w = new XtarwallWatch(this.o.cfg);
      this.watches.set(p.id, w);
    }
    return w;
  }

  private prune() {
    const t = Date.now();
    for (const [id, s] of this.tasks) if (TERMINAL.has(s.view.status.state) && t - s.at > TASK_TTL_MS) this.tasks.delete(id);
    if (this.tasks.size < MAX_TASKS) return;
    for (const [id, s] of this.tasks) { if (TERMINAL.has(s.view.status.state)) { this.tasks.delete(id); if (this.tasks.size < MAX_TASKS) return; } }
    throw new RpcError(E.internal, "too many tasks in flight; try again shortly");
  }

  async handle(body: unknown, p: Principal, headers: Record<string, string | string[] | undefined>): Promise<unknown> {
    const b = body as { jsonrpc?: unknown; method?: unknown; params?: unknown; id?: unknown };
    const v = headers[VERSION_HEADER];
    if (v !== A2A_PROTOCOL_VERSION) throw new RpcError(E.versionNotSupported, `this agent speaks A2A ${A2A_PROTOCOL_VERSION} only: send the header A2A-Version: ${A2A_PROTOCOL_VERSION}`);
    const params = (b.params ?? {}) as Record<string, unknown>;
    if (typeof params !== "object" || params === null || Array.isArray(params)) throw new RpcError(E.invalidParams, "params must be an object");
    switch (b.method) {
      case M.send: return { task: await this.send(p, params) };
      case M.get: return this.own(p, params).view;
      case M.cancel: {
        const s = this.own(p, params);
        throw new RpcError(E.taskNotCancelable, TERMINAL.has(s.view.status.state) ? "the task has already finished" : "a running scan cannot be cancelled; it ends on its own or at its deadline");
      }
      case M.list: {
        const tasks = [...this.tasks.values()].filter((s) => s.owner === p.id).map((s) => s.view).slice(-50).reverse();
        return { tasks, nextPageToken: "", pageSize: tasks.length, totalSize: tasks.length };
      }
      default:
        if (typeof b.method === "string" && PUSH_METHODS.test(b.method)) throw new RpcError(E.pushNotSupported, "push notifications are not supported");
        if (typeof b.method === "string" && UNSUPPORTED.has(b.method)) throw new RpcError(E.unsupportedOperation, "not supported by this agent (see its Agent Card capabilities)");
        throw new RpcError(E.methodNotFound, "method not found");
    }
  }

  private own(p: Principal, params: Record<string, unknown>): Stored {
    let id = params.id ?? (typeof params.name === "string" ? params.name.replace(/^tasks\//, "") : undefined);
    if (typeof id !== "string" || id.length > 64) throw new RpcError(E.invalidParams, "id must be a task id");
    const s = this.tasks.get(id);
    // another caller's task is indistinguishable from a missing one (no cross-caller read).
    if (!s || s.owner !== p.id) throw new RpcError(E.taskNotFound, "task not found");
    return s;
  }

  private parse(params: Record<string, unknown>): { skill: (typeof SKILLS)[number]; args: Record<string, unknown>; contextId?: string } {
    const m = params.message as Message | undefined;
    if (!m || typeof m !== "object" || Array.isArray(m)) throw new RpcError(E.invalidParams, "params.message is required");
    if (typeof m.messageId !== "string" || m.messageId === "" || m.messageId.length > 128) throw new RpcError(E.invalidParams, "message.messageId is required");
    if (m.role !== ROLE_USER) throw new RpcError(E.invalidParams, `message.role must be ${ROLE_USER}`);
    if (m.taskId !== undefined) throw new RpcError(E.unsupportedOperation, "follow-up messages on an existing task are not supported; send a new message");
    if (!Array.isArray(m.parts) || m.parts.length === 0 || m.parts.length > 8) throw new RpcError(E.invalidParams, "message.parts must hold 1 to 8 parts");
    const dp = m.parts.find((x) => x && typeof x === "object" && x.data && typeof x.data === "object" && !Array.isArray(x.data));
    if (!dp) throw new RpcError(E.contentTypeNotSupported, "send a data part {\"skill\": \"scan_changes\" | \"get_findings\" | \"explain_finding\" | \"status\", ...arguments}");
    const { skill: sid, ...args } = dp.data as Record<string, unknown>;
    const skill = SKILLS.find((s) => s.id === sid);
    if (!skill) throw new RpcError(E.invalidParams, "unknown skill (see the Agent Card)");
    if (Object.keys(args).some((k) => !(skill.args as readonly string[]).includes(k))) throw new RpcError(E.invalidParams, "unknown argument(s) for this skill");
    const contextId = typeof m.contextId === "string" && /^[A-Za-z0-9_.:-]{1,64}$/.test(m.contextId) ? m.contextId : undefined;
    return { skill, args, contextId };
  }

  private async send(p: Principal, params: Record<string, unknown>): Promise<TaskView> {
    const { skill, args, contextId } = this.parse(params);
    this.prune();
    const id = randomUUID();
    const ctx = contextId ?? randomUUID();
    const s: Stored = { owner: p.id, at: Date.now(), view: { id, contextId: ctx, status: { state: S.submitted, timestamp: now() } } };
    this.tasks.set(id, s);
    const set = (state: TaskState, parts?: Part[], result?: unknown) => {
      s.view = { id, contextId: ctx, status: { state, timestamp: now(), ...(parts ? { message: agentMsg(parts, id, ctx) } : {}) } };
      if (result !== undefined) s.view.artifacts = [{ artifactId: randomUUID(), name: `${skill.id}-result`, parts: [{ data: result, mediaType: "application/json" }] }];
      s.at = Date.now();
    };
    set(S.working);
    const run = this.run(p, skill.id, args);
    let timer: NodeJS.Timeout | undefined;
    const deadline = new Promise<never>((_, rej) => { timer = setTimeout(() => rej(new RepoRefusal("timeout", "the task ran past its deadline")), this.o.timeoutMs); });
    const done = Promise.race([run, deadline]).then(
      (r) => set(S.completed, [{ text: `${skill.name}: done` }], r),
      (e) => {
        if (e instanceof RepoRefusal) return set(S.failed, [{ data: { error: e.code, message: clean(e.message) }, mediaType: "application/json" }, { text: `${e.code}: ${clean(e.message)}` }]);
        process.stderr.write(`xtarwall-a2a: ${skill.id} failed: ${clean(e instanceof Error ? e.message : String(e), 1000)}\n`);
        return set(S.failed, [{ data: { error: "internal", message: "internal error (details in the server log)" }, mediaType: "application/json" }, { text: "internal error (details in the server log)" }]);
      },
    ).finally(() => clearTimeout(timer));
    run.catch(() => {}); // a run that outlives its deadline must not become an unhandled rejection
    await Promise.race([done, new Promise((r) => setTimeout(r, this.o.waitMs).unref())]);
    return s.view;
  }

  private async run(p: Principal, skill: SkillId, args: Record<string, unknown>): Promise<unknown> {
    const w = this.watchFor(p);
    this.running.set(p.id, (this.running.get(p.id) ?? 0) + 1);
    try { return await this.runOn(w, p, skill, args); } finally {
      const n = (this.running.get(p.id) ?? 1) - 1;
      if (n > 0) this.running.set(p.id, n); else this.running.delete(p.id);
    }
  }

  private async runOn(w: XtarwallWatch, p: Principal, skill: SkillId, args: Record<string, unknown>): Promise<unknown> {
    switch (skill) {
      case "scan_changes": {
        // a token can only narrow: a passive-tier caller's active ask runs passive, with a note (same as MCP's refusal).
        const narrowed = args.active === true && p.maxTier !== "active";
        const r = await w.scan({ ...args, active: narrowed ? false : args.active });
        if (narrowed) r.notes.unshift("active test refused: your token is passive-tier; ran passive");
        return r;
      }
      case "get_findings": return w.findings();
      case "explain_finding": return w.explain(args.id);
      case "status": return { ...w.status(), transport: `A2A ${A2A_PROTOCOL_VERSION} JSON-RPC over HTTP (bearer auth)` };
    }
  }
}

function sendJson(res: ServerResponse, status: number, v: unknown, extra: Record<string, string> = {}) {
  const body = JSON.stringify(v);
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff", "content-length": Buffer.byteLength(body), ...extra });
  res.end(body);
}
const rpcErr = (id: unknown, code: number, message: string) => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message: clean(message) } });

function readBody(req: IncomingMessage, cap: number): Promise<string | null> {
  return new Promise((resolve, reject) => {
    const len = Number(req.headers["content-length"] ?? "NaN");
    if (Number.isFinite(len) && len > cap) return resolve(null);
    const chunks: Buffer[] = [];
    let n = 0;
    req.on("data", (c: Buffer) => {
      n += c.length;
      // over the cap: stop reading at once; the handler answers 413 and then destroys the connection (Codex review).
      if (n > cap) { req.removeAllListeners("data"); req.pause(); resolve(null); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

export async function startA2aServer(o: A2aOptions): Promise<{ server: Server; url: string; close: () => Promise<void> }> {
  const host = o.host ?? "127.0.0.1";
  if (!LOOPBACK.has(host)) {
    if (!o.allowRemote) throw new A2aStartError(`refusing to bind ${host}: a non-loopback bind needs --allow-remote`);
    if (o.watchCfg.allowedRoots.length === 0) throw new A2aStartError("a non-loopback bind needs DH_MCP_ALLOWED_ROOTS (remote agents choose paths on this disk)");
  }
  const cap = o.maxBodyBytes ?? DEFAULT_MAX_BODY;
  const adapter = new A2aAdapter({ cfg: o.watchCfg, timeoutMs: o.taskTimeoutMs ?? 120_000, waitMs: o.waitMs ?? 5_000 });
  let card: ReturnType<typeof agentCard>;
  const allowedHosts = new Set<string>();

  const server = createServer(async (req, res) => {
    try {
      const hostHdr = String(req.headers.host ?? "").toLowerCase().replace(/:\d+$/, "");
      if (!allowedHosts.has(hostHdr)) return sendJson(res, 421, { error: "misdirected_request" });
      const path = (req.url ?? "/").split("?")[0];
      if (path === AGENT_CARD_PATH) {
        if (req.method !== "GET" && req.method !== "HEAD") return sendJson(res, 405, { error: "method_not_allowed" }, { allow: "GET" });
        return sendJson(res, 200, card);
      }
      if (path !== RPC_PATH) return sendJson(res, 404, { error: "not_found" });
      if (req.method !== "POST") return sendJson(res, 405, { error: "method_not_allowed" }, { allow: "POST" });
      const p = await o.auth(req.headers.authorization);
      if (!p) { req.resume(); return sendJson(res, 401, { error: "unauthorized" }, { "www-authenticate": 'Bearer realm="xtarwall"' }); }
      const ct = String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
      if (ct !== "application/json" && ct !== "application/a2a+json") { req.resume(); return sendJson(res, 415, rpcErr(null, E.contentTypeNotSupported, "content-type must be application/json")); }
      const raw = await readBody(req, cap);
      if (raw === null) {
        res.on("finish", () => req.destroy());
        return sendJson(res, 413, rpcErr(null, E.invalidRequest, `request body over ${cap} bytes`), { connection: "close" });
      }
      let body: unknown;
      try { body = JSON.parse(raw); } catch { return sendJson(res, 200, rpcErr(null, E.parse, "parse error")); }
      if (Array.isArray(body)) return sendJson(res, 200, rpcErr(null, E.invalidRequest, "batch requests are not supported"));
      const b = body as { jsonrpc?: unknown; method?: unknown; id?: unknown };
      const id = typeof b?.id === "string" || typeof b?.id === "number" ? b.id : null;
      if (!b || typeof b !== "object" || b.jsonrpc !== "2.0" || typeof b.method !== "string") return sendJson(res, 200, rpcErr(id, E.invalidRequest, "invalid JSON-RPC request"));
      try {
        const result = await adapter.handle(body, p, req.headers);
        return sendJson(res, 200, { jsonrpc: "2.0", id, result });
      } catch (e) {
        if (e instanceof RpcError) return sendJson(res, 200, rpcErr(id, e.code, e.message));
        if (e instanceof RepoRefusal) return sendJson(res, 200, rpcErr(id, E.invalidParams, `${e.code}: ${e.message}`));
        process.stderr.write(`xtarwall-a2a: request failed: ${clean(e instanceof Error ? e.message : String(e), 1000)}\n`);
        return sendJson(res, 200, rpcErr(id, E.internal, "internal error (details in the server log)"));
      }
    } catch (e) {
      process.stderr.write(`xtarwall-a2a: ${clean(e instanceof Error ? e.message : String(e), 1000)}\n`);
      if (!res.headersSent) sendJson(res, 500, { error: "internal" });
    }
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 50;
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(o.port ?? 0, host, () => resolve()); });
  const port = (server.address() as AddressInfo).port;
  const hostPart = host.includes(":") ? `[${host}]` : host;
  const base = (o.publicUrl ?? `http://${hostPart}:${port}`).replace(/\/$/, "");
  for (const h of [...LOOPBACK, "[::1]", hostPart]) allowedHosts.add(h.toLowerCase());
  if (o.publicUrl) allowedHosts.add(new URL(o.publicUrl).hostname.toLowerCase());
  card = agentCard({ url: base + RPC_PATH, name: WATCH_NAME, version: WATCH_VERSION });
  return { server, url: base, close: () => new Promise((r) => server.close(() => r())) };
}
