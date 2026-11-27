/**
 * A2A wire constants and shapes, ONE place (P2-05). Spec: Agent2Agent Protocol 1.0.0
 * (https://a2a-protocol.org/latest/specification/, read 2026-11-27; tag v1.0.0 2026-03-12).
 * A spec correction is an edit to this file only.
 *
 *   §6.9   Agent Card at /.well-known/agent-card.json
 *   §3.6.1 clients send `A2A-Version: 1.0`; no header = 0.3 (this server speaks 1.0 only → VersionNotSupported)
 *   §9.4   JSON-RPC methods are PascalCase: SendMessage, GetTask, CancelTask, ListTasks, SendStreamingMessage, ...
 *   §4.1.3 task states TASK_STATE_*; §4.1.5 roles ROLE_USER / ROLE_AGENT; §4.1.6 a Part is one of text|raw|url|data
 *   §5.4   A2A error codes -32001..-32009
 *
 * ACP (IBM/BeeAI Agent Communication Protocol) merged into A2A under the Linux Foundation and its repo is archived
 * (https://github.com/orgs/i-am-bee/discussions/5), so there is no ACP binding: `Adapter` below is the seam a second
 * protocol would plug into (map its request to a Skill call, map the TaskView back).
 */
export const A2A_PROTOCOL_VERSION = "1.0";
export const AGENT_CARD_PATH = "/.well-known/agent-card.json";
export const RPC_PATH = "/a2a/v1";
export const VERSION_HEADER = "a2a-version";

export const M = {
  send: "SendMessage",
  get: "GetTask",
  cancel: "CancelTask",
  list: "ListTasks",
} as const;
/** methods in the spec that this server does not offer (capabilities say so): answered with UnsupportedOperation. */
export const UNSUPPORTED = new Set([
  "SendStreamingMessage", "SubscribeToTask", "GetExtendedAgentCard",
  "CreateTaskPushNotificationConfig", "GetTaskPushNotificationConfig", "ListTaskPushNotificationConfigs", "DeleteTaskPushNotificationConfig",
]);
export const PUSH_METHODS = /PushNotificationConfig/;

export const S = {
  submitted: "TASK_STATE_SUBMITTED",
  working: "TASK_STATE_WORKING",
  completed: "TASK_STATE_COMPLETED",
  failed: "TASK_STATE_FAILED",
  canceled: "TASK_STATE_CANCELED",
  rejected: "TASK_STATE_REJECTED",
} as const;
export type TaskState = (typeof S)[keyof typeof S];
export const TERMINAL: ReadonlySet<string> = new Set([S.completed, S.failed, S.canceled, S.rejected]);

export const ROLE_USER = "ROLE_USER";
export const ROLE_AGENT = "ROLE_AGENT";

/** JSON-RPC 2.0 + A2A §5.4 error codes. */
export const E = {
  parse: -32700, invalidRequest: -32600, methodNotFound: -32601, invalidParams: -32602, internal: -32603,
  taskNotFound: -32001, taskNotCancelable: -32002, pushNotSupported: -32003, unsupportedOperation: -32004,
  contentTypeNotSupported: -32005, versionNotSupported: -32009,
} as const;

/** The four skills, one per Watch tool. A message selects one with a data part {skill, ...args}. */
export const SKILLS = [
  { id: "scan_changes", tool: "xtarwall_scan_changes", name: "Scan local changes",
    description: "Scan what changed in a LOCAL git repo on the server's machine before a push or deploy. Send a data part {\"skill\":\"scan_changes\",\"repoPath\":\"/abs/path\",\"baseRef\"?,\"paths\"?,\"active\"?}. Passive unless the server's owner enabled active tests for their target. Returns redacted four-state findings and the signed-ledger check.",
    tags: ["security", "code-review", "pre-push", "local"], args: ["repoPath", "baseRef", "paths", "active"] },
  { id: "get_findings", tool: "xtarwall_get_findings", name: "Last findings",
    description: "Your last scan's findings, redacted (no PoC, target or evidence). Data part {\"skill\":\"get_findings\"}.",
    tags: ["security", "findings"], args: [] },
  { id: "explain_finding", tool: "xtarwall_explain_finding", name: "Explain a finding",
    description: "Explain one finding from your last scan (state, CWE, next step). Data part {\"skill\":\"explain_finding\",\"id\":\"f1\"}.",
    tags: ["security", "findings"], args: ["id"] },
  { id: "status", tool: "xtarwall_status", name: "Status",
    description: "Server status: model mode, budget, candidates and grants counts, whether active tests are allowed. Data part {\"skill\":\"status\"}.",
    tags: ["status"], args: [] },
] as const;
export type SkillId = (typeof SKILLS)[number]["id"];

export interface Part { text?: string; data?: unknown; mediaType?: string }
export interface Message { messageId: string; role: string; parts: Part[]; contextId?: string; taskId?: string }
export interface TaskView {
  id: string;
  contextId: string;
  status: { state: TaskState; timestamp: string; message?: Message };
  artifacts?: { artifactId: string; name: string; parts: Part[] }[];
}

/** a protocol adapter: turns an inbound request into a skill call. A2A is the only one (ACP merged into it). */
export interface Adapter {
  readonly name: string;
  handle(body: unknown, principal: { id: string; maxTier: "passive" | "active" }, headers: Record<string, string | string[] | undefined>): Promise<unknown>;
}

export function agentCard(o: { url: string; name: string; version: string }) {
  return {
    name: o.name,
    description: "Xtarwall Watch: a local-first security check another agent can ask before a push or deploy. It scans what changed in a local git repo, maps the change to the configured attack candidates, and answers with redacted four-state findings (confirmed / suspected / no_issue / not_assessed) and a signed-ledger check. Passive by default.",
    supportedInterfaces: [{ url: o.url, protocolBinding: "JSONRPC", protocolVersion: A2A_PROTOCOL_VERSION }],
    version: o.version,
    capabilities: { streaming: false, pushNotifications: false, extendedAgentCard: false },
    defaultInputModes: ["application/json"],
    defaultOutputModes: ["application/json", "text/plain"],
    skills: SKILLS.map((s) => ({ id: s.id, name: s.name, description: s.description, tags: [...s.tags], inputModes: ["application/json"], outputModes: ["application/json"] })),
    securitySchemes: { bearer: { httpAuthSecurityScheme: { scheme: "Bearer", description: "A token whose sha256 the server's owner configured, or an F2 capability token (dhcap1.…)." } } },
    securityRequirements: [{ schemes: { bearer: { list: [] } } }],
  };
}
