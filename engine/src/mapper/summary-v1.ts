/**
 * The app summary the mapper produces: the `app`, `routes` and `deps` parts of schema v1
 * (XWATCH-AUTO-PLAN section 4.2). The envelope (`v`, `client`, `repoTag`) and the strict
 * validator belong to lane L1; this file is the mapper's own copy of the field list, kept
 * behind one small interface so switching to L1's types is a one-import change.
 *
 * Rule (4.1): every value here is an enum member, a small integer or an opaque handle.
 * Nothing in this shape can carry text read from the repo.
 */

export const FRAMEWORKS = ["next-app", "next-pages", "express", "hono", "fastify", "unknown"] as const;
export type Framework = (typeof FRAMEWORKS)[number];
/** = intel/profile.ts AUTH_MODELS */
export const AUTH_KINDS = ["none", "session", "api_key", "signature", "admin", "unknown"] as const;
export type AuthKind = (typeof AUTH_KINDS)[number];
export const AUTH_PROVIDERS = ["supabase", "clerk", "next-auth", "custom", "unknown"] as const;
export type AuthProvider = (typeof AUTH_PROVIDERS)[number];
export const DATA_STORES = ["postgres", "supabase", "mongo", "sqlite", "unknown"] as const;
export type DataStore = (typeof DATA_STORES)[number];
export const DEPLOY_HINTS = ["cloudflare", "vercel", "node", "docker", "unknown"] as const;
export type DeployHint = (typeof DEPLOY_HINTS)[number];
export const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"] as const;
export type Method = (typeof METHODS)[number];
export const SEGMENT_TAGS = ["billing", "admin", "auth", "webhook", "upload", "ai", "other"] as const;
export type SegmentTag = (typeof SEGMENT_TAGS)[number];
export type Segment = "param" | `lit:${SegmentTag}`;
export const TOUCHES = ["money", "credits", "ai_call", "personal_data", "credentials", "admin", "upload", "webhook"] as const;
export type Touch = (typeof TOUCHES)[number];
export const TRI = ["yes", "no", "unknown"] as const;
export type Tri = (typeof TRI)[number];
export const DEPS = [
  "stripe", "paddle", "openai", "anthropic", "ai-sdk", "supabase", "clerk", "next-auth", "prisma", "drizzle",
  "zod", "upstash-ratelimit", "express-rate-limit", "multer", "jsonwebtoken", "bcrypt", "passport", "mongoose", "pg",
] as const;
export type Dep = (typeof DEPS)[number];

export interface AppFacts {
  framework: Framework;
  frameworkMajor: number;
  auth: AuthKind;
  authProvider: AuthProvider;
  dataStore: DataStore;
  deployHint: DeployHint;
}

export interface RouteFacts {
  h: string;
  method: Method;
  shape: Segment[];
  guard: AuthKind;
  ownerCheck: Tri;
  touches: Touch[];
  validatesInput: Tri;
  rateLimited: Tri;
  idempotency: Tri;
  clientOnlyCheck: Tri;
}

/** What the mapper hands to the payload builder (L1/L5 add v, client, repoTag). */
export interface AppSummary {
  app: AppFacts;
  routes: RouteFacts[];
  deps: Dep[];
}

export const LIMITS = { maxRoutes: 500, maxTagsPerRoute: 16, maxDeps: 40, maxBodyBytes: 128 * 1024 } as const;
export const HANDLE_RE = /^r[0-9]{1,4}$/;
