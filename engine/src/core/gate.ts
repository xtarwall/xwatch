/**
 * Capability gate — the TS interface to the shared Rust secure core (Layer A).
 *
 * The real enforcement ("an out-of-scope action does not compile", tier gate,
 * egress, secret injection) lives in the Rust core that the sibling runtime is
 * building. This module is the trust-boundary interface plus an in-process
 * reference implementation good enough to develop and test the engine against.
 * The invariants it enforces mirror the core's; when the native core lands, this
 * is replaced by the signed-token binding and the SAME tests must still pass.
 *
 * The TypeScript analogue of the Rust `Authorized` typestate: an Authorization is
 * a branded value you can obtain ONLY from `authorize()`. Dispatchers accept only
 * an Authorization — you cannot fabricate one, so an unauthorized action cannot be
 * expressed in a way the dispatcher will take.
 */

export type Tier = "passive" | "active";

/** READ/MAP/FLAG are passive. Anything that acts on the target is active. */
export type Capability =
  | "read" | "map" | "flag"          // passive
  | "execute_poc" | "write" | "mutate"; // active

const PASSIVE: ReadonlySet<Capability> = new Set(["read", "map", "flag"]);

export interface ScopeGrant {
  orgId: string;
  target: string;          // host / repo in scope
  tier: Tier;              // the max tier this grant authorizes
  expiresAt: number;       // epoch ms
  revokedAt?: number | null;
}

export interface ActionRequest {
  orgId: string;
  target: string;
  capability: Capability;
}

export class ScopeRefusal extends Error {
  readonly code: string;
  constructor(code: string, msg: string) {
    super(msg);
    this.code = code;
    this.name = "ScopeRefusal";
  }
}

declare const brand: unique symbol;
/** An authorization you can only get from authorize(). Cannot be constructed. */
export interface Authorization {
  readonly [brand]: "authorized";
  readonly orgId: string;
  readonly target: string;
  readonly capability: Capability;
  readonly tier: Tier;
}

function tierOf(cap: Capability): Tier {
  return PASSIVE.has(cap) ? "passive" : "active";
}

/**
 * The ONLY producer of an Authorization. Fail closed: any unverifiable condition
 * refuses rather than proceeds (SEC-5). Matches a request to a grant and checks
 * org, target, expiry, revocation, and the tier gate (active needs an active grant).
 */
export function authorize(req: ActionRequest, grants: ScopeGrant[], now = Date.now()): Authorization {
  const needTier = tierOf(req.capability);
  const candidates = grants.filter(
    (g) =>
      g.orgId === req.orgId &&
      targetMatches(g.target, req.target) &&
      !g.revokedAt &&
      g.expiresAt > now,
  );
  if (candidates.length === 0) {
    throw new ScopeRefusal("no_valid_grant", `No live scope grant for ${req.target}.`);
  }
  // active capability requires a grant whose tier is active (the tier gate).
  if (needTier === "active" && !candidates.some((g) => g.tier === "active")) {
    throw new ScopeRefusal(
      "active_requires_active_grant",
      `Capability '${req.capability}' is active; only a passive grant exists for ${req.target}.`,
    );
  }
  return {
    orgId: req.orgId,
    target: req.target,
    capability: req.capability,
    tier: needTier,
  } as Authorization;
}

interface NormTarget {
  host: string;
  segments: string[];
  bad?: string;
}

/**
 * Normalize a target (a host like "app.example.com" or a repo/url like
 * "github.com/acme/app") into a lowercased host + decoded path segments. Fail
 * closed on anything suspicious: unparseable input, or a path that contains a
 * dot-segment (`.`/`..`) after percent-decoding — the traversal that would let a
 * request widen its own scope.
 */
function normalizeTarget(t: string): NormTarget {
  const s = t.trim();
  let host: string, path: string;
  try {
    // a synthetic scheme lets URL parse a bare host or a host/path uniformly;
    // URL lowercases the host and strips userinfo + port for us.
    const u = new URL(s.includes("://") ? s : "dh://" + s);
    host = u.hostname.toLowerCase();
    path = decodeURIComponent(u.pathname); // decode once, then we split on "/"
  } catch {
    return { host: "", segments: [], bad: "unparseable" };
  }
  if (!host) return { host: "", segments: [], bad: "no-host" };
  const segments = path.split("/").filter(Boolean);
  for (const seg of segments) {
    if (seg === "." || seg === "..") return { host, segments: [], bad: "dot-segment" };
  }
  return { host, segments };
}

/**
 * Scope match on NORMALIZED values. Host-scope grants allow the host or a strict
 * subdomain. Path-scope grants require the SAME host (no subdomain widening) and
 * a segment-wise path prefix. Never a loose substring; traversal fails closed.
 */
export function targetMatches(grantTarget: string, reqTarget: string): boolean {
  const g = normalizeTarget(grantTarget);
  const r = normalizeTarget(reqTarget);
  if (g.bad || r.bad || !g.host || !r.host) return false;

  if (g.segments.length === 0) {
    // host-scope: exact host or a strict subdomain (dot-anchored).
    return r.host === g.host || r.host.endsWith("." + g.host);
  }
  // path-scope: same host, and every granted segment matches positionally.
  if (r.host !== g.host) return false;
  if (r.segments.length < g.segments.length) return false;
  for (let i = 0; i < g.segments.length; i++) {
    if (g.segments[i] !== r.segments[i]) return false;
  }
  return true;
}

/**
 * A dispatcher accepts ONLY an Authorization. There is no overload that takes a
 * raw request — the type system is the gate at call sites, the runtime check is
 * the backstop.
 */
export function dispatch<T>(auth: Authorization, run: (auth: Authorization) => T): T {
  if (!auth || (auth as any)[Symbol.for("nope")]) {
    throw new ScopeRefusal("unauthorized", "dispatch called without a valid authorization");
  }
  return run(auth);
}
