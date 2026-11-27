/**
 * Model router — reasoning is RENTED, so route for cost and have a
 * fallback (frontier models sometimes refuse a legitimate pentest step). The IP
 * is the verification engine + corpus, never the prompt or a single provider.
 *
 * No-vendor-lock-in: each provider is ONE adapter behind this interface.
 * Money gate: a real provider adapter requires an API key. With no keyed adapter
 * registered, the router serves the deterministic MOCK adapter and reports zero
 * spend — so the whole engine builds and tests at $0 until the maintainer enables a key.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { RUN_BUDGET_ENV, runBudgetCentsFromEnv } from "../economics/budget-args.ts";

export type ModelKind = "mock" | "frontier" | "open-weight";
export type TaskKind = "routine" | "hard"; // routine 80% → cheap; hard → frontier

/**
 * P3-01: a routing hint from corpus retrieval. Opaque ids + a score only — never a
 * PoC, target or evidence. A hint can only make a call CHEAPER (re-order toward the
 * cheap tier); it never adds an adapter, so the money gate is unchanged.
 */
export interface RoutingHint {
  /** best retrieval score for this candidate, 0..1 */
  retrievalScore: number;
  /** the corpus entry id the score came from (for the ledger / audit) */
  corpusEntryId?: string;
}
/** a retrieval hit at or above this routes a "hard" task to routine (cheap-first) order. */
export const RETRIEVAL_CHEAP_TIER_THRESHOLD = 0.8;

export interface ModelRequest {
  task: TaskKind;
  system?: string;
  prompt: string;
  hint?: RoutingHint;
}
export interface ModelResult {
  text: string;
  adapter: string;
  kind: ModelKind;
  /** REAL spend. Always 0 for mock/simulated adapters (slo.ts counts > 0 as metered). */
  costCents: number;
  /** what the call WOULD cost at an assumed price table (simulated adapters only). Never billed. */
  simulatedCents?: number;
  refused?: boolean;
}

/** One router attempt (P3-01 accounting). The router had no ledger before this. */
export interface LedgerEntry {
  adapter: string;
  kind: ModelKind;
  task: TaskKind;
  /** the order actually used (a hint may turn "hard" into "routine") */
  effectiveTask: TaskKind;
  hinted: boolean;
  costCents: number;
  simulatedCents: number;
  outcome: "ok" | "refused" | "error" | "budget";
}

/**
 * Thrown when a paid call is refused BEFORE the provider is called (SEC-10): no run budget is set, the next call
 * would cross the budget, real spend already passed it, or the adapter's price estimate is not a valid number.
 */
export class BudgetExhaustedError extends Error {
  constructor(spent: number, next: number, budget: number | undefined, reason?: string) {
    super(
      reason ??
        (budget === undefined
          ? `no run budget set (${RUN_BUDGET_ENV}): a paid model call (${next}c) is refused — no provider was called`
          : `model budget exhausted: spent ${spent}c, next call ${next}c, budget ${budget}c — no provider was called`),
    );
    this.name = "BudgetExhaustedError";
  }
}

export interface ModelAdapter {
  readonly name: string;
  readonly kind: ModelKind;
  /** present + non-empty only when the adapter can actually bill a provider. */
  readonly hasKey: boolean;
  /** what one call is assumed to cost (cents) — used by the budget gate BEFORE calling. 0/absent = free. */
  readonly estimatedCents?: number;
  /** F8: a per-request upper bound (cents) for this call. When present the budget gate uses it instead of
   *  estimatedCents (a real vendor adapter prices the request's own size, not a flat per-call guess). */
  estimateFor?(req: ModelRequest): number | undefined;
  /** true for an adapter that can never bill (it reports simulated cents only). A run on such adapters is "mock". */
  readonly simulated?: boolean;
  complete(req: ModelRequest): Promise<ModelResult>;
}

/**
 * N3: the cost of ONE run (one assessment), from the router's own accounting.
 * Scoped by async context (AsyncLocalStorage), not by router instance: every router a run builds or shares
 * (the verify engine's, the bench's, a deployment-wide one) charges the run whose meterRun() it runs inside,
 * so concurrent runs on one shared router never mix and no caller has to pass a run id down.
 */
export interface RunCost {
  /** REAL spend in whole cents, rounded UP (the column is an integer): every billed call, refused and errored
   *  paid calls included (a refusal can bill; an errored paid call is charged its estimate, as the budget meter does). */
  costCents: number;
  /** every router attempt in the run: ok, refused, error and budget stops all count. */
  calls: number;
  refusedCalls: number;
  /** attempts on an adapter that can bill (not mock, not simulated). */
  paidCalls: number;
  /** "mock" when no attempt reached an adapter that can bill (a run with zero model calls included);
   *  otherwise the billing adapters' names, sorted, joined by "+". */
  provider: string;
  /** always true: a meterRun() result IS a metered cost, even when it is 0 on the mock. */
  metered: true;
}

/**
 * SEC-10 per run. The budget meter of one run (or of a router built
 * with an explicit budget for single-run use). `spent` counts real spend plus the estimates of errored paid calls;
 * `reserved` holds the estimates of paid calls in flight; `costUnknown` latches when a provider reported a cost that
 * is not a number of cents >= 0. All three are per meter, so one run's overspend never refuses another run.
 */
interface BudgetMeter { budget: number | undefined; spent: number; reserved: number; costUnknown: boolean; where: "run" | "router" }
const newMeter = (budget: number | undefined, where: BudgetMeter["where"]): BudgetMeter => ({ budget, spent: 0, reserved: 0, costUnknown: false, where });

interface MeterScope { cents: number; calls: number; refused: number; paid: number; providers: Set<string>; parent?: MeterScope; budget: BudgetMeter }
const METER = new AsyncLocalStorage<MeterScope>();
/** the per-run budget a meterRun() with no budget option takes: set by withRunBudget() and by every enclosing meterRun. */
const RUN_BUDGET_DEFAULT = new AsyncLocalStorage<{ budgetCents: number | undefined }>();

function checkBudget(b: number | undefined, what: string): number | undefined {
  if (b !== undefined && !(Number.isFinite(b) && b >= 0)) throw new Error(`${what} must be a finite number >= 0`);
  return b;
}

/**
 * Run `fn` with `budgetCents` as the budget of every run (meterRun) started inside it that names none. It meters and
 * enforces nothing itself, so it is safe around a loop of separate runs (each run gets its OWN budget of this size).
 * `undefined` = no budget: those runs make no paid call.
 */
export function withRunBudget<T>(budgetCents: number | undefined, fn: () => T): T {
  return RUN_BUDGET_DEFAULT.run({ budgetCents: checkBudget(budgetCents, "run budget") }, fn);
}
const canBill = (a: { kind: ModelKind; simulated?: boolean }) => a.kind !== "mock" && a.simulated !== true;

function meterAttempt(a: { name: string; kind: ModelKind; simulated?: boolean }, outcome: LedgerEntry["outcome"], cents: number): void {
  for (let s = METER.getStore(); s; s = s.parent) {
    s.calls += 1;
    if (outcome === "refused") s.refused += 1;
    // a "budget" outcome is a refusal BEFORE the provider was called: it is counted, but it touched no provider
    // (Codex review). The one "budget" outcome after a call (cost unknown) marks its provider via meterCharge.
    if (canBill(a) && outcome !== "budget") { s.paid += 1; s.providers.add(a.name); }
    s.cents += cents;
  }
}
function meterCharge(cents: number, calledAdapter?: { name: string; kind: ModelKind; simulated?: boolean }): void {
  for (let s = METER.getStore(); s; s = s.parent) {
    s.cents += cents;
    if (calledAdapter && canBill(calledAdapter)) { s.paid += 1; s.providers.add(calledAdapter.name); }
  }
}
function costOf(s: MeterScope): RunCost {
  const providers = [...s.providers].sort();
  return {
    costCents: Math.max(0, Math.ceil(s.cents - 1e-9)), calls: s.calls, refusedCalls: s.refused, paidCalls: s.paid,
    provider: providers.length ? providers.join("+") : "mock", metered: true,
  };
}

export type MeteredRun<T> = { ok: true; value: T; cost: RunCost } | { ok: false; error: unknown; cost: RunCost };

/** Where a run's budget comes from (first match wins). */
export interface MeterRunOptions {
  /** the run's budget in cents; present-but-undefined = no budget (no paid call). */
  budgetCents?: number;
  /** read DH_RUN_BUDGET_CENTS from this map instead (tests, or a config's own env). */
  env?: Record<string, string | undefined>;
}

/**
 * Run `fn` as ONE metered run with its OWN budget meter (SEC-10 per run). Never throws: a crash (a bad budget
 * included) returns { ok: false } with what was spent so far. A nested meterRun charges its parents too (so `dh scan`
 * can total its cases) and stays inside every enclosing run's budget.
 *
 * The run's budget: `opts.budgetCents` when the key is present, else DH_RUN_BUDGET_CENTS from `opts.env` when given,
 * else the nearest enclosing withRunBudget()/meterRun budget, else DH_RUN_BUDGET_CENTS from process.env.
 */
export async function meterRun<T>(fn: () => Promise<T>, opts: MeterRunOptions = {}): Promise<MeteredRun<T>> {
  const parent = METER.getStore();
  const scope: MeterScope = { cents: 0, calls: 0, refused: 0, paid: 0, providers: new Set(), parent, budget: newMeter(undefined, "run") };
  try {
    const inherited = RUN_BUDGET_DEFAULT.getStore();
    const budget = "budgetCents" in opts ? checkBudget(opts.budgetCents, "budgetCents")
      : opts.env ? runBudgetCentsFromEnv(opts.env)
      : inherited ? inherited.budgetCents
      : runBudgetCentsFromEnv();
    scope.budget.budget = budget;
    const value = await RUN_BUDGET_DEFAULT.run({ budgetCents: budget }, () => METER.run(scope, fn));
    return { ok: true, value, cost: costOf(scope) };
  } catch (error) {
    return { ok: false, error, cost: costOf(scope) };
  }
}

/** Deterministic, offline, free. The default so nothing spends by accident. */
export class MockAdapter implements ModelAdapter {
  readonly name = "mock";
  readonly kind: ModelKind = "mock";
  readonly hasKey = true; // it "works" without a provider
  private responder: (req: ModelRequest) => string;
  constructor(responder: (req: ModelRequest) => string = () => "") {
    this.responder = responder;
  }
  async complete(req: ModelRequest): Promise<ModelResult> {
    return { text: this.responder(req), adapter: this.name, kind: "mock", costCents: 0 };
  }
}

/**
 * A real provider adapter. Left intentionally un-wired to any network here: it
 * refuses to run without a key (money gate) and the actual fetch is injected, so
 * tests never hit the network and no spend happens during the build.
 */
export class ProviderAdapter implements ModelAdapter {
  readonly hasKey: boolean;
  readonly name: string;
  readonly kind: ModelKind;
  private opts: {
    apiKey?: string;
    centsPerCall?: number;
    call?: (req: ModelRequest, apiKey: string) => Promise<{ text: string; refused?: boolean; billed?: boolean }>;
  };
  constructor(
    name: string,
    kind: ModelKind,
    opts: {
      apiKey?: string;
      centsPerCall?: number;
      call?: (req: ModelRequest, apiKey: string) => Promise<{ text: string; refused?: boolean; billed?: boolean }>;
    },
  ) {
    this.name = name;
    this.kind = kind;
    this.opts = opts;
    this.hasKey = !!opts.apiKey;
  }
  /** No declared price = undefined, which the budget gate refuses (an unpriced keyed adapter must never read as free;
   *  declare centsPerCall: 0 explicitly for a genuinely free provider). */
  get estimatedCents(): number | undefined { return this.opts.centsPerCall; }
  async complete(req: ModelRequest): Promise<ModelResult> {
    if (!this.hasKey || !this.opts.call) {
      // money gate: never pretend to call a paid provider without a key.
      throw new Error(`${this.name}: no API key configured (spend is gated).`);
    }
    const r = await this.opts.call(req, this.opts.apiKey!);
    return {
      text: r.text,
      adapter: this.name,
      kind: this.kind,
      // a refusal can still bill: charge every attempted call unless the provider
      // says explicitly it was not billed (Codex review #7)
      costCents: r.billed === false ? 0 : this.opts.centsPerCall ?? 0,
      refused: r.refused,
    };
  }
}

export class ModelRouter {
  private adapters: ModelAdapter[] = [];
  private fallback: ModelAdapter;
  /**
   * SEC-10 per run: the budget belongs to the RUN (meterRun), not to the router, so concurrent runs sharing one router
   * each stop at their own budget. This meter is the router's own:
   * - built with an explicit budget (`opts.budgetCents`, or `opts.env` naming DH_RUN_BUDGET_CENTS) = a SINGLE-RUN
   *   router (the CLI, tests): its budget caps the calls it makes OUTSIDE any run scope. Inside a run scope the run's
   *   budget decides and this meter is not used, so even a shared explicit-budget router never couples two runs.
   * - built without one (`new ModelRouter()`, the shared/deployment router): a paid call OUTSIDE any run scope is
   *   refused before the provider is called; inside a run the run's budget decides.
   */
  private own: BudgetMeter;
  /**
   * The router's own budget: `opts.budgetCents` when passed, else DH_RUN_BUDGET_CENTS from `opts.env` when the key
   * `env` is present (a bad value throws here). process.env is never read here: a run reads it (meterRun).
   */
  constructor(fallback: ModelAdapter = new MockAdapter(), opts: { budgetCents?: number; env?: Record<string, string | undefined> } = {}) {
    this.fallback = fallback;
    const b = opts.budgetCents !== undefined ? checkBudget(opts.budgetCents, "budgetCents")
      : "env" in opts ? runBudgetCentsFromEnv(opts.env) : undefined;
    this.own = newMeter(b, "router");
  }

  /** the router's own (single-run) budget in cents; undefined = none: paid calls need a run scope with a budget. */
  get budget(): number | undefined {
    return this.own.budget;
  }

  register(a: ModelAdapter): this {
    this.adapters.push(a);
    return this;
  }

  /** choose by task, then try in order, falling back on refusal/error. */
  private candidates(task: TaskKind): ModelAdapter[] {
    const keyed = this.adapters.filter((a) => a.hasKey && a.kind !== "mock");
    const cheap = keyed.filter((a) => a.kind === "open-weight");
    const frontier = keyed.filter((a) => a.kind === "frontier");
    const order = task === "routine" ? [...cheap, ...frontier] : [...frontier, ...cheap];
    return [...order, this.fallback]; // fallback (mock) is always last
  }

  /** a confident retrieval hit routes hard → routine; anything else keeps the task. */
  static effectiveTask(req: ModelRequest): TaskKind {
    const s = req.hint?.retrievalScore;
    if (req.task === "hard" && typeof s === "number" && Number.isFinite(s) && s >= RETRIEVAL_CHEAP_TIER_THRESHOLD) {
      return "routine";
    }
    return req.task;
  }

  /** the ledger keeps the most recent attempts only (a long-lived router must not grow forever); totals are exact. */
  static readonly LEDGER_MAX = 1000;
  private entries: LedgerEntry[] = [];
  private sum = { costCents: 0, simulatedCents: 0, calls: 0 };
  /** recent attempts, in order (refusals and errors included: a refused call can still bill). */
  get ledger(): readonly LedgerEntry[] {
    return this.entries;
  }
  totals(): { costCents: number; simulatedCents: number; calls: number } {
    return { ...this.sum };
  }
  /** clears the ledger and its totals; no budget meter (the router's own or a run's) is reset. */
  resetLedger(): void {
    this.entries = [];
    this.sum = { costCents: 0, simulatedCents: 0, calls: 0 };
  }
  private record(e: LedgerEntry, a: { name: string; kind: ModelKind; simulated?: boolean }): void {
    meterAttempt(a, e.outcome, e.costCents);
    this.entries.push(e);
    if (this.entries.length > ModelRouter.LEDGER_MAX) this.entries.shift();
    this.sum.costCents += e.costCents;
    this.sum.simulatedCents += e.simulatedCents;
    this.sum.calls += 1;
  }

  /**
   * The budget meters a call is checked against and charged to: the innermost run scope (always: it IS the run), every
   * enclosing run that has a budget (a nested run stays inside it); the router's own meter only when the call is outside
   * any run (then it alone decides), so no router state is ever shared between runs.
   */
  private meters(): BudgetMeter[] {
    const out: BudgetMeter[] = [];
    const inner = METER.getStore();
    for (let s = inner; s; s = s.parent) if (s === inner || s.budget.budget !== undefined) out.push(s.budget);
    if (!inner) out.push(this.own); // inside a run the RUN decides: a router's own meter never spans runs (Codex review)
    return out;
  }

  /**
   * Fail closed. A mock adapter is always free. Any other adapter is refused when, on ANY of its meters:
   * - its price estimate is not a finite number >= 0 (NaN must never read as "free");
   * - an earlier call of that meter reported a cost that is not a number (spend unknown);
   * - real spend already passed the budget (no budget = 0): an adapter billed more than it estimated;
   * - it is paid (estimate > 0) and no budget is set, or spent + estimate would cross the budget.
   */
  private budgetRefusal(a: ModelAdapter, raw: unknown, meters: BudgetMeter[]): BudgetExhaustedError | null {
    if (a.kind === "mock") return null;
    if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) {
      const m = meters[0]!;
      return new BudgetExhaustedError(m.spent + m.reserved, 0, m.budget, `${a.name}: price estimate ${String(raw)} is not a number of cents >= 0 — refused, no provider was called`);
    }
    for (const m of meters) {
      // in-flight reservations count as spent, so concurrent run() calls cannot each pass the check (Codex review).
      const spent = m.spent + m.reserved;
      if (m.costUnknown) {
        return new BudgetExhaustedError(spent, raw, m.budget, `an earlier model call in this ${m.where === "run" ? "run" : "router"} reported a cost that is not a number of cents >= 0 — spend is unknown, no provider was called`);
      }
      if (spent > (m.budget ?? 0)) {
        return new BudgetExhaustedError(spent, raw, m.budget, `model spend ${spent}c is past the ${m.where === "run" ? "run" : "router"} budget (${m.budget ?? "none set"}) — no provider was called`);
      }
      if (raw > 0 && (m.budget === undefined || spent + raw > m.budget)) {
        if (m.budget === undefined && m.where === "router") {
          return new BudgetExhaustedError(spent, raw, undefined, `no run budget set (${RUN_BUDGET_ENV}): a paid model call (${raw}c) outside any run (meterRun) is refused — no provider was called`);
        }
        return new BudgetExhaustedError(spent, raw, m.budget);
      }
    }
    return null;
  }

  async run(req: ModelRequest): Promise<ModelResult> {
    let lastErr: unknown;
    const effectiveTask = ModelRouter.effectiveTask(req);
    const hinted = effectiveTask !== req.task;
    for (const a of this.candidates(effectiveTask)) {
      // budget hard-stop BEFORE any paid attempt (retrieval re-routing included, SEC-10):
      // the provider is never called without a budget, or once the next call would cross it.
      // read the estimate ONCE: the same number is checked and reserved.
      // no declared price on a billing adapter = undefined → refused by budgetRefusal (never read as free).
      const priced = a.estimateFor ? a.estimateFor(req) : a.estimatedCents;
      const estimate = a.kind === "mock" ? 0 : canBill(a) ? priced : priced ?? 0;
      const meters = this.meters();
      const refusal = this.budgetRefusal(a, estimate, meters);
      if (refusal) {
        this.record({ adapter: a.name, kind: a.kind, task: req.task, effectiveTask, hinted, costCents: 0, simulatedCents: 0, outcome: "budget" }, a);
        throw refusal;
      }
      // reserve the estimate synchronously, before the await; it is released only when the provider answers with a
      // valid cost. On a provider error it stays charged to the budget meter (the call may have billed).
      for (const m of meters) m.reserved += estimate;
      try {
        let r: ModelResult;
        try {
          r = await a.complete(req);
        } catch (e) {
          for (const m of meters) { m.reserved -= estimate; m.spent += estimate; } // conservative: an errored paid call may still have billed
          meterCharge(estimate); // the run is charged what the budget meter charged (N3)
          throw e;
        }
        for (const m of meters) m.reserved -= estimate;
        if (!(typeof r.costCents === "number" && Number.isFinite(r.costCents) && r.costCents >= 0)) {
          // a NaN/negative/infinite cost: spend is unknown. Stop this run and every later non-mock call.
          for (const m of meters) { m.costUnknown = true; m.spent += estimate; }
          meterCharge(estimate, a); // the provider WAS called; its cost is unknown, so the estimate is charged
          this.record({ adapter: a.name, kind: a.kind, task: req.task, effectiveTask, hinted, costCents: 0, simulatedCents: 0, outcome: "budget" }, a);
          throw new BudgetExhaustedError(meters[0]!.spent, 0, meters[0]!.budget, `${a.name} reported a cost that is not a number of cents >= 0 (${String(r.costCents)}) — spend is unknown, the run stops`);
        }
        for (const m of meters) m.spent += r.costCents;
        this.record({
          adapter: r.adapter, kind: r.kind, task: req.task, effectiveTask, hinted,
          costCents: r.costCents, simulatedCents: r.simulatedCents ?? 0, outcome: r.refused ? "refused" : "ok",
        }, a);
        if (r.refused) continue; // a refusal → try the next provider
        return r;
      } catch (e) {
        if (e instanceof BudgetExhaustedError) throw e;
        this.record({ adapter: a.name, kind: a.kind, task: req.task, effectiveTask, hinted, costCents: 0, simulatedCents: 0, outcome: "error" }, a);
        lastErr = e; // provider error → fall through
      }
    }
    throw new Error(`all model adapters failed: ${String(lastErr)}`);
  }
}
