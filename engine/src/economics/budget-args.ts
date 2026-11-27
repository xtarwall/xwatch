/**
 * The run budget: a run STOPS HARD at the budget he sets.
 *
 * ONE source: the env variable `DH_RUN_BUDGET_CENTS` (whole cents, real spend, per model router = per run).
 * - unset or empty → no budget: free/mock model calls run, every PAID call is refused before the provider is called.
 * - a whole number of cents >= 0 → the cap. `0` = no paid call at all.
 * - anything else ("abc", "-1", "1.5", "1e3", "0x10", " 5 ") → an error; `dh` refuses to start.
 *
 * Strict on purpose: `Number("")` is 0, `Number("0x10")` is 16 and `Number("1e3")` is 1000, so a typo must never
 * silently become a different cap.
 */
export const RUN_BUDGET_ENV = "DH_RUN_BUDGET_CENTS";

/** a cap above this is a typo, not a budget (one million dollars in cents). */
export const RUN_BUDGET_MAX_CENTS = 100_000_000;

export function parseRunBudgetCents(raw: string | undefined): number | undefined {
  if (raw === undefined || raw === "") return undefined;
  if (!/^(0|[1-9][0-9]{0,8})$/.test(raw)) {
    throw new Error(`${RUN_BUDGET_ENV} must be a whole number of cents >= 0 (got ${JSON.stringify(raw.slice(0, 32))})`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n > RUN_BUDGET_MAX_CENTS) {
    throw new Error(`${RUN_BUDGET_ENV} must be at most ${RUN_BUDGET_MAX_CENTS} cents`);
  }
  return n;
}

/** read the budget from an env map (defaults to process.env where one exists). Throws on a bad value. */
export function runBudgetCentsFromEnv(env: Record<string, string | undefined> | undefined = defaultEnv()): number | undefined {
  return parseRunBudgetCents(env?.[RUN_BUDGET_ENV]);
}

function defaultEnv(): Record<string, string | undefined> | undefined {
  const p = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  return p?.env;
}
