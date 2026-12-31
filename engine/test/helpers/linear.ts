/**
 * Linearity check without wall-clock thresholds (W13A-3, 29 Dec 2026).
 * Compares GROWTH between a base size and a grown size, in the same process, using the median of interleaved runs, so a
 * slow or loaded machine scales both sides alike. Linear growth by factor g gives a ratio near g; quadratic gives g*g.
 * The bound sits at (g + g*g) / 2 or lower, so a quadratic change can never pass (see xw39-linear-selftest.test.ts).
 */
const now = () => performance.now();
export const median = (xs: number[]) => { const s = [...xs].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]!; };

/** Median ms of `runs` interleaved runs of each of the two workloads (a = base, b = grown). */
export function medians(a: () => void, b: () => void, runs = 7): [number, number] {
  const ta: number[] = [], tb: number[] = [];
  for (let i = 0; i < runs; i++) {
    let t0 = now(); a(); ta.push(now() - t0);
    t0 = now(); b(); tb.push(now() - t0);
  }
  return [median(ta), median(tb)];
}

/** A base run under this is timer noise: the check FAILS (it never divides by a floor), so every ratio is measured on a base
 *  that is large enough for a quadratic grown run to be unmistakable (ratio ~ grow^2 whatever the machine). */
export const MIN_BASE_MS = 10;
/** Calibration never repeats a workload more than this many times (time cap). */
export const MAX_REPS = 20_000;

/** Growth ratio mb/ma, no floor. `grow` is the size factor between the workloads. Bound: strictly below the midpoint of
 *  linear (grow) and quadratic (grow^2), so a quadratic path fails and a linear one has a wide margin. A base median under
 *  MIN_BASE_MS is itself a failure (the workload was too small to prove anything). */
export function growth(a: () => void, b: () => void, grow: number, runs = 7, attempts = 3) {
  const bound = (grow + grow * grow) / 2;
  let best: { ma: number; mb: number; ratio: number } | undefined;
  // Load on a shared machine can distort one attempt (a spike during one side only). A linear path passes at least one clean
  // attempt; a quadratic path exceeds the bound in EVERY attempt, because its ratio is ~grow^2 whatever the noise (the
  // selftest proves that). So attempts never lets a quadratic change through; they only absorb a one-sided load spike.
  for (let i = 0; i < attempts; i++) {
    const [ma, mb] = medians(a, b, runs);
    const ratio = mb / Math.max(ma, 1e-6);
    if (!best || ratio < best.ratio) best = { ma, mb, ratio };
    if (ratio < bound && ma >= MIN_BASE_MS) break;
  }
  const { ma, mb, ratio } = best!;
  const big = ma >= MIN_BASE_MS;
  return { ma, mb, ratio, bound, ok: big && ratio < bound, msg: `${ma.toFixed(1)} -> ${mb.toFixed(1)} ms${big ? "" : ` (BASE UNDER ${MIN_BASE_MS} ms: workload too small to prove linearity)`}, ratio ${ratio.toFixed(2)} (linear ${grow}, quadratic ${grow * grow}, bound ${bound}, best of up to ${attempts} attempts)` };
}

/** Calibrated growth: `make(n)` builds the workload of size n. The base workload (size n0) is repeated k times inside the timed
 *  function until one base run takes about 1.5 x MIN_BASE_MS; the grown workload (size n0 x grow) is repeated the SAME k times.
 *  Repeating multiplies both sides by k, so linear stays at `grow` and quadratic at grow^2; the sizes stay the hostile ones. The
 *  bound is unchanged. */
export function growthCal(make: (n: number) => () => void, n0: number, grow: number, runs = 7, attempts = 3) {
  const fa = make(n0), fb = make(n0 * grow);
  fa(); fb(); // warm
  let k = 1;
  for (;;) {
    const t: number[] = [];
    for (let i = 0; i < 3; i++) { const t0 = now(); for (let j = 0; j < k; j++) fa(); t.push(now() - t0); }
    const m = median(t);
    if (m >= MIN_BASE_MS * 1.5 || k >= MAX_REPS) break;
    k = Math.min(MAX_REPS, Math.max(k * 2, Math.ceil(k * MIN_BASE_MS * 2 / Math.max(m, 1e-3))));
  }
  const rep = (f: () => void) => () => { for (let j = 0; j < k; j++) f(); };
  let g = growth(rep(fa), rep(fb), grow, runs, attempts);
  // The code can get faster between calibration and measuring (warm-up, or a load on the machine that ended), which leaves the
  // base too small to prove anything. Then measure again with more repeats: the bound stays the same, so quadratic still fails.
  for (let again = 0; again < 4 && g.ma < MIN_BASE_MS && k < MAX_REPS; again++) {
    k = Math.min(MAX_REPS, Math.max(k * 2, Math.ceil(k * MIN_BASE_MS * 2 / Math.max(g.ma, 1e-3))));
    g = growth(rep(fa), rep(fb), grow, runs, attempts);
  }
  if (process.env.XW_LINEAR_LOG) console.error(`[linear] n0=${n0} reps=${k} ${g.msg}`);
  return { ...g, reps: k, msg: `reps=${k} (n0 ${n0}): ${g.msg}` };
}
