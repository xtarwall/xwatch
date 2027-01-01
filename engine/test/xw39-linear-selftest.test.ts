/** W13A-3: the growth check must FAIL on a quadratic stand-in and PASS on a linear one (proof it was not loosened). */
import { test } from "node:test";
import assert from "node:assert/strict";
import { growth, growthCal, MIN_BASE_MS } from "./helpers/linear.ts";

let sink = 0;
const linear = (n: number) => () => { let s = 0; for (let i = 0; i < n; i++) s += i % 7; sink += s; };
const data = (n: number) => { const a = new Float64Array(n); let x = 12345; for (let i = 0; i < n; i++) { x = (x * 1103515245 + 12345) % 2147483648; a[i] = x; } return a; };
// all-pairs count: n*n data-dependent comparisons (cannot be folded away)
const quadratic = (n: number) => { const a = data(n); return () => { let c = 0; for (let i = 0; i < n; i++) for (let j = 0; j < n; j++) if (a[j]! < a[i]!) c++; sink += c; }; };

test("W13A-3 selftest: a quadratic stand-in FAILS the growth check at 2x and 4x, a linear one passes", () => {
  quadratic(500)(); linear(1_000_000)(); linear(40_000_000)(); // warm-up: JIT tiering must not skew the base
  for (const g of [2, 4]) {
    // warm up the very work that is measured, as growthCal does: on a cold shared machine the first base runs were slow (24.3 ms
    // instead of about 15), which makes a quadratic look linear. The bound and the attempts stay the same.
    const qa = quadratic(2_500), qb = quadratic(2_500 * g); for (let i = 0; i < 4; i++) { qa(); qb(); }
    const q = growth(qa, qb, g, 5);
    assert.ok(!q.ok, `quadratic must fail: ${q.msg}`);
    const l = growth(linear(40_000_000), linear(40_000_000 * g), g, 3);
    assert.ok(l.ok, `linear must pass: ${l.msg}`);
  }
  assert.ok(sink >= 0);
});

// W13A-3F: the SAME calibrated small-base path the real cases use must fail a quadratic of every base size, down to ~0.02 ms
// (the old check divided by a 3 ms floor, so a 1.2 ms base quadratic at 4x scored 6.4 < 10 and passed).
test("W13A-3F selftest: calibrated growth FAILS a quadratic stand-in at every base size (0.02 ms .. ms) and shape, passes linear", () => {
  quadratic(300)(); linear(300_000)();
  for (const g of [2, 4]) {
    // sizes chosen so one base op costs about 0.02, 0.2, 1 and 5 ms
    for (const n0 of [30, 250, 600]) {
      const q = growthCal(quadratic, n0, g, 5, 1);
      assert.ok(!q.ok, `quadratic n0=${n0} x${g} must fail: ${q.msg}`);
      assert.ok(q.ratio > q.bound, `quadratic n0=${n0} x${g} must exceed the bound, not just miss the base: ${q.msg}`);
      assert.ok(q.ma >= MIN_BASE_MS, `calibrated base must be >= ${MIN_BASE_MS} ms: ${q.msg}`);
    }
    // bilinear (keys x uses doubled together, the M3 shape): grows by g*g when both dimensions grow by g
    const bilinear = (n: number) => { const a = data(n), b = data(Math.max(1, n >> 3)); return () => { let c = 0; for (let i = 0; i < a.length; i++) for (let j = 0; j < b.length; j++) if (b[j]! < a[i]!) c++; sink += c; }; };
    for (const n0 of [200, 800]) {
      const q = growthCal(bilinear, n0, g, 5, 1);
      assert.ok(!q.ok && q.ratio > q.bound, `bilinear n0=${n0} x${g} must fail: ${q.msg}`);
    }
    for (const n0 of [100_000, 3_000_000]) {
      const l = growthCal(linear, n0, g, 5);
      assert.ok(l.ok, `linear n0=${n0} x${g} must pass: ${l.msg}`);
    }
  }
  // an uncalibrated base under the minimum fails by itself (no floor to hide behind), even when the ratio looks linear
  const tiny = growth(linear(2_000), linear(8_000), 4, 5, 1);
  assert.ok(!tiny.ok && tiny.ma < MIN_BASE_MS, `a tiny base must fail: ${tiny.msg}`);
});

test("calibrated growth measures again when the code got faster after calibration (warm-up, or a load that ended)", () => {
  const spin = (ms: number) => { const end = performance.now() + ms; while (performance.now() < end) sink++; };
  const make = (perSize: number) => (n: number) => { let calls = 0; return () => spin(++calls <= 4 ? 20 : perSize * n ** (perSize > 1 ? 1 : 2)); };
  // slow while it is calibrated, then 2 ms at the base size: linear passes on a larger base, quadratic still fails
  const l = growthCal(make(2), 1, 4, 3);
  assert.ok(l.ok, `linear must pass: ${l.msg}`);
  assert.ok(l.ma >= MIN_BASE_MS && l.reps > 1, l.msg);
  const q = growthCal(make(1), 1, 4, 3, 1);
  assert.ok(!q.ok && q.ratio > q.bound, `quadratic must fail: ${q.msg}`);
});
