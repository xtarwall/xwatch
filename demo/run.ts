/**
 * The public Xtarwall demo: run ~10 attacks + 17 safe controls against the bundled fictional app (Nimbus Notes)
 * and print the scorecard. Anyone sees a real proof in five minutes and can re-run this slice of the benchmark.
 *
 *   node --experimental-strip-types demo/run.ts
 *
 * A fresh copy of the demo app is booted for EACH case, so every case is independent and the result is
 * deterministic. The attacks only work against this bundled app. Exit 0 iff every attack fired and no safe
 * control did (the "no exploit, no alert" guarantee).
 */
import { startNimbus } from "./nimbus-app.ts";
import { CASES } from "./demo-cases.ts";

interface Row { id: string; kind: "vuln" | "safe"; family: string; title: string; fired: boolean; ok: boolean; evidence: Record<string, unknown> }

async function main() {
  const rows: Row[] = [];
  for (const c of CASES) {
    const app = await startNimbus();
    try {
      const { fired, evidence } = await c.run(app.url);
      const ok = c.kind === "vuln" ? fired : !fired; // vuln must fire (TP); safe must not (TN)
      rows.push({ id: c.id, kind: c.kind, family: c.family, title: c.title, fired, ok, evidence });
    } finally {
      await app.close();
    }
  }

  const vuln = rows.filter((r) => r.kind === "vuln");
  const safe = rows.filter((r) => r.kind === "safe");
  const tp = vuln.filter((r) => r.fired).length;      // confirmed findings
  const fn = vuln.filter((r) => !r.fired).length;     // a real flaw we missed
  const fp = safe.filter((r) => r.fired).length;      // a false alarm (must be 0)
  const tn = safe.filter((r) => !r.fired).length;

  console.log(`\nXtarwall — public demo benchmark (Nimbus Notes, a fictional app)\n` + "=".repeat(66));
  for (const r of rows) {
    const mark = r.ok ? "OK " : "XX ";
    const tag = r.kind === "vuln" ? (r.fired ? "PROVEN   " : "MISSED   ") : (r.fired ? "FALSE-ALARM" : "silent   ");
    console.log(`  ${mark} ${tag} ${r.id.padEnd(4)} ${r.title}`);
  }
  console.log("-".repeat(66));
  console.log(`  ${tp} of ${vuln.length} attacks proven by execution  ·  ${fp} false alarms on ${safe.length} safe controls`);
  console.log(`  TP=${tp} FP=${fp} FN=${fn} TN=${tn}  ·  no exploit, no alert`);
  const pass = tp === vuln.length && fp === 0;
  console.log(pass ? `\n  PASS — every attack fired, every safe control stayed silent.\n` : `\n  FAIL — see the XX rows above.\n`);
  process.exit(pass ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(2); });
