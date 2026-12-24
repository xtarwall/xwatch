/**
 * 24 Dec 2026 (automatic review on da9974b, HIGH): a template is seeded only with the input names it uses; the seed
 * missed a tainted name that sits inside a NESTED template and is not the interpolation's first identifier, so the
 * sink in the nested template was silent. The seed now also takes every identifier in the raw interpolation text
 * (over-approximates: fails closed).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { prepareJvm } from "../src/mapper/lang/jvm/source.ts";
import { preparePy } from "../src/mapper/lang/python/source.ts";

function kinds(src: string, marker: string, lang: "jvm" | "python") {
  const p = lang === "jvm" ? prepareJvm(src, true) : preparePy(src);
  const at = src.indexOf(marker);
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), lang, { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}

test("nested template: the tainted name is not the first identifier (hit, or listed: never silent)", () => {
  const k = `fun Route.routes() {\n    get("/x") {\n        val h = call.parameters["h"]\n        val p = "x"\n        call.respondText("a \${p.plus("b \${Runtime.getRuntime().exec("ping -c 1 " + h)}")}")\n    }\n}\n`;
  const r = kinds(k, 'get("/x")', "jvm");
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget" || r.skipped === "calls_unread", JSON.stringify(r));
  const py = `@app.route("/x")\ndef show():\n    h = request.args.get("h")\n    p = "x"\n    return f"a {p + f'b {os.system(\"ping -c 1 \" + h)}'}"\n`;
  const r2 = kinds(py, "@app.route", "python");
  assert.ok(r2.kinds.includes("cmd_injection") || r2.skipped === "over_budget" || r2.skipped === "calls_unread", JSON.stringify(r2));
});

test("quiet twin: a nested template with no input stays quiet", () => {
  const k = `fun Route.routes() {\n    get("/x") {\n        val p = "x"\n        call.respondText("a \${p.plus("b \${p.length}")}")\n    }\n}\n`;
  assert.deepEqual(kinds(k, 'get("/x")', "jvm"), { kinds: [], skipped: undefined });
});
