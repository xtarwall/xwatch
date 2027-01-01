/**
 * Three findings that were false on a real Go project, and the same code with the protection taken away: a table name that
 * passed a pattern of letters, digits and "_", and an address with a fixed host in front. The unsafe twins must be found.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

const MOD = { path: "go.mod", text: "module depot\n\ngo 1.22\n\nrequire github.com/labstack/echo/v4 v4.12.0\n" };
const MAIN = { path: "main.go", text: `package main\n\nimport (\n\t"github.com/labstack/echo/v4"\n\t"depot/store"\n)\n\nfunc wipe(c echo.Context) error {\n\ttable := c.Param("table")\n\treturn store.Wipe(table)\n}\nfunc image(c echo.Context) error {\n\treturn store.Fetch(c.Param("image"))\n}\nfunc main() {\n\te := echo.New()\n\te.PATCH("/wipe/:table", wipe)\n\te.GET("/image/:image", image)\n\te.Start(":80")\n}\n` };
const store = (o: { pattern?: string; check?: string; refuse?: string; after?: string; host?: string; konst?: string } = {}) => ({ path: "store/store.go", text: `package store\n\nimport (\n\t"fmt"\n\t"net/http"\n\t"regexp"\n)\n\nvar plain = regexp.MustCompile(\`${o.pattern ?? "^[a-zA-Z_][a-zA-Z0-9_]*$"}\`)\n\n${o.konst ? `const (\n\tapi = ${o.konst}\n)\n` : ""}func checkName(name string) error {\n\tif !plain.MatchString(name) {\n\t\treturn ${o.refuse ?? 'fmt.Errorf("bad name: %q", name)'}\n\t}\n\treturn nil\n}\n\nfunc Wipe(table string) error {\n${o.check ?? "\tif err := checkName(table); err != nil {\n\t\treturn err\n\t}\n"}${o.after ?? ""}\t_, err := db.Query(\`DELETE FROM "\` + table + \`"\`)\n\treturn err\n}\n\nfunc Fetch(name string) error {\n\treq, err := http.NewRequest("GET", ${o.host ?? '"https://images.example.com/"'}+name, nil)\n\tif err != nil {\n\t\treturn err\n\t}\n\t_, err = client.Do(req)\n\treturn err\n}\n` });
const kinds = (o = {}) => mapFiles([MOD, MAIN, store(o)]).localChecks.map((c) => c.kind);

test("a name that passed a pattern of plain characters, and a fixed host in front: nothing to report", () => {
  assert.deepEqual(kinds(), []);
  assert.deepEqual(kinds({ host: "api", konst: '"https://api.example.com/"' }), []);
});
test("the same code with the protection taken away is found", () => {
  for (const [n, o] of Object.entries({
    "no check": { check: "" },
    "the pattern has no end": { pattern: "^[a-zA-Z_]+" },
    "the pattern has no start": { pattern: "[a-zA-Z_]+$" },
    "the pattern lets a quote in": { pattern: "^[a-zA-Z_\"]+$" },
    "the check says nothing": { refuse: "nil" },
    "the answer of the check is thrown away": { check: "\tcheckName(table)\n" },
    "the check runs only sometimes": { check: "\tif strict {\n\t\tif err := checkName(table); err != nil {\n\t\t\treturn err\n\t\t}\n\t}\n" },
    "the check is about another name": { check: "\tif err := checkName(other); err != nil {\n\t\treturn err\n\t}\n" },
  })) assert.ok(kinds(o).includes("sql_concat"), n);
  for (const konst of ['"https://"', '"https://api.example.com"', "base()"]) assert.ok(kinds({ host: "api", konst }).includes("ssrf"), konst);
  for (const host of ['"https://"', '"https://images.example.com"', '"https://images."']) assert.ok(kinds({ host }).includes("ssrf"), host);
});
