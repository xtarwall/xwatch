import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

const check = (parent: string, body: string | null, options: { namespace?: string; uses?: string; child?: string; parentNamespace?: string; parentPath?: string; autoloadFiles?: string[]; extra?: { path: string; text: string }[] } = {}) => {
  const child = options.child ?? "Child";
  const files = [
    { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, autoload: { "psr-4": { "App\\": "app/" }, files: options.autoloadFiles ?? [] } }) },
    { path: "routes/web.php", text: `<?php
${options.namespace ? `namespace ${options.namespace};` : ""}
use Illuminate\\Support\\Facades\\Route;
use Illuminate\\Http\\Request;
${options.uses ?? ""}
class ${child} extends ${parent} {}
Route::get('/x', function (Request $request) {
    $h = $request->query('h');
    return new ${child}($h);
});
` },
  ];
  const parentNamespace = options.parentNamespace ?? "App";
  if (body !== null) files.push({ path: options.parentPath ?? "app/Base.php", text: `<?php\n${parentNamespace ? `namespace ${parentNamespace};` : ""}\nclass Base { ${body} }\n` });
  files.push(...options.extra ?? []);
  const result = mapFiles(files);
  return {
    kinds: result.localChecks.filter(f => f.path === "/x").map(f => f.kind).sort(),
    skipped: result.localSkipped.filter(f => f.path === "/x").map(f => f.reason),
  };
};
const unsafe = 'public function __construct($h) { system("ping " . $h); }';
const harmless = 'public function __construct($h) { $this->length = strlen($h); }';
const hit = { kinds: ["cmd_injection"], skipped: [] };
const quiet = { kinds: [], skipped: [] };
const unread = { kinds: [], skipped: ["calls_unread"] };

test("PHP: a fully qualified base constructor is followed through Composer", () => {
  assert.deepEqual(check("\\App\\Base", unsafe), hit);
});
test("PHP: a qualified base relative to the global namespace is followed", () => {
  assert.deepEqual(check("App\\Base", unsafe), hit);
});
test("PHP: a qualified base relative to the current namespace is followed", () => {
  assert.deepEqual(check("Sub\\Base", unsafe, { namespace: "App", parentNamespace: "App\\Sub", parentPath: "app/Sub/Base.php" }), hit);
});
test("PHP: a namespace alias in a qualified base is resolved", () => {
  assert.deepEqual(check("Project\\Base", unsafe, { uses: "use App as Project;" }), hit);
});
test("PHP: a qualified parent with the same short name is not mistaken for the child", () => {
  assert.deepEqual(check("\\App\\Base", unsafe, { child: "Base" }), hit);
});
test("PHP: a harmless qualified constructor and a field-only base stay quiet", () => {
  assert.deepEqual(check("\\App\\Base", harmless), quiet);
  assert.deepEqual(check("\\App\\Base", "public $value;"), quiet);
});
test("PHP: missing qualified parents are still listed, not called harmless", () => {
  assert.deepEqual(check("\\App\\Base", null), unread);
});
test("PHP: known built-in qualified parents remain harmless", () => {
  assert.deepEqual(check("\\RuntimeException", null), quiet);
});
test("PHP: a qualified inheritance cycle remains unread rather than recursing", () => {
  assert.deepEqual(check("\\Child", null), unread);
});

test("PHP: a fully qualified global base cannot borrow a harmless use alias", () => {
  const result = check("\\Base", unsafe, {
    parentNamespace: "", parentPath: "lib/global.php", autoloadFiles: ["lib/global.php"],
    uses: "use App\\Harmless as Base;",
    extra: [{ path: "app/Harmless.php", text: "<?php namespace App; class Harmless { public $value; }" }],
  });
  assert.deepEqual(result.kinds, ["cmd_injection"]);
});

test("PHP: a qualified harmless parent does not follow an unrelated unsafe use alias", () => {
  assert.deepEqual(check("\\App\\Base", harmless, {
    uses: "use App\\Evil as Base;",
    extra: [{ path: "app/Evil.php", text: `<?php namespace App; class Evil { ${unsafe} }` }],
  }), quiet);
});

test("PHP: a missing fully qualified global base is not answered by a bare alias", () => {
  assert.deepEqual(check("\\Base", null, {
    uses: "use App\\Harmless as Base;",
    extra: [{ path: "app/Harmless.php", text: "<?php namespace App; class Harmless { public $value; }" }],
  }), unread);
});
