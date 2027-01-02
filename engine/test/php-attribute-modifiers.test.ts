import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

for (const [classModifiers, methodModifiers] of [
  ["", "public"],
  ["", "PUBLIC"],
  ["FiNaL", "PuBlIc StAtIc"],
  ["FINAL READONLY", "FINAL PUBLIC"],
]) {
  test(`Symfony attributes survive ${classModifiers || "no class modifier"} and ${methodModifiers}`, () => {
    const result = mapFiles([
      { path: "composer.json", text: JSON.stringify({ require: { "symfony/framework-bundle": "^7.0" } }) },
      { path: "src/Controller/ExampleController.php", text: `<?php
use Symfony\\Component\\Routing\\Attribute\\Route;
#[Route('/account')]
${classModifiers} class ExampleController {
    #[Route('/profile', methods: ['GET'])]
    ${methodModifiers} function profile() { return ['ok' => true]; }
}
` },
    ]);
    assert.deepEqual(result.allRoutes.map(({ method, path }) => [method, path]), [["GET", "/account/profile"]]);
    assert.equal(result.coverage.length, 0);
  });
}
