/**
 * Laravel: a middleware group the app writes itself, its own `Authenticate` with a method of its own, and the group of the
 * API routes. Each rule with the same app made unsafe. In memory, nothing is run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

const OWN = "        if (0 === count($guards)) {\n            if (auth()->check()) {\n                return;\n            }\n        }\n\n        throw new AuthenticationException('no', $guards);\n";
const app = (o: { own?: string; group?: string; extra?: string; api?: string; route?: string } = {}) => mapFiles(Object.entries({
  artisan: "#!/usr/bin/env php\n", "composer.json": '{"require":{"laravel/framework":"^12.0"}}',
  "bootstrap/app.php": `<?php\nuse App\\Http\\Middleware\\Authenticate;\nreturn Application::configure()\n  ->withRouting(web: __DIR__ . '/../routes/web.php', api: __DIR__ . '/../routes/api.php')\n  ->withMiddleware(function (Middleware $middleware): void {\n    $middleware->group('api', [${o.api ?? "'auth:api'"}]);\n    $middleware->appendToGroup('full', [${o.group ?? "Authenticate::class"}]);\n${o.extra ?? ""}  })->create();\n`,
  "app/Http/Middleware/Authenticate.php": `<?php\nnamespace App\\Http\\Middleware;\nfinal class Authenticate {\n    public function handle($request, Closure $next, ...$guards) {\n        $this->authenticate($request, $guards);\n        return $next($request);\n    }\n    private function authenticate($request, array $guards) {\n${o.own ?? OWN}    }\n}\n`,
  "app/Http/Controllers/ItemController.php": "<?php\nnamespace App\\Http\\Controllers;\nclass ItemController {\n    public function purge() {\n        Item::query()->delete();\n    }\n}\n",
  "routes/web.php": "<?php\nuse App\\Http\\Controllers\\ItemController;\nRoute::group(['middleware' => 'full'], static function (): void {\n    Route::post('/purge', [ItemController::class, 'purge']);\n});\n",
  "routes/api.php": `<?php\nuse App\\Http\\Controllers\\ItemController;\nRoute::post('/wipe', [ItemController::class, 'purge'])${o.route ?? ""};\n`,
}).map(([path, text]) => ({ path, text }))).allRoutes;
const guard = (p: string, o = {}) => app(o).find((r) => r.path === p)!.facts.guard;

test("a group of the app, its own sign-in middleware and the API group count", () => {
  assert.deepEqual([guard("/purge"), guard("/api/wipe")], ["session", "session"]);
});
test("the same app made unsafe: never protected", () => {
  for (const [n, o] of Object.entries({
    "the method returns for everybody": { own: "        return;\n" },
    "the method returns behind a flag": { own: "        if (config('app.demo')) {\n            return;\n        }\n" + OWN },
    "the method only logs": { own: "        if (!auth()->check()) {\n            Log::info('guest');\n        }\n" },
    "the group holds no sign-in": { group: "'throttle:60,1'" },
    "the group is changed afterwards": { extra: "    $middleware->removeFromGroup('full', Authenticate::class);\n" },
  })) assert.equal(["session", "admin"].includes(guard("/purge", o)), false, n);
  for (const [n, o] of Object.entries({
    "the API group holds no sign-in": { api: "'throttle:60,1'" },
    "the route leaves the group": { route: "->name('wipe')->withoutMiddleware(['api'])" },
    "the group is changed afterwards": { extra: "    $middleware->removeFromGroup('api', 'auth:api');\n" },
  })) assert.equal(["session", "admin"].includes(guard("/api/wipe", o)), false, n);
});
