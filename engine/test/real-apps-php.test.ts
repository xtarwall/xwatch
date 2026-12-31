/**
 * Laravel route files loaded by a name put together at run time, and the app's own sign-in middleware read by its code
 * (real-apps, 1 Jan 2027). Each guarded shape has an unsafe twin. In memory only.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

const app = (handle: string, load = "base_path(sprintf('routes/%s.main.php', $kind))", cls = "AuthenticateMember") => {
  const r = mapFiles([
    { path: "composer.json", text: '{"require":{"laravel/framework":"^12.0"}}' },
    { path: "app/Providers/RouteServiceProvider.php", text: `<?php\nnamespace App\\Providers;\nuse Illuminate\\Support\\Facades\\Route;\nclass RouteServiceProvider {\n  public static function load(string $kind): void {\n    Route::group([], ${load});\n  }\n}\n` },
    { path: "bootstrap/app.php", text: `<?php\nuse App\\Http\\Middleware\\${cls};\nreturn Application::configure()\n  ->withRouting(using: static function (): void { RouteServiceProvider::load('web'); })\n  ->withMiddleware(static function (Middleware $middleware): void { $middleware->alias(['member' => ${cls}::class]); })\n  ->create();\n` },
    { path: `app/Http/Middleware/${cls}.php`, text: `<?php\nnamespace App\\Http\\Middleware;\nclass ${cls} {\n  public function handle(Request $request, Closure $next) {\n    ${handle}\n  }\n}\n` },
    { path: "routes/web.main.php", text: "<?php\nuse App\\Http\\Controllers\\WipeController;\nRoute::prefix('shop')->group(function () {\n  Route::post('open', WipeController::class);\n  Route::middleware('member')->group(function () { Route::post('wipe', WipeController::class); });\n});\n" },
    { path: "app/Http/Controllers/WipeController.php", text: "<?php\nnamespace App\\Http\\Controllers;\nclass WipeController {\n  public function __invoke() { return DB::table('items')->delete(); }\n}\n" },
  ]);
  return { routes: Object.fromEntries(r.allRoutes.map((x) => [`${x.method} ${x.path}`, x.facts.guard])), coverage: r.coverage.map((c) => c.reason) };
};
const OK = "abort_unless($request->user(), Response::HTTP_UNAUTHORIZED);\n    return $next($request);";

test("Laravel: a route file loaded through sprintf is read, and the app's own middleware counts by its 401", () => {
  assert.deepEqual(app(OK), { routes: { "POST /shop/open": "none", "POST /shop/wipe": "session" }, coverage: [] });
  assert.equal(app("if (! $request->user()) {\n      throw new AuthenticationException();\n    }\n    return $next($request);").routes["POST /shop/wipe"], "session");
  assert.equal(app(OK, "base_path(\"routes/{$kind}.main.php\")").routes["POST /shop/wipe"], "session");
});

test("Laravel: a middleware that lets callers through is not a sign-in check, whatever its name", () => {
  assert.equal(app("return $next($request);").routes["POST /shop/wipe"], "unknown");
  assert.equal(app("return $next($request);", undefined, "Authenticate").routes["POST /shop/wipe"], "unknown");
  assert.equal(app("if ($request->has('preview')) { return $next($request); }\n    " + OK).routes["POST /shop/wipe"], "unknown");
  assert.equal(app("abort_if($request->path() === 'x', 404);\n    return $next($request);").routes["POST /shop/wipe"], "unknown");
});

test("Laravel: a load whose fixed parts do not fit the file leaves its routes listed, never guessed", () => {
  const r = app(OK, "base_path(sprintf('routes/%s.v2.php', $kind))");
  assert.deepEqual(r.routes, {});
  assert.ok(r.coverage.every((c) => c === "mount_unresolved") && r.coverage.length >= 2);
  assert.deepEqual(app(OK, "$this->file($kind)").routes, {});
});
