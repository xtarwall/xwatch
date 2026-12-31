/** Spring's functional routes (real-apps, 1 Jan 2027): read when Spring publishes them itself, listed when it does not. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";

const app = (router: string, rules = "") => {
  const r = mapFiles([
    { path: "src/Routes.java", text: `package shop;\nimport org.springframework.web.reactive.function.server.RouterFunction;\nimport org.springframework.web.reactive.function.server.ServerResponse;\nimport static org.springframework.web.reactive.function.server.RouterFunctions.route;\npublic class Routes {\n${router}\n}\n` },
    { path: "src/Items.java", text: "package shop;\npublic class Items {\n  public Mono<ServerResponse> wipe(ServerRequest request) {\n    return store.deleteAll();\n  }\n}\n" },
    ...(rules ? [{ path: "src/Security.java", text: `package shop;\nimport org.springframework.security.config.web.server.ServerHttpSecurity;\npublic class Security {\n  @Bean\n  SecurityWebFilterChain chain(ServerHttpSecurity http) {\n    return http.authorizeExchange(x -> x.${rules}).build();\n  }\n}\n` }] : []),
  ]);
  return { routes: Object.fromEntries(r.allRoutes.map((x) => [`${x.method} ${x.path}`, x.facts.guard])), coverage: r.coverage.map((c) => c.reason) };
};
const BUILDER = (bean: string) => `  ${bean}\n  RouterFunction<ServerResponse> items(Items items) {\n    return route().path("/v1", b -> b.POST("/wipe", items::wipe).DELETE("/items/{id}", request -> ServerResponse.ok().build())).build();\n  }`;

test("Spring functional routes: a published builder is read with its group path; without a rule they are open", () => {
  assert.deepEqual(app(BUILDER("@Bean")), { routes: { "POST /v1/wipe": "none", "DELETE /v1/items/:id": "none" }, coverage: [] });
  assert.deepEqual(app('  @Bean\n  RouterFunction<ServerResponse> items(Items items) {\n    return route(POST("/wipe"), items::wipe);\n  }').routes, { "POST /wipe": "none" });
});

test("Spring functional routes: the security chain decides, and only for the paths it names", () => {
  assert.equal(app(BUILDER("@Bean"), "anyExchange().authenticated()").routes["POST /v1/wipe"], "session");
  assert.equal(app(BUILDER("@Bean"), "anyExchange().permitAll()").routes["POST /v1/wipe"], "none");
});

test("Spring functional routes: a builder the repo places itself, or a path built at run time, is listed, never lost", () => {
  assert.deepEqual(app(BUILDER("")), { routes: {}, coverage: ["mount_unresolved", "mount_unresolved"] });
  assert.deepEqual(app('  @Bean\n  RouterFunction<ServerResponse> items(Items items) {\n    return route().POST(base + "/wipe", items::wipe).build();\n  }'), { routes: {}, coverage: ["dynamic_path"] });
});
