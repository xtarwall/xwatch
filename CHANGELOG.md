# Changelog

## Unreleased

- Mapper: a sink inside a NESTED string template whose input name is not the first identifier is now found (the template seed also takes every tainted identifier in the raw interpolation text).

- **Last round on string templates, Ruby calls and defaults (never silent when unsure):** a sink written inside a
  string template (`"${Runtime.getRuntime().exec(cmd)}"`, Ruby `"#{system(..)}"`, Python `f"{os.system(..)}"`) is
  checked like any other code, with or without helpers; Kotlin raw `"""` and Python `f"""` templates are read across
  lines, and a call on input inside a literal whose kind cannot be told (a Ruby heredoc or `%Q(..)`, a C# `$$"""` raw
  string) lists the route as not fully checked; interpolations are read with each language's own lexer (a Python `//`
  is division) and an unbalanced one carrying input is listed; a Ruby keyword argument to a method with no keyword
  parameter goes to the options hash, never to a positional parameter that shares its name; Ruby calls without
  brackets continue after a trailing operator or a next line starting with `.` / `&.`, `self.f x` is followed, and an
  ambiguous first argument carrying input (`run_ping -h`) is listed; a Java / Kotlin arrow arm assigning a name declared
  with no initializer (`String sql;`, `val sql: String`) or a handler parameter is read; parameter defaults run in
  order, so a default carrying input (`cmd = "ping " + h`, or one reading the request) feeds later defaults and the body.
- **Fix round on the last three misses (Ruby, Kotlin, all template strings):** a Ruby keyword argument that no keyword
  parameter or `**opts` takes now goes to the implicit options hash, the last positional parameter
  (`def run_ping(host, opts = {})`), instead of listing the route as not fully checked; a call inside a string template
  (`val o: String = "${ping(h)}"` in a bodiless Kotlin class, Ruby `"#{ping(h)}"`, Python `f"{ping(h)}"`, C#
  `$"{Ping(h)}"`) is read as code, in parameter defaults and in bodies alike (single-quoted Ruby and plain Python strings
  never interpolate and stay quiet); a Ruby call without brackets at a statement start (`run_ping params[:h]`,
  `f "x", target: h`, `out = run_ping h`) is followed when the file defines it, while `puts "x"` and `render json: x` are
  never followed unless the file defines them.
- **Three more silent misses closed (JVM, Ruby, JavaScript):** a Ruby keyword argument at a helper call
  (`run_ping("x", target: params[:h])`) goes to its named keyword parameter or to `**opts` (before, it was handed to
  `*rest` and the command in the helper was missed); a Java arrow switch arm (`case "one" -> sql = sql + id;`) and a
  Kotlin `when` arm count as statements, so SQL joined there is found; a call in a parameter's default expression
  (`class S(val h: String, val o: String = ping(h))`, JavaScript `function svc(h, o = ping(h))`, Ruby `o = ping(h)` and
  `target: ping(h)`) is
  followed with the input it is handed, while annotations in the parameter list (`@JsonProperty("id")`) are never read
  as calls.
- **Nine more stacks have their own stranger test app:** chi, Echo and Fiber (Go), Django, Symfony, Ktor, actix-web,
  Rails and ASP.NET Core controllers, each with the same four holes and a safe twin. All four holes are found on every
  one, and each safe twin gives 0 high findings (its allow-listed fetch is shown as Possible). Fixes they drove: a Rails
  action's own name (`def set_role`) no longer reads as a sign-in check; Ruby backtick commands, Kotlin `"$name"`
  templates, Ktor `HttpClient` calls and Symfony `$this->client->request(method, url)` are read; personal-data reads are
  seen through Django cursors, Doctrine DBAL fetch calls and plain JDBC; a Possible finding on a Django view or a Rails
  action names its check's line in the view / controller file.
- **SQL joined from request input over several statements (CWE-89), on every language pack:** `sql +=`, PHP `.=`,
  Ruby `<<`, a concatenation spread over several lines, StringBuilder / StringBuffer / strings.Builder / `push_str` /
  a list of parts fed piece by piece, and text built over several statements (f-string, `format`, `Sprintf`,
  `String.format`, `format!`), reaching a query call in the same handler. Placeholders with a separate parameter list
  stay quiet. JDBC `prepareStatement(text)` is now a query call. The reading has a fixed budget per handler; past it
  the route is listed under "Not assessed", never passed.
- **Request input handed to a same-file helper function is followed, on every pack:** the helper is read with the
  parameters its caller fed input to (same checks as a handler body), and its own helper calls the same way, up to 3
  deep and 8 helper bodies per handler. A tainted call past that budget lists the route under "Not assessed" with the
  reason, never as clean. A literal argument stays quiet; an allow-list check in the handler still makes a helper's
  SSRF finding Possible.

## 0.2.6 (24 December 2026)

- **`xwatch check` finds the real holes on ten stacks, offline.** A test app per stack (Express, Flask, FastAPI, Go
  net/http, Gin, Spring, Laravel, Sinatra, Axum, ASP.NET Core minimal API) with four holes: an unauthenticated admin
  role change, request input reaching a shell, request input used as an outbound URL and an unauthenticated read of a
  person's record by id. All four are found on every stack, and each safe twin (sign-in check, allow-listed URL,
  argument list, owner-scoped query) gives 0 high findings (its allow-listed fetch is shown as Possible). Before this, the Express app showed 1 of 4 and Go net/http routes
  were not checked.
- **New local code checks, run on every language pack:** command injection (CWE-78), server-side request forgery
  (CWE-918), path traversal (CWE-22) and SQL joined from request input (CWE-89; on packs other than JavaScript /
  TypeScript only text joined inside the query call or in a one-line assignment is seen: multi-line concatenation,
  `sql +=` and `StringBuilder` are not detected yet; detected since Unreleased, see above).
  They read the handler's own code on your machine ("same handler, simple flow"), say "looks like" and are Suspected.
  They fail closed: a guard-like check they recognise (an allow-list check, `basename`, a base-folder check) never
  clears a finding; it makes it **Possible** (medium, never high): "Possible: a check was seen at <file:line>; confirm
  it covers this call." Only forms safe by their shape say nothing (an argument list with a literal program and no
  shell, a query with parameters, no request input). A handler they cannot read (over 256 KB, or a call that never closes)
  is listed under "Not assessed", and so is a handler whose body they did not read (in another file, over a pack's read
  cap); an Express handler exported by another repo file (`ctrl.ping`, `require("./ctrl").ping`) is followed one step.
  A deny-list name does not even make SSRF Possible. An explicit `sh -c` is read on every pack, Kotlin constructors
  without `new`, a program name taken from the request, a .NET `ProcessStartInfo { FileName, Arguments }` initializer,
  Ruby `%w[..].push(h).join(" ")`, and Java `URI.create(x).toURL().openStream()` / `new HttpGet(..)`. The checks stay
  linear on large handlers (tables built once per handler). Tested on the ten stacks above for CWE-78 and CWE-918, on
  JavaScript / TypeScript and Python for CWE-22, on JavaScript / TypeScript for CWE-89, plus the forms in
  engine/test/xw4-review.test.ts and engine/test/xw5-possible.test.ts.
- **Routes that answer every method are checked as POST routes, not skipped:** Go `HandleFunc` / `Handle` without a
  method and gin `Any`, Django function views, Spring `@RequestMapping` without a method (decided for every method; the
  weakest answer wins), axum `any`, Next.js Pages API handlers with no method check, Laravel `Route::any`, ASP.NET Core
  `Map`, Rails `match ..., via: :all` and actix `web::resource(..).to(h)` / `web::route().to(h)`. The finding says "this
  handler answers every method". chi `Mount`, ASP.NET Core middleware branches and fallbacks stay listed.
- **The report names the framework** for Python, Go, Java / Kotlin, PHP, Rust, C# and Ruby apps (Flask, FastAPI,
  Django, Gin, chi, Spring, Laravel, Axum, ASP.NET Core, Rails, Sinatra, ...) instead of "framework not recognised". The
  summary sent to the brain is unchanged (schema v1, framework `unknown`).
- **A handler's own name is never read as a sign-in guard** in Python (`verify_webhook`, `get_current_user`,
  `validate_api_key`) or Java (`verifyWebhook`, `validateApiKey`, after any annotations): with no check inside they are
  unguarded.
- **An any-method route that may only read** gets "This route reads or changes sensitive data ..." instead of "changes".
- **`xwatch scan` with nothing to scan says so in one line** (no uncommitted changes, nothing changed since the base, or
  a first commit) and points to `xwatch check`, so an empty scan never reads as "all clear". The exit code is unchanged.
- **Faster on large C# files:** a file with thousands of minimal-API routes on one `app` maps in tens of milliseconds
  instead of seconds (a parameter lookup was repeated per route).

## 0.2.5 (17 December 2026)

- **Reads Java and Kotlin apps: Spring Boot / Spring MVC (with Spring Security) and Ktor.** `xwatch check` finds the
  routes of a Spring controller app (`@RestController` / `@Controller` with `@GetMapping`, `@PostMapping`,
  `@RequestMapping` and class-level prefixes, in Java or Kotlin) or a Ktor app (`routing { }`, `route()`,
  `authenticate { }`, `rateLimit { }`, `fun Route.x()` extensions), reads Spring Security's `authorizeHttpRequests` URL
  rules and `@PreAuthorize` / `@Secured` / `@RolesAllowed`, and checks the routes the same way as JavaScript, TypeScript
  and Python apps. Dependencies come from `pom.xml`, `build.gradle(.kts)` and Gradle version catalogs. Routes it cannot
  read (a constant path, a method-less `@RequestMapping`, HEAD, web sockets, type-safe Ktor resources, an extension
  nobody calls) are listed under coverage. The summary sent to the brain is unchanged (schema v1, framework `unknown`).
- **Reads Go apps: net/http (including Go 1.22 `"GET /items/{id}"` patterns), chi and gin, checked against test apps;
  echo and fiber routing checked against smaller test apps.** `xwatch check` finds a Go app's routes, the middleware
  in front of them (route arguments, `Group`, `Route`, `With`, `Use` in source order, `Mount`, `http.StripPrefix`) and
  its money, AI and customer-data calls, from source text alone (no Go toolchain needed). Routes it cannot place (no
  method, a run-time path, a router nothing mounts) are listed under coverage, never dropped. `go.mod` modules count
  toward the same dependency tags (for example `stripe-go` -> `stripe`); `vendor/`, `testdata/` and `_test.go` files
  are never read. The summary sent to the brain is unchanged (schema v1, framework `unknown`).
- **Send results to your security tools.** `xwatch check` and `xwatch scan` take `--format
  sarif|asff|ocsf|scc|sentinel` and `--out <dir>`: SARIF 2.1.0 (now for `check` results too), AWS Security Hub ASFF,
  OCSF 1.10.0 Detection Finding, Google SCC findings and Sentinel / Log Analytics rows. Files only: no cloud SDK, no
  cloud credentials; the upload is one line of your own cloud CLI (README, setup shown for, not tested). Proven
  results keep their severity; everything else is the lowest level of each format, labelled "detected, not proven";
  `--only-proven` keeps the strict mode. Stable ids, so re-imports update instead of duplicating.
- **Reads PHP apps: Laravel and Symfony.** Tested patterns: Laravel `routes/web.php` / `api.php` (default `/api`
  prefix), route files loaded from `bootstrap/app.php` or a service provider and `require`d route files;
  `Route::get/post/put/patch/delete/match/view`, `Route::group([...])`, `Route::prefix()->middleware()->controller()->group()`,
  `->middleware()` / `->withoutMiddleware()` on a route, `Route::resource` / `apiResource` / `singleton` with
  `only` / `except`; controller middleware (constructor `$this->middleware()->only()/except()` and Laravel 11
  `HasMiddleware`); FormRequest parameters, implicit model binding. Symfony `#[Route]` attributes with a class-level
  prefix, `#[IsGranted]`, `#[CurrentUser]`, YAML route files and `security.yaml` `access_control` (literal `^/path`
  rules only). Not understood, and listed under coverage instead: docblock `@Route` annotations, routes with no
  `methods` (they answer every method), `Route::any` / `redirect` / `fallback`, route files nobody loads, regex
  `access_control` paths, Slim / Lumen / CodeIgniter and plain PHP front controllers. Summary schema unchanged
  (framework `unknown`).
- **Reads Rust apps: axum and actix-web.** Routes, sign-in guards (axum `.layer` / `.route_layer` with `middleware::from_fn`
  and tower-http auth layers, extractor guards such as a custom `AuthUser`; actix-web `.wrap`, `HttpAuthentication`,
  `#[protect]`), owner checks, money, AI and customer-data routes. Layer order follows each framework. Routes it cannot
  follow are listed under coverage. Schema v1 unchanged (framework `unknown`); Cargo crates map to existing tags only.
- **Reads C# apps: ASP.NET Core minimal APIs and controllers.** `xwatch check` finds the routes of an ASP.NET Core app
  (`MapGet` / `MapPost` / … with `MapGroup` prefixes, and controllers with `[Route]` / `[Http*]` attributes), their
  sign-in (`[Authorize]`, `[AllowAnonymous]`, `RequireAuthorization()`, a fallback policy) and their money, AI and
  customer-data touches. NuGet packages in `*.csproj` count toward the same dependency tags. The summary sent to the
  brain is unchanged (schema v1, framework `unknown`); routes it cannot follow are listed under coverage.
- **Reads Ruby apps: Rails and Sinatra.** `xwatch check` finds a Rails app's routes from `config/routes.rb` (and the
  files it `draw`s: `resources` / `resource` with `only:` / `except:`, nesting, `member` / `collection`, `namespace`,
  `scope`, verb routes, `root`) and reads each controller's callback chain (`before_action` / `skip_before_action` with
  `only:` / `except:`, concerns, Devise `authenticate_*!`, Pundit and CanCanCan calls); Sinatra routes, `before`
  filters and helpers. Devise routes are `framework_owned`; `mount`, `via: :all`, interpolated paths and anything not
  read exactly are listed under coverage, never guessed. Gems count toward the existing dependency tags (schema v1,
  framework `unknown`). A filter's body decides whether it guards (a stub named like a guard does not; a guard called under
  `if` / `unless`, or a `before_action` inside an `if`, is never certain); controllers resolve only inside their own
  Rails app; Sinatra subclasses, `Sinatra.new` apps and `config.ru` `map` blocks are read or listed.
- **Any model provider for the expert path:** `openai-compatible:<model>` (any OpenAI-compatible endpoint, local
  ones included), `ollama:<model>`, `azure-openai:<deployment>`, `vertex:<model>` and `bedrock:<model id>` (SigV4 signed
  with no new dependency). Named explicitly, priced by you, tested against local fake servers and AWS's SigV4 vectors
  only. See "Any other model provider" in the README.
- **Reads infrastructure as code** (Terraform, CloudFormation and SAM, CDK output, ARM, Bicep, Kubernetes, Helm values) and shows every local finding with its fix in `xwatch check`, `xwatch scan` (SARIF `note`, "detected, not proven"; `--only-proven` keeps the strict mode) and `--json`. Nothing about infrastructure is sent: the brain summary is unchanged (schema v1). New dependency: `yaml` 2.8.4 (zero dependencies, pinned).
- **Reads infrastructure as code** (Terraform, CloudFormation and SAM, CDK output, ARM, Bicep, Kubernetes, Helm values) and shows every local finding with its fix in `xwatch check`, `xwatch scan` (terminal and `--json`; SARIF stays proven-only unless you pass `--include-detected` / Action input `include-detected: "true"`, which writes them as `note`, "detected, not proven"; `--only-proven` leaves them out everywhere). The GitHub Action now installs its pinned dependencies with `npm ci --omit=dev --ignore-scripts`. Nothing about infrastructure is sent: the brain summary is unchanged (schema v1). New dependency: `yaml` 2.8.4 (zero dependencies, pinned).
- **Runs without Node.** A container image (`ghcr.io/xtarwall/xwatch`, non-root, read-only-root friendly) and one
  executable file per platform (Linux, macOS, Windows), both with build provenance attestations, are built from 0.2.5
  on. The image is pushed only after the exact pushed bytes pass the smoke tests; released files and image
  versions are never replaced. `ci/` has setups for GitLab CI, Bitbucket Pipelines, Azure Pipelines, AWS CodeBuild, Google Cloud Build,
  Jenkins and CircleCI (setup shown for; not yet run in those systems). They run the scan as a non-root user.
- **`xwatch check` works on Windows.** The owner-only test on `install.json` and `consent.json` no longer reads Unix
  mode bits there: the files are private through the user profile's permissions, XWatch warns when `XWATCH_HOME` is
  outside the profile, and a link is refused with an explicit check (Windows has no O_NOFOLLOW).
- **`XWATCH_TRUST_REPO_OWNER=1`** (opt-in) lets a CI container whose user does not own the checkout scan it, by trusting
  that one checkout (`-c safe.directory`), with hooks, fsmonitor, external diff and filter drivers still off.
- Wire version `0.2.5`; the build refuses a version the brain's list lacks, so the free brain must accept `0.2.5`
  before this version is published. The brain summary is otherwise unchanged (schema v1). Also on JSR.

## 0.2.4 (17 Dec 2026)

- **Reads Python apps: FastAPI, Flask, Django, DRF.** `xwatch check` now finds the routes of a Python web app on its
  own, with no setup, and checks them the same way it checks JavaScript and TypeScript apps: sign-in, owner checks,
  money, AI and customer-data routes, rate limits. A repository with both (for example a JavaScript front end and a
  Python API) is read as one app.
- Routes the framework serves itself (such as the Django admin site) are listed under coverage as
  `framework_owned`, not checked as the app's own handlers.
- Python dependencies count toward the same dependency tags as npm packages (for example `stripe` or `openai`).
- The summary sent to the brain is unchanged (schema v1, no new field): a Python app goes out with framework
  `unknown` and the existing dependency tags. The wire version is `0.2.4`.

## 0.2.3 (16 Dec 2026)

- Finds a GET-by-id route with no sign-in that reads customer data, and SQL built by joining in request input
  (a local-only check; it reads code, so it never leaves the machine).
- One closing "When you need more" block at the end of a report (`XWATCH_NO_TIPS=1` hides it).
- Wire version `0.2.3`; the build refuses a version the brain list lacks. Also on JSR.
