# What `xwatch check` finds, per language (offline, tested)

This page holds the full table and list that stood on the front page of the README until 1 January 2027, word for word.
Short version: [README](../README.md#what-xwatch-check-finds-per-language-offline-tested).

Each row is a small test app in this repo (`engine/test/fixtures/stranger/<stack>/`) with the same four holes, plus a
safe twin (sign-in check, allow-listed URL, argument list instead of a shell, owner-scoped query) that must have no
high finding.
Run offline, with no AI key and no brain: every finding below comes from the public checks and the local code checks on
your machine. Findings are **Suspected** (read from the code, never attacked).

| Language | Framework tested | Unauthenticated admin change (CWE-306) | Command injection (CWE-78) | SSRF (CWE-918) | Unauthenticated read of a person's record by id (CWE-306) | Safe twin |
|---|---|---|---|---|---|---|
| JavaScript / TypeScript | Express | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Python | Flask | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Python | FastAPI | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Go | net/http | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Go | Gin | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Java | Spring | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| PHP | Laravel | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Ruby | Sinatra | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Rust | Axum | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| C# | ASP.NET Core (minimal API) | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Go | chi | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Go | Echo | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Go | Fiber | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Python | Django | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| PHP | Symfony | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Kotlin | Ktor | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Rust | actix-web | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| Ruby | Rails | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |
| C# | ASP.NET Core (controllers) | found | found | found | found | 0 high; 1 Possible (the allow-listed fetch) |

**"Possible" findings.** When a local code check sees a guard-like check in the handler (an allow-list check before a
fetch, a `basename` or a base-folder check before a file read), it does not decide for you whether that check really
covers the call. It reports the finding as medium, never high, and says "Possible: a check was seen at <file:line>;
confirm it covers this call." Look at that line: if it guards the call, you are done. A check is never taken as proof
of safety, because a check that almost guards (a stale variable, an `&&`, a prefix that also matches a sibling folder)
looks the same in code. Only forms that are safe by their shape say nothing: an argument list with a literal program and
no shell, a query with parameters, a URL or path with no request input in it.
A path also counts as having no request input in it when the parameter can only be a number, a UUID or a value of an
enum in the same file (FastAPI, C#, Java and Kotlin types; in Flask and Django the route's own `<int:id>` converter), and in Python when it comes from a record the input only looked
up (`get_one`, `get_or_404` and the like). One base-folder check is read as safe, in Python and in this exact shape
only: `p = (base / name).resolve()`, then `if not p.is_relative_to(base): raise`, then the file call on `p` itself.
When a method of another object hands the path back (`self.service.render(name)`), the route is listed as not fully
checked: neither found nor cleared.

## Sign-in a route inherits

Tested on small apps of our own, each with an unsafe twin that must still read as open (`engine/test/real-apps-*.test.ts`):

- **FastAPI:** a dependency set on a class view or on a class it inherits from, or in the constructor of the project's own
  router class. A dependency that can come back empty is never a sign-in check.
- **Django:** mixins, `permission_classes` and methods from a base class in the project. The view's own `AllowAny` wins.
- **Laravel:** route files loaded by a name put together at run time (`base_path(sprintf('routes/%s.php', $x))`), and the
  project's own middleware, judged by whether every way through answers 401 to an unknown caller.
- **Laravel groups:** middleware groups the app writes in `bootstrap/app.php` or the kernel, and the group of the API
  routes where `withRouting(api: ...)` wires it. Not when code changes a group afterwards or a route leaves it.
- **Go:** group middleware on a typed variable, judged by what it does (through its own helper methods, 3 deep); a check
  around the whole router, when that is the router's only way out; grpc-gateway routes, judged by the service method.
- **Express:** a guard in front of a mounted router or above the route on the same router, routers mounted without a path,
  and routers a function builds and returns.
- **Next.js and other JavaScript handlers:** a helper in the project that checks the caller and answers 401, when the
  handler stops on its answer.
- **Rails:** a named sign-in filter that sends the caller to the login page, also with an answer for each format
  (`respond_to`), and a filter that asks another one first (`return unless require_login`).
- **Spring:** functional routes in a `@Bean`. A builder the project places itself is listed, because its full path is not
  known.

### When a check counts

A check counts when every way to the work goes past it. XWatch reads the statements of the handler, middleware, filter or
dependency for this (`engine/src/mapper/flow.ts`) and says "not known" for a check that

- runs only sometimes: behind a flag, for one method, in a loop or a callback, or joined with another condition;
- lets a caller without a credential through and refuses only a wrong one, or asks only whether a credential is there;
- answers 401 and goes on, or whose refusal is caught, suppressed or hangs on another condition;
- comes after the work (also work in a middleware in front of it: `app.delete(path, removeItem, requireAuth, ...)`, the same in a list, a
  Django `dispatch()` that deletes before `super()`, a Rails `prepend_before_action`), is not awaited, or looks at another variable or in the wrong direction. Work is a write, raw SQL
  that is no plain SELECT, an answer already sent to the stranger and any call whose first word does not say that it only
  looks something up or gets something ready;
- refuses with an answer that is not plainly empty. An answer counts only when all of it is a fixed text, a number, a
  status, a caught error and its message, a literal object or list of these, or a known answer or error call around these
  (`engine/src/mapper/answer.ts`). `unauthorized(loadRows())`, a spread, a joined text or a field of the request do not;
- verifies a token and loses the answer that it failed. What a verifying call hands back proves a person only where the same
  way through the code has also made sure that the call did not fail. In Go that is its error or `token.Valid`:
  `token, _ := jwt.Parse(...)` with `if token == nil` lets forged tokens in, because jwt.Parse hands a token back for them
  too. The same holds for an error that is only logged, for `claims, ok := token.Claims.(...)` and for a helper of the
  project that drops the error. In JavaScript, Python, Ruby, PHP, Java, C# and Rust it holds for a catch that goes on, a
  token that is unpacked without its signature (`jwt.decode` in JavaScript, `verify_signature: False`,
  `JWT.decode(token, nil, false)`, `ReadJwtToken`, `insecure_decode`, the middle part read by hand), for a user looked up
  with what stood in such a token, and in Rust for `let _ = decode(...)`,
  `.unwrap_or_default()`, an `else` or a
  `match` arm that only logs and a result with a name whose failure refuses nobody. `jwt.decode(token,
  secret)` of the old package jwt-simple does verify; it reads as "not known" because jsonwebtoken's does not;
- compares two things the caller sent, or unpacks a token without verifying it, or verifies it with a key the caller sent
  (`jwt.verify(token, req.headers["x-key"])`);
- believes what the caller says about himself: `req.body.role !== "admin"`, `!req.query.isAdmin`, or a user looked up by
  a plain id from a header or cookie (`findById(req.headers["x-user-id"])`, `User.find_by(id: cookies[:user_id])`). A
  signed cookie, a token or a key is a credential, a user id is not;
- looks at a place that code of the project fills with a guess: `req.user = req.headers["x-user"]`, a guest in
  `req.user`, `g.user` or `session[:user_id]`, a `current_user` that ends in `|| User.new`. One such place anywhere in
  the app is enough, wherever it stands;
- compares an empty place with a value it does not hold: a missing user is not `""`, `false` or 0 and in JavaScript not
  both `null` and `undefined`. `session.get("user") == ""`, `session === undefined` after `getServerSession()` and
  `typeof x === undefined` turn nobody away. `!x`, `== null`, `is None`, `nil` and `.nil?` count, and so does `""` in Go
  where the value is a text and not an `any`;
- asks only whether a list, a query result or a query is there: `const [rows] = await db.query(...)`, `findMany`,
  `User.where(...)`. The first row or the number of rows counts. In Go the error of `Query` or gorm's `Find` says
  nothing, because no row is no error. `QueryRow` and `First` count;
- takes Spring's anonymous caller for a person: he is not null and `isAuthenticated()` says true. Both have to be asked
  on the way to the work: somebody is there, and he is no `AnonymousAuthenticationToken`;
- takes the key of a token out of the token itself (`token.Header["key"]`). Only `kid` and `alg` may pick a key of ours;
- reads a name in the session that is there before anybody signed in: `oauth_state`, `login_attempts`, `pending_user_id`.
  Whole names count (`user_id`, `current_user`, `logged_in`), one list for all languages (`engine/src/mapper/known.ts`);
- looks at an answer that is there for everybody: Clerk's `auth()` and `getAuth()`, `getIronSession()`, the `data` of
  Supabase. Only the part that a signed-in caller has counts (`userId`, `data.user`);
- compares a person who may be missing with a record that may be missing (`session?.user?.id !== post?.authorId`):
  nobody equals nothing. The same holds for a comparison with an empty text or a secret that may be empty (`KEY || ""`);
- has four parameters in Express (`(err, req, res, next)`): Express runs it only after an error;
- is FastAPI's `HTTPBearer()`, `OAuth2PasswordBearer(...)`, `HTTPBasic()` or `APIKeyHeader(...)` alone: any text passes.
  The function that verifies what they hand over counts. So does a dependency replaced by `app.dependency_overrides`
  outside the tests: it reads as "not known";
- is switched off for one action: a Django REST framework `get_permissions` with an empty list, or one whose
  permissions XWatch does not know, on any of its ways (`[] if public else [IsAuthenticated()]`);
- compares a record with a user the address names (`purge(User $user, Item $item)` in Symfony and Laravel). Only
  `#[CurrentUser]`, `$this->getUser()` and the like are the caller;
- stands where the framework never looks: `@permission_classes` above `@api_view`, a misspelled `permissions_classes`,
  a `test_func` or `user_passes_test` that asks only whether there is a user object;
- is Laravel's `can:` with a rule that is also asked for guests (`?User $user`), or Laravel's `Authenticate` class with
  an empty `unauthenticated()`;
- is a key or password function that says yes to everybody: Echo's `KeyAuth` with `return true, nil` or `key != ""`,
  Rails' `authenticate_or_request_with_http_basic { true }`, Flask-HTTPAuth's `verify_password` that returns `True`;
- is a middleware, decorator, dependency or helper of the project whose own code does not refuse a stranger or cannot be
  read, whatever its name;
- comes from a package that is not about sign-in or signatures, or that the project's package file does not name
  (JavaScript imports and Python decorators).

"Not known" means neither open nor safe. `engine/test/support/unsafe-twins.ts`, `unsafe-twins-more.ts`,
`unsafe-apps.ts`, `unsafe-apps-more.ts` and `unsafe-apps-failed.ts` hold small apps for each.

### What this means on real projects

21 open source projects, read on 1 January 2027, routes counted by what XWatch says about their sign-in:

| Project | Framework | Protected | Open | Not known | Protected in 0.2.13 |
|---|---|---|---|---|---|
| BookStack | Laravel | 0 | 0 | 349 | 221 |
| actual | Express | 4 | 0 | 64 | 13 |
| changedetection.io | Flask | 0 | 0 | 135 | 3 |
| firefly-iii | Laravel | 631 | 0 | 16 | 0 |
| gitea | Go, own router | 0 | 0 | 7 | 0 |
| linkding | Django | 26 | 7 | 29 | 26 |
| linkwarden | Next.js | 0 | 0 | 0 | 0 |
| redmine | Rails | 173 | 0 | 279 | 443 |
| vikunja | Go echo | 0 | 0 | 182 | 3 |
| fizzy | Rails | 458 | 0 | 60 | 458 |
| gotify | Go gin | 35 | 0 | 17 | 0 |
| halo | Spring | 0 | 0 | 24 | 0 |
| healthchecks | Django | 85 | 0 | 96 | 0 |
| jellyfin | ASP.NET Core | 340 | 0 | 45 | 340 |
| koel | Laravel | 171 | 7 | 23 | 0 |
| kuma | Express | 0 | 29 | 1 | 0 |
| lobsters | Rails | 111 | 0 | 95 | 8 |
| mealie | FastAPI | 251 | 8 | 35 | 1 |
| memos | Go grpc-gateway | 42 | 0 | 64 | 0 |
| miniflux | Go net/http | 55 | 6 | 121 | 4 |
| umami | Next.js | 185 | 8 | 21 | 8 |
| Sum | | 2567 | 65 | 1663 | 1528 |

Where it got less, and why:

- **BookStack (221 to 0):** its sign-in middleware lets visitors in when the owner turns on public access in the settings.
  Nothing in the code says whether that is on, so it is not known.
- **Redmine (443 to 173):** the 173 are the routes behind `require_login` and `require_admin`, which the code proves. The
  others ask for a permission that the owner can also give to visitors. 0.2.13 called them protected without proof.
- **actual (13 to 4), vikunja (3 to 0), changedetection.io (3 to 0):** a helper that answers 401 by itself and hands back
  nothing, a token check with an exception for some paths and a password that is optional. The first is a gap of ours.
- **linkwarden (0 routes):** its API folder below `apps/web/pages` is not found. The same in 0.2.13.

We read 60 of the 709 answers by hand that 0.2.13 called protected on the first nine projects. 23 were true in every setting, 33
depend on a setting or a permission and 4 were open. This version still says "protected" for 17 of the 23 and for none of the
other 37.

### What can still fool it

XWatch reads text and runs nothing. It takes these on trust, so a route that reads as signed in can still be open when

- **a sign-in package is set up wrongly** or does not do what the well-known name of its check says. Example: a passport
  strategy that ends in `done(null, { id: 0 })` for everybody, a Devise strategy or a next-auth callback that hands back a
  session to everybody. XWatch does not read the setup of packages. Three more that get through: Flask-Login with
  `app.config["LOGIN_DISABLED"] = True`, echo-jwt with `ContinueOnIgnoredError: true` and an error handler that returns
  `nil`, and Fiber's jwt middleware with `ErrorHandler: func(c *fiber.Ctx, err error) error { return c.Next() }`;
- **a check has a good name and comes from a package XWatch does not know.** For Go, PHP, Java, Ruby and C# the name
  alone decides then. Example: `r.Use(mylib.RequireAuth)`;
- **the app is written in Rust:** there the name of a check still decides and the statements around it are not followed.
  Example: `if verify_token(token) { info!("in") }` with a refusal for an empty token only;
- **a Rails base class works before its own filter:** `before_action :drop` above `before_action :require_login` in
  `ApplicationController`. In the controller itself such work is seen;
- **Go hands a token on whose error was only logged:** one middleware logs the error and puts `token.Claims` into the
  context, another one asks whether something is there. With the error dropped (`token, _ :=`) it is seen;
- **a place is filled in a way XWatch does not recognise.** It looks for the usual names (`req.user`, `res.locals.user`,
  `c.set("user", ...)`, `g.user`, `request.user`, `session[:user_id]`, a Go context value). Example that gets through: an
  Express helper whose parameter is called `thing` and that sets `thing.user`, or a guess that another function makes: a
  Rails `current_user` that calls `person_of(session)`, which reads `params[:id]`, or `Auth::login(whoIs($request))`;
- **a function with a verifying name answers wrongly** and its code is not plainly empty (`verifyToken` that accepts an
  expired token). chi's `_, claims, _ := jwtauth.FromContext(ctx)` is believed too: its claims are empty for a forged
  token, but without `jwtauth.Authenticator` in front an expired one still gets through;
- **a record looked up by the credential** (`sessions.find(token)`) is not the caller's, has expired or was revoked;
- **a secret is not set** where the app runs: `req.headers["x-api-key"] !== process.env.API_KEY` lets everybody in without `API_KEY`;
- **the work before the check has a name that sounds like a lookup** (`getReport()` that deletes), or sits in a getter, a
  constructor or a signal handler;
- **a rule outside the code opens the route:** a proxy, a feature flag service or an environment file.

It says who may come in, not what each signed-in user may see. That is the owner check, which is judged apart.
In JavaScript and TypeScript it says "yes" only when the signed-in person stands in the condition that picks the record
(`where: { id, userId: session.user.id }`), or the record's owner is compared with him and everybody else is turned away,
and the same record is worked on afterwards: a delete before the comparison is too late. Written or selected fields (`data: { userId }`, `$set`) do not count. In the
other languages it still goes by one such expression in the handler: `note.owner_id == current_user.id` counts there even
when another record is deleted afterwards.

### Sign-in "not known"

A route whose sign-in cannot be proven either way is neither open nor safe. `xwatch check` counts these routes on a line
of their own ("Sign-in not known: 3 routes") and lists each under "Not assessed". The MCP answer shows the same report. In
SARIF they are notes of the run (`invocations[].toolExecutionNotifications`) and two counts in the run's properties, never
results, so they raise no alert. `xwatch scan --sarif` writes the same notes for the routes of the change, and
`xwatch scan --json` lists them as `code.signInNotKnown`. Exit codes do
not change.

### Limits

Every reader stops somewhere. One rule holds for all: what was left unread is never called protected.

| Limit | What happens when it is reached |
|---|---|
| A code file over 512 KB, over the file count (4,000 per language, 20,000 listed), a link or a file that cannot be read | It is listed under "Not assessed". No route of that language reads as signed in, unless the file can have no say: a file of 512 KB to 8 MB is looked through for code that fills the place of the signed-in person, for a function with the name of a check and for routes, middleware and filters (`engine/src/mapper/aside.ts`). When it has none of these, as generated files mostly do, the other answers stay. So they do for a link to a file of the repo that is read. In JavaScript no place such as `req.user` is believed any more; a check from a sign-in package still is. Tests, docs, build output, `public`, `static`, `vendor` and migrations do not count |
| 400 places that fill `req.user`, `g.user` and the like, or one of them that cannot be followed | Every such name is doubted in that language |
| A `current_user` of over 2,000 characters, over 200 of them | No Ruby route reads as signed in |
| Statement reader: 64 KB of text, 40 levels, 4,000 statements, names over 600 characters | The check does not count |
| JavaScript helpers: 12 per handler, 32 KB each | A helper past that is not trusted for its name |
| Lists: 200 names or 64 arguments in Ruby, 400 class settings, 32 dependencies or 40 star imports in Python, 40 calls in a Go middleware, 16 route files per pattern or a condition over 2,000 characters in PHP, 20 values per constant in C#, 200 lookups by owner in one Java handler, 500 imports in Rust | No route of that language reads as signed in |
| 64 MB of Go helpers looked at for a lost error, every look counted | Every function of the repo counts as one that loses it |
| Go middleware: 64 per router, 16 KB each, 64 KB per function; FastAPI hooks over 16 KB; Spring's `ignoring()` over 50 places; C# files with over 256 `#if` | The check does not count |
| Mounts and router graphs (8 levels and a fixed number of steps) | The route is listed under "Not assessed" |
| 500 routes or 128 KB in the summary | The rest is listed under "Not assessed"; the local code checks still read it |
| The owner check in JavaScript: 64 KB, 400 statements | "Not known" |
| The local code checks: 256 KB per handler, 3 helpers deep, 8 helper bodies, a time limit for `scan` | The route is listed under "Not assessed" |

A POST route that is the way in itself (sign in, sign up, forgot password) is not reported as unprotected.

Also tested:
- **Path traversal (CWE-22):** request input used as a file path, on JavaScript / TypeScript and Python handlers. With a
  `normalize`, `realpath`, `basename` or base-folder check in the handler it is reported as Possible.
- **SQL built from request input (CWE-89):** on JavaScript / TypeScript handlers, and on Python, Go, PHP, Ruby,
  Java / Kotlin, C# and Rust handlers also when the text is built over several statements: `sql +=`, PHP `.=`, Ruby
  `<<`, a concatenation spread over several lines, StringBuilder / StringBuffer / strings.Builder / `push_str` / a list
  of parts fed piece by piece, and text built with f-strings, `format`, `Sprintf`, `String.format` or `format!` before
  the query call. Placeholders with a separate parameter list stay quiet.
- **Request input handed to a helper function in the same file** (`run_ping(host)`, `fetchPreview(url)`,
  `$this->lookup($id)`): the helper is read with those parameters as input, on every pack, and its own helper calls are
  followed up to 3 deep and 8 helper bodies per handler. Past that budget the route is listed under "Not assessed"
  with why, never passed. An allow-list check in the handler still makes a helper's SSRF finding Possible. Ruby methods
  defined without parentheses are not followed. Helpers in other files of the project: see "What it doesn't cover yet"
  below for the languages and import forms that are followed.
- **Command injection (CWE-78), more forms:** an explicit shell with `-c` on every pack (`spawn("sh", ["-c", x])`,
  `subprocess.run(["sh", "-c", x])`, Ruby `system("sh", "-c", x)`), `require("child_process").exec(..)` and a
  promisified `execAsync(..)`; Kotlin `ProcessBuilder(..)`, `URL(x).readText()` and `File(..)` (no `new`) are read too;
  a program name taken from the request (`spawn(req.query.p, ..)`, `subprocess.run([h, ..])`, `exec.Command(p, ..)`,
  `new ProcessBuilder(p, ..)`, `Process.Start(cmd)`), a .NET `new ProcessStartInfo { FileName = "bash", Arguments = .. }`
  and Ruby `%w[..].push(h).join(" ")` are flagged.
- **SSRF (CWE-918), more Java forms:** `URI.create(x).toURL().openStream()`, `new URI(x)` then `u.toURL().openStream()`
  and `new HttpGet(URI.create(x))`; a URI only parsed for its host (`URI.create(x).getHost()`) is not a request.
- **Not fooled by look-alike guards:** a deny-list check (`DISALLOWED_HOSTS`, `unsafeHosts`) does not even lower SSRF to
  Possible; a handler's own name (`verifyWebhook`, `validate_api_key`) is never read as a sign-in check in Python or Java.
- **Handlers in another file:** an Express / Hono / Fastify handler exported by another file of the repo
  (`app.get("/x", ctrl.ping)`, `require("./ctrl").ping`) is followed one step for these checks; a handler they cannot
  read at all is listed under "Not assessed" with why.
- The same command, SSRF, path and SQL patterns run on the Go, Java / Kotlin, PHP, Ruby, Rust and C# handlers too; only
  the rows and forms above count as tested claims.
- **Routes that answer every method are checked as POST routes,** not skipped, and the finding says so: Go
  `HandleFunc` / `Handle` without a method, Django function views, Spring `@RequestMapping` without a method, axum
  `any`, Next.js Pages API handlers with no method check, Laravel `Route::any`, ASP.NET Core `Map`, Rails
  `match ..., via: :all` and actix `web::resource(..).to(h)` / `web::route().to(h)`. chi `Mount`, a middleware branch
  (`app.Map("/x", b => b.Run(..))`) and fallbacks stay listed under "Not assessed".
- A handler the local checks could not read (over 256 KB, or a call in it that never closes) is listed under "Not
  assessed", never passed as clean.

## Since which version

XWatch reads JavaScript and TypeScript apps, from 0.2.4 Python apps (FastAPI, Flask and Django, checked against test apps), and from 0.2.5 Java and Kotlin apps (Spring Boot / Spring MVC with Spring Security, and Ktor, checked against test apps), Go apps (net/http, chi, gin, echo and fiber, checked against test apps), PHP apps (Laravel route files and Symfony `#[Route]` attributes, checked against test apps), Rust apps (axum and actix-web, checked against test apps), C# apps on ASP.NET Core (minimal APIs and controllers, checked against test apps) and Ruby apps (Rails routes and controller callbacks, Sinatra routes and filters, checked against test apps).
