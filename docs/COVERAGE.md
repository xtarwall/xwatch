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
