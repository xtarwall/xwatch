# Changelog

## 0.2.15 (2 January 2027)

- `xwatch save` is in the code but **not available yet**: the free Xtarwall console it sends to is not open. Until then the
  command says so and sends nothing, and `xwatch check` does not name it. When it opens: it prints the result it would send
  and the fingerprint (SHA-256) of a save key made for your terminal, sends both only after your yes, then gives a one-time
  link (24 hours). The key itself is not sent before you allow it on that page. In CI it needs your own key, `XWATCH_SAVE_KEY`.
  Everything works without it and without an account.
- With your own OpenAI key and no model named, XWatch now uses `gpt-6-luna`. OpenAI shut down the earlier default,
  `gpt-5-nano`, on 11 December 2026. If you set `XTARWALL_MODEL_CHEAP=openai:gpt-5-nano` yourself, change it too.
- Terraform and Bicep: `protocol = -1` is read as "every protocol", a `for` expression over several lines is read, and a
  list that contains the text "for" stays a list. Thanks to Istiak Ahamed (#94).
- `xwatch scan --json` reports `"exitCode": 2` when the ledger does not verify, the same as the process. Thanks to Istiak
  Ahamed (#84).
- `ajv`, `cross-spawn` and `hono` are updated to the versions with their published security fixes.

## 0.2.14 (1 January 2027)

- `xwatch check` reads sign-in that a route inherits: from a parent class or router class (FastAPI, Django), a group or
  the whole router (Go), run-time route files and the project's own middleware (Laravel), a guard in front of an Express
  router, a request helper (Next.js) and a sign-in filter (Rails). It also reads grpc-gateway routes, Spring functional
  routes, Django lists and constant prefixes. What it can and cannot decide: docs/COVERAGE.md.
- Harder to fool: a sign-in check counts only when nobody unknown can get past it. XWatch now reads the statements around
  the check. A route reads as "not known", never as protected, when the check is joined with another condition, made only
  for one method or behind a flag, caught and forgotten, not awaited or made after the work. The same holds when it
  refuses only a wrong credential, asks only whether a credential is there, compares two things the caller sent, unpacks a
  token without verifying it or asks a helper whose answer nobody can read. Middleware, filters, decorators, dependencies
  and helpers of the project are judged by their code, not by their name. A package is trusted for the name of its check
  only when it is about sign-in or signatures. The tests hold more than 500 small unsafe apps and none of them reads as
  protected.
- Harder still to fool after an attack of our own with 138 small unsafe apps, 34 of which got through. None does now.
  A role or id the caller sends, a `req.user` that the app fills with a guess, an answer that is there for everybody
  (Clerk, iron-session, Supabase), FastAPI's `HTTPBearer()` and its like alone, an Express check with four parameters
  and a check whose code is not found no longer count. The full list, and what can still fool it: docs/COVERAGE.md.
- A second attack by somebody who had not seen the rules: 185 small unsafe apps, 17 got through. None does now. An empty
  place counts only when it is compared with the value it really holds, a list or a query result is not a person because it
  is there, Spring's anonymous caller is nobody, and a key out of the token itself is no key.
- A third attack by somebody who had not seen the rules: 174 small unsafe apps, 20 got through (55 in 0.2.13). The three
  that still do are on the page of what can fool it. A token whose verification failed is no person any more, in every
  language: a Go `token, _ := jwt.Parse(...)` with `if token == nil`, an error only logged, a token unpacked without its
  signature and a user looked up with what stood in it. Work in front of the check, a `get_permissions` that returns `[]`
  and a user named by the address no longer count either. 94 more small unsafe apps are tests.
- Useful again on ordinary projects: on 21 open source projects 2,567 routes read as protected, 1,528 in 0.2.13. Checks
  written in the handler itself (`if (!req.user)`), Flask's `"user_id" not in session`, gin sessions, Redmine's filters and
  middleware groups of Laravel apps are followed. Where it got less, docs/COVERAGE.md says why, project by project.
- One file too large to read no longer puts a whole language in doubt when nothing in it can touch a sign-in check.
- Two kinds of false finding in Go are gone: SQL with a name that passed a pattern of plain characters, and a request to
  an address whose host is fixed in the code.
- "Not known" is shown: routes whose sign-in cannot be proven either way are counted and listed under "Not assessed" in
  the report, the MCP answer, SARIF of `check` and `scan` (as notes, never alerts) and `scan --json`. Exit codes stay the same.
- The owner check says "yes" in JavaScript only when the signed-in person stands in the condition that picks the record.
- Where a limit is reached or a file was not read, nothing that depends on it is called protected.
- Fastify plugins written in place (`app.register(async (f) => { ... })`) are read. Their routes were lost in silence.
- Work is recognised better: an answer already sent to a stranger, raw SQL and a call whose name only contains a harmless
  word (`disableAccount`, `resetAll`) count as work done before the check.
- The kind of check is the one that was proven: a route where "admin" is only shown reads as signed in, not as admin.
- A path parameter annotated as a number clears a path finding in FastAPI only. Flask and Django need the route's own
  converter (`<int:id>`).
- Spring functional routes: a handler without a path of its own is read, Kotlin's `router { }` block is listed, and all
  ways a request hands over input are seen.
- Faster on very large files: thousands of routes, routers, constants or helpers in one file are read in one pass each.
  One very long name or line can no longer hold the reader.
- Fewer false alarms: a path finding goes away when the parameter can only be a number, a UUID or an enum value, when the
  path comes from a stored record, or behind one exact base-folder check (Python). Sign-in, sign-up and forgot-password
  routes are no longer reported as unprotected.
- Claude Code plugin: this repository is now a Claude Code marketplace with one plugin, `xwatch`, which adds the XWatch
  MCP server and limits scans to the project you have open. A test keeps its version equal to the package's.
  The server is one file inside the plugin, started with `node`, so nothing is looked up in the open project.
- Docs: the setup lines use the installed `xwatch` command in place of `npx`. Started inside a project, `npx` can run a
  package planted in that project or one from a registry its `.npmrc` names. README and SECURITY.md say so.
- Docs: README and SECURITY.md list the official sources of XWatch. The `xwatch` package on PyPI is an unrelated project.
- Docs: the README's known gaps match 0.2.13. Three are gone because 0.2.12 fixed them: Python base constructors,
  `__post_init__` / `__new__` and a stray `composer.json`. Two are corrected: a PHP name in another case is listed, not
  followed. PHP in a `vendor` folder that is not Composer's has its own 1,000-file cap. One is new: a PHP function with
  no namespace that is reached only through Composer's autoload `files` is neither followed nor listed.

## 0.2.13 (30 December 2026)

- `xwatch scan` now runs the local code checks on the routes touched by the change (detected, not proven; never the exit
  code; SARIF only with --include-detected, which now adds `xwatch-code/*` note results). The MCP/A2A scan `notes` text
  "change summary only, nothing assessed" is now "no candidate assessed; the local code checks still read the changed
  routes (see code: detected, not proven)".
- The MCP `xtarwall_scan_changes` tool runs the same local code checks and returns them as `code` (detected, not
  proven). Both say when part of the change was not read or the checks failed, so 0 never reads as clean when it is not.
- CI templates: the GitLab CI, CircleCI and Bitbucket Pipelines setups in `ci/` were tested on those hosted services with
  image 0.2.11. The GitLab template now drops the `include` and `credential` settings the runner writes into the
  checkout's git config, which made the scan stop with `repo_config_refused`.

## 0.2.12 (29 December 2026)

- `xwatch login` (W13Y-2a): links this terminal's sign-in approval to your Xtarwall console account with the device flow, and stores nothing on this machine. POSTs only
  `{"product":"xwatch"}`, prints the sign-in page and the code to type there (never a link carrying the code), polls
  every interval (5 s more after each slow_down) until approved, expired or unknown, then prints the console's notice and
  Privacy Policy link. Reads no machine identity and stores nothing. Off-line, and a console where sign-in is not open
  yet (404), end with a plain message. Console: `XWATCH_CONSOLE_URL` (default `https://console.xtarwall.com`).
- PHP: a name written in another case than its `use` or than the declaration in a required / included file (PHP names
  are case-insensitive: `RUN_PING()` next to `function run_ping`, `new pinger()` next to `class Pinger`) is listed
  (calls_unread) whatever its arguments, never quiet (XWATCH list 56, item 52): no, constant or input-carrying
  arguments alike. XWatch does not try to prove such a call safe, so the W11G-3 twin (`RUN_PING('x')` next to a
  `function run_ping($h)` that only uses its argument, or `new Pinger('x')` under `use Lib\PINGER;`) is now LISTED
  where it was quiet. Same-file names, method names (`Pinger::RUN()`), traits, enums and a name
  whose only exact match is of the other kind (`new pinger()` next to `function pinger` and `class Pinger`) are covered
  too. Names are never folded to follow a target, and past the work budget the call is over_budget as before. The
  case-only search runs on its own budget, so a large required pool never makes a later exact helper quiet.
  A case-only search that cannot see the whole required / included pool (deeper than 6 levels, past 256 files or its
  budget), or a `use`d class file that cannot be placed or read, proves nothing: the call is listed, even with no or
  constant arguments. Project functions with a PHP-owned prefix (`mb_run_ping`) and, in a namespaced file, exact
  built-in names are searched too. A missing, skipped or too-large file anywhere in the required / included pool, or a
  require that cannot be placed, also proves nothing (listed). The pool is walked once per file and each file's
  lower-cased declarations are indexed once per scan, so thousands of such calls into one large file stay fast.
- Python: an `__init__` that calls `super().__init__(...)` (or `super(C, self).__init__(...)`) runs the base's constructor,
  in the same file or another project file; `__new__` and a dataclass's `__post_init__` run on construction like
  `__init__` (XWATCH list 56, review LOWs, quiet before). The call is followed, and also listed when it carries input
  (the base gets the outer call's arguments; `__post_init__` reads fields), so it is never quiet.
- PHP: a composer.json below the project root makes its `vendor/` folder Composer's only when it declares packages
  (a non-empty `require` or `require-dev`); a stray `app/composer.json` no longer hides own code in `app/vendor/`
  (XWATCH list 57, was quiet). PHP files in a folder named vendor that is not Composer's are read under their own cap
  (1,000 files) instead of the project's 4,000-file PHP cap; past it they are listed as file_cap.
- `xwatch check`: the AI attack surface (section 6 + every export format): every model call (OpenAI, Anthropic, Gemini,
  Bedrock, LangChain, LlamaIndex, Vercel AI SDK), agent tool and retrieval source (vector stores, retrievers, loaders)
  in any language XWatch reads. A tool, retrieval or model call in a file with a dangerous call (command, code, SQL,
  file, network, HTML) is listed as possible (CWE-1426 / CWE-1427); a guard lowers it, never removes it; an AI import
  with no recognised call is "Not understood". Comments are skipped by each language's own syntax (never a JS/TS
  `#private` field, and a `/* */` comment only where it leads the line, so a `"/*"` in a string never hides code), and lines over 2,000 characters are read in overlapping
  windows. Local only, never sent.
- Exports: opt-in direct upload, `--upload securityhub,scc` on `xwatch check` / `xwatch scan` (needs `--format asff` /
  `scc`). AWS Security Hub BatchImportFindings in calls of 1-100 (SigV4 signed with your own AWS login from env or the
  shared credentials file; no AWS SDK) and Google SCC findings.patch (your own token or ADC file). `xwatch check --upload`
  closes findings this repo's check no longer reports (Security Hub ARCHIVED, SCC INACTIVE), statelessly, and fails
  closed: never from a scan or `--only-proven`, never after a failed import, a zero-route run or an AI reader that failed or hit a cap, never for a "Not
  assessed" file or a brain finding on an offline run. A refused finding is named and exits 2. ASFF ProductFields gain
  `xwatch/repo` and `xwatch/run`; SCC source properties gain `run`. Without `--upload` nothing changes: no cloud call.
  Closing happens only on the default branch (GitHub Actions: `GITHUB_REF` vs the event's default branch; GitLab:
  `CI_COMMIT_BRANCH` vs `CI_DEFAULT_BRANCH`) or with the new `--close-fixed`; a pull-request or merge-request run never
  closes anything, even with the flag. On GitHub Actions only push, schedule and workflow_dispatch runs close (GitLab:
  push, schedule, web pipelines), and only when the scanned HEAD is `GITHUB_SHA` / `CI_COMMIT_SHA`; workflow_run,
  issue_comment, merge_group and every other event never close, even with `--close-fixed`.
- Shared threat brain switch: `xwatch brain share on | off | status`, off by default (roadmap row 75, from branch
  g2-share-1224). Its own yes, separate from `xwatch brain allow` (which never sets it), asked only at an interactive
  terminal and only after the brain yes; the wording shown is Brain API Terms section 8A, pinned by SHARE_VERSION
  (g2-2026-12-24), so a changed wording adds nothing until asked again. While it is on, the coded summary carries
  `share: 1` (also in the sent log and `--show-payload`). `brain off` switches sharing off too and a later `brain allow`
  never resumes it. `share off` stops on this machine first, then sends the signed leave; an unreadable consent.json is
  replaced with a fail-closed record (brain off, share off) and a failed write or leave exits 1 and says so.
- MCP Registry: server.json lists the hosted Xtarwall MCP as a remote server (streamable HTTP,
  `https://console.xtarwall.com/api/v1/mcp`, bearer API key) next to the npm package (roadmap row 68). A new test checks
  server.json against the registry's 2025-12-11 schema (vendored, runs offline). It reaches the registry with the next
  version's publish (registry versions are immutable).

## 0.2.11 (28 December 2026)

- PHP: classes and functions reached only through Composer's autoloader are followed (XWATCH list 50, was silent):
  `use App\Pinger;` then `new Pinger($h)` or `Pinger::run($h)`, `use function App\run_ping;`, aliased and group uses,
  qualified names and same-namespace classes, through the composer.json PSR-4 / PSR-0 map and autoload `files`. Each
  composer.json of a monorepo is asked on its own. A file that cannot be placed or read, a broken map, a classmap, a
  truncated listing, a file with two namespaces or a spent budget makes the call listed (calls_unread or over_budget),
  never quiet. The PSR map is indexed once (caps 2,048 entries and 32 folders per prefix) and every probe is charged to
  the work budget. The PHP namespace scan has its own file and byte counters and no longer spends the linker's budget.
- PHP: a static call to a project class in another file (`Pinger::run($h)` through `require_once`) is followed. After
  `new`, the class constructor wins over a same-named function or method. A PHP base class with several link targets
  follows every target's constructor. Only a declared function is an exact match for a function call (a method of the
  same name is not). A cross-file link can now carry its targets and an unresolved marker together: every target is
  followed and the call is also listed when it carries input (a required file that declares the same short name in
  another namespace, a required file that cannot be read, a target without the method).
- PHP: Composer's vendor folder is one anchored rule: the root `vendor/` and `<composer.json folder>/vendor/`. A project
  folder named `vendor` anywhere else (for example `app/vendor/helpers.php`) is project code; a skipped file there is
  listed, no longer quiet. A composer.json inside a vendor folder adds no root and no autoload map.
- PHP: keywords (`NAMESPACE`, `USE`, `CLASS`, `EXTENDS`, `FUNCTION`) are read in any case in the route mapper too.
  Names keep their exact case (see Known gaps in the README).
- Python: a class in the handler's own file is followed like JS and PHP: an unknown, unreadable or skipped base is
  listed and an own `__init__` that runs a command is a hit (was silent). An inert local class no longer hides an import
  of the same name. With a truncated listing (over 20,000 files) a base from a declared non-stdlib requirement is listed.
- composer.lock: a project .php file the reader never read, or a truncated listing, voids composer.lock prefixes while the
  namespace scan is partial.
- C#: regression tests for the reader cases fixed in 0.2.10 (`!.`, generics, multi-line receivers, top-level static
  local functions, minimal-API lambdas calling a helper in another file).
- README: the cross-file coverage names Composer autoloading for PHP, and the known gaps for 0.2.11 are stated (PHP
  names in another case, Python constructors through a base in another file, Composer vendor edge cases).
- Brain client list (schema-v1 `CLIENT_VERSIONS`) gains 0.2.11.

## 0.2.10 (26 December 2026)

- XW39 review fix round (independent review of PR #42: 2 HIGH, 3 MEDIUM and 1 of 2 LOW fixed). requirements*.txt and setup.cfg
  comments are cut by one forward scan, and `\r` ends a line: a 512 KiB line of `#` runs ending in `\r` or U+2028 took
  about a minute (quadratic) and now takes milliseconds; the dependency-summary reader had the same shape and is fixed
  the same way. A PHP `use` that cannot be parsed now keeps every base class that is not fully qualified from counting
  as library code (`extends Illuminate\Routing\Controller` after an unparsable `use` could have aliased `Illuminate`
  was quiet); `use` clauses have no length cap any more (a valid 8,000-character group was unparsable). PHP keywords are
  read in any case: `USE`, `AS`, `NAMESPACE` (also in a project file's namespace and a braced `NAMESPACE X { }`),
  `CLASS`, `EXTENDS`, `IMPLEMENTS`, `FUNCTION`, a trait `USE T;` and a `__CONSTRUCT` method (upper-case versions were
  quiet where the lower-case ones were listed or hit). Python: a .py file the reader skipped (size, caps, links) makes
  a declared requirement of the same name unresolved (listed), as for PHP and C#. composer.json and composer.lock text
  is charged to the scan's work budget (a composer.json past it makes the namespace scan partial), and namespace
  prefixes are looked up in a segment trie, so a forged lock with 100k keys and a file with thousands of `use` lines is
  linear, no longer keys x use lines. In a handler file over 1 MiB, a safe built-in rebound by a loop target or a
  parameter (`for str in (os.system,):`, `def f(str):`) is listed.
- XW39 fix round (automatic review of the XW39 pushes, items 1-10). Each case was silent or quadratic on the XW39 code;
  each now hits, is listed or stays linear, with a quiet twin. Python manifests (pyproject.toml, Pipfile, setup.py) are
  read by a linear scanner: a 1 MB `dependencies = [` file with no `]` took seconds (quadratic) and now takes
  milliseconds; manifest text is charged to the scan's work budget, and a requirement past it counts as undeclared
  (listed). `from helpers import *` from a project module that is not found makes an unknown name unresolved (listed); a
  name imported from an unknown module is never taken for a built-in class (`from x import Exception`); a standard or
  declared module that shares a project file's name is library code unless that project file defines the imported name.
  In a handler file over 1 MiB, only an exact list of side-effect-free built-ins stays quiet (`String`, `parseInt`,
  `str`, `len`, `print`, Ruby `puts`, ...), and only when the file does not define that name itself (a same-file
  `def str(h)` or `from x import len` is listed; other runtime globals such as `setTimeout(h)` are listed). Files the
  reader skipped (caps, size, links) and a truncated git listing now make the PHP namespace scan and the C# type table
  partial. While partial, a composer.lock prefix covers a class only when no unscanned project file is named
  `<Class>.php`; `path` packages (in-repo code) in composer.lock are no library evidence. PHP `use` clauses are parsed
  in full (comma lists, aliases, brace groups, `use function` / `use const`, statement level only: never a trait `use`
  in a class body), and a clause that cannot be parsed keeps unqualified base classes from counting as library or
  built-in. Consecutive `using` / `use` lines were read every other one (the second line's using was missed); all are
  read now. C#: `Request` / `Ok` / ... count as inherited members only in a ControllerBase / Controller subclass with
  `Microsoft.AspNetCore.Mvc` in view; implicit, csproj and `global using` namespaces come from the file's nearest
  ancestor .csproj only (plus the nearest Directory.Build.props, now read), XML and C# comments masked; two projects in
  one folder give no project usings (listed). The framework check is memoised per file and name.

- Fail-open gaps (XW39, 0.2.10 list items 1, 2, 4, 5, 6, 12, 13 and the rest of 7; automatic review items XW37 11-16,
  XW38 1). Each case was silent (no hit and no listing) or dropped a follow; each now hits or is listed, with a quiet twin.
  C#: a variable typed by a known project type and by a type the partial type table (past 256 .cs files, the work budget
  or an unreadable file) missed is followed into the known type AND listed (calls_unread); before, the known type was
  dropped. While the table is partial, a framework-named type (`ILogger`, `IConfiguration`, `Console`, ...) counts as the
  framework's only when the file can see its namespace (a `using`, a `global using` in a file that was read, a csproj
  `<Using Include>`, or the SDK's implicit usings when `<ImplicitUsings>` is on) and no project file named `<Type>.cs`
  went unread; otherwise it may be the project's own type and calls on it with input are listed. A qualified call on a
  project receiver whose generic arguments cannot be lined up (over 200 characters, a `*` or `=` inside) is listed
  (over_budget) when it carries input, while a comparison (`_svc.Count < h.Length`) stays quiet; a receiver split from
  its `.` by several line breaks or a comment (`_svc⏎⏎    .Run(h)`) is a qualified call (any blank run, read linearly).
  PHP: only the vendor half of a composer.json require is evidence of library code (`acme/widgets` no longer vouches for
  a `Widgets\` namespace); when the namespace scan is partial (past 256 .php files, the budget, an unreadable file), only
  exact composer.lock package prefixes are, and composer.lock is now read for that. A base class is resolved the way PHP
  does: `\Exception` is the global class (quiet; it was listed), a `use`d name is that class (`use App\Support\Exception;`
  is project code: listed), and a bare name in a namespaced file is that namespace's class, never a built-in (`namespace
  App; ... extends Exception` is listed unless `use Exception;`). Python: a name imported from a module that is not in
  the project counts as library code (a base class from it is not listed) only when the module is in the standard
  library or a declared requirement (requirements*.txt, pyproject.toml, setup.cfg, setup.py, Pipfile; a small table maps
  names like PyYAML to yaml); a module whose first segment names a project file or folder but whose file is not found is
  unresolved, so `from helpers import run_ping` then `run_ping(h)` is listed. A handler in a source file over 1 MiB no
  longer lists a call to a language built-in (`String(h)`, `str(h)`, `len(h)`), and a Ruby call without brackets that
  carries input (`run_ping params[:h]`) is listed there.

- C# silent gaps (XW38, 0.2.10 list items 10, 11, 3, 7; app shapes from the 26 Dec stranger test). A C# handler
  parameter is request input by its type, whatever its name: a minimal-API `(HttpRequest req) => Wrap(req.Query["host"])`
  (also `request`, `r`, `ctx`), a `[AsParameters] PingRequest request` DTO and an `IQueryCollection` are input (before,
  the names `req`, `request`, `r`, `ctx` were dropped as they are in untyped languages, so the query read reached
  `Process.Start` with no hit and no listing). With that, top-level static local functions in Program.cs
  (expression- and block-bodied) and helpers in another .cs file (`Svc.Wrap(h)`, `using static`) called from a
  minimal-API lambda are followed (hit). A call on an injected field is lined up through the null-forgiving `!.`, a
  receiver or `.` on another line (`_svc⏎    .Run(h)`) and generic arguments (`_svc.Missing<string>(h)`,
  `_svc?.Run<T>(h)`, `this._svc.Missing<string>(h)`): a method the field's type defines is followed, one it does not is
  listed (calls_unread); they were silent. A handler file that cannot be read again or prepared (the read or the lexer
  throws) lists its route (calls_unread) when the handler makes any call, as a same-file helper it cannot see may carry
  or read the input; before, the route was passed with no coverage line. (The command line reads each file once up
  front, so there the trigger is a lexer that throws; a caller of the mapper whose file text fails on a later read is
  listed the same way.)

- XW37 fix rounds (XW37B: automatic review items 1-3, 0.2.9 list items 30, 31; XW37C: automatic review items 4-10). A
  base class that no project link names is library code (not listed) only when it is known to be: a built-in CLASS of
  the language (PHP's get_declared_classes / interfaces / traits list, generated like the function list; JS globals;
  Python's exact built-in types and exceptions; never the function list, so a PHP `extends Count` is listed, and never a
  name suffix, so a bare `extends HttpException` or a project `AppException` is listed) or a name a library import
  binds (JS `import { EventEmitter } from "events"`, `require("stream")`, Python `from flask.views import MethodView`,
  PHP `use Vendor\Pkg\Base;` with positive evidence that the namespace is a dependency: a composer.lock package's
  autoload namespace, a composer.json require / require-dev vendor or package name, or a known vendor such as
  Illuminate or Symfony, compared case-insensitively). A namespace the project declares (composer.json PSR-4 / PSR-0
  keys, any `namespace X;` line of its own files) is project code; with composer.json absent, unparsable or on classmap
  / PSR-0, an unknown namespace is listed (calls_unread), as is any other base (`extends Mystery`). TypeScript
  return-type annotations share one walk budget per file and a 2,048-character cap each; past either, and at a `;`
  inside an open `<…>`, the helper is indexed with no body (a tainted call is listed, never silent). C#: a controller
  route after an expression-bodied member of any length is found (past ~250 continued lines every later route in the
  class was dropped with no coverage line, on 0.2.9 too); an expression body with no `;` before the class closes lists
  the rest of the class (`unparsed_export`). Calls on an injected field, property, constructor or primary-constructor
  parameter typed by a project type (`_svc.RunPing(h)`, `this._svc.RunPing(h)`, `_svc?.RunPing(h)`) are followed into
  that type's files and, for a project interface or base, into the classes deriving from it; a method found in none is
  listed, through `?.` and `this.` too (XW38 SUPERSEDES "not yet for a generic call `_svc.Missing<T>(h)`": it is
  listed now, see above). A project type named like a framework type (`Logger`, `Options`) is followed;
  a name declared with several types (`Other s` in one method, a `Svc s` field) reaches all of their files. A partial
  class's other parts in other files are read. When the linker's C# type table is partial (past 256 .cs files, its
  work budget, or an unreadable file), a `Type.Method(` qualifier, a `using static` type or an injected field's type
  missing from it (not a System / Microsoft / known framework or DI type such as ILogger or IConfiguration) is listed
  instead of passed over. The C# base-class reader is a linear scanner (the regex it replaces was cubic on a long blank
  run: a 1 MB file could stall the scan). A handler in a source file over 1 MiB (too large to index for helpers) lists
  a bare call that carries input (over_budget) instead of passing it.

- Silent-gap sweep (XW37, 0.2.9 list items 16, 17, 18, 20, 21, 25, 26, 27). TypeScript arrow helpers with a return-type
  annotation (`const f = (x: string): Promise<void> => ..`) are indexed, same file and across files (a call to one was
  silent; the type is walked once with the bracket table and angle depth; an annotation past the limit is indexed with no
  body, so a tainted call is listed). C# expression-bodied members (`static string Wrap(string h) => RunPing(h);`) are
  read from `=>` to the top-level `;` and followed (they were listed over_budget). C# helpers in another project file are
  followed within the scan's cross-file caps: through `using static App.Net;` and through a project type named before
  the call (`Net.RunPing(h)`, `App.Net.RunPing(h)`, `global::App.Net.RunPing(h)`, `Net.RunPing<string>(h)`), from
  controllers and minimal-API lambdas alike (they were silent); a project type whose files do not define the method is
  listed (calls_unread). Calls on an injected instance and partial classes split across files: see the fix round below. A class whose base sits in another file (PHP `extends` through a required file, JS `extends
  Base` imported, JS `extends ns.Base`) runs the base's constructor and is followed there; a class of the handler's own
  file (JS, PHP) is now followed too (it was silent), a store-only class stays quiet, a library / built-in base (`extends
  Error`) is not listed (see the fix round below for which bases count as library code), `extends mixin(Base)` is listed. The class lookups read one index per file (one pass) instead
  of three whole-file regexes per name. Pulumi: `gcp:cloudrun:IamMember|IamBinding`, `gcp:serviceaccount:IAMMember|
  IAMBinding`, `gcp:folder:IAMMember|IAMBinding` and `gcp:organizations:IAMBinding` are read (they were listed as
  unmapped); folder and organization grants use the scope rule, so an invoker role to everyone there is flagged. A
  Main.yaml / Main.json that cannot be parsed also lists the project (`pulumi_yaml_no_resources`) beside `yaml_unparsed`.

## 0.2.9 (25 December 2026)

- C# mapper (XW35): `@"""…"` and `$@"""…"` are verbatim strings, never raw (C# has no verbatim raw string): before,
  the lexer looked for a closing run of three or more quotes, missed the real end and silently swallowed the code
  after it (a sink, a route). Many unsure interpolated literals on one line (`$"{:"` repeated) now share one scan to
  the line's end (was quadratic). Generic calls after `this.` (`this.Gen<string>(h)`), `this.` calls with white space
  or a line break before `(` or around the `.`, and tuple type arguments (`Gen<(string, int)>(h)`) are followed. A
  generic method with a generic return type (`Task<string> RunAsync<T>(`) is indexed (before, `Task` was taken for
  the method and `RunAsync` hidden). A same-file helper name followed by `(` or `<` that no call pattern lines up
  (white space, line breaks or generic arguments past the patterns' bounds, `RunPing⏎(h)`) lists the route when its
  statement carries input, never silent. Final review round (XW35B): generic arguments are lined up by a bounded,
  balanced scan (parentheses only as tuple types) and the call's `(` must follow the first balanced `>`, so
  `Foo(Gen<string>(h), Gen<int>(3))`, `Svc.Gen<string>(h).Cast<int>()` and `n < Gen<string>(h)` follow the tainted
  call (before, a greedy match read `(3)` or `()` as the call and hid it); nested calls after an unknown generic name
  are still visited. The listing fallback reads the statement across balanced `(…)`, `[…]`, `{…}` (a lambda body no
  longer cuts it short) and lists a statement longer than its cap. Methods whose return type ends in `?` or `[]`
  (`List<string>? Find<T>(`, `Task<string>[] Run<T>(`) or sits on its own line are indexed. A call after a query
  keyword (`select RunPing(h)`, `where`, `orderby`, `by`, `on`, `equals`, `group`) is followed, and a call misread as a
  declaration (`ok? RunPing(h) : ""`, no body after it) is listed instead of counted as handled. A method definition
  with any blank run, a comment or a line break between its name and `(` / `<`, or between its `>` and `(`, is indexed
  and followed (XW35C: the 16-blank cap of the previous round left calls to it silent); a definition whose type
  parameters cannot be lined up is indexed without a parameter list, so a tainted call to it is listed.
- Mapper (one statement walker, 0.2.9 list items 1-8): the compound-write reader, the multi-statement SQL walk and the
  check on each use of an argv variable now share one statement walker and one line-continuation rule (each keeps its
  own bounds). A use of an argv variable is read to the end of its statement across continued lines
  (`args[1] = "ping " +⏎ h` with `execFile("sh", args)` was silent), and a use read only in part (past the 30-line /
  4,000-character cap) is listed, never passed as clean; it ends at the line break after a block's `}` (PHP too), and
  a long block body after the use is not a cut. A chained compound write (`$a .= $b .= $h;`, `a += b += h`)
  writes every target (only the first was tainted); the write reader walks a chain once whatever its length (the SQL
  walk still lists a chain of hundreds of links as not fully read, as before). A compound write nested
  in another one's right-hand side (a multi-line callback: `out += xs.map(function () { c += h; .. })`) is recorded
  (before, only a bare `exec(c)` was caught there, through another path; a template or helper sink was silent); the
  overlapping reads share a work budget, and past it later writes are listed, never skipped. Ruby: a `=>` that belongs
  to `case .. in X => y` or `rescue => e` inside a call argument no longer makes the argument a keyword-hash pair (it
  was routed to the wrong parameter and missed). New tests: a PHP statement cut in the SQL walk, and the bare-call
  chain walk's over-budget branch.
  Final round (review of the walker): a chain is walked from its last link, so a chain longer than the line or
  character cap, more than 4,000 blanks before its final operand, or the shared budget running out inside it still
  records every target (before, the links past the cut were skipped and a template sink on the last target was
  silent). Per-use statements tell a control-structure body (`if (..) {`, `for (..) {`, `else {`, Go `if x {`) from an
  object / hash / initializer literal, closure, `match` or PHP `->{..}`: only a control body's `}` ends the statement
  (`fill({ list: args }, req.query.h)` reads to the end of the call again, as on main), a write of a literal followed by
  a continued line (`args[1] = { .. }⏎ + h`, `match (..) { .. }⏎ . $h`) reads that line, a literal running past the
  window is a cut (listed), and a `}` whose `{` cannot be told reads on and lists the route if nothing is found.
- Infrastructure (final fix round on the Pulumi YAML and IAM reading, fail closed): an invoker role
  (`roles/run.invoker`, `roles/cloudfunctions.invoker`) granted to `allUsers` / `allAuthenticatedUsers` on a whole
  project, folder or organization is a public-IAM finding again (it opens every service there); on one service or
  function, or in a policy document, it stays quiet. A `${name}` literal is bounded: a literal longer than 4,096
  characters is never put in, and a value that would grow past 256 KiB is listed instead of built. A `Main.yaml` that
  several Pulumi projects name (`main: ../shared`) is read once and its findings are reported once, even when the first
  project naming it cannot be read; past 8 projects the rest list it (`pulumi_main_shared_cap`). Config defaults with a `stackConfigDir:` resolve only when a stack file there
  was read, and never when that folder is skipped (`build/`, `.github/`, a fixture folder, a folded skipped-folder
  entry) or is a link. A stack file whose keys cannot all be known (the root is not a map, `config:` is an alias or a
  list, a merge key `<<` or a complex key, more than one document) stops every default from resolving.
- Infrastructure (follow-ups): Google Cloud IAM grants are read on every `google_*_iam_member` / `_iam_binding` type
  (Artifact Registry, Cloud Run v2, Compute and the rest; bucket grants keep the public-storage finding), and an invoker
  role granted to everyone (`roles/run.invoker`, `roles/cloudfunctions.invoker`) on one service or function, or in a
  policy document, is not a finding on its own (on a whole project, folder or organization it is: see the final round). A Terraform module followed by many callers is summarised once instead of copied into each (1,998 callers of a
  20,000-resource module: about 0.9 s and 430 MB down to about 45 ms and 50 MB). Pulumi YAML: the program in
  `Main.yaml` / `Main.json` (beside `Pulumi.yaml` or in its `main:` folder) is read with it as one program, and
  `${name}` naming a literal `config:` default or `variables:` entry is checked with that value (a default that a
  `Pulumi.<stack>.yaml` sets stays listed). Newly read Pulumi types: S3 account public access block, Cloud Run v1,
  Cloud Functions v2, Azure Application Gateway, Container Apps, Front Door profile with its security policy, and every
  Google Cloud `*IamMember` / `*IamBinding`. The README no longer says `test/` folders are skipped (they are read).
- Mapper (XW33 last review round): the JS definition patterns no longer have two blank runs side by side (`function`
  or `const f = function` followed by a long run of blanks took over 10 s; now linear), and `function *gen(` is
  indexed. A class with no constructor of its own that `extends` another (or a Python class with a base other than
  `object`) runs the base's constructor: followed when the base is a class of the same file, else listed (before:
  taken as inert); the class body brace is found after generics and heritage (`class Box<T extends { id: string }>`).
  Arrow expression bodies read past blank runs of any length (no 200-character window), linearly. The cross-file
  linker builds one declared-name set per file in a single pass and charges its lookups to a work budget (over_budget
  once spent). PHP built-ins are the exact names of PHP 8.x's `get_defined_functions()` (a generated data file,
  `scripts/gen-php-builtins.mjs`), plus PHP-owned extension prefixes (`mb_`, `preg_`, `curl_`, ...): a project's
  `get_user()` behind a missing require is now listed, not taken for a built-in.
- Mapper (XW33 review round): tsconfig / jsconfig are now read by the real repo scan (before, only tests saw them, so
  `paths` aliases never resolved in production), as JSONC (string-aware comment and trailing-comma removal) with a
  relative `extends` followed; a config that cannot be read lists a non-dependency, non-built-in specifier. A wildcard
  import / re-export, Go dot import, or PHP / Ruby required file that is missing now lists a call it may define
  (built-ins and the Composer autoloader excepted), and wildcards of wildcards are followed. Python `import a.b` called
  as `a.b.f(x)` is followed. Go imports are named by the target's `package` clause; dot imports work like wildcards.
  The JS import reader is a bounded scanner (the old regex took over 20 s on an `import` followed by 200 KB of blanks).
  Ruby calls without brackets (`run_ping h`) and ambiguous ones (`run_ping -h`) reach methods in `require_relative`
  files. A type of the same name no longer hides a value; a class whose constructor makes calls is followed (one that
  only stores values stays inert). JS / TS helpers written as `const f = (x) => ..`, `const f = function (x) {..}` or
  `exports.f = ..` are followed in the same file and across files.
- Mapper (XW33): request input handed to a helper in **another file of the same project** is now followed, up to 2
  file hops from the handler and within the existing helper budget (8 bodies, 3 deep per handler) plus a per-scan
  cross-file budget (256 files, 16 MB). Resolved: JS / TS imports, `require`, barrel re-exports and tsconfig `paths`
  aliases; Python relative and package-local imports; Go same-package files and same-module packages; PHP `require` /
  `include` of a literal path; Ruby `require_relative`. Before, such a call was silently not read. A project import
  that cannot be read (missing file, a value or lambda export, unresolved alias) lists the route as
  calls_unread when the call carries input; past the hop limit or the scan budget it is over_budget. Library imports
  are unchanged. A method on an imported project object or class (`userRepo.findById(id)`, `UserRepo.find(uid)`) is
  followed when that file defines it, else listed. Not yet: Java / Kotlin, C#, PHP PSR-4 classes, Rust modules.
- Infrastructure (last fix round, fail closed): a Pulumi password URL with an interpolated user and a literal password
  (`${user}:literalpw@host`) is a plain secret, while one whose password is only an interpolation stays quiet. The
  strings inside a parsed policy or container-definitions JSON get the same mixed-value secret check (a password URL
  around a resolved host in an ECS environment is found; a part-literal value under a secret name is listed). No-WAF and
  NetworkPolicy not-concluded entries each have their own share, so unread types never push them out. ARM and Bicep
  checks treat an explicit `null` as unset: `firewallPolicy`, `webApplicationFirewallConfiguration` or
  `webApplicationFirewallPolicyLink: null` is no WAF, and `publicIPAddress: null` is not a public front end.
- Infrastructure (second fix round, fail closed): a Pulumi `get:` counts as a lookup only when it holds a non-empty
  `id`; any other `get:` is checked as declared and listed. `fn::secret` around a policy or container-definitions JSON
  string with `${...}` is unwrapped and parsed (a public policy or a literal key inside is found), and a string mixing
  literal text with `${...}` is checked for a secret shape (a password URL around a resolved `${db.endpoint}` is a plain
  secret; a part-literal value under a secret name is listed). Not-understood entries past the per-file cap are counted
  in one `coverage_cap` entry, and unevaluated Pulumi values have their own share so they never push out a no-WAF or
  unread-type entry. A Bicep `existing = if (...) { ... }` body is read like any resource; an `existing` loop is listed
  and stops Front Door no-WAF. An explicit `null` (Terraform `= null`, CloudFormation `null`) counts as unset in every
  check: `origin_access_control_id = null`, `kms_key_id = null`, `storage_encrypted = null`, `security_policy = null`
  and a policy `Condition: null` no longer hide a finding.
- Infrastructure (fix round on the Pulumi YAML and module reading, fail closed): a Pulumi policy written as a JSON
  string with `${...}` is parsed with a placeholder for each interpolation, so a public bucket policy or a wildcard IAM
  policy is found; `fn::secret` around a literal is unwrapped and checked (a literal key is plain text in the repo);
  every other `fn::` call, a YAML alias and a `${...}` naming config, a variable or anything not in the file is listed
  at its line instead of being dropped silently. A Pulumi YAML project with `resources: {}`, a `main:` folder or a
  `Main.yaml` beside it is listed and never concluded no-WAF. A Pulumi resource with `get:` is a lookup (not checked).
  Bicep child resources nested in an `existing` resource's body are read (a Front Door security policy there stops the
  caller's no-WAF; a public blob container there is found). A folder with a `.tf.json` file (now listed by the real
  scan, not dropped at the content sniff) counts as partial: no no-WAF conclusion there, and a module call into it is not
  followed. A WAF association on `data.aws_lb...` (or fed from an input, local or module output) leaves no-WAF
  unconcluded. CloudFront `web_acl_id = null` / `WebACLId: null` is reported as no WAF.
- Infrastructure: Pulumi YAML is read. The `resources:` of a `Pulumi.yaml` whose runtime is `yaml` go through an
  explicit type table (short `aws:s3:Bucket` and long `aws:s3/bucket:Bucket` forms) to the same checks as Terraform, for
  AWS, Google Cloud and the classic Azure provider; findings keep Pulumi's type in their label. `${name.attr}` naming a
  resource of the same file is matched like a Terraform reference (WAF associations, public access blocks, CloudFront
  S3 origins); any other `${...}` and `fn::` call except `fn::toJSON` is never evaluated. A type with no mapping
  (`azure-native` included) is listed at its line and stops the file's no-WAF conclusions; programs in other runtimes,
  stack settings files and a project with no `resources:` map are listed, never read as clean.
- Infrastructure: Google Cloud IAM is read (new finding `XW-IAC-PUBLIC-IAM`): any role granted to `allUsers` /
  `allAuthenticatedUsers` on a project, folder, organization, secret, dataset, topic, key or service account, and
  `roles/owner` / `roles/editor` granted to a whole domain; a public Cloud Run / Cloud Functions invoker stays quiet.
- Infrastructure: CloudFront is read in Terraform and CloudFormation: plain HTTP allowed or a TLS minimum older than 1.2
  (new finding `XW-IAC-PLAIN-TRANSPORT`), no WAF (`web_acl_id` / `WebACLId`), and an S3 origin with no origin access
  control or identity, or an S3 website endpoint (public storage).
- Infrastructure: local Terraform module folders and local Bicep module files are followed one level (in memory, no new
  file reads): they count for cross-file conclusions such as no-WAF. Remote modules (registry, git, URL, Bicep `br:` /
  `ts:`), missing or unread local ones, expression sources, nested modules and the follow cap are each listed with their
  own reason, never silent. Before, every module call stopped the no-WAF conclusion with one generic line.
- Mapper: compound writes and the multi-statement SQL reading now share one rule for when a statement goes on past a
  line break. A ternary split over lines (`x ?\n a :\n b`, `x\n ? a\n : b`), `??`, and more trailing operators
  (`-`, `*`, `%`, `^`, `=`, `<`, `=>`) or a leading `&&` / `->` now keep reading; before, input on a later line was
  silently never read. On Ruby and Java a ternary `?` counts when it stands apart (`x ?`); a `?` attached to a name
  (Ruby `empty?`, Rust `f()?`, Kotlin `String?`) and a Python block header's `:` still end the statement.
- Mapper (PHP): a statement ends only at a top-level `;` or a `?>` close tag, never at a line break, so any multi-line
  right-hand side is read to its end (bounded by 4000 characters after the first line break; no line limit, so a long
  heredoc query with placeholders stays quiet). A close tag now counts as a statement end, so the HTML after it and
  the next `<?php` block are never read as part of the statement.
- Mapper: a compound write so long that it is cut at the reading limit (30 continued lines, or 4000 characters after
  the first line break) no longer passes silently. When the name it writes reaches a sink (directly, through a
  same-file helper or in a string template), the route is listed as not fully checked instead of clean.
- Mapper (Ruby): keyword arguments to a method with no keyword parameter and no `**opts` now go, as one hash, to the
  next free positional slot (`run_ping(host: h)` to `def run_ping(host, opts = {})` fills `host` and is read, where it
  was only listed); a layout where Ruby fills slots out of order (a required parameter after an optional one or a
  splat), a splat at the call, or more arguments than slots still lists the route.
- Mapper (C#): interpolation holes now come from the C# lexer instead of a character walk. Regular `$""`, verbatim
  `$@""`, raw `$""".."""` and multi-dollar raw `$$"""..{{RunPing(h)}}.."""` strings are read (CRLF too); comments inside a
  hole are blanked before it is read, so `{ /* }} */ RunPing(h) }` and `{RunPing /* c */ (h)}` are hits; a format clause
  (`{d:yyyy//MM}`) is text, never a comment, and its escapes are read as C# reads them: `\"` in a regular `$"…"` and
  `""` in a verbatim `$@"…"` are escaped quotes, so `$"{d:a\"b}"; Process.Start(cmd, h);` is a hit. A literal the lexer
  cannot line up (a hole that never closes, a brace run C# rejects, a string ending at a line break, an unescaped quote
  in a format clause) is listed when it carries input or names a same-file helper; a quote that ends a string inside a
  format clause lists the rest of its line too.
- Mapper (C#): a call qualified by a type or receiver (`Svc.Ping()`, `_svc?.RunPing(h)`, `_svc!.RunPing(h)`,
  `global::Svc.RunPing(h)`) to a helper defined in the same file is now followed like a bare call, in templates and in
  plain code, also with white space or a line break around the `.` (up to 64 characters, and up to 16 before `(` / `<`;
  fluent `Svc⏎    .RunPing(h)`) and with explicit generic arguments (`Svc.RunPing<string>(h)`, `Svc.Ping<int>()`, a
  bare `RunPing<string>(h)`). Generic helper definitions (`string Gen<T>(T host)`) are found too, except one with a
  generic return type. Before, such calls were never followed, so an argument-less helper that reads the request
  itself, or a tainted argument to one, was silent.
- Mapper (C#): a `//` comment and a preprocessor line (`#region`, `#pragma`, …) end at every C# line terminator (a bare
  CR, U+0085, U+2028, U+2029 as well as LF), and so does a regular string. Before, code after a bare CR or U+2028 was
  read as comment or directive text and never checked.
- Mapper (C#): two kinds of invalid C# that hid text with no listing are now listed when they carry input: a
  multi-dollar literal without raw quotes (`$$"{{RunPing(h)}}"`) and a line break inside a regular string's format
  clause. A line break inside a verbatim or raw format clause is valid C# and is read as text; a raw
  format clause that runs into its string's closing quotes ends the string there and is listed to the end of the file,
  so code after it is never silent.
- Mapper (C#): invalid format clauses are listed to the end of the file (a quote run that ends a raw string inside its
  clause), or as the whole literal (any quote in a raw clause, a `{` in any clause, white space before its closing brace).
  A quote run that ends a raw string inside its clause also lists the file under "Not assessed" (its routes after that
  literal are not passed on this reading alone). Overlapping listed ranges are read once, and listed text is charged to
  a fixed reading budget, so many such literals in one file stay linear.
- Mapper (C#): lexed C# bodies are reused between reads of the same helper or hole (work budgets unchanged).
- Mapper: after an interpolation that cannot be read, reading never skips text that was not listed (a second long
  interpolation in a CRLF Kotlin raw string is listed, not silent).
- Mapper (Ruby): a call without brackets after another word is now read (`if run_ping h`, `unless run_ping h`,
  `puts run_ping h`, `x = 1 if run_ping h`); it was silent.
- Mapper (Ruby): a bracket-less call's arguments that end a line in `/` or `?` are told apart by the literal, not the
  spacing: after `)` / `]` / `}` (or `/` after a name, `h/x/`) it is an operator and the next line is read; a regex
  literal (`, /ab/`) and a predicate name (`quiet?`) end the arguments; `foo /x/`, which Ruby itself guesses at, lists
  the route when the next line carries input. ` then` ends the arguments like ` if`.

## 0.2.8 (24 December 2026)

- Mapper (PHP): a call inside PHP string interpolation (`"{$this->runPing($h)}"`, `"${system($h)}"`,
  `"{${system($h)}}"`, in double quotes, backticks and heredocs) is now read with the PHP lexer like the other
  languages' templates (it was silently never read); single quotes and nowdocs stay quiet, an even run of backslashes
  before `{$` no longer hides a real interpolation, and one that cannot be lined up with input lists the route as not
  fully checked.
- Mapper (PHP): the backtick operator (`` `ping {$h}` ``, `` `ping $h` ``) runs a shell command like `shell_exec` and is
  now a command-injection finding when request input reaches it (it was silent); a backtick command that never closes,
  with input, lists the route. Inside interpolation, `\{` before `${` no longer hides the `${`, input written past the
  read window of an interpolation that does not close lists the route, a quoted string spanning lines no longer closes
  the interpolation early, and a call split by a line break or a comment (`$this->f\n($h)`) is read or listed; `"${h}"`
  counts as the variable `$h`.
- Mapper (PHP): a request superglobal read inside a double-quoted string, heredoc or backtick command (`"ping $_GET[h]"`,
  `"{$_GET['h']}"`, `"${_GET['h']}"`, also `$_POST`, `$_REQUEST`, `$_COOKIE`) now counts as request input (it was
  silent when nothing else in the handler read the request), and `"${q['h']}"` counts as an element of `$q`. Inside an
  interpolation a backtick string holding `}` no longer closes it early, and one that a comment holding `}` closed early
  lists the route when input follows anywhere in the literal.
- Mapper: a compound write carries input into the name it writes (`$c .= $h`, `$c ??= $h`, `c += req.query.h`, `|=`,
  `&=`, `^=`, `||=`, `&&=`); `$c = 'ping'; $c .= $h;` then `shell_exec("ping $c")` in a closure was silent, and
  `shell_exec($c)` after it is now a certain finding instead of a possible one.
- Mapper (JVM): the pom.xml dependency reader is one linear scan (a 512 KB `<dependency>` flood took about 200 ms
  locally and up to 1 s on CI runners; now about 3 ms), with the same results.
- Mapper (PHP): a request superglobal read inside a string is now seen by every check, not only the direct one: SQL
  text fed piece by piece (`$sql .= " AND id = $_GET[id]"`, then `DB::select($sql)`), a same-file helper called with no
  arguments that reads `$_GET` inside a string or backtick command, and a file path (`"/srv/files/$_GET[f]"` is now a
  certain path finding, not a possible one). SQL text fed with `"${h}"` counts as fed with `$h`.
- Mapper (PHP): after an interpolation that cannot be read with certainty (one holding a comment), later
  interpolations in the same string are still read (`"{$this->f(/* c */ 'x')} {$this->q()}"` with `q()` reading the
  request was silent).
- Mapper: a compound write may break the line after its operator (`$c .=\n $h;`, `c +=\n req.query.h`), and its
  right-hand side is read to the end of the statement, continued lines included (`$c .= '-c 1 ' .\n $h;`); SQL text
  fed with `.=` / `+=` across such a line break is read the same way.

## 0.2.7 (24 December 2026)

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
