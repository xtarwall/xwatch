<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/assets/banner-phone-dark.svg">
    <source media="(max-width: 600px)" srcset="docs/assets/banner-phone-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img src="docs/assets/banner-light.svg" width="880" alt="Everything you ship drawn as one system: code, routes, cloud files, containers and pipelines. A sheet of light named xwatch check passes over all of it. One route lights up red: no sign-in check, vuln/app.js line 9. Then the fix is written and it turns green.">
  </picture>
</p>

<h1 align="center">XWatch: open-source security for everything you ship</h1>

<p align="center">
  One command finds the weak spots in your app and writes the fix, with the file and line of each one.<br>
  Checked against 19 frameworks in 9 languages. No setup, no config file, no AI key.<br>
  Free and open source. Runs on your laptop, in CI or inside your coding agent.
</p>

<p align="center">
  <a href="https://github.com/xtarwall/xwatch/blob/main/LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <a href="https://www.npmjs.com/package/@xtarwall/xwatch"><img alt="npm" src="https://img.shields.io/npm/v/@xtarwall/xwatch"></a>
  <a href="https://jsr.io/@xtarwall/xwatch"><img alt="JSR" src="https://jsr.io/badges/@xtarwall/xwatch"></a>
  <a href="https://github.com/marketplace/actions/xwatch-by-xtarwall"><img alt="GitHub Marketplace: XWatch by Xtarwall" src="https://img.shields.io/badge/GitHub%20Marketplace-XWatch%20by%20Xtarwall-blue?logo=github"></a>
  <a href="https://glama.ai/mcp/servers/xtarwall/xwatch"><img alt="xtarwall/xwatch MCP server" src="https://glama.ai/mcp/servers/xtarwall/xwatch/badges/score.svg"></a>
</p>

<p align="center">
  <a href="#your-first-result-in-under-a-minute">First result</a> ·
  <a href="#install">Install</a> ·
  <a href="#what-you-get">What you get</a> ·
  <a href="#how-xwatch-works">How it works</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="#contribute">Contribute</a> ·
  <a href="https://xtarwall.com/">xtarwall.com</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/assets/hero-phone-dark.svg">
    <source media="(max-width: 600px)" srcset="docs/assets/hero-phone-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg">
    <img src="docs/assets/hero-light.svg" width="880" alt="A real run of xwatch check on the Express test app in this repository: 8 routes understood, 5 suspected weak spots. The first is POST /admin/role at vuln/app.js line 9, a route that changes sensitive data with no sign-in check, followed by the two steps to fix it.">
  </picture>
</p>

<p align="center"><sub>Real output of XWatch 0.2.13 on the Express test app in this repository (<code>engine/test/fixtures/stranger/express</code>). The run goes on to list 5 weak spots; the picture shows the first ones.</sub></p>

**XWatch is a free, open-source security check for your app and every change you make to it.** Ask your coding agent to check your app, or run `xwatch check`: with no setup and no AI key, XWatch maps your app, finds the weak spots and writes the fix your coding agent can apply. It is honest about what it knows. What it reads from your code is a **Suspected** finding, shown with its fix. A finding is called **Confirmed** only when a test reproduced it, and tests run only against a target you name and give consent for: no exploit, no alert. It runs on your laptop, in CI or inside any coding agent that can run a local MCP server (setup below for Claude Code, Codex and Cursor). The client is open source; its brain is a free Xtarwall service that receives a coded summary of your app, never your code ([How XWatch works](#how-xwatch-works)).

## Your first result in under a minute

One command, from your home folder, with the path of your app (Node.js 22.6 or newer and git are needed):

```bash
cd ~ && npx -y @xtarwall/xwatch check --repo /path/to/your/app
```

You get the report in the picture above: what XWatch understood of your app, then each suspected weak spot with its route, its file and line and the steps to fix it. Nothing is attacked and nothing leaves your machine. To keep it, [install it](#install) and [add it to your coding agent](#add-it-to-your-coding-agent). Why from your home folder: see [Install](#install).

<details>
<summary>Read the start of that output as text</summary>

```text
XWatch: checking your app (no attacks are run)

1. Understood your app
   Express 4 · no known sign-in library found · 8 routes
   0 touch money or credits · 0 call an AI model · 4 read customer data
   Checked: 8 routes · Not understood: 0

2. Offline: public checks only. The free Xtarwall brain checks more.

3. Suspected weak spots: 5  (4 high, 1 medium)
   [high]  POST /admin/role   vuln/app.js:9
           This route changes sensitive data and has no sign-in check. (CWE-306)
           Fix:
             1. Check for a signed-in user at the top of the handler and return 401 when there is none.
             2. Then check that this user may change this record (owner or role) before writing.
           Ask me to apply it.
```

</details>

## What you get

<table>
<tr>
<td width="50%" valign="top"><img src="docs/assets/icon-find.svg" width="36" height="36" alt=""><br><b>Findings you can act on</b><br>Every finding names the route, the file and line, the weakness (CWE) and numbered steps to fix it. Your coding agent can apply them when you ask.</td>
<td width="50%" valign="top"><img src="docs/assets/icon-stack.svg" width="36" height="36" alt=""><br><b>Your stack, checked</b><br>JavaScript / TypeScript, Python, Go, Java, Kotlin, PHP, Ruby, Rust and C#. Each of the 19 frameworks has a test app in this repository with four planted holes and a safe twin: <a href="docs/COVERAGE.md">see the table</a>.</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/assets/icon-states.svg" width="36" height="36" alt=""><br><b>Honest labels</b><br>Four states: Confirmed, Suspected, No issue and Not assessed. Only what a test reproduced is called Confirmed. A route XWatch could not read is listed as Not assessed, never passed as clean.</td>
<td width="50%" valign="top"><img src="docs/assets/icon-lock.svg" width="36" height="36" alt=""><br><b>Private by default</b><br>Nothing leaves your machine until you say yes once. Then only a coded summary goes out: no code, no file names, no route names. <code>xwatch check --show-payload</code> prints exactly what would be sent.</td>
</tr>
<tr>
<td width="50%" valign="top"><img src="docs/assets/icon-branch.svg" width="36" height="36" alt=""><br><b>Every change, not only the first scan</b><br>It scans staged, unstaged and untracked changes against <code>HEAD</code> or a base branch. The <a href="#github-action">GitHub Action</a> comments on the pull request and uploads SARIF to code scanning.</td>
<td width="50%" valign="top"><img src="docs/assets/icon-terminal.svg" width="36" height="36" alt=""><br><b>Where you already work</b><br>A command line, six tools for your coding agent over MCP, a GitHub Action, a container image and single executable files that need no Node.js. Setups for seven more CI systems are in <a href="ci/">ci/</a>.</td>
</tr>
</table>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/assets/proof-phone-dark.svg">
    <source media="(max-width: 600px)" srcset="docs/assets/proof-phone-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/proof-dark.svg">
    <img src="docs/assets/proof-light.svg" width="880" alt="XWatch in numbers: 9 languages, 19 frameworks with one test app each, 76 of 76 planted holes found, 0 high findings on the 19 safe twins, 1,559 tests all green on 1 Jan 2027, 0.33 seconds for one check of an 8-route app on an Apple M5. The same numbers are in the table below.">
  </picture>
</p>

<details>
<summary>The numbers as text, and how to check each one yourself</summary>
<br>

| Number | What it counts | Check it yourself |
|---|---|---|
| **9** | languages `xwatch check` reads: JavaScript / TypeScript, Python, Go, Java, Kotlin, PHP, Ruby, Rust and C# | the table in [docs/COVERAGE.md](docs/COVERAGE.md) |
| **19** | frameworks, each with its own test app | `ls engine/test/fixtures/stranger` |
| **76 of 76** | planted holes named: the same 4 in each of the 19 test apps | `node --experimental-strip-types --test engine/test/stranger-fixtures.test.ts` |
| **0** | high findings on the 19 safe twins | the same test |
| **1,559** | tests in `npm test`, all green on 1 Jan 2027 | `npm install && npm test` |
| **0.33 s** | one `xwatch check` (0.2.13, offline) of the 8-route Express test app: median of 5 runs on an Apple M5, 1 Jan 2027 | `time xwatch check` in a copy of `engine/test/fixtures/stranger/express` |

These are test apps we wrote, with holes we planted. They show what XWatch reads, not a promise for every app: [what it doesn't cover yet](#what-it-doesnt-cover-yet).

</details>

### How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/assets/how-phone-dark.svg">
    <source media="(max-width: 600px)" srcset="docs/assets/how-phone-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-dark.svg">
    <img src="docs/assets/how-light.svg" width="880" alt="How XWatch works in four steps. 1 Map: XWatch reads your routes, what guards them and what they touch, on your machine. 2 Check: public checks and code checks run offline; say yes once and the free brain adds more, from a coded summary only. 3 Report: every weak spot comes with its route, file and line, how severe it is and the steps to fix it. 4 Fix: your coding agent applies the steps; run the check again.">
  </picture>
</p>

The details, and exactly what leaves your machine: [How XWatch works](#how-xwatch-works).

| At a glance | |
|---|---|
| **What it is** | A security check for your app and every change you make to it. It maps the app, finds the weak spots and writes the fix; only a problem a test actually reproduced is an alert. |
| **Where it runs** | On your laptop (the `xwatch` command), in CI (a [GitHub Action](#github-action) is ready-made) or inside any coding agent that can run a local MCP server (setup shown for Claude Code, Codex and Cursor as examples). It reads apps in nine languages, each checked against test apps: [languages and frameworks](#what-xwatch-check-finds-per-language-offline-tested). |
| **What leaves your machine** | Nothing until you allow it once. Then only a coded summary of your app's map, with a random install id and a repository tag that cannot identify the repository: no code, no file names, no route names. The optional expert path calls the AI provider you choose, with your own key. Details: [How XWatch works](#how-xwatch-works). |
| **Licence** | AGPL-3.0 for the client in this repository. Its brain is a free Xtarwall service. |
| **Cost** | Free. The brain has daily limits; over them, XWatch runs its offline checks. |

## What it does

- **Change-aware.** Scans staged, unstaged and untracked changes against `HEAD` or a base branch, not the whole repo every time.
- **Four honest states.** Every finding is **Confirmed** (a test reproduced it, with proof), **Suspected**, **No issue** or **Not assessed**. Only Confirmed is an alert.
- **Passive by default.** Nothing is executed against anything until you give consent for one named target and a live scope grant; active tests run only against the short-lived copy you name, never production.
- **No AI key to start.** The zero-config check and the offline checks use no AI model. The expert path uses your own model: Anthropic, OpenAI, Google Gemini or Groq, any OpenAI-compatible endpoint (local Ollama, LM Studio, vLLM or llama.cpp included), Azure OpenAI, Vertex AI or Amazon Bedrock. With no key set, every model call goes to an offline mock and costs nothing; a paid call needs a run budget you set.
- **Built for the flaws that cost money.** Free credits drained, browser-only quotas, AI endpoints anyone can call on your bill, one tenant reading another's data.

### What `xwatch check` finds, per language (offline, tested)

`xwatch check` reads nine languages. Every framework below has a small test app in this repo
(`engine/test/fixtures/stranger/<stack>/`) with the same four holes and a safe twin. Offline, with no AI key and no
brain, XWatch names all four holes in every one of the 19 test apps and reports no high finding on any safe twin.

| Language | Frameworks tested |
|---|---|
| JavaScript / TypeScript | Express |
| Python | Flask, FastAPI, Django |
| Go | net/http, Gin, chi, Echo, Fiber |
| Java | Spring |
| Kotlin | Ktor |
| PHP | Laravel, Symfony |
| Ruby | Sinatra, Rails |
| Rust | Axum, actix-web |
| C# | ASP.NET Core (minimal API and controllers) |

The four holes: an unauthenticated admin change (CWE-306), command injection (CWE-78), SSRF (CWE-918) and an
unauthenticated read of a person's record by id (CWE-306). Findings are **Suspected** (read from the code, never
attacked).

The full table row by row, what a "Possible" finding means and every other form that is tested (path traversal, SQL
built from request input, helper functions, handlers in another file): **[docs/COVERAGE.md](docs/COVERAGE.md)**.


### The engine behind it, measured

These are results of **Xtarwall's engine** (the recipe layer and the full engine), not of an `xwatch` run on your machine. XWatch carries the same "no exploit, no alert" rule. Last re-run: 29 Nov 2026.

| Public test app | Pinned commit | Classes found, of those in our test plan | Safe controls that raised an alert | Run layer |
|---|---|---|---|---|
| [crAPI](https://github.com/OWASP/crAPI): REST API with a shop, coupons and a store credit | `b5fc307f3e5f` | 5 of 5 | 0 of 5 | Full engine: proof stored per finding, signed ledger |
| [VAmPI](https://github.com/erev0s/VAmPI): REST API (Flask) | `f16052dce83f` | 5 of 5 | 0 of 5 | Recipe layer, then the full engine with a signed ledger |
| [DVGA](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application): GraphQL API (Flask) | `a961308c02d1` | 6 of 6 | 0 of 6 | Recipe layer (no ledger on this run) |
| **Total** | | **16 of 16** | **0 of 16** | |

- **16 of 16 classes confirmed by running the exploit** (crAPI 5 of 5 · VAmPI 5 of 5 · DVGA 6 of 6), with **0 of 16 safe controls raising an alert**.
- **3 of 3 money flaws proven on crAPI**, each with a stored proof in a signed ledger of 35 hash-chained events.
- Recall is per app, against the classes in our test plan for that app, not against every weakness the app documents. crAPI documents 18 challenges; this run attempted 4 of them and confirmed all 4. The others were not attempted, so they count neither as found nor as missed.

Definitions, pinned versions and misses: [how we measured](https://xtarwall.com/methodology/).

## Try it: one command, a real proof

The [demo](https://github.com/xtarwall/xwatch/tree/main/demo) boots a fictional vulnerable app, attacks it and checks that the safe version of each feature stays quiet. Offline, no AI key, no spend.

```bash
git clone https://github.com/xtarwall/xwatch
cd xwatch
node --experimental-strip-types demo/run.ts
```

It prints the proven attacks and the false alarms, then `PASS` (or exits non-zero on any failure).

## Install

Requirements: Node.js 22.6 or newer and git 2.40 or newer.

```bash
npm install -g @xtarwall/xwatch      # installs the `xwatch` command (run it again to update)
xwatch --help
```

**Do not start XWatch with `npx` inside a project you did not write.** `npx` uses the project's own `node_modules` first,
follows the registry named in its `.npmrc` and puts its `node_modules/.bin` on the PATH, so a hostile project can get its
own code run in place of XWatch. The installed `xwatch` command uses none of these, and `npm install -g` ignores the
project's `.npmrc`. To try XWatch without installing it, run `npx` from your home folder and name the project:

```bash
cd ~ && npx -y @xtarwall/xwatch check --repo /path/to/project
```

Or use the one-line installer shown at https://xtarwall.com/watch/.

Also on JSR: [jsr.io/@xtarwall/xwatch](https://jsr.io/@xtarwall/xwatch) (same code; the `npm` line above stays the main path).

From a clone of this repository: run `npm install` once, then `node --experimental-strip-types bin/dh.ts mcp`
(TypeScript runs through Node's type stripping). `npm run build` writes the compiled JavaScript to `dist/`.

Add it to your coding agent, for example Claude Code (Codex, Cursor and other MCP clients are in [Add it to your coding agent](#add-it-to-your-coding-agent) below):

```bash
claude mcp add xwatch --scope user -e DH_MCP_ALLOWED_ROOTS="$HOME/code" -- xwatch mcp
```

### Official sources

Install XWatch from these addresses and nowhere else:

| Where | Official address |
|---|---|
| npm | [`@xtarwall/xwatch`](https://www.npmjs.com/package/@xtarwall/xwatch) |
| JSR | [`@xtarwall/xwatch`](https://jsr.io/@xtarwall/xwatch) |
| Container image | [`ghcr.io/xtarwall/xwatch`](https://github.com/xtarwall/xwatch/pkgs/container/xwatch) |
| Single executable files | [GitHub Releases](https://github.com/xtarwall/xwatch/releases) |
| One-line installer | `https://xtarwall.com/install.sh`, shown at [xtarwall.com/watch](https://xtarwall.com/watch/); it downloads a release tag from the GitHub repository and checks its SHA-256 |
| GitHub (also the GitHub Action) | [`github.com/xtarwall/xwatch`](https://github.com/xtarwall/xwatch) |

XWatch is not published on PyPI, RubyGems, Packagist, Maven Central, NuGet or crates.io. The package named `xwatch` on
PyPI is an unrelated project.

### Point it at your app

1. Ask your agent to check your app (the `xtarwall_check_app` tool), or run `xwatch check` in the app's folder. XWatch finds the app's routes and weak spots itself, with no config file (it reads apps in nine languages, for example Express, FastAPI, Django, Spring, Laravel or Rails: [the list](#what-xwatch-check-finds-per-language-offline-tested)); the first time, it asks once before anything leaves your machine ([How XWatch works](#how-xwatch-works)).
2. Expert path: describe exactly what to check yourself with `DH_CANDIDATES` (your candidate list) and `DH_TARGET` (the target your grants name).
3. To allow active tests on that one target: a live scope grant in `DH_GRANTS`, and `DH_MCP_ACTIVE_CONSENT` set to exactly `DH_TARGET`, confirming written authorisation ([CONSENT.md](CONSENT.md)).

Every variable is in [Environment](#environment) below.

## Run it anywhere (no Node needed)

Starting with 0.2.5, every version also ships in two forms that need no Node.js on the machine:

- **Container image** `ghcr.io/xtarwall/xwatch:<version>` (and `:0`), for Linux x64 and arm64. It runs as a non-root
  user, works with a read-only root file system and needs no network for `check` or `scan`:

  ```bash
  docker run --rm --read-only --tmpfs /tmp --network none --user "$(id -u):$(id -g)" -v "$PWD:/repo" ghcr.io/xtarwall/xwatch:0 check
  ```

  The user inside the container must own the folder you mount (XWatch runs git with no global git config), hence
  `--user "$(id -u):$(id -g)"`. Where a CI cannot do that (its clone belongs to another user), `XWATCH_TRUST_REPO_OWNER=1`
  trusts that one checkout instead; the [`ci/`](ci/) setups show both. For a coding agent on a machine without Node, the MCP server runs the same way:

  ```bash
  docker run -i --rm --user "$(id -u):$(id -g)" -v "$HOME/code:$HOME/code" -e DH_MCP_ALLOWED_ROOTS="$HOME/code" ghcr.io/xtarwall/xwatch:0 mcp
  ```

- **One executable file** per platform on each [GitHub Release](https://github.com/xtarwall/xwatch/releases):
  `xwatch-linux-x64`, `xwatch-linux-arm64`, `xwatch-darwin-arm64`, `xwatch-darwin-x64`, `xwatch-windows-x64.exe`,
  with `SHA256SUMS`. git 2.40 or newer is still needed for `scan`. Verify a file before you run it
  (`gh attestation verify <file> --repo xtarwall/xwatch`, or `sha256sum -c SHA256SUMS --ignore-missing`). The macOS
  files are signed ad hoc, not notarized: a copy downloaded through a browser is held back by Gatekeeper, so download
  with `curl -LO`, or, after verifying, run `xattr -d com.apple.quarantine xwatch-darwin-*` once. The Windows `.exe` is
  not Authenticode-signed, so SmartScreen asks once before its first run. On Windows the files XWatch keeps are private
  through your user profile's permissions, and XWatch warns when `XWATCH_HOME` points outside the profile.
  `DH_CANDIDATES` (the expert path) needs the npm package or the image: a single executable cannot load a module from disk.

Both carry a GitHub build provenance attestation: `gh attestation verify <file> --repo xtarwall/xwatch` (for the image,
`oci://ghcr.io/xtarwall/xwatch:<version>@sha256:<digest>`). Every code change in this repository builds both and runs them on
test apps (`check`, `scan` and an MCP handshake), the binaries with Node removed from the path. A release pushes the
image only after the exact bytes it pushes have passed the same tests.

**Other CI systems.** [`ci/`](ci/) has ready-to-copy setups that run the image, pinned by digest, for GitLab CI,
Bitbucket Pipelines, Azure Pipelines, AWS CodeBuild, Google Cloud Build, Jenkins and CircleCI. The GitLab CI,
CircleCI and Bitbucket Pipelines setups were tested on those hosted services on 30 December 2026 with image 0.2.11. The
other four are setups shown for those systems and have not run there yet. All are checked against the published schema
where one exists; the GitHub Action below is the one that runs on every pull request here.

## Contribute

XWatch gets better with every app somebody else tries it on, so your help is very welcome, also if this is your first
open source pull request. What helps most:

- **Tell us where it was wrong.** Code it should have reported, or a finding on code that is fine. A few lines that show
  it are enough: [report a finding](https://github.com/xtarwall/xwatch/issues/new?template=2-finding.yml).
- **Fix something small.** Start with a
  [good first issue](https://github.com/xtarwall/xwatch/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22)
  or any [open issue](https://github.com/xtarwall/xwatch/issues).
- **Add what you know.** A sample app in your framework, a rule for your cloud, a fix for Windows or a clearer sentence in
  this README.

[CONTRIBUTING.md](CONTRIBUTING.md) takes you from clone to a green test in five commands and shows how a rule is made.
[docs/CODE_MAP.md](docs/CODE_MAP.md) says what is where. We look at new pull requests within a few days.

### Thank you

XWatch is better because of these people. Each of them found something real and fixed it:

<table>
<tr>
<td align="center" valign="top" width="50%"><a href="https://github.com/Istiak-ahamed"><img src="https://avatars.githubusercontent.com/u/118664877?v=4&s=128" width="64" height="64" alt="Istiak Ahamed"><br><b>Istiak Ahamed</b></a><br>Made XWatch work on Windows: line endings, the list of allowed folders and the path of your own candidate list (<a href="https://github.com/xtarwall/xwatch/pull/73">#73</a>, <a href="https://github.com/xtarwall/xwatch/pull/74">#74</a>, <a href="https://github.com/xtarwall/xwatch/pull/76">#76</a>).</td>
<td align="center" valign="top" width="50%"><a href="https://github.com/Vishalattri2110"><img src="https://avatars.githubusercontent.com/u/76685276?v=4&s=128" width="64" height="64" alt="Vishal Attri"><br><b>Vishal Attri</b></a><br>Made the readers for Express, Rust and .NET apps more exact: relative router mounts, <code>Cargo.toml</code> with Windows line endings and nested generic types (<a href="https://github.com/xtarwall/xwatch/pull/77">#77</a>, <a href="https://github.com/xtarwall/xwatch/pull/78">#78</a>, <a href="https://github.com/xtarwall/xwatch/pull/79">#79</a>).</td>
</tr>
</table>

Thank you, and thank you to [everyone who has contributed](https://github.com/xtarwall/xwatch/graphs/contributors). The next place here can be yours: pick a
[good first issue](https://github.com/xtarwall/xwatch/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22).

## How XWatch works

XWatch has two parts. The client in this repository is open source; its brain is a free Xtarwall service.

- **The open client maps your app on your machine.** It finds your routes, what guards them and what they touch (database, payments, AI calls, files), with no setup and no AI key.
- **The free brain picks the checks.** The client sends it a coded summary of that map and gets back Suspected weak spots, each with its severity and the steps to fix it. The brain uses no AI model, never reads or runs your code and attacks nothing.
- **What leaves your machine.** Only the coded summary: no code, no file names, no route names. With it go a random install id and a repository tag that cannot identify the repository; each call is signed by a key that stays on your machine. `xwatch check --show-payload` prints exactly what would be sent, and sends nothing. XWatch keeps a copy of each summary it sends in `~/.xwatch/sent/`; `xwatch sent --last` prints the last one.
- **One yes, once.** Nothing leaves your machine until you allow the brain the first time, in your coding agent or with `xwatch brain allow`. Take it back at any time with `xwatch brain off`. `xwatch brain status` shows your install id and today's use.
- **Shared threat brain (off unless you say yes).** `xwatch brain share on` asks a second, separate yes, at your terminal, after the brain yes. While it is on, the counts of the attack types the brain finds in your summaries are added to a shared pool (Brain API Terms section 8A). `xwatch brain share off` stops it on your machine and removes this week's counts; counts from weeks already closed stay in the pool. `xwatch brain share status` says whether it is on.
- **Offline mode.** When the brain is off, unreachable, over its limits or not yet allowed, XWatch still maps your app and runs a small set of public checks in the client, and the expert path works as before. The report says so: "Offline: public checks only. The free Xtarwall brain checks more."
- **Free limits.** 20 brain checks a day for each repository and 3 repositories a day, for each install. A day is a calendar day in UTC (the limits reset at 00:00 UTC). Over a limit, XWatch runs its offline checks.
- **The rules.** Using the brain means you accept the [Brain API Terms](https://xtarwall.com/brain-terms/). What the brain receives and keeps, and for how long: [Privacy Policy, section 3.2A](https://xtarwall.com/privacy/).

## The four Xtarwall products

XWatch is one of four Xtarwall products, each with its own job:

- **XWatch: Detect.** This repository, free. Maps your app, finds suspected weak spots and writes the fix.
- **XGuard: Prove.** Runs the real attack on a short-lived copy of your app (never production), on every push and keeps a signed, hash-chained record of each finding that you can re-check.
- **XShield: Protect.** A wall around your live app: known attacks blocked, repeat sources slowed, decoy keys that alert when touched, alerts at any hour and a signed evidence pack after an incident. Starts in observe mode; blocking is your switch.
- **XDefeat: Defeat.** The trap layer inside your own app: whoever gets past the wall is slowed by tarpits, cut off by your own app's hooks and put on the record. Every trap action is off until you switch it on. It never contacts or attacks the attacker's machine.

XGuard, XShield and XDefeat are separate hosted products, in early access: [xtarwall.com/pricing](https://xtarwall.com/pricing/).

## Add XDefend

XWatch finds weak spots; [XDefend](https://www.npmjs.com/package/@xtarwall/xdefend) (`@xtarwall/xdefend`, free, open source, Apache-2.0) guards the running app: every request is checked inside your own process against a short list of attack signatures, in **observe** mode first (nothing blocked, matches logged), block when you are ready. It is the in-app guard XShield builds on, and it has no network code.

Ask your coding agent to "add XDefend to this app" (the `xtarwall_add_xdefend` tool), or run `xwatch defend`. XWatch maps the app on your machine, detects the framework and returns the install command, the exact lines for it in observe mode and the file they go in, how to switch to block later, two or three decoys picked from your app's map (an unlinked admin-looking route that none of your routes serves, a canary key you configure only by its sha256, a honey record on a route that reads customer data) and what XDefend does not cover. XWatch never edits your code and makes no network call for this; your agent applies the steps after you ask.

The steps XWatch writes today are for JavaScript servers (for Python, Go, Java / Kotlin, PHP, Ruby, .NET and Rust, XDefend has its own packages: follow the [XDefend README](https://github.com/xtarwall/xdefend#install)). For JavaScript, XDefend has ready-made middleware for Express-style servers (Express, Connect, `node:http`) and a fetch handler for Cloudflare Workers, and any other framework calls the guard's public `decide()` from a hook or middleware (the steps do this for Fastify and Hono on those runtimes). Next.js is not a documented XDefend runtime: the steps say so, use its middleware (`proxy.ts` from Next.js 16) and list what that setup misses. For a framework XWatch does not recognise, it says so instead of guessing.

## Infrastructure as code (read on your machine, shown in full)

`xwatch check` and `xwatch scan` also read the infrastructure files in your repository and show every finding with
its fix, free. Nothing about your infrastructure is sent anywhere: the summary sent to the free brain is exactly the
same with or without these files.

**What is read:** Terraform (`.tf`), CloudFormation (YAML / JSON, SAM included), CDK output (`cdk.out/*.template.json`),
ARM JSON, Bicep, Kubernetes manifests, Helm `values.yaml` and Pulumi YAML (the `resources:` of a `Pulumi.yaml` whose
runtime is `yaml` and of its `Main.yaml` / `Main.json`, beside it or in its `main:` folder, checked by the same rules as
Terraform; `${name}` naming a literal `config:` default or `variables:` entry is checked with that value; the finding
names Pulumi's own type, for example `site (aws:s3:Bucket)`). `node_modules`, `vendor`, `.terraform`, `.git` and
`.github` are never read; fixture and build-output folders are skipped and listed (see **Paths** below); `test/` and
`tests/` are read.

**What is found.** Each kind below has a planted example and a safe twin in the tests for every format it applies to: fixture files for Terraform on AWS, Google Cloud and Azure, CloudFormation, CDK output, ARM, Bicep, Kubernetes and Helm values, and inline cases (`engine/test/iac-gaps.test.ts`, `engine/test/iac-xw34.test.ts`) for the newer rows: Google Cloud IAM, CloudFront, local modules and every Pulumi YAML resource type that is read. Some resource types in the examples are checked by the same code but not yet planted in a fixture of their own: EFS, Redshift and ElastiCache encryption, `aws_security_group_rule` and `aws_vpc_security_group_ingress_rule`, Cloud Functions, App Service settings, classic Front Door and CloudFormation API Gateway stages.

| Finding | Examples of what triggers it |
|---|---|
| Public storage | S3 public ACL, a bucket policy open to `*`, the public access block turned off; GCS `allUsers` / `allAuthenticatedUsers`; Azure blob public access, public containers; a CloudFront S3 origin with no origin access control or identity, or an S3 website endpoint origin (the bucket must be public) |
| Unencrypted data | RDS instance or cluster without storage encryption, EBS / EFS / Redshift / ElastiCache encryption turned off, Azure SQL transparent data encryption off |
| Admin or database port open to the internet | `0.0.0.0/0`, `::/0`, `*` or `Internet` on SSH, RDP, WinRM, VNC, MySQL, Postgres, SQL Server, Oracle, MongoDB, Redis, Elasticsearch and similar ports (security groups, GCP firewalls, Cloud SQL authorised networks, Azure NSGs) |
| `*` on `*` permissions | AWS IAM policies (inline, managed, policy documents), Azure role definitions with `actions: ["*"]` |
| Public entry with no WAF | internet-facing AWS application load balancers and API Gateway stages with no WAF association, Azure Application Gateway without WAF, Front Door with no security policy, GCP external backend services without a Cloud Armor policy, CloudFront distributions with no `web_acl_id` / `WebACLId` |
| Public or broad cloud permissions | Google Cloud IAM: any role granted to `allUsers` / `allAuthenticatedUsers` on a project, folder, organization, secret, BigQuery dataset or table, Pub/Sub, KMS key or service account; `roles/owner` / `roles/editor` granted to a whole `domain:`; the same in a `google_iam_policy` document (a public Cloud Run or Cloud Functions invoker on one service or function, or in a policy document, is not flagged: that is how a public endpoint is published; the same invoker role to everyone on a whole project, folder or organization is) |
| Plain HTTP or old TLS on a public endpoint | CloudFront (Terraform and CloudFormation) with a cache behaviour that allows plain HTTP (`allow-all`) or a minimum protocol version older than TLS 1.2 (`SSLv3`, `TLSv1`, `TLSv1_2016`, `TLSv1.1_2016`) |
| Plain secrets in environment settings | Lambda, ECS, Cloud Run, Cloud Functions, App Service / Function apps, Container Apps, Kubernetes and Helm env values that look like a secret (by shape: provider key formats, or a literal under a name such as `*_PASSWORD` / `*_TOKEN` / `*_SECRET`). The value is never printed: the report says only where it is |
| Kubernetes | privileged containers, `hostPath` volumes, containers that may run as root, namespaces with workloads and no NetworkPolicy, Ingress without TLS |

**Detected, not proven.** These come from reading files, so they are never Confirmed: the terminal marks them
`[detected]`, SARIF writes them at the `note` level with the message "Detected, not proven" (never warning or error),
and they never change `scan`'s exit code. **SARIF stays proven-only by default** ("no exploit, no alert"): every
SARIF result becomes a code-scanning alert, so the detected notes go into SARIF only when you opt in with
`xwatch scan --include-detected` (GitHub Action input `include-detected: "true"`, default `"false"`); that run is then
labelled `detected-notes-included`. Without the opt-in they are still shown in full in the terminal, `--json` and
`xwatch check`. `xwatch scan --only-proven` leaves them out everywhere (SARIF, `--json` and the terminal) and wins over
`--include-detected`. In CI the terminal prints counts per finding and the fix (no file names); file and line are in
`--json`, `xwatch check` and, when opted in, `--sarif`. The GitHub Action installs XWatch's own pinned dependencies
(`npm ci --omit=dev --ignore-scripts`, lockfile integrity checked), so every format is read there too; the YAML reader
is loaded only from XWatch's own folder, never from a `node_modules` higher up on the runner.

**Paths:** `.tf` and `.bicep` files are read first, then JSON / YAML whose head looks like infrastructure (other JSON
and YAML never count against the caps). `test/` and `tests/` folders are read (`environments/test` is real
infrastructure); fixture, generated and build-output folders (`fixtures`, `__fixtures__`, `__tests__`, `testdata`,
`dist`, `build`, `coverage`) are skipped and listed as not read, one line per folder. Every cap (files, listing,
size, findings) is listed, never silent.

**Listed as not understood, never guessed:** Helm `templates/` (not rendered), Pulumi programs in a general-purpose
language and stack settings files (`Pulumi.<stack>.yaml`) (noted; the program code is read by the language packs, not as
infrastructure), Pulumi YAML resource types with no mapping yet (`azure-native` included; the classic `azure` provider is
read), and Pulumi values that are not evaluated, each listed at its line: `fn::` calls other than `fn::toJSON` and
`fn::secret` (whose literal argument is checked, since it sits in plain text in the repo), a `${...}` that names config
with no literal default (or a default a `Pulumi.<stack>.yaml` sets), a variable that is not a literal, or anything not
declared in the project, and YAML aliases (a policy JSON string with `${...}` is parsed with a placeholder for each, so
its statements are still checked; a resource with `get:` is a lookup and is not checked); a Pulumi YAML `main:` folder
outside the scanned folder or with no `Main.yaml` / `Main.json` read (listed, and no-WAF is not concluded for it),
Terraform JSON (`.tf.json`; its folder counts as partial, so no-WAF is not concluded there and a module call into it is
not followed), remote modules
(Terraform registry, git and URL sources, Bicep `br:` / `ts:` modules) and local modules past one level (local Terraform
module folders and local Bicep module files are followed one level, in memory: their resources are checked in their own
files and count for cross-file conclusions such as no-WAF; a module that calls further modules stops those conclusions), expressions and references (variables, functions, `!Ref`, ARM
`[parameters()]`) which are never evaluated, and files too large, too deep or unparsable. A missing WAF or
NetworkPolicy is only reported when nothing that could hold it was left unread.

## AI attack surface (read on your machine, shown in full)

`xwatch check` also lists every **model call**, **agent tool** and **retrieval source** it recognises, as section 6 of
the report and in every export file (`--format`), each "detected, not proven":

- model calls: OpenAI, Anthropic, Gemini, Bedrock, LangChain (JS, Python, LangChain4j, langchaingo), LlamaIndex, the
  Vercel AI SDK; in JavaScript / TypeScript, Python, Go, Java / Kotlin, C#, PHP, Ruby and Rust files;
- agent tools: AI SDK `tool({...})`, OpenAI function tools, Anthropic `input_schema` tools, LangChain `@tool` /
  `DynamicStructuredTool`, LlamaIndex `FunctionTool`, MCP server tools, Semantic Kernel functions;
- retrieval sources: vector-store searches and retrievers (LangChain, LlamaIndex, Pinecone, Chroma, FAISS, pgvector
  `<=>` / `<->`, Qdrant, Weaviate) and document loaders.

A file that defines a tool, runs a retrieval or calls a model **and** holds a dangerous call (command, code, SQL, file
write, network, HTML) is listed as **possible** (CWE-1426 / CWE-1427): the model picks the tool's arguments and outsiders
can write retrieved text. A guard in that file (schema, allowlist, escaping) rates it lower but never removes it. A file
that imports an AI library with no call XWatch recognises is listed under "Not understood". It reads text patterns per
file, not the data flow, so it over-lists on purpose; a tool whose handler reaches a dangerous call in ANOTHER file
is listed as surface only, not as possible. Nothing about it is sent to the brain.

## What it doesn't cover yet

XWatch is not the full engine: no hosted checks on every push, no live protection and its findings output is redacted (no proof-of-concept, only a digest prefix). The harness behind the numbers above and the ledger verifier are not public yet. None of those results come from a customer's app. [All stated gaps](https://xtarwall.com/#not-yet).

The app check (`xwatch check`) reads each route handler's own code and the helper functions it hands request input to
(a fixed budget), including helpers in **other files of the same project**, up to 2 file hops from the handler, when
the helper is reached through:
- **JavaScript / TypeScript:** `import { f } from "./x"` (also `as`, default, `* as ns`), `require("./x")`, barrel
  re-exports (`export { f } from`, `export * from`, barrels of barrels), tsconfig / jsconfig `paths` aliases such as
  `@/lib/db` (comments, trailing commas and a relative `extends` are read), a `.js` specifier for a `.ts` file, and
  helpers written as `export const f = (x) => ..`, `const f = function (x) {..}` or `exports.f = ..` (in the same file
  too);
- **JavaScript / TypeScript and Python, objects and classes:** a method called on an imported project object or class
  (`userRepo.findById(id)`, `UserRepo.find(uid)`) is followed when that file defines it as a function or method, else
  listed;
- **Python:** relative imports (`from .x import f`, `from ..pkg.x import f`, `from . import x`), imports of a package
  inside the project (`from pkg.x import f`, `import pkg.x as x`, `import pkg.x` called as `pkg.x.f(..)`) and
  `from .x import *` (also through another wildcard);
- **Go:** functions in the other files of the same package, and packages of the same module (`go.mod`), named by
  their `package` clause, and `.` dot imports;
- **PHP:** functions in a file pulled in with `require` / `include` (`_once` too) of a literal path, and classes and
  functions Composer autoloads (`use App\Pinger;` then `new Pinger($h)` or `Pinger::run($h)`, `use function`) through
  the composer.json PSR-4 / PSR-0 map and autoload `files`, each composer.json of a monorepo on its own;
- **Ruby:** methods in a file pulled in with `require_relative`, with or without brackets (`run_ping h`);
- **C#:** a static helper in another project file named by its type (`Svc.Wrap(h)`, `App.Svc.Wrap(h)`) or brought in
  with `using static`, from controllers and minimal-API lambdas, a method on an injected field, property or constructor
  parameter typed by a project class or interface (`_svc.Run(h)`, `this._svc?.Run(h)`, `_svc!.Run(h)`,
  `_svc.Run<T>(h)`), and the other parts of a partial class; a method the type's files do not define is listed.

A project import that cannot be read (a missing file, a value or lambda the reader cannot line up, a `@/` alias no
config resolves, a non-dependency package name when the tsconfig itself cannot be read) is listed under "Not assessed"
(calls_unread) when the call carries request input; so is a call that a wildcard, a Go dot import or a PHP / Ruby
required file missing from the repository may define (language built-ins such as `len`, `trim` or `puts`, and the
Composer autoloader, are not listed). A chain past 2 file hops, or past the scan's cross-file budget (256 files,
16 MB), is listed as over_budget. A class from another file whose constructor (`constructor`, `__init__`,
`__construct`) only stores values is inert; one whose constructor makes calls is followed like a helper. A type of the
same name never hides a value. Library imports are not followed. Not followed across files yet: Java / Kotlin
same-package classes, Rust modules and method calls on an instance created in the handler
(`repo = new Repo(); repo.find(id)`).

Known gaps (0.2.14):
- **PHP names in another case are listed, not followed.** PHP matches class, function and method names in any case. A
  call written in another case than the declaration (`new pinger($h)`, `Run_Ping($h)` or `PINGER::Run($h)` for a
  `class Pinger` / `function run_ping`) is listed under "Not assessed" (calls_unread), so check it by hand.
- **PHP global functions from Composer's autoload `files`.** A function with no namespace that a handler reaches only
  through an autoload `files` entry (a common `helpers.php`) is neither followed nor listed. It is followed when the
  file is also pulled in with `require` / `include`.
- **More than 256 autoload `files` entries.** A function defined past the 256th entry is not followed. The call is
  listed as over_budget when it passes request input and is quiet when it takes no arguments.
- **PHP in a `vendor` folder that is not Composer's** is read up to 1,000 files. Past that, the files are listed as
  file_cap.

## Add it to your coding agent

Every agent runs the same command, `xwatch mcp`. Install it first: `npm install -g @xtarwall/xwatch` (the Claude Code
plugin needs no install). An agent starts it in the folder you have open, so do not use `npx` here ([why](#install)).
`DH_MCP_ALLOWED_ROOTS` limits which folders may be scanned; set it to where your code lives.

Claude Code, as a plugin (scans only the project you have open; the server is a file inside the plugin):

```bash
claude plugin marketplace add xtarwall/xwatch
claude plugin install xwatch@xtarwall
```

Claude Code, as a plain MCP server (you choose the folders):

```bash
claude mcp add xwatch --scope user -e DH_MCP_ALLOWED_ROOTS="$HOME/code" -- xwatch mcp
```

Codex:

```bash
codex mcp add xwatch --env DH_MCP_ALLOWED_ROOTS="$HOME/code" -- xwatch mcp
```

Cursor (`~/.cursor/mcp.json`, or `.cursor/mcp.json` in a project), and any other MCP client that takes a JSON config:

```json
{
  "mcpServers": {
    "xwatch": {
      "command": "xwatch",
      "args": ["mcp"],
      "env": { "DH_MCP_ALLOWED_ROOTS": "/path/to/your/code" }
    }
  }
}
```

Configs written for 0.1.x that run `xtarwall-watch mcp` keep working: the alias runs the same program.

## The six tools

| MCP tool | A2A skill | What it does |
|---|---|---|
| `xtarwall_check_app` | (MCP only) | The zero-config app check: maps the app on your machine, asks once before the free brain is used and returns the report (suspected weak spots with fixes, what was not assessed). Argument: `repoPath`. The same check as `xwatch check`. |
| `xtarwall_add_xdefend` | (MCP only) | The steps to add XDefend (free, open source) to this app in observe mode, with decoys picked from the app's map. Edits nothing itself. Argument: `repoPath`. The same as `xwatch defend`. |
| `xtarwall_scan_changes` | `scan_changes` | Lists staged, unstaged and untracked changes in a **local** repo (against `HEAD` or the merge-base of `baseRef`), finds which configured candidates the change reaches, assesses them and returns four-state findings plus the signed-ledger check. Arguments: `repoPath` (absolute local path), `baseRef?`, `paths?`, `active?`. |
| `xtarwall_get_findings` | `get_findings` | The last scan's findings, redacted: no PoC, no target, no evidence; only a 16-hex-character prefix of the proof digest. |
| `xtarwall_explain_finding` | `explain_finding` | One finding (`id` like `f1`): what its state means, the CWE, what to do next. |
| `xtarwall_status` | `status` | Model mode and vendor, which model key variables are set (names only, never a value), the run budget, candidates, grants, whether active tests are allowed, the ledger. |

Findings have four states: **Confirmed** (a test actually reproduced it, with proof), **Suspected**, **No issue**
and **Not assessed**. Only Confirmed is an alert.

## Passive by default; active tests need consent per target

Nothing is executed against anything unless all of these hold:
1. the agent calls `xtarwall_scan_changes` with `active: true`;
2. you set `DH_MCP_ACTIVE_CONSENT` to exactly the value of `DH_TARGET` (your confirmation that written
   authorization for that one target is signed and the owner has a backup; see [CONSENT.md](CONSENT.md));
3. `DH_GRANTS` holds a live **active** scope grant for that target.

Otherwise every grant is capped at passive: the result is Suspected or Not assessed. Active tests run only against
the ephemeral copy that your candidate's provisioner names. Tool arguments can narrow a scan but cannot grant scope:
target, grants, candidates and keys come only from the environment you set.

Repo access is confined: `repoPath` must be an absolute local path in a git work tree (URLs and `git@host:` remotes
are refused), symlinks that leave the repo are dropped, and `DH_MCP_ALLOWED_ROOTS` narrows which folders may be
scanned. Git runs without a shell, with hooks, fsmonitor, filters, textconv and global config off and a timeout.

## Your own AI key

XWatch calls the model provider you choose, with your key, from your machine. Supported providers:

| Provider | Key variable (or `<NAME>_FILE` with an absolute path to a key file, preferred) | Model id example |
|---|---|---|
| Anthropic | `ANTHROPIC_API_KEY` | `claude-haiku-5-5` |
| OpenAI | `OPENAI_API_KEY` | `openai:gpt-6-luna` |
| Google Gemini | `GEMINI_API_KEY` | `gemini-3.5-flash-lite` |
| Groq | `GROQ_API_KEY` | `groq:openai/gpt-oss-20b` |

- `XTARWALL_MODEL_CHEAP` and `XTARWALL_MODEL_FRONTIER` pick the model for each tier as `[vendor:]model`. Left unset,
  XWatch uses the defaults of the first provider that has a key (Anthropic, OpenAI, Google, then Groq).
- A paid call also needs `DH_RUN_BUDGET_CENTS` (whole cents per run). Without it every paid call is refused before
  the provider is called, so nothing is spent.
- Models are priced from a dated table. For a model the table does not know, set
  `XTARWALL_MODEL_CHEAP_PRICE` / `XTARWALL_MODEL_FRONTIER_PRICE` to `"<in $/1M>,<out $/1M>"`; without a price an
  unknown model is refused.
- A vendor-neutral `DH_MODEL_API_KEY` (or `XTARWALL_MODEL_KEY_FILE`) is used only when every tier names the same
  vendor, so a key is never sent to another vendor's host. These four providers keep fixed hosts.
- With no key set, every model call goes to an offline mock and costs nothing.

### Any other model provider

Name the provider in `XTARWALL_MODEL_CHEAP` (and optionally `XTARWALL_MODEL_FRONTIER`; left unset, it runs the same
model). These providers are never picked on their own, have no built-in price and never use another provider's key or
the vendor-neutral key.

| Provider | Model id | Endpoint and key |
|---|---|---|
| Any OpenAI-compatible server (OpenRouter, Together, Fireworks, DeepSeek, Mistral, xAI, LM Studio, vLLM, llama.cpp) | `openai-compatible:<model>` | `XWATCH_MODEL_BASE_URL` (e.g. `https://openrouter.ai/api/v1`, `http://127.0.0.1:1234/v1`); key `XWATCH_MODEL_API_KEY_FILE` or `XWATCH_MODEL_API_KEY`, or none for a local server |
| Ollama | `ollama:<model>` (e.g. `ollama:llama3.1:8b`) | `XWATCH_OLLAMA_BASE_URL`, default `http://127.0.0.1:11434/v1`; no key |
| Azure OpenAI / Azure AI Foundry (Azure OpenAI deployments) | `azure-openai:<deployment>` | `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_API_VERSION` (default `2024-10-21`); `AZURE_OPENAI_API_KEY(_FILE)`, or an Entra ID token in `AZURE_OPENAI_AD_TOKEN(_FILE)` |
| Google Vertex AI (Gemini) | `vertex:<model>` | `XWATCH_VERTEX_PROJECT` or `GOOGLE_CLOUD_PROJECT`, `XWATCH_VERTEX_LOCATION` (default `global`); an access token in `XWATCH_VERTEX_ACCESS_TOKEN_FILE` (read again before every call; e.g. `gcloud auth print-access-token > file`) or `XWATCH_VERTEX_ACCESS_TOKEN` |
| Amazon Bedrock (Converse API) | `bedrock:<model id>` (e.g. `bedrock:amazon.nova-micro-v1:0`) | `AWS_REGION`; `AWS_BEARER_TOKEN_BEDROCK`, or `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (+ `AWS_SESSION_TOKEN`), or the `AWS_PROFILE` section of `~/.aws/credentials` (signed with SigV4; `credential_process` and SSO are never run) |

- **Price:** set `XTARWALL_MODEL_CHEAP_PRICE` (and `_FRONTIER_PRICE` if the tiers differ) to your provider's
  `"<in $/1M>,<out $/1M>"`. XWatch never guesses a price; without one the tier is refused. For a free model on this
  machine (a loopback URL) you may declare `"0,0"`, and then also set `DH_RUN_BUDGET_CENTS=0`. A remote endpoint can
  never be declared free; a remote price below 0.01 $ per 1M tokens is accepted but flagged in status.
- **Endpoints:** https only; plain http only to `127.0.0.1`, `localhost` (sent to 127.0.0.1, never looked up) or
  `[::1]`. No user name, password, query, fragment, `@`, backslash, whitespace or encoded `.` `/` `\` in the URL; write
  the host in its plain form (no `:443`, no `127.1`). Redirects are never followed.
- **Bedrock regions:** commercial and GovCloud regions; the China (`cn-*`) and ISO partitions are refused.
- **Key files** must be absolute paths to a regular file (not a symbolic link) that only you can read (`chmod 600`;
  not checked on Windows), at most 64 KB.
- **What is tested:** each of these adapters is tested against a local fake server (request shape, auth header, no key
  in errors, timeout, oversized reply, redirect refusal), and the Bedrock signing against AWS's published SigV4 test
  vectors. They have not been run against the real services; a real-endpoint check needs your account.

`xtarwall_status` shows which vendor and models are in use and which key variables are set, never their values.

## Environment

| Variable | Meaning |
|---|---|
| `DH_CANDIDATES` | Absolute path to a module that `export default`s your candidate list (needs `DH_TARGET`). For the shape, see [the test fixture](https://github.com/xtarwall/xwatch/blob/main/engine/test/mcp-candidates.fixture.ts). Expert path; not in the single executable files (use the npm package or the image). Without it, `xwatch check` maps the app itself (zero-config) and a change scan lists the changed files and runs the local code checks on the routes touched by the change. |
| `DH_TARGET` | The scope target your grants name. Shown only as a sha256 prefix. |
| `DH_GRANTS` | Absolute path to a JSON array of `{orgId, target, tier, expiresAt}` scope grants. |
| `DH_MCP_ACTIVE_CONSENT` | Set to the exact `DH_TARGET` to allow active tests on it. |
| `DH_RUN_BUDGET_CENTS` | Run budget in whole cents (unset = no paid model call). |
| `DH_ORG_ID`, `DH_APPLICATION_ID` | Ledger ids (defaults `local`, `local-repo`). |
| `DH_KEY_DIR` | Absolute key directory for a persistent ledger signing key. |
| `DH_MCP_LEDGER_DIR` | Absolute directory (outside the repo) to also write each run's sealed chain. |
| `DH_MCP_ALLOWED_ROOTS` | `:`-separated (`;`-separated on Windows) absolute folders that may be scanned. |
| `XWATCH_NO_TIPS` | Set to `1` to hide the closing "When you need more" block of the check report (CLI and MCP). |
| `XWATCH_TRUST_REPO_OWNER` | Set to `1` in a CI container whose user does not own the checkout: git's "dubious ownership" guard is lifted for that one checkout (`-c safe.directory=<its top>`); hooks, fsmonitor, external diff and filter drivers stay off. Leave it unset everywhere else. |
| `XWATCH_CONSOLE_URL` | The console `xwatch login` signs in to (default `https://console.xtarwall.com`). https only; plain http just for localhost, 127.0.0.1 or [::1]. |

A `.ts` module in `DH_CANDIDATES` is loaded by your own Node, so it needs a Node that strips types for files outside
`node_modules` (22.18+ or 23.6+ by default); a `.js` or `.mjs` module works everywhere.

## Command line and CI

```bash
xwatch mcp                                    # stdio MCP server (what coding agents run)
xwatch a2a serve [--host h] [--port p] [--allow-remote]   # A2A 1.0 agent
xwatch scan [--repo dir] [--base ref|auto] [--sarif file] [--comment file] [--json] [--fail-on confirmed|never]
            [--format sarif|asff|ocsf|scc|sentinel[,…] --out dir [--only-proven]]   # see "Send results to your security tools"
```

`xwatch scan` runs one change scan from the command line or CI. It uses the same logic and the same gates as the
`scan_changes` tool, and takes its config from the same environment variables. It is passive unless you also pass
`--active` and the environment grants it (see above).

- `--repo`: the repo folder (default: the current folder).
- `--base`: diff against the merge-base of this branch, tag or commit and `HEAD` (default: `HEAD`, which means
  uncommitted changes). `auto` means the last commit when it exists, else uncommitted changes.
- `--sarif`: write SARIF 2.1.0 to this file. Only Confirmed findings become results.
- `--comment`: write the pull-request comment as Markdown. The proof is always redacted there; finding text is escaped.
- `--json`: print the redacted result as JSON.
- Exit codes: `0` ok, `1` a Confirmed finding (with `--fail-on confirmed`, the default), `2` error or bad arguments.
- Code under review never configures its own review: `DH_CANDIDATES` (a module XWatch imports), `DH_GRANTS` (scope
  grants), `DH_KEY_DIR` and `DH_MCP_LEDGER_DIR` are refused when they sit anywhere in the scanned repo's work tree, and
  output files must be written outside it. Output files
  are written atomically and never through a symlink.

`xwatch login` links this terminal's sign-in approval to your Xtarwall console account in the browser, with a device code. Nothing is stored on this machine. It prints the sign-in page and a
short code to type there (never a link that carries the code), waits while you approve it in the browser, then prints
the console's notice and the Privacy Policy link. It sends only the product name: no email, git config, host name, user
name or anything else about your machine, and it stores nothing on disk. Exit codes: `0` approved and linked, `1` not linked
(sign-in not open yet, the code expired or was not valid, too many tries), `2` off-line, error or bad arguments.

As an A2A agent, for another agent or a CI job:

```bash
DH_A2A_TOKEN_SHA256_FILE=~/.xtarwall/a2a.sha256 xwatch a2a serve --port 8787
```

The Agent Card is at `GET /.well-known/agent-card.json`; JSON-RPC 2.0 is at `POST /a2a/v1` with a bearer token whose
sha256 is in that file. It binds to loopback unless you pass `--allow-remote`. Clients send `A2A-Version: 1.0`.
In CI, start it in the job, call `scan_changes` on the checked-out repo, and fail the job on a Confirmed finding.

## Send results to your security tools

`xwatch check` and `xwatch scan` can also write their results as files in the formats security teams already use.
By default XWatch **only writes files**: it has no cloud SDK, makes no cloud call and reads no cloud credentials. The upload
is one line of your own cloud CLI, run by you or your CI job with your own login, or the opt-in `--upload` below.

```bash
xwatch check --format sarif,asff,ocsf,scc,sentinel --out "$RUNNER_TEMP/xwatch" \
  --asff-account 123456789012 --asff-region eu-west-1 \
  --scc-source organizations/123/sources/456
```

| `--format` | File(s) in `--out` | For |
|---|---|---|
| `sarif` | `xwatch.sarif` (SARIF 2.1.0) | GitHub code scanning and other tools that read SARIF |
| `asff` | `xwatch-asff-001.json`, `-002.json`, … (≤100 findings each) | AWS Security Hub (`BatchImportFindings`) |
| `ocsf` | `xwatch.ocsf.json` (OCSF 1.10.0 Detection Finding, class 2004, a JSON array) | OCSF tools (Amazon Security Lake takes OCSF as Parquet: convert first) |
| `scc` | `xwatch.scc.json` (one `findings.patch` body per finding) | Google Security Command Center |
| `sentinel` | `xwatch-sentinel-001.json`, `-002.json`, … (rows for the Logs Ingestion API, each file under its 1 MB limit) | Microsoft Sentinel / Azure Monitor Log Analytics |

What goes in: exactly what the terminal shows for that run, nothing hidden and nothing more. For `check`, every
finding with its fix steps, file and line; for `scan`, the Confirmed findings (the terminal shows the others as counts).
No file contents, code, secrets, proof-of-concept or captured evidence go into any export. Exports also carry, as
labels, where each result came from (`origin`: local check, offline public check or brain), the repo id below and, for
proven results, the proof's sha256 digest. Routes listed as "Not assessed" are never exported as findings; SARIF alone carries them as notes of the run and as two counts. `scan --sarif` and
`scan --format sarif` write the same code-scanning run, so use one (`--format sarif` supersedes `--sarif`); giving both is
refused.

How sure each result is, in every format:

- **Proven** (an executed XGuard proof): its real severity.
- **Everything else** (found by reading the code on this machine, or suspected by the free brain): the lowest level of
  each format (SARIF `note`, ASFF `INFORMATIONAL`, OCSF `severity_id` 1, SCC `LOW`, Sentinel `Informational`) and
  labelled **"detected, not proven"**. The check's own rating is kept as text (`checkSeverity`), never as the
  severity. `--only-proven` exports proven results only.

Each finding has a stable id built from the repo, the rule and where it is (not the line number or the wording), so a
re-import updates the same finding instead of adding a copy. The repo part comes from `--repo-id` (or
`XWATCH_REPO_ID`), else the CI's repository name **only when the scanned folder is the CI's own checkout** (on Azure
Pipelines with the organisation and project too), else the repo's first commit. Set `--repo-id` in a shallow clone,
and when one workflow scans several checkouts. Two findings with the same rule at the same file and route are numbered
in line order, so adding a third one above them moves the numbers (no copies appear; an alert's history can move to its
neighbour).

**Fixed results in the files.** XWatch keeps no state between runs: a finding that is gone is simply not written
again. GitHub code scanning closes it by itself; with the files alone, AWS Security Hub and Google SCC keep it `ACTIVE`
until you archive it there. `--upload` (below) closes them for you. For the same reason `CreatedAt` (ASFF) and `eventTime` (SCC) are the time of this run, not the first time it was seen.
`--out` must be yours and not writable by other users (an existing shared directory such as `/tmp/x` with mode 0777 is
refused, so nobody else can add a file the upload loop would send; Windows has no such check).
`--out` must be outside the scanned repo, like `--sarif`. Cloud ids are never guessed: ASFF needs `--asff-account` and
`--asff-region` (or `XWATCH_ASFF_ACCOUNT` and `XWATCH_ASFF_REGION` / `AWS_REGION`; the partition follows the region,
`aws-cn`, `aws-us-gov` and `aws-eusc` included, and a `--asff-partition` that does not match it is refused;
`--asff-product-arn` for your own product ARN, in the same partition and region), SCC needs `--scc-source` (or `XWATCH_SCC_SOURCE`;
`--scc-resource` to attach findings to one resource).

### Direct upload (opt-in): `--upload securityhub,scc`

Add `--upload securityhub` (needs `--format asff`) and/or `--upload scc` (needs `--format scc`) and XWatch sends the
same records itself, with **your own** cloud login, to that cloud's own endpoint only. Without the flag nothing is
sent anywhere. Login, read only when `--upload` is given:

- **AWS:** `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (+ `AWS_SESSION_TOKEN`; this is what
  `aws-actions/configure-aws-credentials` sets), else static keys for `AWS_PROFILE` in `~/.aws/credentials` / `~/.aws/config`.
  SSO, `credential_process`, assumed roles and instance or container roles are not read directly: run
  `eval "$(aws configure export-credentials --format env)"` first. Needs `securityhub:BatchImportFindings` and
  `securityhub:GetFindings`. Partitions `aws`, `aws-us-gov` and `aws-cn` (`aws-eusc`: files only for now).
- **Google:** `GOOGLE_OAUTH_ACCESS_TOKEN` (e.g. `"$(gcloud auth print-access-token)"`), else the application default
  credentials file of type `service_account` or `authorized_user`. Workload identity (`external_account`) files: pass a
  token instead. Needs permission to update and list findings in that source.

```bash
xwatch check --format asff,scc --out "$RUNNER_TEMP/xwatch" --upload securityhub,scc \
  --asff-account 123456789012 --asff-region eu-west-1 --scc-source organizations/123/sources/456
```

Security Hub gets `BatchImportFindings` calls of 1-100 findings; SCC gets one `findings.patch` per finding. Every
finding that is refused is named and the run exits 2, never a quiet success.

**Closing fixed findings.** After the upload, `xwatch check --upload` lists the cloud's open findings for **this repo
and this kind of run** (each record carries `xwatch/repo` and `xwatch/run`) and closes the ones this run no longer
reports: Security Hub `RecordState` `ARCHIVED`, SCC state `INACTIVE`. Nothing is kept on disk, so it works on fresh CI
runners. It errs on the side of leaving a finding open, never of hiding a real one:

- closing happens **only on your default branch**: on GitHub Actions when `GITHUB_REF` is the event's default branch,
  on GitLab when `CI_COMMIT_BRANCH` is `CI_DEFAULT_BRANCH`. Anywhere else (another CI, a local run) pass `--close-fixed`
  on the default branch's full run. A pull-request or merge-request run **never** closes anything, not even with
  `--close-fixed`: record Ids carry no branch, so a branch that deletes a vulnerable file would otherwise close the real
  finding until the next default-branch run. On GitHub Actions only a `push`, `schedule` or `workflow_dispatch` run may
  close (GitLab: a `push`, `schedule` or `web` pipeline), and only when the scanned repo's HEAD is the run's commit
  (`GITHUB_SHA` / `CI_COMMIT_SHA`); `workflow_run`, `issue_comment`, `merge_group`, `external_pull_request_event` and
  any other event never close, not even with `--close-fixed`;
- `xwatch scan --upload` never closes anything (a scan reads only the changed paths), and neither does `--only-proven`;
- nothing is closed when any finding of this run failed to import, when the run checked no routes or when the AI
  surface reader failed or stopped at a cap;
- a finding stays open when its file is "Not assessed" (or not understood by the AI reader) in this run, or when it
  came from the brain and this run was offline.

Tested against local stand-ins of both APIs (request shapes, signing, batching, closing); not yet against a live
account.

### Upload with your own CLI

The uploads below are **setup shown for** each cloud, not tested by us (we have no accounts there yet):

```bash
# AWS Security Hub (one call per file; no file is written when there are no findings)
for f in "$OUT"/xwatch-asff-*.json; do [ -e "$f" ] || continue; aws securityhub batch-import-findings --findings "file://$f"; done

# Google Security Command Center (patch = create or update, so a re-import updates)
jq -c '.[]' "$OUT/xwatch.scc.json" | while read -r f; do
  curl -sS -X PATCH "https://securitycenter.googleapis.com/v1/$(jq -r .name <<<"$f")" \
    -H "Authorization: Bearer $(gcloud auth print-access-token)" -H "Content-Type: application/json" \
    -d "$(jq -c .finding <<<"$f")"; done

# Microsoft Sentinel / Log Analytics (a DCR with stream Custom-XWatchFindings; columns below)
for f in "$OUT"/xwatch-sentinel-*.json; do [ -e "$f" ] || continue
  az rest --method post --resource https://monitor.azure.com --headers Content-Type=application/json \
    --url "$DCE_URL/dataCollectionRules/$DCR_IMMUTABLE_ID/streams/Custom-XWatchFindings?api-version=2023-01-01" \
    --body "@$f"; done

# GitHub code scanning: upload xwatch.sarif with github/codeql-action/upload-sarif (see GitHub Action below)
```

The Sentinel stream's columns (stable; new ones are only ever added): `TimeGenerated` datetime, `Tool`, `ToolVersion`,
`RepoId`, `FindingId`, `Status` string, `Proven` boolean, `Severity`, `CheckSeverity`, `RuleId`, `Title`, `Fix`,
`File` string, `Line` int, `Method`, `Route`, `Resource`, `Origin`, `ProofDigest` string. The Logs Ingestion API takes
up to 1 MB per call; split a very large file with `jq` first.

## GitHub Action

Add XWatch to your pull requests with one workflow file, `.github/workflows/xwatch.yml`:

```yaml
name: XWatch
on: pull_request            # never pull_request_target
permissions:
  contents: read
  security-events: write    # SARIF upload to code scanning
  pull-requests: write      # the one XWatch comment
jobs:
  xwatch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0              # the base commit must exist
          persist-credentials: false  # XWatch refuses a repo whose git config pulls in other files
      - uses: xtarwall/xwatch@v0
```

It scans the pull request's changes against its base, writes SARIF and uploads it to code scanning, posts or updates
one comment on the pull request, and fails the job only on a Confirmed finding. The free mode needs no secret: it is
passive, makes no network call for the scan and spends nothing.

| Input | Default | Meaning |
|---|---|---|
| `base` | the pull request's base sha (on `push`: the `before` sha) | Commit or ref to diff against. |
| `fail-on` | `confirmed` | `confirmed` fails the job on a Confirmed finding; `never` only reports. |
| `upload-sarif` | `true` | Upload SARIF to code scanning. Set `false` on a private repo without code scanning. |
| `comment` | `true` | Post or update one comment on the pull request. |
| `ai-key` | (none) | Your own model key, from a secret. Used only together with `run-budget-cents`. |
| `ai-provider` | `anthropic` | `anthropic`, `openai`, `gemini` or `groq`. For [any other model provider](#any-other-model-provider), leave `ai-key` unset and give its variables (`XTARWALL_MODEL_CHEAP`, its price, endpoint and key) in the job's `env:`. |
| `run-budget-cents` | (none) | Spending cap per run in whole cents. Unset means no paid model call. |

On a private repo, also add `actions: read` to `permissions:` (the SARIF upload needs it there). The comment is
posted with the job's own `GITHUB_TOKEN`, so there is always exactly one XWatch comment per pull request.

Outputs: `exit-code`, `confirmed`, `sarif-file`. Candidates, grants and the other variables in the table above come
from the job's `env:`, and must point outside the checkout (for example a file your workflow writes under
`$RUNNER_TEMP` from a secret or a trusted branch). Without `DH_CANDIDATES` a run assesses no candidate, but
still runs the local code checks of `xwatch check` (command injection, SSRF, path traversal, SQL built from request
input) on the routes touched by the change (a changed route file or a helper it calls), shows them as detected, not
proven and says when part of the change could not be checked; they never fail the job. The comment says so (it never shows a pass for a run that assessed nothing). On a pull request from a fork (or from Dependabot) the token is read-only, so the upload and the comment are
skipped with a notice and the result is in the job summary. Every input reaches the shell only through environment
variables, and third-party actions are pinned to full commit shas.

The SARIF 2.1.0 and pull-request comment renderers are also library modules (`dist/engine/src/report/`).

## Signed record

Every scan seals start and finish events (plus each assessment's own events) onto an Ed25519 hash-chained ledger
and verifies the chain before answering.

## Tests

```bash
npm test
```

## When you need more

XWatch is free and open source, and its brain is a free service. Its app check finds weak spots that look likely from the code and
never attacks anything, so those findings stay **Suspected**. When you want more than that, these are separate hosted
products from [xtarwall.com](https://xtarwall.com/products/), in early access:

- **XGuard (Prove):** starts a short-lived copy of your app on every push, runs the real attack against it and raises
  an alert only when the attack gets through. You get the proof and the fix. Never production.
- **XShield (Protect):** XGuard plus a wall around your live app. Known attacks are blocked once you switch blocking on
  (it starts in observe mode), decoy keys alert when touched and after an incident you hold a signed evidence pack.
- **XDefeat (Defeat):** XShield plus the trap layer inside your own app. Whoever gets past the wall is slowed by
  tarpits, cut off by your app's own hooks and put on the record. Every trap action is off until you switch it on.

The check report ends with one short block that says what each of these would do for that result (for example, how
many of its suspected weak spots are kinds XGuard is built to prove). Set `XWATCH_NO_TIPS=1` to hide it.

## Security and licence

Report a vulnerability in XWatch privately as described in [SECURITY.md](SECURITY.md). Use XWatch only on systems you
own or are authorized to test ([CONSENT.md](CONSENT.md)). To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md): we ask for a one-time contributor licence agreement before your first pull request is merged.

XWatch is licensed under the GNU Affero General Public License, version 3 only (`AGPL-3.0-only`). In plain words:

- **Free to use and modify.** Run it on your laptop, in CI or inside your coding agents, and change it as you like.
- **Share your changes if you serve them.** If you run a modified version as a service for other people (over a
  network, for example), you must publish your changes under the same licence. The same applies if you hand a
  modified copy to someone else.
- **Commercial licences on other terms** are available on request: email licensing@xtarwall.com.

`LICENSE` holds the full, binding text and `NOTICE` the copyright notice; this summary does not replace them.

---

<sub>XWatch is part of [Xtarwall](https://xtarwall.com/). An Xtarvrse company. Licence: AGPL-3.0.</sub>
