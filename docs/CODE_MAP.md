# Map of the code

XWatch reads a repository, finds weak spots and says how to fix them. The command line starts in [`bin/dh.ts`](../bin/dh.ts). Almost everything else is in `engine/src`.

## I want to ...

| I want to | Start here | Test file |
|---|---|---|
| fix or add an infrastructure rule (Terraform, CloudFormation, Bicep, ARM, Kubernetes) | `engine/src/iac/`: one reader per format, words of all rules in `model.ts` | `engine/test/iac.test.ts` |
| fix a wrong or missed command injection, SSRF, path or SQL finding | `engine/src/mapper/sinks.ts` | `engine/test/xw5-possible.test.ts`, `engine/test/stranger-fixtures.test.ts` |
| fix a helper in another file that is not followed | `engine/src/mapper/xfile.ts` | `engine/test/xw33-cross-file.test.ts` |
| fix a route or a sign-in check that is read wrongly | `engine/src/mapper/node.ts` and `next.ts` for JavaScript, `engine/src/mapper/lang/<language>/` for the others | `engine/test/mapper.test.ts`, `engine/test/mapper-<language>.test.ts` |
| add a small test app in a new framework | `engine/test/fixtures/stranger/<framework>/` with a `vuln` and a `safe` folder | `engine/test/stranger-fixtures.test.ts` |
| change what a command prints | `engine/src/cli/` and `engine/src/app/check-app.ts` | `engine/test/scan-cli.test.ts`, `engine/test/check-app.test.ts` |
| fix an export (SARIF, ASFF, OCSF, SCC, Sentinel) | `engine/src/export/`, `engine/src/report/sarif.ts` | `engine/test/export.test.ts`, `engine/test/report.test.ts` |
| improve a CI template | `ci/` | none: say in the pull request where you ran it |

## Folders

| Folder | What it does | First change? |
|---|---|---|
| `engine/src/iac` | Reads infrastructure files and checks them | yes, the best one |
| `engine/src/mapper` | Finds routes, sign-in checks and dangerous calls in app code. `lang/` has one folder per language | yes |
| `engine/src/aisurface` | Lists model calls, agent tools and retrieval sources | yes |
| `engine/src/export`, `engine/src/report` | Writes findings for other tools, pull request comments and evidence packs | yes |
| `engine/src/cli`, `engine/src/app` | The commands and the app report | yes |
| `engine/src/mcp`, `engine/src/a2a` | The doors for coding agents | ask first |
| `engine/src/model`, `engine/src/economics` | Model providers with your own key, and the run budget | ask first |
| `engine/src/defend` | The steps `xwatch defend` prints | yes |
| `engine/src/brain` | Consent and the coded summary sent to the free Xtarwall service. The server checks the same format, so a change on one side only breaks it | ask first |
| `engine/src/core`, `verify`, `findings`, `audit`, `keys` | Permission, proof, finding states and the signed record. Mistakes here are security problems | ask first |
| `engine/src/corpus`, `intel`, `store`, `triggers`, `github` | What is kept between runs and what a change touches | ask first |
| `engine/src/util` | Safe file writing | ask first |
| `engine/test` | All tests. `fixtures/` holds the sample apps and files | yes |
| `demo` | A small example app with attacks and safe requests: `node --experimental-strip-types demo/run.ts` | yes |
| `scripts`, `plugins`, `mcpb` | Build and packaging | ask first |

Test files whose names start with `xw` or `w1` hold the cases of earlier rounds of fixes. They all still count. Put a new test
in the file named after the part you change, or in a new file with a plain name such as `python-imports.test.ts`.

"Ask first" means: open an issue before you write the change, so your work is not lost.

## Do not edit by hand

| File | Why | What makes it |
|---|---|---|
| `engine/src/version.gen.ts`, the version in `jsr.json` | Copied from `package.json`. `npm test` stops when they differ | `node scripts/gen-version.mjs` |
| `engine/src/mapper/php-builtins.gen.ts` | The list of PHP's own functions and classes, read from PHP itself | `node scripts/gen-php-builtins.mjs` (needs PHP 8) |
| `engine/test/fixtures/**/*.golden.json` | Recorded results the mapper tests compare with | `UPDATE_GOLDEN=1 node --experimental-strip-types --test engine/test/mapper-go.test.ts` (or the test file of your language). Read the difference line by line: each one must be a change you wanted |
| `plugins/xwatch/server/` | One file built from the source for a release. Leave it out of your pull request, also when your change touches the source | `npm run build:plugin`, run by us at a release |
| The version in `package.json`, `package-lock.json`, `server.json`, `mcpb/manifest.json` and the plugin's `plugin.json`, `CLIENT_VERSIONS` in `engine/src/brain/schema-v1.ts`, released parts of `CHANGELOG.md` | They change together, at a release | done by us |
| `.github/workflows/`, `action.yml`, `Dockerfile`, `.github/ci-templates-requirements.txt` | They build, sign and publish, or run with rights on the repository. Every action is pinned to an exact commit | open an issue |
| The measured results in `README.md` ("The engine behind it, measured") | Each number comes from a run we can show | open an issue if one looks wrong |
| `engine/test/schemas/` | Copies of other projects' official formats | open an issue |
| `LICENSE`, `NOTICE`, `CLA.md`, `CONSENT.md` | Legal texts | licensing@xtarwall.com |
