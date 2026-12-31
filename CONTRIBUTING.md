# Contributing to XWatch

Thank you for helping. You do not need to know the whole code to make a useful change: most fixes are a few lines in one file and one test.

**Good places to start:** issues labelled [good first issue](https://github.com/xtarwall/xwatch/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22), or any [open issue](https://github.com/xtarwall/xwatch/issues). Say in the issue that you are on it, so two people do not write the same fix. A small fix needs no issue first. For a new rule, a new language or a change over many files, open an issue before you write it.

## From clone to a green test

You need git 2.40 or later and Node.js 22.6 or later: see `git --version` and `node --version`. With an older git many tests stop with `git_too_old`. Debian 12 comes with such an older git, Debian 13 does not. There is nothing to build: Node runs the TypeScript files as they are.

```sh
git clone https://github.com/xtarwall/xwatch.git
cd xwatch
npm ci
node --experimental-strip-types --test engine/test/iac.test.ts
npm test
```

The fourth command runs one test file and takes a few seconds. The last one runs every test and takes about a minute. To send a pull request later, fork the repository on GitHub and clone your fork instead.

| System | State |
|---|---|
| macOS | tried from a fresh clone |
| Linux | tried from a fresh clone (Debian 13, Node 22); our checks on GitHub run on Ubuntu |
| Windows | not tried by us yet. The commands are the same. Some tests and paths are known to fail there: see the [open issues](https://github.com/xtarwall/xwatch/issues) before you look for the fault in your own change. Fixes are welcome |

Useful while you work:

```sh
# one test inside one file, by name
node --experimental-strip-types --test --test-name-pattern="k8s" engine/test/iac.test.ts

# your changed XWatch on an app of yours
node --experimental-strip-types bin/dh.ts check --repo ../my-app
```

A few tests measure time, to prove that a hostile file cannot make XWatch hang. On a busy computer some of them can fail in the full run, with words such as `took 3273 ms` or `linear`. Before you look for a fault, run that file alone, or everything with two files at a time:

```sh
node --experimental-strip-types --test --test-concurrency=2 engine/test/*.test.ts
```

## How a rule is made: one example

`XW-K8S-PRIVILEGED` finds a Kubernetes container that runs privileged. It is four small pieces. A new infrastructure rule needs the same four:

1. **Name and words**, in [`engine/src/iac/model.ts`](engine/src/iac/model.ts): the id in `RuleId`, and in `IAC_RULES` its CWE number, one plain sentence and the fix.
2. **The check**, in [`engine/src/iac/k8s.ts`](engine/src/iac/k8s.ts), function `podSpec`:
   ```ts
   if (isTrue(get(sc, "privileged"))) ctx.hit("XW-K8S-PRIVILEGED", get(sc, "privileged")!.line || line, name, `container ${cname}`);
   ```
3. **A bad file and its safe twin**: `privileged: true` in [`engine/test/fixtures/iac/k8s-bad/app.yaml`](engine/test/fixtures/iac/k8s-bad/app.yaml), `privileged: false` in [`k8s-safe/app.yaml`](engine/test/fixtures/iac/k8s-safe/app.yaml).
4. **What the test expects**: the id in the `k8s` list of `EXPECT` in [`engine/test/iac.test.ts`](engine/test/iac.test.ts). The test wants every rule of the list on the bad file and nothing at all on the safe one.

See it work: in step 2 change `isTrue` to `isFalse`, run the fourth command from above and one test turns red (`k8s: every planted finding is found, the safe twin is silent`). Then `git checkout engine/src/iac/k8s.ts` and it is green again.

**A fix** goes the same way, test first:

1. `git switch -c fix/71-empty-condition`
2. Write the smallest input that goes wrong as a test, next to the tests of that part. Add the closest input that must stay quiet. Run the file: it is red.
3. Change the code until the file is green, then run `npm test`.
4. Commit, push to your fork, open the pull request with `Fixes #71` in the description.

Where each part lives, and which files not to edit by hand: [docs/CODE_MAP.md](docs/CODE_MAP.md).

## Style

There is no formatter and no linter. Write like the lines around yours and do not reformat lines you do not change.

1. TypeScript that Node can run by removing the types: no `enum`, no `namespace`, no constructor parameter properties.
2. Two spaces, double quotes, semicolons. Imports carry the file ending: `./ctx.ts`, `node:fs`.
3. No new runtime dependency. If you think one is needed, ask in an issue first.
4. A finding must be right. When the code cannot tell, say nothing or say "Possible", never guess.
5. Never silent: a file or call that could not be read is listed with its reason, never passed as clean.
6. Text in a finding is our own words. Never print a secret, and no file text in a CI log.
7. The scanned repository is hostile input: every loop, pattern and file read has a limit.
8. Comments say why, in plain English.

## Branch, commit and pull request

- **Branch:** `fix/<issue>-<two words>`, `rule/<name>` or `docs/<what>`.
- **Commit:** one sentence that says what is different now, for example `Read protocol = -1 in Terraform security groups`.
- **A good pull request** does one thing, has a test that fails without the change and says what was wrong and how you checked it. It leaves the files under [Do not edit by hand](docs/CODE_MAP.md#do-not-edit-by-hand) alone.
- If a user would notice the change, add one line under `## Unreleased` in `CHANGELOG.md`.
- **Checks:** on your first pull request the checks wait until one of us starts them. That is a GitHub safety setting and says nothing about your change.
- **Answer:** we look at new pull requests within a few days, and every issue gets an answer or a fix within 15 days.

Report a security problem in XWatch privately, as [SECURITY.md](SECURITY.md) describes, never in a public issue.

## Contributor licence agreement

Before we can merge your first pull request, we ask you to agree to the [XWatch Individual Contributor Licence Agreement](CLA.md) once. You keep ownership of your work; you give Xtarvrse, the business behind Xtarwall, a licence to use it, including the right to license XWatch on other terms, as we do when a company asks for a commercial licence. On your first pull request, the XWatch CLA check posts a comment: if you agree, reply on the pull request with the exact sentence it shows. That is all; no outside service or sign-in is involved. One signature covers all your later contributions. XWatch stays open source under AGPL-3.0-only, and we do not copy contributions into the private Xtarwall brain. Questions: licensing@xtarwall.com.

If that comment does not appear, write a short comment on your pull request yourself: every new comment starts the check again.
