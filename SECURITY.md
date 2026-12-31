# Security Policy

## Reporting a vulnerability in XWatch
Found a security issue in XWatch itself? Please report it privately:
- Write to **security@xtarwall.com**. Say which version, what an attacker could do and how to see it. Please send no real
  user data and no working secret.
- If this repository shows "Report a vulnerability" under its Security tab, you can use that instead.

Please do not open a public issue for an unpatched vulnerability. We aim to acknowledge a report within a few
days and to agree a fix and disclosure timeline with you.

## Responsible disclosure for findings you make with XWatch
XWatch is a tool for authorized work. When you discover a vulnerability in a system:
1. Confirm it is within the scope you are authorized to test.
2. Report it to the system owner (or through their disclosure or bug-bounty programme) with clear reproduction steps.
3. Give them reasonable time to fix it before any public disclosure.
4. Do only what is needed to prove the finding; do not take or keep real user data.

## Official sources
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

## Starting XWatch in a project you do not trust
Use the installed `xwatch` command, the container image, a single executable file or the Claude Code plugin. Do not use
`npx` inside the project: it can run a package planted in the project's `node_modules`, a package from a registry named in
its `.npmrc`, or a program planted in its `node_modules/.bin`. The README's Install section has the safe commands.

## Release artifacts
- The container image's base is pinned by digest; its two Debian packages (git, ca-certificates) are not pinned to a
  version, because Debian removes superseded versions. A release is fixed by its image digest, which carries a GitHub
  build provenance attestation (`gh attestation verify oci://ghcr.io/xtarwall/xwatch:<version>@sha256:<digest> --repo xtarwall/xwatch`).
- The single executable files, `SHA256SUMS`, `LICENSE` and `NOTICE` on a GitHub Release each carry an attestation.
  Published files and image versions are never replaced; a fix ships as a new version.
