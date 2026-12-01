# XWatch by Xtarwall

XWatch is a free, open-source security check that runs before you push. It reads what changed in your git repo,
works out which security risks the change reaches, and returns findings your coding agent can act on, with a fix.
It raises an alert only when a test actually reproduced the problem: no exploit, no alert.

This plugin adds the XWatch MCP server to Claude Code. It runs on your machine as a local stdio server, started with
`npx -y @xtarwall/xwatch@0.1.3 mcp`. Nothing is hosted and XWatch sends no data to Xtarwall.

## Install

```
/plugin install xwatch --marketplace xtarwall/xwatch
```

Claude Code asks once for the folders XWatch may scan.

## What it runs and connects to

- **Runs:** the npm package `@xtarwall/xwatch` (AGPL-3.0-only, source at https://github.com/xtarwall/xwatch).
- **Reads:** git changes in folders you list in the one setting this plugin asks for, `allowed_roots`.
- **Network:** none by default. With no AI key set, every model call goes to an offline mock. If you set your own
  key (Anthropic, OpenAI, Google Gemini or Groq) and a run budget, XWatch calls that provider from your machine.
- **Passive by default:** active tests run only against one target you name, with a written scope grant.

## Tools

- `xtarwall_scan_changes`: scan staged, unstaged and untracked changes in a local repo.
- `xtarwall_get_findings`: the last scan's findings, redacted.
- `xtarwall_explain_finding`: what one finding's state means and what to do next.
- `xtarwall_status`: model mode, budget, candidates, grants and ledger state.

Every finding is Confirmed, Suspected, No issue or Not assessed. Only Confirmed is an alert.

More: https://xtarwall.com/watch/ and the repository README.
