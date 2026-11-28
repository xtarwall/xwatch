# Xtarwall Watch

Watch checks what changed in your local git repo before you push or deploy, and tells your coding agent which of
your declared security candidates the change reaches. It runs on your own laptop or CI, inside your coding agent as
an **MCP** server (stdio) or as an **A2A** agent (loopback HTTP). Nothing is hosted.

> Early release (0.1.x).

## Requirements
- Node.js 22.6 or newer.
- git 2.40 or newer.
- From npm: `npx -y xtarwall-watch mcp` runs the package (compiled JavaScript; nothing to build). In the agent
  commands below, use `npx -y xtarwall-watch mcp` in place of the `node ... bin/dh.ts mcp` part.
- From a clone of this repository: `npm install` once in this folder. TypeScript then runs through Node's type
  stripping, as in the commands below. `npm run build` writes the same compiled JavaScript to `dist/`.

## The four tools

| MCP tool | A2A skill | What it does |
|---|---|---|
| `xtarwall_scan_changes` | `scan_changes` | Lists staged, unstaged and untracked changes in a **local** repo (against `HEAD` or the merge-base of `baseRef`), finds which configured candidates the change reaches, assesses them and returns four-state findings plus the signed-ledger check. Arguments: `repoPath` (absolute local path), `baseRef?`, `paths?`, `active?`. |
| `xtarwall_get_findings` | `get_findings` | The last scan's findings, redacted: no PoC, no target, no evidence; only a 16-hex-character prefix of the proof digest. |
| `xtarwall_explain_finding` | `explain_finding` | One finding (`id` like `f1`): what its state means, the CWE, what to do next. |
| `xtarwall_status` | `status` | Model mode, whether a model key variable is set (names only, never a value), the run budget, candidates, grants, whether active tests are allowed, the ledger. |

Findings have four states: **Confirmed** (a test actually reproduced it, with proof), **Suspected**, **No issue**
and **Not assessed**. Only Confirmed is an alert.

## Passive by default
Nothing is executed against anything unless all of these hold:
1. the agent calls `xtarwall_scan_changes` with `active: true`;
2. you set `DH_MCP_ACTIVE_CONSENT` to exactly the value of `DH_TARGET` (your confirmation that written
   authorization for that target is signed and the owner has a backup; see `CONSENT.md`);
3. `DH_GRANTS` holds a live **active** scope grant for that target.

Otherwise every grant is capped at passive: the result is Suspected or Not assessed. Active tests run only against
the ephemeral copy that your candidate's provisioner names. Tool arguments can narrow a scan but cannot grant scope:
target, grants, candidates and keys come only from the environment you set.

Repo access is confined: `repoPath` must be an absolute local path in a git work tree (URLs and `git@host:` remotes
are refused), symlinks that leave the repo are dropped, and `DH_MCP_ALLOWED_ROOTS` narrows which folders may be
scanned. Git runs without a shell, with hooks, fsmonitor, filters, textconv and global config off, and a timeout.

## Your model key
Watch is designed to run on your own model key. **In this preview no model provider adapter is wired yet**, so every
model call goes to an offline mock and costs nothing, whether or not a key is set. `xtarwall_status` reports which of
`DH_MODEL_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` is set. A paid call will also need
`DH_RUN_BUDGET_CENTS` (whole cents per run); without it every paid call is refused.

## Environment

| Variable | Meaning |
|---|---|
| `DH_CANDIDATES` | Absolute path to a module that `export default`s your candidate list (needs `DH_TARGET`). See `engine/test/mcp-candidates.fixture.ts` for the shape. Without it a scan is a change summary only. |
| `DH_TARGET` | The scope target your grants name. Shown only as a sha256 prefix. |
| `DH_GRANTS` | Absolute path to a JSON array of `{orgId, target, tier, expiresAt}` scope grants. |
| `DH_MCP_ACTIVE_CONSENT` | Set to the exact `DH_TARGET` to allow active tests on it. |
| `DH_RUN_BUDGET_CENTS` | Run budget in whole cents (unset = no paid model call). |
| `DH_ORG_ID`, `DH_APPLICATION_ID` | Ledger ids (defaults `local`, `local-repo`). |
| `DH_KEY_DIR` | Absolute key directory for a persistent ledger signing key. |
| `DH_MCP_LEDGER_DIR` | Absolute directory (outside the repo) to also write each run's sealed chain. |
| `DH_MCP_ALLOWED_ROOTS` | `:`-separated absolute folders that may be scanned. |

## Add it to a coding agent

Claude Code:

```bash
claude mcp add xtarwall-watch --scope user \
  -e DH_MCP_ALLOWED_ROOTS="$HOME/code" \
  -- node --experimental-strip-types /path/to/xtarwall-watch/bin/dh.ts mcp
```

Codex:

```bash
codex mcp add xtarwall-watch -- node --experimental-strip-types /path/to/xtarwall-watch/bin/dh.ts mcp
```

Any MCP client that takes a JSON config:

```json
{ "mcpServers": { "xtarwall-watch": {
  "command": "node",
  "args": ["--experimental-strip-types", "/path/to/xtarwall-watch/bin/dh.ts", "mcp"],
  "env": { "DH_MCP_ALLOWED_ROOTS": "/path/to/your/code" } } } }
```

## As an A2A agent

```bash
DH_A2A_TOKEN_SHA256_FILE=~/.xtarwall/a2a.sha256 node --experimental-strip-types bin/dh.ts a2a serve --port 8787
```

The Agent Card is at `GET /.well-known/agent-card.json`; JSON-RPC 2.0 is at `POST /a2a/v1` with a bearer token whose
sha256 is in that file. It binds to loopback unless you pass `--allow-remote`. Clients send `A2A-Version: 1.0`.

## Signed record
Every scan seals start and finish events (plus each assessment's own events) onto an Ed25519 hash-chained ledger
and verifies the chain before answering.

## Tests

```bash
npm test
```

## Licence
Watch is licensed under the GNU Affero General Public License, version 3 only (`AGPL-3.0-only`). In plain words:

- **Free to use and modify.** Run it on your laptop, in CI or inside your coding agents, and change it as you like.
- **Share your changes if you serve them.** If you run a modified version as a service for other people (over a
  network, for example), you must publish your changes under the same licence. The same applies if you hand a
  modified copy to someone else.
- **Commercial licences on other terms** are available on request: email licensing@xtarwall.com.

`LICENSE` holds the full, binding text and `NOTICE` the copyright notice; this summary does not replace them. Use
Watch only on systems you own or are authorized to test (`CONSENT.md`).
