/**
 * One fail-closed answer to "is this a CI run?" and "is this a coding agent's shell?", shared by the report link
 * (link.ts, K7 / R2 / N1) and `xwatch report send` (send.ts, K1b / R3). REVIEW-XW1 finding 1 and 6, 16 Dec 2026.
 *
 * A variable counts as set when its value, trimmed, is anything other than "", "0" or "false" (any case). So `CI=off`
 * or `CI=no` count as CI: a false positive only costs a link (`XWATCH_REPORT_LINK=1` brings it back on a private
 * runner), a false negative could print a private link into a public build log.
 *
 * Both functions read only the `env` argument, never process.env.
 */
type Env = { [k: string]: string | undefined };

/** "set" for every variable here: present and not "", "0" or "false". */
export const isSet = (v: string | undefined): boolean => {
  if (typeof v !== "string") return false;
  const t = v.trim().toLowerCase();
  return t !== "" && t !== "0" && t !== "false";
};

/** CI vendors' documented variables (any one set = CI), `CI` itself first. The list is REVIEW-XW1 finding 1's, from
 *  each vendor's documentation; no copy of ci-info's vendors.json was on disk to compare it with (16 Dec 2026). */
export const CI_VARS: readonly string[] = [
  "CI", "CONTINUOUS_INTEGRATION", "BUILD_NUMBER", "BUILD_ID", "RUN_ID",
  "GITHUB_ACTIONS", "GITLAB_CI", "TF_BUILD", "SYSTEM_TEAMFOUNDATIONCOLLECTIONURI",
  "JENKINS_URL", "JENKINS_HOME", "HUDSON_URL", "BUILDKITE", "CIRCLECI", "TRAVIS", "TEAMCITY_VERSION",
  "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID", "APPVEYOR", "DRONE", "SEMAPHORE", "CI_NAME", "WOODPECKER",
  "HARNESS_BUILD_ID", "CF_BUILD_ID", "BITRISE_IO", "CM_BUILD_ID", "BUDDY", "NETLIFY", "VERCEL", "CF_PAGES",
  "RENDER", "HEROKU_TEST_RUN_ID", "SCREWDRIVER", "GO_PIPELINE_NAME", "NOW_BUILDER",
];

/** True on any CI run we can recognise. Fail closed: see the header. */
export function isCi(env: Env): boolean {
  return CI_VARS.some((k) => isSet(env[k]));
}

/** Coding agents' own shell markers. Exact names only where a prefix would also catch a person's terminal
 *  (GEMINI_CLI_IDE_* and CLAUDE_CODE_SSE_PORT are set by IDE companions in a human's terminal too). No VS Code
 *  agent marker is listed: none is documented reliably enough (VSCODE_* is set in every VS Code terminal). */
export const AGENT_VARS: readonly string[] = ["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CURSOR_TRACE_ID", "CURSOR_AGENT", "CODEX_SANDBOX", "GEMINI_CLI"];
/** Prefixes: any variable starting with one of these (set) marks an agent shell. CODEX_HOME is a person's own
 *  setting for where Codex keeps its files, so it alone does not count. */
export const AGENT_PREFIXES: readonly string[] = ["CODEX_", "AIDER_", "CLINE_"];
const AGENT_PREFIX_SKIP = new Set(["CODEX_HOME"]);

/** The name of the first coding-agent variable found (never its value), or null. `TERM=dumb` counts too: agents'
 *  shells set it, a person's terminal does not. */
export function codingAgentVar(env: Env): string | null {
  for (const k of AGENT_VARS) if (isSet(env[k])) return k;
  for (const k of Object.keys(env).sort()) {
    if (AGENT_PREFIX_SKIP.has(k)) continue;
    if (AGENT_PREFIXES.some((p) => k.startsWith(p)) && isSet(env[k])) return k;
  }
  if ((env.TERM ?? "").trim().toLowerCase() === "dumb") return "TERM=dumb";
  return null;
}
