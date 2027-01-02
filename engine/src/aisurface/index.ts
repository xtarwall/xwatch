/**
 * W13H row 102: the AI attack surface. Lists every model call, every agent tool definition and every retrieval source
 * (vector-store queries, retrievers, document loaders) XWatch can recognise in the repo, in any language it reads, as
 * attack-surface entries for `xwatch check` (terminal section + every export format, SARIF included).
 *
 * Fail closed (Rules.md 1): a file that defines an agent tool, runs a retrieval or calls a model AND holds a dangerous
 * call (command, code, SQL, file, network, HTML) is a "possible" finding, detected not proven. A recognised guard in
 * that file only lowers its rating, it never removes it. A file that imports an AI library but has no call we
 * recognise is listed as "Not understood", never dropped. If this reader fails, the report says so.
 *
 * Local only: never imported by the payload builder or the mapper, so nothing here enters the summary sent to the
 * brain (schema v1 untouched). Linear on hostile input: fixed per-line patterns, no RegExp built from file text, caps
 * on files, bytes and entries. Files are listed by hardened git; links are never followed.
 */
import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { join } from "node:path";
import { git, rootRelOf, within, MAX_PATH_LEN, type ResolvedRepo } from "../mcp/repo.ts";
import type { LocalFinding, Sev } from "../export/model.ts";

export type SurfaceKind = "model_call" | "agent_tool" | "retrieval";
export interface SurfaceEntry { kind: SurfaceKind; family: string; file: string; line: number }
export type AiRule = "XW-AI-TOOL-SINK" | "XW-AI-RETRIEVAL-SINK" | "XW-AI-OUTPUT-SINK";
export interface AiFinding { rule: AiRule; file: string; line: number; sink: string; sinkLine: number; guarded: boolean; severity: Sev }
export interface AiCoverage { file: string; line?: number; reason: "ai_import_no_call" | "file_too_large" | "symlink" | "unreadable" | "file_cap" | "total_cap" | "entry_cap" | "reader_failed" }
export interface AiSurfaceReport { filesRead: number; entries: SurfaceEntry[]; findings: AiFinding[]; notUnderstood: AiCoverage[] }

export const MAX_AI_FILES = 4_000;
export const MAX_AI_FILE_BYTES = 512 * 1024;
export const MAX_AI_TOTAL_BYTES = 64 * 1024 * 1024;
export const MAX_AI_ENTRIES = 5_000;
const CODE = /\.(ts|tsx|js|jsx|mjs|cjs|mts|cts|py|java|kt|go|php|rs|cs|rb)$/;
const DENY = /(^|\/)(node_modules|vendor|dist|build|\.venv|venv|site-packages|target|\.next|\.git)\//;

/** Our own words only (never file text): safe to print anywhere. */
export const AI_RULES: Record<AiRule, { cwe: string; title: string; fix: string[] }> = {
  "XW-AI-TOOL-SINK": { cwe: "CWE-1426", title: "An agent tool sits next to a dangerous call (command, code, SQL, file, network or HTML): the model chooses the tool's arguments, so a prompt injection could steer it.", fix: [
    "Check every tool argument against a strict schema and an allowlist before it reaches the call (never pass model text straight to a shell, eval, SQL or a URL).",
    "Run the tool with the least rights it needs, and ask a human before anything that deletes, pays or sends.",
  ] },
  "XW-AI-RETRIEVAL-SINK": { cwe: "CWE-1427", title: "Retrieved content (a vector store, retriever or loaded document) sits next to a dangerous call: text an outsider can write could reach it.", fix: [
    "Treat retrieved text as untrusted input: never run, query or fetch with it without escaping and an allowlist.",
    "Keep retrieved text out of the instructions part of the prompt, and label it as data.",
  ] },
  "XW-AI-OUTPUT-SINK": { cwe: "CWE-1426", title: "Model output sits next to a dangerous call (command, code, SQL, file, network or HTML) in the same file.", fix: [
    "Parse model output into a fixed shape (schema validation) and check it against an allowlist before it is run, queried, fetched or rendered.",
    "Escape model text before it reaches HTML, and never pass it to eval or a shell.",
  ] },
};
export const AI_KIND_LABEL: Record<SurfaceKind, string> = { model_call: "model call", agent_tool: "agent tool", retrieval: "retrieval source" };
export const AI_REASONS: Record<AiCoverage["reason"], string> = {
  ai_import_no_call: "an AI library is imported but no call was recognised", file_too_large: "the file is too large to read",
  symlink: "a linked file (never followed)", unreadable: "the file could not be read", file_cap: "past the file-count cap",
  total_cap: "past the total-size cap", entry_cap: "past the entry cap", reader_failed: "the AI surface reader failed",
};

type Pat = [family: string, re: RegExp];
const MODEL: Pat[] = [
  ["openai", /\bchat\.completions\.(?:create|parse|stream)\s*\(|\bresponses\.(?:create|parse|stream)\s*\(|\bChatCompletion\.create\s*\(|\bCreateChatCompletion(?:Stream)?\s*\(|\bCompleteChat(?:Async|Streaming|StreamingAsync)?\s*\(|\bChatCompletionCreateParams\b|\bOpenAI::Client\b|\bOpenAI::client\s*\(|\.chat\(\)\.create\s*\(/],
  ["anthropic", /\bmessages\.(?:create|stream)\s*\(|\bMessageCreateParams\b|\bAnthropic::Client\b|\bMessages\.(?:New|NewStreaming)\s*\(/],
  ["gemini", /\bgenerate_?[cC]ontent(?:_?[sS]tream)?\s*\(|\bgenerateContentStream\s*\(|\bGenerativeModel\s*\(|\bgetGenerativeModel\s*\(|\bGenerateContent\s*\(/],
  ["bedrock", /\b(?:InvokeModel|InvokeModelWithResponseStream|Converse|ConverseStream)Command\b|\binvoke_model(?:_with_response_stream)?\s*\(|\bconverse(?:_stream)?\s*\(|\bbedrockruntime\.|\bBedrockRuntimeClient\b|["']bedrock-runtime["']/],
  ["langchain", /\bChat(?:OpenAI|Anthropic|GoogleGenerativeAI|VertexAI|Bedrock(?:Converse)?|Ollama|Mistral(?:AI)?|Groq)\s*\(|\bLLMChain\s*\(|\bAgentExecutor\b|\bcreate_(?:react|tool_calling|openai_tools)_agent\s*\(|\bcreateReactAgent\s*\(|\bOpenAiChatModel\b|\bllms\.(?:GenerateFromSinglePrompt|Call)\s*\(/],
  ["llamaindex", /\bas_?[qQ]uery_?[eE]ngine\s*\(|\bas_?[cC]hat_?[eE]ngine\s*\(|\bReActAgent\b|\bFunctionCallingAgent\b|\bfrom\s+llama_index\.llms\b/],
  ["vercel-ai", /\b(?:generateText|streamText|generateObject|streamObject)\s*\(/],
];
const TOOL: Pat[] = [
  ["vercel-ai", /\btool\s*\(\s*\{/],
  ["openai", /["']?type["']?\s*:\s*["']function["']|\bfunction_tool\b|\bFunctionTool\s*\(|\bChatTool\.CreateFunctionTool\s*\(/],
  ["anthropic", /["']?input_schema["']?\s*:|\bbeta_tool\b|\bToolParam\b/],
  ["langchain", /^\s*@tool\b|\bDynamic(?:Structured)?Tool\s*\(|\bStructuredTool\b|\bBaseTool\b|\bTool\s*\(\s*name\s*=|\bTool\.from_function\s*\(|@Tool\b/],
  ["llamaindex", /\bFunctionTool\.from_defaults\s*\(|\bQueryEngineTool\b/],
  ["mcp", /\b(?:server|mcp)\.(?:tool|registerTool)\s*\(|^\s*@mcp\.tool\b|\bMcpServerTool\b/],
  ["semantic-kernel", /\[KernelFunction\b|@kernel_function\b/],
];
const RETRIEVAL: Pat[] = [
  ["vector-store", /\bsimilarity_?[sS]earch(?:_?[wW]ith_?[sS]core)?\s*\(|\bmax_?[mM]arginal_?[rR]elevance_?[sS]earch\s*\(|\bas_?[rR]etriever\s*\(|\bget_?[rR]elevant_?[dD]ocuments\s*\(|\bnearText\b|\bquery_points\s*\(|\bPineconeStore\b|\bSupabaseVectorStore\b|\bChroma(?:Client)?\s*[.(]|\bFAISS\.|\bPGVector\b|\bQdrantVectorStore\b|\bWeaviateStore\b|<=>|<->|\bVectorStoreIndex\b|\bEmbeddingStoreContentRetriever\b/],
  ["loader", /\b(?:WebBase|CheerioWebBase|RecursiveUrl|PyPDF|PDF|Directory|UnstructuredFile|CSV|JSON|Text|Sitemap|Playwright|Puppeteer|GitHubRepo|Notion|Confluence)Loader\s*\(|\bSimpleDirectoryReader\s*\(|\bSimpleWebPageReader\b/],
];
const AI_IMPORT = /(?:from|import|require\s*\(|use)\s*["']?(?:openai|@anthropic-ai\/sdk|anthropic|@google\/(?:generative-ai|genai)|google\.(?:generativeai|genai)|@aws-sdk\/client-bedrock-runtime|langchain|@langchain\/|langchain_[a-z]+|llama_index|llamaindex|ai["']|@ai-sdk\/|github\.com\/(?:sashabaranov\/go-openai|openai\/openai-go|anthropics\/anthropic-sdk-go|tmc\/langchaingo)|google\.golang\.org\/genai|com\.(?:openai|anthropic)|dev\.langchain4j|software\.amazon\.awssdk\.services\.bedrockruntime|async_openai|OpenAI\b|Anthropic\b|Microsoft\.SemanticKernel)/;
type Sink = [label: string, re: RegExp, weak: boolean];
const SINKS: Sink[] = [
  ["command", /\bchild_process\b|\bexecSync\s*\(|\bspawn(?:Sync)?\s*\(|\bsubprocess\.|\bos\.(?:system|popen)\s*\(|\bRuntime\.getRuntime\(\)\.exec\b|\bProcessBuilder\s*\(|\bexec\.Command\s*\(|\bProcess\.Start\s*\(|\b(?:shell_exec|passthru|proc_open|popen)\s*\(|\bCommand::new\s*\(/, false],
  ["code", /(?<![.\w])eval\s*\(|\bnew\s+Function\s*\(|(?<![.\w])exec\s*\(|\bvm\.runIn\w+\s*\(|\bpickle\.loads?\s*\(|\binstance_eval\b/, false],
  ["SQL", /\$(?:query|execute)RawUnsafe\s*\(|\.raw\s*\(|\bcursor\.execute\s*\(|\.execute\s*\(\s*f["']|\bsequelize\.query\s*\(|\bdb\.(?:Exec|Query)\s*\(|\bexecuteQuery\s*\(|\bFromSqlRaw\s*\(/, false],
  ["file", /\b(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rmSync)\s*\(|\bshutil\.rmtree\s*\(|\bos\.remove\s*\(|\bopen\s*\([^)]*["'][wa]\+?b?["']|\bos\.WriteFile\s*\(|\bFile\.(?:WriteAllText|Delete)\s*\(|\bfile_put_contents\s*\(/, false],
  ["network", /(?<![.\w])fetch\s*\(|\baxios\.|\brequests\.(?:get|post|put|delete|request)\s*\(|\bhttp\.(?:Get|Post)\s*\(|\burlopen\s*\(|\bHttpClient\b|\bcurl_exec\s*\(/, true],
  ["HTML", /\.innerHTML\s*=|\bdangerouslySetInnerHTML\b|\bv-html\b|\|\s*safe\b|\bhtml_safe\b|\bMarkup\s*\(|\bmark_safe\s*\(/, true],
];
const GUARD = /\ballow_?[lL]ist\b|\bALLOWED_[A-Z_]+|\bwhitelist\b|\bz\.(?:object|enum|string)\s*\(|\bpydantic\b|\bBaseModel\b|\bshlex\.quote\s*\(|\bescape(?:Html|_html)?\s*\(|\bsanitize\w*\s*\(|\bDOMPurify\b|\bbleach\.clean\s*\(|\bvalidate\w*\s*\(/;
// Comment syntax by file extension (review PR #50 finding 2): a line comment counts only as the FIRST token of a line
// (a mid-line `//` may sit in a string such as "http://x"); `#` only where it IS a comment (never JS/TS `#private`).
const HASH_EXT = /\.(py|rb|sh|bash)$/;
const HASH_AND_SLASH_EXT = /\.php$/; // PHP: `#`, `//` and /* */ (but `#[` is a PHP 8 attribute)
const SLASH_LINE = /^\s*\/\//;
const HASH_LINE = /^\s*#/;
const PHP_HASH_LINE = /^\s*#(?!\[)/;
const LINE_WINDOW = 2000, LINE_STEP = 1000; // over-long lines: overlapping windows, so a sink past column 2000 is seen

/** The line with only its comment part removed: a leading line comment, and closed /* *\/ spans that LEAD the line
 *  (after whitespace; stacked ones too). A mid-line `/*` may sit in a string (`const a = "/*"; execSync(r); const b =
 *  "*\/";`), so it is left as code (AUTO-SEC-W13H item 7: over-listing is the safe side); an unclosed `/*` is left
 *  alone too, so a glob like "src/**\/*.ts" never hides the lines after it. */
function codePart(file: string, line: string): string {
  const hash = HASH_EXT.test(file), php = HASH_AND_SLASH_EXT.test(file);
  if (hash) return HASH_LINE.test(line) ? "" : line; // Python, Ruby, shell: no /* */ or // comments
  if (SLASH_LINE.test(line) || (php && PHP_HASH_LINE.test(line))) return "";
  let at = 0;
  for (;;) {
    while (at < line.length && (line[at] === " " || line[at] === "\t")) at++;
    if (!line.startsWith("/*", at)) break; // only a LEADING span: a mid-line /* may be inside a string
    const close = line.indexOf("*/", at + 2);
    if (close < 0) break; // unclosed: keep the rest as code
    at = close + 2;
  }
  return at === 0 ? line : " " + line.slice(at);
}
const SEV_DOWN: Record<Sev, Sev> = { critical: "high", high: "medium", medium: "low", low: "low", info: "info" };

/** Read one file's text: what it calls (entries), what is dangerous next to it (findings), what is not understood. */
export function scanAiText(file: string, text: string): { entries: SurfaceEntry[]; findings: AiFinding[]; noCall: boolean } {
  const lines = text.split(/\r?\n/);
  const entries: SurfaceEntry[] = [];
  const sinks: { label: string; line: number; weak: boolean }[] = [];
  let guarded = false, imports = false;
  for (let i = 0; i < lines.length; i++) {
    const code = codePart(file, lines[i]!);
    if (!code.trim()) continue;
    const kinds = new Set<SurfaceKind>(), labels = new Set<string>();
    // linear: every pattern sees at most LINE_WINDOW characters; a longer line is read in overlapping windows
    for (let at = 0; at === 0 || at + LINE_WINDOW - LINE_STEP < code.length; at += LINE_STEP) {
      const l = code.length > LINE_WINDOW ? code.slice(at, at + LINE_WINDOW) : code;
      if (AI_IMPORT.test(l)) imports = true;
      if (GUARD.test(l)) guarded = true;
      for (const [kind, pats] of [["model_call", MODEL], ["agent_tool", TOOL], ["retrieval", RETRIEVAL]] as const) {
        if (kinds.has(kind)) continue;
        for (const [family, re] of pats) if (re.test(l)) { kinds.add(kind); entries.push({ kind, family, file, line: i + 1 }); break; }
      }
      for (const [label, re, weak] of SINKS) if (!labels.has(label) && re.test(l)) { labels.add(label); sinks.push({ label, line: i + 1, weak }); }
      if (code.length <= LINE_WINDOW) break;
    }
  }
  const findings: AiFinding[] = [];
  const first = (k: SurfaceKind) => entries.find((e) => e.kind === k);
  const rules: [SurfaceKind, AiRule][] = [["agent_tool", "XW-AI-TOOL-SINK"], ["retrieval", "XW-AI-RETRIEVAL-SINK"], ["model_call", "XW-AI-OUTPUT-SINK"]];
  for (const [kind, rule] of rules) {
    const e = first(kind);
    if (!e) continue;
    const seen = new Set<string>();
    for (const s of sinks) {
      if (seen.has(s.label)) continue; // one finding per rule and kind of sink per file
      seen.add(s.label);
      const base: Sev = s.weak ? "low" : "medium";
      findings.push({ rule, file, line: e.line, sink: s.label, sinkLine: s.line, guarded, severity: guarded ? SEV_DOWN[base] : base });
    }
  }
  return { entries, findings, noCall: imports && entries.length === 0 };
}

/** List and read the repo's code files and build the report. Never throws: a failure is a "Not understood" entry. */
export async function scanAiSurface(repo: ResolvedRepo): Promise<AiSurfaceReport> {
  const r: AiSurfaceReport = { filesRead: 0, entries: [], findings: [], notUnderstood: [] };
  try {
    const out = await git(repo.top, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
    const rootRel = rootRelOf(repo);
    const paths = out.split("\0").filter((p) => p !== "" && p.length <= MAX_PATH_LEN && !/[\u0000-\u001f\u007f]/.test(p) && p.startsWith(rootRel) && CODE.test(p) && !DENY.test(p)).sort();
    const top = await realpath(repo.top);
    let total = 0;
    for (const p of paths) {
      const rel = p.slice(rootRel.length);
      if (r.filesRead >= MAX_AI_FILES) { r.notUnderstood.push({ file: rel, reason: "file_cap" }); break; }
      const abs = join(repo.top, p);
      const st = await lstat(abs).catch(() => null);
      if (!st) continue; // listed but deleted
      if (st.isSymbolicLink()) { r.notUnderstood.push({ file: rel, reason: "symlink" }); continue; }
      if (!st.isFile()) continue;
      if (st.size > MAX_AI_FILE_BYTES) { r.notUnderstood.push({ file: rel, reason: "file_too_large" }); continue; }
      if (total + st.size > MAX_AI_TOTAL_BYTES) { r.notUnderstood.push({ file: rel, reason: "total_cap" }); break; }
      let text: string;
      try {
        const real = await realpath(abs);
        if (!within(top, real)) { r.notUnderstood.push({ file: rel, reason: "symlink" }); continue; }
        const fh = await open(real, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
        try { text = (await fh.readFile({ encoding: "utf8" })).slice(0, MAX_AI_FILE_BYTES); } finally { await fh.close(); }
      } catch { r.notUnderstood.push({ file: rel, reason: "unreadable" }); continue; }
      total += st.size;
      r.filesRead++;
      const s = scanAiText(rel, text);
      if (s.noCall) r.notUnderstood.push({ file: rel, reason: "ai_import_no_call" });
      if (r.entries.length + s.entries.length > MAX_AI_ENTRIES) { r.notUnderstood.push({ file: rel, reason: "entry_cap" }); break; }
      r.entries.push(...s.entries);
      r.findings.push(...s.findings);
    }
  } catch {
    r.notUnderstood.push({ file: ".", reason: "reader_failed" });
  }
  return r;
}

/** THE AI items the terminal shows and every export carries (one function, so they cannot drift apart). */
export function aiSurfaceFindings(r: AiSurfaceReport | null | undefined): LocalFinding[] {
  if (!r) return [];
  const out: LocalFinding[] = r.findings.map((f) => {
    const rule = AI_RULES[f.rule];
    return { origin: "local", ruleId: rule.cwe, title: `${rule.title} (${f.rule}, ${f.sink} at line ${f.sinkLine}${f.guarded ? ", a guard was seen in the file" : ""})`, fix: rule.fix, severity: f.severity, file: f.file, line: f.line, resource: `${f.rule}:${f.sink}` };
  });
  for (const e of r.entries) {
    out.push({ origin: "local", ruleId: `XW-AI-SURFACE-${e.kind === "model_call" ? "MODEL" : e.kind === "agent_tool" ? "TOOL" : "RETRIEVAL"}`, title: `AI attack surface: ${AI_KIND_LABEL[e.kind]} (${e.family}).`, fix: ["Keep this on your threat model: check what can reach it and what it can reach."], severity: "info", file: e.file, line: e.line, resource: `${e.kind}:${e.family}` }); // no line in the id basis: twins are numbered in line order
  }
  return out;
}
