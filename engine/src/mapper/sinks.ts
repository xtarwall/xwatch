/**
 * Local code checks for injection-class weak spots in ONE handler body: command injection (CWE-78), server-side request
 * forgery (CWE-918), path traversal (CWE-22) and SQL built by joining text (CWE-89) on the language packs.
 *
 * Public, well-known sink patterns only. The taint model is deliberately small and honest: "same handler, simple flow"
 * (a request field, or a handler parameter the framework fills from the request, assigned to a variable, then passed
 * to the sink). Anything else says nothing, so these checks miss flows across functions; the report calls every hit
 * "looks like" and Suspected. Patterns run over comment-free code (`code`) and the same text with string bodies blanked
 * (`masked`, same offsets), so a word inside a string is never read as a variable. Nothing read here leaves the machine.
 */
import { prepare } from "./source.ts";
import { prepareRb } from "./lang/ruby/source.ts";
import { preparePy } from "./lang/python/source.ts";
import { prepareJvm } from "./lang/jvm/source.ts";
import { prepareCs } from "./lang/dotnet/source.ts";

export type SinkKind = "cmd_injection" | "ssrf" | "path_traversal" | "sql_concat";
/** weak = a guard-like check was found in the handler (at offset `guardAt` of the handler text): it may or may not cover
 *  this call, so the hit is reported at lower confidence ("Possible"), never dropped (a security checker fails closed). */
export interface SinkHit { kind: SinkKind; weak?: true; guardAt?: number }
/** skipped = the handler was NOT read by these checks (too large, or its text could not be lined up); the report lists
 *  the route under "Not assessed" with why, so a skip is never silent. */
export interface SinkResult { hits: SinkHit[]; skipped?: "too_large" | "unreadable" | "calls_unread" | "over_budget" }
/** handler bodies over this size are not read (generated or hostile code): the checks stay linear. */
export const MAX_HANDLER_BYTES = 256 * 1024;
export type SinkLang = "js" | "python" | "go" | "php" | "ruby" | "jvm" | "dotnet" | "rust";

interface Rules {
  /** an expression that reads the request. */
  source: RegExp;
  /** handler parameters are request input (FastAPI / Spring / ASP.NET / axum extractors). */
  paramsAreInput: boolean;
  cmd: (call: Call) => boolean;
  cmdCalls: RegExp;
  ssrfCalls: RegExp;
  pathCalls: RegExp;
  sqlCalls: RegExp;
}

interface Call { name: string; at: number; args: { code: string; masked: string }[]; all: { code: string; masked: string } }

const SHELL_LIT = /^\s*["'`](?:\/bin\/|\/usr\/bin\/)?(?:sh|bash|zsh|dash|cmd|cmd\.exe|powershell|pwsh)["'`]\s*$/;
const SHELL_FLAG = /^\s*["'`](?:-c|\/c|\/C|-Command)["'`]\s*$/;
const SQL_TEXT = /\b(select\b[\s\S]{0,400}?\bfrom|insert\s+into|update\s+[\w"`.\[\]]+\s+set|delete\s+from|where\s+[\w"`.]+\s*(=|like|in)\b)/i;
/** a collection name that reads as an allow-list (ALLOWED_HOSTS, allowedHosts, safe_hosts, TRUSTED, whitelist...).
 *  Bounded on both sides (no backtracking blow-up on one long token), and a deny-list name (DISALLOWED_HOSTS,
 *  unsafeHosts, NOT_ALLOWED, blockedSafe...) never counts: a deny list is the classic SSRF bypass. */
const ALLOW_WORD = "(?:allow|Allow|ALLOW|whitelist|Whitelist|WHITELIST|safe|Safe|SAFE|trusted|Trusted|TRUSTED|permitted|Permitted|PERMITTED)";
const ALLOWY = `(?![\\w$.:]{0,64}?(?:[dD]is|DIS|[nN]ot|NOT|[uU]n|UN|[bB]lock|BLOCK|[dD]eny|DENY|[bB]lack|BLACK|[bB]an|BAN|[fF]orbid|FORBID)_?${ALLOW_WORD})[\\w$.:]{0,64}?${ALLOW_WORD}[\\w$]{0,64}(?![\\w$])`;
/** SSRF guard words anywhere in the handler: only lowers the confidence of a hit, never suppresses it. */
const SSRF_HINT = new RegExp(`(?<![\\w$.:])${ALLOWY}`);
/** a call that keeps only the file name: its argument can no longer climb out of the folder. */
const PATH_CLEAN = /\b(?:basename|secure_filename|filepath\.Base|GetFileName|getFileName|file_name)\s*\(/g;
/** path guard words anywhere in the handler: only lowers the confidence of a hit, never suppresses it. */
const PATH_HINT = /\b(basename|secure_filename|file_name|filepath\.Base|filepath\.Clean|GetFileName|getFileName|GetFullPath|normalize|realpath|canonicalize|getCanonicalPath|is_relative_to|relative_to|startsWith|HasPrefix|startswith|StartsWith|starts_with|start_with\?|str_starts_with)\b/;

const firstArgShell = (c: Call) => c.args.length > 0;

const RULES: Record<SinkLang, Rules> = {
  js: {
    source: /\b(req|request|ctx\.request)\.(query|body|params|headers|cookies)\b|\bc\.req\.(query|param|json|header|parseBody|formData)\s*\(|\bsearchParams\.get\s*\(|\b(req|request)\.(json|formData|text)\s*\(|\bctx\.(query|params)\b/,
    paramsAreInput: false,
    cmdCalls: /(?<![\w$.])(exec|execSync|execAsync|execPromise|execP|execPromisified)\s*\(|\brequire\s*\([^()]{0,120}\)\s*\.\s*(?:exec|execSync)\s*\(|\b(child_process|cp|childProcess|proc)\.(exec|execSync)\s*\(|(?<![\w$.])(spawn|spawnSync|execFile|execFileSync)\s*\(|\b(child_process|cp|childProcess)\.(spawn|spawnSync|execFile|execFileSync)\s*\(/g,
    cmd: (c) => (JS_EXEC.test(c.name) && !/execFile/.test(c.name) ? true : /\bshell\s*:\s*true\b/.test(c.all.masked)),
    ssrfCalls: /(?<![\w$.])fetch\s*\(|\baxios(?:\.(?:get|post|put|delete|patch|head|request))?\s*\(|(?<![\w$.])got(?:\.(?:get|post|put|stream))?\s*\(|\bhttps?\.(?:get|request)\s*\(|\bneedle\s*\(|\bsuperagent\.(?:get|post)\s*\(|\bundici\.request\s*\(|\bky(?:\.(?:get|post))?\s*\(/g,
    pathCalls: /\b(?:fs\.|fsp\.|fs\.promises\.)?(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync)\s*\(|\bres\.(?:sendFile|download)\s*\(/g,
    sqlCalls: /$^/g, // JavaScript SQL text joining has its own, older check (facts.ts buildsSqlFromInput)
  },
  python: {
    source: /\brequest\.(args|form|values|json|data|files|GET|POST|query_params|path_params|headers|cookies|get_json|match_info|body)\b/,
    paramsAreInput: true,
    cmdCalls: /\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(|\bcommands\.getoutput\s*\(/g,
    cmd: (c) => (/^(os\.|commands\.|subprocess\.get)/.test(c.name) ? true : /\bshell\s*=\s*True\b/.test(c.all.masked)),
    ssrfCalls: /(?<![\w.])(?:requests|httpx|session|client|http_client|http|aiohttp_session)\.(?:get|post|put|delete|patch|head|request|stream)\s*\(|\burllib\.request\.urlopen\s*\(|(?<![\w.])urlopen\s*\(/g,
    pathCalls: /(?<![\w.])open\s*\(|(?<![\w.])(?:send_file|FileResponse)\s*\(|\bos\.(?:remove|unlink)\s*\(|\bshutil\.(?:copy|copyfile|rmtree|move)\s*\(/g,
    sqlCalls: /\.(?:execute|executemany|raw|exec_driver_sql)\s*\(|(?<![\w.])text\s*\(/g,
  },
  go: {
    source: /\b\w+\.URL\.Query\(\)|\b\w+\.(FormValue|PostFormValue|PathValue)\s*\(|\b\w+\.(Form|PostForm|URL\.Path|URL\.RawQuery)\b|\b\w+\.Header\.Get\s*\(|\b(c|ctx)\.(Query|DefaultQuery|Param|Params|PostForm|DefaultPostForm|GetHeader|FormValue|QueryParam|Params\.Get)\s*\(|\bchi\.URLParam\s*\(|\bmux\.Vars\s*\(/,
    paramsAreInput: false,
    cmdCalls: /\bexec\.Command(?:Context)?\s*\(/g,
    cmd: (c) => {
      const a = c.name.endsWith("Context") ? c.args.slice(1) : c.args;
      return a.length >= 3 && SHELL_LIT.test(a[0].code) && SHELL_FLAG.test(a[1].code);
    },
    ssrfCalls: /\bhttp\.(?:Get|Post|Head|PostForm)\s*\(|\bhttp\.NewRequest(?:WithContext)?\s*\(|(?<![\w.])(?:client|httpClient|hc)\.(?:Get|Post|Head)\s*\(/g,
    pathCalls: /\bos\.(?:Open|ReadFile|WriteFile|Create|Remove|RemoveAll|OpenFile)\s*\(|\bioutil\.ReadFile\s*\(|\bhttp\.ServeFile\s*\(|\bc\.(?:File|FileAttachment)\s*\(/g,
    sqlCalls: /\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Raw|Select|Get)\s*\(/g,
  },
  php: {
    source: /\$_(GET|POST|REQUEST|COOKIE)\b|\$request->(input|get|query|post|all|route|string|integer)\s*\(|\brequest\(\)\s*->\s*(input|get|query)\s*\(|\$request->\w+\b/,
    paramsAreInput: false,
    cmdCalls: /(?<![\w>$:])(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\(/g,
    cmd: firstArgShell,
    ssrfCalls: /(?<![\w>$])curl_init\s*\(|\bHttp::(?:get|post|put|delete)\s*\(|\$(?:client|http|guzzle|httpClient)->(?:get|post|request)\s*\(|\$this->(?:client|http|guzzle|httpClient)->(?:get|post|request)\s*\(/g,
    pathCalls: /(?<![\w>$:])(?:file_get_contents|fopen|readfile|file|unlink|file_put_contents)\s*\(|\bresponse\(\)\s*->\s*(?:download|file)\s*\(/g,
    sqlCalls: /(?:->|::)(?:query|exec|prepare|raw|select|statement|unprepared|whereRaw|selectRaw)\s*\(|(?<![\w>$])mysqli_query\s*\(/g,
  },
  ruby: {
    source: /\bparams\b|\brequest\.(params|body|headers|query_string)\b/,
    paramsAreInput: false,
    cmdCalls: /(?<![\w.])(?:system|exec|spawn)\s*\(|\bOpen3\.(?:capture2|capture2e|capture3|popen3|popen2)\s*\(|\bIO\.popen\s*\(|(?<![\w.])%x\(/g,
    cmd: (c) => (c.args.length === 1 && !wholeArray(c.args[0].masked)) || c.name === "%x", // one whole array literal = argv, no shell
    ssrfCalls: /\bNet::HTTP\.(?:get|get_response|post_form)\s*\(|\bURI\.open\s*\(|\bHTTParty\.(?:get|post)\s*\(|\bFaraday\.(?:get|post)\s*\(|\bRestClient\.(?:get|post)\s*\(/g,
    pathCalls: /\bFile\.(?:read|open|write|delete|binread)\s*\(|(?<![\w.])send_file\s*\(|\bIO\.read\s*\(/g,
    sqlCalls: /\.(?:where|find_by_sql|execute|exec_query|select_all|order|joins|group|having)\s*\(/g,
  },
  jvm: {
    source: /\brequest\.getParameter\s*\(|\brequest\.getHeader\s*\(|\bcall\.(parameters|receive\w*|request\.queryParameters)\b/,
    paramsAreInput: true,
    cmdCalls: /\bRuntime\.getRuntime\(\)\.exec\s*\(|(?:\bnew\s+|(?<![\w.$]))ProcessBuilder\s*\(/g,
    // exec(String) is split and run; exec(<one whole array>) is argv (the program check reads element 0)
    cmd: (c) => (/ProcessBuilder/.test(c.name) ? c.args.length >= 3 && SHELL_LIT.test(c.args[0].code) && SHELL_FLAG.test(c.args[1].code) : c.args.length === 1 && !wholeArray(c.args[0].masked)),
    ssrfCalls: /(?:\bnew\s+|(?<![\w.$]))URL\s*\(|\bURI\.create\s*\(|\bnew\s+URI\s*\(|\bnew\s+Http(?:Get|Post|Put|Delete|Head|Patch)\s*\(|\bHttpRequest\.newBuilder\s*\(|\bJsoup\.connect\s*\(|\brestTemplate\.(?:getForObject|getForEntity|exchange|postForObject|postForEntity)\s*\(|\.uri\s*\(|(?<![\w.$])(?:client|httpClient)\.(?:get|post|put|delete|request)\s*\(/g,
    pathCalls: /(?:\bnew\s+|(?<![\w.$]))File(?:InputStream|OutputStream|Reader)?\s*\(|\bFiles\.(?:readAllBytes|readString|readAllLines|newInputStream|write|delete|copy)\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(/g,
    sqlCalls: /\.(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery|queryForObject|queryForList|queryForMap|query|update|prepareStatement|prepareCall|addBatch)\s*\(/g,
  },
  dotnet: {
    source: /\bRequest\.(Query|Form|Headers|RouteValues|Cookies)\b|\bcontext\.Request\.(Query|Form|Headers)\b/,
    paramsAreInput: true,
    cmdCalls: /\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\s*\(/g,
    cmd: (c) => c.args.length >= 2 && /^\s*"(?:cmd(?:\.exe)?|\/bin\/(?:ba)?sh|(?:ba)?sh|powershell(?:\.exe)?|pwsh)"\s*$/.test(c.args[0].code),
    ssrfCalls: /(?<![\w.])(?:\w*[cC]lient|http)\.(?:GetAsync|PostAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|GetFromJsonAsync|SendAsync)\s*\(|\bnew\s+HttpRequestMessage\s*\(|\bWebRequest\.Create\s*\(/g,
    pathCalls: /\b(?:System\.IO\.)?File\.(?:ReadAllText|ReadAllBytes|ReadAllLines|OpenRead|OpenWrite|WriteAllText|WriteAllBytes|Delete|Open)\s*\(|(?<![\w.])PhysicalFile\s*\(|\bnew\s+FileStream\s*\(/g,
    sqlCalls: /\.(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|ExecuteReader|ExecuteNonQuery|ExecuteScalar|Query|QueryAsync|Execute|ExecuteAsync)\s*(?:<[^>]{0,80}>)?\s*\(|\bnew\s+(?:Sql|Npgsql|MySql|Sqlite)Command\s*\(/g,
  },
  rust: {
    source: /\breq\.(match_info|query_string|uri)\s*\(/,
    paramsAreInput: true,
    cmdCalls: /\bCommand::new\s*\(/g,
    cmd: (c) => c.args.length >= 1 && SHELL_LIT.test(c.args[0].code),
    ssrfCalls: /\breqwest::(?:get|blocking::get)\s*\(|(?<![\w.])(?:client|http_client)\.(?:get|post|put|delete)\s*\(/g,
    pathCalls: /\b(?:std::)?(?:tokio::)?fs::(?:read|read_to_string|write|remove_file|File::open|File::create)\s*\(|\bFile::(?:open|create)\s*\(|\bNamedFile::open(?:_async)?\s*\(/g,
    sqlCalls: /\bsqlx::(?:query|query_as|query_scalar)\s*(?:::<[^>]{0,80}>)?\s*\(|\.(?:execute|query|query_one|query_opt|batch_execute)\s*\(/g,
  },
};

/** For every bracket in the handler, where its partner closes (-1 when it never does): one pass with a stack, so the
 *  argument lists of any number of calls, nested or unclosed (`exec(exec(exec(`), are read in linear time overall. */
function bracketTable(masked: string): Int32Array {
  const close = new Int32Array(masked.length).fill(-1);
  const stack: number[] = [];
  for (let i = 0; i < masked.length; i++) {
    const c = masked[i];
    if (c === "(" || c === "[" || c === "{") stack.push(i);
    else if ((c === ")" || c === "]" || c === "}") && stack.length) close[stack.pop()!] = i;
  }
  return close;
}

/** The argument list of the call whose `(` is at `open`: split at top-level commas (masked text keeps offsets). With
 *  the handler's bracket table, nested brackets are jumped over, so each character is looked at once per handler. */
function callArgs(code: string, masked: string, open: number, table?: Int32Array): Call["args"] | null {
  if (table) {
    const end = table[open];
    if (end < 0) return null;
    const args: Call["args"] = [];
    let start = open + 1;
    for (let i = open + 1; i < end; i++) {
      const c = masked[i];
      if (c === "(" || c === "[" || c === "{") { const j = table[i]; if (j < 0 || j > end) return null; i = j; }
      else if (c === ",") { args.push({ code: code.slice(start, i), masked: masked.slice(start, i) }); start = i + 1; }
    }
    if (masked.slice(start, end).trim()) args.push({ code: code.slice(start, end), masked: masked.slice(start, end) });
    return args;
  }
  const args: Call["args"] = [];
  let depth = 0, start = open + 1;
  for (let i = open; i < masked.length && i < open + 4000; i++) {
    const c = masked[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") {
      depth--;
      if (depth === 0) { if (masked.slice(start, i).trim()) args.push({ code: code.slice(start, i), masked: masked.slice(start, i) }); return args; }
    } else if (c === "," && depth === 1) { args.push({ code: code.slice(start, i), masked: masked.slice(start, i) }); start = i + 1; }
  }
  return null;
}

const IDENT = /^[A-Za-z_$][\w$]*$/;
const NOT_INPUT = new Set(["self", "cls", "request", "req", "res", "response", "db", "session", "w", "r", "c", "ctx", "context", "next", "app", "this", "background_tasks", "state", "conn", "pool", "client", "_"]);

/** Handler parameters a framework fills from the request: FastAPI / Flask path params, Spring @RequestParam etc. */
function inputParams(code: string, masked: string, lang: SinkLang): string[] {
  // the signature's "(", after any leading annotations (@GetMapping("/x")) or attributes ([HttpGet("x")])
  const lead = /^(?:\s*(?:@[\w.]+(?:\s*\([^()]{0,2000}\))?|\[[^\]]{0,2000}\]))*/.exec(masked)![0].length;
  const open = masked.indexOf("(", lead);
  if (open < 0 || open > lead + 2000) return [];
  const args = callArgs(code, masked, open) ?? [];
  const out: string[] = [];
  for (const a of args) {
    const m = a.masked.trim();
    if (/\b(Depends|Security|Inject|Autowired|FromServices)\b|:\s*(Session|AsyncSession|Request|HttpRequest|WebSocket|BackgroundTasks|Response)\b/.test(m)) continue;
    let name: string | undefined;
    if (lang === "python") name = /^\*{0,2}([A-Za-z_]\w*)/.exec(m)?.[1];
    else if (lang === "rust") name = /^(?:mut\s+)?(?:Query|Path|Json|Form)\s*\(\s*(?:mut\s+)?([A-Za-z_]\w*)\s*\)/.exec(m)?.[1] ?? (/^(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*(?:web::)?(?:Query|Path|Json|Form)\b/.exec(m)?.[1]);
    else if (lang === "jvm") name = /@(?:RequestParam|PathVariable|RequestBody|RequestHeader|QueryParam|PathParam|FormParam)\b[\s\S]*?\b([A-Za-z_]\w*)\s*(?::[^,]*)?$/.exec(m)?.[1] ?? (/^(?:final\s+)?String\s+([A-Za-z_]\w*)$/.exec(m)?.[1]);
    else if (lang === "dotnet") name = /^(?:\[From(?:Query|Body|Route|Form|Header)[^\]]*\]\s*)?(?:string|int|long|Guid|[A-Z]\w*Dto|[A-Z]\w*Request)\??\s+([A-Za-z_]\w*)\s*(?:=.*)?$/.exec(m)?.[1];
    if (name && !NOT_INPUT.has(name)) out.push(name);
  }
  return out;
}

const ASSIGN: Record<SinkLang, RegExp> = {
  js: /\b(?:const|let|var)\s+(\{[^}]{0,400}\}|\[[^\]]{0,200}\]|[A-Za-z_$][\w$]*)\s*=(?![=>])\s*([^;\n]+)|(?:^|[;{}])[ \t]*([A-Za-z_$][\w$]*)[ \t]*=(?![=>])[ \t]*([^;\n]+)/gm,
  python: /^[ \t]*([A-Za-z_]\w*(?:[ \t]*,[ \t]*[A-Za-z_]\w*){0,8})[ \t]*(?::[^=\n]{1,80})?=(?!=)[ \t]*([^\n]+)/gm,
  // anchored at a statement start (line, `;`, `{`, `(`, or after if / for / switch) with at most 9 names: linear
  go: /(?:^|[;{(]|\b(?:if|for|switch)\b)[ \t]*([A-Za-z_]\w*(?:[ \t]*,[ \t]*[A-Za-z_]\w*){0,8})[ \t]*:?=(?!=)[ \t]*([^\n;]+)/gm,
  php: /(\$[A-Za-z_]\w*)\s*=(?![=>])\s*([^;\n]+)/g,
  ruby: /^[ \t]*([a-z_]\w*)[ \t]*=(?![=~>])[ \t]*([^\n]+)/gm,
  jvm: /\b(?:final\s+)?(?:String|var|val|Object|URL|URI|File|Path|[A-Z]\w*)(?:<[^;=(){}\n]{0,80}>)?(?:\[\s*\])*\s+([A-Za-z_]\w*)\s*=(?!=)\s*([^;\n]+)|\b(?:val|var)\s+([A-Za-z_]\w*)\s*(?::[^=\n]{1,60})?=(?!=)\s*([^;\n]+)/g,
  dotnet: /\b(?:var|string|String|Uri|object)(?:\[\s*\])?\s+([A-Za-z_]\w*)\s*=(?!=)\s*([^;\n]+)/g,
  rust: /\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=\n]{1,60})?=(?!=)\s*([^;\n]+)/g,
};

const esc = (s: string) => s.replace(/[$]/g, "\\$");
const TOKEN = /(?<![\w$.])[A-Za-z_$][\w$]*/g;
const INTERP = /(?:\$\{|#\{|\{)\s*([A-Za-z_$][\w$]*)/g;
const PHP_VAR = /\$[A-Za-z_]\w*/g;
const KT_TEMPLATE = /\$([A-Za-z_]\w*)/g;

/** The tainted names an expression uses: one pass over its identifiers (masked: outside strings) and its
 *  interpolations (code: a template, f-string, "#{}", PHP "$x" or C# $"{x}"); Set lookups, so it stays linear. */
function usedTaint(code: string, masked: string, taint: ReadonlySet<string>, lang: SinkLang): string[] {
  const out: string[] = [];
  if (taint.size === 0) return out;
  for (const m of masked.matchAll(TOKEN)) if (taint.has(m[0])) out.push(m[0]);
  for (const m of code.matchAll(INTERP)) if (taint.has(m[1])) out.push(m[1]);
  if (lang === "php") for (const m of code.matchAll(PHP_VAR)) if (taint.has(m[0])) out.push(m[0]);
  // Kotlin string templates without braces ("ping -c 1 $host")
  if (lang === "jvm") for (const m of code.matchAll(KT_TEMPLATE)) if (taint.has(m[1])) out.push(m[1]);
  return out;
}

/** Does this expression carry request input? (a request read, or a tainted name). */
function carries(code: string, masked: string, taint: ReadonlySet<string>, R: Rules, lang: SinkLang): boolean {
  return R.source.test(masked) || usedTaint(code, masked, taint, lang).length > 0;
}

/** One assignment `lhs = rhs` of the handler, read once (offsets into the handler text). */
interface Assign { index: number; lhs: string; rhsAt: number; rhsCode: string; rhsMasked: string }

/** A list / array container literal at the start of a right-hand side (argv held in a variable). A bare `{` is an
 *  array initializer only on the JVM and .NET packs. */
const CONTAINER = /^(?:%w[\[(]|\[|\{|(?:List\.of|Arrays\.asList|listOf|arrayOf|mutableListOf|new\s+ProcessStartInfo|new\s+String\s*\[\s*\]\s*)\s*[({])/;
function containerAt(rhs: string, lang: SinkLang): RegExpExecArray | null {
  const m = CONTAINER.exec(rhs);
  return m && m[0] === "{" && lang !== "jvm" && lang !== "dotnet" ? null : m;
}

function assignsOf(code: string, masked: string, lang: SinkLang, table: Int32Array): Assign[] {
  const out: Assign[] = [];
  for (const m of masked.matchAll(ASSIGN[lang])) {
    let rhsMasked = m[2] ?? m[4] ?? "";
    const rhsAt = m.index! + m[0].length - rhsMasked.length;
    // a list literal spread over several lines (`cmd = [\n  "sh",\n  h,\n]`): the right-hand side runs to its close
    const lead = rhsMasked.length - rhsMasked.trimStart().length;
    const c = containerAt(rhsMasked.slice(lead), lang);
    if (c) {
      const open = rhsAt + lead + c[0].length - 1, close = table[open];
      if (close >= rhsAt + rhsMasked.length && close - rhsAt < 4000) {
        let end = close + 1;
        while (end < masked.length && masked[end] !== "\n" && masked[end] !== ";" && end - rhsAt < 4000) end++;
        rhsMasked = masked.slice(rhsAt, end);
      }
    }
    out.push({ index: m.index!, lhs: (m[1] ?? m[3] ?? "").trim(), rhsAt, rhsCode: code.slice(rhsAt, rhsAt + rhsMasked.length), rhsMasked });
  }
  return out;
}

function taintedNames(code: string, masked: string, assigns: Assign[], R: Rules, lang: SinkLang, seed?: readonly string[]): Set<string> {
  // a helper body (XW8) starts from the parameters its caller fed request input to, never from its own signature
  const taint = new Set<string>(seed ?? (R.paramsAreInput ? inputParams(code, masked, lang) : []));
  for (let pass = 0; pass < 3; pass++) {
    const before = taint.size;
    for (const a of assigns) {
      if (!a.lhs || !carries(a.rhsCode, a.rhsMasked, taint, R, lang)) continue;
      const names = a.lhs.startsWith("{") || a.lhs.startsWith("[")
        ? a.lhs.slice(1, -1).split(",").map((p) => p.split("=")[0].split(":").pop()!.replace(/\.\.\./, "").trim())
        : a.lhs.split(",").map((p) => p.trim());
      // NOT_INPUT names only handler PARAMETERS (req, ctx, session...): a variable assigned from input is input, whatever
      // its name (`const { state } = req.query`)
      for (const n of names) if (((IDENT.test(n) || (lang === "php" && /^\$\w+$/.test(n))) && n !== "err")) taint.add(n);
    }
    if (taint.size === before) break;
  }
  return taint;
}

function* calls(code: string, masked: string, re: RegExp, table: Int32Array): Generator<Call> {
  re.lastIndex = 0;
  for (const m of masked.matchAll(re)) {
    const open = m.index! + m[0].length - 1;
    if (masked[open] !== "(") continue;
    const args = callArgs(code, masked, open, table);
    if (!args) continue;
    yield { name: m[0].replace(/\s*\($/, "").trim(), at: m.index!, args, all: { code: args.map((a) => a.code).join(","), masked: args.map((a) => a.masked).join(",") } };
  }
}

/** SQL text joined with request input: a literal holding SQL next to a +, %, .format, Sprintf, String.format, or an
 *  interpolation of a tainted name. Parameter placeholders ($1, ?, :name, %s with a separate tuple) are never a hit. */
function joinsSql(a: { code: string; masked: string }, taint: Set<string>, R: Rules, lang: SinkLang): boolean {
  if (!SQL_TEXT.test(a.code)) return false;
  const joined = /\+|\.format\s*\(|\bSprintf\s*\(|\bString\.format\s*\(|\bformat!\s*\(|\.concat\s*\(|(?<![%\w])%\s*[(\w]/.test(a.masked)
    || /\bf["']|\$"|#\{|\$\{/.test(a.code) || (lang === "php" && (/"[^"]*\$\w+/.test(a.code) || PHP_DOT.test(a.masked)))
    || (lang === "jvm" && /"[^"\n]*\$[A-Za-z_]/.test(a.code)); // PHP 'text' . $x; Kotlin "text $x"
  return joined && carries(a.code, a.masked, taint, R, lang);
}

/** Blank (same length) the arguments of every file-name-only call (basename, secure_filename, filepath.Base...). */
function stripClean(a: { code: string; masked: string }): { code: string; masked: string } {
  let code = a.code, masked = a.masked;
  for (const m of a.masked.matchAll(PATH_CLEAN)) {
    const open = m.index! + m[0].length - 1;
    let depth = 0, end = -1;
    for (let i = open; i < masked.length; i++) {
      if (masked[i] === "(") depth++;
      else if (masked[i] === ")" && --depth === 0) { end = i; break; }
    }
    if (end < 0) continue;
    const blank = " ".repeat(end - open + 1);
    code = code.slice(0, open) + blank + code.slice(end + 1);
    masked = masked.slice(0, open) + blank + masked.slice(end + 1);
  }
  return { code, masked };
}

/** first index in the sorted list whose value is >= x */
function lowerBound(l: number[], x: number): number {
  let lo = 0, hi = l.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (l[mid] < x) lo = mid + 1; else hi = mid; }
  return lo;
}

/** End (exclusive) of the bracket opened at `open`, or -1 past `limit` chars: bounded, so per-site work stays small. */
function closeAt(masked: string, open: number, limit = 4000): number {
  let depth = 0;
  for (let i = open; i < masked.length && i < open + limit; i++) {
    const c = masked[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if ((c === ")" || c === "]" || c === "}") && --depth === 0) return i + 1;
  }
  return -1;
}

/** Everything a handler's sink checks need, worked out ONCE per handler: the bracket table, the assignment table, names
 *  whose last assignment kept only a file name, and where the first guard-like check sits. Each call is then answered
 *  from these tables, so a handler with many sink calls stays linear.
 *
 *  Design (24 Dec 14:01): a guard or sanitiser this file recognises NEVER clears a finding. It only lowers it to weak
 *  ("Possible: a check was seen at <file:line>; confirm it covers this call"). Every attempt to tell a real guard from
 *  a look-alike opened a new way to stay silent; a free detector fails closed. Only structurally certain safe forms say
 *  nothing: an argv array with a literal program and no shell, parameterised SQL, a URL or path with no request input. */
class HandlerCtx {
  readonly assigns: Assign[];
  readonly taint: Set<string>;
  readonly table: Int32Array;
  /** offset of the first path / SSRF guard-like check in the handler, or -1. */
  readonly pathHintAt: number;
  readonly ssrfHintAt: number;
  private byName = new Map<string, Assign[]>();
  private cleanAssign = new WeakSet<Assign>();
  private firstClean = -1;

  readonly code: string;
  readonly masked: string;
  readonly R: Rules;
  readonly lang: SinkLang;
  constructor(code: string, masked: string, R: Rules, lang: SinkLang, seed?: readonly string[]) {
    this.code = code; this.masked = masked; this.R = R; this.lang = lang;
    this.table = bracketTable(masked);
    this.assigns = assignsOf(code, masked, lang, this.table);
    this.taint = taintedNames(code, masked, this.assigns, R, lang, seed);
    this.pathHintAt = PATH_HINT.exec(masked)?.index ?? -1;
    this.ssrfHintAt = SSRF_HINT.exec(masked)?.index ?? -1;
  }

  carries(a: { code: string; masked: string }): boolean { return carries(a.code, a.masked, this.taint, this.R, this.lang); }

  /** built on first use: per-name assignment lists and the file-name-only assignments. */
  private pathReady = false;
  private readyPath() {
    if (this.pathReady) return;
    this.pathReady = true;
    for (const a of this.assigns) {
      for (const n of a.lhs.split(",").map((x) => x.trim())) {
        if (!IDENT.test(n) && !/^\$\w+$/.test(n)) continue;
        let l = this.byName.get(n); if (!l) this.byName.set(n, (l = []));
        l.push(a);
      }
      const rest = stripClean({ code: a.rhsMasked, masked: a.rhsMasked });
      if (rest.masked !== a.rhsMasked && !carries(rest.masked, rest.masked, this.taint, this.R, this.lang)) {
        this.cleanAssign.add(a);
        if (this.firstClean < 0) this.firstClean = a.index;
      }
    }
  }

  /** positions of bare-name arguments of command calls (`subprocess.run(cmd)`): a use there is not a write. */
  readonly sinkArgs = new Set<number>();
  private occ: Map<string, number[]> | null = null;
  private occurrences(v: string): number[] {
    if (!this.occ) {
      this.occ = new Map();
      for (const m of this.masked.matchAll(TOKEN)) { let l = this.occ.get(m[0]); if (!l) this.occ.set(m[0], (l = [])); l.push(m.index!); }
    }
    return this.occ.get(v) ?? [];
  }
  private uses = new Map<string, { pos: number[]; n: number[]; c: number[]; wn: number[]; wc: number[] }>();
  /** the name's appearances that are not bare command-call arguments, with prefix sums: n = count, c = carries
   *  request input (to the end of its statement), wn / wc = the same for write-looking ones only. A ProcessStartInfo
   *  `.ArgumentList.Add(..)` is argv and never changes the program, so it is not counted. */
  private otherUses(v: string) {
    let u = this.uses.get(v);
    if (u) return u;
    const pos = this.occurrences(v).filter((p) => !this.sinkArgs.has(p)
      && !/^\s*\.\s*ArgumentList\s*\.\s*Add\s*\(/.test(this.masked.slice(p + v.length, p + v.length + 40)));
    u = { pos, n: [0], c: [0], wn: [0], wc: [0] };
    for (let k = 0; k < pos.length; k++) {
      const p = pos[k], e = this.stmtEnd(p);
      const carry = this.carries({ code: this.code.slice(p, e), masked: this.masked.slice(p, e) }) ? 1 : 0;
      const write = /^\s*(?:[.[]|[-+*/%|&^]?=(?!=)|<<)/.test(this.masked.slice(p + v.length, p + v.length + 4)) ? 1 : 0;
      u.n.push(k + 1); u.c.push(u.c[k] + carry); u.wn.push(u.wn[k] + write); u.wc.push(u.wc[k] + (write & carry));
    }
    this.uses.set(v, u);
    return u;
  }
  /** end of the statement holding offset p: the next `;` or line break outside brackets (bounded). */
  private stmtEnd(p: number): number {
    const lim = Math.min(this.masked.length, p + 4000);
    for (let i = p; i < lim; i++) {
      const ch = this.masked[i];
      if ((ch === "(" || ch === "[" || ch === "{") && this.table[i] > i) { i = this.table[i]; continue; }
      if (ch === ";" || ch === "\n") return i;
    }
    return lim;
  }
  /** nothing follows the literal closed at `i - 1` but whitespace, `;` or a new statement (no `[1:]`, `.pop()`, `+ [h]`,
   *  `\` line continuation, or a `.subList(..)` chained on the next line). */
  private wholeAfter(i: number): boolean {
    const t = this.masked;
    while (i < t.length && (t[i] === " " || t[i] === "\t")) i++;
    if (i >= t.length || t[i] === ";") return true;
    if (t[i] !== "\n" && t[i] !== "\r") return false;
    while (i < t.length && /\s/.test(t[i])) i++;
    return i >= t.length || !/[.+\-*/%[?|&<>,:=^\\]/.test(t[i]);
  }

  /** An argv call given a variable (`subprocess.run(cmd)`, `new ProcessBuilder(cmd)`, `execFile("sh", args)`,
   *  `Process.Start(psi)`). Design (XW6, 24 Dec): the list literal is read only when it is structurally CERTAIN:
   *  exactly one assignment, to the plain name (no tuple unpacking / destructuring), the literal is the ENTIRE
   *  right-hand side, and the name appears nowhere else before the sink (no index write, mutating call, reassignment
   *  or hand-off to another function) apart from bare arguments of command calls. Then `els` holds EVERY element and
   *  the caller runs the same shell checks as on a literal call. Not certain = the variable itself is tested:
   *  `tainted` when it, or any statement touching it, carries request input.
   *  undefined when the argument is not a bare name. `shaped` = its last assignment is a container literal. */
  argvOf(a: { code: string; masked: string }, at: number):
    { shaped: boolean; certain: boolean; tainted: boolean; touched: boolean; els?: Call["args"]; spread?: boolean } | undefined {
    const v = a.masked.trim();
    if (!IDENT.test(v) && !/^\$\w+$/.test(v)) return undefined;
    this.readyPath();
    const src = this.lastAssign(v, at);
    // every other appearance of the name: before the sink any use (a write, a mutating call, a hand-off), after it only a
    // write-looking one (a loop may come back round). Read once per name; each call then answers with prefix sums.
    const o = this.otherUses(v);
    const lo = lowerBound(o.pos, src ? src.index : 0), hi = lowerBound(o.pos, src ? src.rhsAt : 0), cut = lowerBound(o.pos, at);
    const inLhs = (n: number[]) => (src && cut > lo ? n[Math.min(hi, cut)] - n[lo] : 0); // the assignment's own name
    const extraCount = o.n[cut] - inLhs(o.n) + (o.wn[o.pos.length] - o.wn[cut]);
    const touched = o.c[cut] - inLhs(o.c) + (o.wc[o.pos.length] - o.wc[cut]) > 0;
    const tainted = this.carries(a) || touched;
    const lead = src ? src.rhsMasked.length - src.rhsMasked.trimStart().length : 0;
    const m = src ? containerAt(src.rhsMasked.slice(lead), this.lang) : null;
    if (!src || !m) return { shaped: false, certain: false, tainted, touched };
    const open = src.rhsAt + lead + m[0].length - 1, close = this.table[open];
    const plain = src.lhs === v && close > open && this.wholeAfter(close + 1);
    let els: Call["args"] | undefined, spread = false;
    if (plain && m[0].startsWith("%w")) els = [{ code: this.code.slice(src.rhsAt + lead, close + 1), masked: this.masked.slice(src.rhsAt + lead, close + 1) }];
    else if (plain && /ProcessStartInfo/.test(m[0])) { els = callArgs(this.code, this.masked, open, this.table) ?? undefined; spread = true; }
    else if (plain) {
      // the list as one array-literal argument, so shellForm / R.cmd / the program check read it like a literal call
      const inner = { code: this.code.slice(open + 1, close), masked: this.masked.slice(open + 1, close) };
      els = [{ code: `[${inner.code}]`, masked: `[${inner.masked}]` }];
    }
    return { shaped: true, certain: !!els && extraCount === 0, tainted, touched, els, spread };
  }

  private lastAssign(v: string, before: number): Assign | null {
    const l = this.byName.get(v);
    if (!l) return null;
    let lo = 0, hi = l.length - 1, best: Assign | null = null;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (l[mid].index < before) { best = l[mid]; lo = mid + 1; } else hi = mid - 1; }
    return best;
  }

  /** Path traversal for one call argument: null only when the argument carries no request input at all. A file-name
   *  call (basename...) or a base-folder check makes the hit weak, never silent. */
  pathHit(a: { code: string; masked: string }, at: number): SinkHit | null {
    if (!this.carries(a)) return null;
    this.readyPath();
    const stripped = stripClean(a);
    const direct = this.R.source.test(stripped.masked);
    const used = usedTaint(stripped.code, stripped.masked, this.taint, this.lang).filter((v) => { const s = this.lastAssign(v, at); return !(s && this.cleanAssign.has(s)); });
    const guardAt = this.pathHintAt >= 0 ? this.pathHintAt : this.firstClean;
    if (!direct && used.length === 0) return { kind: "path_traversal", weak: true, ...(guardAt >= 0 ? { guardAt } : {}) };
    return guardAt >= 0 ? { kind: "path_traversal", weak: true, guardAt } : { kind: "path_traversal" };
  }

  /** SSRF for one outbound call: null only when its URL carries no request input. An allow-list check anywhere in the
   *  handler makes the hit weak, never silent; a deny-list name never counts (see ALLOWY). */
  ssrfHit(urlArgs: Call["args"]): SinkHit | null {
    if (!urlArgs.some((a) => this.carries(a))) return null;
    return this.ssrfHintAt >= 0 ? { kind: "ssrf", weak: true, guardAt: this.ssrfHintAt } : { kind: "ssrf" };
  }
}

const JS_EXEC = /exec(?:Sync|Async|Promise|P|Promisified)?$/;
/** the text is one array literal and nothing after it (`["ping", x]`, not `["ping", x].join(" ")`). */
function wholeArray(m: string): boolean {
  const t = m.trim();
  if (/^%w[\[(]/.test(t)) return closeAt(t, 2, t.length + 1) === t.length; // `%w[ls -l]`, not `%w[...].push(h).join(" ")`
  if (!t.startsWith("[")) return false;
  const end = closeAt(t, 0, t.length + 1);
  return end === t.length;
}
/** elements of a whole array literal argument, or null. */
function elements(a: { code: string; masked: string }): Call["args"] | null {
  if (!wholeArray(a.masked) || /^\s*%w/.test(a.masked)) return null;
  const at = a.masked.indexOf("[");
  return callArgs(a.code, a.masked, at);
}
/** An explicit shell with -c, on any pack: returns the arguments the shell runs, or null. Forms: ("sh", "-c", x),
 *  (["sh", "-c", x]) and ("sh", ["-c", x]). */
function shellForm(c: Call): Call["args"] | null {
  const a = c.args;
  if (a.length >= 3 && SHELL_LIT.test(a[0].code) && SHELL_FLAG.test(a[1].code)) return a.slice(2);
  const e0 = a[0] ? elements(a[0]) : null;
  if (e0 && e0.length >= 3 && SHELL_LIT.test(e0[0].code) && SHELL_FLAG.test(e0[1].code)) return e0.slice(2);
  const e1 = a.length >= 2 && SHELL_LIT.test(a[0].code) ? elements(a[1]) : null;
  if (e1 && e1.length >= 2 && SHELL_FLAG.test(e1[0].code)) return e1.slice(1);
  return null;
}

/** A text join: +, %, .format, Sprintf, String.format, format!, .concat, PHP's `.` (read over masked text). */
const JOIN_OP = /\+|\.format\s*\(|\bSprintf\s*\(|\bString\.format\s*\(|\bformat!\s*\(|\.concat\s*\(|(?<![%\w])%\s*[(\w]/;
const PHP_DOT = /['")\]\w]\s*\.(?![.=])\s*[$'"(\w]/;
/** `q += x`, PHP `$q .= x`, Ruby `q << x`. */
const AUG = /(?<![\w$.])(\$?[A-Za-z_]\w*)[ \t]*(?:\+=|\.=|<<(?![=<]))[ \t]*/g;
/** a builder fed piece by piece: sb.append(..) (chained too), b.WriteString(..), s.push_str(..), parts.append(..),
 *  sb.Append / AppendFormat / AppendLine, fmt.Fprintf(&b, ..). */
const BUILD = /(?<![\w$.])(\$?[A-Za-z_]\w*)[ \t]*(?:\.|->)[ \t]*(?:append|Append|AppendFormat|AppendLine|WriteString|push_str|push|concat|insert|Insert|extend|add)\s*\(|\bfmt\.Fprintf\s*\(\s*&?([A-Za-z_]\w*)\s*,/g;
/** the query text read back from a builder or a holder: `sb.toString()`, `b.String()`, `sb.ToString()`, `&q`, `q.as_str()`. */
const READ_BACK = /^&?\s*(\$?[A-Za-z_]\w*)(?:\s*(?:\.|->)\s*(?:toString|String|ToString|to_string|as_str|toSql|getSQL|join)\s*\(\s*\))?$/;
const MULTI_LINES = 30, MULTI_CHARS = 4000;
/** a bare reassignment at a statement start (`sql = sql + " WHERE id = " + id`) on the packs whose assignment table only
 *  reads declarations (JVM, .NET, Rust); never `==` or `=>`, never `this.x =` or `a.b =`. A statement also starts after
 *  a brace-less control header's `)` (`if (x) sql = ..`), `else`, `do`, and a `case ..:` / `default:` label (XW10 item
 *  10); a bare `:` never counts (a Kotlin `val q: String = ..` is a declaration, not a set of `String`). */
const BARE_SET = /(?:^|[;{})]|\b(?:else|do)\b|\bcase\b[^:;\n]{0,200}:|\bdefault[ \t]*:)[ \t]*([A-Za-z_]\w*)[ \t]*=(?![=>])/gm;
/** JVM only (XW11 item 2): a Java arrow switch arm (`case "one" -> sql = sql + id;`, `default -> ..`) and a Kotlin `when`
 *  arm (`"one" -> sql = ..`) start a statement after `->`; so does a lambda body (`{ i -> sql = sql + ", ?" }`), which
 *  assigns just the same. Only for a name the handler declares (never a function type's result type). Never `->` on
 *  .NET (pointer member access) or Rust (a return type). */
const ARROW_SET = /->[ \t]*([A-Za-z_]\w*)[ \t]*=(?![=>])/g;

/** What the multi-statement reading found, read by the query-call loop. `charge` spends the shared reading budget (each
 *  query call's text, before it is read: nested calls stay linear). partial = past the budget; unsure = a query call's
 *  text uses a name whose statement was read only in part (cut at MULTI_LINES / MULTI_CHARS or a bracket that never
 *  closes in the window), so the route is listed as not fully checked rather than clean. */
interface SqlMulti { reaches: (q: { code: string; masked: string }) => boolean; charge: (n: number) => boolean; readonly partial: boolean; readonly unsure: boolean }

/**
 * SQL text built over several statements (XW8, CWE-89 on the language packs): a name that holds SQL text (assigned a
 * SQL literal, or a builder / list given one) and is fed request input in ANOTHER statement (`q += ..`, `$q .= ..`,
 * `q << ..`, `sb.append(..)` chains, `b.WriteString(..)`, `parts.append(..)`, `q = q + ..`), or one assignment spread
 * over several lines (a trailing `+` / `.` / `||`, a leading `+` / `.`, a parenthesised join). The query call is hit
 * when its text is such a name (as itself, `&q`, `sb.toString()`, `b.String()`...), or a holder joined inline
 * (`execute(sql % uid)`). Parameters stay quiet: `sql += " AND owner_id = ?"` feeds no input to the text.
 * XW9: a local taint set follows fragments fed input and assembled later (`cond += uid; q = "..." + cond`), and a name
 * assigned from a joined one is joined (`q = sb.toString()`, `q = " ".join(parts)`); passes repeat until nothing changes
 * (at most 4). Linear: each statement is read once, each pass costs its names, and everything is charged to one fixed
 * budget; past it the handler is listed as not fully read (`partial`), never silently passed.
 */
function sqlAcrossStatements(ctx: HandlerCtx, sqlVars: ReadonlySet<string>): SqlMulti {
  const { code, masked, table, R, lang } = ctx;
  const st = { budget: 4 * masked.length + 100_000, partial: false, unsure: false };
  /** set by span: the statement was cut before its real end. */
  let cut = false;
  /** exclusive end of the statement starting at `from`, continuation-aware and bounded. */
  const span = (from: number): number => {
    cut = false;
    const lim = Math.min(masked.length, from + MULTI_CHARS);
    let lines = 0;
    for (let i = from; i < lim; i++) {
      if (--st.budget < 0) { st.partial = true; cut = true; return Math.min(lim, i + 1); }
      const ch = masked[i];
      if (ch === "(" || ch === "[" || ch === "{") { const j = table[i]; if (j > i && j < lim) { i = j; continue; } cut = true; return lim; }
      if (ch === ";" || ch === ")" || ch === "]" || ch === "}") return i;
      if (ch === "\n") {
        let b = i - 1; while (b >= from && (masked[b] === " " || masked[b] === "\t" || masked[b] === "\r")) b--;
        let f = i + 1; while (f < lim && (masked[f] === " " || masked[f] === "\t" || masked[f] === "\r" || masked[f] === "\n")) f++;
        const prev = b >= from ? masked[b] : "", next = f < lim ? masked[f] : "";
        const cont = /[+.|\\,(&]/.test(prev) || (/[+.|?]/.test(next) && !(next === "." && masked[f + 1] === "."));
        if (!cont) return i;
        if (++lines > MULTI_LINES) { cut = true; return i; }
        st.budget -= f - i; i = f - 1;
      }
    }
    if (lim < masked.length) cut = true;
    return lim;
  };
  const piece = (s: number, e: number) => ({ code: code.slice(s, e), masked: masked.slice(s, e) });
  /** every name an expression may use (the same reads as usedTaint), for Set lookups in each pass: a name used only
   *  inside an interpolation (f"{q}", "#{q}", $"{q}", Kotlin "$q") counts too (XW10 item 9). */
  const namesIn = (p: { code: string; masked: string }): string[] => {
    const out = new Set<string>();
    for (const m of p.masked.matchAll(TOKEN)) out.add(m[0]);
    for (const m of p.code.matchAll(INTERP)) out.add(m[1]);
    if (lang === "php") for (const m of p.code.matchAll(PHP_VAR)) out.add(m[0]);
    if (lang === "jvm") for (const m of p.code.matchAll(KT_TEMPLATE)) out.add(m[1]);
    return [...out];
  };
  const joinOp = (p: { code: string; masked: string }) => JOIN_OP.test(p.masked) || /\bf["']|\$"|#\{|\$\{/.test(p.code)
    || (lang === "php" && (PHP_DOT.test(p.masked) || /"[^"\n]*\$\w+/.test(p.code))) || (lang === "jvm" && /"[^"\n]*\$[A-Za-z_]/.test(p.code));
  type Ev = { at: number; name: string; kind: "set" | "feed"; cut: boolean; sql: boolean; src: boolean; join: boolean; names: string[] };
  const evs: Ev[] = [];
  const add = (at: number, name: string, kind: Ev["kind"], s: number) => {
    const e = span(s), text = piece(s, e);
    st.budget -= e - s;
    evs.push({ at, name, kind, cut, sql: SQL_TEXT.test(text.code), src: R.source.test(text.masked), join: joinOp(text), names: namesIn(text) });
  };
  for (const a of ctx.assigns) {
    const names = a.lhs.split(",").map((t) => t.trim()).filter((n) => IDENT.test(n) || /^\$\w+$/.test(n));
    if (names.length === 1) add(a.index, names[0], "set", a.rhsAt);
  }
  if (lang === "jvm" || lang === "dotnet" || lang === "rust") for (const m of masked.matchAll(BARE_SET)) add(m.index!, m[1], "set", m.index! + m[0].length);
  if (lang === "jvm") {
    // only a name declared in this handler: an arm reassigns a local, a Kotlin function type
    // (`val f: (String) -> String = ..`) never does (else `String` would read as input everywhere)
    // XW13 item 6: a lower-case name is a variable too when declared with no initializer (`String sql;`, `val sql:
    // String`) or a handler parameter; a function type's result type is always capitalised
    const declared = new Set(ctx.assigns.flatMap((a) => a.lhs.split(",").map((t) => t.trim())));
    for (const m of masked.matchAll(ARROW_SET)) if (declared.has(m[1]) || /^[a-z_]/.test(m[1])) add(m.index!, m[1], "set", m.index! + m[0].length);
  }
  for (const m of masked.matchAll(AUG)) add(m.index!, m[1], "feed", m.index! + m[0].length);
  // from the call's "(" (chained appends ride along), past the receiver
  for (const m of masked.matchAll(BUILD)) add(m.index!, m[1] ?? m[2], "feed", m.index! + m[0].length - (m[2] ? 0 : 1));
  evs.sort((x, y) => x.at - y.at);
  const lt = new Set<string>(ctx.taint), hold = new Set<string>(), fed = new Set<string>(), joined = new Set<string>(sqlVars), unsure = new Set<string>();
  const any = (l: string[], s: Set<string>) => s.size > 0 && l.some((t) => s.has(t));
  let cost = 0;
  for (const e of evs) cost += 1 + e.names.length;
  for (let pass = 0; pass < 4 && !st.partial; pass++) {
    st.budget -= cost;
    if (st.budget < 0) { st.partial = true; break; }
    const before = lt.size + hold.size + fed.size + joined.size + unsure.size;
    for (const e of evs) {
      const input = e.src || any(e.names, lt);
      if (e.cut || any(e.names, unsure)) unsure.add(e.name);
      if (input) lt.add(e.name);
      if (e.sql) hold.add(e.name);
      if (e.kind === "set") {
        // one assignment read to its real end (several lines), or `q = q + <input>` / `q = base + <input>`
        if (input && e.join && (e.sql || any(e.names, hold))) joined.add(e.name);
      } else {
        if (input) fed.add(e.name);
        if (hold.has(e.name) && fed.has(e.name)) joined.add(e.name);
      }
      // text taken from a joined name is joined: q = sb.toString(), q = " ".join(parts), q += cond
      if (any(e.names, joined)) joined.add(e.name);
    }
    if (lt.size + hold.size + fed.size + joined.size + unsure.size === before) break;
  }
  const carriesLt = (q: { code: string; masked: string }) => R.source.test(q.masked) || usedTaint(q.code, q.masked, lt, lang).length > 0;
  return {
    get partial() { return st.partial; },
    get unsure() { return st.unsure; },
    charge: (n) => { st.budget -= n; if (st.budget < 0) { st.partial = true; return false; } return true; },
    reaches: (q) => {
      const rb = READ_BACK.exec(q.masked.trim());
      if (rb && joined.has(rb[1])) return true;
      const ts = namesIn(q);
      if (any(ts, joined)) return true;
      // SQL text (a literal, or a holder) joined inline at the call with input or a fragment fed input (XW10 item 8):
      // execute(sql % uid), query(sql + id), sql.format(id), execute("SELECT .. WHERE " + cond) after cond += uid
      if ((SQL_TEXT.test(q.code) || any(ts, hold)) && joinOp(q) && carriesLt(q)) return true;
      if (any(ts, unsure)) st.unsure = true;
      return false;
    },
  };
}

/**
 * The injection-class sinks one handler reaches with request input. `lang` is the language pack ("js" for JavaScript /
 * TypeScript). Returns each kind at most once; a handler it could not read comes back with `skipped`, never silent.
 */
export function handlerSinks(code: string, masked: string, lang: SinkLang, file?: HelperFile): SinkResult {
  if (!code) return { hits: [] };
  if (code.length !== masked.length) return { hits: [], skipped: "unreadable" };
  if (code.length > MAX_HANDLER_BYTES) return { hits: [], skipped: "too_large" };
  const own = sinksOnce(code, masked, lang);
  return file ? followHelpers(own, code, masked, lang, file) : own.res;
}

/** string templates read inside templates (`"${f("${g(h)}")}"`): past this depth a call carrying input is listed. */
const MAX_TPL_DEPTH = 3;
function sinksOnce(code: string, masked: string, lang: SinkLang, seed?: readonly string[], tplDepth = 0): { res: SinkResult; ctx: HandlerCtx } {
  const R = RULES[lang];
  const ctx = new HandlerCtx(code, masked, R, lang, seed);
  const taint = ctx.taint, table = ctx.table;
  // XW13 item 1: a sink written inside a string template (`"${Runtime.getRuntime().exec(cmd)}"`) is blanked in the
  // masked text: each interpolation is checked as code of its own with this text's input (before the early exit, as a
  // request read only inside an interpolation is blanked too). One that cannot be lined up, with input: listed.
  const tplHits: SinkHit[] = [];
  let tplUnread = false;
  for (const t of templates(code, masked, lang)) {
    if (t.unsure || tplDepth >= MAX_TPL_DEPTH) { if (carries(t.code, t.masked, taint, R, lang)) tplUnread = true; continue; }
    // seeded with only the names the interpolation uses: each one costs its own length, never the whole taint set
    // seed: names the interpolation uses, plus every identifier in its RAW text that is tainted (a nested template's
    // names are blanked in the masked text); over-approximates, so it fails closed.
    const seed = new Set(usedTaint(t.code, t.masked, taint, lang));
    for (const m of t.code.matchAll(TOKEN)) if (taint.has(m[0])) seed.add(m[0]);
    const r = sinksOnce(t.code, t.masked, lang, [...seed], tplDepth + 1);
    tplHits.push(...r.res.hits);
    if (r.res.skipped) tplUnread = true;
  }
  if (!R.source.test(masked) && taint.size === 0 && !tplHits.length && !tplUnread) return { res: { hits: [] }, ctx };
  const out = new Map<SinkKind, SinkHit>();
  const has = (a: { code: string; masked: string } | undefined) => !!a && ctx.carries(a);
  // a sink call whose argument list never closes cannot be judged: the route is listed as not fully checked
  let unread = false;
  const unclosed = (re: RegExp) => { re.lastIndex = 0; for (const m of masked.matchAll(re)) { const o = m.index! + m[0].length - 1; if (masked[o] === "(" && table[o] < 0) return true; } return false; };

  const progAt = (c: Call) => (lang === "go" && c.name.endsWith("Context") ? 1 : 0);
  /** the checks on one command call whose arguments are as written (or with argv variables read into literals) */
  const cmdHit = (c: Call): boolean => {
    const sf = shellForm(c);
    if (sf || R.cmd(c)) {
      const shellArgs = sf ? sf : lang === "go" ? (c.name.endsWith("Context") ? c.args.slice(3) : c.args.slice(2))
        : lang === "jvm" && /ProcessBuilder/.test(c.name) ? c.args.slice(2)
        : lang === "dotnet" || lang === "rust" ? c.args.slice(1)
        : lang === "js" && !JS_EXEC.test(c.name) ? c.args
        : c.args.slice(0, 1);
      if (shellArgs.some(has)) return true;
    }
    // an argv call is certainly safe only with a literal program: a program name taken from the request runs anything
    const a0 = c.args[progAt(c)];
    const prog = a0 ? (elements(a0)?.[0] ?? a0) : undefined;
    return !!prog && has(prog);
  };
  const highCmd = () => { const h = out.get("cmd_injection"); return !!h && !h.weak; };
  const cmdList = [...calls(code, masked, R.cmdCalls, table)];
  for (const c of cmdList) {
    let p = masked.indexOf("(", c.at + c.name.length) + 1;
    for (const a of c.args) { if (IDENT.test(a.masked.trim()) || /^\$\w+$/.test(a.masked.trim())) ctx.sinkArgs.add(p + a.masked.length - a.masked.trimStart().length); p += a.masked.length + 1; }
  }
  for (const c of cmdList) {
    const pi = progAt(c);
    const shellProg = !!c.args[pi] && SHELL_LIT.test(c.args[pi].code);
    let args = c.args, weak = false, shellVar = false;
    // the program slot and the one after it (execFile("sh", args)); right to left, so a spread keeps the indices
    if (lang !== "ruby") for (const i of [pi + 1, pi]) {
      const a = c.args[i];
      const r = a ? ctx.argvOf(a, c.at) : undefined;
      if (!r) continue;
      if (r.shaped) {
        args = [...args.slice(0, i), ...(r.els ?? [{ code: '""', masked: '""' }]), ...args.slice(i + 1)];
        if (!r.certain && r.tainted) { if (i > pi) shellVar ||= shellProg; else weak = true; }
      } else if (i > pi) shellVar ||= shellProg && r.tainted; // a literal shell given an argument list we cannot read
      else if (r.touched && !ctx.carries(a)) weak = true; // the value reached it only by a write: not certain, Possible
    }
    if (shellVar || cmdHit(args === c.args ? c : { ...c, args })) { out.set("cmd_injection", { kind: "cmd_injection" }); break; }
    if (weak && !out.has("cmd_injection")) out.set("cmd_injection", { kind: "cmd_injection", weak: true });
  }
  if (unclosed(R.cmdCalls)) unread = true;
  // .NET: new ProcessStartInfo { FileName = "bash", Arguments = "-c ..." + input } (the object-initializer form)
  if (lang === "dotnet" && !highCmd()) {
    for (const m of masked.matchAll(/\bnew\s+ProcessStartInfo\s*(\()?/g)) {
      let i = m.index! + m[0].length, ctor: Call["args"] = [];
      if (m[1]) { ctor = callArgs(code, masked, i - 1, table) ?? []; i = table[i - 1] + 1; if (i <= 0) continue; }
      while (i < masked.length && /\s/.test(masked[i])) i++;
      if (masked[i] !== "{") continue;
      const members = callArgs(code, masked, i, table) ?? [];
      const get = (k: string) => { const x = members.find((y) => new RegExp(`^\\s*${k}\\s*=`).test(y.masked)); if (!x) return undefined; const eq = x.masked.indexOf("=") + 1; return { code: x.code.slice(eq), masked: x.masked.slice(eq) }; };
      const file = get("FileName") ?? ctor[0], args = get("Arguments") ?? ctor[1];
      const shell = !!file && /^\s*"(?:cmd(?:\.exe)?|\/bin\/(?:ba)?sh|(?:ba)?sh|powershell(?:\.exe)?|pwsh)"\s*$/.test(file.code);
      if ((shell && has(args)) || has(file)) { out.set("cmd_injection", { kind: "cmd_injection" }); break; }
    }
  }
  // Rust: Command::new("sh").arg("-c").arg(<input>)
  if (lang === "rust" && !highCmd()) {
    for (const m of masked.matchAll(/\bCommand::new\s*\(/g)) {
      const end = masked.indexOf(";", m.index!);
      const chainCode = code.slice(m.index!, end < 0 ? m.index! + 600 : end);
      const chainMasked = masked.slice(m.index!, end < 0 ? m.index! + 600 : end);
      if (/Command::new\s*\(\s*"(?:\/bin\/)?(?:sh|bash)"\s*\)\s*\.arg\s*\(\s*"-c"\s*\)/.test(chainCode) && carries(chainCode, chainMasked, taint, R, lang)) { out.set("cmd_injection", { kind: "cmd_injection" }); break; }
    }
  }
  // Ruby: `ping -c 1 #{host}` (masked keeps the backticks and blanks the body; the interpolation is read from code)
  if (lang === "ruby" && !highCmd()) {
    for (const m of masked.matchAll(/`[^`\n]{0,4000}`/g)) {
      const s = m.index! + 1, e = m.index! + m[0].length - 1;
      if (has({ code: code.slice(s, e), masked: masked.slice(s, e) })) { out.set("cmd_injection", { kind: "cmd_injection" }); break; }
    }
  }
  const jvmOpens = lang === "jvm" && /\.\s*(?:openStream|openConnection|getContent|readText|readBytes)\s*\(/.test(masked);
  // weak / strong depends only on guard words anywhere in the handler, so the first hit of a kind is final: stop there
  for (const c of calls(code, masked, R.ssrfCalls, table)) {
    if (lang === "jvm") {
      const after = masked.slice(c.at + c.name.length, c.at + c.name.length + 2100);
      // Java: `new URL(x)` alone sends nothing; `new URL(x).openStream()` / `.openConnection()` does
      // (Kotlin: `URL(x).readText()`); a two-statement form counts while the handler opens any URL at all (FIX-LIST 10)
      if (/^(?:new\s+)?URL$/.test(c.name) && !jvmOpens && !/^\s*\([^;{}]{0,2000}?\)\s*\.\s*(?:openStream|openConnection|getContent|readText|readBytes)\s*\(/.test(after)) continue;
      // URI.create(x) / new URI(x) only parsed for its parts (`.getHost()`) sends nothing (FIX-LIST 12)
      if (/^(?:URI\.create|new\s+URI)$/.test(c.name) && /^\s*\([^;{}]{0,2000}?\)\s*\.\s*(?:getHost|getScheme|getPort|getPath|getQuery|getAuthority|getUserInfo)\s*\(/.test(after)) continue;
    }
    const urlArgs = /NewRequest|(?:\.|->)request$|HttpRequestMessage/.test(c.name) ? c.args.slice(0, 3) : c.args.slice(0, 1);
    const hit = ctx.ssrfHit(urlArgs);
    if (hit) { out.set("ssrf", hit); break; }
  }
  // Java: u.toURL().openStream() where u holds request input (the receiver is the URL)
  if (lang === "jvm" && !out.has("ssrf")) {
    for (const m of masked.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*toURL\s*\(\s*\)\s*\.\s*(?:openStream|openConnection|getContent)\s*\(/g)) {
      const hit = ctx.ssrfHit([{ code: m[1], masked: m[1] }]);
      if (hit) { out.set("ssrf", hit); break; }
    }
  }
  if (unclosed(R.ssrfCalls)) unread = true;
  path: for (const c of calls(code, masked, R.pathCalls, table)) {
    const pathArgs = /ServeFile/.test(c.name) ? c.args.slice(2, 3) : c.args.slice(0, 1);
    for (const a of pathArgs) {
      const hit = ctx.pathHit(a, c.at);
      if (hit) { out.set("path_traversal", hit); break path; }
    }
  }
  if (unclosed(R.pathCalls)) unread = true;
  // SQL: the query text joined inline, or a variable assigned SQL joined with input and then passed to the call
  const sqlVars = new Set<string>();
  for (const a of ctx.assigns) {
    if (IDENT.test(a.lhs) || /^\$\w+$/.test(a.lhs)) if (joinsSql({ code: a.rhsCode, masked: a.rhsMasked }, taint, R, lang)) sqlVars.add(a.lhs);
  }
  const multi = lang === "js" ? null : sqlAcrossStatements(ctx, sqlVars);
  for (const c of calls(code, masked, R.sqlCalls, table)) {
    const q = c.args.find((a) => !/^\s*(ctx|context|r\.Context\(\))\s*$/.test(a.masked));
    if (!q) continue;
    // each query call's text is charged before it is read, so nested calls (execute(execute(..))) stay linear
    if (multi && !multi.charge(q.masked.length)) break;
    if (joinsSql(q, taint, R, lang) || sqlVars.has(q.masked.trim()) || (multi && multi.reaches(q))) { out.set("sql_concat", { kind: "sql_concat" }); break; }
  }
  if (unclosed(R.sqlCalls)) unread = true;
  // the template hits (XW13 item 1): a guard-like check in this text makes an SSRF / path hit Possible, as elsewhere
  for (const h of tplHits) {
    const guardAt = h.kind === "ssrf" ? ctx.ssrfHintAt : h.kind === "path_traversal" ? ctx.pathHintAt : -1;
    const hit: SinkHit = guardAt >= 0 ? { kind: h.kind, weak: true, guardAt } : h.weak ? { kind: h.kind, weak: true } : { kind: h.kind };
    const cur = out.get(h.kind);
    if (!cur || (cur.weak && !hit.weak)) out.set(h.kind, hit);
  }
  if (tplUnread) unread = true;
  const res: SinkResult = { hits: [...out.values()], ...(unread ? { skipped: "calls_unread" as const } : {}) };
  // past the multi-statement reading budget, or a query built from a statement read only in part: listed as not fully
  // checked, with that reason (never passed as clean)
  if (multi && !out.has("sql_concat")) {
    if (multi.partial) res.skipped = "over_budget";
    else if (multi.unsure && !res.skipped) res.skipped = "calls_unread";
  }
  return { res, ctx };
}

/* ------------------------------------------------------------------ helper calls (XW8) ------------------------------------------------------------------ */

/** The comment-free / string-blanked text of the file that holds the handler (same rules as the handler text). */
export interface HelperFile { code: string; masked: string }
/** helper bodies followed per handler, and how deep a chain of helpers is followed: a fixed, linear budget. A tainted
 *  call past either is listed under "Not assessed" (over_budget), never passed as clean. */
export const MAX_HELPERS = 8, MAX_HELPER_DEPTH = 3;

/** params: per parameter the names it binds (one, several when destructured, none when unreadable) and whether that
 *  pattern was read only in part; rest = the parameter that takes any number of positional arguments (`*args`,
 *  `...xs`, `vararg`, `params`), kwrest = Python / Ruby `**kwargs` (-1 when none). reads: the body reads the request
 *  itself (cached per definition). decl: certainly no body (a `;` after the signature, `abstract`, an interface member,
 *  a type declared with no body). type: a class / record / struct header (`data class UserDto(..)`, `record R(..)`).
 *  hash (Ruby only, XW12 item 1): the last positional parameter, which takes keyword arguments as an implicit options
 *  hash (`def run_ping(host, opts = {})`) when the method declares no keyword parameter and no **opts (-1 otherwise). */
interface Params { names: string[][]; partial: boolean[]; rest: number; kwrest: number; variadic: boolean; hash: number; dflt: ({ code: string; masked: string } | null)[] }
interface HelperDef { name: string; at: number; open: number; params: Params | null; body: { start: number; end: number; brace: number } | null | undefined; reads?: boolean; decl?: boolean; type?: boolean; inert?: boolean; headerCall?: boolean; defaults?: { code: string; masked: string; unsure?: boolean } | null }
interface HelperIndex { byName: Map<string, HelperDef[]>; table: Int32Array }
const NOT_NAME = new Set(["if", "for", "while", "switch", "catch", "synchronized", "using", "foreach", "lock", "fixed", "return", "new", "else", "throw", "case", "await", "yield", "when", "elif", "sizeof", "typeof", "function", "fn", "func", "def", "match", "loop", "unsafe", "do", "try", "in", "is", "as", "not", "and", "or"]);
const DEFS: Record<SinkLang, RegExp> = {
  python: /^([ \t]*)(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(/gm,
  ruby: /^([ \t]*)def[ \t]+(?:self\.)?([A-Za-z_]\w*[!?]?)(?:[ \t]*\()?/gm,
  go: /\bfunc[ \t]+(?:\([^()\n]{0,200}\)[ \t]*)?([A-Za-z_]\w*)[ \t]*\(/g,
  php: /\bfunction[ \t]+&?([A-Za-z_]\w*)[ \t]*\(/g,
  rust: /\bfn[ \t]+([A-Za-z_]\w*)[ \t]*(?:<[^>{};\n]{0,200}>)?[ \t]*\(/g,
  js: /\bfunction[ \t]*\*?[ \t]+([A-Za-z_$][\w$]*)[ \t]*\(/g,
  // Kotlin `fun name(`, or a Java / C# method: a name after a return type (an identifier, `>` or `]`), body `{` after
  jvm: /\bfun[ \t]+(?:<[^>\n]{0,200}>[ \t]*)?(?:[\w.]+\.)?([A-Za-z_]\w*)[ \t]*\(|(?<=[\w>\]?][ \t]{1,8})([A-Za-z_]\w*)[ \t]*\(/g,
  dotnet: /(?<=[\w>\]?][ \t]{1,8})([A-Za-z_]\w*)[ \t]*\(/g,
};
const helperIndex = new WeakMap<HelperFile, Map<SinkLang, HelperIndex>>();

function indexOf(file: HelperFile, lang: SinkLang): HelperIndex | null {
  if (file.code.length !== file.masked.length || file.masked.length > 4 * MAX_HANDLER_BYTES) return null;
  let per = helperIndex.get(file);
  if (!per) helperIndex.set(file, (per = new Map()));
  let ix = per.get(lang);
  if (ix) return ix;
  const m = file.masked;
  ix = { byName: new Map(), table: bracketTable(m) };
  for (const d of m.matchAll(DEFS[lang])) {
    const indented = lang === "python" || lang === "ruby";
    const name = indented ? d[2] : (d[1] ?? d[2]);
    if (!name || NOT_NAME.has(name)) continue;
    if ((lang === "jvm" && !d[1]) || lang === "dotnet") {
      // the word before the name must be a type, not `new` / `return` / `else` (a call or an expression)
      const before = /([A-Za-z_]\w*)[^\w]*$/.exec(m.slice(Math.max(0, d.index! - 40), d.index!))?.[1];
      if (before && NOT_NAME.has(before)) continue;
      // a call inside a lambda (`x => RunPing(x)`, `() -> runPing(h)`) is not a definition
      if (/[=-]>[ \t]*$/.test(m.slice(Math.max(0, d.index! - 12), d.index!))) continue;
    }
    const open = d.index! + d[0].length - 1;
    const def: HelperDef = { name, at: d.index!, open: m[open] === "(" ? open : -1, params: null, body: undefined };
    // a primary constructor on a type header: Kotlin `class Svc(..)` / `data class D(..)`, Java `record R(..)`, C#
    // `record R(..)` / `class C(..)` / `record struct S(..)`
    if ((lang === "jvm" || lang === "dotnet") && /\b(?:class|record|struct)[ \t]+$/.test(m.slice(Math.max(0, d.index! - 16), d.index!))) def.type = true;
    let l = ix.byName.get(name); if (!l) ix.byName.set(name, (l = [])); l.push(def);
  }
  per.set(lang, ix);
  return ix;
}

/** positions of `ch` outside brackets in `s` (masked text). */
function topLevel(s: string, ch: string): number[] {
  const out: number[] = [];
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === ch && depth === 0) out.push(i);
  }
  return out;
}

/** the names a destructuring pattern binds: `{ host, port: p, ...rest }`, `[a, b]`, Rust `(a, b)`, nested ones
 *  (`{ opts: { host }, n }`, `[[a, b], c]`) read recursively. The pattern is the bracket opened at index 0 (a type
 *  annotation after it, `{ a, b }: { a: string }`, is never read as names). ok = false when the bracket never closes, or
 *  an element is neither a name nor a pattern (or nests too deep): the caller then treats the parameter as partly
 *  unreadable, so a tainted argument for it lists the route as not fully checked (XW10 items 11, 14). */
function destructured(t: string, depth = 0): { names: string[]; ok: boolean } {
  const end = closeAt(t, 0, t.length + 1);
  if (end < 0 || depth > 8) return { names: [], ok: false };
  const obj = t[0] === "{", inner = t.slice(1, end - 1);
  const names: string[] = [];
  let ok = true, from = 0;
  for (const cut of [...topLevel(inner, ","), inner.length]) {
    let e = inner.slice(from, cut).trim();
    from = cut + 1;
    if (!e) continue;
    e = e.replace(/^\.\.\./, "").replace(/^(?:mut|ref)\s+/, "").trim();
    const eq = topLevel(e, "=").find((i) => e[i + 1] !== "=" && e[i + 1] !== ">" && e[i - 1] !== "=" && e[i - 1] !== "!");
    if (eq !== undefined) e = e.slice(0, eq).trim();
    if (obj) { const colon = topLevel(e, ":")[0]; if (colon !== undefined) e = e.slice(colon + 1).trim(); }
    if (/^[{[(]/.test(e)) { const r = destructured(e, depth + 1); names.push(...r.names); ok &&= r.ok; }
    else if (IDENT.test(e)) names.push(e);
    else ok = false;
  }
  return { names, ok };
}

/** the parameters of a definition, in order (self / cls / this receivers left out). */
function paramsOf(file: HelperFile, ix: HelperIndex, d: HelperDef, lang: SinkLang): Params {
  if (d.params) return d.params;
  const args = d.open >= 0 ? callArgs(file.code, file.masked, d.open, ix.table) : [];
  const names: string[][] = [], partial: boolean[] = [], dflt: ({ code: string; masked: string } | null)[] = [];
  let rest = -1, kwrest = -1, hash = -1, kwParam = false;
  for (const a of args ?? []) {
    const raw = a.masked.trim();
    if (lang === "ruby" && /^[A-Za-z_]\w*:(?!:)/.test(raw)) kwParam = true;
    const kw = (lang === "python" || lang === "ruby") && /^\*\*/.test(raw);
    const pos = !kw && ((lang === "python" || lang === "ruby") ? /^\*/.test(raw) : /\.\.\.|^\*|\bvararg\b|^params\b/.test(raw));
    if ((lang === "js" && /^[{[]/.test(raw)) || (lang === "rust" && /^(?:mut\s+)?\(/.test(raw))) {
      const r = destructured(raw.replace(/^mut\s+/, ""));
      const eq = defaultEq(a.masked, lang);
      names.push(r.names); partial.push(!r.ok); dflt.push(eq === undefined ? null : { code: a.code.slice(eq + 1), masked: a.masked.slice(eq + 1) });
      continue;
    }
    let t = raw.replace(/@[\w.:]+(?:\s*\([^()]*\))?/g, " ").replace(/\[[^\]]*\]/g, " ").split("=")[0].trim();
    // modifiers, and Kotlin / C# primary-constructor properties (`private val host: String`)
    t = t.replace(/^(?:(?:final|ref|out|in|params|mut|vararg|readonly|this|val|var|private|public|protected|internal|override|open)\s+)+/, "").replace(/^[*&]+\s*/, "").replace(/^\.\.\./, "");
    let n: string | undefined;
    if (lang === "php") n = /\$[A-Za-z_]\w*/.exec(t)?.[0];
    else if (lang === "jvm" || lang === "dotnet") n = t.includes(":") ? /^[A-Za-z_]\w*/.exec(t)?.[0] : /([A-Za-z_]\w*)\s*$/.exec(t)?.[1];
    else n = /^(?:mut\s+)?([A-Za-z_$][\w$]*)/.exec(t)?.[1];
    // a receiver is not an argument at the call (Python self / cls, Rust &self, a TypeScript `this:` parameter)
    if (n && (n === "self" || n === "cls" || (lang === "js" && n === "this"))) continue;
    if (kw) kwrest = names.length;
    else if (pos) rest = names.length;
    else if (lang === "ruby" && !/^&/.test(raw)) hash = names.length; // a block parameter (`&blk`) never takes it
    const eq = defaultEq(a.masked, lang);
    names.push(n ? [n] : []); partial.push(false); dflt.push(eq === undefined ? null : { code: a.code.slice(eq + 1), masked: a.masked.slice(eq + 1) });
  }
  if (kwParam || kwrest >= 0) hash = -1;
  d.params = { names, partial, rest, kwrest, variadic: rest >= 0 || kwrest >= 0, hash, dflt };
  return d.params;
}

/** The `{` that opens a definition's body, walking from just after its parameter list with the bracket table: result
 *  lists and array types are jumped (`(map[string]interface{}, error)`), a Go `interface{}` / `struct{..}` is a type,
 *  and in JavaScript / TypeScript a `{` right after `:`, `|`, `&`, `<` or `,` in a return-type annotation is a type.
 *  -2 when there is certainly no body (XW10 item 12): a `;` after the signature (an interface / abstract method, a TS
 *  overload signature, a C# positional record), the enclosing scope closing (`}`), or the next line starting another
 *  declaration (a Kotlin interface member or a `data class` with no body). -1 when it cannot be lined up (an expression
 *  body `=` / `=>`, nothing within 400 chars): ambiguous, so a tainted call to it is listed as not fully checked. */
const NEXT_DECL = /^(?:@|(?:fun|val|var|public|private|protected|internal|override|abstract|open|sealed|class|interface|object|data|enum|record|struct|static|final|void|suspend|func|fn|pub|function|export|async|const|let|def|namespace|package|import)\b)/;
function bodyBrace(m: string, table: Int32Array, from: number, lang: SinkLang): number {
  const lim = Math.min(m.length, from + 400);
  let typed = false, prev = ")";
  for (let i = from; i < lim; i++) {
    const ch = m[i];
    if (ch === "\n") {
      let f = i + 1; while (f < lim && /\s/.test(m[f])) f++;
      if (NEXT_DECL.test(m.slice(f, f + 12))) return -2;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") continue;
    if (ch === ";" || ch === "}") return -2;
    if (ch === "=" && (lang === "js" || lang === "jvm" || lang === "dotnet")) return -1;
    if (ch === ":") typed = true;
    if (ch === "(" || ch === "[") { const j = table[i]; if (j < 0 || j >= lim) return -1; i = j; prev = m[j]; continue; }
    if (ch === "{") {
      const j = table[i];
      if (j < 0) return -1;
      const goType = lang === "go" && /\b(?:interface|struct)\s*$/.test(m.slice(Math.max(from, i - 16), i));
      const tsType = lang === "js" && typed && /[:|&<,]/.test(prev);
      if (goType || tsType) { if (j >= lim) return -1; i = j; prev = "}"; continue; }
      return i;
    }
    prev = ch;
  }
  return -1;
}

/** the body of a definition (offsets into the file), worked out on first use; null when it cannot be lined up, or when
 *  there is certainly none (then d.decl is set). */
function bodyOf(file: HelperFile, ix: HelperIndex, d: HelperDef, lang: SinkLang): { start: number; end: number; brace: number } | null {
  if (d.body !== undefined) return d.body;
  const m = file.masked;
  let body: { start: number; end: number; brace: number } | null = null;
  if (lang === "python" || lang === "ruby") {
    const indent = /^[ \t]*/.exec(m.slice(m.lastIndexOf("\n", d.at) + 1))![0].length;
    let i = m.indexOf("\n", d.open >= 0 && ix.table[d.open] > 0 ? ix.table[d.open] : d.at);
    let end = m.length, lines = 0;
    for (; i >= 0 && i < m.length && lines < 4000; lines++) {
      const ls = i + 1, le = m.indexOf("\n", ls) < 0 ? m.length : m.indexOf("\n", ls);
      const line = m.slice(ls, le), ind = /^[ \t]*/.exec(line)![0].length;
      if (line.trim() && ind <= indent) { end = lang === "ruby" && /^\s*end\b/.test(line) ? le : ls; break; }
      i = le < m.length ? le : -1;
    }
    // past the line cap without the body's end: it cannot be lined up (never the rest of the file)
    body = lines >= 4000 ? null : { start: d.at, end, brace: -1 };
  } else if ((lang === "jvm" || lang === "dotnet" || lang === "php") && /\babstract\b/.test(m.slice(m.lastIndexOf("\n", d.at) + 1, d.at))) {
    d.decl = true;
  } else {
    const close = d.open >= 0 ? ix.table[d.open] : -1;
    if (close > 0) {
      const o = bodyBrace(m, ix.table, close + 1, lang), e = o >= 0 ? ix.table[o] : -1;
      if (o === -2) d.decl = true;
      if (o >= 0 && e > o) body = { start: d.at, end: e + 1, brace: o };
    }
  }
  if (body && body.end - body.start > MAX_HANDLER_BYTES) body = null;
  d.body = body;
  return body;
}

/** words that may stand right before a call on the JVM / .NET packs (any other word there makes it a declaration).
 *  `new` (decision 24 Dec): a same-file constructor is followed like a helper. */
/** a call between a definition's parameter list and its body brace (or the end of a bodiless declaration): a supertype
 *  call `class Svc(h: String) : Base(h)`, `record R(string Id) : Base(Id);`, `: base(h)`. Read once per definition. */
function headerCalls(file: HelperFile, ix: HelperIndex, d: HelperDef, body: { brace: number } | null): boolean {
  if (d.headerCall !== undefined) return d.headerCall;
  const close = d.open >= 0 ? ix.table[d.open] : -1, m = file.masked;
  let end = close + 1;
  if (close < 0) end = -1;
  else if (body && body.brace > close) end = body.brace;
  else {
    const lim = Math.min(m.length, close + 400);
    while (end < lim && m[end] !== ";" && m[end] !== "\n" && m[end] !== "{") { const j = m[end] === "(" ? ix.table[end] : -1; end = j > end && j < lim ? j + 1 : end + 1; }
  }
  d.headerCall = end > close + 1 && /[\w$>\]?)][ \t]*\(/.test(m.slice(close + 1, end));
  return d.headerCall;
}

/** XW11 item 3: the default expressions of a definition's parameters that call something (`val o: String = ping(h)`,
 *  JavaScript `o = ping(h)`, Ruby `o = ping(h)`), joined into one text (code and masked stay aligned), or null when none
 *  does. Only the text after a parameter's own top-level `=` is read: an annotation before the name
 *  (`@JsonProperty("id")`, `@field:Size(max = 10)`) is never a call here. Only the packs whose defaults run at call time
 *  with the earlier parameters in scope (Kotlin, JavaScript / TypeScript, Ruby); read once per definition. */
const DEFAULT_LANGS: ReadonlySet<SinkLang> = new Set<SinkLang>(["jvm", "js", "ruby"]);
/** the offset of a parameter's own top-level default `=` (or a Ruby keyword parameter's `:`), undefined when none. */
function defaultEq(m: string, lang: SinkLang): number | undefined {
  if (!DEFAULT_LANGS.has(lang)) return undefined;
  let eq = topLevel(m, "=").find((i) => !/[=>]/.test(m[i + 1] ?? "") && !/[=!<>:]/.test(m[i - 1] ?? ""));
  // a Ruby keyword parameter's default: `target: lookup(host)`
  if (eq === undefined && lang === "ruby") { const k = /^\s*[A-Za-z_]\w*:(?!:)/.exec(m); if (k) eq = k[0].length - 1; }
  return eq;
}
function defaultsOf(file: HelperFile, ix: HelperIndex, d: HelperDef, lang: SinkLang): { code: string; masked: string; unsure?: boolean } | null {
  if (d.defaults !== undefined) return d.defaults;
  d.defaults = null;
  if (!DEFAULT_LANGS.has(lang) || d.open < 0) return null;
  const args = callArgs(file.code, file.masked, d.open, ix.table);
  const code: string[] = [], masked: string[] = [];
  let unsure = false;
  for (const a of args ?? []) {
    const eq = defaultEq(a.masked, lang);
    if (eq === undefined) continue;
    const m = a.masked.slice(eq + 1), c = a.code.slice(eq + 1);
    // XW12 item 2: a call inside a string template (`val o: String = "${ping(h)}"`) is masked away: read it as code
    const tpl = templates(c, m, lang);
    if (!/[\w$>\]?)][ \t]*\(/.test(m) && !tpl.length) continue;
    code.push(c); masked.push(m);
    for (const t of tpl) { if (t.unsure) unsure = true; else { code.push(t.code); masked.push(t.masked); } }
  }
  if (code.length) d.defaults = { code: code.join(";\n"), masked: masked.join(";\n"), ...(unsure ? { unsure } : {}) };
  return d.defaults;
}

/** XW12 item 2 / XW13 items 1, 2, 5: the expressions interpolated into string literals, each prepared as code of its own
 *  with the pack's own lexer (the masked text blanks a literal's whole body, interpolations included): Kotlin
 *  `"${ping(h)}"` and raw `"""..${ping(h)}.."""`, Ruby `"#{ping(h)}"` (double quotes / backticks), Python `f"{ping(h)}"`
 *  and `f"""..{ping(h)}.."""`, C# `$"{Ping(h)}"` and `$"""..{Ping(h)}.."""`. JavaScript templates are code already. An
 *  escaped opener (`\${`, `{{`) is literal text; a plain name (`#{h}`) is skipped (nothing in it can be a sink).
 *  unsure (the caller lists it when its text carries input; never parsed further): an interpolation that never closes
 *  within 2,000 characters; one whose brackets do not balance once lexed; one that calls something inside a literal
 *  whose kind cannot be told (a Ruby heredoc or `%Q(..)`, a C# `$$"""` raw string). Linear: each literal run is walked
 *  back once. */
const TPL_OPEN: Partial<Record<SinkLang, RegExp>> = { jvm: /\$\{/g, ruby: /#\{/g, python: /\{/g, dotnet: /\{/g };
const PACK_LEX: Partial<Record<SinkLang, (t: string) => { code: string; masked: string }>> = { ruby: prepareRb, python: preparePy, jvm: (t) => prepareJvm(t, true), dotnet: prepareCs };
/** an interpolation that is just a name or member chain (`h`, `user.name`, `@x`): no call, nothing to read. */
const PLAIN_TPL = /^\s*[A-Za-z_$@][\w$@.!?]*\s*$/;
/** something that may call: `f(`, a backtick, or a Ruby call without brackets (`system "x", h`). */
const CALLISH = /[\w$>\]?)][ \t]*\(|`|^\s*[A-Za-z_]\w*[!?]?[ \t]+[A-Za-z_@$"':\[]/;
type Tpl = { code: string; masked: string; unsure?: boolean };
function balanced(m: string): boolean {
  const st: string[] = [];
  for (const c of m) {
    if (c === "(" || c === "[" || c === "{") st.push(c);
    else if (c === ")" || c === "]" || c === "}") { const o = st.pop(); if (o !== (c === ")" ? "(" : c === "]" ? "[" : "{")) return false; }
  }
  return st.length === 0;
}
function templates(code: string, masked: string, lang: SinkLang): Tpl[] {
  const re = TPL_OPEN[lang], out: Tpl[] = [];
  if (!re || code.length !== masked.length) return out;
  let after = 0, known = -1, knownQ = -1;
  for (const m of code.matchAll(re)) {
    const i = m.index!;
    if (i < after || masked[i] !== "x" || code[i - 1] === "\\") continue;
    // the literal's opening quote (kept in the masked text): walk back over its blanked body (line breaks included: a
    // multi-line literal), once per run
    let j = i;
    while (j > 0 && j > known && (masked[j - 1] === "x" || masked[j - 1] === "\n")) j--;
    const q = j === known && known >= 0 ? knownQ : j - 1;
    known = i; knownQ = q;
    const quote = masked[q] ?? "";
    const triple = (quote === '"' || quote === "'") && code[q - 1] === quote && code[q - 2] === quote;
    const pfx = triple ? q - 2 : q, pre = code.slice(Math.max(0, pfx - 3), Math.max(0, pfx));
    const kind: "read" | "plain" | "unknown" = lang === "jvm" ? (quote === '"' ? "read" : quote === "'" ? "plain" : "unknown")
      : lang === "ruby" ? (quote === '"' || quote === "`" ? "read" : quote === "'" || /%[qwi]$/.test(code.slice(Math.max(0, q - 2), q)) ? "plain" : "unknown")
      : lang === "python" ? (quote === '"' || quote === "'" ? (/(?:^|\W)(?:[fFtT][rR]?|[rR][fFtT])$/.test(pre) ? "read" : "plain") : "unknown")
      : quote === "'" ? "plain"
      : quote !== '"' ? "unknown"
      : triple ? (/\$\$$/.test(pre) ? "unknown" : /\$$/.test(pre) ? "read" : "plain")
      : /(?:\$@?|@\$)$/.test(pre) ? "read" : "plain";
    if (kind === "plain") continue;
    if (kind === "read" && (lang === "python" || lang === "dotnet") && code[i + 1] === "{") { after = i + 2; continue; }
    const from = i + m[0].length, lim = Math.min(code.length, from + 2000);
    let depth = 1, k = from;
    for (; k < lim; k++) {
      const c = code[k];
      if (c === '"' || c === "'") { let e = k + 1; while (e < lim && code[e] !== c && code[e] !== "\n") e += code[e] === "\\" ? 2 : 1; k = e; continue; }
      if (c === "{") depth++;
      else if (c === "}" && --depth === 0) break;
    }
    if (k >= lim) { out.push({ code: code.slice(i, lim), masked: code.slice(i, lim), unsure: true }); after = lim; continue; }
    after = k + 1;
    const inner = code.slice(from, k);
    if (PLAIN_TPL.test(inner) || !CALLISH.test(inner)) continue;
    if (kind === "unknown") { out.push({ code: inner, masked: inner, unsure: true }); continue; }
    const p = (PACK_LEX[lang] ?? prepare)(inner);
    if (p.code.length !== inner.length || !balanced(p.masked)) { out.push({ code: inner, masked: inner, unsure: true }); continue; }
    out.push({ code: p.code, masked: p.masked });
  }
  return out;
}

/** XW12 item 3: a Ruby call without brackets at the start of a statement (`run_ping params[:h]`, `f "x", target: h`,
 *  `out = run_ping h`, after `then` / `else` / a block's `|x|`). Only a name defined in the same file is ever followed
 *  (so `puts "x"` / `render json: x` are not, unless the file defines them). The first argument must start like a value
 *  (a name, a literal, a symbol, an array, a splat), never an operator (`ping = 1`, `ping - 1`, `ping ? a : b`). */
const RUBY_BARE = /(?:^|;|\b(?:then|else|do)\b|\|[^|\n]{0,200}\|)[ \t]*(?:[A-Za-z_@$]\w*[ \t]*=[ \t]*|return[ \t]+)?(?:self\.)?([A-Za-z_]\w*[!?]?)[ \t]+(?!(?:do|if|unless|while|until|and|or|then|rescue|in|end)\b)(?=[A-Za-z_@$"'`\[0-9]|:[A-Za-z_"]|\*\*?[A-Za-z_])/gm;
/** XW13 item 4: the same statement start with an ambiguous first argument (`run_ping -h`, `f !x`, `f &b`, `f ::X`,
 *  `f *x` with a space after): Ruby itself warns; a same-file name with input on the line is listed. */
const RUBY_AMBIG = /(?:^|;|\b(?:then|else|do)\b|\|[^|\n]{0,200}\|)[ \t]*(?:[A-Za-z_@$]\w*[ \t]*=[ \t]*|return[ \t]+)?(?:self\.)?([A-Za-z_]\w*[!?]?)[ \t]+(?=[-+!~&](?![\s=&|])|::)/gm;
/** where a bracket-less Ruby call's arguments end: a newline (unless the line ends with `,` or `\`), `;`, an unmatched
 *  closing bracket, or a trailing modifier (` if ..`, ` unless ..`, ` do`); -1 when it cannot be lined up. */
function rubyArgsEnd(m: string, table: Int32Array, from: number): number {
  const lim = Math.min(m.length, from + MULTI_CHARS);
  // last: the last non-blank character; spaced: a blank came right before it
  let last = "", spaced = false, blank = false;
  for (let i = from; i < lim; i++) {
    const c = m[i];
    if (c === "(" || c === "[" || c === "{") { const j = table[i]; if (j < 0 || j >= lim) return -1; i = j; last = m[j]; spaced = blank; blank = false; continue; }
    if (c === ")" || c === "]" || c === "}" || c === ";") return i;
    // XW13 item 4: the arguments go on after a trailing `,` / `\` / binary operator, or onto a next line that starts
    // with `.` / `&.` (a chained call); a `?` / `/` right after a word or a literal ends a predicate name (`quiet?`) or
    // a regex (`/re/`), so only a spaced one is an operator
    if (c === "\n") { if (/[,\\+\-*%|&^<>=~:.]/.test(last) || (/[?\/]/.test(last) && spaced) || /^\n[ \t]*&?\.(?!\.)/.test(m.slice(i, i + 200))) continue; return i; }
    if (c === " " || c === "\t" || c === "\r") { if (/^[ \t]+(?:if|unless|while|until|rescue|do|and|or)\b/.test(m.slice(i, i + 10))) return i; blank = true; continue; }
    last = c; spaced = blank; blank = false;
  }
  return lim >= m.length ? m.length : -1;
}

const CALL_WORDS = new Set(["return", "await", "yield", "else", "throw", "case", "in", "is", "not", "and", "or", "when", "go", "defer", "new"]);
const CALL = /(?<![\w$.>:])(?:self\.|this\.|\$this->|self::|static::|cls\.)?([A-Za-z_$][\w$]*[!?]?)[ \t]*\(/g;

/** work units one followHelpers call may spend on call sites (1 + the argument text of each), before reading their
 *  arguments: a handler with very many or deeply nested calls stays linear; past it the route is over_budget. */
export const HELPER_WORK = 4 * 1024 * 1024;

/**
 * Request input handed to a same-file helper (XW8): `run_ping(host)`, `fetchPreview(url)`, `$this->lookup($id)`. Each
 * helper defined in the handler's own file and called with an argument that carries request input (or that reads the
 * request itself) is read with those parameters as input, the same checks as a handler body, and its own helper calls
 * are followed the same way: at most MAX_HELPERS bodies and MAX_HELPER_DEPTH deep (memoised per helper + parameters).
 * A tainted call past that budget lists the route as not fully checked ("over_budget"). A guard-like check in the
 * handler (an allow-list, a base-folder check) still makes a helper's SSRF / path hit Possible; a helper's own check
 * does too (no line given, as the check sits in the helper).
 * XW9: which arguments carry input is decided BEFORE any exit, so a tainted call is never dropped: arguments that
 * cannot be read, an argument no parameter takes (unless the last one is variadic), or a body that cannot be lined up
 * make the route over_budget; an overloaded name follows every candidate; destructured parameters take the input.
 */
function followHelpers(own: { res: SinkResult; ctx: HandlerCtx }, code: string, masked: string, lang: SinkLang, file: HelperFile): SinkResult {
  const ix = indexOf(file, lang);
  if (!ix || ix.byName.size === 0) return own.res;
  const R = RULES[lang];
  const out = new Map<SinkKind, SinkHit>(own.res.hits.map((h) => [h.kind, h]));
  let skipped = own.res.skipped, followed = 0, over = false, work = HELPER_WORK;
  const memo = new Set<string>();
  const merge = (h: SinkHit) => {
    const guardAt = h.kind === "ssrf" ? own.ctx.ssrfHintAt : h.kind === "path_traversal" ? own.ctx.pathHintAt : -1;
    const hit: SinkHit = guardAt >= 0 ? { kind: h.kind, weak: true, guardAt } : h.weak ? { kind: h.kind, weak: true } : { kind: h.kind };
    const cur = out.get(h.kind);
    if (!cur || (cur.weak && !hit.weak)) out.set(h.kind, hit);
  };
  const reads = (d: HelperDef, hMasked: string) => (d.reads ??= R.source.test(hMasked));
  const visit = (bodyCode: string, bodyMasked: string, ctx: HandlerCtx, depth: number, table: Int32Array = ctx.table) => {
    for (const m of bodyMasked.matchAll(CALL)) {
      if (work < 0) return;
      const defs = ix.byName.get(m[1]);
      if (!defs) continue;
      // a declaration, not a call: `def ping(`, `fun ping(`, `function ping(`, or a Java / C# `String ping(`
      const pre = bodyMasked.slice(Math.max(0, m.index! - 40), m.index!);
      if (/(?:^|[^\w$])(?:def|fn|func|function|fun)[ \t]+$/.test(pre)) continue;
      const word = /([A-Za-z_]\w*[>\]?]?)[ \t]+$/.exec(pre)?.[1];
      if (word && (lang === "jvm" || lang === "dotnet") && !CALL_WORDS.has(word)) continue;
      const open = m.index! + m[0].length - 1, end = table[open];
      // the work budget is charged before the arguments are read
      work -= 1 + (end > open ? end - open : Math.min(4000, bodyMasked.length - open));
      if (work < 0) { over = true; return; }
      const args = end > open ? callArgs(bodyCode, bodyMasked, open, table) : null;
      if (!args) {
        // arguments that cannot be read: if the call's text carries input, the route is not fully checked
        const e = Math.min(bodyMasked.length, open + 4000);
        if (ctx.carries({ code: bodyCode.slice(open, e), masked: bodyMasked.slice(open, e) })) over = true;
        continue;
      }
      if (site(defs, args, ctx, depth)) return;
    }
    // XW12 item 3: a Ruby call without brackets at a statement start (`run_ping params[:h]`)
    if (lang === "ruby") for (const m of bodyMasked.matchAll(RUBY_BARE)) {
      if (work < 0) return;
      const defs = ix.byName.get(m[1]);
      if (!defs) continue;
      const from = m.index! + m[0].length, to = rubyArgsEnd(bodyMasked, table, from);
      work -= 1 + (to > from ? to - from : Math.min(MULTI_CHARS, bodyMasked.length - from));
      if (work < 0) { over = true; return; }
      if (to < 0) {
        const e = Math.min(bodyMasked.length, from + MULTI_CHARS);
        if (ctx.carries({ code: bodyCode.slice(from, e), masked: bodyMasked.slice(from, e) })) over = true;
        continue;
      }
      const args: Call["args"] = [];
      let s = from;
      for (let i = from; i < to; i++) {
        const c = bodyMasked[i];
        if ((c === "(" || c === "[" || c === "{") && table[i] > i) i = table[i];
        else if (c === ",") { args.push({ code: bodyCode.slice(s, i), masked: bodyMasked.slice(s, i) }); s = i + 1; }
      }
      if (bodyMasked.slice(s, to).trim()) args.push({ code: bodyCode.slice(s, to), masked: bodyMasked.slice(s, to) });
      if (site(defs, args, ctx, depth)) return;
    }
    // XW13 item 4: an ambiguous first argument (`run_ping -h`) to a same-file name: listed when the rest of the line
    // carries input (never parsed further)
    if (lang === "ruby") for (const m of bodyMasked.matchAll(RUBY_AMBIG)) {
      if (work < 0) return;
      if (!ix.byName.has(m[1])) continue;
      const from = m.index! + m[0].length, nl = bodyMasked.indexOf("\n", from), e = Math.min(nl < 0 ? bodyMasked.length : nl, from + MULTI_CHARS);
      work -= 1 + (e - from);
      if (work < 0) { over = true; return; }
      if (ctx.carries({ code: bodyCode.slice(from, e), masked: bodyMasked.slice(from, e) })) over = true;
    }
    // XW12 item 2: a call inside a string template (`"${ping(h)}"`, `"#{ping(h)}"`, `f"{ping(h)}"`) is read as code
    for (const t of templates(bodyCode, bodyMasked, lang)) {
      if (work < 0) return;
      work -= 1 + t.code.length;
      if (work < 0) { over = true; return; }
      if (t.unsure) { if (ctx.carries(t)) over = true; continue; }
      visit(t.code, t.masked, ctx, depth, bracketTable(t.masked));
      if (work < 0) return;
    }
  };
  /** one call site: the same-file definitions of its name and its arguments; true = out of work (stop). */
  const site = (defs: HelperDef[], args: Call["args"], ctx: HandlerCtx, depth: number): boolean => {
    {
      const tainted = args.map((a) => ctx.carries(a));
      const anyTaint = tainted.some(Boolean);
      // a keyword argument: Python / Kotlin `name=`, Ruby `name:` (never a scoped `Foo::Bar`; XW11 item 1)
      const kws = args.map((a) => ((lang === "python" || lang === "jvm") ? /^\s*([A-Za-z_]\w*)\s*=(?!=)/.exec(a.masked)?.[1]
        : lang === "ruby" ? /^\s*([A-Za-z_]\w*):(?!:)/.exec(a.masked)?.[1] : undefined));
      // an overloaded name: every candidate whose parameters can take these arguments, a bodiless declaration (an
      // interface or abstract method) only when nothing else is there
      // an argument unpacked at the call (`*xs`, `**kw`, `...xs`, Go `xs...`): which parameter takes it is unknown
      const spread = args.map((a) => (lang === "js" || lang === "php" ? /^\s*\.\.\./ : lang === "go" ? /\.\.\.\s*$/ : lang === "python" || lang === "ruby" || lang === "jvm" ? /^\s*\*/ : /$^/).test(a.masked));
      const fits = (d: HelperDef) => { const p = paramsOf(file, ix, d, lang); return p.variadic || args.length <= p.names.length || kws.some(Boolean) || spread.some(Boolean); };
      let cands = defs.length === 1 ? defs : defs.filter(fits);
      // XW10 item 12: drop only candidates that certainly have no body (an interface / abstract declaration), and only
      // when another one is left; a body that merely cannot be lined up stays, so a tainted call to it is listed
      if (cands.length > 1) { const real = cands.filter((d) => bodyOf(file, ix, d, lang) || !d.decl); if (real.length) cands = real; }
      if (cands.length === 0) { if (anyTaint) over = true; return false; }
      for (const d of cands) {
        const params = paramsOf(file, ix, d, lang);
        const fed = new Set<string>();
        let lost = false, seeded = false;
        const take = (k: number) => { const p = params.names[k]; if (p && p.length) for (const n of p) fed.add(n); if (!p || !p.length || params.partial[k]) lost = true; };
        args.forEach((a, i) => {
          if (!tainted[i]) return;
          // XW10 item 13: an unpacked argument seeds every parameter; a keyword goes to its parameter, else to
          // **kwargs (a Python / Ruby rest) or a trailing variadic; a positional one at / after the variadic goes to it
          if (spread[i]) { if (!seeded) { seeded = true; params.names.forEach((_, k) => take(k)); if (params.names.length === 0) lost = true; } return; }
          const kw = kws[i];
          if (kw) {
            // XW13 item 3: Ruby never fills a positional parameter by keyword; with no keyword parameter and no
            // **opts, keywords arrive as one hash in the parameter after the positional arguments, else unsure
            if (params.hash >= 0) {
              if (args.filter((_, j) => !kws[j]).length === params.hash) take(params.hash);
              else if (params.rest >= 0) take(params.rest);
              else lost = true;
              return;
            }
            const k = params.names.findIndex((n) => n.includes(kw));
            if (k >= 0 && k !== params.rest && k !== params.kwrest) { fed.add(kw); if (params.partial[k]) lost = true; }
            else if (params.kwrest >= 0) take(params.kwrest);
            else if (lang !== "python" && params.rest >= 0) take(params.rest);
            else lost = true;
            return;
          }
          const k = params.rest >= 0 && i >= params.rest ? params.rest : i;
          if (k === params.kwrest || k >= params.names.length) lost = true;
          else take(k);
        });
        // XW13 item 7: defaults run in parameter order with the earlier ones in scope: a default carrying a fed name
        // or reading the request (`cmd = "ping " + h`) seeds its parameter for later defaults and the body (whether the
        // caller passed that argument is not checked: fail closed)
        params.dflt.forEach((dv, k) => {
          if (dv && k !== params.rest && k !== params.kwrest && carries(dv.code, dv.masked, fed, R, lang)) take(k);
        });
        if (lost) over = true; // input handed to an argument no parameter name takes (`arguments[0]`, an unreadable one)
        // XW11 item 3: a parameter's default expression runs with the fed parameters in scope (`o: String = ping(h)`):
        // read it like a helper body (same budget), before the body checks below, which may skip a bodiless type
        const dv = fed.size ? defaultsOf(file, ix, d, lang) : null;
        if (dv?.unsure) over = true; // an interpolated default that cannot be lined up: listed
        if (dv) {
          const dkey = `${d.at}:=${[...fed].sort().join(",")}`;
          if (!memo.has(dkey)) {
            if (depth >= MAX_HELPER_DEPTH || followed >= MAX_HELPERS) over = true;
            else {
              memo.add(dkey); followed++;
              // too large to read (the same cap as a body): listed, never passed
              if (dv.masked.length > MAX_HANDLER_BYTES) over = true;
              else {
                const r = sinksOnce(dv.code, dv.masked, lang, [...fed]);
                for (const h of r.res.hits) merge(h);
                if (r.res.skipped && !skipped) skipped = r.res.skipped;
                visit(dv.code, dv.masked, r.ctx, depth + 1);
                if (work < 0) return true;
              }
            }
          }
        }
        const body = bodyOf(file, ix, d, lang);
        // decision 24 Dec: a data carrier (a record / data class / type header with no body) stores values; nothing in it
        // can reach a sink, so it is not followed and does not make the route Not assessed
        // a call in the header after the parameter list (`: Base(host)`, C# `: base(h)`) runs code this reader does not
        // follow: a tainted constructor call is then listed, never passed quietly
        if ((d.type || d.decl || body) && fed.size && headerCalls(file, ix, d, body)) over = true;
        if (!body && d.decl && d.type) continue;
        if (!body) { if (fed.size || lost) over = true; continue; }
        // an empty type body (`record R(String id) {}`), or a constructor / method that only assigns fields: no call in
        // it, so nothing can reach a sink (not followed, not counted against the helper budget). Read once per definition
        // over `code`, so a call inside a string template counts.
        if ((lang === "jvm" || lang === "dotnet") && body.brace >= 0 && (d.inert ??= !/[\w$>\]?)][ \t]*\(|`/.test(file.code.slice(body.brace + 1, body.end - 1)))) continue;
        const hCode = file.code.slice(body.start, body.end), hMasked = file.masked.slice(body.start, body.end);
        if (fed.size === 0 && !reads(d, hMasked)) continue;
        const key = `${d.at}:${[...fed].sort().join(",")}`;
        if (memo.has(key)) continue;
        if (depth >= MAX_HELPER_DEPTH || followed >= MAX_HELPERS) { over = true; continue; }
        memo.add(key); followed++;
        const r = sinksOnce(hCode, hMasked, lang, [...fed]);
        for (const h of r.res.hits) merge(h);
        if (r.res.skipped && !skipped) skipped = r.res.skipped;
        visit(hCode, hMasked, r.ctx, depth + 1);
        if (work < 0) return true;
      }
    }
    return false;
  };
  visit(code, masked, own.ctx, 0);
  if (over && !skipped) skipped = "over_budget";
  return { hits: [...out.values()], ...(skipped ? { skipped } : {}) };
}
