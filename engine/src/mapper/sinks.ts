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
import { preparePhp } from "./lang/php/source.ts";
import { prepareGo } from "./lang/go/source.ts";
import { prepareRust } from "./lang/rust/source.ts";
import { definedNames, isSafeBuiltin } from "./builtins.ts";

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
    source: /\brequest\.getParameter\s*\(|\brequest\.getHeader\s*\(|\b\w+\.(?:pathVariables?|queryParams?|bodyToMono|bodyToFlux|multipartData)\s*\(|\b(?:request|req|serverRequest|r)\.(?:params?|body|headers|cookies|formData)\s*\(|\bcall\.(parameters|receive\w*|request\.queryParameters)\b/,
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

/** A parameter whose declared type alone rules out a path in it. In Python only FastAPI reads the annotation (`typed`);
 *  Flask and Django convert by the route's own `<int:id>` (`scalars`) and ignore it. The framework refuses the request when the value is not
 *  a number, a UUID or a yes / no. A union with str, or a type we do not know, is not one of them. */
const SCALAR_PARAM: Partial<Record<SinkLang, RegExp>> = {
  python: /^\w+\s*:\s*(?:int|float|bool|(?:uuid\.)?UUID[1-8]?|(?:Optional\s*\[\s*)(?:int|float|bool|(?:uuid\.)?UUID[1-8]?)\s*\]|(?:int|float|bool|(?:uuid\.)?UUID[1-8]?)\s*\|\s*None)\s*(?:=|$)/,
  dotnet: /^(?:\[[^\]]*\]\s*)*(?:int|long|short|byte|uint|ulong|bool|double|float|decimal|(?:System\.)?Guid|DateTime|DateTimeOffset)\??\s+[A-Za-z_]\w*\s*(?:=.*)?$/,
  jvm: /\b(?:int|long|short|boolean|double|float|Integer|Long|Short|Boolean|Double|Float|UUID)\s+[A-Za-z_]\w*$|\b[A-Za-z_]\w*\s*:\s*(?:Int|Long|Short|Boolean|Double|Float|UUID)\??$/,
};
/** `file_name: ImageType` where the handler's own file says `class ImageType(StrEnum)`: only the listed values get in. */
function enumParam(m: string, file: HelperFile | undefined): boolean {
  const t = /^\w+\s*:\s*([A-Z]\w{0,80})\s*(?:=|$)/.exec(m)?.[1];
  if (!t || !file) return false;
  for (const c of file.masked.matchAll(/^class[ \t]+(\w+)[ \t]*\(([^()\n]{0,200})\)[ \t]*:/gm)) if (c[1] === t) return /(?:^|[\s,.])(?:Str|Int)?Enum\s*(?:,|$)/.test(c[2]);
  return false;
}

/** Handler parameters a framework fills from the request: FastAPI / Flask path params, Spring @RequestParam etc. */
function inputParams(code: string, masked: string, lang: SinkLang, confirm?: CutMode["confirmPath"]): string[] {
  // the signature's "(", after any leading annotations (@GetMapping("/x")) or attributes ([HttpGet("x")])
  const lead = /^(?:\s*(?:@[\w.]+(?:\s*\([^()]{0,2000}\))?|\[[^\]]{0,2000}\]))*/.exec(masked)![0].length;
  const open = masked.indexOf("(", lead);
  if (open < 0 || open > lead + 2000) return [];
  const args = callArgs(code, masked, open) ?? [];
  const out: string[] = [];
  for (const a of args) {
    const m = a.masked.trim();
    if (/\b(Depends|Security|Inject|Autowired|FromServices)\b|:\s*(Session|AsyncSession|Request|HttpRequest|WebSocket|BackgroundTasks|Response)\b/.test(m)) continue;
    if (confirm && ((SCALAR_PARAM[lang]?.test(m) && (lang !== "python" || confirm.typed)) || (!!confirm.scalars && confirm.scalars.split(",").includes(/^\w*/.exec(m)![0])) || (lang === "python" && confirm.typed && enumParam(m, confirm.file)))) continue;
    let name: string | undefined;
    if (lang === "python") name = /^\*{0,2}([A-Za-z_]\w*)/.exec(m)?.[1];
    else if (lang === "rust") name = /^(?:mut\s+)?(?:Query|Path|Json|Form)\s*\(\s*(?:mut\s+)?([A-Za-z_]\w*)\s*\)/.exec(m)?.[1] ?? (/^(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*(?:web::)?(?:Query|Path|Json|Form)\b/.exec(m)?.[1]);
    else if (lang === "jvm") name = /@(?:RequestParam|PathVariable|RequestBody|RequestHeader|QueryParam|PathParam|FormParam)\b[\s\S]*?\b([A-Za-z_]\w*)\s*(?::[^,]*)?$/.exec(m)?.[1] ?? (/^(?:final\s+)?String\s+([A-Za-z_]\w*)$/.exec(m)?.[1]);
    else if (lang === "dotnet") name = /^(?:\[(?:From(?:Query|Body|Route|Form|Header)|AsParameters)[^\]]*\]\s*)?(?:string|int|long|Guid|[A-Z]\w*Dto|[A-Z]\w*Request|IQueryCollection|IFormCollection)\??\s+([A-Za-z_]\w*)\s*(?:=.*)?$/.exec(m)?.[1];
    // XW38: C# names its parameter types, so the type alone says what is input: a minimal-API `(HttpRequest req)` (or a
    // `PingRequest request` DTO) is input whatever it is called (the untyped-language NOT_INPUT names dropped `req`,
    // `request`, `r`, `ctx`: `req.Query["host"]` reached a sink with no hit and no listing)
    if (name && (lang === "dotnet" || !NOT_INPUT.has(name))) out.push(name);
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
/** PHP `"${h}"` is the variable `$h` (the name is kept without its `$`); `"${h['x']}"` is an element of `$h` (0.2.8
 *  item 10). */
const PHP_BRACE_VAR = /\$\{\s*([A-Za-z_]\w*)\s*(?=[\[}])/g;
/** 0.2.8 item 10: a request superglobal read inside interpolated text (`"$_GET[h]"`, `"{$_GET['h']}"`,
 *  `"${_GET['h']}"`, a backtick body): the masked text blanks a literal's body, so the raw text is read for it. */
const PHP_STR_SOURCE = /\$_(?:GET|POST|REQUEST|COOKIE)\b|\$\{\s*_(?:GET|POST|REQUEST|COOKIE)\s*[\[}]/;
/** Does this text read the request itself? (a request read outside strings, or a PHP superglobal read inside
 *  interpolated text). 0.2.8 item 13: the one test every sibling path uses (carries, the SQL walk, the helper follower,
 *  the path check), so a read one path sees is never missed by another. */
function readsRequest(code: string, masked: string, R: Rules, lang: SinkLang): boolean {
  return R.source.test(masked) || (lang === "php" && PHP_STR_SOURCE.test(code));
}
const KT_TEMPLATE = /\$([A-Za-z_]\w*)/g;

/** The tainted names an expression uses: one pass over its identifiers (masked: outside strings) and its
 *  interpolations (code: a template, f-string, "#{}", PHP "$x" or C# $"{x}"); Set lookups, so it stays linear. */
function usedTaint(code: string, masked: string, taint: ReadonlySet<string>, lang: SinkLang): string[] {
  const out: string[] = [];
  if (taint.size === 0) return out;
  for (const m of masked.matchAll(TOKEN)) if (taint.has(m[0])) out.push(m[0]);
  for (const m of code.matchAll(INTERP)) if (taint.has(m[1])) out.push(m[1]);
  if (lang === "php") {
    for (const m of code.matchAll(PHP_VAR)) if (taint.has(m[0])) out.push(m[0]);
    for (const m of code.matchAll(PHP_BRACE_VAR)) if (taint.has("$" + m[1])) out.push("$" + m[1]);
  }
  // Kotlin string templates without braces ("ping -c 1 $host")
  if (lang === "jvm") for (const m of code.matchAll(KT_TEMPLATE)) if (taint.has(m[1])) out.push(m[1]);
  return out;
}

/** Does this expression carry request input? (a request read, or a tainted name). */
function carries(code: string, masked: string, taint: ReadonlySet<string>, R: Rules, lang: SinkLang): boolean {
  return readsRequest(code, masked, R, lang) || usedTaint(code, masked, taint, lang).length > 0;
}

/** 0.2.8 item 11: a compound write (`$c .= $h`, `c += h`, `$c ??= $h`, `c |= h`) carries its right-hand side into the
 *  name it writes. Only for taint (the name keeps what it held, so these are never "set" events: argv reading, file-name
 *  cleaning and the SQL walk keep their own lists). Numeric-only operators (`-=`, `*=`, `/=`, `%=`, `<<=`) are left out. */
/** 0.2.8 item 15: a line break may follow the operator (`$c .=\n $h`), and the right-hand side is read to the end of
 *  its statement (stmtEnd), continued lines included (`$c .= 'x' .\n $h`). */
const COMPOUND = /(?<![\w$.])(\$?[A-Za-z_]\w*)[ \t]*(?:\.|\+|\?\?|\|\||&&|\||&|\^)=(?![=>])\s*/g;
/** the same write, only where a chain link stands (`$a .= $b .= $h`: `$b .=` right after `$a .=`). */
const COMPOUND_LINK = new RegExp(COMPOUND.source, "y");
/** 0.2.9 item 2: `cut` = the right-hand side was read only in part (the line / char cap), so the name it writes is unsure. */
type Write = { lhs: string; code: string; masked: string; cut: boolean };
/** 0.2.9 item 3: a chain (`$a .= $b .= $h;`, `a += b += h`) writes every target in it: each link's right-hand side runs
 *  from its own operator: the last link's to the one statement end (walked once for the whole chain), an earlier
 *  link's to the next link's right-hand side (it takes the next target's new value), so a chain of any length is linear.
 *  0.2.9 item 4: the next write is looked for from the start of the last right-hand side, not after it, so a write
 *  nested in it (a multi-line callback: `out += xs.map(function () { c += h; .. })`) is recorded too. Overlapping walks
 *  share one work budget (4 characters per character of text, plus 100,000): past it every later write is recorded as
 *  cut (its name unsure: listed when it reaches a sink), never skipped, so floods stay linear. */
function compoundWrites(code: string, masked: string, lang?: SinkLang): Write[] {
  const out: Write[] = [];
  const work = { budget: 4 * masked.length + 100_000 };
  COMPOUND.lastIndex = 0;
  for (let m: RegExpExecArray | null; (m = COMPOUND.exec(masked)); ) {
    const lhs = [m[1]], starts = [m.index + m[0].length];
    for (let n: RegExpExecArray | null; (COMPOUND_LINK.lastIndex = starts[starts.length - 1], n = COMPOUND_LINK.exec(masked)); ) {
      lhs.push(n[1]); starts.push(n.index + n[0].length);
    }
    const last = starts[starts.length - 1];
    // XW36B (REVIEW-AUTO-XW36 item 1): the walk starts at the LAST link's right-hand side (only `name op=` and blanks
    // stand between links, found by the sticky COMPOUND_LINK), so neither the line / char cap nor the budget can stop it
    // before a link; the chain's own length is charged to the budget first. Every link is recorded, cut or not.
    work.budget -= last - starts[0];
    if (work.budget < 0) for (const l of lhs) out.push({ lhs: l, code: "", masked: "", cut: true });
    else {
      const { end, cut } = stmtEnd(masked, last, lang, work);
      // the last link first: its right-hand side runs to the statement end; every earlier link's is only the text up
      // to the next link's own right-hand side (the next target's name: it takes that target's new value), so a chain
      // costs its length once and one taint pass carries input from the last link to the first
      for (let k = lhs.length - 1; k >= 0; k--) {
        const e = k === lhs.length - 1 ? end : starts[k + 1];
        if (e > starts[k] || cut) out.push({ lhs: lhs[k], code: code.slice(starts[k], e), masked: masked.slice(starts[k], e), cut });
      }
    }
    COMPOUND.lastIndex = last;
  }
  return out;
}

/** 0.2.9 item 1: the ONE continuation test of the statement walker (walkStmt, used by compound writes, the SQL walk's
 *  span and the handler's per-use statements): does the line break between the last non-blank character before it (at `b`, none when b < from) and the
 *  first one after it (at `f`, none when f >= lim) continue the statement? PHP: always (a PHP statement ends only at a
 *  top-level `;`, a `?>` close tag, which preparePhp writes as `;`, or a closer never opened). Elsewhere a trailing
 *  operator (`+ - * % ^ . | & = < , ( \`, `=>`, a ternary `?` / `:`, `??`) or a leading `+ . | & ? :` / `->` continues
 *  it. Never a trailing `!` (Ruby `save!`, Kotlin `x!!`, TypeScript `x!`), `/` (a regex literal's end) or a bare `>`;
 *  never a postfix `++` / `--`, a leading `..` (a range or spread) or `::`; on Ruby, Rust and the JVM pack a trailing
 *  `?` continues only when it stands apart (`x ?`), never attached (`empty?`, `f()?`, Kotlin `String?`); a trailing `:`
 *  never on Python (a block header). PHP statements are bounded by MULTI_CHARS only: every line break continues them,
 *  so a line cap would cut any long heredoc or multi-line string (a parameterised query listed for nothing). */
function continues(masked: string, b: number, f: number, from: number, lim: number, lang?: SinkLang): boolean {
  if (lang === "php") return true;
  const prev = b >= from ? masked[b] : "", next = f < lim ? masked[f] : "";
  if (prev) {
    const before = b > from ? masked[b - 1] : "";
    if (/[.|\\,(&=<*%^]/.test(prev)) return true;
    if ((prev === "+" || prev === "-") && before !== prev) return true;
    if (prev === ">" && before === "=") return true;
    // a ternary `?` stands apart (`x ?`); one attached to a word or `)` is Ruby `empty?`, Kotlin `String?`, Rust `f()?`
    if (prev === "?" && ((before === " " || before === "\t") || (lang !== "ruby" && lang !== "rust" && lang !== "jvm"))) return true;
    if (prev === ":" && lang !== "python") return true;
  }
  if (next) {
    const after = f + 1 < lim ? masked[f + 1] : "";
    if (next === "." ? after !== "." : next === ":" ? after !== ":" : /[+|&?]/.test(next)) return true;
    if (next === "-" && after === ">") return true;
  }
  return false;
}

/** 0.2.9 items 1, 5: the ONE statement walker. Its callers (compound writes' stmtEnd, the SQL walk's span, the
 *  handler's per-use statements) share it and the one continuation test (continues()); only their bounds differ, and
 *  those are explicit options. Walks masked text (strings are blanked) from `from` to the exclusive end of the
 *  statement: a top-level `;`, a closer never opened (only `}` when `expr` is false: the statement holding a use goes
 *  on past the call it sits in), or a line break that does not continue it. Line breaks inside brackets never end it.
 *  `cut` = it stopped at a bound (MULTI_CHARS, MULTI_LINES except on PHP, a bracket that never closes, the work budget),
 *  not at the statement's real end; the end of the text is not a cut. `over` = the shared work budget ran out. */
interface WalkOpts {
  /** an unopened `)` / `]` ends it (the end of an expression); else only an unopened `}` (the end of a block) does */
  expr: boolean;
  /** no MULTI_CHARS cap before the first line break (a compound write's first line is read whole, as the old one-line
   *  rule did: FIX-LIST-XW17 item 2); else the cap runs from `from`. Only without `table` (a jump would hide the break). */
  firstLine?: boolean;
  /** the bracket table: a bracket is jumped (one step) when it closes inside the window, else the walk is cut */
  table?: Int32Array;
  /** a work budget shared by several walks, one unit per character walked: past it the walk stops (cut and over) */
  work?: { budget: number };
  /** statement mode (XW36B, REVIEW-AUTO-XW36 items 2-4): what the brace at this offset opens (braceKind): a `{`, or a
   *  `}` whose `{` the caller looks up. Without it every unopened `}` ends the statement and no `{..}` is a control body. */
  kind?: (at: number) => BraceKind;
  /** the use is a write (`args[1] = {..}`): a `{` after it is never taken as a control body */
  write?: boolean;
}

/** XW36B: what a `{` opens, read from the text before it. `control` = a control-structure body (`if (..) {`, `for (..)
 *  {`, `else {`, `try {`, Go / Rust `if x {`): its `}` ends a statement. `expr` = an object / hash / initializer
 *  literal, a closure or lambda body, a `match` arm list, PHP `->{..}`: the expression around it goes on. `unknown` =
 *  neither could be told (a method body, a call with a trailing block): the statement reads on and is cut (listed). */
type BraceKind = "control" | "expr" | "unknown";
const CONTROL_HEAD = /^(?:if|elseif|for|foreach|while|switch|catch|using|lock|fixed|synchronized|unless|until)$/;
const EXPR_HEAD = /^(?:function|fn|func|use|match|lambda|proc|when)$/;
const BLOCK_WORD = /^(?:else|do|try|finally|loop|unsafe|checked|unchecked)$/;
const EXPR_WORD = /^(?:return|yield|await|throw|new|in|of|case|match|default|then)$/;
/** Go / Rust headers carry no parentheses: the line holding the `{` starts with a control keyword. */
const GO_RS_HEAD = /^\s*(?:\}\s*)?(?:else\s+)?(?:if|for|while|switch|select|loop)\b/;
/** look-back bound of braceKind (blanks and words before a brace): past it the kind is unknown, so floods stay linear */
const KIND_BACK = 200;
function braceKind(masked: string, open: number, rev: Int32Array, lang: SinkLang): BraceKind {
  // Ruby braces are always blocks (closures) or hashes; its control structures use keywords and `end`
  if (lang === "ruby") return "expr";
  const stop = Math.max(0, open - KIND_BACK);
  if (lang === "go" || lang === "rust") {
    let s = open - 1; while (s >= stop && masked[s] !== "\n" && masked[s] !== ";" && masked[s] !== "{") s--;
    if (s >= stop || stop === 0) { if (GO_RS_HEAD.test(masked.slice(s + 1, open))) return "control"; }
  }
  let q = open - 1; while (q >= stop && /\s/.test(masked[q])) q--;
  if (q < 0) return "control";
  if (q < stop) return "unknown";
  const c = masked[q];
  const wordBefore = (e: number): string => { let s = e; while (s >= stop && s > e - 64 && /[\w$]/.test(masked[s])) s--; return masked.slice(s + 1, e + 1); };
  if (c === ")") {
    const p = rev[q];
    if (p < 0) return "unknown";
    let w = p - 1; while (w >= stop && w > p - 64 && (masked[w] === " " || masked[w] === "\t")) w--;
    const word = wordBefore(w);
    if (CONTROL_HEAD.test(word)) return "control";
    if (EXPR_HEAD.test(word)) return "expr";
    // `function name(..) {` (a named function expression) and `-> (..) {`
    if (word && /\bfunction\s+$/.test(masked.slice(Math.max(stop, w - word.length - 12), w - word.length + 1))) return "expr";
    return "unknown";
  }
  if (c === ";" || c === "{" || c === "}") return "control";
  if (/[\w$]/.test(c)) {
    const word = wordBefore(q);
    if (BLOCK_WORD.test(word)) return "control";
    if (EXPR_WORD.test(word)) return "expr";
    // `new Foo {` / `T{..}` initializers and composite / struct literals
    if (lang === "dotnet" || lang === "jvm" || lang === "go" || lang === "rust") return "expr";
    return "unknown";
  }
  // after `( , = : [ ? => -> | & + .` and the like: a literal, a lambda body or PHP `->{..}`
  if (/[(\[,=:?>|&+\-*%!<^~.\]]/.test(c)) return "expr";
  return "unknown";
}
function walkStmt(masked: string, from: number, lang: SinkLang | undefined, o: WalkOpts): { end: number; cut: boolean; over?: boolean } {
  // with firstLine the cap is set at the first line break, found in the same pass (no look-ahead search), so a flood of
  // one-line statements stays linear
  const first = !!o.firstLine && !o.table, work = o.work;
  let lim = first ? masked.length : Math.min(masked.length, from + MULTI_CHARS), capped = !first, depth = 0, lines = 0;
  // statement mode (expr false): `outer` = the bracket opened at depth 0 and `ctl` = it is a control-structure body
  // (o.kind, never after a write); `block` = such a body has closed (`if ($cmd) { .. }`) and nothing but blanks followed
  // its `}` on that line: the next line break ends the statement (PHP included) unless the next line continues an
  // expression. `unsure` = an unopened `}` whose `{` could not be told (XW36B): read on, and the walk is cut.
  let outer = "", ctl = false, block = false, unsure = false;
  for (let i = from; i < lim; i++) {
    if (work && --work.budget < 0) return { end: Math.min(lim, i + 1), cut: true, over: true };
    const ch = masked[i];
    if (ch === "\n" && !capped) { capped = true; lim = Math.min(masked.length, i + MULTI_CHARS); }
    if (block && ch !== "\n" && ch !== " " && ch !== "\t" && ch !== "\r") block = false;
    if (ch === "(" || ch === "[" || ch === "{") {
      if (!o.table) {
        if (depth++ === 0) { outer = ch; ctl = ch === "{" && !o.expr && !o.write && !!o.kind && o.kind(i) === "control"; }
        continue;
      }
      const j = o.table[i];
      if (j > i && j < lim) { i = j; continue; }
      return { end: lim, cut: true };
    }
    if (ch === ")" || ch === "]" || ch === "}") {
      if (depth > 0) { if (--depth === 0 && ctl) block = true; }
      else if (o.expr) return { end: i, cut: false };
      else if (ch === "}") {
        // XW36B (REVIEW-AUTO-XW36 item 2): only a control body's `}` ends the statement; an object literal, closure or
        // match closing around the use (`fill({ list: args }, h)`) leaves the expression around it to read on
        const k = o.kind ? o.kind(i) : "control";
        if (k === "control") return { end: i, cut: unsure };
        if (k === "unknown") unsure = true;
      }
    } else if (ch === ";" && depth === 0) return { end: i, cut: unsure };
    else if (ch === "\n" && depth === 0) {
      let b = i - 1; while (b >= from && (masked[b] === " " || masked[b] === "\t" || masked[b] === "\r")) b--;
      let f = i + 1; while (f < lim && (masked[f] === " " || masked[f] === "\t" || masked[f] === "\r" || masked[f] === "\n")) f++;
      // XW36B item 4: after a control body, end here unless the next line continues an expression (. + ? -> | & ;)
      if (block && !(f < lim && (/[.+?|&;]/.test(masked[f]) || (masked[f] === "-" && masked[f + 1] === ">")))) return { end: i, cut: unsure };
      block = false;
      if (!continues(masked, b, f, from, lim, lang)) return { end: i, cut: unsure };
      if (++lines > MULTI_LINES && lang !== "php") return { end: i, cut: true };
      if (work) work.budget -= f - i;
      i = f - 1;
    }
  }
  // statement mode: a control body opened at depth 0 that runs past the window ends there, not cut (the use's own
  // expression was read whole; only the block after it is long), as the walk before 0.2.9 item 5 did. Any other `{..}`
  // (an object literal, a closure, a match) running past the window is a cut (XW36B item 3).
  if (depth > 0 && ctl) return { end: lim, cut: unsure };
  return { end: lim, cut: lim < masked.length || depth > 0 || unsure };
}

/** Exclusive end of the expression statement starting at `from` (a compound write's right-hand side): walkStmt with
 *  the first line read whole, then MULTI_CHARS / MULTI_LINES; `cut` = 0.2.9 item 2. */
function stmtEnd(masked: string, from: number, lang?: SinkLang, work?: { budget: number }): { end: number; cut: boolean } {
  return walkStmt(masked, from, lang, { expr: true, firstLine: true, work });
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

/** 0.2.9 item 2: one handler check, shared by every text it reads (templates, helper bodies). sawCut = a compound write
 *  was cut at a bound and the name it writes is not otherwise input (in a text that has input at all); cutIsInput = the
 *  second, shadow reading that takes such names as input, to see whether they reach a sink (handlerSinks). */
interface CutMode { cutIsInput: boolean; sawCut: boolean; confirmPath?: { file?: HelperFile; unread?: boolean; typed?: boolean; scalars?: string } }

function taintedNames(code: string, masked: string, assigns: Assign[], R: Rules, lang: SinkLang, seed?: readonly string[], mode?: CutMode): Set<string> {
  // a helper body (XW8) starts from the parameters its caller fed request input to, never from its own signature
  const taint = new Set<string>(seed ?? (R.paramsAreInput ? inputParams(code, masked, lang, mode?.confirmPath) : []));
  const writes = compoundWrites(code, masked, lang);
  const named = (n: string) => IDENT.test(n) || (lang === "php" && /^\$\w+$/.test(n));
  // a cut write can only hide input when the text has some (a request read, or a name that holds input to start with)
  const cutAsInput = !!mode?.cutIsInput && writes.some((w) => w.cut) && (taint.size > 0 || readsRequest(code, masked, R, lang));
  const record = lang === "python" && !!mode?.confirmPath;
  const sameFile = record && mode!.confirmPath!.file?.masked.includes(masked) ? mode!.confirmPath!.file : undefined; // a helper of another file has its own names
  for (let pass = 0; pass < 3; pass++) {
    const before = taint.size;
    for (const w of writes) if (!taint.has(w.lhs) && named(w.lhs) && ((w.cut && cutAsInput) || carries(w.code, w.masked, taint, R, lang))) taint.add(w.lhs);
    for (const a of assigns) {
      if (!a.lhs || !carries(a.rhsCode, a.rhsMasked, taint, R, lang)) continue;
      if (record && isRecord(a.rhsMasked, sameFile)) continue;
      // the value a method of another object hands back (`self.service.render(name)`): this reader does not see how the
      // input is used there, so the path is neither found nor cleared: the route is listed as not fully checked
      if (record && SERVICE_CALL.test(a.rhsMasked) && wholeCall(a.rhsMasked)) { mode!.confirmPath!.unread = true; continue; }
      const names = a.lhs.startsWith("{") || a.lhs.startsWith("[")
        ? a.lhs.slice(1, -1).split(",").map((p) => p.split("=")[0].split(":").pop()!.replace(/\.\.\./, "").trim())
        : a.lhs.split(",").map((p) => p.trim());
      // NOT_INPUT names only handler PARAMETERS (req, ctx, session...): a variable assigned from input is input, whatever
      // its name (`const { state } = req.query`)
      for (const n of names) if (((IDENT.test(n) || (lang === "php" && /^\$\w+$/.test(n))) && n !== "err")) taint.add(n);
    }
    if (taint.size === before) break;
  }
  if (mode && !mode.cutIsInput && writes.some((w) => w.cut && named(w.lhs) && !taint.has(w.lhs))
    && (taint.size > 0 || readsRequest(code, masked, R, lang))) mode.sawCut = true;
  return taint;
}

/** A stored record looked up by the input (`repo.get_one(item_id)`, `Doc.query.get_or_404(id)`), or a helper of the
 *  handler's own file that returns one: what the record holds comes from the data store, not from the request. The call
 *  must be the whole right-hand side; `open_by(id).read()` or a plain helper that builds a name is not a lookup. */
const LOOKUP = /^\s*(?:await\s+)?[\w.]*(?:\.(?:get_one|get_or_404|first_or_404|one_or_404|find_one|scalar_one|scalar_one_or_none|one_or_none)|(?<![\w.])get_object_or_404)\s*\(/;
const SERVICE_CALL = /^\s*(?:await\s+)?self\.\w+\.(?!(?:join|joinpath|format|get|pop|path|resolve|strip|replace)\b)\w+\s*\(/;
function wholeCall(masked: string): boolean {
  const o = masked.indexOf("(");
  if (o < 0) return false;
  let d = 0;
  for (let i = o; i < masked.length; i++) { if (masked[i] === "(") d++; else if (masked[i] === ")" && --d === 0) return masked.slice(i + 1).trim() === ""; }
  return false;
}
function isRecord(rhsMasked: string, file: HelperFile | undefined): boolean {
  if (!wholeCall(rhsMasked)) return false;
  if (LOOKUP.test(rhsMasked)) return true;
  const h = /^\s*(?:await\s+)?(?:self\.)?([a-z_]\w{0,80})\s*\(/.exec(rhsMasked)?.[1];
  if (!h || !file) return false;
  const defs = [...file.masked.matchAll(/^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(/gm)].filter((d) => d[2] === h);
  if (defs.length !== 1) return false;
  // the helper's body: up to the next line that starts at its own depth or further out
  const at = defs[0].index!, indent = defs[0][1].length;
  const lines = file.masked.slice(at, at + 8000).split("\n");
  let n = 1;
  while (n < lines.length && (!lines[n].trim() || /^[ \t]*/.exec(lines[n])![0].length > indent || /^\s*\)/.test(lines[n]))) n++;
  const body = lines.slice(1, n).join("\n");
  const rets = [...body.matchAll(/^[ \t]*return\b[ \t]*([^\n]*)$/gm)].map((m) => m[1].trim());
  if (rets.length === 0) return false;
  return rets.every((v) => {
    if (v === "None" || (LOOKUP.test(v) && wholeCall(v))) return true;
    if (!IDENT.test(v)) return false;
    const sets = [...body.matchAll(new RegExp(`^[ \\t]*${v}[ \\t]*(?::[^=\\n]{1,80})?=(?!=)[ \\t]*([^\\n]*)$`, "gm"))].map((m) => m[1]);
    return sets.length > 0 && sets.every((x) => LOOKUP.test(x) && wholeCall(x));
  });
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

/** Go: functions of a file that answer an error unless their text matches a pattern of letters, digits and "_" from its
 *  first to its last character: `if !name.MatchString(s) { return fmt.Errorf(..) }; return nil`. What passes one of them
 *  cannot carry SQL. Nothing else is read into it: another statement, another character or an open end, and it is none. */
const GO_PLAIN = new WeakMap<HelperFile, ReadonlySet<string>>();
function plainTextChecks(file: HelperFile | undefined): ReadonlySet<string> {
  const none: ReadonlySet<string> = new Set();
  if (!file || !file.code.includes("MustCompile")) return none;
  const hit = GO_PLAIN.get(file);
  if (hit) return hit;
  const pats = new Map<string, number>(), out = new Set<string>();
  for (const m of file.code.matchAll(/(?<![\w.])(\w+)\s*:?=\s*(regexp\.MustCompile\(\s*[`"]\^(?:\[(?:[a-zA-Z0-9]-[a-zA-Z0-9]|[a-zA-Z0-9_])+\](?:[+*]|\{\d+(?:,\d*)?\})?)+\$[`"]\s*\))?/g)) pats.set(m[1], (pats.get(m[1]) ?? 0) + (m[2] ? 1 : 100)); // set twice, or to anything else: not one
  for (const m of file.code.matchAll(/\bfunc\s+(\w+)\s*\(\s*(\w+)\s+string\s*\)\s*error\s*\{\s*if\s+!(\w+)\.MatchString\(\s*(\w+)\s*\)\s*\{\s*return\s+(?!nil\b)[^{}]{1,300}\}\s*return\s+nil\s*\}/g)) if (m[2] === m[4] && pats.get(m[3]) === 1) out.add(m[1]);
  GO_PLAIN.set(file, out);
  return out;
}
/** the names such a function has passed before the first SQL call, at the top of the body, and that are never set again. */
function plainNames(masked: string, file: HelperFile | undefined, R: Rules, ctx: HandlerCtx): Set<string> {
  const out = new Set<string>(), fns = plainTextChecks(file);
  if (!fns.size) return out;
  const first = masked.search(R.sqlCalls);
  R.sqlCalls.lastIndex = 0;
  for (const m of masked.matchAll(/\bif\s+(\w+)\s*:=\s*(\w+)\(\s*(\w+)\s*\)\s*;\s*(\w+)\s*!=\s*nil\s*\{\s*return\b[^{};]{0,200}\}/g)) {
    if (m[1] !== m[4] || !fns.has(m[2]) || first < 0 || m.index! > first) continue;
    let d = /^\s*(?:func\b|\{)/.test(masked) ? -1 : 0;
    for (let i = 0; i < m.index!; i++) if (masked[i] === "{") d++; else if (masked[i] === "}") d--;
    if (d === 0 && !ctx.assigns.some((a) => a.lhs.split(",").some((x) => x.trim() === m[3])) && !new RegExp(`&\\s*${m[3]}\\b|\\b${m[3]}\\s*[-+]?=(?!=)`).test(masked)) out.add(m[3]);
  }
  return out;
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
/** Go: `"https://images.example.com/" + name`: the "/" ends the host, so what follows can pick a page there, no other host. */
const FIXED_HOST = /^\s*"https?:\/\/[A-Za-z0-9.-]+(?::\d+)?\/[^"]*"\s*\+/;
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
  readonly mode: CutMode;
  constructor(code: string, masked: string, R: Rules, lang: SinkLang, seed?: readonly string[], mode: CutMode = { cutIsInput: false, sawCut: false }) {
    this.code = code; this.masked = masked; this.R = R; this.lang = lang; this.mode = mode;
    this.table = bracketTable(masked);
    this.assigns = assignsOf(code, masked, lang, this.table);
    this.taint = taintedNames(code, masked, this.assigns, R, lang, seed, mode);
    this.pathHintAt = PATH_HINT.exec(masked)?.index ?? -1;
    this.ssrfHintAt = SSRF_HINT.exec(masked)?.index ?? -1;
    this.useWork.budget = 4 * masked.length + 100_000;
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
  private uses = new Map<string, { pos: number[]; n: number[]; c: number[]; wn: number[]; wc: number[]; x: number[]; wx: number[] }>();
  /** the name's appearances that are not bare command-call arguments, with prefix sums: n = count, c = carries
   *  request input (to the end of its statement), wn / wc = the same for write-looking ones only. A ProcessStartInfo
   *  `.ArgumentList.Add(..)` is argv and never changes the program, so it is not counted. x / wx (0.2.9 item 5): the
   *  same for statements read only in part (cut) that carry nothing in the part read: unsure, so the route is listed. */
  private otherUses(v: string) {
    let u = this.uses.get(v);
    if (u) return u;
    const pos = this.occurrences(v).filter((p) => !this.sinkArgs.has(p)
      && !/^\s*\.\s*ArgumentList\s*\.\s*Add\s*\(/.test(this.masked.slice(p + v.length, p + v.length + 40)));
    u = { pos, n: [0], c: [0], wn: [0], wc: [0], x: [0], wx: [0] };
    for (let k = 0; k < pos.length; k++) {
      const p = pos[k];
      const write = /^\s*(?:[.[]|[-+*/%|&^]?=(?!=)|<<)/.test(this.masked.slice(p + v.length, p + v.length + 4)) ? 1 : 0;
      const { end: e, cut } = this.stmtEnd(p, write === 1);
      const carry = this.carries({ code: this.code.slice(p, e), masked: this.masked.slice(p, e) }) ? 1 : 0, unsure = cut && !carry ? 1 : 0;
      u.n.push(k + 1); u.c.push(u.c[k] + carry); u.wn.push(u.wn[k] + write); u.wc.push(u.wc[k] + (write & carry));
      u.x.push(u.x[k] + unsure); u.wx.push(u.wx[k] + (write & unsure));
    }
    this.uses.set(v, u);
    return u;
  }
  /** 0.2.9 item 5: the statement holding offset p, read by the one walker (walkStmt): continued lines included, past
   *  the call the use sits in (`f(cmd) + h`), up to a `;`, an unopened `}` or a line break that ends it; bounded by
   *  MULTI_CHARS after its first line break (the first line is read whole) and by the shared use budget. `cut` = it
   *  stopped at a bound. */
  private stmtEnd(p: number, write: boolean): { end: number; cut: boolean } {
    return walkStmt(this.masked, p, this.lang, { expr: false, firstLine: true, work: this.useWork, write, kind: this.kindAt });
  }
  /** XW36B: closer -> opener of the bracket table, built on first use (one pass) */
  private rev?: Int32Array;
  /** XW36B: what the brace at `at` opens (a `{`, or the `{` of the `}` at `at`); a `}` never opened ends the statement */
  private kindAt = (at: number): BraceKind => {
    if (!this.rev) {
      this.rev = new Int32Array(this.table.length).fill(-1);
      for (let i = 0; i < this.table.length; i++) if (this.table[i] >= 0) this.rev[this.table[i]] = i;
    }
    const open = this.masked[at] === "}" ? this.rev[at] : at;
    return open < 0 ? "control" : braceKind(this.masked, open, this.rev, this.lang);
  };
  /** one budget for every use's statement (4 characters per character of the handler, plus 100,000): a statement's
   *  first line is read whole (as the compound write reads it), so many uses on one long line stay linear; past the
   *  budget each statement is cut (unsure, listed) */
  private useWork = { budget: 0 };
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
    { shaped: boolean; certain: boolean; tainted: boolean; touched: boolean; unsure: boolean; els?: Call["args"]; spread?: boolean } | undefined {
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
    // 0.2.9 item 5: a statement touching the name was read only in part and carried nothing in that part
    const unsure = !tainted && o.x[cut] - inLhs(o.x) + (o.wx[o.pos.length] - o.wx[cut]) > 0;
    const lead = src ? src.rhsMasked.length - src.rhsMasked.trimStart().length : 0;
    const m = src ? containerAt(src.rhsMasked.slice(lead), this.lang) : null;
    if (!src || !m) return { shaped: false, certain: false, tainted, touched, unsure };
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
    return { shaped: true, certain: !!els && extraCount === 0 && !unsure, tainted, touched, unsure, els, spread };
  }

  private lastAssign(v: string, before: number): Assign | null {
    const l = this.byName.get(v);
    if (!l) return null;
    let lo = 0, hi = l.length - 1, best: Assign | null = null;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (l[mid].index < before) { best = l[mid]; lo = mid + 1; } else hi = mid - 1; }
    return best;
  }

  /** Python, one exact shape only: `p = (base / name).resolve()`, then `if not p.is_relative_to(base): raise`, then the
   *  file call on `p` itself. The check must be the whole condition, stand no deeper than the function body, refuse the
   *  request, compare with a base that holds no input, and `p` may not be set again. Anything else keeps the finding. */
  private keptInside(v: string, at: number): boolean {
    if (this.lang !== "python" || !IDENT.test(v)) return false;
    const src = this.lastAssign(v, at);
    if (!src || src.lhs !== v || !/\.resolve\(\s*\)\s*$/.test(src.rhsMasked) || (this.byName.get(v)?.length ?? 0) !== 1) return false;
    const between = this.masked.slice(src.rhsAt, at);
    const m = new RegExp(`^([ \\t]*)if[ \\t]+not[ \\t]+${v}\\.is_relative_to\\([ \\t]*([\\w.]+(?:\\.resolve\\(\\s*\\))?)[ \\t]*\\)[ \\t]*:[ \\t]*\\n[ \\t]*(?:raise\\b|abort\\s*\\()`, "m").exec(between);
    if (!m || this.carries({ code: m[2], masked: m[2] })) return false;
    const ls = this.masked.lastIndexOf("\n", src.index) + 1;
    const own = /^[ \t]*/.exec(this.masked.slice(ls, src.rhsAt))![0].length;
    const body = /\n([ \t]+)\S/.exec(this.masked.slice(this.masked.indexOf(":\n") + 1))?.[1].length ?? 0;
    return m[1].length === own && own === body;
  }

  /** Path traversal for one call argument: null only when the argument carries no request input at all. A file-name
   *  call (basename...) or a base-folder check makes the hit weak, never silent. */
  pathHit(a: { code: string; masked: string }, at: number): SinkHit | null {
    if (!this.carries(a)) return null;
    this.readyPath();
    if (this.mode.confirmPath && this.keptInside(a.masked.trim(), at)) return null;
    const stripped = stripClean(a);
    const direct = readsRequest(stripped.code, stripped.masked, this.R, this.lang);
    const used = usedTaint(stripped.code, stripped.masked, this.taint, this.lang).filter((v) => { const s = this.lastAssign(v, at); return !(s && this.cleanAssign.has(s)); });
    const guardAt = this.pathHintAt >= 0 ? this.pathHintAt : this.firstClean;
    if (!direct && used.length === 0) return { kind: "path_traversal", weak: true, ...(guardAt >= 0 ? { guardAt } : {}) };
    return guardAt >= 0 ? { kind: "path_traversal", weak: true, guardAt } : { kind: "path_traversal" };
  }

  /** the file this text stands in, when it is a helper's. */
  home?: HelperFile;
  private fixedHost(a: { code: string; masked: string }): boolean {
    if (FIXED_HOST.test(a.code)) return true;
    const n = /^\s*(\w+)\s*\+/.exec(a.masked)?.[1], f = this.home;
    if (!n || !f || f.masked.length > 512 * 1024 || this.taint.has(n) || this.assigns.some((x) => x.lhs.split(",").some((y) => y.trim() === n))) return false;
    // a constant of the file: `const api = "https://api.example.com/"`, alone or in a `const ( ... )` block
    for (const m of f.masked.matchAll(/^const\s*(?:\(([^()]*)\)|([^\n]*))/gm)) {
      const from = m.index! + m[0].indexOf(m[1] ?? m[2]!), c = f.code.slice(from, from + (m[1] ?? m[2]!).length);
      const v = new RegExp(`(?:^|\\n)\\s*${n}\\s*(?:string\\s*)?=\\s*([^\\n]*)`).exec(c);
      if (v) return /^["`]https?:\/\/[A-Za-z0-9.-]+(?::\d+)?\/[^"`]*["`]\s*$/.test(v[1]!);
    }
    return false;
  }

  /** SSRF for one outbound call: null only when its URL carries no request input. An allow-list check anywhere in the
   *  handler makes the hit weak, never silent; a deny-list name never counts (see ALLOWY). */
  ssrfHit(urlArgs: Call["args"]): SinkHit | null {
    if (!urlArgs.some((a) => this.carries(a) && !(this.lang === "go" && this.fixedHost(a)))) return null;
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
/** `q += x`, PHP `$q .= x`, Ruby `q << x`; a line break may follow the operator (0.2.8 item 15). */
const AUG = /(?<![\w$.])(\$?[A-Za-z_]\w*)[ \t]*(?:\+=|\.=|<<(?![=<]))\s*/g;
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
  /** exclusive end of the statement starting at `from`: the one walker (walkStmt), capped at MULTI_CHARS from `from`
   *  (never the first-line exemption: a long chained `sb.append(..)` line would be read once per append), brackets
   *  jumped by the table, every character charged to the shared budget. */
  const span = (from: number): number => {
    const w = walkStmt(masked, from, lang, { expr: true, table, work: st });
    cut = w.cut;
    if (w.over) st.partial = true;
    return w.end;
  };
  const piece = (s: number, e: number) => ({ code: code.slice(s, e), masked: masked.slice(s, e) });
  /** every name an expression may use (the same reads as usedTaint), for Set lookups in each pass: a name used only
   *  inside an interpolation (f"{q}", "#{q}", $"{q}", Kotlin "$q") counts too (XW10 item 9). */
  const namesIn = (p: { code: string; masked: string }): string[] => {
    const out = new Set<string>();
    for (const m of p.masked.matchAll(TOKEN)) out.add(m[0]);
    for (const m of p.code.matchAll(INTERP)) out.add(m[1]);
    if (lang === "php") {
      for (const m of p.code.matchAll(PHP_VAR)) out.add(m[0]);
      // `"${h}"` / `"${h['x']}"` is `$h`, as usedTaint reads it (0.2.8 item 13)
      for (const m of p.code.matchAll(PHP_BRACE_VAR)) out.add("$" + m[1]);
    }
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
    evs.push({ at, name, kind, cut, sql: SQL_TEXT.test(text.code), src: readsRequest(text.code, text.masked, R, lang), join: joinOp(text), names: namesIn(text) });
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
  const carriesLt = (q: { code: string; masked: string }) => carries(q.code, q.masked, lt, R, lang);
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
export function handlerSinks(code: string, masked: string, lang: SinkLang, file?: HelperFile, hint: { typed?: boolean; scalars?: string } = {}): SinkResult {
  if (!code) return { hits: [] };
  if (code.length !== masked.length) return { hits: [], skipped: "unreadable" };
  if (code.length > MAX_HANDLER_BYTES) return { hits: [], skipped: "too_large" };
  const mode: CutMode = { cutIsInput: false, sawCut: false };
  const own = sinksOnce(code, masked, lang, undefined, 0, mode);
  const res = file ? followHelpers(own, code, masked, lang, file) : own.res;
  // a path finding is read a second time with what the types and the data store already settle; it goes away only when
  // that reading is complete and quiet
  const pathAt = res.hits.findIndex((h) => h.kind === "path_traversal");
  if (pathAt >= 0 && (lang === "python" || lang === "dotnet" || lang === "jvm")) {
    const m2: CutMode = { cutIsInput: false, sawCut: false, confirmPath: { file, ...hint } };
    const again = sinksOnce(code, masked, lang, undefined, 0, m2);
    const r2 = file ? followHelpers(again, code, masked, lang, file) : again.res;
    if (!m2.sawCut && (!r2.skipped || r2.skipped === res.skipped) && !r2.hits.some((h) => h.kind === "path_traversal")) {
      res.hits.splice(pathAt, 1);
      if (m2.confirmPath!.unread && !res.skipped) res.skipped = "calls_unread";
    }
  }
  if (!mode.sawCut || res.skipped) return res;
  // 0.2.9 item 2: a compound write cut at the line / char cap leaves the name it writes unsure. A second, shadow
  // reading takes such names as input (fixed extra cost: the same linear reading once more, only when a cut was seen);
  // if they reach a sink the first reading did not report, the route is listed as not fully checked, never clean.
  const shadow = sinksOnce(code, masked, lang, undefined, 0, { cutIsInput: true, sawCut: false });
  const sres = file ? followHelpers(shadow, code, masked, lang, file) : shadow.res;
  const kinds = new Set(res.hits.map((h) => h.kind));
  return sres.skipped || sres.hits.some((h) => !kinds.has(h.kind)) ? { ...res, skipped: "calls_unread" } : res;
}

/** string templates read inside templates (`"${f("${g(h)}")}"`): past this depth a call carrying input is listed. */
const MAX_TPL_DEPTH = 3;
function sinksOnce(code: string, masked: string, lang: SinkLang, seed?: readonly string[], tplDepth = 0, mode?: CutMode, home?: HelperFile): { res: SinkResult; ctx: HandlerCtx } {
  const R = RULES[lang];
  const ctx = new HandlerCtx(code, masked, R, lang, seed, mode);
  ctx.home = home;
  const taint = ctx.taint, table = ctx.table;
  // XW13 item 1: a sink written inside a string template (`"${Runtime.getRuntime().exec(cmd)}"`) is blanked in the
  // masked text: each interpolation is checked as code of its own with this text's input (before the early exit, as a
  // request read only inside an interpolation is blanked too). One that cannot be lined up, with input: listed.
  const tplHits: SinkHit[] = [];
  let tplUnread = false, tplOver = false;
  // XW29: unsure template text is charged to a fixed, linear work budget before it is read (past it: over_budget), and
  // once one unsure text carries input the rest are not read (the route is listed already)
  let tplWork = 2 * code.length + 64_000;
  for (const t of templates(code, masked, lang)) {
    if (t.unsure || tplDepth >= MAX_TPL_DEPTH) {
      if (tplUnread || tplOver) continue;
      tplWork -= t.code.length;
      if (tplWork < 0) { tplOver = true; continue; }
      if (carries(t.code, t.masked, taint, R, lang)) tplUnread = true;
      continue;
    }
    // seeded with only the names the interpolation uses: each one costs its own length, never the whole taint set
    // seed: names the interpolation uses, plus every identifier in its RAW text that is tainted (a nested template's
    // names are blanked in the masked text); over-approximates, so it fails closed.
    const seed = new Set(usedTaint(t.code, t.masked, taint, lang));
    for (const m of t.code.matchAll(TOKEN)) if (taint.has(m[0])) seed.add(m[0]);
    const r = sinksOnce(t.code, t.masked, lang, [...seed], tplDepth + 1, ctx.mode);
    tplHits.push(...r.res.hits);
    if (r.res.skipped) tplUnread = true;
  }
  // 0.2.8 item 9: PHP's backtick operator runs its body as a shell command (like shell_exec). The masked text keeps the
  // backticks and blanks the body, so a body's closing backtick is the next one in the masked text (linear); the body
  // is read as written (interpolations, `$h`, `{$_GET['h']}`). One that never closes runs to the end (listed with input).
  const phpTicks: { code: string; closed: boolean }[] = [];
  if (lang === "php") {
    for (let s = masked.indexOf("`"); s >= 0;) {
      const e = masked.indexOf("`", s + 1);
      phpTicks.push({ code: code.slice(s + 1, e < 0 ? code.length : e), closed: e >= 0 });
      s = e < 0 ? -1 : masked.indexOf("`", e + 1);
    }
  }
  if (!readsRequest(code, masked, R, lang) && taint.size === 0 && !tplHits.length && !tplUnread && !tplOver && !phpTicks.some((t) => R.source.test(t.code))) return { res: { hits: [] }, ctx };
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
  /** 0.2.9 item 5: an argv variable touched by a statement read only in part: listed unless the call is a hit anyway */
  let argvUnsure = false;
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
      if (r.unsure) argvUnsure = true;
      if (r.shaped) {
        args = [...args.slice(0, i), ...(r.els ?? [{ code: '""', masked: '""' }]), ...args.slice(i + 1)];
        if (!r.certain && r.tainted) { if (i > pi) shellVar ||= shellProg; else weak = true; }
      } else if (i > pi) shellVar ||= shellProg && r.tainted; // a literal shell given an argument list we cannot read
      else if (r.touched && !ctx.carries(a)) weak = true; // the value reached it only by a write: not certain, Possible
    }
    if (shellVar || cmdHit(args === c.args ? c : { ...c, args })) { out.set("cmd_injection", { kind: "cmd_injection" }); break; }
    if (weak && !out.has("cmd_injection")) out.set("cmd_injection", { kind: "cmd_injection", weak: true });
  }
  if (unclosed(R.cmdCalls) || (argvUnsure && !out.has("cmd_injection"))) unread = true;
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
  if (!highCmd()) {
    for (const t of phpTicks) {
      if (!ctx.carries({ code: t.code, masked: t.code })) continue;
      if (!t.closed) { unread = true; continue; }
      out.set("cmd_injection", { kind: "cmd_injection" }); break;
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
  // names that passed a check of their every character (Go): the SQL part is read without them
  const plain = lang === "go" && home && seed ? plainNames(masked, home, R, ctx) : null;
  const sctx = plain?.size ? new HandlerCtx(code, masked, R, lang, seed!.filter((n) => !plain.has(n)), ctx.mode) : ctx, sqlTaint = sctx.taint;
  for (const a of ctx.assigns) {
    if (IDENT.test(a.lhs) || /^\$\w+$/.test(a.lhs)) if (joinsSql({ code: a.rhsCode, masked: a.rhsMasked }, sqlTaint, R, lang)) sqlVars.add(a.lhs);
  }
  const multi = lang === "js" ? null : sqlAcrossStatements(sctx, sqlVars);
  for (const c of calls(code, masked, R.sqlCalls, table)) {
    const q = c.args.find((a) => !/^\s*(ctx|context|r\.Context\(\))\s*$/.test(a.masked));
    if (!q) continue;
    // each query call's text is charged before it is read, so nested calls (execute(execute(..))) stay linear
    if (multi && !multi.charge(q.masked.length)) break;
    if (joinsSql(q, sqlTaint, R, lang) || sqlVars.has(q.masked.trim()) || (multi && multi.reaches(q))) { out.set("sql_concat", { kind: "sql_concat" }); break; }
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
  const res: SinkResult = { hits: [...out.values()], ...(tplOver ? { skipped: "over_budget" as const } : unread ? { skipped: "calls_unread" as const } : {}) };
  // past the multi-statement reading budget, or a query built from a statement read only in part: listed as not fully
  // checked, with that reason (never passed as clean)
  if (multi && !out.has("sql_concat")) {
    if (multi.partial) res.skipped = "over_budget";
    else if (multi.unsure && !res.skipped) res.skipped = "calls_unread";
  }
  return { res, ctx };
}

/* ------------------------------------------------------------------ helper calls (XW8) ------------------------------------------------------------------ */

/** The comment-free / string-blanked text of the file that holds the handler (same rules as the handler text).
 *  XW33: `link` resolves a name the file imports from ANOTHER file of the same project (`import { f } from ./db`,
 *  `from .db import f`): a list of { file, name } targets, "unresolved" (a project import whose file or name cannot be
 *  read: the call is listed), "over_budget" (the scan's cross-file budget is spent: listed), or undefined (not a project
 *  import: a library, a built-in, a local name; nothing changes). `ns` is the qualifier of a module call (`db.f(x)`),
 *  asked only for the names in `nsNames`. */
export interface HelperFile {
  code: string; masked: string;
  /** W11G-3: `kind` "class" asks for a class (a PHP name after `new`, before `::`, a base class): PHP keeps classes and
   *  functions apart, so a class bound by `use App\\Pinger;` never answers a plain call */
  link?: (name: string, ns?: string, kind?: "class") => XLink | undefined;
  nsNames?: ReadonlySet<string>;
  /** XW37B: a base class this file names that is library code (a built-in, an *Error / *Exception, a library import) */
  libBase?: (name: string, ns?: string) => boolean;
  /** XW37C: the file was too large to prepare (code / masked are empty): its same-file helpers cannot be read */
  blind?: boolean;
  /** XW39B (review XW39 1): a blind file's raw text, when it could be read (only to see which names the file defines) */
  raw?: string;
  /** XW38 (0.2.10 item 7): the file could not be read again or prepared (the read or the lexer threw): nothing about its
   *  helpers or links is known, so any call in the handler (bare or qualified, input or not: a same-file helper may read
   *  the request itself) lists the route as calls_unread */
  unreadable?: boolean;
}
/** W12C (XWATCH list 54): a list of targets may also carry `unres`: every target is followed AND the call is listed when it
 *  carries input (a PHP candidate the autoload map cannot place next to a required file that declares the short name, an
 *  autoload `files` entry that cannot be read next to a pool hit). A reader that ignores `unres` reads exactly as before */
/** W13A (list 56): "case_only" = a PHP name that matches a project `use` only in another case and was found nowhere: listed
 *  like "unresolved", and ALSO for a call that carries no input (PHP names are case-insensitive: it may be that helper) */
export type XMiss = "unresolved" | "over_budget" | "case_only";
export type XTargets = { file: HelperFile; name: string }[] & { unres?: XMiss };
export type XLink = XTargets | XMiss;
/** cross-file hops followed from the handler's file (handler file -> helper file -> its helper file); a tainted call
 *  that needs one more hop is listed (over_budget). */
export const MAX_XFILE_DEPTH = 2;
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
interface HelperDef { arrow?: boolean; arrowAt?: number; name: string; at: number; open: number; params: Params | null; body: { start: number; end: number; brace: number } | null | undefined; reads?: boolean; decl?: boolean; type?: boolean; inert?: boolean; headerCall?: boolean; defaults?: { code: string; masked: string; unsure?: boolean } | null }
interface HelperIndex { byName: Map<string, HelperDef[]>; table: Int32Array; arrowBudget?: number }
const NOT_NAME = new Set(["if", "for", "while", "switch", "catch", "synchronized", "using", "foreach", "lock", "fixed", "return", "new", "else", "throw", "case", "await", "yield", "when", "elif", "sizeof", "typeof", "function", "fn", "func", "def", "match", "loop", "unsafe", "do", "try", "in", "is", "as", "not", "and", "or"]);
const DEFS: Record<SinkLang, RegExp> = {
  python: /^([ \t]*)(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(/gm,
  ruby: /^([ \t]*)def[ \t]+(?:self\.)?([A-Za-z_]\w*[!?]?)(?:[ \t]*\()?/gm,
  go: /\bfunc[ \t]+(?:\([^()\n]{0,200}\)[ \t]*)?([A-Za-z_]\w*)[ \t]*\(/g,
  php: /\bfunction[ \t]+&?([A-Za-z_]\w*)[ \t]*\(/gi, // XW39C (review PR42 M1): `FUNCTION` too (PHP keywords ignore case)
  rust: /\bfn[ \t]+([A-Za-z_]\w*)[ \t]*(?:<[^>{};\n]{0,200}>)?[ \t]*\(/g,
  // XW33C item 1: no two blank runs side by side (`function` + a long blank run was quadratic); `function *f(` too
  js: /\bfunction(?:[ \t]*\*[ \t]*|[ \t]+)([A-Za-z_$][\w$]*)[ \t]*\(/g,
  // Kotlin `fun name(`, or a Java / C# method: a name after a return type (an identifier, `>` or `]`), body `{` after
  jvm: /\bfun[ \t]+(?:<[^>\n]{0,200}>[ \t]*)?(?:[\w.]+\.)?([A-Za-z_]\w*)[ \t]*\(|(?<=[\w>\]?][ \t]{1,8})([A-Za-z_]\w*)[ \t]*\(/g,
  // XW25: a generic method (`string Gen<T>(T host)`, `T Run<T, U>(`) is a definition too
  // XW35 (0.2.9 item 11): a `>` inside the type parameters is never followed by a name, so a generic RETURN type is not
  // read as the method's type parameters (`Task<string> RunAsync<T>(` indexed `Task` and hid `RunAsync`)
  // XW35B (review item 4): the name only; indexOf lines up its type parameters with the balanced scan (csAngleEnd) and
  // needs `(` right after the matching `>`, so `List<string>? Find<T>(`, `Task<string>[] Run<T>(` index the method, and
  // a return type on its own line (`Task<string>⏎    RunAsync<T>(`) too
  // XW35C (review item 6): no blank cap after the name: csDefOpen finds the `<` / `(` with a linear scan (a long blank
  // run, a masked comment or a line break before them, or after the `>`, as main allowed any blank run)
  dotnet: /(?<=[\w>\]?](?:[ \t]{1,8}|[ \t]{0,8}\r?\n[ \t]{0,64}))([A-Za-z_]\w*)(?!\w)/g,
};
/** XW35B (review items 1, 2, 4): the `>` that closes the C# generic argument list opened at `lt`, or -1. One linear,
 *  bounded pass (200 characters): names, white space, `,` `.` `?` `[` `]` `:`, nested `<…>`, and parentheses only as
 *  tuple types (a `(` right after `<`, `,` or `(`). Any other character, a mismatched closer or the bound: -1 (not
 *  lined up; the caller lists it when it carries input). */
const CS_ARG_CHAR = /[\w\s,.?\[\]:]/;
function csAngleEnd(m: string, lt: number): number {
  const stack: string[] = [];
  const lim = Math.min(m.length, lt + 202);
  let prev = "";
  for (let i = lt; i < lim; i++) {
    const c = m[i];
    if (c === "<") stack.push(c);
    else if (c === "(") { if (prev !== "<" && prev !== "," && prev !== "(") return -1; stack.push(c); }
    else if (c === ">") { if (stack.pop() !== "<") return -1; if (!stack.length) return i; }
    else if (c === ")") { if (stack.pop() !== "(") return -1; }
    else if (!CS_ARG_CHAR.test(c)) return -1;
    if (c !== " " && c !== "\t" && c !== "\r" && c !== "\n") prev = c;
  }
  return -1;
}
/** XW35B: the `(` of a C# call or definition whose name ends at `i`: up to `gap` blanks (line breaks too when `nl`),
 *  optional generic arguments closed by their FIRST balanced `>`, up to `gap` blanks again, then `(`; else -1. */
function csOpenAfter(m: string, i: number, gap: number, nl: boolean): number {
  i = skipBlanks(m, i, nl, Math.min(m.length, i + gap));
  if (m[i] === "<") {
    const gt = csAngleEnd(m, i);
    if (gt < 0) return -1;
    i = skipBlanks(m, gt + 1, nl, Math.min(m.length, gt + 1 + gap));
  }
  return m[i] === "(" ? i : -1;
}
/** XW35C (review item 6): the `(` of a C# definition whose name ends at `i`. Blanks, masked comments and line breaks are
 *  skipped with no cap (linear: each blank run is read from the one name or `>` before it), up to the handler-size limit;
 *  optional type parameters close at their first balanced `>`. -1: not a method (no `(` follows, or the file ends);
 *  -2: it cannot be lined up (type parameters the balanced scan refuses, or the limit reached), so the caller indexes the
 *  name with no parameter list and a tainted call to it is listed, never silent. */
function csDefOpen(m: string, i: number): number {
  let lim = Math.min(m.length, i + MAX_HANDLER_BYTES);
  i = skipBlanks(m, i, true, lim);
  if (i >= lim) return lim < m.length ? -2 : -1;
  if (m[i] === "<") {
    const gt = csAngleEnd(m, i);
    if (gt < 0) return -2;
    lim = Math.min(m.length, gt + 1 + MAX_HANDLER_BYTES);
    i = skipBlanks(m, gt + 1, true, lim);
    if (i >= lim) return lim < m.length ? -2 : -1;
  }
  return m[i] === "(" ? i : -1;
}
/** XW35B (item 5): C# query keywords may stand right before a call (`select RunPing(h)`): never a declaration's type */
const CS_QUERY_WORDS = new Set(["select", "where", "orderby", "by", "on", "equals", "group"]);
const helperIndex = new WeakMap<HelperFile, Map<SinkLang, HelperIndex>>();
/** XW33C item 3: the first index at or after `i` that is not a blank (space, tab, CR; and line breaks when `newlines`),
 *  or `lim`. Linear: no lookahead window. */
function skipBlanks(m: string, i: number, newlines: boolean, lim: number): number {
  for (; i < lim; i++) { const c = m[i]; if (c !== " " && c !== "\t" && c !== "\r" && !(newlines && c === "\n")) break; }
  return i;
}
const JS_BOUND = /(?:\b(?:const|let|var)[ \t]+|(?<![\w$.])(?:module\.)?exports\.)([A-Za-z_$][\w$]*)[ \t]*=[ \t]*(?:async[ \t]+)?(?:function\b[ \t]*(?:\*[ \t]*)?(?:[A-Za-z_$][\w$]*[ \t]*)?)?\(/g;
/** 0.2.9 item 16 (XW37): the `=>` of an arrow function whose parameter list closes at `close`, past an optional
 *  TypeScript return-type annotation (`(x: string): Promise<Map<string, number>> =>`). The type is walked once (linear):
 *  (…) […] {…} groups are jumped with the bracket table, `<` / `>` are counted (a function type's `=>` inside `<…>` is
 *  part of the type). -1: not an arrow function (no `=>`, a `;`, or `,` `)` `]` `}` or a plain `=` at the top of the
 *  type); -2: an annotation that cannot be lined up within 4,000 characters (indexed with no body: a tainted call to it
 *  is listed, never silent). */
/** XW37B (review item 2): one annotation budget per file (steps of the walk below, shared by every typed arrow of the
 *  file) and a small cap per annotation: a file with very many annotations stays linear; past either, -2 (listed). */
const ARROW_FILE_BUDGET = 256 * 1024, ARROW_ANNOTATION_CAP = 2048;
function jsArrowAt(m: string, ix: HelperIndex, close: number): number {
  const table = ix.table;
  let i = skipBlanks(m, close + 1, false, m.length);
  if (m.startsWith("=>", i)) return i;
  if (m[i] !== ":") return -1;
  // bounded: a type annotation longer than the cap is not lined up (-2: listed); a top-level `;` ends it (a type's own
  // `;` sits inside a jumped `{…}`): inside an open `<…>` it is an annotation that cannot be lined up (-2: listed), at
  // the top it is no arrow (-1), so an unclosed `<` on many lines never walks past its statement
  if ((ix.arrowBudget ??= ARROW_FILE_BUDGET) <= 0) return -2;
  const lim = Math.min(m.length, i + 1 + ARROW_ANNOTATION_CAP);
  let angle = 0;
  for (i++; i < lim; i++) {
    if (--ix.arrowBudget! < 0) return -2;
    const c = m[i];
    if ((c === "(" || c === "[" || c === "{") && table[i] > i) { if (table[i] >= lim) return -2; i = table[i]; continue; }
    if (c === ";") return angle > 0 ? -2 : -1;
    if (c === "=" && m[i + 1] === ">") { if (angle === 0) return i; i++; continue; }
    if (c === "<") angle++;
    else if (c === ">") { if (angle > 0) angle--; }
    else if (angle === 0 && (c === ";" || c === "," || c === ")" || c === "]" || c === "}" || c === "=" || c === "(" || c === "[" || c === "{")) return -1;
  }
  return lim < m.length ? -2 : -1;
}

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
      // XW35B: the last character before the name past blanks and line breaks (bounded like the pattern's lookbehind):
      // an arrow ending the line before (`=>⏎    RunPing(h);`, `(x) ->⏎ run(x)`) makes this a call, never a definition
      let k = d.index! - 1;
      for (const stop = Math.max(0, d.index! - 80); k > stop && (m[k] === " " || m[k] === "\t" || m[k] === "\r" || m[k] === "\n"); k--);
      if (m[k] === ">" && (m[k - 1] === "=" || m[k - 1] === "-")) continue;
      // the word before the name must be a type, not `new` / `return` / `else` (a call or an expression)
      const before = /([A-Za-z_]\w*)[^\w]*$/.exec(m.slice(Math.max(0, k - 40), k + 1))?.[1];
      if (before && (NOT_NAME.has(before) || (lang === "dotnet" && CS_QUERY_WORDS.has(before)))) continue;
      // a call inside a lambda (`x => RunPing(x)`, `() -> runPing(h)`) is not a definition
      if (/[=-]>[ \t]*$/.test(m.slice(Math.max(0, d.index! - 12), d.index!))) continue;
    }
    const open = lang === "dotnet" ? csDefOpen(m, d.index! + d[0].length) : d.index! + d[0].length - 1;
    if (lang === "dotnet" && open === -1) continue; // `List<string>? Find<T>(`: `List` is no method; `Find` is matched next
    const def: HelperDef = { name, at: d.index!, open: m[open] === "(" ? open : -1, params: null, body: undefined };
    // a primary constructor on a type header: Kotlin `class Svc(..)` / `data class D(..)`, Java `record R(..)`, C#
    // `record R(..)` / `class C(..)` / `record struct S(..)`
    if ((lang === "jvm" || lang === "dotnet") && /\b(?:class|record|struct)[ \t]+$/.test(m.slice(Math.max(0, d.index! - 16), d.index!))) def.type = true;
    let l = ix.byName.get(name); if (!l) ix.byName.set(name, (l = [])); l.push(def);
  }
  // XW33: JS / TS functions bound to a name (`export const f = (x) => ..`, `const f = async function (x) {..}`,
  // `exports.f = (x) => ..`): indexed like `function f(`, so they are followed (same file and across files)
  if (lang === "js") for (const d of m.matchAll(JS_BOUND)) {
    const name = d[1], open = d.index! + d[0].length - 1, close = ix.table[open];
    if (NOT_NAME.has(name) || close < 0) continue;
    const arrow = !/\bfunction\b/.test(d[0].slice(d[0].indexOf("=")));
    // `const x = (a + b)`: not a function; XW37 (item 16): a TS return type may stand before the `=>`
    const ar = arrow ? jsArrowAt(m, ix, close) : 0;
    if (ar === -1) continue;
    // XW37B: the `=>` found here is kept (bodyOf never walks the annotation again: the shared budget may be spent by then)
    const def: HelperDef = { name, at: d.index!, open, params: null, body: ar === -2 ? null : undefined, ...(arrow ? { arrow: true, headerCall: false, ...(ar >= 0 ? { arrowAt: ar } : {}) } : {}) };
    let l = ix.byName.get(name); if (!l) ix.byName.set(name, (l = [])); l.push(def);
  }
  per.set(lang, ix);
  return ix;
}

/** XW33: whether a file defines a helper of this name (the same index the follower reads). */
export function definesName(file: HelperFile, lang: SinkLang, name: string): boolean {
  return indexOf(file, lang)?.byName.has(name) === true;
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
  } else if (d.arrow) {
    // XW33: an arrow function: a `{ .. }` body, or an expression body to the end of its statement
    const close = d.open >= 0 ? ix.table[d.open] : -1;
    // XW33C item 3: the `=>` and the body start are found by a linear scan (no fixed window): a body that does not
    // start within the handler-size limit cannot be lined up (null: a tainted call is listed)
    const arAt = d.arrowAt ?? (close > 0 ? jsArrowAt(m, ix, close) : -1);
    if (arAt >= 0) {
      const oLim = Math.min(m.length, arAt + 2 + MAX_HANDLER_BYTES);
      const o = skipBlanks(m, arAt + 2, true, oLim);
      if (o >= oLim) body = null;
      else if (m[o] === "{") { const e = ix.table[o]; if (e > o) body = { start: d.at, end: e + 1, brace: o }; }
      else {
        let i = o, prev = "", nextAt = -1, lost = false;
        const lim = Math.min(m.length, o + MAX_HANDLER_BYTES);
        for (; i < lim; i++) {
          const c = m[i];
          if ((c === "(" || c === "[" || c === "{") && ix.table[i] > i) { i = ix.table[i]; prev = m[i]; continue; }
          if (c === ";" || c === ")" || c === "]" || c === "}" || c === ",") break;
          if (c === "\n") {
            // a statement ends at a line break unless the expression visibly goes on (`+` at the end, `.x` next); the
            // next non-blank is found once per blank run (linear), however long the run
            if (nextAt <= i) nextAt = skipBlanks(m, i + 1, true, lim);
            if (nextAt >= lim) { lost = lim < m.length; break; }
            if (!/[-+*/%&|^!?:=<>,.(]/.test(prev) && !/[-+*/%&|^?:=<>.]/.test(m[nextAt])) break;
          } else if (c !== " " && c !== "\t" && c !== "\r") prev = c;
        }
        if (!lost && i < lim && i > o) body = { start: d.at, end: i, brace: -1 };
        else if (!lost && i === lim && lim === m.length && i > o) body = { start: d.at, end: i, brace: -1 };
      }
    }
  } else if ((lang === "jvm" || lang === "dotnet" || lang === "php") && /\babstract\b/.test(m.slice(m.lastIndexOf("\n", d.at) + 1, d.at))) {
    d.decl = true;
  } else {
    const close = d.open >= 0 ? ix.table[d.open] : -1;
    // 0.2.9 item 26 (XW37): a C# expression-bodied member `static string Wrap(string h) => RunPing(h);` reads from its
    // `=>` to the top-level `;` (balanced groups jumped with the bracket table: linear); `brace` is the `=>` so the
    // header check reads nothing between `)` and `=>`. An unmatched closer or no `;` within the limit: null (listed)
    const ea = lang === "dotnet" && close > 0 ? skipBlanks(m, close + 1, true, Math.min(m.length, close + 1 + 4000)) : -1;
    if (ea >= 0 && m.startsWith("=>", ea)) {
      const lim = Math.min(m.length, ea + 2 + MAX_HANDLER_BYTES);
      let i = ea + 2;
      for (; i < lim; i++) {
        const c = m[i];
        if ((c === "(" || c === "[" || c === "{") && ix.table[i] > i) { i = ix.table[i]; continue; }
        if (c === ";" || c === ")" || c === "]" || c === "}") break;
      }
      if (i < lim && m[i] === ";") body = { start: d.at, end: i, brace: ea };
    } else if (close > 0) {
      const o = bodyBrace(m, ix.table, close + 1, lang), e = o >= 0 ? ix.table[o] : -1;
      if (o === -2) d.decl = true;
      if (o >= 0 && e > o) body = { start: d.at, end: e + 1, brace: o };
    }
  }
  if (body && body.end - body.start > MAX_HANDLER_BYTES) body = null;
  d.body = body;
  return body;
}

/** 0.2.9 item 3: the parameter that takes a Ruby keyword hash after n positional arguments (a method with no keyword
 *  parameter and no **opts), or -1 when it cannot be told: Ruby fills required slots before optional ones and the
 *  splat, so a required parameter after an optional one or the splat moves the hash (not read here: listed); more
 *  arguments than slots raise in Ruby (listed, never passed). */
function rubyHashSlot(p: Params, n: number): number {
  let loose = false;
  for (let k = 0; k <= p.hash; k++) {
    if (k === p.rest || p.dflt[k]) loose = true;
    else if (loose) return -1;
  }
  if (p.rest >= 0 && n >= p.rest) return p.rest;
  return n <= p.hash ? n : -1;
}

/** XW20 item 2: whether a Ruby call argument belongs to the keyword hash, and its key: `name:` and `:name => v` and a
 *  quoted-symbol key `"name": v` give the name; any other `=>` pair (`"t" => v`, `:"a" => v`) or a quoted key that
 *  interpolates (`"#{k}": v`) gives "" (cannot be told); undefined for a positional argument. */
const RUBY_EXPR_WORD = /(?<![\w$@:.])(?:case|in|rescue|begin|if|unless|while|until|do|def|lambda|proc|then|else|when)(?![\w?!:])/;
function rubyHashKey(a: { code: string; masked: string }): string | undefined {
  const m = a.masked;
  const plain = /^\s*([A-Za-z_]\w*):(?!:)/.exec(m);
  if (plain) return plain[1];
  if (/^\s*(["'])x*\1:(?!:)/.test(m)) return /^\s*(["'])([A-Za-z_]\w*)\1:/.exec(a.code)?.[2] ?? "";
  // never the spaceship operator `a <=> b` (a positional argument)
  const pair = topLevel(m, "=").find((i) => m[i + 1] === ">" && m[i - 1] !== "<");
  if (pair === undefined) return undefined;
  // 0.2.9 item 7: a `=>` after a keyword that opens an expression (`case x in String => y`, `begin; ..; rescue => e`,
  // `x => y` rightward assignment inside `if` / `while` / a block) belongs to that expression: the argument is
  // positional. A hash key before `=>` is one term (a symbol, string, name, constant or number), never such a word.
  if (RUBY_EXPR_WORD.test(m.slice(0, pair))) return undefined;
  return /^\s*:([A-Za-z_]\w*)\s*=>/.exec(m)?.[1] ?? "";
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
 *  and `f"""..{ping(h)}.."""`, C# `$"{Ping(h)}"` and `$"""..{Ping(h)}.."""`, PHP `"{$this->ping($h)}"`, `"${f($h)}"`,
 *  `"{${system($h)}}"` (double quotes, backticks, heredocs; 0.2.8 item 1). JavaScript templates are code already. An
 *  escaped opener (`\${`, `{{`) is literal text; a plain name (`#{h}`) is skipped (nothing in it can be a sink).
 *  unsure (the caller lists it when its text carries input; never parsed further): an interpolation that never closes
 *  within 2,000 characters; one whose brackets do not balance once lexed; one that calls something inside a literal
 *  whose kind cannot be told (a Ruby heredoc or `%Q(..)`, a C# `$$"""` raw string). Linear: each literal run is walked
 *  back once. */
const TPL_OPEN: Partial<Record<SinkLang, RegExp>> = { jvm: /\$\{/g, ruby: /#\{/g, python: /\{/g, dotnet: /\{/g, php: /\{(?=\$)|\$(?=\{)/g };
/** 0.2.8 item 1: PHP's lexer reads text before `<?php` as inline HTML, so an interpolation is lexed behind an open tag. */
const PHP_TAG = "<?php ";
function preparePhpExpr(t: string): { code: string; masked: string } {
  const p = preparePhp(PHP_TAG + t);
  return { code: p.code.slice(PHP_TAG.length), masked: p.masked.slice(PHP_TAG.length) };
}
const PACK_LEX: Partial<Record<SinkLang, (t: string) => { code: string; masked: string }>> = { ruby: prepareRb, python: preparePy, jvm: (t) => prepareJvm(t, true), dotnet: prepareCs, php: preparePhpExpr };
/** an interpolation that is just a name or member chain (`h`, `user.name`, `@x`): no call, nothing to read. */
const PLAIN_TPL = /^\s*[A-Za-z_$@][\w$@.!?]*\s*$/;
/** something that may call: `f(`, a backtick, or a Ruby call without brackets (`system "x", h`). */
const CALLISH = /[\w$>\]?)]\s*\(|`|^\s*[A-Za-z_]\w*[!?]?[ \t]+[A-Za-z_@$"':\[]/;
type Tpl = { code: string; masked: string; unsure?: boolean };
function balanced(m: string): boolean {
  const st: string[] = [];
  for (const c of m) {
    if (c === "(" || c === "[" || c === "{") st.push(c);
    else if (c === ")" || c === "]" || c === "}") { const o = st.pop(); if (o !== (c === ")" ? "(" : c === "]" ? "[" : "{")) return false; }
  }
  return st.length === 0;
}
/** 0.2.9 item 9 (XW24): C# holes come from the C# lexer, never a character walk. prepareCs records each interpolated
 *  literal's hole spans (regular, verbatim, raw and multi-dollar raw, CRLF-safe; the expression only, a format clause
 *  is text). A hole is lexed BEFORE the plain-name and call-shape filters (its comments blanked, so `F /* c *\/ (h)`
 *  is still a call). A literal the lexer is unsure of, or one whose masked text here does not match the lexer's (a
 *  text that does not start at code), is read whole as unsure text: listed when it carries input or names a same-file
 *  helper, never silent. Linear: one lexer pass over the text, plus one over each hole. */
/** XW25 (review item 5): prepareCs results reused by text (a helper body read once per parameter set, a hole read again
 *  as the code of the next level). Small and bounded: cleared past CS_LEX_CACHE entries; work budgets are unchanged. */
const CS_LEX_CACHE = 32;
const csLexCache = new Map<string, ReturnType<typeof prepareCs>>();
function lexCs(t: string): ReturnType<typeof prepareCs> {
  let p = csLexCache.get(t);
  if (!p) { if (csLexCache.size >= CS_LEX_CACHE) csLexCache.clear(); p = prepareCs(t); csLexCache.set(t, p); }
  return p;
}
function csTemplates(code: string, masked: string): Tpl[] {
  const out: Tpl[] = [];
  const src = lexCs(code);
  // XW29: unsure literal ranges that overlap (each malformed raw literal lists to the end of the file) are merged and
  // emitted once, so k such literals cost the text once, never k times; a hole whose text an emitted range already
  // covers is not emitted again. Literals come in source order, so one pending range is enough (linear).
  let ua = -1, ub = -1;
  const flush = () => { if (ua >= 0) { const t = code.slice(ua, ub); out.push({ code: t, masked: t, unsure: true }); } ua = ub = -1; };
  const whole = (a: number, b: number) => {
    if (ua >= 0 && a <= ub) { if (b > ub) ub = b; return; }
    flush(); ua = a; ub = b;
  };
  const covered = (a: number, b: number) => ua >= 0 && a >= ua && b <= ub;
  for (const t of src.tpls) {
    // XW25: an unsure literal is listed through `to` when the lexer gives one (a quote that ended it in a format clause)
    if (t.unsure || masked.slice(t.start, t.end) !== src.masked.slice(t.start, t.end)) { whole(t.start, Math.max(t.end, t.to ?? 0)); continue; }
    for (const [a, b] of t.holes) {
      const inner = code.slice(a, b);
      const p = lexCs(inner);
      if (p.code.length !== inner.length || p.broken.length) { if (!covered(a, b)) out.push({ code: inner, masked: inner, unsure: true }); continue; }
      if (PLAIN_TPL.test(p.code) || !CALLISH.test(p.code)) continue;
      if (!balanced(p.masked)) { if (!covered(a, b)) out.push({ code: inner, masked: inner, unsure: true }); continue; }
      out.push({ code: p.code, masked: p.masked });
    }
  }
  flush();
  return out;
}
function templates(code: string, masked: string, lang: SinkLang): Tpl[] {
  const re = TPL_OPEN[lang], out: Tpl[] = [];
  if (!re || code.length !== masked.length) return out;
  if (lang === "dotnet") return csTemplates(code, masked);
  let after = 0, known = -1, knownQ = -1, litEnd = -1;
  for (const m of code.matchAll(re)) {
    const i = m.index!;
    if (i < after || masked[i] !== "x") continue;
    // an escaped opener is literal text; PHP: an odd run of backslashes escapes it (`\{$h}`), an even one does not
    // (`\\{$h}` is a backslash, then an interpolation)
    if (lang === "php") { let b = i; while (b > 0 && code[b - 1] === "\\") b--; if ((i - b) % 2 === 1) continue; }
    else if (code[i - 1] === "\\") continue;
    // the literal's opening quote (kept in the masked text): walk back over its blanked body (line breaks included: a
    // multi-line literal), once per run
    let j = i;
    while (j > 0 && j > known && (masked[j - 1] === "x" || masked[j - 1] === "\n")) j--;
    const q = j === known && known >= 0 ? knownQ : j - 1;
    known = i; knownQ = q;
    const quote = masked[q] ?? "";
    const triple = (quote === '"' || quote === "'") && code[q - 1] === quote && code[q - 2] === quote;
    const pfx = triple ? q - 2 : q, pre = code.slice(Math.max(0, pfx - 3), Math.max(0, pfx));
    const kind: "read" | "plain" | "unknown" = lang === "php"
      // double quotes / backticks interpolate; a heredoc (`<<<ID`, `<<<"ID"`; the lexer keeps `<<<` and blanks the
      // label) does, a nowdoc (`<<<'ID'`) and single quotes do not
      ? (quote === '"' || quote === "`" ? "read" : quote === "'" ? "plain"
        : quote === "<" && code.slice(q - 2, q + 1) === "<<<" ? (/^[ \t]*'/.test(code.slice(q + 1, q + 80)) ? "plain" : "read") : "unknown")
      : lang === "jvm" ? (quote === '"' ? "read" : quote === "'" ? "plain" : "unknown")
      : lang === "ruby" ? (quote === '"' || quote === "`" ? "read" : quote === "'" || /%[qwi]$/.test(code.slice(Math.max(0, q - 2), q)) ? "plain" : "unknown")
      : lang === "python" ? (quote === '"' || quote === "'" ? (/(?:^|\W)(?:[fFtT][rR]?|[rR][fFtT])$/.test(pre) ? "read" : "plain") : "unknown")
      : quote === "'" ? "plain"
      : quote !== '"' ? "unknown"
      : triple ? (/\$\$$/.test(pre) ? "unknown" : /\$$/.test(pre) ? "read" : "plain")
      : /(?:\$@?|@\$)$/.test(pre) ? "read" : "plain";
    if (kind === "plain") continue;
    // (C# never reaches here: its holes are read by csTemplates above, `{{` escapes included, so only Python is checked)
    if (kind === "read" && lang === "python" && code[i + 1] === "{") { after = i + 2; continue; }
    // PHP (one-character openers, so an escaped `\{` before `${` still lets the `${` open: XW14 fix 1): `{$expr}` keeps
    // its `$` (the expression is `$this->f($h)`); `${expr}` is the text after the brace
    const from = lang === "php" ? (m[0] === "{" ? i + 1 : i + 2) : i + m[0].length, lim = Math.min(code.length, from + 2000);
    let depth = 1, k = from;
    for (; k < lim; k++) {
      const c = code[k];
      // a quoted string inside the interpolation is jumped (PHP: across line breaks, as preparePhp reads it: XW14 fix 2)
      // (0.2.8 item 10 / XW14 fix 5: a PHP backtick string too)
      if (c === '"' || c === "'" || (c === "`" && lang === "php")) { let e = k + 1; while (e < lim && code[e] !== c && (lang === "php" || code[e] !== "\n")) e += code[e] === "\\" ? 2 : 1; k = e; continue; }
      if (c === "{") depth++;
      else if (c === "}" && --depth === 0) break;
    }
    // the unsure text from the opener on to the end of the enclosing literal (its body is blanked in the masked text).
    // 0.2.8 item 14: emitted once per literal (a later unsure opener in it lies inside the text already emitted, so
    // the walk and the text stay linear), and reading goes on after this interpolation's close, so a later
    // interpolation in the same literal (`"{$this->f(/* c */ 'x')} {$this->q()}"`) is still read
    // 0.2.9 item 10b (XW24): an opener inside text already emitted emits only what lies past that text (a second
    // unclosed interpolation that starts before the emitted end, which a CRLF line break may cut short, and runs on
    // past it is emitted too), and reading resumes no later than the emitted end: text is never skipped unread
    const toLiteralEnd = (from: number) => {
      const s = Math.max(i, litEnd);
      let e = Math.max(from, s);
      while (e < code.length && (masked[e] === "x" || masked[e] === "\n")) e++;
      if (e > s) { out.push({ code: code.slice(s, e), masked: code.slice(s, e), unsure: true }); litEnd = e; }
      after = Math.max(i + 1, Math.min(k + 1, litEnd));
    };
    after = k + 1;
    // never decided from the truncated slice (XW14 fix 2): input written past the read window still lists the route
    if (k >= lim) { toLiteralEnd(lim); continue; }
    const inner = code.slice(from, k);
    // PHP: lexed before the filters (XW14 fix 3): a comment or `?>` the lexer blanked (inline HTML) would hide text, so
    // the interpolation is not read further and is listed when it carries input (`$this->f /* c */ ($h)`). The walker
    // may have closed early on a `}` inside such a comment (`{$this->f(/* } */ $h)}`), so the unsure text runs on to the
    // end of the literal (0.2.8 item 10 / XW14 fix 5: fail closed)
    const lexed = lang === "php" ? preparePhpExpr(inner) : undefined;
    if (lexed && lexed.code !== inner) { toLiteralEnd(k); continue; }
    if (PLAIN_TPL.test(inner) || !CALLISH.test(inner)) continue;
    if (kind === "unknown") { out.push({ code: inner, masked: inner, unsure: true }); continue; }
    const p = lexed ?? (PACK_LEX[lang] ?? prepare)(inner);
    if (p.code.length !== inner.length || !balanced(p.masked)) {
      if (lang === "php") toLiteralEnd(k); else out.push({ code: inner, masked: inner, unsure: true });
      continue;
    }
    out.push({ code: p.code, masked: p.masked });
  }
  return out;
}

/** XW12 item 3: a Ruby call without brackets at the start of a statement (`run_ping params[:h]`, `f "x", target: h`,
 *  `out = run_ping h`, after `then` / `else` / a block's `|x|`). Only a name defined in the same file is ever followed
 *  (so `puts "x"` / `render json: x` are not, unless the file defines them). The first argument must start like a value
 *  (a name, a literal, a symbol, an array, a splat), never an operator (`ping = 1`, `ping - 1`, `ping ? a : b`). */
const RUBY_BARE = /(?:^|;|\b(?:then|else|do|if|unless|elsif|while|until|and|or|not)\b|\|[^|\n]{0,200}\|)[ \t]*(?:[A-Za-z_@$]\w*[ \t]*=[ \t]*|return[ \t]+)?(?:self\.)?([A-Za-z_]\w*[!?]?)[ \t]+(?!(?:do|if|unless|while|until|and|or|then|rescue|in|end)\b)(?=[A-Za-z_@$"'`\[0-9]|:[A-Za-z_"]|\*\*?[A-Za-z_])/gm;
/** 0.2.9 item 7: a bare call as the first argument of another one (`puts run_ping h`, `if run_ping h` read from the
 *  `if`): the same name / first-argument shape, matched where the previous call's arguments start. */
const RUBY_NEXT = /(?:self\.)?([A-Za-z_]\w*[!?]?)[ \t]+(?!(?:do|if|unless|while|until|and|or|then|rescue|in|end)\b)(?=[A-Za-z_@$"'`\[0-9]|:[A-Za-z_"]|\*\*?[A-Za-z_])/y;
/** XW13 item 4: the same statement start with an ambiguous first argument (`run_ping -h`, `f !x`, `f &b`, `f ::X`,
 *  `f *x` with a space after): Ruby itself warns; a same-file name with input on the line is listed. */
const RUBY_AMBIG = /(?:^|;|\b(?:then|else|do)\b|\|[^|\n]{0,200}\|)[ \t]*(?:[A-Za-z_@$]\w*[ \t]*=[ \t]*|return[ \t]+)?(?:self\.)?([A-Za-z_]\w*[!?]?)[ \t]+(?=[-+!~&](?![\s=&|])|::)/gm;
/** where a bracket-less Ruby call's arguments end: a newline (unless the line ends with `,` or `\`), `;`, an unmatched
 *  closing bracket, or a trailing modifier (` if ..`, ` unless ..`, ` do`, ` then`); -1 when it cannot be lined up.
 *  0.2.9 item 8: `amb` gets the next line when a line ends in a `/` that may close a regex or divide (the lexer's
 *  literal cannot be told from a name made of `x`): the caller lists the route when that line carries input. */
function rubyArgsEnd(m: string, table: Int32Array, from: number, code?: string, amb?: { from: number; to: number }): number {
  const lim = Math.min(m.length, from + MULTI_CHARS);
  // last: the last non-blank character; spaced: a blank came right before it
  let last = "", lastAt = -1, spaced = false, blank = false;
  for (let i = from; i < lim; i++) {
    const c = m[i];
    if (c === "(" || c === "[" || c === "{") { const j = table[i]; if (j < 0 || j >= lim) return -1; i = j; last = m[j]; lastAt = j; spaced = blank; blank = false; continue; }
    if (c === ")" || c === "]" || c === "}" || c === ";") return i;
    // XW13 item 4: the arguments go on after a trailing `,` / `\` / binary operator, or onto a next line that starts
    // with `.` / `&.` (a chained call); a `?` / `/` right after a word or a literal ends a predicate name (`quiet?`) or
    // a regex (`/re/`), so only a spaced one is an operator
    if (c === "\n") {
      if (/[,\\+\-*%|&^<>=~:.]/.test(last) || (/[?\/]/.test(last) && spaced) || /^\n[ \t]*&?\.(?!\.)/.test(m.slice(i, i + 200))) continue;
      // 0.2.9 item 8: an unspaced `?` / `/` is told by what stands before it, not by spacing: after `)` / `]` / `}` it is
      // an operator (`f(1)?` a ternary, `g(x)/` a division); `?` after a word ends a predicate name (`quiet?`); `/` ends
      // a regex only where the lexer blanked a literal body before it (code differs from masked), divides after any
      // other code (`a/`), and cannot be told after a run of `x` that is the same in both (a name, or a regex body)
      if (last === "?" || last === "/") {
        const p = m[lastAt - 1] ?? "";
        if (/[)\]}]/.test(p) || (last === "?" && /["'`]/.test(p))) continue;
        if (last === "/" && code) {
          let s = lastAt; while (s > from && m[s - 1] === "x") s--;
          let unsure = false;
          // a body the lexer blanked (code differs from masked) is a regex literal: it ends the arguments
          if (s === lastAt || code.slice(s, lastAt) === m.slice(s, lastAt)) {
            if (m[s - 1] !== "/") { if (s < lastAt || /[\w"'`]/.test(p)) continue; unsure = true; } // `a/`, `xx/`: divides
            else {
              // `/x/`: what stands before the opening `/` decides: a value is expected (`, /x/`) = a regex; right after a
              // name or a bracket (`h/x/`) = two divisions; after a name and a blank (`foo /x/`) Ruby guesses: unsure
              let b = s - 2; while (b >= from && (m[b] === " " || m[b] === "\t")) b--;
              const bc = b >= from ? m[b] : "";
              if (b === s - 2 && /[\w)\]}"'`]/.test(bc)) continue;
              if (bc !== "" && !/[,(=\[{|&!?:;+\-*%<>~^]/.test(bc)) unsure = true;
            }
          }
          if (unsure && amb) { const e = m.indexOf("\n", i + 1); amb.from = i; amb.to = e < 0 ? m.length : e; }
        }
      }
      return i;
    }
    if (c === " " || c === "\t" || c === "\r") { if (/^[ \t]+(?:if|unless|while|until|rescue|do|and|or|then)\b/.test(m.slice(i, i + 10))) return i; blank = true; continue; }
    last = c; lastAt = i; spaced = blank; blank = false;
  }
  return lim >= m.length ? m.length : -1;
}

const CALL_WORDS = new Set(["return", "await", "yield", "else", "throw", "case", "in", "is", "not", "and", "or", "when", "go", "defer", "new"]);
/** 0.2.9 item 10 (XW24): a C# name called after `X.` / `X?.` / `X<T>.` / `x[i].` / `f().` (never `this.`, which CALL reads)
 *  XW25 (review item 2): also after a null-forgiving `x!.` / `x!?.`, with white space or line breaks (a blanked comment
 *  too) around the `.` (fluent `Svc⏎    .RunPing(h)`), and with explicit generic arguments before `(` (`X.M<T>(`,
 *  `X.M<List<int>>(`). Every repetition is bounded and the lookahead runs first, so floods of white space, dots or `<`
 *  stay linear. */
/** XW35 (0.2.9 items 11 + 24): generic arguments may hold tuple types in parentheses (`Gen<(string, int)>(t)`).
 *  XW35B (review items 1 + 2, HIGH): the patterns match the NAME only (so the next match starts right after it and nested
 *  calls are visited); csOpenAfter lines up the generic arguments with a balanced scan and needs the call's `(` right
 *  after the first balanced `>` (a greedy class let `Foo(Gen<string>(h), Gen<int>(3))` read `(3)` as Gen's call). */
const CALL_QUAL_CS = /(?=[A-Za-z_])(?<=[\w\])>][\s!]{0,64}\??\.\s{0,64})(?<!\bthis\.)([A-Za-z_]\w*)(?=\s{0,16}[(<])/g;
/** XW25: a bare C# call with explicit generic arguments (`RunPing<string>(h)`); CALL reads only `name(`.
 *  XW35 (0.2.9 items 11 + 24): also after `this.` with white space or line breaks anywhere (`this.Gen<string>(h)`,
 *  `this.RunPing⏎    (h)`, `this . RunPing(h)`); the plain `this.name(` form stays CALL's (never matched twice). A
 *  same-file helper name followed by `(` or `<` that no pattern lines up is listed when its statement carries input
 *  (the csCallAt check in visit). */
const CALL_GEN_CS = /(?<![\w$.>:])(?=this\s*\.|[A-Za-z_]\w*\s{0,16}<)(?!this\.[A-Za-z_]\w*[ \t]*\()(?:this\s*\.\s*)?(?=[A-Za-z_])([A-Za-z_]\w*)/g;
/** XW35B: the C# call sites of a body, one entry per pattern match, shaped like a match (`[0]` runs to the call's `(`);
 *  a name whose `(` cannot be lined up is left out (the NAME_CALLISH_CS fallback lists it when it carries input). */
type CallSite = { index: number; 0: string; 1: string };
function csCallSites(masked: string): CallSite[] {
  const out: CallSite[] = [];
  for (const m of masked.matchAll(CALL)) out.push({ index: m.index!, 0: m[0], 1: m[1] });
  for (const re of [CALL_QUAL_CS, CALL_GEN_CS]) for (const m of masked.matchAll(re)) {
    const open = csOpenAfter(masked, m.index! + m[0].length, 16, true);
    if (open >= 0) out.push({ index: m.index!, 0: masked.slice(m.index!, open + 1), 1: m[1] });
  }
  return out;
}
/** XW35B (item 5): a C# `Type Name(..)` that really is a declaration: a body (`{`, `=>`) or a constraint (`where`) after
 *  its `)`. A call misread as one (`ok? RunPing(h) : ""`) is not, so it is never counted as handled. */
function csDeclared(m: string, table: Int32Array, open: number): boolean {
  const close = table[open];
  if (close <= open) return false;
  const j = skipBlanks(m, close + 1, true, Math.min(m.length, close + 1 + 4000));
  return m[j] === "{" || m.startsWith("=>", j) || /^where\b/.test(m.slice(j, j + 6));
}
/** XW35: a C# name followed by `(` or `<` across any white space (a candidate call); linear: one start per name, the
 *  lookbehind blocks the rest */
const NAME_CALLISH_CS = /(?<![\w$])([A-Za-z_]\w*)\s*[(<]/g;
const CALL = /(?<![\w$.>:])(?:self\.|this\.|\$this->|self::|static::|cls\.)?([A-Za-z_$][\w$]*[!?]?)[ \t]*\(/g;
/** PHP: any white space (line breaks, a blanked comment) may stand between a name and its `(` (XW14 fix 3). */
const CALL_PHP = /(?<![\w$.>:])(?:self\.|this\.|\$this->|self::|static::|cls\.)?([A-Za-z_$][\w$]*[!?]?)\s*\(/g;
/** W11G-2 (b) + AUTO-SEC-W11G 5: `new` stands before the name at `i` (past blanks, masked comments of any length and
 *  `\Ns\` qualifiers; no length cap: each blank run is walked back only by the one name after it) */
function phpNewBefore(s: string, i: number): boolean {
  let k = i;
  const blank = (c: string) => c === " " || c === "\t" || c === "\n" || c === "\r";
  for (;;) {
    while (k > 0 && blank(s[k - 1])) k--;
    if (k > 0 && s[k - 1] === "\\") { k--; while (k > 0 && /\w/.test(s[k - 1])) k--; continue; }
    break;
  }
  return k >= 3 && s.slice(k - 3, k).toLowerCase() === "new" && (k === 3 || !/[\w$]/.test(s[k - 4]));
}
/** W11G-2 (d): a PHP static call `Class::method(` / `\Ns\Class::method(` (1: the class's last name, 2: the method) */
const STATIC_PHP = /(?<![\w$\\>:])\\?(?:[A-Za-z_]\w*\\)*([A-Za-z_]\w*)::([A-Za-z_]\w*)\s*\(/g;

/** W13A-F2 (AUTO-SEC-W13A A9): each helper index's names lower-cased, built once (methodCase looked at every name per call) */
const LOWER_NAMES = new WeakMap<HelperIndex, Map<string, string[]>>();
const lowerNames = (tix: HelperIndex): Map<string, string[]> => {
  let m = LOWER_NAMES.get(tix);
  if (!m) { m = new Map(); for (const k of tix.byName.keys()) { const l = k.toLowerCase(); let e = m.get(l); if (!e) m.set(l, (e = [])); e.push(k); } LOWER_NAMES.set(tix, m); }
  return m;
};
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
interface Scope { file: HelperFile; ix: HelperIndex; x: number }
/** W12C (list 54): the definitions a call reaches; `unres`: also listed when the call carries input */
type Groups = { defs: HelperDef[]; sc: Scope }[] & { unres?: XMiss };
const fileIds = new WeakMap<HelperFile, number>();
let nextFileId = 1;
const fileId = (f: HelperFile) => { let n = fileIds.get(f); if (n === undefined) fileIds.set(f, (n = nextFileId++)); return n; };
const EMPTY_IX: HelperIndex = { byName: new Map(), table: new Int32Array(0) };
/** XW33 item 7: what a non-function name in another file is, for a call to it (cached per file + name: linear per scan):
 *  "inert" = a type / interface / struct with no same-named value binding, or a class whose constructor (`constructor`,
 *  `__init__`, `__construct`) makes no call (it only stores values); a definition = that constructor, followed like a
 *  helper (it makes calls); null = anything else (a value binding: the caller lists a tainted call). */
const typeCache = new WeakMap<HelperFile, Map<string, HelperDef | "inert" | null>>();
function classTarget(f: HelperFile, ix: HelperIndex, lang: SinkLang, name: string, depth = 0): HelperDef | "inert" | null {
  if (!/^[A-Za-z_$][\w$]*$/.test(name)) return null;
  let cache = typeCache.get(f); if (!cache) typeCache.set(f, (cache = new Map()));
  if (cache.has(name)) return cache.get(name)!;
  if (depth > 8) return null; // a base chain too long to follow: listed
  cache.set(name, null); // a class that extends itself (a cycle) is not known to be inert: listed
  const v = classTargetOnce(f, ix, lang, name, depth);
  cache.set(name, v);
  return v;
}
/** XW33C item 2: the `{` that opens a JS / TS / PHP class body, walking from just after the class name: generics
 *  (`<T extends { id: string }, U = () => void>`) and heritage brackets (`extends mixin({..})`) are jumped; -1 when it
 *  cannot be lined up within the limit. `heritage` is the text between the name (and generics) and the brace. */
function classBrace(m: string, table: Int32Array, from: number): { brace: number; heritage: string } {
  let angle = 0, hStart = from;
  const lim = Math.min(m.length, from + 4000);
  for (let i = from; i < lim; i++) {
    const c = m[i];
    if ((c === "(" || c === "[" || (c === "{" && angle > 0)) && table[i] > i) { i = table[i]; continue; }
    if (c === "<") angle++;
    else if (c === ">" && m[i - 1] !== "=") { if (angle > 0 && --angle === 0) hStart = i + 1; }
    else if (c === "{" && angle === 0) return { brace: i, heritage: m.slice(hStart, i) };
    else if (c === ";" || c === "}") return { brace: -1, heritage: "" };
  }
  return { brace: -1, heritage: "" };
}
/** 0.2.9 item 17 (XW37): what classTargetOnce asks of a file, for every name in ONE pass per file (it ran three whole-file
 *  regexes per name: names x file). The same rules as before: a value binding (`const|let|var|function NAME`,
 *  `exports.NAME =`, an indented `NAME =` that is not `==` / `=>`), the first `class NAME` (where `class` starts and where
 *  the name ends) and `interface|type|struct NAME`. Zero-width keyword matches with the name in a lookahead, so one
 *  match never hides another (`record struct S`). */
interface ClassIx { values: Set<string>; classes: Map<string, { pos: number; afterName: number }>; types: Set<string> }
const classIxCache = new WeakMap<HelperFile, ClassIx>();
const CI_VALUE = /(?<![\w$.])(?:const|let|var|function)(?=[ \t]+([A-Za-z_$][\w$]*))|(?<![\w$.])exports\.([A-Za-z_$][\w$]*)[ \t]*=|^(?=[ \t]*([A-Za-z_$][\w$]*)[ \t]*=(?![=>]))/gm;
const CI_CLASS = /(?<![\w$])class(?=([ \t]+)([A-Za-z_$][\w$]*))/g;
/** XW39C (review PR42 M1): PHP keywords ignore case (`CLASS Pinger`) */
const CI_CLASS_PHP = /(?<![\w$])class(?=([ \t]+)([A-Za-z_$][\w$]*))/gi;
const CI_TYPE = /(?<![\w$])(?:interface|type|struct)(?=[ \t]+([A-Za-z_$][\w$]*))/g;
function classIndex(f: HelperFile, lang?: SinkLang): ClassIx {
  let ci = classIxCache.get(f);
  if (ci) return ci;
  const m = f.masked;
  ci = { values: new Set(), classes: new Map(), types: new Set() };
  for (const v of m.matchAll(CI_VALUE)) ci.values.add(v[1] ?? v[2] ?? v[3]);
  for (const c of m.matchAll(lang === "php" ? CI_CLASS_PHP : CI_CLASS)) if (!ci.classes.has(c[2])) ci.classes.set(c[2], { pos: c.index!, afterName: c.index! + 5 + c[1].length + c[2].length });
  for (const t of m.matchAll(CI_TYPE)) ci.types.add(t[1]);
  classIxCache.set(f, ci);
  return ci;
}
/** XW37 (item 18): the file a constructor found through a base class in ANOTHER file belongs to (the follower reads it
 *  there, with that file's own index and links) */
const ctorHome = new WeakMap<HelperDef, { file: HelperFile; ix: HelperIndex; hops: number }>();
/** W12C (list 54): a constructor reached through a base-class link that also carried `unres`: followed, and the call listed
 *  when it carries input */
const ctorMiss = new WeakMap<HelperDef, XMiss>();
/** W12C-2 (REVIEW-XW-PR47 HIGH): the other constructors a base class with several link targets runs (each followed in its own
 *  file, ctorHome), beside the one classTarget returns */
const ctorMore = new WeakMap<HelperDef, HelperDef[]>();
/** XW39C (review PR42 M1): a PHP file's constructors whatever the case of the name (`__CONSTRUCT`: PHP method names ignore
 *  case), gathered once per index */
const phpCtorCache = new WeakMap<HelperIndex, HelperDef[]>();
function phpCtors(ix: HelperIndex): HelperDef[] {
  let l = phpCtorCache.get(ix);
  if (!l) { l = []; for (const [k, ds] of ix.byName) if (k.toLowerCase() === "__construct") l.push(...ds); phpCtorCache.set(ix, l); }
  return l;
}
function classTargetOnce(f: HelperFile, ix: HelperIndex, lang: SinkLang, name: string, depth: number): HelperDef | "inert" | null {
  const m = f.masked, ci = classIndex(f, lang);
  // a value of the same name (TS allows `type F` beside `const F`): never suppressed by the type
  if (ci.values.has(name)) return null;
  const cls = ci.classes.get(name);
  if (!cls) return ci.types.has(name) ? "inert" : null;
  const pos = cls.pos;
  let ctor: HelperDef | undefined, base: string | null | undefined; // undefined: no base; null: a base that cannot be followed
  let baseNs: string | undefined;
  /** XW39 (0.2.10 item 5): a PHP base written qualified (`\\Exception`, `\\Vendor\\Base`, `Sub\\Base`): resolved by the
   *  file's linker as written, never taken for a class of this file by its short name */
  let phpQ: string | undefined;
  let pyNew: HelperDef | undefined, pyPost: HelperDef | undefined;
  const afterName = cls.afterName;
  if (lang === "python") {
    // XW33C item 2: `class F(Base):` with no __init__ of its own runs the base's: followed when the base is a class of
    // this file, else listed; `class F:`, `class F():` and `class F(object):` have no base
    const o = skipBlanks(m, afterName, false, m.length);
    if (m[o] === "(") {
      const e = ix.table[o];
      if (e < 0) return null;
      const bases = m.slice(o + 1, e).split(",").map((b) => b.trim()).filter((b) => b && b !== "object");
      base = bases.length === 0 ? undefined : bases.length === 1 && /^[A-Za-z_]\w*$/.test(bases[0]) ? bases[0] : null;
    }
    const ls = m.lastIndexOf("\n", pos) + 1, indent = /^[ \t]*/.exec(m.slice(ls))![0].length;
    let end = m.length;
    for (let i = m.indexOf("\n", pos); i >= 0 && i < m.length;) {
      const le = m.indexOf("\n", i + 1) < 0 ? m.length : m.indexOf("\n", i + 1), line = m.slice(i + 1, le);
      if (line.trim() && /^[ \t]*/.exec(line)![0].length <= indent) { end = i + 1; break; }
      i = le < m.length ? le : -1;
    }
    const own = (n: string) => ix.byName.get(n)?.find((d) => d.at > pos && d.at < end);
    ctor = own("__init__");
    // W13A-2 (XWATCH list 56, REVIEW-XW-PR45 X3): `__new__` and a dataclass's `__post_init__` run on construction too
    pyNew = own("__new__"); pyPost = own("__post_init__");
  } else if (lang === "js" || lang === "php") {
    const cb = classBrace(m, ix.table, afterName), brace = cb.brace, end = brace >= 0 ? ix.table[brace] : -1;
    if (end < 0) return null; // a class body that cannot be lined up: not known to be inert
    // XW33C item 2: `extends X` with no constructor of its own runs X's: followed when X is a class of this file, else
    // listed (`implements` alone has no constructor to run); a PHP trait (`use T;` in the body) may bring one: listed
    // XW39C (review PR42 M1): PHP keywords ignore case (`EXTENDS`, `IMPLEMENTS`, a trait `USE T;`); JS keeps its exact case
    const ext = (lang === "php" ? /(?:^|[^\w$])extends(?![\w$])/i : /(?:^|[^\w$])extends(?![\w$])/).exec(cb.heritage);
    if (ext) {
      let b = cb.heritage.slice(ext.index + ext[0].length);
      const im = (lang === "php" ? /(?:^|[^\w$])implements(?![\w$])/i : /(?:^|[^\w$])implements(?![\w$])/).exec(b);
      if (im) b = b.slice(0, im.index);
      if (b.includes("<")) b = b.slice(0, b.indexOf("<"));
      b = b.trim();
      const q = /^([A-Za-z_$][\w$]*)[ \t]*\.[ \t]*([A-Za-z_$][\w$]*)$/.exec(b); // XW37 (item 18): `extends ns.Base`
      if (q && lang === "js") { baseNs = q[1]; base = q[2]; }
      else if (lang === "php" && /^\\?[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)*$/.test(b) && b.includes("\\")) { phpQ = b; base = b.slice(b.lastIndexOf("\\") + 1); }
      else base = /^[A-Za-z_$][\w$]*$/.test(b) ? b : null;
    }
    if (lang === "php" && /(?:^|[;{}])[ \t\r\n]*use[ \t]+[\\A-Za-z_]/i.test(m.slice(brace, end))) base ??= null;
    if (lang === "php") ctor = phpCtors(ix).find((d) => d.at > brace && d.at < end);
    else for (let i = brace + 1; i < end; i++) {
      const c = m[i];
      if ((c === "(" || c === "[" || c === "{") && ix.table[i] > i) { i = ix.table[i]; continue; }
      if (c === "c" && m.startsWith("constructor", i) && !/[\w$.]/.test(m[i - 1] ?? "")) {
        const o = /^constructor[ \t]*\(/.exec(m.slice(i, i + 40));
        if (o) { ctor = { name: "constructor", at: i, open: i + o[0].length - 1, params: null, body: undefined }; break; }
      }
    }
  } else return "inert"; // Go has no classes; Ruby `Foo.new(..)` is not a call to `Foo(`
  const fromBase = (): HelperDef | "inert" | null => {
    if (base === undefined) return "inert"; // no constructor of its own and no base: nothing runs but field set-up
    if (base === null || (base === name && baseNs === undefined && phpQ === undefined)) return null;
    // the base's constructor runs: a class of this file is read here; XW37 (item 18) a base from another file is read
    // there, through this file's own link (an import, a required / included file); a base the link names as a library
    // or built-in (`extends Error`) runs library code (not followed, like a library call); a base that cannot be read: null
    if (phpQ !== undefined && f.libBase?.(phpQ)) return "inert";
    const bci = classIndex(f, lang);
    if (phpQ === undefined && baseNs === undefined && (bci.classes.has(base) || bci.types.has(base) || bci.values.has(base) || !f.link)) return classTarget(f, ix, lang, base, depth + 1);
    const ln = f.link?.(phpQ ?? base, baseNs, lang === "php" ? "class" : undefined);
    // XW37B (review item 1): a base no project link names runs library code only when it is known to be library code
    // (a built-in, an *Error / *Exception, a library import); otherwise it cannot be read (null: listed)
    if (ln === undefined) return f.libBase?.(phpQ ?? base, baseNs) ? "inert" : null;
    if (typeof ln === "string" || !ln.length) return null;
    // W12C-2 (REVIEW-XW-PR47 HIGH, AUTO-SEC-W12C 4): a base link with several targets (an autoload `files` entry declaring
    // the short name in another namespace, a PSR-4 file beside a required one) follows EVERY target's constructor: the first
    // is returned, the others ride along (ctorMore) and each consumer follows them too; a target that cannot be told marks
    // the call (ctorMiss: listed when it carries input). Was: null for more than one target (a zero-arg `new Child()` whose
    // base constructor reads the request went quiet where main followed it)
    const ctors: HelperDef[] = [];
    let miss: XMiss | undefined = ln.unres;
    for (const t of ln) {
      const tix = indexOf(t.file, lang);
      if (!tix || tix.byName.has(t.name)) { miss ??= "unresolved"; continue; }
      const v = classTarget(t.file, tix, lang, t.name, depth + 1);
      if (v === null) { miss ??= "unresolved"; continue; }
      if (v === "inert") continue;
      if (!ctorHome.has(v)) ctorHome.set(v, { file: t.file, ix: tix, hops: 1 });
      if (!ctors.includes(v)) ctors.push(v);
      const vm = ctorMiss.get(v); if (vm) miss ??= vm;
      for (const o of ctorMore.get(v) ?? []) if (!ctors.includes(o)) ctors.push(o);
    }
    // nothing to follow: inert only when every target was read and runs no call
    if (!ctors.length) return miss ? null : "inert";
    const v = ctors[0];
    if (ctors.length > 1) { const more = ctorMore.get(v) ?? []; for (const o of ctors.slice(1)) if (o !== v && !more.includes(o)) more.push(o); ctorMore.set(v, more); }
    // W12C (list 54): the base link also carried an unplaceable candidate: the constructor is followed and the call listed
    if (miss && !ctorMiss.has(v)) ctorMiss.set(v, miss);
    return v;
  };
  /** a constructor body that makes a call (or cannot be lined up) is followed; one that only stores values is inert */
  const live = (d: HelperDef): boolean => {
    const b = bodyOf(f, ix, d, lang), c = d.open >= 0 ? ix.table[d.open] : -1;
    return !b || c < 0 || /[\w$>\]?)][ \t]*\(|`/.test(f.code.slice(c + 1, b.end));
  };
  // W13A-2 (XWATCH list 56, REVIEW-XW-PR45 X2/X3): Python `__new__` / `__post_init__` are followed like `__init__`, and an
  // `__init__` that calls `super().__init__(` (or `super(C, self).__init__(`) runs the base's constructor too (read like a
  // class with no `__init__`). The base gets the outer call's arguments and `__post_init__` reads fields the call set: both
  // are approximate, so the call is ALSO listed when it carries input; a base that cannot be read lists it. Was silent
  if (lang === "python") {
    const sup = !!ctor && (() => { const b = bodyOf(f, ix, ctor, lang); return !!b && /(?<![\w.])super[ \t]*\([^()]*\)[ \t]*\.[ \t]*__init__[ \t]*\(/.test(f.code.slice(ctor.at, b.end)); })();
    if (pyNew || pyPost || sup) {
      const ds: HelperDef[] = [];
      let miss: XMiss | undefined;
      for (const d of [pyNew, ctor, pyPost]) if (d && live(d)) ds.push(d);
      if (pyPost && live(pyPost)) miss = "unresolved";
      if (!ctor || sup) {
        const b = fromBase();
        if (b === null) miss = "unresolved";
        else if (b !== "inert") {
          if (sup) miss ??= "unresolved";
          for (const x of [b, ...(ctorMore.get(b) ?? [])]) if (!ds.includes(x)) ds.push(x);
          const bm = ctorMiss.get(b); if (bm) miss ??= bm;
        }
      }
      if (!ds.length) return miss ? null : "inert";
      const v = ds[0], more = ctorMore.get(v) ?? [];
      for (const o of ds.slice(1)) if (o !== v && !more.includes(o)) more.push(o);
      if (more.length) ctorMore.set(v, more);
      if (miss && !ctorMiss.has(v)) ctorMiss.set(v, miss);
      return v;
    }
  }
  if (!ctor) return fromBase();
  const body = bodyOf(f, ix, ctor, lang), close = ctor.open >= 0 ? ix.table[ctor.open] : -1;
  if (!body || close < 0) return ctor; // cannot be lined up: the follower lists a tainted call
  return /[\w$>\]?)][ \t]*\(|`/.test(f.code.slice(close + 1, body.end)) ? ctor : "inert";
}
/** XW33: a module-qualified call (`db.findUser(id)`, `repo.find(uid)`, Go `store.Get(id)`, `Helpers::run(x)`). */
const QCALL_DOTTED = /(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*){1,8})\.([A-Za-z_]\w*)[ \t]*\(/g;
const QCALL = /(?<![\w$.>:])([A-Za-z_$][\w$]*)[ \t]*(?:\.|::)[ \t]*([A-Za-z_$][\w$]*[!?]?)\s*\(/g;
/** XW37C: C# also calls an injected field through `this.` and `?.` (`this._svc.Run(h)`, `_svc?.Run(h)`, `this._svc?.Run(h)`).
 *  XWATCH-0.2.10 item 3 (XW38): the receiver and method of a C# qualified call, before its `(` is lined up by
 *  csOpenAfter: the null-forgiving `!.` (`_svc!.Run(h)`), a receiver and `.` on separate lines (`_svc⏎    .Run(h)`, one
 *  line break on each side of the `.`) and generic arguments (`_svc.Run<string>(h)`, `_svc?.Run<T>(h)`) were silent. A
 *  XW39 (0.2.10 item 13): any blank run (several line breaks, a masked comment) between receiver, operator and name
 *  (`_svc⏎⏎    .Run(h)` was silent). One `\s*` between each pair of non-blank tokens, never two blank runs side by side:
 *  each run is read from the one token before it (linear). */
const QNAME_CS = /(?<![\w$.>:])(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*(?:!?\??\.|::)\s*([A-Za-z_$][\w$]*)(?![\w$])/g;
/** C# qualified calls in `m` as { index, recv, name, open }: one regex pass plus a bounded scan per name (linear).
 *  XW39 (0.2.10 item 12, review XW38 1): generic arguments csAngleEnd cannot line up (over its bound, a `*`, a `=`) were
 *  dropped (silent). When a `>` then blanks then `(` follows before the statement ends (`;` `{` `}`), or the scan reaches
 *  its bound, the call is yielded with open -1 and `unlined` (the text from the `<` to the end of the call's arguments):
 *  the follower lists it when that text carries input. A comparison (`_svc.Count < h.Length)`) has no `>(` and is not a
 *  call. One forward scan per body: a `<` inside text an earlier scan read reuses that scan's answer (linear). */
const UNLINED_SCAN = 4000;
function* csQualifiedCalls(m: string): Generator<{ index: number; recv: string; name: string; open: number; unlined?: { from: number; paren: number } }> {
  let scanned = -1, foundAt = -1;
  for (const q of m.matchAll(QNAME_CS)) {
    // blanks (a masked comment is blanks) before `<` / `(` and after `>` are skipped with no cap, as `\s*\(` did: linear,
    // as matches never overlap and each blank run is read from the one name or `>` before it
    const after = q.index! + q[0].length;
    const open = csOpenAfter(m, after, MAX_HANDLER_BYTES, true);
    if (open >= 0) { yield { index: q.index!, recv: q[1], name: q[2], open }; continue; }
    const lt = skipBlanks(m, after, true, m.length);
    if (m[lt] !== "<") continue;
    if (lt >= scanned) {
      foundAt = -1;
      let i = lt + 1;
      const lim = Math.min(m.length, lt + 1 + UNLINED_SCAN);
      for (; i < lim; i++) {
        const c = m[i];
        if (c === ";" || c === "{" || c === "}") break;
        if (c === ">") { const p = skipBlanks(m, i + 1, true, lim); if (m[p] === "(") { foundAt = p; break; } }
      }
      if (foundAt < 0 && i >= lim && lim < m.length) foundAt = lim; // the bound: not lined up, listed when it carries input
      scanned = foundAt >= 0 ? foundAt + 1 : i + 1;
    }
    if (foundAt >= lt) yield { index: q.index!, recv: q[1], name: q[2], open: -1, unlined: { from: lt, paren: foundAt } };
  }
}

/** XW39B (review XW39 1): the names a blind / unindexed file defines, read once per file */
const BLIND_DEFS = new WeakMap<HelperFile, Set<string>>();
function defsOf(file: HelperFile, src: string): Set<string> {
  let d = BLIND_DEFS.get(file);
  if (!d) BLIND_DEFS.set(file, (d = definedNames(src)));
  return d;
}

function followHelpers(own: { res: SinkResult; ctx: HandlerCtx }, code: string, masked: string, lang: SinkLang, file: HelperFile): SinkResult {
  const ix0 = indexOf(file, lang);
  // XW37C: a file that cannot be indexed (over 4 x MAX_HANDLER_BYTES, or its texts do not line up) hides its same-file
  // helpers: a bare call in the handler whose arguments carry input is then listed (over_budget), never silent
  let blind = false;
  if (file.unreadable) {
    for (const m of masked.matchAll(/(?<![\w$])([A-Za-z_$][\w$]*)[ \t]*(?:<[^<>()\n]{0,200}>[ \t]*)?\(/g)) {
      if (NOT_NAME.has(m[1])) continue;
      return { ...own.res, skipped: own.res.skipped ?? "calls_unread" };
    }
    return own.res;
  }
  if (!ix0 || file.blind) {
    const t = own.ctx.table;
    // XW39 (0.2.10 item 7): a language built-in (`String(h)`, `str(h)`, `len(h)`) is no hidden helper: not listed
    // XW39B (review XW39 1): only an exact side-effect-free list (isSafeBuiltin), and only when the file's own text is
    // known and defines no such name (a same-file `def str(h)` / `const String = ...` / `from x import len` is a helper);
    // with no text, every such call keeps listing
    const src = file.blind ? file.raw : file.code;
    const skipName = (n: string) => NOT_NAME.has(n) || (isSafeBuiltin(lang, n) && src !== undefined && src !== "" && !defsOf(file, src).has(n));
    for (const m of masked.matchAll(/(?<![\w$.>:])([A-Za-z_$][\w$]*)[ \t]*\(/g)) {
      if (skipName(m[1])) continue;
      const o = m.index! + m[0].length - 1, e = t && t[o] > o ? t[o] : Math.min(masked.length, o + 4000);
      if (own.ctx.carries({ code: code.slice(o, e), masked: masked.slice(o, e) })) { blind = true; break; }
    }
    // XW39 (0.2.10 item 7): a Ruby call without brackets (`run_ping params[:h]`) may be a same-file helper too: listed
    // when the rest of its line carries input (one pass, each line read from the one match before it)
    if (!blind && lang === "ruby") for (const m of masked.matchAll(RUBY_BARE)) {
      if (skipName(m[1])) continue;
      const from = m.index! + m[0].length, nl = masked.indexOf("\n", from), e = Math.min(nl < 0 ? masked.length : nl, from + MULTI_CHARS);
      if (own.ctx.carries({ code: code.slice(from, e), masked: masked.slice(from, e) })) { blind = true; break; }
    }
  }
  const blindRes = (r: SinkResult): SinkResult => (blind && !r.skipped ? { ...r, skipped: "over_budget" } : r);
  if (!ix0 && !file.link) return blindRes(own.res);
  if ((!ix0 || ix0.byName.size === 0) && !file.link) return blindRes(own.res);
  const root: Scope = { file, ix: ix0 ?? EMPTY_IX, x: 0 };
  const R = RULES[lang];
  const out = new Map<SinkKind, SinkHit>(own.res.hits.map((h) => [h.kind, h]));
  let skipped = own.res.skipped, followed = 0, over = false, unread = false, work = HELPER_WORK;
  const memo = new Set<string>();
  /** XW33: the definitions a call names, in the scope's own file, else through its imports into another project file
   *  (a barrel / re-export is one more hop). "unresolved" / "over_budget": listed when the call carries input.
   *  W11G-2 (b) (AUTO-SEC 2): `isNew` (a PHP `new Name(`): PHP names are folded, so a function or method `pinger` shares the
   *  key of `class Pinger`; after `new` the class is resolved first (same file and in each linked file), never the function */
  const lookup = (name: string, sc: Scope, ns?: string, isNew = false): Groups | XMiss | undefined => {
    if (ns === undefined && !isNew) { const l = sc.ix.byName.get(name); if (l) return [{ defs: l, sc }]; }
    const go = (f: HelperFile, n: string, q: string | undefined, x: number, seen: Set<string>): Groups | XMiss | undefined => {
      const ln = f.link?.(n, q, isNew ? "class" : undefined);
      if (ln === undefined || typeof ln === "string") return ln;
      if (x + 1 > MAX_XFILE_DEPTH) return "over_budget";
      const found: Groups = [];
      let types = 0;
      // W12C (list 54): `unres` on the link, or (PHP) one target that cannot be read: the other targets are still followed and
      // the call is listed when it carries input (a PHP target that cannot be read no longer drops the ones that can)
      let miss: XMiss | undefined = ln.unres;
      const soft = lang === "php";
      for (const t of ln) {
        const key = `${fileId(t.file)}:${t.name}`;
        if (seen.has(key)) continue; // an import cycle: each file + name is looked at once
        seen.add(key);
        const tix = indexOf(t.file, lang);
        if (!tix) { if (soft) { miss ??= "unresolved"; continue; } return "unresolved"; } // too large or unreadable: listed
        // AUTO-SEC-W11G 4: after `new` a function / method of the name is never the target (a same-named function in an
        // intermediate include does not stop the descent to the class one include deeper)
        const l = isNew ? undefined : tix.byName.get(t.name);
        if (l) { found.push({ defs: l, sc: { file: t.file, ix: tix, x: x + 1 } }); continue; }
        // a class / type of that name (`MyForm(request.POST)`, `new User(body)`): a type, or a class whose constructor
        // makes no call, is inert; a constructor that makes calls is followed like a helper (XW33 item 7)
        const ct = classTarget(t.file, tix, lang, t.name);
        if (ct === "inert") { types++; continue; }
        if (ct) {
          for (const c of [ct, ...(ctorMore.get(ct) ?? [])]) { const h = ctorHome.get(c); found.push({ defs: [c], sc: { file: h?.file ?? t.file, ix: h?.ix ?? tix, x: x + 1 + (h ? h.hops : 0) } }); }
          const cm = ctorMiss.get(ct); if (cm) miss ??= cm; continue;
        }
        // AUTO-SEC-W11G 6: the linked file declares the class but its constructor cannot be told (a trait, a qualified
        // base): listed, never a descent that could land on a harmless same-named function
        if (isNew && classIndex(t.file, lang).classes.has(t.name)) { if (soft) { miss ??= "unresolved"; continue; } return "unresolved"; }
        // not defined there: re-exported from yet another file (`export { f } from ./impl`), else unreadable here
        // (`export const f = () => ..`, `exports.f = ..`): listed
        const r = go(t.file, t.name, undefined, x + 1, seen);
        if (r === undefined) { if (soft) { miss ??= "unresolved"; continue; } return "unresolved"; }
        if (typeof r === "string") { if (soft) { miss ??= r; continue; } return r; }
        found.push(...r);
        if (r.unres) miss ??= r.unres;
      }
      if (!found.length) return miss ?? (types ? undefined : "unresolved"); // a re-export loop, or nothing to read: listed
      if (miss) found.unres = miss;
      return found;
    };
    return go(sc.file, name, ns, sc.x, new Set());
  };
  const merge = (h: SinkHit) => {
    const guardAt = h.kind === "ssrf" ? own.ctx.ssrfHintAt : h.kind === "path_traversal" ? own.ctx.pathHintAt : -1;
    const hit: SinkHit = guardAt >= 0 ? { kind: h.kind, weak: true, guardAt } : h.weak ? { kind: h.kind, weak: true } : { kind: h.kind };
    const cur = out.get(h.kind);
    if (!cur || (cur.weak && !hit.weak)) out.set(h.kind, hit);
  };
  const reads = (d: HelperDef, hCode: string, hMasked: string) => (d.reads ??= readsRequest(hCode, hMasked, R, lang));
  const namesHelper = (t: string, sc: Scope) => { for (const m of t.matchAll(/[A-Za-z_$][\w$]*([!?])?/g)) if (sc.ix.byName.has(m[0]) || (m[1] && sc.ix.byName.has(m[0].slice(0, -1))) || sc.file.link?.(m[0]) !== undefined) return true; return false; };
  /** XW33: a call into another file that cannot be followed: listed when it carries input */
  const notFollowed = (r: XMiss, ctx: HandlerCtx, bodyCode: string, bodyMasked: string, open: number, end: number) => {
    const e = end > open ? end : Math.min(bodyMasked.length, open + 4000);
    // W13A-2 (list 56): a case-only name (a PHP name that differs from its declaration only by case, or found only through
    // the case pool) is listed. W13A-F4 (AUTO-SEC-W13A A15-A24, dispatcher decision): ALWAYS, whatever its arguments: no
    // reads-the-request / reaches-other-code proof keeps it quiet any more (each proof round left a parser gap)
    if (r === "case_only") { unread = true; return; }
    if (ctx.carries({ code: bodyCode.slice(open, e), masked: bodyMasked.slice(open, e) })) { if (r === "unresolved") unread = true; else over = true; }
  };
  const visit = (bodyCode: string, bodyMasked: string, ctx: HandlerCtx, depth: number, table: Int32Array = ctx.table, sc: Scope = root) => {
    const ix = sc.ix;
    // 0.2.9 item 10 (XW24): C# calls qualified by a type or a receiver (`Svc.Ping()`, `_svc?.RunPing(h)`,
    // `global::Svc.RunPing(h)`) to a same-file name are followed like bare ones (CALL skips a name after a `.`); an
    // unrelated `obj.Ping()` that shares the name is followed too (fail closed)
    const callMatches: Iterable<CallSite | RegExpMatchArray> = lang === "dotnet" ? csCallSites(bodyMasked) : bodyMasked.matchAll(lang === "php" ? CALL_PHP : CALL);
    /** XW35: where each handled C# call's name starts (past a `this .` prefix). XW35B (item 5): recorded only once the
     *  call is processed or a declaration is confirmed, so a skipped call is never counted as handled */
    const csCallAt = lang === "dotnet" ? new Set<number>() : null;
    let at = -1;
    for (const m of callMatches) {
      if (work < 0) return;
      if (csCallAt) {
        // one visit per call site: `this. RunPing(h)` lines up under CALL, CALL_QUAL_CS and CALL_GEN_CS alike
        at = m.index! + (/^(?:this\s*\.\s*|self\.|\$this->|self::|static::|cls\.)/.exec(m[0])?.[0].length ?? 0);
        if (csCallAt.has(at)) continue;
      }
      // W11G-2 (b) (AUTO-SEC 2): after a PHP `new` (`new Pinger(`, `new \App\Pinger(`) the name is a class: a function or
      // method whose folded name matches (`pinger($x)`, `PINGER($x)`) never hides its constructor. Was silent
      const isNew = lang === "php" && !/^(?:self\.|this\.|\$this->|self::|static::|cls\.)/.test(m[0])
        && phpNewBefore(bodyMasked, m.index!);
      let defs = isNew ? undefined : ix.byName.get(m[1]);
      let groups: { defs: HelperDef[]; sc: Scope }[] | null = defs ? [{ defs, sc }] : null;
      if (!defs && (lang === "js" || lang === "php" || lang === "python") && classIndex(sc.file, lang).classes.has(m[1]) && !/^(?:this\.|\$this->|self::|static::|self\.|cls\.)/.test(m[0])) {
        // XW37 (item 18): `new Pinger(h)` for a class of this file: its constructor (or its base's, here or in another
        // file through this file's link) is followed like a helper; a class that only stores values is inert; one whose
        // constructor cannot be told is listed when the call carries input. W11G (list item 17): Python too
        // (`Pinger(h)` for a `class Pinger(Base):` of the handler's own file was never looked at: silent)
        const ct = classTarget(sc.file, ix, lang, m[1]);
        const open = m.index! + m[0].length - 1;
        // W11G-2 (a) (AUTO-SEC 1): a local class never hides an IMPORT of the same name (`try: from app.pinger import
        // Pinger` / `except ImportError: class Pinger: pass`, a nested `class Pinger` beside the import, a fallback that
        // only stores values): the import is followed too, and listed when it cannot be read. "inert" stops the reader
        // only when the name has no import binding (or the import is a library). Was silent
        const imp = sc.file.link?.(m[1], undefined, isNew ? "class" : undefined) !== undefined ? lookup(m[1], sc, undefined, isNew) : undefined;
        const impGroups = Array.isArray(imp) ? imp : [];
        if (typeof imp === "string") { work -= 1; notFollowed(imp, ctx, bodyCode, bodyMasked, open, table[open]); }
        else if (imp?.unres) notFollowed(imp.unres, ctx, bodyCode, bodyMasked, open, table[open]); // W12C (list 54)
        if (ct === "inert" || !ct) {
          if (!ct) { work -= 1; notFollowed("unresolved", ctx, bodyCode, bodyMasked, open, table[open]); }
          if (!impGroups.length) continue;
          groups = impGroups; defs = impGroups[0].defs;
        } else {
          const h = ctorHome.get(ct), cm = ctorMiss.get(ct);
          if (cm) notFollowed(cm, ctx, bodyCode, bodyMasked, open, table[open]); // W12C (list 54)
          defs = [ct]; groups = [{ defs, sc: h ? { file: h.file, ix: h.ix, x: sc.x + h.hops } : sc }];
          // W12C-2 (REVIEW-XW-PR47 HIGH): every other constructor the base's link targets run
          for (const c of ctorMore.get(ct) ?? []) { const hc = ctorHome.get(c); groups.push({ defs: [c], sc: hc ? { file: hc.file, ix: hc.ix, x: sc.x + hc.hops } : sc }); }
          groups.push(...impGroups);
        }
      }
      if (!defs) {
        // XW33: a name imported from another project file (never `this.x(` / `self.x(`: a method of this file's type)
        if (!sc.file.link ||/^(?:self\.|this\s*\.|\$this->|self::|static::|cls\.)/.test(m[0])) continue;
        const r = lookup(m[1], sc, undefined, isNew);
        if (r === undefined) continue;
        if (typeof r === "string") { const open = m.index! + m[0].length - 1; work -= 1; notFollowed(r, ctx, bodyCode, bodyMasked, open, table[open]); csCallAt?.add(at); continue; }
        if (r.unres) { const open = m.index! + m[0].length - 1; notFollowed(r.unres, ctx, bodyCode, bodyMasked, open, table[open]); } // W12C (list 54)
        groups = r; defs = r[0]?.defs;
        if (!defs) continue;
      }
      // a declaration, not a call: `def ping(`, `fun ping(`, `function ping(`, or a Java / C# `String ping(`
      const pre = bodyMasked.slice(Math.max(0, m.index! - 40), m.index!);
      if (/(?:^|[^\w$])(?:def|fn|func|function|fun)[ \t]+$/.test(pre)) continue;
      const word = /([A-Za-z_]\w*[>\]?]?)[ \t]+$/.exec(pre)?.[1];
      const open = m.index! + m[0].length - 1, end = table[open];
      if (word && (lang === "jvm" || lang === "dotnet") && !CALL_WORDS.has(word) && !(csCallAt && CS_QUERY_WORDS.has(word))) {
        if (csCallAt && csDeclared(bodyMasked, table, open)) csCallAt.add(at);
        continue;
      }
      // the work budget is charged before the arguments are read
      work -= 1 + (end > open ? end - open : Math.min(4000, bodyMasked.length - open));
      if (work < 0) { over = true; return; }
      const args = end > open ? callArgs(bodyCode, bodyMasked, open, table) : null;
      if (!args) {
        // arguments that cannot be read: if the call's text carries input, the route is not fully checked
        const e = Math.min(bodyMasked.length, open + 4000);
        if (ctx.carries({ code: bodyCode.slice(open, e), masked: bodyMasked.slice(open, e) })) over = true;
        csCallAt?.add(at);
        continue;
      }
      for (const g of groups!) if (site(g.defs, args, ctx, depth, g.sc)) return;
      csCallAt?.add(at);
    }
    // XW35 (0.2.9 items 11 + 24): a same-file helper name followed by `(` or `<` that no call pattern lined up (a
    // comparison before a generic call `n < Gen<string>(h)`, white space, line breaks or generic arguments past the
    // patterns' bounds, `RunPing⏎(h)`): its statement is listed when it carries input, never silent. XW35B (item 3): the
    // statement runs from the name's `(` / `<` to a top-level `;` or an unmatched closer, jumping balanced (…) […] {…}
    // groups (bracket table: linear); a statement past the cap lists the route (fail closed)
    if (csCallAt && !over) for (const m of bodyMasked.matchAll(NAME_CALLISH_CS)) {
      if (work < 0) return;
      if (csCallAt.has(m.index!) || !ix.byName.has(m[1])) continue;
      // XW35C (review item 6): a definition's own header that no call pattern lines up (`string Run⏎    (string host)`,
      // a long blank run or a comment before `(` / `<`): a type word before it, `(` lined up by csDefOpen and a body
      // after it is a confirmed declaration, never a statement (a misread call such as `ok? Run⏎(h) : ""` has no body).
      // A followed helper's text starts at its own name (index 0, no type word in view): the same body check applies
      const w = /([A-Za-z_]\w*[>\]?]?)[ \t]+$/.exec(bodyMasked.slice(Math.max(0, m.index! - 40), m.index!))?.[1];
      if (w ? !CALL_WORDS.has(w) && !NOT_NAME.has(w) && !CS_QUERY_WORDS.has(w) : m.index === 0) {
        const o = csDefOpen(bodyMasked, m.index! + m[1].length);
        if (o >= 0 && csDeclared(bodyMasked, table, o)) continue;
      }
      const from = m.index! + m[0].length - 1;
      const cap = Math.min(bodyMasked.length, from + 4000);
      let e = from;
      for (; e < cap; e++) {
        const c = bodyMasked[e];
        if ((c === "(" || c === "[" || c === "{") && table[e] > e) { e = table[e]; continue; }
        if (c === ";" || c === ")" || c === "]" || c === "}") break;
      }
      work -= 1 + (Math.min(e, cap) - from);
      if (work < 0) { over = true; return; }
      if (e >= cap && (e > cap || cap < bodyMasked.length)) { over = true; break; }
      if (ctx.carries({ code: bodyCode.slice(m.index!, e), masked: bodyMasked.slice(m.index!, e) })) { over = true; break; }
    }
    // W11G-2 (d): a PHP static call to a project class (`Pinger::run($h)`, `\App\Pinger::run($h)`) in this file or in
    // another file (require_once, `use App\Pinger;`): the method is followed like a function; a class found whose file does
    // not define the method (inherited, unreadable) is listed when the call carries input; a library class (`Log::info`,
    // `Str::lower`) changes nothing. `self::` / `static::` calls are lined up by CALL_PHP. Was silent (CALL_PHP skips a
    // name after `:`)
    if (lang === "php") for (const m of bodyMasked.matchAll(STATIC_PHP)) {
      if (work < 0) return;
      const cls = m[1], name = m[2];
      if (/^(?:self|static|parent)$/i.test(cls) || NOT_NAME.has(name)) continue;
      const open = m.index! + m[0].length - 1, end = table[open];
      let r: Groups | XMiss | undefined;
      /** W13A-F (REVIEW-XW-PR51 A5): the class has the method only in another case (`Pinger::RUN()`): case_only (listed) */
      const lowName = name.toLowerCase();
      const methodCase = (tix: HelperIndex) => !!lowerNames(tix).get(lowName)?.some((k) => k !== name);
      if (classIndex(sc.file, lang).classes.has(cls)) { const l = ix.byName.get(name); r = l ? [{ defs: l, sc }] : methodCase(ix) ? "case_only" : "unresolved"; }
      else {
        const ln = sc.file.link?.(cls, undefined, "class");
        if (ln === undefined || typeof ln === "string") r = ln;
        else if (sc.x + 1 > MAX_XFILE_DEPTH) r = "over_budget";
        else {
          // W12C (list 54): a target that does not define the method (inherited, unreadable) no longer drops the targets
          // that do: they are followed, and the call is listed when it carries input
          const found: Groups = [];
          let miss: XMiss | undefined = ln.unres;
          for (const t of ln) {
            const tix = indexOf(t.file, lang), l = tix?.byName.get(name);
            if (tix && !l && methodCase(tix)) { miss = "case_only"; continue; }
            if (!tix || !l) { miss ??= "unresolved"; continue; }
            found.push({ defs: l, sc: { file: t.file, ix: tix, x: sc.x + 1 } });
          }
          if (found.length && miss) found.unres = miss;
          r = found.length ? found : miss ?? "unresolved";
        }
      }
      if (r === undefined) continue;
      work -= 1 + (end > open ? end - open : Math.min(4000, bodyMasked.length - open));
      if (work < 0) { over = true; return; }
      if (typeof r === "string") { notFollowed(r, ctx, bodyCode, bodyMasked, open, end); continue; }
      if (r.unres) notFollowed(r.unres, ctx, bodyCode, bodyMasked, open, end); // W12C (list 54)
      const args = end > open ? callArgs(bodyCode, bodyMasked, open, table) : null;
      if (!args) { notFollowed("over_budget", ctx, bodyCode, bodyMasked, open, end); continue; }
      for (const g of r) if (site(g.defs, args, ctx, depth, g.sc)) return;
    }
    // XW33: a module-qualified call into another project file (`db.findUser(id)`, `from . import repo; repo.find(uid)`)
    const qcalls: Iterable<{ recv: string; name: string; open: number; unlined?: { from: number; paren: number } }> = !(sc.file.link && sc.file.nsNames?.size) ? []
      : lang === "dotnet" ? csQualifiedCalls(bodyMasked)
      : (function* () { for (const m of bodyMasked.matchAll(QCALL)) yield { recv: m[1], name: m[2], open: m.index! + m[0].length - 1 }; })();
    for (const m of qcalls) {
      if (work < 0) return;
      if (!sc.file.nsNames!.has(m.recv)) continue;
      // XW39 (0.2.10 item 12): generic arguments that cannot be lined up on a project receiver: the call is not followed;
      // listed (over_budget) when the text from its `<` to the end of its arguments carries input
      if (m.unlined) {
        const { from, paren } = m.unlined;
        const e = m.open < 0 && bodyMasked[paren] === "(" && table[paren] > paren ? table[paren] + 1 : Math.min(bodyMasked.length, paren + UNLINED_SCAN);
        work -= 1 + (e - from);
        if (work < 0) { over = true; return; }
        if (ctx.carries({ code: bodyCode.slice(from, e), masked: bodyMasked.slice(from, e) })) over = true;
        continue;
      }
      const open = m.open, end = table[open];
      work -= 1 + (end > open ? end - open : Math.min(4000, bodyMasked.length - open));
      if (work < 0) { over = true; return; }
      const r = lookup(m.name, sc, m.recv);
      if (r === undefined) continue;
      if (typeof r === "string") { notFollowed(r, ctx, bodyCode, bodyMasked, open, end); continue; }
      if (r.unres) notFollowed(r.unres, ctx, bodyCode, bodyMasked, open, end); // W12C (list 54)
      const args = end > open ? callArgs(bodyCode, bodyMasked, open, table) : null;
      if (!args) { notFollowed("over_budget", ctx, bodyCode, bodyMasked, open, end); continue; }
      for (const g of r) if (site(g.defs, args, ctx, depth, g.sc)) return;
    }
    // XW33 item 3: a call through a dotted module name (`import app.net` then `app.net.run_ping(h)`)
    if (lang === "python" && sc.file.link && sc.file.nsNames?.size) for (const m of bodyMasked.matchAll(QCALL_DOTTED)) {
      if (work < 0) return;
      if (!sc.file.nsNames.has(m[1])) continue;
      const open = m.index! + m[0].length - 1, end = table[open];
      work -= 1 + (end > open ? end - open : Math.min(4000, bodyMasked.length - open));
      if (work < 0) { over = true; return; }
      const r = lookup(m[2], sc, m[1]);
      if (r === undefined) continue;
      if (typeof r === "string") { notFollowed(r, ctx, bodyCode, bodyMasked, open, end); continue; }
      if (r.unres) notFollowed(r.unres, ctx, bodyCode, bodyMasked, open, end); // W12C (list 54)
      const args = end > open ? callArgs(bodyCode, bodyMasked, open, table) : null;
      if (!args) { notFollowed("over_budget", ctx, bodyCode, bodyMasked, open, end); continue; }
      for (const g of r) if (site(g.defs, args, ctx, depth, g.sc)) return;
    }
    // XW12 item 3: a Ruby call without brackets at a statement start (`run_ping params[:h]`)
    // 0.2.9 item 7: then along a chain of bare calls (`puts run_ping h`, `if run_ping h`), each hop past the last
    // XW20 item 1: every hop is charged before its name is looked up, and a chain start inside text an earlier chain
    // already walked is skipped (the hops partition the walked text, so that start is one of them): each character is
    // walked once (`a not a not ...` would otherwise start a chain at every `not`)
    let walked = -1;
    if (lang === "ruby") for (const m of bodyMasked.matchAll(RUBY_BARE)) {
      let name = m[1], from = m.index! + m[0].length, hop = from;
      while (hop > 0 && (bodyMasked[hop - 1] === " " || bodyMasked[hop - 1] === "\t")) hop--;
      hop -= name.length;
      if (hop < walked) continue;
      for (;;) {
        if (work < 0) { over = true; return; }
        work -= 1 + (from - hop);
        if (work < 0) { over = true; return; }
        if (from > walked) walked = from;
        // XW33 item 6: a name from a require_relative file is followed too; one that cannot be read is listed
        const own = ix.byName.get(name);
        let groups: { defs: HelperDef[]; sc: Scope }[] | null = own ? [{ defs: own, sc }] : null, miss: "unresolved" | "over_budget" | null = null;
        if (!own && sc.file.link) { const r = lookup(name, sc); if (Array.isArray(r)) { groups = r; miss = r.unres ?? null; } else if (typeof r === "string") miss = r; }
        if (groups || miss) {
          const amb = { from: -1, to: -1 };
          const to = rubyArgsEnd(bodyMasked, table, from, bodyCode, amb);
          work -= 1 + (to > from ? to - from : Math.min(MULTI_CHARS, bodyMasked.length - from));
          if (work < 0) { over = true; return; }
          if (to < 0) {
            const e = Math.min(bodyMasked.length, from + MULTI_CHARS);
            if (ctx.carries({ code: bodyCode.slice(from, e), masked: bodyMasked.slice(from, e) })) over = true;
            break;
          }
          if (amb.from >= 0 && ctx.carries({ code: bodyCode.slice(amb.from, amb.to), masked: bodyMasked.slice(amb.from, amb.to) })) over = true;
          const args: Call["args"] = [];
          let s = from;
          for (let i = from; i < to; i++) {
            const c = bodyMasked[i];
            if ((c === "(" || c === "[" || c === "{") && table[i] > i) i = table[i];
            else if (c === ",") { args.push({ code: bodyCode.slice(s, i), masked: bodyMasked.slice(s, i) }); s = i + 1; }
          }
          if (bodyMasked.slice(s, to).trim()) args.push({ code: bodyCode.slice(s, to), masked: bodyMasked.slice(s, to) });
          if (miss) { if (ctx.carries({ code: bodyCode.slice(from, to), masked: bodyMasked.slice(from, to) })) { if (miss !== "over_budget") unread = true; else over = true; } }
          if (groups) for (const g of groups) if (site(g.defs, args, ctx, depth, g.sc)) return;
        }
        RUBY_NEXT.lastIndex = from;
        const n = RUBY_NEXT.exec(bodyMasked);
        if (!n) break;
        name = n[1]; hop = n.index; from = n.index + n[0].length;
      }
    }
    // XW13 item 4: an ambiguous first argument (`run_ping -h`) to a same-file name: listed when the rest of the line
    // carries input (never parsed further)
    if (lang === "ruby") for (const m of bodyMasked.matchAll(RUBY_AMBIG)) {
      if (work < 0) return;
      // XW33 item 6: a name from a require_relative file too (listed as unread when it cannot be read)
      let kind: "over" | "unread" | null = ix.byName.has(m[1]) ? "over" : null;
      if (!kind && sc.file.link) { const r = lookup(m[1], sc); kind = r === undefined ? null : r === "unresolved" || r === "case_only" ? "unread" : "over"; }
      if (!kind) continue;
      const from = m.index! + m[0].length, nl = bodyMasked.indexOf("\n", from), e = Math.min(nl < 0 ? bodyMasked.length : nl, from + MULTI_CHARS);
      work -= 1 + (e - from);
      if (work < 0) { over = true; return; }
      if (ctx.carries({ code: bodyCode.slice(from, e), masked: bodyMasked.slice(from, e) })) { if (kind === "unread") unread = true; else over = true; }
    }
    // XW12 item 2: a call inside a string template (`"${ping(h)}"`, `"#{ping(h)}"`, `f"{ping(h)}"`) is read as code
    for (const t of templates(bodyCode, bodyMasked, lang)) {
      if (work < 0) return;
      work -= 1 + t.code.length;
      if (work < 0) { over = true; return; }
      // XW21 item b: unsure text fails closed even with no visible input: one that reads the request or names ANY
      // same-file helper (`Svc.Ping()` may read Request.Query itself) lists the route (its masked text is its raw text)
      if (t.unsure) { if (!over && (ctx.carries(t) || namesHelper(t.code, sc))) over = true; continue; }
      visit(t.code, t.masked, ctx, depth, bracketTable(t.masked), sc);
      if (work < 0) return;
    }
  };
  /** one call site: the same-file definitions of its name and its arguments; true = out of work (stop). */
  const site = (defs: HelperDef[], args: Call["args"], ctx: HandlerCtx, depth: number, sc: Scope): boolean => {
    const file = sc.file, ix = sc.ix, fid = fileId(file);
    {
      const tainted = args.map((a) => ctx.carries(a));
      const anyTaint = tainted.some(Boolean);
      // a keyword argument: Python / Kotlin `name=`, Ruby `name:` (never a scoped `Foo::Bar`; XW11 item 1)
      // XW20 item 2: a Ruby argument in the keyword hash: `name:`, a `=>` pair, a quoted-symbol key (`"a":`); its key's
      // name, or "" when the key cannot be told (a string key, `"#{k}":`)
      const rkey = lang === "ruby" ? args.map((a) => rubyHashKey(a)) : [];
      const inHash = (j: number) => rkey[j] !== undefined;
      const kws = args.map((a, j) => ((lang === "python" || lang === "jvm") ? /^\s*([A-Za-z_]\w*)\s*=(?!=)/.exec(a.masked)?.[1]
        : lang === "ruby" ? rkey[j] || undefined : undefined));
      // an overloaded name: every candidate whose parameters can take these arguments, a bodiless declaration (an
      // interface or abstract method) only when nothing else is there
      // an argument unpacked at the call (`*xs`, `**kw`, `...xs`, Go `xs...`): which parameter takes it is unknown
      const spread = args.map((a) => (lang === "js" || lang === "php" ? /^\s*\.\.\./ : lang === "go" ? /\.\.\.\s*$/ : lang === "python" || lang === "ruby" || lang === "jvm" ? /^\s*\*/ : /$^/).test(a.masked));
      // XW35C item 8: a C# definition whose parameter list cannot be lined up (open -1) fits any call, so a readable
      // harmless overload never filters it out: it stays a candidate and a tainted call to it is listed (never silent)
      const fits = (d: HelperDef) => { if (lang === "dotnet" && d.open < 0) return true; const p = paramsOf(file, ix, d, lang); return p.variadic || args.length <= p.names.length || kws.some(Boolean) || rkey.some((k) => k !== undefined) || spread.some(Boolean); };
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
          if (kw || inHash(i)) {
            // XW13 item 3: Ruby never fills a positional parameter by keyword; with no keyword parameter and no
            // **opts, keywords arrive as one hash in the parameter after the positional arguments, else unsure
            // (0.2.9 item 3: the hash takes the next free positional slot, `f(host: h)` to `def f(host, opts = {})`
            // fills `host`; a splat or block argument at the call, or an out-of-order layout, leaves it unknown)
            if (params.hash >= 0) {
              const posArgs = args.filter((a, j) => !inHash(j) && !/^\s*&(?!&)/.test(a.masked));
              const k = posArgs.some((a) => /^\s*\*/.test(a.masked)) ? -1 : rubyHashSlot(params, posArgs.length);
              if (k >= 0) take(k); else lost = true;
              return;
            }
            // XW20 item 2: a key that cannot be told goes to **opts, else it is listed (Ruby raises on it)
            // a key that cannot be told may bind any named keyword: feed **opts AND list the route (fail closed)
            if (!kw) { if (params.kwrest >= 0) take(params.kwrest); lost = true; return; }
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
          const dkey = `${fid}:${d.at}:=${[...fed].sort().join(",")}`;
          if (!memo.has(dkey)) {
            if (depth >= MAX_HELPER_DEPTH || followed >= MAX_HELPERS) over = true;
            else {
              memo.add(dkey); followed++;
              // too large to read (the same cap as a body): listed, never passed
              if (dv.masked.length > MAX_HANDLER_BYTES) over = true;
              else {
                const r = sinksOnce(dv.code, dv.masked, lang, [...fed], 0, own.ctx.mode);
                for (const h of r.res.hits) merge(h);
                if (r.res.skipped && !skipped) skipped = r.res.skipped;
                visit(dv.code, dv.masked, r.ctx, depth + 1, undefined, sc);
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
        if (fed.size === 0 && !reads(d, hCode, hMasked)) continue;
        const key = `${fid}:${d.at}:${[...fed].sort().join(",")}`;
        if (memo.has(key)) continue;
        if (depth >= MAX_HELPER_DEPTH || followed >= MAX_HELPERS) { over = true; continue; }
        memo.add(key); followed++;
        const r = sinksOnce(hCode, hMasked, lang, [...fed], 0, own.ctx.mode, file);
        for (const h of r.res.hits) merge(h);
        if (r.res.skipped && !skipped) skipped = r.res.skipped;
        visit(hCode, hMasked, r.ctx, depth + 1, undefined, sc);
        if (work < 0) return true;
      }
    }
    return false;
  };
  visit(code, masked, own.ctx, 0, own.ctx.table, root);
  if (unread && !skipped) skipped = "calls_unread";
  if ((over || blind) && !skipped) skipped = "over_budget";
  return { hits: [...out.values()], ...(skipped ? { skipped } : {}) };
}

/** Review 30 Dec 2026 (H1, detect-cmdi-1230): which sink kinds a WHOLE file calls, by the same per-language call
 *  patterns the handler checks use (comment-free, strings blanked). Used only to decide whether a changed code file that
 *  no checked route reaches is worth a "not checked" gap: a file with no sink call cannot hide one. Fail closed: an
 *  unknown extension or a lexer that throws counts as every kind. JavaScript SQL also counts the call shapes of the older
 *  JS SQL check (`.query(`, `.raw(`, `.execute(`, Prisma `$queryRawUnsafe(` / `$executeRawUnsafe(`). */
const JS_SQL_CALLS = /\.(?:query|raw|execute|unsafe)\s*\(|\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/;
const ALL_KINDS: readonly SinkKind[] = ["cmd_injection", "ssrf", "path_traversal", "sql_concat"];
export function sinkLangOf(path: string): SinkLang | undefined {
  const m = /\.([a-z]+)$/.exec(path);
  switch (m?.[1]) {
    case "ts": case "tsx": case "js": case "jsx": case "mjs": case "cjs": case "mts": case "cts": return "js";
    case "py": return "python";
    case "go": return "go";
    case "php": return "php";
    case "rb": return "ruby";
    case "java": case "kt": case "kts": return "jvm";
    case "cs": return "dotnet";
    case "rs": return "rust";
    default: return undefined;
  }
}
export function fileSinkKinds(path: string, text: string): Set<SinkKind> {
  const lang = sinkLangOf(path);
  if (!lang) return new Set(ALL_KINDS);
  let masked: string;
  try {
    masked = (lang === "js" ? prepare(text) : lang === "python" ? preparePy(text) : lang === "go" ? prepareGo(text)
      : lang === "php" ? preparePhp(text) : lang === "ruby" ? prepareRb(text) : lang === "jvm" ? prepareJvm(text, /\.kts?$/.test(path))
      : lang === "dotnet" ? prepareCs(text) : prepareRust(text)).masked;
  } catch {
    return new Set(ALL_KINDS);
  }
  const r = RULES[lang], out = new Set<SinkKind>();
  // .search, never .test: the RULES patterns carry the g flag (a shared lastIndex would skip matches across files)
  if (masked.search(r.cmdCalls) !== -1) out.add("cmd_injection");
  if (masked.search(r.ssrfCalls) !== -1) out.add("ssrf");
  if (masked.search(r.pathCalls) !== -1) out.add("path_traversal");
  if (masked.search(r.sqlCalls) !== -1 || (lang === "js" && JS_SQL_CALLS.test(masked))) out.add("sql_concat");
  return out;
}
/** Review 30 Dec 2026 (H1 rule c): signs in a JS/TS file's own text that it runs in the browser, so a fetch() in it is
 *  a call from the user's browser, never a server-side request forgery. Read from the comment-free text (the masked text
 *  blanks the strings these signs are). `.tsx` as a whole is NOT a sign on its own when it says "use server" (Next.js
 *  server actions and route handlers live there). */
const CLIENT_IMPORT = /(?:\bfrom|\bimport|\brequire\s*\()\s*["'](?:react|react-dom|vue|svelte|next\/navigation|@angular\/[\w.-]+)(?:\/[^"'\n]*)?["']/;
const CLIENT_DIR = /(^|\/)(components|client|frontend|web|ui|public|static|browser)\//;
const SERVER_API_DIR = /(^|\/)(pages|app)\/api\//;
export function jsClientSide(path: string, text: string): boolean {
  let code: string;
  try { code = prepare(text).code; } catch { return false; }
  if (/^\s*(["'])use client\1/.test(code)) return true;
  const useServer = /(^|[\s;{])(["'])use server\2/.test(code);
  if (/\.(tsx|jsx)$/.test(path) && !useServer) return true;
  if (CLIENT_IMPORT.test(code)) return true;
  return CLIENT_DIR.test(path) && !SERVER_API_DIR.test(path);
}
