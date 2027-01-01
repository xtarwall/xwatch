/**
 * Does an answer give a stranger nothing? Read as a small grammar that has to use up the WHOLE text. Harmless are only:
 * a fixed text, a number, a status, true / false / null, a caught error and its message, a literal object or array made
 * of these, and a known answer or error call around these (`res.status(401).json({ error: "no" })`). The bare request or
 * response object may be handed to an error helper. Anything else, down to one character left over, is not harmless: an
 * unknown name or call, a spread, a joined or filled-in string, a conditional, a field of the request or the response.
 * There is no list of suspicious things here, so a new way to hide a value is refused without being known.
 *
 * Linear: one pass over the tokens, no going back. Bounded: 4,000 characters, 12 levels.
 */
export type AnswerLang = "js" | "go" | "php" | "jvm" | "csharp" | "python" | "ruby";

/** Helpers that answer with an error, by their whole name: the known words and endings only (`sendNotFoundItems` is none). */
export const ERR_HELPER = /^(?:(?:send|json|html|text|xml|api|http|new|make|create|return|render|response|respond|reply|write|throw|raise|handle|show|to|server|with|client|internal|auth|status|abort|_){0,4}(?:unauthori[sz]ed|un_?authenticated|forbidden|bad_?request|not_?found|access_?denied|permission_?denied|not_?allowed|conflict|invalid_?(?:request|token|credentials|session)|(?:validation_?)?problem|err(?:or)?s?)_?(?:response|error|exception|json|result|page|handler|reply|message|f)?|HttpResponse(?:Forbidden|BadRequest|NotFound|NotAllowed|Gone|ServerError|Unauthorized)|deny|deny_access|reject|abort|challenge|forbid|fail|request_authentication|request_http_\w{1,12}_authentication)[!?]?$/i;
const ERR_CLASS = /^(?:[A-Z]\w{0,80})?(?:Error|Exception)$/;
/** where a status constant may come from: `{ user: req.found }` is no status. */
const STATUS_ROOT = /^(?:http|HttpStatus|HttpStatusCode|StatusCodes|status|Response|JsonResponse|HttpServletResponse|codes|connect)$/;
/** Rails: the address of the sign-in page or the front page, by its generated name. */
const SIGN_IN_PATH = /^(?:\w{1,40}_)?(?:sessions?|login|log_in|signin|sign_in|root)(?:_menu)?_(?:path|url)$/;
const ERR_VALUE = /^[$@]?(?:e|ex|exc|err|error|exception)$/;
const ERR_PART = /^(?:message|getMessage|Error|name|code|getCode|getLocalizedMessage)$/;
const CONST = /^(?:true|false|null|nil|None|True|False|undefined|NULL|TRUE|FALSE)$/;
const STATUS_NAME = /^(?:HTTP_|Status|SC_)?(?:\d{3}_)?(?:BAD_?REQUEST|UNAUTHORI[SZ]ED|FORBIDDEN|NOT_?FOUND|CONFLICT|GONE|NO_?CONTENT|NOT_?MODIFIED|TOO_?MANY_?REQUESTS|UNPROCESSABLE_?\w{0,20}|INTERNAL_?SERVER_?ERROR|SERVICE_?UNAVAILABLE|METHOD_?NOT_?ALLOWED|PAYMENT_?REQUIRED|FOUND|SEE_?OTHER|TEMPORARY_?REDIRECT|PERMANENT_?REDIRECT|MOVED_?PERMANENTLY|MOVED_?TEMPORARILY)$/i;
/** the request and the response as a whole: an error helper needs them, an answer body never gets them. */
const WHOLE = /^(?:r|req|request|w|rw|res|resp|response|reply|writer|c|ctx|context|\$request)$/;
/** where an answer call may hang. `user.json()` and `rows.map(...)` hang on something else. */
const ROOT = /^(?:res|resp|response|reply|w|rw|writer|c|ctx|context|call|http|Response|NextResponse|json|echo|gin|fiber|ResponseEntity|ServerResponse|Results|TypedResults|HttpResponse|JsonResponse|status|errors|fmt|io|connect|this|\$this|self)$/;
const BARE = /^(?:json|jsonify|response|make_response|redirect|permanentRedirect|redirect_to|redirect_to_login|to_route|back|head|halt|render|send_error|Response|NextResponse|JsonResponse|JSONResponse|PlainTextResponse|HttpResponse|HttpResponseRedirect|RedirectResponse|ResponseEntity|StatusCode|StatusCodeResult|NoContent|Redirect|LocalRedirect|RedirectToAction|RedirectToPage|RedirectToRoute)$/;
const METHOD = /^(?:json|jsonp|send|end|status|code|sendStatus|SendStatus|Status|JSON|String|Text|text|Abort|AbortWithStatus|AbortWithStatusJSON|AbortWithError|NoContent|noContent|build|body|respond|respondText|sendError|sendRedirect|setStatus|WriteHeader|Write|WriteString|write|writeHead|Encode|NewEncoder|Redirect|RedirectToAction|redirect|route|to|guest|type|StatusCode|SendString|Error|NewHTTPError|NewError|New|Errorf|Fprint|Fprintf|Fprintln|Json)$/;
/** these say nothing by themselves and hand back what is inside something else when they are empty: `response.json()`. */
const READER = /^(?:json|text|body|String|write|Write|render|response)$/;
/** framework functions that turn a fixed route name into its address. */
const ADDRESS = /^(?:route|url_for|reverse|reverse_lazy)$/;

type Tok = { k: "str" | "num" | "id" | "sym" | "op"; v: string; s: number; e: number };

class Left extends Error {}

class Reader {
  private i = 0;
  private readonly t: Tok[] = []; private readonly lang: AnswerLang; private readonly c: string;
  constructor(masked: string, code: string, lang: AnswerLang) {
    this.lang = lang; this.c = code;
    const re = /\s+|("[^"\n]*"|'[^'\n]*'|`[^`]*`)|(\d[\w.]*)|([$@]{0,2}[A-Za-z_]\w*[!?]?)|(\.\.\.|->|=>|::|\?\.|:[a-z_]\w*|[\s\S])/y;
    for (let p = 0; p < masked.length;) {
      re.lastIndex = p;
      const m = re.exec(masked)!;
      const s = p; p = re.lastIndex;
      if (m[1]) this.t.push({ k: "str", v: m[1], s, e: p });
      else if (m[2]) this.t.push({ k: "num", v: m[2], s, e: p });
      else if (m[3]) { // `name!` and `name?` are names in Ruby only
        const cut = /[!?]$/.test(m[3]) && lang !== "ruby" ? 1 : 0; p -= cut;
        this.t.push({ k: "id", v: cut ? m[3].slice(0, -1) : m[3], s, e: p });
      } else if (m[4]) {
        if (/^:[a-z_]/.test(m[4])) { if (lang === "ruby") this.t.push({ k: "sym", v: m[4], s, e: p }); else { p = s + 1; this.t.push({ k: "op", v: ":", s, e: p }); } }
        else this.t.push({ k: "op", v: m[4], s, e: p });
      }
    }
  }
  private is(v: string, at = 0): boolean { const t = this.t[this.i + at]; return t?.k === "op" && t.v === v; }
  private eat(v: string): boolean { if (!this.is(v)) return false; this.i++; return true; }
  private need(v: string): void { if (!this.eat(v)) throw new Left(); }
  private dot(): boolean { return this.eat(".") || this.eat("->") || this.eat("::"); }
  /** the whole text, or nothing. */
  all(): boolean {
    while (this.t[this.i]?.k === "id" && /^(?:await|new|throw|raise|return)$/.test(this.t[this.i]!.v)) { if (this.t[this.i]!.v === "new" && this.is("{", 1)) break; this.i++; }
    if (this.i >= this.t.length) return true; // a bare `return`
    if (this.lang === "ruby" && this.words()) return this.end();
    do this.part(0); while (this.eat(","));
    return this.end();
  }
  private end(): boolean {
    if (this.lang === "ruby" && this.t[this.i]?.v === "and" && this.t[this.i + 1]?.v === "return") this.i += 2;
    while (this.eat(";"));
    return this.i === this.t.length;
  }
  /** Ruby's answers without parentheses: `render json: { error: "no" }, status: :forbidden`, `head :unauthorized`. */
  private words(): boolean {
    const t = this.t[this.i]!, n = this.t[this.i + 1];
    if (t.k !== "id" || n?.v === "(") return false;
    if (ERR_HELPER.test(t.v) && (!n || n.v === ";" || n.v === "and")) { this.i++; return true; }
    if (!/^(?:head|render|redirect_to|halt|error!)$/.test(t.v) || !n) return false;
    this.i++;
    this.list(t.v, "", 0);
    return true;
  }
  /** one value of the answer: a value, or an answer call. `bare`: the request or response as a whole may stand here. */
  private part(depth: number, bare = false, address = false): void {
    if (depth > 12) throw new Left();
    const t = this.t[this.i];
    if (!t) throw new Left();
    if (t.k === "str") {
      const text = this.c.slice(t.s, t.e);
      // a text that is filled in at run time is not fixed
      if (text[0] === "`" && this.lang === "js" ? /\$\{/.test(text) : text[0] === '"' && (this.lang === "ruby" ? /#[{@$]/.test(text) : (this.lang === "php" || this.lang === "jvm") && /\$[\w{]/.test(text))) throw new Left();
      this.i++; return;
    }
    if (t.k === "num" || t.k === "sym") { this.i++; return; }
    if (t.k === "op") {
      if (t.v === "{") { this.i++; this.entries("}", depth); return; }
      if (t.v === "[") {
        this.i++;
        if (this.is("]") && this.lang === "go") { // []byte("no"), []string{"no"}
          this.i++;
          const n = this.t[this.i]; if (n?.k !== "id" || !/^(?:byte|string)$/.test(n.v)) throw new Left();
          this.i++;
          if (this.eat("(")) { this.part(depth + 1); this.need(")"); return; }
          this.need("{"); this.entries("}", depth); return;
        }
        this.entries("]", depth); return;
      }
      if (t.v === "(" && this.lang === "python") { this.i++; this.entries(")", depth); return; }
      throw new Left();
    }
    if (t.v === "new") { this.i++; if (this.eat("{")) { this.entries("}", depth); return; } const n = this.t[this.i]; if (n?.k !== "id" || !(ERR_CLASS.test(n.v) || BARE.test(n.v))) throw new Left(); }
    if (t.v === "map" && this.is("[", 1)) { // Go: map[string]any{"error": "no"}
      this.i += 2;
      if (this.t[this.i++]?.v !== "string") throw new Left();
      this.need("]");
      const n = this.t[this.i++]; if (!n || !/^(?:string|any|interface)$/.test(n.v)) throw new Left();
      if (n.v === "interface") { this.need("{"); this.need("}"); }
      this.need("{"); this.entries("}", depth); return;
    }
    this.named(depth, bare, address);
  }
  private named(depth: number, bare: boolean, address: boolean): void {
    const first = this.t[this.i++]!;
    if (first.k !== "id") throw new Left();
    const path = [first.v];
    while (this.t[this.i + 1]?.k === "id" && this.dot()) path.push(this.t[this.i++]!.v);
    const last = path[path.length - 1]!, root = path[0]!, one = path.length === 1;
    if (this.lang === "go" && this.is("{") && /^(?:gin\.H|fiber\.Map|echo\.Map)$/.test(path.join("."))) { this.i++; this.entries("}", depth); return; }
    if ((this.lang === "jvm" || this.lang === "csharp") && this.is("<")) { this.i++; if (this.t[this.i]?.k === "id") this.i++; this.need(">"); }
    if (!this.is("(")) {
      if (one ? CONST.test(root) || ERR_VALUE.test(root) || (bare && WHOLE.test(root)) || (address && this.lang === "ruby" && SIGN_IN_PATH.test(root)) : ERR_VALUE.test(root) && path.length === 2 && ERR_PART.test(last)) return;
      if ((STATUS_NAME.test(last) && (one ? /^[A-Z_\d]+$/.test(last) : STATUS_ROOT.test(root))) || (root === "codes" && path.length === 2) || (root === "http" && /^Status[A-Z]\w*$/.test(last))) return;
      throw new Left();
    }
    if (ERR_VALUE.test(root) && !one) { if (path.length !== 2 || !ERR_PART.test(last)) throw new Left(); this.i++; this.need(")"); return; }
    if (STATUS_NAME.test(last) && !one && ROOT.test(root) && this.is(")", 1)) { this.i += 2; } // `ResponseEntity.notFound()`, `.value()` below
    else if (!one && root === "JSON" && last === "stringify") { this.i++; this.part(depth + 1); this.need(")"); return; }
    else if (/^(?:Map|List)$/.test(root) && last === "of") { this.i++; this.list(last, root, depth + 1); this.need(")"); return; }
    else if (address && (ADDRESS.test(last) || (this.lang === "ruby" && SIGN_IN_PATH.test(last) && (one || (root === "main_app" && path.length === 2))))) { this.i++; this.list(last, root, depth + 1); this.need(")"); return; }
    else this.call(last, root, one, depth);
    // and what hangs on it: `.json(...)`, `.build()`, `->route('login')`
    while (this.dot()) { const n = this.t[this.i++]; if (n?.k !== "id" || !this.is("(") || !(METHOD.test(n.v) || STATUS_NAME.test(n.v))) throw new Left(); this.call(n.v, "res", false, depth, true); }
  }
  private call(name: string, root: string, one: boolean, depth: number, chained = false): void {
    const next = one && name === "next" && this.lang === "js";
    // a helper is the answer itself; inside an answer, or hanging on something else, it may be a reader (`rows.error()`)
    const helper = ERR_HELPER.test(name) && (one || chained || ROOT.test(root) || (depth === 0 && !/^err(?:or)?s?$/i.test(name))) && (depth === 0 || !this.is(")", 1));
    const ok = helper || (ERR_CLASS.test(name) && (one || chained || ROOT.test(root))) || (STATUS_NAME.test(name) && (chained || ROOT.test(root))) || next || (one ? BARE.test(name) : ROOT.test(root) && METHOD.test(name));
    if (!ok) throw new Left();
    this.need("(");
    if (this.is(")") && !ERR_HELPER.test(name) && READER.test(name) && !chained && !(this.lang === "php" && one)) throw new Left();
    if (next && this.is(")")) throw new Left();
    this.list(name, root, depth + 1);
    this.need(")");
  }
  /** the arguments of a call, up to its bracket. */
  private list(name: string, root: string, depth: number): void {
    if (this.is(")") || this.i >= this.t.length) return;
    // the request and the response are handed to error helpers and to functions that write to the response, never put into a body
    const bare = ERR_HELPER.test(name) || /redirect/i.test(name) || /^(?:render|Fprint\w*|WriteString|NewEncoder)$/.test(name) || root === "http", address = /redirect|^to$/i.test(name);
    let fixed = name !== "render"; // a page by its name may show anything; a body or an error status is needed
    do {
      if (this.is(")")) break; // a comma at the end
      const t = this.t[this.i], n = this.t[this.i + 1];
      if (t?.k === "id" && n?.k === "op" && (n.v === "=" || n.v === ":") ) { this.i += 2; if (/^(?:json|plain|status|status_code)$/.test(t.v)) fixed = true; else if (name === "render" && !/^(?:layout|content_type)$/.test(t.v)) throw new Left(); this.part(depth); }
      else { if (name === "render" && this.lang === "ruby") throw new Left(); this.part(depth, bare, address); } // `render :all` shows a page of the app
    } while (this.eat(","));
    if (!fixed) throw new Left();
  }
  /** the inside of a literal object or array. */
  private entries(close: string, depth: number): void {
    while (!this.eat(close)) {
      const t = this.t[this.i], n = this.t[this.i + 1];
      if (!t) throw new Left();
      if ((t.k === "id" || t.k === "str" || t.k === "num") && n?.k === "op" && (n.v === ":" || n.v === "=>" || (n.v === "=" && this.lang === "csharp"))) this.i += 2;
      else if (t.k === "sym" && n?.v === "=>") this.i += 2;
      this.part(depth + 1);
      if (!this.eat(",") && !this.is(close)) throw new Left();
    }
  }
}

/** true = the whole text is one of the answers above. */
export function harmless(masked: string, code: string, lang: AnswerLang): boolean {
  if (masked.length > 4_000 || masked.length !== code.length) return false;
  try { return new Reader(masked, code, lang).all(); } catch (e) { if (e instanceof Left) return false; throw e; }
}
