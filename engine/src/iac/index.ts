/**
 * XW-IAC: read infrastructure as code on this machine and report what looks exposed, "detected, not proven".
 *
 *   Terraform (.tf) · CloudFormation (YAML / JSON) and SAM · CDK output (cdk.out/*.template.json) · ARM JSON · Bicep ·
 *   Kubernetes manifests · Helm values.yaml (templates/ are not rendered: listed) · Pulumi YAML resources (Pulumi.yaml with runtime yaml, through
 *   pulumi.ts; programs in other runtimes and stack settings files: noted).
 *
 * Local only: this module is never imported by the payload builder or the mapper, so nothing about infrastructure
 * enters the coded summary sent to the brain (schema v1 untouched; engine/test/iac.test.ts proves the payload is byte
 * for byte the same with and without IaC files). Files are listed by hardened git and read through the same
 * containment as the mapper (no symlinks, realpath inside the repo, O_NOFOLLOW, size caps). A file that cannot be read
 * is a coverage entry, never a throw.
 */
import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { basename, dirname, join, posix } from "node:path";
import { git, rootRelOf, within, MAX_PATH_LEN, type ResolvedRepo } from "../mcp/repo.ts";
import { Ctx } from "./ctx.ts";
import { checkCfn, looksLikeCfn } from "./cfn.ts";
import { armNormalize, armResources, checkArm, looksLikeArm } from "./arm.ts";
import { parseBicep, type BicepModuleCall } from "./bicep.ts";
import { parseHcl } from "./hcl.ts";
import { checkTfDir, collectTf, type TfDir } from "./terraform.ts";
import { collectPulumi, pulumiLiterals, pulumiRuntime, stackConfigKeys, type PulumiPart } from "./pulumi.ts";
import { checkHelmValues, checkK8sDoc, looksLikeK8s, newNamespaces } from "./k8s.ts";
import { loadYamlLib, readYaml, YamlUnreadable } from "./yaml.ts";
export { loadYamlLib } from "./yaml.ts";
import { Budget, BudgetExceeded, DepthExceeded, MAX_DEPTH, RULES, bracketDepthOver, fromJson, get, str, type IacCoverage, type IacFinding, type IacFormat, type Value } from "./model.ts";

export { RULES } from "./model.ts";
export type { IacFinding, IacCoverage, RuleId } from "./model.ts";

export const MAX_IAC_LISTED = 20_000;
export const MAX_IAC_FILES = 2_000;
export const MAX_IAC_FILE_BYTES = 512 * 1024;
export const MAX_IAC_TOTAL_BYTES = 32 * 1024 * 1024;
export const MAX_IAC_FINDINGS = 2_000;
const budgetFor = (len: number) => new Budget(50_000 + len * 24);

export interface IacReport {
  filesRead: number;
  formats: Partial<Record<IacFormat, number>>;
  findings: IacFinding[];
  notUnderstood: IacCoverage[];
  /** the repo-root path relative to the git top ("" or "sub/dir/"), for SARIF URIs. */
  rootRel: string;
}

/** What each coverage reason means, in plain words (ours, safe to print). */
export const IAC_REASONS: Record<string, string> = {
  file_too_large: "the file is too large to read", file_cap: "past the file-count cap", symlink: "a linked file (never followed)",
  unreadable: "the file could not be read", total_cap: "past the total-size cap",
  yaml_unparsed: "the YAML could not be parsed", json_unparsed: "the JSON could not be parsed", hcl_unparsed: "the Terraform could not be parsed",
  bicep_unparsed: "the Bicep could not be parsed", too_deep: "nested deeper than the reader goes", too_many_documents: "too many YAML documents in one file",
  too_complex: "too large or complex to read within the work budget",
  yaml_reader_unavailable: "the YAML reader is not installed here (run XWatch from npm or after npm ci to read YAML)",
  helm_template_not_rendered: "Helm templates are not rendered (values.yaml is read)",
  pulumi_program_not_read: "Pulumi resources are built by program code; that code is read by the language packs, not as infrastructure",
  pulumi_yaml_no_resources: "a Pulumi YAML project whose program was not found here: no resources in Pulumi.yaml or a Main.yaml / Main.json beside it, or a main: folder outside the scanned folder or with no Main file read here; that part is not read, so cross-resource conclusions (no WAF) are not drawn",
  pulumi_type_not_read: "a Pulumi resource type the reader has no mapping for: not checked, so cross-resource conclusions (no WAF) are not drawn for this file",
  pulumi_azure_native_not_read: "an azure-native Pulumi resource: not read yet (the classic azure provider is), so cross-resource conclusions are not drawn for this file",
  pulumi_properties_unresolved: "a Pulumi value that is not evaluated (a fn:: call, a ${...} naming something not in this project, config with no literal default or one a stack settings file sets, a variable that is not a literal, a YAML alias, or a JSON string that does not parse): that value is not checked",
  terraform_json_not_read: "Terraform JSON syntax (.tf.json) is not read yet, so its folder is partial (no cross-file conclusions such as no WAF, and a module call into it is not followed)",
  module_not_followed: "a module call: the module's resources are not followed",
  module_remote_not_read: "a remote module (Terraform registry, git, URL, or a Bicep registry / template spec): its resources are not read, so cross-file conclusions (no WAF) are not drawn",
  module_local_not_read: "a local module that was not read here (outside the scanned folder, skipped, capped, unparsable or missing): its resources are not followed",
  module_source_unresolved: "a module whose source is an expression: not followed",
  module_nested_not_followed: "the module calls further modules; modules are followed one level only, so cross-file conclusions (no WAF) are not drawn",
  module_follow_cap: "more module calls (or module resources) than the reader follows for one folder or file; the rest are not followed",
  waf_not_concluded: "a firewall may be attached from somewhere not read here (module, other stack or unresolved reference), so no-WAF is not concluded",
  networkpolicy_not_concluded: "not every manifest could be read (or Helm templates hold some), so a missing NetworkPolicy is not concluded",
  iac_skipped_path: "a fixture, generated or build-output folder (fixtures, testdata, __tests__, dist, build, coverage): not read as infrastructure",
  listing_cap: "the repository lists more candidate files than the reader looks at; the rest were not read",
  sniff_cap: "too many JSON / YAML files to look into; the rest were not read",
  tf_dir_partial: "some .tf files of this folder were not read, so cross-file conclusions (no WAF) are not drawn",
  kustomize_overlays_not_applied: "Kustomize namespaces and overlays are not applied, so a missing NetworkPolicy is not concluded",
  acl_blocked_by_public_access_block: "a public ACL that the bucket's public access block blocks and ignores (not flagged)",
  dynamic_block_not_read: "a dynamic block: its generated blocks are not read",
  bicep_stray_bracket: "a stray closing bracket was stepped over; the rest of the file was read",
  bicep_existing_not_read: "an existing resource declared in a [for ...] loop or another form the reader does not walk: child resources in its body are not read, so no-WAF is not concluded for Front Door here or in a caller",
  pulumi_main_shared_cap: "more Pulumi projects name this Main.yaml / Main.json than the reader follows; for this project the program is not read, so cross-resource conclusions (no WAF) are not drawn",
  pulumi_get_not_lookup: "a Pulumi get: that is not an object with an id: the resource is checked as declared here, but it may be a lookup of a resource declared elsewhere",
  coverage_cap: "more not-understood entries of one kind than its per-file share (the number is the count left out); no-WAF and NetworkPolicy entries each have their own share, so other kinds never push them out",
  findings_cap: "more findings than the per-file or total cap; the rest are not listed",
};

/** which listed paths are IaC candidates (cheap, by name). Dependencies and tool state are never this repo's
 *  infrastructure (silent). Fixture, generated and build-output folders are skipped WITH a coverage entry per folder
 *  (REVIEW-XWIAC M4); `test/` and `tests/` are read: `environments/test/main.tf` is ordinary infrastructure. */
const DENY = /(^|\/)(node_modules|\.git|\.terraform|\.terragrunt-cache|vendor|\.venv|venv|\.github)\//;
const SOFT_SKIP = /^(.*?(?:^|\/)(?:fixtures|__fixtures__|__tests__|testdata|dist|build|coverage))\//;
const CANDIDATE = /\.(tf|bicep|ya?ml|json)$/;
const NOT_IAC_NAME = (p: string) => p.endsWith("package.json") || p.endsWith("package-lock.json") || /(^|\/)tsconfig[^/]*\.json$/.test(p);

export function isIacCandidate(p: string): boolean {
  return CANDIDATE.test(p) && !DENY.test(p) && !SOFT_SKIP.test(p) && !NOT_IAC_NAME(p);
}

/** Names that say "infrastructure" (read before other JSON / YAML, so locale files never push them past the cap). */
const IAC_NAME = /(^|\/)(infra|infrastructure|deploy|deployment|deployments|k8s|kube|kubernetes|helm|charts?|manifests|cloudformation|cfn|cdk\.out|terraform|bicep|arm|stacks?|templates?|environments|envs|ops|platform|kustomize|overlays|base)(\/|$)|(^|\/)(Chart|values[^/]*|kustomization|Pulumi[^/]*|[^/]*template[^/]*|[^/]*stack[^/]*)\.(ya?ml|json)$/i;
const rank = (p: string) => (p.endsWith(".tf") || p.endsWith(".bicep") ? 0 : IAC_NAME.test(p) ? 1 : 2);

/** Pure: listed paths (already relative to the scan root) → the ordered candidates to look at, plus coverage entries
 *  for what is skipped by path or past the listing cap. Linear plus one sort. */
export function selectIacPaths(listed: readonly string[], cap = MAX_IAC_LISTED): { ordered: string[]; skipped: IacCoverage[] } {
  const skipped: IacCoverage[] = [];
  const softDirs = new Map<string, number>();
  const cands: string[] = [];
  for (const p of new Set(listed)) {
    if (!CANDIDATE.test(p) || DENY.test(p) || NOT_IAC_NAME(p)) continue;
    const m = SOFT_SKIP.exec(p);
    if (m) { if (!p.endsWith(".json")) softDirs.set(m[1]!, (softDirs.get(m[1]!) ?? 0) + 1); continue; }
    cands.push(p);
  }
  let n = 0;
  for (const [d, k] of [...softDirs.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (n++ < 50) skipped.push({ file: d, line: k, reason: "iac_skipped_path" });
  }
  if (softDirs.size > 50) skipped.push({ file: `${softDirs.size - 50} more folder(s)`, line: 0, reason: "iac_skipped_path" });
  cands.sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : a > b ? 1 : 0));
  if (cands.length > cap) {
    skipped.push({ file: `${cands.length - cap} file(s), first ${cands[cap]}`, line: 0, reason: "listing_cap" });
    for (const p of cands.slice(cap)) if (p.endsWith(".tf")) skipped.push({ file: dirname(p), line: 0, reason: "tf_dir_partial" });
    cands.length = cap;
  }
  return { ordered: cands, skipped: dedupeDirs(skipped) };
}
const dedupeDirs = (s: IacCoverage[]) => { const seen = new Set<string>(); return s.filter((c) => c.reason !== "tf_dir_partial" || (!seen.has(c.file) && !!seen.add(c.file))); };

/** The cheap content sniff on a file's head: does this JSON / YAML look like infrastructure at all? */
const SNIFF_BYTES = 64 * 1024;
const MAX_SNIFF_TOTAL = 64 * 1024 * 1024;
export function headLooksIac(path: string, head: string): boolean {
  const base = basename(path);
  if (/^(Chart|kustomization)\.ya?ml$/.test(base) || /^Pulumi(\.[^/]+)?\.ya?ml$/.test(base) || /^values[^/]*\.ya?ml$/.test(base)) return true;
  // .tf.json is listed (and makes its folder partial); a Main.yaml / Main.json next to a Pulumi.yaml holds its program
  if (path.endsWith(".tf.json") || /^Main\.(ya?ml|json)$/.test(base)) return true;
  if (/(^|\/)cdk\.out\/[^/]+\.template\.json$/.test(path)) return true;
  if (head.includes("AWSTemplateFormatVersion") || head.includes("AWS::") || head.includes("deploymentTemplate.json")) return true;
  return /^apiVersion:/m.test(head) && /^kind:/m.test(head);
}

/** Read the repo's IaC files and check them. Never throws for file content; repo refusals come from the caller. */
export async function scanIac(repo: ResolvedRepo): Promise<IacReport> {
  await loadYamlLib();
  const out = await git(repo.top, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
  const rootRel = rootRelOf(repo);
  const listed = out.split("\0")
    .filter((p) => p !== "" && p.length <= MAX_PATH_LEN && !/[\u0000-\u001f\u007f]/.test(p) && p.startsWith(rootRel))
    .map((p) => p.slice(rootRel.length));
  const { ordered, skipped } = selectIacPaths(listed);
  const files: { path: string; text: string }[] = [];
  let total = 0, sniffed = 0, overCap = 0, firstOver = "", sniffOver = 0;
  for (const p of ordered) {
    const isTfOrBicep = p.endsWith(".tf") || p.endsWith(".bicep");
    if (files.length >= MAX_IAC_FILES) {
      if (isTfOrBicep || overCap === 0) { overCap++; if (!firstOver) firstOver = p; if (p.endsWith(".tf")) skipped.push({ file: dirname(p), line: 0, reason: "tf_dir_partial" }); continue; }
      overCap++; continue;
    }
    const abs = join(repo.root, p);
    try {
      const st = await lstat(abs);
      if (st.isSymbolicLink()) { skipped.push({ file: p, line: 0, reason: "symlink" }); continue; }
      if (!st.isFile()) continue;
      const real = await realpath(abs);
      if (real !== abs || !within(repo.root, real)) { skipped.push({ file: p, line: 0, reason: "symlink" }); continue; }
      const fh = await open(real, constants.O_RDONLY | constants.O_NOFOLLOW);
      try {
        const s2 = await fh.stat();
        if (!s2.isFile()) continue;
        if (!isTfOrBicep) {
          // a cheap look at the head first: non-IaC JSON / YAML (locales, schemas) never count against the IaC caps (M4)
          if (sniffed >= MAX_SNIFF_TOTAL) { sniffOver++; continue; }
          const n = Math.min(SNIFF_BYTES, s2.size);
          const buf = Buffer.alloc(n);
          const { bytesRead } = await fh.read(buf, 0, n, 0);
          sniffed += bytesRead;
          if (!headLooksIac(p, buf.subarray(0, bytesRead).toString("utf8"))) continue;
        }
        if (s2.size > MAX_IAC_FILE_BYTES) { skipped.push({ file: p, line: 0, reason: "file_too_large" }); if (p.endsWith(".tf")) skipped.push({ file: dirname(p), line: 0, reason: "tf_dir_partial" }); continue; }
        if (total + s2.size > MAX_IAC_TOTAL_BYTES) { skipped.push({ file: p, line: 0, reason: "total_cap" }); if (p.endsWith(".tf")) skipped.push({ file: dirname(p), line: 0, reason: "tf_dir_partial" }); continue; }
        total += s2.size;
        const buf = Buffer.alloc(s2.size);
        const { bytesRead } = await fh.read(buf, 0, s2.size, 0);
        files.push({ path: p, text: buf.subarray(0, bytesRead).toString("utf8") });
      } finally { await fh.close(); }
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") continue;
      skipped.push({ file: p, line: 0, reason: "unreadable" });
    }
  }
  if (overCap) skipped.push({ file: `${overCap} candidate file(s), first ${firstOver}`, line: 0, reason: "file_cap" });
  if (sniffOver) skipped.push({ file: `${sniffOver} JSON / YAML file(s)`, line: 0, reason: "sniff_cap" });
  return { ...scanIacFiles(files, skipped), rootRel };
}

/** a short sniff of what a YAML / JSON file is, before any parse. */
function sniff(path: string, text: string, chartDirs: Set<string>): IacFormat | "helm-template" | null {
  const base = basename(path);
  if (/^Pulumi(\.[^/]+)?\.ya?ml$/.test(base)) return "pulumi";
  for (const c of chartDirs) if (path.startsWith(c === "." ? "templates/" : `${c}/templates/`)) return "helm-template";
  if (path.endsWith(".json")) {
    if (/(^|\/)cdk\.out\/[^/]+\.template\.json$/.test(path)) return "cdk";
    const head = text.slice(0, 4096);
    if (head.includes("deploymentTemplate.json")) return "arm";
    if (text.includes("AWSTemplateFormatVersion") || text.includes('"AWS::')) return "cloudformation";
    return null;
  }
  if (/^values[^/]*\.ya?ml$/.test(base) && chartDirs.has(dirname(path))) return "helm-values";
  if (base === "values.yaml" || base === "values.yml") return "helm-values";
  if (text.includes("AWSTemplateFormatVersion") || /Type:\s{0,4}["']?AWS::/.test(text.slice(0, 65536))) return "cloudformation";
  if (/^apiVersion:/m.test(text) && /^kind:/m.test(text)) return "kubernetes";
  return null;
}

/** Pure core: check already-read files (tests call this directly, after `await loadYamlLib()`). */
export function scanIacFiles(files: { path: string; text: string }[], skipped: IacCoverage[] = []): IacReport {
  const findings: IacFinding[] = [];
  const notUnderstood: IacCoverage[] = [...skipped];
  const formats: Partial<Record<IacFormat, number>> = {};
  const count = (f: IacFormat) => { formats[f] = (formats[f] ?? 0) + 1; };
  const chartDirs = new Set(files.filter((f) => basename(f.path) === "Chart.yaml").map((f) => dirname(f.path)));
  for (const c of chartDirs) if (files.some((f) => f.path.startsWith(c === "." ? "templates/" : `${c}/templates/`))) notUnderstood.push({ file: c === "." ? "templates" : `${c}/templates`, line: 0, reason: "helm_template_not_rendered" });
  const fail = (file: string, e: unknown, kind: string) => {
    const reason = e instanceof BudgetExceeded ? "too_complex" : e instanceof DepthExceeded || e instanceof RangeError ? "too_deep" : e instanceof YamlUnreadable ? e.reason : kind;
    notUnderstood.push({ file, line: 0, reason });
  };
  const ctxs: Ctx[] = [];
  const tfDirs = new Map<string, TfDir>();
  for (const sk of skipped) if (sk.reason === "tf_dir_partial" || sk.file.endsWith(".tf") || sk.file.endsWith(".tf.json")) {
    const d = sk.reason === "tf_dir_partial" ? sk.file : dirname(sk.file);
    tfDirs.set(d, tfDirs.get(d) ?? { resources: [], hasModules: true, ctxs: [] }); // never conclude no-WAF on a partial folder
  }
  const ns = newNamespaces();
  // folded or per-folder entries name no single .yaml file, so they count by reason (a capped manifest may be one)
  const PARTIAL = new Set(["file_cap", "listing_cap", "sniff_cap", "iac_skipped_path"]);
  let k8sComplete = chartDirs.size === 0 && !skipped.some((s) => /\.ya?ml$/.test(s.file) || PARTIAL.has(s.reason));
  // M5: Kustomize sets namespaces (and patches) that the manifests alone do not show
  const kustomize = files.find((f) => /(^|\/)kustomization\.ya?ml$/.test(f.path));
  if (kustomize) { k8sComplete = false; notUnderstood.push({ file: kustomize.path, line: 0, reason: "kustomize_overlays_not_applied" }); }
  let filesRead = 0;
  const bicepFiles = new Map<string, BicepFile>();
  const pulumiDirs: TfDir[] = [];
  // Pulumi YAML projects first (XW34): each Pulumi.yaml with its Main.yaml / Main.json (beside it, or in its main:
  // folder) is one program; the Main files it reads are not looked at again below
  const consumed = new Set<string>();
  const byPath = new Map(files.map((f) => [f.path, f] as const));
  const mains = new Map<string, MainRead>();
  for (const f of files) {
    if (!/^Pulumi\.ya?ml$/.test(basename(f.path))) continue;
    const r = readPulumiProject(f, files, byPath, consumed, fail, skipped, mains);
    if (!r) continue;
    notUnderstood.push(...r.notes);
    for (let i = 0; i < r.counted; i++) count("pulumi");
    filesRead += r.filesRead;
    ctxs.push(...r.read); // their notes (a main: folder not read, a value listed) are reported even with no program
    if (r.dir) pulumiDirs.push(r.dir);
  }
  // every parsed Main file once (item 7): its findings stay when the first project naming it failed
  for (const m of mains.values()) {
    if (m.doc === null) continue;
    ctxs.push(m.ctx); count("pulumi");
    if (m.ok) filesRead++;
  }

  for (const f of files) {
    const p = f.path;
    if (consumed.has(p) || /^Pulumi\.ya?ml$/.test(basename(p))) continue; // read above
    if (p.endsWith(".tf.json")) {
      notUnderstood.push({ file: p, line: 0, reason: "terraform_json_not_read" });
      // an unread file of the folder: never conclude no-WAF there, and a caller never follows it as complete (M3)
      const d = dirname(p);
      const dir = tfDirs.get(d) ?? { resources: [], hasModules: true, ctxs: [] };
      dir.hasModules = true;
      tfDirs.set(d, dir);
      continue;
    }
    const budget = budgetFor(f.text.length);
    if (p.endsWith(".tf")) {
      const d = dirname(p);
      const dir = tfDirs.get(d) ?? { resources: [], hasModules: false, ctxs: [] };
      tfDirs.set(d, dir);
      const ctx = new Ctx(p, "terraform", budget);
      try {
        const root = parseHcl(f.text, budget);
        collectTf(root, ctx, dir); // module calls are resolved after every file is read (resolveTfModules)
        dir.ctxs.push(ctx); ctxs.push(ctx); count("terraform"); filesRead++;
      } catch (e) { dir.hasModules = true; fail(p, e, "hcl_unparsed"); }
      continue;
    }
    if (p.endsWith(".bicep")) {
      const ctx = new Ctx(p, "bicep", budget);
      try {
        const { resources, modules, moduleCalls, strays, existingUnread } = parseBicep(f.text, budget);
        if (strays > 0) ctx.note(0, "bicep_stray_bracket");
        for (const l of existingUnread) ctx.note(l, "bicep_existing_not_read");
        checkArm(resources, ctx);
        const types = new Set(resources.map((r) => r.type));
        // an unread existing body may declare a Front Door security policy: no no-WAF here, nor in a caller
        if (existingUnread.length > 0) { types.add(FD_POLICY); demoteFrontDoor(ctx); }
        bicepFiles.set(p, { ctx, types, modules, calls: moduleCalls });
        ctxs.push(ctx); count("bicep"); filesRead++;
      } catch (e) { fail(p, e, "bicep_unparsed"); }
      continue;
    }
    const kind = sniff(p, f.text, chartDirs);
    if (kind === null || kind === "helm-template") continue;
    if (kind === "pulumi") {
      // stack settings (Pulumi.<stack>.yaml) are noted (their config keys stop a default from resolving: readPulumiProject)
      notUnderstood.push({ file: p, line: 0, reason: "pulumi_program_not_read" }); count("pulumi");
      continue;
    }
    const ctx = new Ctx(p, kind, budget);
    try {
      if (p.endsWith(".json")) {
        if (bracketDepthOver(f.text, MAX_DEPTH)) throw new DepthExceeded("depth");
        let parsed: unknown;
        try { parsed = JSON.parse(f.text); } catch { throw new JsonUnreadable(); } // the message can quote the file: never kept
        const root = fromJson(parsed, budget);
        if (kind === "arm" && looksLikeArm(root)) checkArm(armResources(armNormalize(root, budget), f.text, budget), ctx);
        else if (looksLikeCfn(root)) { checkCfn(root, ctx, f.text); if (kind === "arm") ctx.findings = ctx.findings.map((x) => ({ ...x, format: "cloudformation" })); }
        else continue;
      } else {
        const docs = readYaml(f.text, budget);
        if (kind === "helm-values") { for (const d of docs) checkHelmValues(d, ctx); }
        else for (const d of docs) {
          if (looksLikeCfn(d)) checkCfn(d, ctx, null);
          else if (looksLikeK8s(d)) checkK8sDoc(d, ctx, ns);
        }
      }
      ctxs.push(ctx); count(kind); filesRead++;
    } catch (e) {
      if (kind === "kubernetes" || kind === "helm-values") k8sComplete = false;
      fail(p, e, e instanceof JsonUnreadable ? "json_unparsed" : "yaml_unparsed");
    }
  }

  resolveTfModules(tfDirs);
  resolveBicepModules(bicepFiles);
  for (const dir of tfDirs.values()) {
    try { checkTfDir(dir, new Budget(200_000 + (dir.resources.length + (dir.linked?.length ?? 0)) * 200)); }
    catch (e) { fail(dir.ctxs[0]?.file ?? "?", e, "hcl_unparsed"); }
  }
  // one Pulumi YAML project = one folder of its own (never merged with Terraform in the same folder: a different stack)
  for (const dir of pulumiDirs) {
    try { checkTfDir(dir, new Budget(200_000 + dir.resources.length * 200)); }
    catch (e) { fail(dir.ctxs[0]?.file ?? "?", e, "yaml_unparsed"); }
  }

  // NetworkPolicy: per namespace, across every manifest, only when the set is complete
  if (ns.workloads.size && !ns.clusterWide) {
    const byFile = new Map(ctxs.map((c) => [c.file, c] as const)); // one Map, not a find per namespace
    for (const [namespace, w] of ns.workloads) {
      if (ns.covered.has(namespace)) continue;
      const ctx = byFile.get(w.file);
      if (!ctx) continue;
      if (k8sComplete) ctx.hit("XW-K8S-NO-NETWORKPOLICY", w.line, `namespace ${namespace}`, `first workload ${w.resource}`);
      else ctx.note(w.line, "networkpolicy_not_concluded");
    }
  }

  let dropped = 0;
  for (const c of ctxs) {
    for (const x of c.findings) { if (findings.length < MAX_IAC_FINDINGS) findings.push(x); else dropped++; }
    if (c.dropped > 0) notUnderstood.push({ file: c.file, line: c.dropped, reason: "findings_cap" });
    notUnderstood.push(...c.coverage);
    if (c.notesDropped > 0) notUnderstood.push({ file: c.file, line: c.notesDropped, reason: "coverage_cap" });
  }
  if (dropped > 0) notUnderstood.push({ file: `${dropped} finding(s) past the total cap`, line: 0, reason: "findings_cap" });
  findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.rule.localeCompare(b.rule));
  return { filesRead, formats, findings, notUnderstood, rootRel: "" };
}

class JsonUnreadable extends Error {}

const MAIN_NAMES = ["Main.yaml", "Main.yml", "Main.json"];
/** projects that may share one Main file (`main: ../shared`); past this the Main is not read for the project (XW34B). */
export const MAX_PROJECTS_PER_MAIN = 8;
/** a Main file read once per scan (XW34B, REVIEW-AUTO-XW34 item 3): its doc and Ctx are shared by every project naming
 *  it (one parse, one budget, findings once: Ctx.hit dedupes); null doc = it could not be parsed (listed once). Its Ctx
 *  is reported once after every project is read (item 7), never through one project that may fail; ok = some project
 *  naming it was read (it counts as a file read). */
interface MainRead { doc: Value | null; ctx: Ctx; uses: number; ok: boolean }

/** One Pulumi YAML project (XW34, 0.2.9-LIST item 15): Pulumi.yaml, plus the Main.yaml / Main.json that holds its
 *  program (beside it, or in the folder its `main:` names), read as ONE program; `config:` defaults and `variables:`
 *  that are literals resolve `${name}` (a default a stack settings file sets stays listed). A `main:` folder that
 *  leaves the scan root or has no Main file read here is listed and stops the project's cross-resource conclusions. */
function readPulumiProject(
  f: { path: string; text: string }, files: { path: string; text: string }[], byPath: Map<string, { path: string; text: string }>,
  consumed: Set<string>, fail: (file: string, e: unknown, kind: string) => void, skipped: readonly IacCoverage[],
  mains: Map<string, MainRead>,
): { dir?: TfDir; read: Ctx[]; notes: IacCoverage[]; counted: number; filesRead: number } | null {
  const p = f.path, d = dirname(p);
  const budget = budgetFor(f.text.length);
  const ctx = new Ctx(p, "pulumi", budget);
  const notes: IacCoverage[] = [];
  let doc;
  try { doc = readYaml(f.text, budget)[0]; } catch (e) { fail(p, e, "yaml_unparsed"); return null; }
  if (pulumiRuntime(doc) !== "yaml") return { read: [], notes: [{ file: p, line: 0, reason: "pulumi_program_not_read" }], counted: 1, filesRead: 0 };
  const dir: TfDir = { resources: [], hasModules: false, ctxs: [ctx] };
  const parts: PulumiPart[] = [{ doc: doc!, ctx }];
  const read: Ctx[] = [ctx];
  let noted = false;
  // the program folder: `main:` (relative to the project) or the project folder itself
  const mainV = get(doc, "main");
  const mainS = str(mainV);
  const progDir = mainV === undefined ? d : mainS === undefined ? null : localModuleTarget(d, mainS);
  let main: MainRead | undefined;
  const mainFile = progDir === null ? undefined : MAIN_NAMES.map((n) => byPath.get(progDir === "." ? n : `${progDir}/${n}`)).find((x) => x !== undefined);
  if (mainV !== undefined && !mainFile) { ctx.note(mainV.line, "pulumi_yaml_no_resources"); dir.hasModules = true; noted = true; }
  if (mainFile) {
    consumed.add(mainFile.path);
    let m = mains.get(mainFile.path);
    if (!m) {
      // first project naming it: parsed here; its Ctx is reported by the caller, once, after the project loop
      const mb = budgetFor(mainFile.text.length);
      m = { doc: null, ctx: new Ctx(mainFile.path, "pulumi", mb), uses: 0, ok: false };
      mains.set(mainFile.path, m);
      try { m.doc = readYaml(mainFile.text, mb)[0] ?? { k: "null", line: 0 }; }
      catch (e) { fail(mainFile.path, e, mainFile.path.endsWith(".json") ? "json_unparsed" : "yaml_unparsed"); }
    }
    if (++m.uses > MAX_PROJECTS_PER_MAIN) { ctx.note(mainV?.line ?? 0, "pulumi_main_shared_cap"); dir.hasModules = true; noted = true; }
    // XW37 (item 21): a Main file that could not be parsed is also a project-level line (the program was not read)
    else if (m.doc === null) { ctx.note(mainV?.line ?? 0, "pulumi_yaml_no_resources"); dir.hasModules = true; noted = true; }
    else {
      if (m.doc.k !== "null") parts.push({ doc: m.doc, ctx: m.ctx });
      dir.ctxs.push(m.ctx);
      main = m;
    }
  }
  // stack settings files of this project (beside it, or in its stackConfigDir:): a config key they set may differ from
  // the default, so it is not resolved. No default resolves at all ("all") when a stack file could not be parsed, pulls
  // config from a Pulumi ESC environment (`environment:`), was not read here (too large, a symlink, past a cap), or the
  // stack folder is an expression or outside the scan root: the deployed value is then unknown.
  const project = str(get(doc, "name"))?.trim();
  let overridden: Set<string> | "all" = new Set<string>();
  const scd = get(doc, "stackConfigDir");
  const stackDir = scd === undefined ? d : str(scd) === undefined ? null : localModuleTarget(d, str(scd)!);
  const isStack = (path: string) => dirname(path) === stackDir && /^Pulumi\.[^/]+\.ya?ml$/.test(basename(path));
  const PARTIAL_LISTING = new Set(["file_cap", "listing_cap", "sniff_cap"]);
  // a stackConfigDir: folder the listing skips (a DENY or fixture / build-output folder, a folded "more folder(s)"
  // entry) holds stack files that were never read (XW34B, REVIEW-AUTO-XW34 item 5)
  const skippedDir = (sd: string) => DENY.test(sd + "/") || SOFT_SKIP.test(sd + "/") || skipped.some((k) => k.reason === "iac_skipped_path"
    && (k.file === sd || sd.startsWith(k.file + "/") || k.file === "." || / more folder\(s\)$/.test(k.file)));
  if (stackDir === null || skipped.some((k) => PARTIAL_LISTING.has(k.reason) || isStack(k.file)) || (scd !== undefined && skippedDir(stackDir))) overridden = "all";
  else {
    let seen = 0;
    for (const s of files) {
      if (!isStack(s.path)) continue;
      try {
        const docs = readYaml(s.text, budgetFor(s.text.length));
        const sd = docs[0];
        // one document whose keys are all known (stackConfigKeys), with no Pulumi ESC environment
        if (docs.length > 1 || get(sd, "environment") !== undefined || !stackConfigKeys(sd, project, overridden)) { overridden = "all"; break; }
        seen++;
      } catch { overridden = "all"; break; }
    }
    // a stackConfigDir: with no stack file read there is no positive evidence of what the stacks set (a symlinked or
    // unlisted folder): no default resolves. Beside Pulumi.yaml, no stack file is the ordinary case.
    if (overridden !== "all" && scd !== undefined && seen === 0) overridden = "all";
  }
  let lits;
  try {
    lits = pulumiLiterals(parts, overridden);
    if (!collectPulumi(parts, dir, lits)) {
      if (!noted) notes.push({ file: p, line: 0, reason: "pulumi_yaml_no_resources" });
      return { read, notes, counted: read.length, filesRead: 0 };
    }
  } catch (e) { fail(p, e, "yaml_unparsed"); return { read: [], notes, counted: read.length, filesRead: 0 }; }
  if (main) main.ok = true;
  return { dir, read, notes, counted: read.length, filesRead: read.length };
}

// ---- modules: local sources followed one level (in memory: every local module folder / .bicep file is already read
// on its own, so no extra file is opened and containment is unchanged); everything else is listed, never silent ----
const MAX_MODULES_FOLLOWED = 32;
const MAX_LINKED_RESOURCES = 20_000;

/** a module source relative to the caller's folder → a repo-relative path, or null when it leaves the scan root. */
export function localModuleTarget(fromDir: string, src: string): string | null {
  if (src.length > MAX_PATH_LEN || src.includes("\0")) return null;
  const t = posix.normalize(posix.join(fromDir, src)).replace(/\/+$/, "");
  if (t === ".." || t.startsWith("../") || posix.isAbsolute(t)) return null;
  return t === "" ? "." : t;
}

const TF_WAF_TYPES = new Set(["aws_wafv2_web_acl_association", "aws_wafregional_web_acl_association", "azurerm_cdn_frontdoor_security_policy"]);

function resolveTfModules(tfDirs: Map<string, TfDir>): void {
  // decided on what each folder was as read (partial / unparsed), before any caller marks itself unresolved below
  const partial = new Map([...tfDirs].map(([d, x]) => [d, x.hasModules] as const));
  for (const [d, dir] of tfDirs) {
    const calls = dir.calls ?? [];
    if (calls.length === 0) continue;
    const callerMayAttach = !!partial.get(d) || dir.resources.some((r) => TF_WAF_TYPES.has(r.type));
    let followed = 0, linkedN = 0;
    for (const c of calls) {
      const miss = (reason: string) => { c.ctx.note(c.line, reason); dir.hasModules = true; };
      if (c.source === undefined) { miss("module_source_unresolved"); continue; }
      if (!/^\.\.?\//.test(c.source)) { miss("module_remote_not_read"); continue; } // registry, git::, github.com/, https://, s3::
      const t = localModuleTarget(d, c.source);
      const child = t === null ? undefined : tfDirs.get(t);
      if (!child || child === dir || child.ctxs.length === 0 || partial.get(t!)) { miss("module_local_not_read"); continue; }
      if (followed >= MAX_MODULES_FOLLOWED || linkedN + child.resources.length > MAX_LINKED_RESOURCES) { miss("module_follow_cap"); continue; }
      followed++;
      if ((child.calls?.length ?? 0) > 0) { c.ctx.note(c.line, "module_nested_not_followed"); dir.hasModules = true; }
      (dir.linked ??= []).push(child); // a reference, summarised once (linkSummary), never copied per caller
      linkedN += child.resources.length;
      if (callerMayAttach) child.wafElsewhere = true; // the caller may attach a WAF to the module's outputs
    }
  }
}

interface BicepFile { ctx: Ctx; types: Set<string>; modules: number; calls: BicepModuleCall[] }
const FD_POLICY = "microsoft.cdn/profiles/securitypolicies";

/** a Front Door no-WAF finding becomes "not concluded" (a security policy may be declared where it was not read). */
function demoteFrontDoor(ctx: Ctx): void {
  ctx.findings = ctx.findings.filter((x) => { if (x.rule === "XW-IAC-PUBLIC-ENTRY-NO-WAF" && x.detail?.startsWith("Front Door with no security")) { ctx.note(x.line, "waf_not_concluded"); return false; } return true; });
}

function resolveBicepModules(files: Map<string, BicepFile>): void {
  const demote = demoteFrontDoor;
  const children: BicepFile[] = [];
  for (const [p, bf] of files) {
    if (bf.modules === 0) continue;
    let unresolved = false, followed = 0;
    if (bf.modules > bf.calls.length) { bf.ctx.note(0, "module_follow_cap"); unresolved = true; }
    for (const c of bf.calls) {
      const miss = (reason: string) => { bf.ctx.note(c.line, reason); unresolved = true; };
      if (c.path === null) { miss("module_source_unresolved"); continue; }
      if (/^(br|ts)[:/]/.test(c.path)) { miss("module_remote_not_read"); continue; } // Bicep registry / template spec
      const t = localModuleTarget(dirname(p), c.path);
      const child = t === null ? undefined : files.get(t);
      if (!child || child === bf) { miss("module_local_not_read"); continue; }
      if (followed++ >= MAX_MODULES_FOLLOWED) { miss("module_follow_cap"); continue; }
      if (child.modules > 0) { bf.ctx.note(c.line, "module_nested_not_followed"); unresolved = true; }
      // a security policy in the module may target our profile (and ours may target the module's)
      if (child.types.has(FD_POLICY)) unresolved = true;
      if (bf.types.has(FD_POLICY)) children.push(child);
    }
    if (unresolved) demote(bf.ctx);
  }
  for (const c of children) demote(c.ctx);
}

/** One line per finding, OUR words plus repo names (the caller escapes repo text for its medium). */
export function findingText(f: IacFinding): string {
  return RULES[f.rule].title + (f.detail ? ` (${f.detail})` : "");
}

/** Counts per rule, for places that must not print repo text (a CI log). */
export function countsByRule(findings: readonly IacFinding[]): [string, number][] {
  const m = new Map<string, number>();
  for (const f of findings) m.set(f.rule, (m.get(f.rule) ?? 0) + 1);
  return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]));
}

/** A local finding as a SARIF `note` (report/sarif.ts): "detected, not proven", never warning / error. */
export interface DetectedNote { ruleId: string; title: string; cwe: string; fix: string[]; uri: string; startLine: number; resource: string; detail?: string }

export function toDetectedNotes(r: IacReport): DetectedNote[] {
  return r.findings.map((f) => ({
    ruleId: f.rule, title: RULES[f.rule].title, cwe: RULES[f.rule].cwe, fix: [...RULES[f.rule].fix],
    uri: r.rootRel + f.file, startLine: f.line, resource: f.resource, ...(f.detail ? { detail: f.detail } : {}),
  }));
}
