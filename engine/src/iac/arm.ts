/**
 * Azure Resource Manager: ARM JSON templates and Bicep (bicep.ts turns Bicep into the same resource list). ARM
 * expressions ("[parameters('x')]") are references, never evaluated. Child resources get their full type
 * (parent/child). The Front Door WAF finding is concluded per file only when no security policy is declared in it.
 * The checks read with the null-aware field / fieldCI: an explicit null (ARM JSON null, Bicep `null`) is unset.
 */
import { Ctx, secretInMap, secretInPairs } from "./ctx.ts";
import { Budget, DepthExceeded, MAX_DEPTH, adminPortIn, fieldCI, get, getCI, isAnySource, isTrue, items, jsonLineOf, portRange, str, strs, type Value } from "./model.ts";

export interface ArmResource { type: string; name: string; props: Value | undefined; line: number; body: Value }

export function looksLikeArm(v: Value): boolean {
  const s = str(get(v, "$schema"));
  return !!s && s.toLowerCase().includes("deploymenttemplate.json") && !!get(v, "resources");
}

/** ARM template-language strings "[...]" become references (a leading "[[" is an escaped literal). */
export function armNormalize(v: Value, budget: Budget, depth = 0): Value {
  budget.spend();
  if (depth > MAX_DEPTH) throw new DepthExceeded("depth");
  if (v.k === "str" && v.v.startsWith("[") && !v.v.startsWith("[[") && v.v.endsWith("]")) return { k: "unknown", ref: v.v.slice(0, 200), line: v.line };
  if (v.k === "list") return { ...v, items: v.items.map((i) => armNormalize(i, budget, depth + 1)) };
  if (v.k === "obj") { const m = new Map<string, Value>(); for (const [k, x] of v.entries) m.set(k, armNormalize(x, budget, depth + 1)); return { ...v, entries: m }; }
  return v;
}

/** flatten resources (and nested child resources, typed parent/child) from an ARM template. */
export function armResources(root: Value, text: string | null, budget: Budget): ArmResource[] {
  const out: ArmResource[] = [];
  let cursor = 0;
  const walk = (list: Value | undefined, parentType: string, depth: number) => {
    if (depth > 8) return;
    const arr = list && list.k === "obj" ? [...list.entries.values()] : items(list); // languageVersion 2.0 uses an object
    for (const r of arr) {
      budget.spend();
      if (r.k !== "obj") continue;
      const t = str(getCI(r, "type"));
      if (!t) continue;
      const type = parentType && !t.includes(".") ? `${parentType}/${t}` : t; // a provider namespace has a dot: a relative child type has none
      let line = r.line;
      if (text !== null) { const at = jsonLineOf(text, `"${t}"`, cursor); line = at.line; cursor = at.at + 1; }
      const nm = getCI(r, "name");
      out.push({ type: type.toLowerCase(), name: str(nm) ?? (nm && nm.k === "unknown" ? nm.ref.slice(0, 60) : "?"), props: getCI(r, "properties"), line, body: r });
      walk(getCI(r, "resources"), type, depth + 1);
    }
  };
  walk(getCI(root, "resources"), "", 0);
  return out;
}

const FRONT_DOOR_SKUS = new Set(["standard_azurefrontdoor", "premium_azurefrontdoor"]);

export function checkArm(resources: ArmResource[], ctx: Ctx): void {
  const types = new Set(resources.map((r) => r.type));
  for (const r of resources) {
    ctx.budget.spend();
    const p = r.props;
    const name = `${r.type} ${r.name}`;
    switch (r.type) {
      case "microsoft.storage/storageaccounts":
        if (isTrue(fieldCI(p, "allowBlobPublicAccess"))) ctx.hit("XW-IAC-PUBLIC-STORAGE", lineIn(fieldCI(p, "allowBlobPublicAccess"), r), name, "allowBlobPublicAccess");
        break;
      case "microsoft.storage/storageaccounts/blobservices/containers": {
        const pa = (str(fieldCI(p, "publicAccess")) ?? "").toLowerCase();
        if (pa === "blob" || pa === "container") ctx.hit("XW-IAC-PUBLIC-STORAGE", lineIn(fieldCI(p, "publicAccess"), r), name, `publicAccess ${pa}`);
        break;
      }
      case "microsoft.network/networksecuritygroups":
        for (const rule of items(fieldCI(p, "securityRules"))) nsgRule(fieldCI(rule, "properties"), ctx, r, name);
        break;
      case "microsoft.network/networksecuritygroups/securityrules":
        nsgRule(p, ctx, r, name);
        break;
      case "microsoft.authorization/roledefinitions":
        for (const perm of items(fieldCI(p, "permissions"))) {
          if (strs(fieldCI(perm, "actions")).includes("*")) { ctx.hit("XW-IAC-WILDCARD-IAM", lineIn(fieldCI(perm, "actions"), r), name, "actions *"); break; }
        }
        break;
      case "microsoft.sql/servers/databases/transparentdataencryption":
        if ((str(fieldCI(p, "state")) ?? "").toLowerCase() === "disabled") ctx.hit("XW-IAC-UNENCRYPTED-DATA", r.line, name, "transparent data encryption disabled");
        break;
      case "microsoft.network/applicationgateways": {
        const tier = (str(fieldCI(fieldCI(p, "sku"), "tier")) ?? "").toLowerCase();
        const hasWaf = tier.startsWith("waf") || !!fieldCI(p, "webApplicationFirewallConfiguration") || !!fieldCI(p, "firewallPolicy");
        const isPublic = items(fieldCI(p, "frontendIPConfigurations")).some((f) => !!fieldCI(fieldCI(f, "properties"), "publicIPAddress"));
        if (isPublic && !hasWaf) ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", r.line, name, "application gateway");
        break;
      }
      case "microsoft.cdn/profiles": {
        const sku = (str(fieldCI(fieldCI(r.body, "sku"), "name")) ?? "").toLowerCase();
        if (FRONT_DOOR_SKUS.has(sku) && !types.has("microsoft.cdn/profiles/securitypolicies")) ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", r.line, name, "Front Door with no security policy");
        break;
      }
      case "microsoft.network/frontdoors": {
        const eps = items(fieldCI(p, "frontendEndpoints"));
        if (eps.some((e) => !fieldCI(fieldCI(e, "properties"), "webApplicationFirewallPolicyLink"))) ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", r.line, name, "Front Door with no WAF policy link");
        break;
      }
      case "microsoft.web/sites": {
        const l = secretInPairs(fieldCI(fieldCI(p, "siteConfig"), "appSettings"));
        if (l) ctx.hit("XW-IAC-PLAIN-SECRET", lineIn(fieldCI(fieldCI(p, "siteConfig"), "appSettings"), r, l), name, `in ${r.type}.siteConfig.appSettings`);
        break;
      }
      case "microsoft.web/sites/config": {
        if (!/appsettings$/i.test(r.name)) break;
        const l = secretInMap(p);
        if (l) ctx.hit("XW-IAC-PLAIN-SECRET", lineIn(p, r, l), name, `in ${r.type}.properties`);
        break;
      }
      case "microsoft.app/containerapps":
        for (const c of items(fieldCI(fieldCI(p, "template"), "containers"))) {
          const l = secretInPairs(fieldCI(c, "env"));
          if (l) { ctx.hit("XW-IAC-PLAIN-SECRET", lineIn(fieldCI(c, "env"), r, l), name, `in ${r.type}.template.containers.env`); break; }
        }
        break;
    }
  }
}

/** JSON values carry no line (1): use the resource's line; Bicep values carry their own. */
function lineIn(v: Value | undefined, r: ArmResource, l?: number): number {
  const x = l ?? v?.line ?? 0;
  return x > 1 ? x : r.line;
}

function nsgRule(p: Value | undefined, ctx: Ctx, r: ArmResource, name: string): void {
  if (!p) return;
  if ((str(fieldCI(p, "direction")) ?? "").toLowerCase() !== "inbound" || (str(fieldCI(p, "access")) ?? "").toLowerCase() !== "allow") return;
  const src = [...strs(fieldCI(p, "sourceAddressPrefix")), ...strs(fieldCI(p, "sourceAddressPrefixes"))];
  if (!src.some(isAnySource)) return;
  const proto = (str(fieldCI(p, "protocol")) ?? "*").toLowerCase();
  if (proto !== "*" && proto !== "tcp") return;
  for (const s of [...strs(fieldCI(p, "destinationPortRange")), ...strs(fieldCI(p, "destinationPortRanges"))]) {
    const rg = portRange(s);
    const port = rg ? adminPortIn(rg[0], rg[1]) : undefined;
    if (port !== undefined) { ctx.hit("XW-IAC-OPEN-ADMIN-PORT", lineIn(fieldCI(p, "sourceAddressPrefix") ?? fieldCI(p, "destinationPortRange"), r), name, `port ${port}`); return; }
  }
}
