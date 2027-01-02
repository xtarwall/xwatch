import { test } from "node:test";
import assert from "node:assert/strict";
import { scanIacFiles } from "../src/iac/index.ts";

const findings = (resources: Record<string, unknown>[]) => scanIacFiles([{
  path: "infra/main.json",
  text: JSON.stringify({ $schema: "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", resources }),
}]).findings;
const resource = (type: string, properties: Record<string, unknown>, body: Record<string, unknown> = {}) => ({ type, name: "sample", properties, ...body });

test("ARM: mixed-case nested public IP still exposes an application gateway", () => {
  const result = findings([resource("Microsoft.Network/applicationGateways", {
    frontendIPConfigurations: [{ Properties: { PublicIPAddress: { id: "/public-ip" } } }],
  })]);
  assert.deepEqual(result.map(f => f.rule), ["XW-IAC-PUBLIC-ENTRY-NO-WAF"]);
});

test("ARM: mixed-case WAF tier keeps a protected application gateway quiet", () => {
  assert.deepEqual(findings([resource("Microsoft.Network/applicationGateways", {
    sku: { Tier: "WAF_v2" },
    frontendIPConfigurations: [{ properties: { publicIPAddress: { id: "/public-ip" } } }],
  })]), []);
});

test("ARM: a mixed-case Front Door SKU is checked for a security policy", () => {
  const result = findings([resource("Microsoft.Cdn/profiles", {}, { Sku: { Name: "Standard_AzureFrontDoor" } })]);
  assert.deepEqual(result.map(f => f.rule), ["XW-IAC-PUBLIC-ENTRY-NO-WAF"]);
});

test("ARM: mixed-case policy links keep fully protected classic Front Door endpoints quiet", () => {
  assert.deepEqual(findings([resource("Microsoft.Network/frontDoors", {
    frontendEndpoints: [{ Properties: { WebApplicationFirewallPolicyLink: { id: "/policy" } } }],
  })]), []);
});

for (const reverse of [false, true]) test(`ARM: one unprotected Front Door endpoint is reported (reverse=${reverse})`, () => {
  const endpoints = [{ properties: { webApplicationFirewallPolicyLink: { id: "/policy" } } }, { properties: {} }];
  const result = findings([resource("Microsoft.Network/frontDoors", { frontendEndpoints: reverse ? endpoints.reverse() : endpoints })]);
  assert.deepEqual(result.map(f => f.rule), ["XW-IAC-PUBLIC-ENTRY-NO-WAF"]);
});

test("ARM: mixed-case app settings and container lists still report literal secrets", () => {
  const result = findings([
    resource("Microsoft.Web/sites", { SiteConfig: { AppSettings: [{ name: "DB_PASSWORD", value: "Canary-Db-Passw0rd" }] } }),
    resource("Microsoft.App/containerApps", { Template: { Containers: [{ env: [{ name: "DB_PASSWORD", value: "Canary-Db-Passw0rd" }] }] } }),
  ]);
  assert.deepEqual(result.map(f => f.rule), ["XW-IAC-PLAIN-SECRET", "XW-IAC-PLAIN-SECRET"]);
  assert.ok(!JSON.stringify(result).includes("Canary-Db-Passw0rd"));
});

test("ARM: null classic Front Door links and empty endpoint lists keep their behavior", () => {
  const result = findings([resource("Microsoft.Network/frontDoors", {
    frontendEndpoints: [{ properties: { webApplicationFirewallPolicyLink: null } }],
  })]);
  assert.deepEqual(result.map(f => f.rule), ["XW-IAC-PUBLIC-ENTRY-NO-WAF"]);
  assert.deepEqual(findings([resource("Microsoft.Network/frontDoors", { frontendEndpoints: [] })]), []);
});
