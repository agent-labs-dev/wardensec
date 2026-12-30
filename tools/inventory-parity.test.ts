import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { expectedFromChart, expectedFromTemplate } from "../src/footprint/expected.js";
import { templateParameterDefaults, templateResources } from "../src/footprint/plan-inventory.js";
import { priceOf } from "../src/footprint/prices.js";
import { AUTHORITY_ACCESS_AFTER_HUB, FINDINGS_ACCESS_AFTER_HUB } from "../src/footprint/uninstall-words.js";
import { TEMPLATE_NAMES, type TemplateName } from "../src/footprint/why.js";
import { A06C_SETS } from "../src/setup/a06c.js";
import { costPerMonth } from "../src/setup/act.js";
import { renderCard } from "../src/setup/card.js";
import { bindCatalogue, CatalogueFile } from "../src/setup/catalogue.js";
import { catalogueFor } from "../src/setup/hosting-view.js";
import { buildCatalogue } from "./acts/index.js";
import { quotedRows, quoteParameters } from "./acts/pricing.js";
import { type CfnObject, parseTemplate } from "./cfn.js";
import { conditionStates } from "./plan.js";
import { renderSiteFacts } from "./site-facts.js";
import { renderStack } from "./stack-render.js";

const directory = "infra/cloudformation";
const scope = { account: "111111111111", region: "us-east-1", partition: "aws" };
const templates = readdirSync(directory).filter((name) => name.endsWith(".yaml"));
const bytesOf = (name: string) => readFileSync(`${directory}/${name}`);
const templateOf = (name: string) => parseTemplate(bytesOf(name).toString("utf8"));

const profiles = [
  ["ecs", "standard", ""],
  ["ecs", "small", ""],
  ["eks", "standard", ""],
  ["eks", "standard", "o-exampletest"],
] as const;

describe("template inventory parity", () => {
  it.each(profiles)("matches every rendered stack for %s %s (OrgId %s)", (Hosting, FootprintSize, OrgId) => {
    expect(templates).toEqual(TEMPLATE_NAMES.map((name) => `wardensec-${name}.yaml`).sort());
    for (const file of templates) {
      const bytes = bytesOf(file);
      const template = templateOf(file);
      const name = file.slice("wardensec-".length, -".yaml".length) as TemplateName;
      const declarations = template.Parameters as Record<string, CfnObject>;
      const values = {
        ...Object.fromEntries(Object.keys(declarations ?? {}).map((param) => [param, ""])),
        ...templateParameterDefaults(bytes),
        ...quoteParameters(name),
        ...{ Hosting, FootprintSize, OrgId, Workload: "on" },
      };
      const refs = Object.fromEntries(
        Object.entries(declarations ?? {}).map(([param, declaration]) => {
          const value = (values as Record<string, string>)[param] ?? "";
          const list = declaration.Type === "CommaDelimitedList" || String(declaration.Type).startsWith("List<");
          return [param, list ? value.split(",").map((v) => v.trim()) : value];
        }),
      );
      const pseudo = {
        "AWS::AccountId": scope.account,
        "AWS::Region": scope.region,
        "AWS::Partition": scope.partition,
      };
      const actual = renderStack(template, refs, pseudo).resources;
      const created = templateResources(bytes, values, scope);
      expect(Object.fromEntries(created.map((row) => [row.logicalId, row.type])), file).toEqual(
        Object.fromEntries(Object.entries(actual).map(([id, resource]) => [id, (resource as CfnObject).Type])),
      );
      const conditions = conditionStates(template, values, scope.region);
      const expected = expectedFromTemplate({
        template: name,
        stack: file.slice(0, -5),
        place: scope,
        body: template,
        parameters: values,
        conditions,
      });
      expect(Object.fromEntries(expected.map((row) => [row.name, row.kind])), file).toEqual(
        Object.fromEntries(created.map((row) => [row.logicalId, row.type])),
      );
    }
  });

  it("holds the fixed hub subtotal while the organization changes the template inventory", () => {
    const org = "o-exampletest";
    for (const file of templates) {
      const name = file.slice("wardensec-".length, -".yaml".length) as TemplateName;
      const body = templateOf(file);
      for (const Hosting of ["eks", "ecs"] as const) {
        for (const DefendEnabled of ["yes", "no"] as const) {
          const fixed = (OrgId: string) =>
            quotedRows(name, body, { Hosting, OrgId, DefendEnabled, Workload: "on" }).reduce(
              (total, row) => total + (row.usd_month ?? 0),
              0,
            );
          expect(fixed(org), `${file}, ${Hosting}, Defend ${DefendEnabled}`).toBeCloseTo(fixed(""), 2);
        }
      }
    }
  });

  it("keeps all declared deletion retention and Object Lock in the generated site inventory", () => {
    const facts = renderSiteFacts()["install-inventory.json"] as {
      template_retention: readonly { template: string; logical_id: string }[];
      authority_retention: { years: number; mode: string; storage_usd_per_gib_full_term: number };
    };
    const hub = templateOf("wardensec-hub.yaml");
    const authority = (hub.Resources as Record<string, CfnObject>).AuthorityBucket;
    if (authority === undefined) throw new Error("The hub lacks its authority bucket");
    const lock = (authority.Properties as CfnObject).ObjectLockConfiguration as CfnObject;
    const defaults = (lock.Rule as CfnObject).DefaultRetention as CfnObject;
    expect(facts.authority_retention).toMatchObject({
      years: defaults.Years,
      mode: defaults.Mode,
      storage_usd_per_gib_full_term: 2.76,
    });
    const expected = templates
      .flatMap((file) =>
        Object.entries(templateOf(file).Resources as Record<string, CfnObject>)
          .filter(
            ([, r]) =>
              ["Retain", "RetainExceptOnCreate"].includes(String(r.DeletionPolicy)) ||
              (r.Properties as CfnObject | undefined)?.ObjectLockEnabled === true,
          )
          .map(([id]) => `${file}/${id}`),
      )
      .sort();
    expect(facts.template_retention.map((row) => `${row.template}/${row.logical_id}`).sort()).toEqual(expected);
  }, 40_000);

  it("projects every rendered chart object", () => {
    const chart = readChart("charts/wardensec");
    const objects = renderChart(chart, chartValues(chart)).objects;
    const rows = expectedFromChart({ cluster: "workloads", namespace: "wardensec", objects });
    expect(rows.map((row) => row.name).sort()).toEqual(
      objects.map((object) => (object.metadata as { name: string }).name).sort(),
    );
  });

  it("names ECS foundation creations on the card and declares the two performed writes", () => {
    const bound = bindCatalogue(CatalogueFile.parse(buildCatalogue({ release: "v0.0.0-test" })), scope);
    if (!bound.ok) throw new Error(bound.lines.join("\n"));
    for (const [hosting, dns] of [
      ["ecs", "elsewhere"],
      ["ecs", "route53-here"],
      ["eks", "elsewhere"],
      ["eks", "route53-here"],
    ] as const) {
      const catalogue = catalogueFor(bound.catalogue, hosting, dns);
      const boot = catalogue.acts.find(({ id }) => id === "A02");
      if (boot === undefined) throw new Error("A02 is missing");
      const card = renderCard({
        act: boot,
        total: catalogue.acts.length,
        actor: "administrator",
        sessionNote: "",
        release: catalogue.release,
        capabilitiesSha256: null,
        actsSha256: null,
      });
      expect(card.includes("OwnVpc (AWS::EC2::VPC)")).toBe(hosting === "ecs");
      expect(card.includes("PublicZone (AWS::Route53::HostedZone)")).toBe(dns === "elsewhere");
      for (const id of ["A03", "A06c"]) {
        const act = catalogue.acts.find((candidate) => candidate.id === id);
        expect(act?.disclosure.modifies.length, id).toBeGreaterThan(0);
        expect(act?.disclosure.onFailure.join(" "), id).not.toContain("Nothing here submits anything to AWS");
      }
    }
  });

  it.each(["ecs", "eks"] as const)("discloses only the A06c gate parameters on %s", (hosting) => {
    const bound = bindCatalogue(CatalogueFile.parse(buildCatalogue({ release: "v0.0.0-test" })), scope);
    if (!bound.ok) throw new Error(bound.lines.join("\n"));
    const catalogue = catalogueFor(bound.catalogue, hosting);
    const act = catalogue.acts.find(({ id }) => id === "A06c");
    if (!act) throw new Error("A06c is missing");
    const expected = A06C_SETS["wardensec-gate"].filter((name) => hosting === "eks" || name !== "NodeRoleArn");
    expect(act.disclosure.modifies.map(({ logicalId }) => logicalId)).toEqual(expected);
    expect(act.disclosure.modifies.map(({ what }) => what)).toEqual(expected.map((name) => `wardensec-gate ${name}`));
    const card = renderCard({
      act,
      total: catalogue.acts.length,
      actor: "administrator",
      sessionNote: "",
      release: catalogue.release,
      capabilitiesSha256: null,
      actsSha256: null,
    }).replace(/\s+/g, " ");
    expect(card).toContain("wardensec-gate AuthorityBucket");
    expect(card.includes("wardensec-gate NodeRoleArn")).toBe(hosting === "eks");
    expect(card).not.toMatch(/Administrator base stack|wardensec-base/);
  });

  const published = JSON.parse(readFileSync("data/site/install-inventory.json", "utf8")) as {
    authority_retention: { authority_reader: string };
    state_retention: { findings_reader: string };
  };
  it.each([
    ["product authority", AUTHORITY_ACCESS_AFTER_HUB],
    ["product findings", FINDINGS_ACCESS_AFTER_HUB],
    ["site authority", published.authority_retention.authority_reader],
    ["site findings", published.state_retention.findings_reader],
  ])("puts retained access under account IAM in the %s handoff", (_surface, words) => {
    expect(words).toMatch(
      /(?:Warden's .*bucket policy ends when Warden's main stack is removed|Removing Warden's main stack deletes Warden's .*bucket policy)[. ]/,
    );
    expect(words).toMatch(/Your account's IAM (?:rules then decide|then controls) (?:who can read|access)/);
    expect(words).not.toMatch(/policy (?:stays|remains|is kept|survives)|keeps? Warden's .*bucket policy/i);
  });

  it("uses the same fixed ECS stack price for the two setup stages and both public capacity quotes", () => {
    const catalogue = bindCatalogue(CatalogueFile.parse(buildCatalogue({ release: "v0.0.0-test" })), scope);
    if (!catalogue.ok) throw new Error(catalogue.lines.join("\n"));
    const facts = renderSiteFacts()["install-inventory.json"] as {
      ecs_workload: {
        by_capacity: Record<string, { usd_month_fixed: number; lines: { logical_id: string; usd_basis: string }[] }>;
      };
      edge: { public_ipv4_minimum: number }[];
    };
    for (const capacity of ["standard", "small"] as const) {
      const priced = catalogueFor(catalogue.catalogue, "ecs", "elsewhere", false, scope.region, capacity).acts;
      const sum = priced
        .filter(({ id }) => id === "A05e" || id === "A11e")
        .reduce((total, act) => total + costPerMonth(act.disclosure), 0);
      const quote = facts.ecs_workload.by_capacity[capacity];
      expect(quote?.usd_month_fixed, capacity).toBeCloseTo(sum, 2);
      expect(quote?.lines).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            logical_id: "ScannerSchedule",
            usd_basis: expect.stringContaining("Fargate"),
          }),
        ]),
      );
    }
    expect(facts.ecs_workload.by_capacity.small?.usd_month_fixed).toBeLessThan(
      facts.ecs_workload.by_capacity.standard?.usd_month_fixed ?? 0,
    );
    expect(facts.edge).toEqual(expect.arrayContaining([expect.objectContaining({ public_ipv4_minimum: 2 })]));
    // Under load this took 10.9 s. It builds the setup catalogue and regenerates the published inventory prices.
  }, 35_000);

  it("deploys the unused-access analyzer only when explicitly enabled and uses the per-principal rate", () => {
    const file = "wardensec-hub.yaml";
    const bytes = bytesOf(file);
    const inputs = Object.fromEntries(Object.keys(templateOf(file).Parameters as CfnObject).map((name) => [name, ""]));
    const parameters = { ...inputs, ...templateParameterDefaults(bytes), ...quoteParameters("hub") };
    const read = (values: Record<string, string>) => templateResources(bytes, values, scope);
    expect(read(parameters)).not.toEqual(
      expect.arrayContaining([expect.objectContaining({ logicalId: "UnusedAccessAnalyzer" })]),
    );
    const enabled = read({ ...parameters, CreateUnusedAccessAnalyzer: "true" });
    const row = enabled.find(({ logicalId }) => logicalId === "UnusedAccessAnalyzer");
    expect(row?.type).toBe("AWS::AccessAnalyzer::Analyzer");
    expect(
      priceOf(row?.type ?? "", { analyzerType: "ACCOUNT_UNUSED_ACCESS", principals: 3 }, scope.region)?.usd_month,
    ).toBe(0.6);
  });
});
