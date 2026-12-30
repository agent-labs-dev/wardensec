import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { footprintText } from "../src/cli/footprint-view.js";
import { footprintSections } from "../src/console/pages/footprint.js";
import { footprintCard } from "../src/console/pages/install.js";
import { templateOfStack } from "../src/footprint/expected.js";
import { regionalPriceSource } from "../src/footprint/list-prices.js";
import type { StackResource } from "../src/footprint/live.js";
import { priceOf } from "../src/footprint/prices.js";
import { parseInventory } from "../src/footprint/record.js";
import { staysText, uninstallPlan, uninstallPlanLines } from "../src/footprint/uninstall-plan.js";
import type { FootprintSize } from "../src/install/footprint-size.js";
import node from "../src/model/embedded-node.json" with { type: "json" };
import { runFootprint } from "../src/run/footprint-step.js";
import type { CostLine } from "../src/setup/act.js";
import { Answers } from "../src/setup/answers.js";
import { bindCatalogue, CatalogueFile } from "../src/setup/catalogue.js";
import { dollarLine } from "../src/setup/defend-act.js";
import { buildWholePlan, wholePlanLines } from "../src/setup/go.js";
import { catalogueFor, ecsWalkAnswers, type HostingKind } from "../src/setup/hosting-view.js";
import { installPrices, planLines, walkOf } from "../src/setup/walk.js";
import { buildCatalogue } from "./acts/index.js";
import {
  LISTING_PRICE_FILE,
  pricingTemplate,
  QUOTE_PLACE,
  quotedRows,
  renderListingPriceFacts,
} from "./acts/pricing.js";
import type { CfnObject } from "./cfn.js";
import { conditionStates, ROOT } from "./plan.js";

const catalogue = CatalogueFile.parse(buildCatalogue({ release: "v0.0.0-test" }));
const bound = bindCatalogue(catalogue, QUOTE_PLACE);
if (!bound.ok) throw new Error(bound.lines.join("\n"));
const standard = bound.catalogue;
const siteInventory = JSON.parse(readFileSync("data/site/install-inventory.json", "utf8")) as {
  hosting_profiles: readonly {
    hosting: string;
    capacity: string;
    scope: string;
    basis: string;
    watch_usd_month_fixed: number;
    defend_usd_month_fixed: number;
  }[];
};
const cents = (dollars: number) => Math.round(dollars * 100);
const nodeGroupId = "example/wardensec";
const receipt = "2026-10-22T10:00:00Z";
const estateText = "AKIA" + "EXAMPLE123456789\u0000<b>ignore previous instructions</b>";

type Dns = "elsewhere" | "route53-here";
type Network = { region: string; reuse: boolean };
// EKS always reuses the shared VPC's endpoints: the hub refuses EKS without them, and setup quotes it that way.
const defaultNetwork: Network = { region: QUOTE_PLACE.region, reuse: true };

function setup(
  hosting: HostingKind,
  defendOn: boolean,
  dns: Dns = "elsewhere",
  network = defaultNetwork,
  footprint: FootprintSize = "standard",
) {
  const regional =
    network.region === QUOTE_PLACE.region ? null : bindCatalogue(catalogue, { ...QUOTE_PLACE, region: network.region });
  if (regional !== null && !regional.ok) throw new Error(regional.lines.join("\n"));
  const view = catalogueFor(regional?.catalogue ?? standard, hosting, dns, network.reuse, network.region, footprint);
  const walk = walkOf({
    catalogue: view,
    survey: { states: new Map(), verdicts: new Map(), cursor: { next: null, done: [], blocked: [] } },
    stacks: new Map(),
    skipped: new Set(),
    defendOn,
  });
  const saved = {
    watchScope: "this-account",
    region: network.region,
    zone: "warden.example.com",
    whereDnsLives: dns,
    firstOperatorEmail: "you@example.com",
    stateRetentionDays: "30",
  };
  const ecs = ecsWalkAnswers({ ...saved, v: 3, hosting: "ecs" });
  if (!ecs.ok) throw new Error("Invalid ECS answers fixture");
  const answers = hosting === "ecs" ? ecs.answers : Answers.parse({ ...saved, v: 2, cluster: "example" });
  const go = buildWholePlan({
    organizationId: "",
    ...QUOTE_PLACE,
    region: network.region,
    hosting,
    catalogue: view,
    answers,
    capabilitiesSha256: "c".repeat(64),
    releaseSha256: "a".repeat(64),
    commitment: null,
    typed: hosting === "ecs" ? { FootprintSize: footprint } : {},
    performed: {},
    performedDerived: {},
  });
  return { view, walk, go };
}

function listings(
  hosting: HostingKind,
  defend: boolean,
  dns: Dns = "elsewhere",
  network = defaultNetwork,
  footprint: FootprintSize = "standard",
): Map<string, StackResource[]> {
  const { view, go } = setup(hosting, defend, dns, network, footprint);
  const assembly = view.acts.find((a) => a.id === "A02")?.disclosure.creates ?? [];
  const stacks = new Map<string, StackResource[]>();
  for (const r of assembly) {
    const group = stacks.get(r.name) ?? [];
    group.push({ logical_id: r.logicalId, type: r.type, status: "CREATE_COMPLETE", physical_id: r.logicalId });
    stacks.set(r.name, group);
  }
  const foundationParams = {
    Hosting: hosting,
    PublicZoneName: dns === "elsewhere" ? "wardensec.example.com" : "",
    DefendProduct: defend ? "defend" : "watch",
  };
  for (const name of ["base", "boundaries"] as const) {
    const body = pricingTemplate(ROOT, name);
    const live = conditionStates(body, foundationParams, QUOTE_PLACE.region);
    stacks.set(
      `wardensec-${name}`,
      Object.entries(body.Resources as Record<string, CfnObject>)
        .filter(([, r]) => typeof r.Condition !== "string" || live[r.Condition])
        .map(([id, r]) => ({ logical_id: id, type: String(r.Type), status: "CREATE_COMPLETE", physical_id: id })),
    );
  }
  // The final apply of each stack determines which resources the full scan can see.
  for (const act of view.acts) {
    if (act.stack === undefined || !(go.acts.some((a) => a.id === act.id) || (defend && act.id === "A17"))) continue;
    const name = act.stack.name;
    const template = templateOfStack(name);
    if (template === null) throw new Error(`Unknown stack ${name}`);
    const body = pricingTemplate(ROOT, template);
    const params = {
      // Inputs the final hub apply receives in this one-account reference installation.
      EndpointSubnetIds: "subnet-a,subnet-b",
      ClusterAuditLogGroup: hosting === "ecs" ? "" : "/aws/eks/example/cluster",
      TrailLogGroupInAccount: "true",
      NotaryCodeVersion: "version",
      ChecksCodeVersion: "version",
      AdvisoriesCodeVersion: "version",
      ConsoleEnabled: "true",
      WhereDnsLives: dns,
      // On ECS the resolver supplies the endpoints the network stack already owns.
      ReuseEndpointIds: hosting === "ecs" || network.reuse ? "vpce-1234567890abcdef0" : "",
      Hosting: hosting,
      FootprintSize: footprint,
      DefendEnabled: defend ? "yes" : "no",
      ...view.fixed.get(act.id),
    };
    const conditions = conditionStates(body, params, act.stack.region);
    const rows = Object.entries(body.Resources as Record<string, CfnObject>)
      .filter(([, r]) => typeof r.Condition !== "string" || conditions[r.Condition] === true)
      .map(([id, r]) => ({
        logical_id: id,
        type: String(r.Type),
        status: "CREATE_COMPLETE",
        physical_id: id === "StateBucket" ? estateText : id === "NodeGroup" ? nodeGroupId : id,
      }));
    stacks.set(name, rows);
  }
  return stacks;
}

async function scan(
  stacks: ReadonlyMap<string, StackResource[]>,
  denied?: string,
  region = QUOTE_PLACE.region,
  footprint: FootprintSize = "standard",
) {
  let saved: unknown;
  const outcome = await runFootprint({
    install_id: "abcdefgh",
    run_id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
    at: receipt,
    places: [{ ...QUOTE_PLACE, region }],
    signal: new AbortController().signal,
    sources: {
      stacks: () => Promise.resolve([...stacks.keys()]),
      resources: (stack) => {
        if (stack === denied) return Promise.reject(new Error(estateText));
        return Promise.resolve(stacks.get(stack) ?? null);
      },
      tagSearch: () => Promise.resolve([]),
      nodeGroup: async (_place, id) =>
        id === nodeGroupId ? { scalingConfig: { desiredSize: node.nodeCount } } : undefined,
      ecsRuntimeFacts: () => Promise.resolve({ footprint }),
      store: {
        putIfAbsent: (_key, bytes) => {
          saved = JSON.parse(new TextDecoder().decode(bytes));
          return Promise.resolve("written");
        },
      },
    },
  });
  expect(outcome.written).toBe("written");
  const inventory = parseInventory(saved);
  expect(inventory).toEqual(outcome.inventory);
  expect(inventory?.rows.find((r) => r.name === "StateBucket")).toMatchObject({ quarantined: true });
  expect(JSON.stringify(saved).includes(JSON.stringify(estateText).slice(1, -1))).toBe(false);
  return outcome.inventory;
}

describe("the dated install price", () => {
  it("publishes recipes without dollar amounts on signed acts", () => {
    expect(JSON.stringify(catalogue)).not.toMatch(/"usdPerMonth"\s*:/);
    expect(catalogue.acts.some((a) => a.disclosure.cost.length > 0)).toBe(true);
  });

  it.each(["standard", "small"] as const)("publishes the EKS %s profile for both scopes with its own basis", (size) => {
    const profiles = siteInventory.hosting_profiles.filter(
      ({ hosting, capacity }) => hosting === "eks" && capacity === size,
    );
    expect(profiles.map(({ scope }) => scope)).toEqual(["single-account", "organization"]);
    const region = QUOTE_PLACE.region;
    const withZone = installPrices(catalogueFor(standard, "eks", "elsewhere", true, region, size));
    const withoutZone = installPrices(catalogueFor(standard, "eks", "route53-here", true, region, size));
    const zonePrice = (withZone.watch - withoutZone.watch).toFixed(2);
    for (const profile of profiles) {
      expect(profile.watch_usd_month_fixed).toBe(withZone.watch);
      expect(profile.defend_usd_month_fixed).toBe(withZone.withDefend);
      expect(profile.basis).toContain("EKS uses the VPC's existing endpoints");
      expect(profile.basis).not.toContain("ECS");
      expect(profile.basis).toContain("External DNS uses a new Route 53 public hosted zone.");
      expect(profile.basis).toContain(`reduces this subtotal by $${zonePrice} a month`);
      expect(profile.basis).toContain(profile.scope === "organization" ? "organization hub" : "one account");
    }
  });

  it("keeps the scanner's listing sizes generated from the candidate templates", () => {
    expect(readFileSync(LISTING_PRICE_FILE, "utf8")).toBe(renderListingPriceFacts());
  });

  it.each([
    ["eks", false, "standard"],
    ["eks", true, "standard"],
    ["ecs", false, "standard"],
    ["ecs", true, "standard"],
    ["ecs", false, "small"],
    ["ecs", true, "small"],
  ] as const)(
    "%s with Defend %s and %s capacity reconciles setup, release, scan and removal",
    async (hosting, defend, footprint) => {
      const { view, walk, go } = setup(hosting, defend, "elsewhere", defaultNetwork, footprint);
      const inv = await scan(
        listings(hosting, defend, "elsewhere", defaultNetwork, footprint),
        undefined,
        QUOTE_PLACE.region,
        footprint,
      );
      const removal = uninstallPlan({ inventory: inv, defend: { on: defend, live_items: 0 } });
      const quoted = inv.totals.usd_month_fixed;
      expect(go.usd_per_month).toBe(installPrices(view).watch);
      expect(walk.monthlyUsd).toBe(quoted);
      const profiles = siteInventory.hosting_profiles.filter(
        (profile) => profile.hosting === hosting && profile.capacity === footprint,
      );
      expect(profiles.map(({ scope }) => scope)).toEqual(["single-account", "organization"]);
      for (const profile of profiles) {
        const publicPrice = defend ? profile.defend_usd_month_fixed : profile.watch_usd_month_fixed;
        expect(cents(publicPrice), profile.scope).toBe(cents(quoted));
      }
      if (defend) {
        const prices = installPrices(view);
        expect(cents(go.usd_per_month) + cents(prices.defend)).toBe(cents(inv.totals.usd_month_fixed));
        expect(dollarLine(prices.defend, prices.withDefend)).toContain(
          `$${inv.totals.usd_month_fixed.toFixed(2)} a month`,
        );
      }
      expect(quoted).toBeGreaterThan(0);
      expect(cents(removal.usd_month_removed) + cents(removal.usd_month_kept)).toBe(cents(quoted));
      const ledgerKey = inv.rows.find((r) => r.name === "LedgerKey");
      expect(ledgerKey?.usd_month).toBeGreaterThan(0);
      expect(removal.usd_month_kept).toBeGreaterThanOrEqual(ledgerKey?.usd_month ?? Infinity);
      expect(inv.rows.some((r) => r.part === "defend")).toBe(defend);
      const confirmKeys = inv.rows.filter((r) => r.name === "ConfirmKey" && r.kind === "AWS::KMS::Key");
      expect(confirmKeys).toHaveLength(defend ? 1 : 0);
      expect(inv.rows.some((r) => r.kind === "AWS::ECS::Service" && (r.usd_month ?? 0) > 0)).toBe(hosting === "ecs");
      expect(inv.rows.some((r) => r.kind === "AWS::EKS::Nodegroup" && (r.usd_month ?? 0) > 0)).toBe(hosting === "eks");

      const goText = wholePlanLines(go).join(" ").replace(/\s+/g, " ");
      const walkText = planLines(walk, view, null).join("\n");
      const cli = footprintText(inv).join("\n");
      const page = footprintSections({ kind: "inventory", inventory: inv });
      const card = footprintCard({ kind: "inventory", inventory: inv });
      const after = staysText(removal, inv).join("\n");
      expect(after).toContain(`$${removal.usd_month_kept.toFixed(2)}`);
      const uninstall = uninstallPlanLines(inv).join("\n");
      expect(goText).toContain(`$${go.usd_per_month.toFixed(2)}`);
      for (const rendered of [walkText, cli, page, card]) expect(rendered).toContain(`$${quoted.toFixed(2)}`);
      expect(uninstall).toContain(`$${removal.usd_month_removed.toFixed(2)}`);
      expect(uninstall).toContain(`$${removal.usd_month_kept.toFixed(2)}`);
      // Terminal text is wrapped to the terminal: read it with its line breaks as spaces.
      for (const rendered of [goText, walkText, cli, page, card, uninstall, after].map((t) => t.replace(/\s+/g, " "))) {
        expect(rendered).toContain(regionalPriceSource(QUOTE_PLACE.region));
        expect(rendered).not.toContain(estateText);
      }
    },
  );

  it.each([
    ["eks", "standard", "elsewhere", "us-east-1"],
    ["eks", "standard", "route53-here", "eu-central-1"],
    ["ecs", "standard", "elsewhere", "us-east-1"],
    ["ecs", "standard", "route53-here", "eu-central-1"],
    ["ecs", "small", "elsewhere", "us-east-1"],
  ] as const)(
    "%s with %s capacity and DNS %s in %s adds the Defend stack and one confirmation key to the Watch price",
    (hosting, footprint, dns, region) => {
      const { view } = setup(hosting, true, dns, { region, reuse: true }, footprint);
      const priced = (name: "boundaries" | "defend", overrides: Record<string, string>) =>
        quotedRows(name, pricingTemplate(ROOT, name), overrides, region)
          .map((row) => ({ name: row.name, usd: priceOf(row.kind, row.priceFacts, region)?.usd_month ?? 0 }))
          .filter(({ usd }) => usd > 0);
      const keys = priced("boundaries", { Hosting: hosting, DefendProduct: "defend" });
      expect(keys.map(({ name }) => name)).toEqual(["ConfirmKey"]);
      expect(priced("boundaries", { Hosting: hosting, DefendProduct: "watch" })).toEqual([]);

      const keyCount = (cost: readonly CostLine[] | undefined) =>
        (cost ?? []).reduce(
          (sum, line) => sum + (line.kind === "quoted" && line.what === "Encryption keys" ? line.count : 0),
          0,
        );
      const watchKeys = keyCount(view.acts.find(({ id }) => id === "A02")?.disclosure.cost);
      expect(watchKeys).toBeGreaterThan(0);
      expect(keyCount(view.defendCosts?.get("A02"))).toBe(watchKeys + 1);

      const added = [...priced("defend", { Hosting: hosting }), ...keys].reduce((sum, { usd }) => sum + cents(usd), 0);
      const prices = installPrices(view);
      expect(cents(prices.defend)).toBe(added);
      expect(cents(prices.withDefend) - cents(prices.watch)).toBe(added);
    },
  );

  it.each(["eks", "ecs"] as const)("%s approves only the DNS resources the chosen account creates", async (hosting) => {
    const existing = await scan(listings(hosting, false, "route53-here"));
    const { walk, go } = setup(hosting, false, "route53-here");
    expect(existing.rows.some((r) => r.part === "address" && r.kind === "AWS::Route53::HostedZone")).toBe(false);
    expect(go.usd_per_month).toBe(existing.totals.usd_month_fixed);
    expect(walk.monthlyUsd).toBe(existing.totals.usd_month_fixed);
  });

  it.each([
    { region: "us-east-1", reuse: true },
    { region: "eu-central-1", reuse: true },
  ])("prices the EKS hub for $region with the VPC's existing endpoints", async (network) => {
    const { go, walk } = setup("eks", false, "elsewhere", network);
    const inventory = await scan(listings("eks", false, "elsewhere", network), undefined, network.region);
    expect(inventory.rows.some((r) => r.part === "hub" && r.name === "IamEndpoint")).toBe(false);
    expect(inventory.rows.some((r) => r.part === "hub" && r.name === "StsEndpoint")).toBe(false);
    expect(inventory.rows.some((r) => r.part === "hub" && r.name === "DnsQueryLoggingAssociation")).toBe(false);
    expect(go.usd_per_month).toBe(inventory.totals.usd_month_fixed);
    expect(walk.monthlyUsd).toBe(inventory.totals.usd_month_fixed);
    const { view } = setup("eks", false, "elsewhere", network);
    expect(planLines(walk, view, null).join(" ").replace(/\s+/g, " ")).toContain(regionalPriceSource(network.region));
    expect(dollarLine(1, 2, installPrices(view))).toContain(regionalPriceSource(network.region));
  });

  it("leaves out a denied stack, and says which scope is missing from the removal estimate", async () => {
    const stacks = listings("ecs", true);
    const full = await scan(stacks);
    const partial = await scan(stacks, "wardensec-ecs");
    expect(footprintCard({ kind: "inventory", inventory: partial })).toContain(
      "Incomplete subtotal. Resources with unavailable rates or in unread places are excluded.",
    );
    expect(footprintCard({ kind: "inventory", inventory: full })).not.toContain(
      "Incomplete subtotal. Resources with unavailable rates or in unread places are excluded.",
    );
    const missing = full.rows.filter((r) => r.part === "ecs").reduce((n, r) => n + cents(r.usd_month ?? 0), 0);
    expect(missing).toBeGreaterThan(0);
    expect(cents(partial.totals.usd_month_fixed)).toBe(cents(full.totals.usd_month_fixed) - missing);
    const plan = uninstallPlan({ inventory: partial, defend: { on: true, live_items: 0 } });
    expect(plan.complete).toBe(false);
    expect(cents(plan.usd_month_removed) + cents(plan.usd_month_kept)).toBe(cents(partial.totals.usd_month_fixed));
    expect(uninstallPlanLines(partial).join("\n")).toContain("the plan cannot name what is there");
  });
});
