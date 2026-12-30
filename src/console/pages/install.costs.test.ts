import { describe, expect, it } from "vitest";
import { priceOf } from "../../footprint/prices.js";
import { isAwsPlace } from "../../footprint/record.js";
import { type WhyId, whySentence } from "../../footprint/why.js";
import { demoFootprint } from "../__fixtures__/demo-estate.js";
import { demoFootprintOf, demoInventory } from "../__fixtures__/demo-install.js";
import { homeCosts, inventoryLines } from "../home/costs.js";
import type { LiveSnapshot } from "../model/cases.js";
import {
  COST_GROUP_WHY,
  COST_KIND_PURPOSE,
  costKindWords,
  ORDERS_CARD_WORDS,
  PROACTIVE_WORDS,
} from "../words/proactive.js";
import { footprintSections, installConfig } from "./footprint.js";
import { footprintCard, runningCosts } from "./install.js";
import { footprintSection } from "./now.js";

// Install's costs read as one sum: the card leads with the total the running costs show and its two parts, its three
// dearest are the table's own first three, every line is named in plain words, and the configuration it is priced for
// is said once under the totals.

const inv = demoInventory(Date.parse("2026-10-30T10:00:00Z"));
const read = { kind: "inventory", inventory: inv } as const;
const live = demoFootprintOf(inv, demoFootprint(4.29 / 7));
const fixed = inv.totals.usd_month_fixed;
const costs = homeCosts({ inventory: { usd_month_fixed: fixed }, footprint: live });
const card = footprintCard(read, { lines: live.lines, costs });
const table = footprintSection({ footprint: live } as LiveSnapshot, true, fixed);
const every = footprintSections(read);

const dollars = (s: string): number => Number(s.replace(/[$,]/g, ""));
const tableRows = (html: string) =>
  [...html.matchAll(/<tr><td><b>([^<]+)<\/b>.*?<td[^>]* class="num">([^<]+)<\/td>/g)].map((m) => ({
    item: m[1] ?? "",
    usd: m[2] ?? "",
  }));
const cardRows = (html: string) =>
  [...html.matchAll(/<li>([^<]+) <span class="muted">([^<]+)<\/span><\/li>/g)].map((m) => ({
    item: m[1] ?? "",
    usd: m[2] ?? "",
  }));
// A kind name as AWS spells it: NatGateway, VPCEndpoint, Nodegroup, Alb.
const CAMEL = /\b(?:[A-Z][a-z]+[A-Z]\w*|[A-Z]{2,}[a-z]\w*|Nodegroup|Alb)\b/;

describe("Install › what it costs, as one sum", () => {
  it("leads with the install subtotal and separates recorded preview AI in both cost headings", () => {
    const previewCard = footprintCard(read, { lines: live.lines, costs, preview: true });
    const previewTable = footprintSection({ footprint: live, label: "Demo" } as LiveSnapshot, true, fixed);
    expect(previewCard).toContain("data-cost-lead><b>$415.37 a month for the install");
    expect(previewTable).toContain('data-tour="cost"><b>$415.37</b>');
    for (const html of [previewCard, previewTable]) {
      expect(html).toContain("$18.63 a month for AI");
      expect(html).toContain("(preview, not in this release)");
      expect(html.split("<details")[0]).not.toContain("$434.00");
    }
  });

  it("leads with one total and the two parts that add up to it, the same total the running costs show", () => {
    const lead = card.match(/data-cost-lead><b>\$([\d,.]+) a month: \$([\d,.]+) install \+ \$([\d,.]+) AI<\/b>/);
    expect(lead).not.toBeNull();
    const [total, install, ai] = [lead?.[1], lead?.[2], lead?.[3]].map((x) => dollars(x ?? ""));
    expect(Math.round(((install ?? 0) + (ai ?? 0)) * 100)).toBe(Math.round((total ?? 0) * 100));
    expect(install).toBe(fixed);
    expect(table).toContain(`<b>$${(total ?? 0).toFixed(2)}</b><span> a month, estimated`);
    expect(every).toContain(`<b>$${fixed.toFixed(2)}</b><span> a month at list price`);
  });

  it("names the table's three largest rows as the three that cost the most, VPC endpoints first", () => {
    const rows = tableRows(table).filter((r) => r.usd !== "usage");
    const largest = [...rows].sort((a, b) => dollars(b.usd) - dollars(a.usd)).slice(0, 3);
    expect(cardRows(card)).toEqual(largest);
    expect(cardRows(card)[0]?.item).toMatch(/^VPC endpoints \(\d+\)$/);
    expect(card).toContain("NAT gateway");
  });

  it("prices every line so the table adds up to the install's figure, and each place's fold to the same", () => {
    const rows = tableRows(table).filter((r) => r.usd !== "usage");
    const sum = rows.reduce((s, r) => s + Math.round(dollars(r.usd) * 100), 0);
    expect(sum).toBe(Math.round(fixed * 100));
    const places = [...every.matchAll(/resources?, \$([\d,.]+) a month/g)].map((m) => dollars(m[1] ?? ""));
    expect(places.reduce((s, n) => s + Math.round(n * 100), 0)).toBe(Math.round(fixed * 100));
  });

  it("shows no kind name in AWS's spelling on the card or the running costs", () => {
    for (const r of [...tableRows(table), ...cardRows(card)]) expect(r.item, r.item).not.toMatch(CAMEL);
    expect(costKindWords("AWS::EC2::VPCEndpoint", 17)).toBe("VPC endpoints (17)");
    expect(costKindWords("AWS::EKS::Nodegroup", 1)).toBe("Node group");
    expect(costKindWords("AWS::Lambda::EventSourceMapping", 2)).toBe("Event source mapping (2)");
  });

  it("names the configuration it is priced for under the totals and on the card", () => {
    const c = installConfig(inv);
    expect(c).toEqual({ zones: 2, defend: true, accounts: 4, regions: 1, member_stacks: 6 });
    const words = "Priced for 2 zones, 4 accounts, 1 region and 6 member stacks. Includes Defend.";
    expect(every).toContain(words);
    expect(card).toContain(words);
  });

  it("reads an endpoint's zones back at its own Region's rate", () => {
    const rows = inv.rows.map((row) => {
      if (row.kind !== "AWS::EC2::VPCEndpoint" || !isAwsPlace(row.place) || (row.usd_month ?? 0) === 0) return row;
      const usd = priceOf(row.kind, { endpointType: "Interface", zones: 2 }, "sa-east-1")?.usd_month ?? null;
      return { ...row, place: { ...row.place, region: "sa-east-1" }, usd_month: usd };
    });
    expect(installConfig({ ...inv, rows }).zones).toBe(2);
  });

  it("counts member Defend resources even when the hub Defend stack is absent from the scan", () => {
    const rows = inv.rows.filter((row) => row.part === "member-defend");
    expect(rows.length).toBeGreaterThan(0);
    expect(installConfig({ ...inv, rows }, true).defend).toBe(true);
  });

  it("prices a live record that has no lines of its own from the inventory, so the card and table agree", () => {
    const bedrock = live.lines.filter((l) => l.place === "bedrock");
    expect(runningCosts(bedrock, read)).toEqual([...inventoryLines(inv), ...bedrock]);
    expect(runningCosts(live.lines, read)).toBe(live.lines);
    expect(runningCosts(bedrock, { kind: "none" })).toBe(bedrock);
  });

  it("lists each Fargate task size in the basis for a mixed service total", () => {
    const first = inv.rows[0];
    if (first === undefined) throw new Error("missing inventory fixture");
    const services = ["2 tasks at 0.5 vCPU", "2 tasks at 0.25 vCPU", "1 task at 0.5 vCPU"].map((basis) => ({
      ...first,
      part: "ecs" as const,
      kind: "AWS::ECS::Service",
      state: "present" as const,
      usd_month: 1,
      usd_basis: basis,
    }));
    const [line] = inventoryLines({ ...inv, rows: services });
    expect(line?.usd_month).toBe(3);
    expect(line?.basis).toBe("2 tasks at 0.5 vCPU + 2 tasks at 0.25 vCPU + 1 task at 0.5 vCPU");
  });

  it("explains a line of several resources by what they share, never by the first one's own reason", () => {
    const priced = inv.rows.filter((r) => (r.usd_month ?? 0) > 0 && r.why !== null);
    const a = priced.find((r) => r.kind === "AWS::EC2::VPCEndpoint");
    const b = priced.find((r) => r.kind === a?.kind && r.part === a?.part && r.why !== a?.why);
    if (a === undefined || b === undefined)
      throw new Error("the demo inventory has no two endpoints with different reasons");
    const one = (rows: typeof inv.rows) => inventoryLines({ ...inv, rows });
    // Different reasons: the kind's group sentence, never the first member's.
    const mixed = one([a, b])[0];
    expect(mixed?.why).toBe(COST_KIND_PURPOSE["AWS::EC2::VPCEndpoint"]);
    expect(mixed?.why).not.toBe(whySentence(a.why as WhyId));
    // A kind with no group sentence says each has its own purpose.
    const other = one([
      { ...a, kind: "AWS::Example::Thing" },
      { ...b, kind: "AWS::Example::Thing" },
    ])[0];
    expect(other?.why).toBe(COST_GROUP_WHY);
    // The same reason: that reason.
    expect(one([a, { ...b, why: a.why }])[0]?.why).toBe(whySentence(a.why as WhyId));
    // The demo's dearest line reads as what its endpoints are for.
    expect(inventoryLines(inv).find((l) => l.item.startsWith("VPC endpoints ("))?.why).toBe(
      COST_KIND_PURPOSE["AWS::EC2::VPCEndpoint"],
    );
  });

  // One name for the feature: the card, the Now link, the button and the page all say "Standing orders".
  it("calls the standing orders card Standing orders", () => {
    expect(ORDERS_CARD_WORDS.title).toBe("Standing orders");
    expect(PROACTIVE_WORDS.night).toBe("Standing orders");
  });
});
