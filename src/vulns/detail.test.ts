import { describe, expect, it } from "vitest";
import { productKeyOf, productsOf, resourceModelFromRun } from "./detail.js";
import { vulnPageModel } from "./page-model.js";
import type { VulnInventoryDoc, VulnViewDoc } from "./read.js";

// "Where do we run...?" keys products by their identity's hash. A key two identities share answers for neither.

const pkg = (name: string, version: string) => ({
  kind: "package",
  purl: { ecosystem: "npm", name, version },
  source: "image",
});
const inv = (rows: { resource: string; packages: ReturnType<typeof pkg>[] }[]) =>
  ({ inventory: rows.map((r) => ({ ...r, platforms: [] })) }) as unknown as VulnInventoryDoc;

describe("the product keys", () => {
  it("carry 128 bits of the identity's hash", () => {
    expect(productKeyOf("purl:npm:left-pad")).toMatch(/^p-[0-9a-f]{32}$/);
    expect(productKeyOf("purl:npm:left-pad")).not.toBe(productKeyOf("purl:npm:left-pads"));
  });

  it("never merge two identities forced onto one key: the decoy neither takes the label nor lends its rows", () => {
    const doc = inv([
      { resource: "image/app", packages: [pkg("openssl", "3.0.1")] },
      { resource: "image/decoy", packages: [pkg("decoy-pkg", "9.9.9")] },
      { resource: "image/web", packages: [pkg("left-pad", "1.3.0")] },
    ]);
    const forced = (identity: string) =>
      identity === "purl:npm:openssl" || identity === "purl:npm:decoy-pkg" ? "p-clash" : productKeyOf(identity);
    const products = productsOf(doc, forced);
    expect(products.has("p-clash")).toBe(false);
    expect([...products.values()].map((p) => p.label)).toEqual(["left-pad"]);
    // With the real keys both stand apart, each with its own resource.
    const real = productsOf(doc);
    expect([...(real.get(productKeyOf("purl:npm:openssl"))?.rows.keys() ?? [])]).toEqual(["image/app"]);
    expect([...(real.get(productKeyOf("purl:npm:decoy-pkg"))?.rows.keys() ?? [])]).toEqual(["image/decoy"]);
  });
});

// "Can say a flaw does not apply" is a claim about the feed: it holds only where the feed publishes the host's release.
describe("what a host's package list can answer", () => {
  type Row = { ecosystem: string; distro?: string; source?: string };
  const doc = (hosts: Record<string, Row[]>) =>
    ({
      inventory: Object.entries(hosts).map(([resource, rows]) => ({
        resource,
        packages: rows.map(({ source = "ssm", ...purl }) => ({
          kind: "package",
          purl: { name: "openssl", version: "1", ...purl },
          source,
          reported_by: "instance",
        })),
        platforms: [],
      })),
      receipts: {
        receipts: [
          {
            source: "ssm",
            scope: { account: "123456789012", region: "eu-west-1" },
            resources_seen: 1,
            resources_with_list: { deb: 1 },
            gaps: [],
          },
          {
            source: "inspector",
            scope: { account: "123456789012", region: "eu-west-1" },
            resources_seen: 1,
            resources_with_list: { npm: 1 },
            gaps: [],
          },
        ],
      },
    }) as unknown as VulnInventoryDoc;
  // The page needs one row about the host; what kind it is does not matter here.
  const view = {
    at: "2026-10-23T12:00:00Z",
    view: { items: [], code: [], blind: [{ eid: "i-1", reason: "ssm_unmanaged" }] },
  } as unknown as VulnViewDoc;
  const base = { view, open: null, now_ms: 0 };
  const host = (rows: Row[]) => resourceModelFromRun("i-1", { ...base, inventory: doc({ "i-1": rows }) })?.can_answer;
  const estate = (inventory: VulnInventoryDoc | null) =>
    vulnPageModel({ ...base, inventory, knowledge: undefined, mode: "live" }).runs.map((r) => [
      r.source,
      r.authoritative,
    ]);

  const UNCOVERED: Row[] = [
    { ecosystem: "deb", distro: "debian-11" },
    { ecosystem: "deb", distro: "debian-14" },
    { ecosystem: "deb" },
    { ecosystem: "rpm", distro: "rhel-7.9" },
    { ecosystem: "rpm", distro: "rocky-9.3" },
  ];

  it("on the host's page: yes for a release the feed publishes, no for any other", () => {
    expect(host([{ ecosystem: "deb", distro: "ubuntu-24.04" }])).toEqual([{ ecosystem: "deb", authoritative: true }]);
    expect(host([{ ecosystem: "rpm", distro: "rhel-9.3" }])).toEqual([{ ecosystem: "rpm", authoritative: true }]);
    for (const row of UNCOVERED) {
      expect(host([row]), JSON.stringify(row)).toEqual([{ ecosystem: row.ecosystem, authoritative: false }]);
    }
  });

  it("on the host's page: a scanner's list and a language list only report", () => {
    expect(
      host([
        { ecosystem: "deb", distro: "ubuntu-24.04", source: "inspector" },
        { ecosystem: "npm", source: "inspector" },
      ]),
    ).toEqual([
      { ecosystem: "deb", authoritative: false },
      { ecosystem: "npm", authoritative: false },
    ]);
  });

  it("on the estate's page: only when the feed publishes every host's release", () => {
    const fine: Row[] = [
      { ecosystem: "deb", distro: "ubuntu-24.04" },
      { ecosystem: "npm", source: "inspector" },
    ];
    const no = [
      ["inspector", false],
      ["ssm", false],
    ];
    expect(estate(doc({ "i-1": fine }))).toEqual([
      ["inspector", false],
      ["ssm", true],
    ]);
    for (const row of UNCOVERED) expect(estate(doc({ "i-1": fine, "i-2": [row] })), JSON.stringify(row)).toEqual(no);
    expect(estate(doc({}))).toEqual(no);
  });
});
