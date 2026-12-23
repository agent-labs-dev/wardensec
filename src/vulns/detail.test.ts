import { describe, expect, it } from "vitest";
import { productKeyOf, productsOf } from "./detail.js";
import type { VulnInventoryDoc } from "./read.js";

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
