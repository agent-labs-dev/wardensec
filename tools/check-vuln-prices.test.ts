import { describe, expect, it } from "vitest";
import { VULN_PRICES } from "../src/vulns/prices.js";
import {
  checkPrices,
  exitCodeOf,
  PRICE_SOURCES,
  type PriceSource,
  priceFrom,
  reportLines,
} from "./check-vuln-prices.js";

// the vulnerability prices against AWS's Price List bulk files. The test uses a small offer file in the bulk format;
// the real files are checked by the release job (nothing here fetches anything).

function offer(products: { sku: string; usagetype: string; unit: string; usd: string; region?: string }[]): unknown {
  return {
    products: Object.fromEntries(
      products.map((p) => [
        p.sku,
        { sku: p.sku, attributes: { usagetype: p.usagetype, regionCode: p.region ?? "us-east-1" } },
      ]),
    ),
    terms: {
      OnDemand: Object.fromEntries(
        products.map((p) => [
          p.sku,
          { [`${p.sku}.T`]: { priceDimensions: { [`${p.sku}.T.D`]: { unit: p.unit, pricePerUnit: { USD: p.usd } } } } },
        ]),
      ),
    },
  };
}

const SRC: PriceSource = {
  key: "inspectorEc2InstanceMonth",
  offer: "AmazonInspector2",
  usagetype: "Ec2InstanceMonth",
  unit: null,
  per: 1,
  verified: false,
};

describe("priceFrom", () => {
  it("reads the us-east-1 on-demand price of the product whose usage type matches", () => {
    const o = offer([
      { sku: "A", usagetype: "EUW1-Ec2InstanceMonth", unit: "Count", usd: "9.99", region: "eu-west-1" },
      { sku: "B", usagetype: "USE1-Ec2InstanceMonth", unit: "Count", usd: "1.2600" },
    ]);
    expect(priceFrom(o, SRC)).toBe(1.26);
    expect(priceFrom(o, { usagetype: "Nothing", unit: null })).toBeNull();
    expect(priceFrom(o, { usagetype: "Ec2InstanceMonth", unit: "Hrs" })).toBeNull();
  });

  it("reads nothing from a file that is not a price list", () => {
    for (const bad of [null, 3, "x", [], {}, { products: {}, terms: {} }, { products: [], terms: { OnDemand: {} } }]) {
      expect(priceFrom(bad, SRC)).toBeNull();
    }
  });
});

describe("checkPrices", () => {
  const full = (usd: string): Record<string, unknown> => ({
    AmazonInspector2: offer([{ sku: "B", usagetype: "USE1-Ec2InstanceMonth", unit: "Count", usd }]),
  });

  it("is ok when our figure is AWS's, and says so with both numbers", () => {
    const [v] = checkPrices(full("1.26"), [SRC]);
    expect(v).toEqual({ key: "inspectorEc2InstanceMonth", status: "ok", ours: 1.26, aws: 1.26 });
  });

  it("fails when AWS publishes another figure", () => {
    const verdicts = checkPrices(full("1.50"), [SRC]);
    expect(verdicts[0]).toMatchObject({ status: "differs", ours: 1.26, aws: 1.5 });
    expect(exitCodeOf(verdicts, false)).toBe(1);
    expect(reportLines(verdicts)[0]).toBe("differs inspectorEc2InstanceMonth: ours 1.26, AWS 1.5");
  });

  it("names a figure it could not check, and fails on it only when asked to be strict", () => {
    const none = checkPrices({}, [SRC]);
    expect(none[0]).toMatchObject({ status: "unchecked", why: "no_offer" });
    const nomatch = checkPrices({ AmazonInspector2: offer([]) }, [SRC]);
    expect(nomatch[0]).toMatchObject({ status: "unchecked", why: "no_product" });
    expect(exitCodeOf(none, false)).toBe(0);
    expect(exitCodeOf(none, true)).toBe(1);
    expect(reportLines(none)[0]).toContain("its offer file was not given");
  });

  it("multiplies an hourly price into the figure it is held against", () => {
    const hourly: PriceSource = { ...SRC, usagetype: "Hours", per: 730 };
    const verdicts = checkPrices(
      { AmazonInspector2: offer([{ sku: "H", usagetype: "USE1-Hours", unit: "Hrs", usd: "0.0017" }]) },
      [hourly],
      { inspectorEc2InstanceMonth: 1.241 },
    );
    expect(verdicts[0]?.status).toBe("ok");
  });
});

describe("the mapping", () => {
  it("names every price the console quotes for an AWS option, each once, against a key that exists", () => {
    const keys = PRICE_SOURCES.map((s) => s.key);
    expect(new Set(keys).size).toBe(keys.length);
    for (const k of keys) expect(Object.hasOwn(VULN_PRICES, k), k).toBe(true);
    for (const k of Object.keys(VULN_PRICES)) expect(keys, k).toContain(k);
  });
});
