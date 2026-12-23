import { expect, it } from "vitest";
import { Region } from "../model/primitives.js";
import { REGIONAL_RATE_DATE, regionalRates, requireFreshRegionalPrices } from "./list-prices.js";
import { priceOf } from "./prices.js";

const commercial = [
  "af-south-1",
  "ap-east-1",
  "ap-east-2",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-south-2",
  "ap-southeast-1",
  "ap-southeast-2",
  "ap-southeast-3",
  "ap-southeast-4",
  "ap-southeast-5",
  "ap-southeast-6",
  "ap-southeast-7",
  "ca-central-1",
  "ca-west-1",
  "eu-central-1",
  "eu-central-2",
  "eu-north-1",
  "eu-south-1",
  "eu-south-2",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "il-central-1",
  "me-central-1",
  "me-south-1",
  "mx-central-1",
  "sa-east-1",
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
];

it("covers each commercial Region accepted by setup", () => {
  for (const region of commercial) {
    expect(Region.parse(region)).toBe(region);
    expect(regionalRates(region), region).toBeDefined();
  }
});

it("prices regional resources using their local schedule and leaves unavailable pricing unread", () => {
  const east = priceOf("AWS::EC2::NatGateway", {}, "us-east-1");
  const ireland = priceOf("AWS::EC2::NatGateway", {}, "eu-west-1");
  expect(east?.usd_month).toBeGreaterThan(0);
  expect(ireland?.usd_month).toBeGreaterThan(0);
  expect(east?.usd_month).not.toBe(ireland?.usd_month);
  expect(priceOf("AWS::EC2::NatGateway", {}, "zz-test-1")).toEqual({
    usd_month: null,
    usd_basis: "no list price available in zz-test-1",
  });
});

it("refuses the release cut when the rate schedule is older than 45 days", () => {
  const generated = Date.parse(REGIONAL_RATE_DATE);
  expect(() => requireFreshRegionalPrices(new Date(generated + 45 * 86_400_000))).not.toThrow();
  expect(() => requireFreshRegionalPrices(new Date(generated + 46 * 86_400_000))).toThrow("Refresh");
});
