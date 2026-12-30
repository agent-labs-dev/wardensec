import { describe, expect, it } from "vitest";
import { AWS_REGIONS, entryReaches, placeOf, type RegionEntry, regionsToTry } from "./regions.js";

const both = (a: RegionEntry, b: RegionEntry): string[] =>
  regionsToTry([a, b])
    .filter((at) => entryReaches(a, at) && entryReaches(b, at))
    .map((at) => at.region)
    .sort();
const names = (...entries: RegionEntry[]): string[] => regionsToTry(entries).map((at) => at.region);
const GOV = ["us-gov-east-1", "us-gov-west-1"];

describe("the Regions two entries are compared in", () => {
  it.each<[string, string, string, string[]]>([
    ["aws-us-gov", "us-gov-*", "*-west-1", ["us-gov-west-1"]],
    ["aws-us-gov", "us-*", "*o*-1", GOV],
    ["aws-cn", "cn-*", "*-1", ["cn-north-1", "cn-northwest-1"]],
    ["aws", "us-*", "*-west-1", ["us-west-1"]],
    ["aws", "us-*", "*o*-1", []],
    ["aws", "us-*", "eu-*", []],
    ["aws", "us-gov-*", "*", []],
  ])("holds the real ones of %s that %s and %s match", (partition, a, b, expected) => {
    expect(both({ partition, region: a }, { partition, region: b })).toEqual(expected);
  });

  it("are those of the partition an entry spells out, and no others", () => {
    expect(names({ partition: "aws-us-gov", region: "*" })).toEqual(GOV);
    expect(names({ partition: "aws-us-gov" }, { partition: "aws*", region: "us-*" }, {})).toEqual(GOV);
    expect(names({ partition: "aws", region: "us-gov-*" }, { region: "cn-*" })).toEqual(AWS_REGIONS);
  });

  it("are those of aws where none is spelled out, and of another only where an entry reaches it alone", () => {
    expect(names()).toEqual(AWS_REGIONS);
    expect(names({ region: "us-*" }, { partition: "aws*", region: "eu-west-1" })).toEqual(AWS_REGIONS);
    expect(both({ region: "us-gov-*" }, {})).toEqual(GOV);
    expect(both({ partition: "aws-us-*", region: "us-*" }, {})).toEqual(GOV);
  });

  it("keep one spelled out that is newer than the lists, and invent none", () => {
    expect(names({ region: "xx-new-1" })).toEqual([...AWS_REGIONS, "xx-new-1"]);
    expect(names({ partition: "aws", region: "us-gov-west-1" }, { region: "nowhere-*" })).toEqual(AWS_REGIONS);
    expect(names({ partition: "aws-new", region: "new-1" })).toEqual(["\0", "new-1"]);
  });

  it("place a Region in its partition, and a newer one in aws", () => {
    const of = (region: string) => placeOf(region).partition;
    expect(["us-east-1", "us-gov-west-1", "cn-north-1", "xx-new-1"].map(of)).toEqual([
      "aws",
      "aws-us-gov",
      "aws-cn",
      "aws",
    ]);
  });
});
