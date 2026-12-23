import { describe, expect, it } from "vitest";
import { cpeVersion, inCpeRange, parseCpeProduct } from "./cpe.js";

// NVD applicability ranges over CPE product versions: start and end, including and excluding; anything that does not
// parse answers unknown, never a comparison.

describe("cpe version order", () => {
  it("orders numeric runs numerically and letters after the number they follow", () => {
    const chain = ["1.1.1", "1.1.1a", "1.1.1w", "1.1.2", "1.2", "1.10", "2.0.0-rc1", "2.0.0", "2.0.0.1"];
    for (let i = 0; i + 1 < chain.length; i++) {
      expect(cpeVersion.compare(chain[i] as string, chain[i + 1] as string), `${chain[i]} < ${chain[i + 1]}`).toBe(-1);
    }
    expect(cpeVersion.compare("8.1p1", "8.1p2")).toBe(-1);
    expect(cpeVersion.compare("1.20", "1.20.0")).toBe(0);
    expect(cpeVersion.compare("1.0-beta", "1.0-rc")).toBe(-1);
    expect(cpeVersion.compare("1.0", "1.0.RC1")).toBe(1);
    expect(cpeVersion.compare("01.2", "1.2")).toBe(0);
  });

  it("refuses NVD's any and not-applicable values and free text", () => {
    for (const bad of ["*", "-", "", "1.0 beta", "1.0;", "v", "1.0\n", "\uff11.\uff10"])
      expect(cpeVersion.parse(bad), bad).toBeNull();
  });

  it("prints canonically, with lower-case letters", () => {
    expect(cpeVersion.print(cpeVersion.parse("2.0.0-RC1") ?? fail())).toBe("2.0.0-rc1");
  });
});

describe("inCpeRange", () => {
  const webd = { end_excluding: "1.20.2" };
  it("applies an exclusive end", () => {
    expect(inCpeRange("1.20.1", webd)).toBe(true);
    expect(inCpeRange("1.20.2", webd)).toBe(false);
    expect(inCpeRange("1.21.0", webd)).toBe(false);
  });
  it("applies inclusive and exclusive starts and ends", () => {
    const r = { start_including: "1.1.1", end_including: "1.1.1w" };
    expect(inCpeRange("1.1.1", r)).toBe(true);
    expect(inCpeRange("1.1.1k", r)).toBe(true);
    expect(inCpeRange("1.1.1w", r)).toBe(true);
    expect(inCpeRange("1.1.0", r)).toBe(false);
    expect(inCpeRange("1.1.2", r)).toBe(false);
    const x = { start_excluding: "2.4.0", end_excluding: "2.4.58" };
    expect(inCpeRange("2.4.0", x)).toBe(false);
    expect(inCpeRange("2.4.1", x)).toBe(true);
    expect(inCpeRange("2.4.58", x)).toBe(false);
  });
  it("matches an exact version, and a bare any applies to every version", () => {
    expect(inCpeRange("8.1p1", { version: "8.1p1" })).toBe(true);
    expect(inCpeRange("8.1p2", { version: "8.1p1" })).toBe(false);
    expect(inCpeRange("3.2", { version: "*" })).toBe(true);
    expect(inCpeRange("3.2", { version: "-" })).toBe("unknown");
  });
  it("answers unknown when the version or any bound does not parse, or the range is contradictory", () => {
    expect(inCpeRange("latest", webd)).toBe("unknown");
    expect(inCpeRange("1.20.1", { end_excluding: "next" })).toBe("unknown");
    expect(inCpeRange("1.0", { start_including: "1.0", start_excluding: "0.9" })).toBe("unknown");
    expect(inCpeRange("1.0", { version: "1.0", end_excluding: "2.0" })).toBe("unknown");
    expect(inCpeRange("1.0", {})).toBe("unknown");
    expect(inCpeRange("1".repeat(129), { version: "*" })).toBe("unknown");
  });
});

describe("parseCpeProduct", () => {
  it("reads vendor and product from a CPE 2.3 name, as tokens only", () => {
    expect(parseCpeProduct("cpe:2.3:a:vendorx:webd:1.20.1:*:*:*:*:*:*:*")).toEqual({
      part: "a",
      vendor: "vendorx",
      product: "webd",
      version: "1.20.1",
    });
    expect(parseCpeProduct("cpe:2.3:a:langco:langd:*:*:*:*:*:*:*:*")).toEqual({
      part: "a",
      vendor: "langco",
      product: "langd",
      version: "*",
    });
  });
  it("refuses anything else", () => {
    for (const bad of [
      "",
      "cpe:2.2:a:vendorx:webd",
      "cpe:2.3:x:vendorx:webd:1:*:*:*:*:*:*:*",
      "cpe:2.3:a:vendorx:ng inx:1:*:*:*:*:*:*:*",
      "cpe:2.3:a:vendorx:webd:1",
    ]) {
      expect(parseCpeProduct(bad), bad).toBeNull();
    }
  });
});

function fail(): never {
  throw new Error("did not parse");
}
