import { describe, expect, it } from "vitest";
import { semver } from "../vulns/versions/semver.js";
import { compareReleaseVersions } from "./release-version.js";

const ASCENDING = [
  "v0.1.0-alpha.1",
  "v0.1.0-alpha.4",
  "v0.1.0-alpha.10",
  "v0.1.0-beta.1",
  "v0.1.0",
  "v0.1.1-0",
  "v0.1.1-alpha",
  "v0.1.1-alpha.1",
  "v0.1.1-alpha.1.1",
  "v0.1.1-alpha.beta",
  "v0.1.1-alpha-1",
  "v0.1.1",
  "v0.2.0",
  "v0.10.0",
  "v1.0.0",
  `v${"9".repeat(40)}.0.0`,
  `v1${"0".repeat(40)}.0.0`,
];

const NOT_VERSIONS = [
  "",
  "v",
  "next",
  "1",
  "1.0",
  "1.0.0.0",
  "V1.0.0",
  "vv1.0.0",
  "01.0.0",
  "1.00.0",
  "1.0.0-",
  "1.0.0-01",
  "1.0.0-a..b",
  "1.0.0-a_b",
  "1.0.0+",
  "1.0.0+a+b",
  "1.0.0-a+",
  " 1.0.0",
  "1.0.0\n",
  "1.0.0+a\n",
  `1.0.0-${"a".repeat(123)}`,
  `1.0.0-${Array(30).fill("1").join(".")}`,
];

/** The least and the most a version may be, build metadata and the forms a parser most easily gets wrong. */
const ODD = [
  "0.0.0",
  "1.0.0+01",
  "1.0.0+b.2",
  "1.0.0-a+b-1",
  "1.0.0--",
  "1.0.0-01a",
  "1.0.0-A",
  `1.0.0-${"a".repeat(122)}`,
  `1.0.0-${Array(29).fill("1").join(".")}`,
];

describe("the order of release versions", () => {
  it("puts prereleases before their release and compares numbers by value, with or without the v", () => {
    for (const [i, a] of ASCENDING.entries())
      for (const [j, b] of ASCENDING.entries()) {
        expect(compareReleaseVersions(a, b), `${a} to ${b}`).toBe(Math.sign(i - j));
        expect(compareReleaseVersions(a.slice(1), b), `${a.slice(1)} to ${b}`).toBe(Math.sign(i - j));
      }
  });

  it("does not order what is not a version", () => {
    for (const s of NOT_VERSIONS) {
      expect(compareReleaseVersions(s, "1.0.0"), JSON.stringify(s)).toBeNull();
      expect(compareReleaseVersions("1.0.0", s), JSON.stringify(s)).toBeNull();
    }
  });

  // The gate zip carries no vulnerability code, so it holds its own reader. The two must never disagree.
  it("agrees with the package version order on every pair", () => {
    const pieces = ["", "0", "1", "01", "10", "a", "B", "-", ".", "+", "a.1", "\n"];
    const built = pieces.flatMap((x) =>
      pieces.flatMap((y) => ["1.0.0-", "1.0.0+", "1.0.", "v1."].map((head) => `${head}${x}${y}`)),
    );
    const all = [...new Set([...ASCENDING, ...NOT_VERSIONS, ...ODD, ...built])];
    const differ: string[] = [];
    for (const a of all)
      for (const b of all) {
        const order = semver.compare(a, b);
        if (compareReleaseVersions(a, b) !== (order === "unknown" ? null : order)) differ.push(JSON.stringify([a, b]));
      }
    expect(differ).toEqual([]);
  });
});
