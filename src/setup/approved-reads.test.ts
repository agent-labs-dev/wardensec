import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { APPROVED_PLAN_READS, approvedReadMax, makeApprovedReadGuard } from "./approved-reads.js";
import type { SetupAws } from "./aws.js";
import { observeSourceReads } from "./preflight.js";

// Every literal AWS operation the resolvers can call must stand on the approved list, or the next
// live read added inside resolveEstate/resolveAddress would trip nothing. The walk reads the source,
// not a hand list: a new call in any of these files fails here until it is listed with reason and max.
const RESOLVER_FILES = [
  "resolve.ts",
  "global-watcher-zones.ts",
  "account-regions.ts",
  "resolve-defend.ts",
  "shared-endpoints.ts",
  "s3-path.ts",
];

function sourceOps(file: string): Set<string> {
  const text = readFileSync(new URL(`./${file}`, import.meta.url), "utf8");
  const ops = new Set<string>();
  for (const m of text.matchAll(/(?:aws|deps\.aws|given\.aws)\.call\(\s*"([a-z0-9-]+)",\s*"([A-Za-z]+)"/g)) {
    ops.add(`${m[1]}:${m[2]}`);
  }
  for (const m of text.matchAll(/callAllListed\(\s*(?:aws|deps\.aws),\s*"([a-z0-9-]+)",\s*"([A-Za-z]+)"/g)) {
    ops.add(`${m[1]}:${m[2]}`);
  }
  return ops;
}

describe("the approved post-approval read list is complete over the resolvers", () => {
  it("names every literal AWS operation in the resolver files, per operation, with reason and maximum", () => {
    const listed = new Set(APPROVED_PLAN_READS.map((e) => e.op));
    for (const file of RESOLVER_FILES) {
      for (const op of sourceOps(file)) {
        expect(listed.has(op), `${file}: ${op} is not on APPROVED_PLAN_READS`).toBe(true);
      }
    }
    // No whole-resolver entries remain: a listed read is one operation at one site.
    expect(APPROVED_PLAN_READS.every((e) => !e.op.startsWith("resolve:"))).toBe(true);
    for (const entry of APPROVED_PLAN_READS) {
      expect(entry.max, `${entry.op} at ${entry.site}`).toBeGreaterThan(0);
      expect(approvedReadMax(entry.op, entry.site)).toBe(entry.max);
    }
  });

  it("asserts at the read door: unlisted and over-maximum reads fail by operation and site", async () => {
    const calls: string[] = [];
    const fake = {
      call: (service: string, action: string) => {
        calls.push(`${service}:${action}`);
        return Promise.resolve({});
      },
    };
    const guard = makeApprovedReadGuard();
    const door = observeSourceReads(fake as unknown as SetupAws, guard.hook).readOnly(fake as unknown as ReadOnlyAws);
    await door.call("eks", "DescribeCluster", {}, z.unknown());
    expect(calls).toEqual(["eks:DescribeCluster"]);
    await expect(door.call("eks", "ListClusters", {}, z.unknown())).rejects.toThrow(
      /eks:ListClusters at resolveHosting is not on the approved-read list/,
    );
    await door.call("eks", "DescribeCluster", {}, z.unknown());
    await expect(door.call("eks", "DescribeCluster", {}, z.unknown())).rejects.toThrow(
      /eks:DescribeCluster at resolveHosting exceeds its approved maximum 2/,
    );
    expect(makeApprovedReadGuard().phase.site).toBe("resolveHosting");
  });
});
