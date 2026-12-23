import { describe, expect, it } from "vitest";
import { dataLifeFact, eksLifeFacts, mergeLifecycle, rdsLifeFact } from "./lifecycle.js";

// (7): lifecycle dates come from the feed's lifecycle shard, AWS's own API dates winning where both give one.

describe("mergeLifecycle", () => {
  it("takes the feed's dates when AWS gave none, and says so", () => {
    expect(mergeLifecycle(undefined, { eol: "2026-03-23", extended: "2027-03-23" })).toEqual({
      support_ends: "2026-03-23",
      extended_ends: "2027-03-23",
      source: "feed",
    });
  });

  it("takes AWS's dates over the feed's, date by date", () => {
    expect(mergeLifecycle({ support_ends: "2026-04-01" }, { eol: "2026-03-23", extended: "2027-03-23" })).toEqual({
      support_ends: "2026-04-01",
      extended_ends: "2027-03-23",
      source: "aws",
    });
    expect(mergeLifecycle({ support_ends: "2026-04-01", extended_ends: "2027-04-01" }, { eol: "2026-03-23" })).toEqual({
      support_ends: "2026-04-01",
      extended_ends: "2027-04-01",
      source: "aws",
    });
  });

  it("an AWS extended date alone does not make the standard date AWS's", () => {
    expect(mergeLifecycle({ extended_ends: "2027-04-01" }, { eol: "2026-03-23" })).toEqual({
      support_ends: "2026-03-23",
      extended_ends: "2027-04-01",
      source: "feed",
    });
  });

  it("is nothing when neither side says anything", () => {
    expect(mergeLifecycle(undefined, undefined)).toBeUndefined();
    expect(mergeLifecycle({}, undefined)).toBeUndefined();
  });
});

describe("the run's lifecycle producers", () => {
  const eid = "e/AAAAAAAAAAAA" as never;
  const eks = {
    eid,
    status: "EXTENDED_SUPPORT" as const,
    end_of_standard_support: "2026-07-29T00:00:00.000Z",
    end_of_extended_support: "2027-07-29T00:00:00.000Z",
    insight_errors: 1,
    complete: true,
    exposure: "unknown" as const,
  };

  it("an EKS cluster's support becomes EKS_SUPPORT on its day dates, and a readiness error EKS_UPGRADE_BLOCKED", () => {
    expect(eksLifeFacts(eks)).toEqual([
      {
        eid,
        check: "EKS_SUPPORT",
        product: "eks",
        source: "aws",
        support_ends: "2026-07-29",
        extended_ends: "2027-07-29",
        in_extended: true,
        exposure: "unknown",
      },
      { eid, check: "EKS_UPGRADE_BLOCKED", product: "eks", source: "aws", exposure: "unknown" },
    ]);
  });

  it("builds no fact from a read that did not finish, or from support AWS did not report", () => {
    expect(eksLifeFacts({ ...eks, complete: false })).toEqual([]);
    expect(eksLifeFacts({ ...eks, status: null, insight_errors: 0 })).toEqual([]);
    const rds = {
      eid,
      name: "rds/postgres",
      status: null,
      support_phase: null,
      standard_support_end: null,
      extended_support_end: null,
      exposure: "unknown" as const,
    };
    expect(rdsLifeFact(rds)).toBeNull();
    expect(dataLifeFact({ eid, service: "elasticache", lifecycle: null, exposure: "unknown" })).toBeNull();
  });

  it("names the engine's product and carries AWS's deprecation and extended phase", () => {
    expect(
      rdsLifeFact({
        eid,
        name: "rds/aurora-postgresql",
        status: "deprecated",
        support_phase: "extended",
        standard_support_end: "2026-03-31T00:00:00.000Z",
        extended_support_end: null,
        exposure: "unknown",
      }),
    ).toMatchObject({ product: "aurora", deprecated: true, in_extended: true, support_ends: "2026-03-31" });
    expect(dataLifeFact({ eid, service: "msk", lifecycle: "deprecated", exposure: "unknown" })).toMatchObject({
      check: "ENGINE_SUPPORT",
      product: "msk",
      deprecated: true,
    });
  });
});
