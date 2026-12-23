import { describe, expect, it } from "vitest";
import { ReceiptBuilder } from "../collectors/receipt.js";
import { vulnInput } from "../rules/__fixtures__/vulns.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { CODES as LIFE, V048 } from "../rules/vulns/V-048.js";
import { CODES as UPDATES, V049 } from "../rules/vulns/V-049.js";
import { platformCells } from "./vulns-view.js";

// Proof or silence: the run's vulnerability view carries OK vuln.eks and vuln.data cells from the EKS and RDS
// receipts, but no producer builds V-048's lifecycle facts or V-049's pending updates yet. Those checks must stay
// unobserved over the cells the production view builder makes, never observed and clean.

const ACCOUNT = "123456789012";
const ok = (collector: string, region = "us-east-1") =>
  new ReceiptBuilder(collector as never, { account: ACCOUNT as never, region: region as never }).finish();

describe("the platform cells vouch for what was read, not for facts nobody built", () => {
  const cells = platformCells([ok("eks"), ok("rds")]);

  it("holds every V-048 and V-049 check unobserved when the run built no lifecycle and no updates", () => {
    expect(cells.map((c) => [c.cell, c.status])).toEqual([
      ["vuln.data", "OK"],
      ["vuln.eks", "OK"],
    ]);
    for (const [rule, codes] of [
      [V048, Object.values(LIFE)],
      [V049, Object.values(UPDATES)],
    ] as const) {
      const out = runEngine([rule], buildRuleCtx(RuleCtxInput.parse(vulnInput([], { cells }))), "detect");
      expect(out.findings).toEqual([]);
      const absent = new Set(out.unobserved.filter((u) => u.status === "ABSENT").map((u) => u.check));
      expect([...absent].sort()).toEqual([...codes].sort());
    }
  });

  it("never lets the RDS-built data cell vouch for the ElastiCache and OpenSearch checks", () => {
    const out = runEngine([V049], buildRuleCtx(RuleCtxInput.parse(vulnInput([], { cells, updates: [] }))), "detect");
    const absent = new Set(out.unobserved.filter((u) => u.status === "ABSENT").map((u) => u.check));
    expect(absent.has(UPDATES.cache)).toBe(true);
    expect(absent.has(UPDATES.search)).toBe(true);
    expect(absent.has(UPDATES.db)).toBe(false);
  });
});

describe("the dataservices receipt makes cells of its own", () => {
  const ds = (errors: { api: string; code: string }[], status: "OK" | "PARTIAL" | "FAILED" = "PARTIAL") => {
    const b = new ReceiptBuilder("dataservices" as never, { account: ACCOUNT as never, region: "us-east-1" as never });
    for (const e of errors) b.error(e.api as never, e.code as never);
    if (status !== "OK" && errors.length > 0) b.undrained();
    return b.finish();
  };
  const statusOf = (cells: ReturnType<typeof platformCells>, cell: string) =>
    cells.find((c) => c.cell === cell)?.status;

  it("a refused cache read is the cache cell's denial alone; the search and data parts read in full", () => {
    const cells = platformCells([ds([{ api: "elasticache:DescribeCacheClusters", code: "AccessDeniedException" }])]);
    expect(statusOf(cells, "vuln.cache")).toBe("DENIED");
    expect(statusOf(cells, "vuln.search")).toBe("OK");
    expect(statusOf(cells, "vuln.data")).toBe("OK");
  });

  // A receipt that left pages unread vouches for no part it names no error of.
  it("a denial elsewhere with pages skipped leaves the other parts not OK", () => {
    const b = new ReceiptBuilder("dataservices" as never, { account: ACCOUNT as never, region: "us-east-1" as never });
    b.error("elasticache:DescribeReplicationGroups" as never, "AccessDeniedException" as never);
    b.undrained();
    b.partial("AccessDenied" as never);
    b.partial("BudgetExhausted" as never);
    b.pagesSkipped(3);
    const cells = platformCells([b.finish()]);
    expect(statusOf(cells, "vuln.cache")).toBe("DENIED");
    expect(statusOf(cells, "vuln.search")).not.toBe("OK");
    expect(statusOf(cells, "vuln.data")).not.toBe("OK");
  });

  it("an OK receipt vouches for every part, and the RDS receipt's data cell takes the worse of the two", () => {
    const cells = platformCells([ok("dataservices"), ok("rds")]);
    for (const c of ["vuln.cache", "vuln.search", "vuln.data"]) expect(statusOf(cells, c)).toBe("OK");
    const mixed = platformCells([ds([{ api: "kafka:ListClustersV2", code: "InternalFailure" }]), ok("rds")]);
    expect(statusOf(mixed, "vuln.data")).not.toBe("OK");
    expect(statusOf(mixed, "vuln.cache")).toBe("OK");
  });
});
