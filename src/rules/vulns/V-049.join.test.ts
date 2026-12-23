import { describe, expect, it } from "vitest";
import { cacheSecurityUpdate, dbMaintenancePending, searchSoftwareUpdate } from "../../vulns/aws-updates.js";
import { updateItem } from "../../vulns/view-build.js";
import { platformRecord, vulnInput } from "../__fixtures__/vulns.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { CODES, V049 } from "./V-049.js";

// V-049 through the real typed records of src/vulns/aws-updates.ts (as the collectors hand them over) and the view's
// own mapping of them. The run's clock is 2026-09-08T06:00:00Z.

function run(input: ReturnType<typeof vulnInput>) {
  const out = runEngine([V049], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

describe("V-049 joins", () => {
  it("an ElastiCache update AWS graded critical, a day past its apply-by date, from the collector's record", () => {
    const rec = platformRecord({ identity_class: "aws_engine", name: "elasticache/redis", version: "7.1" });
    const pending = cacheSecurityUpdate({
      service: "elasticache",
      resource: "my-replication-group",
      update_name: "elc-20260801-001",
      type: "security-update",
      severity: "critical",
      recommended_apply_by: new Date("2026-09-07T00:00:00Z"),
      auto_update_after_apply_by: true,
      action_status: "not-applied",
    });
    expect(pending).not.toBeNull();
    const item = updateItem(pending as NonNullable<typeof pending>, rec.eid);
    expect(JSON.stringify(item)).not.toContain("my-replication-group");
    expect(JSON.stringify(item)).not.toContain("elc-20260801-001");
    const out = run(vulnInput([rec], { updates: [item] }));
    expect(out.findings.map((f) => [f.facts.check, f.severity.assigned])).toEqual([[CODES.cache, "high"]]);
  });

  it("an update that is not a security update, or already applied, is no record and so no finding", () => {
    expect(
      cacheSecurityUpdate({
        service: "elasticache",
        resource: "g",
        update_name: "x1",
        type: "engine-update",
        action_status: "not-applied",
      }),
    ).toBeNull();
    expect(
      cacheSecurityUpdate({
        service: "elasticache",
        resource: "g",
        update_name: "x1",
        type: "security-update",
        action_status: "complete",
      }),
    ).toBeNull();
    expect(dbMaintenancePending({ resource: "db", action: "ca-certificate-identifier" })).toBeNull();
    expect(searchSoftwareUpdate({ resource: "d", update_available: false })).toBeNull();
  });

  it("an RDS action with a forced date, and an OpenSearch update with none scheduled, from their records", () => {
    const db = platformRecord({ identity_class: "aws_engine", name: "rds/postgres", version: "16.3" });
    const os = platformRecord({ identity_class: "aws_engine", name: "opensearch/opensearch", version: "2.11" });
    const dbPending = dbMaintenancePending({
      resource: "db-1",
      action: "os-upgrade",
      forced_apply_date: new Date("2026-09-01T00:00:00Z"),
    });
    const osPending = searchSoftwareUpdate({ resource: "dom-1", update_available: true, update_status: "ELIGIBLE" });
    const out = run(
      vulnInput([db, os], {
        updates: [
          updateItem(dbPending as NonNullable<typeof dbPending>, db.eid),
          updateItem(osPending as NonNullable<typeof osPending>, os.eid),
        ],
      }),
    );
    expect(out.findings.map((f) => [f.facts.check, f.severity.assigned]).sort()).toEqual([
      [CODES.db, "medium"],
      [CODES.search, "medium"],
    ]);
  });
});
