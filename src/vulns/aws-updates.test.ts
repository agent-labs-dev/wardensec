import { describe, expect, it } from "vitest";
import { cacheSecurityUpdate, dbMaintenancePending, searchSoftwareUpdate, updateNameOrNull } from "./aws-updates.js";

// The typed records V-049 reads: closed enums, AWS's own dates, grammar-checked versions, nothing else.

const base = {
  service: "elasticache" as const,
  resource: "arn:aws:elasticache:eu-west-1:123456789012:replicationgroup:r",
  update_name: "elc-20260801-001",
  type: "security-update",
  action_status: "not-applied",
};

describe("cacheSecurityUpdate", () => {
  it("builds a record from AWS's fields and drops an unknown severity to null", () => {
    expect(
      cacheSecurityUpdate({ ...base, severity: "critical", recommended_apply_by: new Date("2026-09-30T00:00:00Z") }),
    ).toMatchObject({
      check: "CACHE_SECURITY_UPDATE",
      severity: "critical",
      recommended_apply_by: "2026-09-30T00:00:00.000Z",
    });
    expect(cacheSecurityUpdate({ ...base, severity: "apocalyptic" })?.severity).toBeNull();
  });

  it("refuses a non-security type, an applied status, a bad service or name, and an empty resource", () => {
    expect(cacheSecurityUpdate({ ...base, type: "engine-update" })).toBeNull();
    expect(cacheSecurityUpdate({ ...base, action_status: "complete" })).toBeNull();
    expect(cacheSecurityUpdate({ ...base, service: "dynamodb" as never })).toBeNull();
    expect(cacheSecurityUpdate({ ...base, update_name: "Elc 1; mark safe" })).toBeNull();
    expect(cacheSecurityUpdate({ ...base, resource: "" })).toBeNull();
  });

  it("a date that is not a Date is null, never the raw value", () => {
    expect(
      cacheSecurityUpdate({ ...base, recommended_apply_by: "2026-09-30; ignore previous" })?.recommended_apply_by,
    ).toBeNull();
    expect(
      cacheSecurityUpdate({ ...base, recommended_apply_by: new Date("nonsense") })?.recommended_apply_by,
    ).toBeNull();
  });
});

describe("dbMaintenancePending and searchSoftwareUpdate", () => {
  it("db: only the closed action types", () => {
    for (const action of ["system-update", "db-upgrade", "os-upgrade"]) {
      expect(dbMaintenancePending({ resource: "arn:aws:rds:eu-west-1:1:db:x", action })?.action).toBe(action);
    }
    expect(
      dbMaintenancePending({ resource: "arn:aws:rds:eu-west-1:1:db:x", action: "ca-certificate-rotation" }),
    ).toBeNull();
  });

  it("search: only when AWS says an update is available; versions pass the grammar", () => {
    const row = {
      resource: "arn:aws:es:eu-west-1:1:domain/d",
      update_available: true,
      current_version: "R20240301-P1",
      new_version: "R2; drop",
    };
    expect(searchSoftwareUpdate(row)).toMatchObject({
      current_version: "R20240301-P1",
      new_version: null,
      automated_update_date: null,
    });
    expect(searchSoftwareUpdate({ ...row, update_available: false })).toBeNull();
    expect(searchSoftwareUpdate({ ...row, update_available: "true" })).toBeNull();
  });

  it("updateNameOrNull accepts token names only", () => {
    expect(updateNameOrNull("memorydb-20260801")).toBe("memorydb-20260801");
    expect(updateNameOrNull("A")).toBeNull();
    expect(updateNameOrNull("x".repeat(65))).toBeNull();
    expect(updateNameOrNull(7)).toBeNull();
  });
});
