import { describe, expect, it } from "vitest";
import type { JsonValue } from "../../model/index.js";
import { canonicalOrder } from "./order.js";

describe("canonicalOrder", () => {
  it("orders a set-valued object list by canonical JSON, whatever order the API answered in", () => {
    const a = { Name: "S3_DATA_EVENTS", Status: "DISABLED" };
    const b = { Name: "EKS_AUDIT_LOGS", Status: "ENABLED" };
    const c = { Status: "ENABLED", Name: "EBS_MALWARE_PROTECTION" };
    expect(canonicalOrder([a, b, c])).toEqual([c, b, a]);
    expect(canonicalOrder([c, a, b])).toEqual([c, b, a]);
  });

  it("leaves the input untouched and keeps duplicates", () => {
    const input: JsonValue[] = [{ Group: "all" }, { UserId: "123456789012" }, { Group: "all" }];
    const out = canonicalOrder(input);
    expect(out).toEqual([{ Group: "all" }, { Group: "all" }, { UserId: "123456789012" }]);
    expect(input[0]).toEqual({ Group: "all" });
    expect(input[1]).toEqual({ UserId: "123456789012" });
  });
});
