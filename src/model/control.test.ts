import { describe, expect, it } from "vitest";
import { ACCOUNT, CLUSTER, control } from "./__fixtures__/samples.js";
import { CONTROL_IDS, ControlResult } from "./control.js";

describe("ControlResult", () => {
  it("parses account, region and cluster scopes", () => {
    expect(ControlResult.parse(control())).toEqual(control());
    expect(ControlResult.safeParse({ ...control(), scope: { account: ACCOUNT, region: "us-west-2" } }).success).toBe(
      true,
    );
    expect(ControlResult.safeParse({ ...control(), scope: { account: ACCOUNT, cluster: CLUSTER } }).success).toBe(true);
  });

  it("has the eleven declared controls", () => {
    expect(CONTROL_IDS).toHaveLength(11);
    expect(CONTROL_IDS).toContain("C1h");
  });

  it("rejects a scope naming both region and cluster, and unknown controls", () => {
    const both = { ...control(), scope: { account: ACCOUNT, region: "us-west-2", cluster: CLUSTER } };
    expect(ControlResult.safeParse(both).success).toBe(false);
    expect(ControlResult.safeParse({ ...control(), control_id: "C10" }).success).toBe(false);
    expect(ControlResult.safeParse({ ...control(), status: "SKIPPED" }).success).toBe(false);
  });
});
