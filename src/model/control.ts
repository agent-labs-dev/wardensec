import { z } from "zod";
import { AccountId, addIssue, ClusterName, JsonValue, RegionOrGlobal } from "./primitives.js";

// Silent-zero controls, per scope, before any rule.
export const ControlId = z.enum(["C1", "C1h", "C1b", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9"]);
export type ControlId = z.infer<typeof ControlId>;
export const CONTROL_IDS: readonly ControlId[] = ControlId.options;

export const ControlStatus = z.enum(["PASS", "FAIL", "NA"]);
export type ControlStatus = z.infer<typeof ControlStatus>;

export const ControlScope = z
  .strictObject({
    account: AccountId,
    region: RegionOrGlobal.optional(),
    cluster: ClusterName.optional(),
  })
  .check((ctx) => {
    if (ctx.value.region !== undefined && ctx.value.cluster !== undefined) {
      addIssue(ctx, ["cluster"], "a control scope is account × region or account × cluster, not both");
    }
  });
export type ControlScope = z.infer<typeof ControlScope>;

export const ControlResult = z.strictObject({
  control_id: ControlId,
  scope: ControlScope,
  status: ControlStatus,
  observed: JsonValue,
  expected: JsonValue,
});
export type ControlResult = z.infer<typeof ControlResult>;
