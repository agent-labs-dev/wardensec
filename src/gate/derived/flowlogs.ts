import type { Deriver, EffectiveParam } from "../effective.js";

// The flow-log sensor: on or off on the hub from `sensors.flowlogs`. Off withdraws the hub's grants to the
// flow-log bucket, Athena and Glue (HasFlowLogBucket); the wardensec-flowlogs stack stays, because the bell never
// deletes and on again is the same parameter. A lapsed "on" that was time-boxed reads as the release's default, off,
// like any other change.
//
// The scanner selects configured sources in the signed regions and splits max_gb_per_run across them.
// The workgroup's separate per-query cutoff stays on the flow-log stack in the bucket's region.

// Until genesis or a later record sets the sensor, preserve an existing bucket's installation grants.
// When the gate cannot read the live hub it cannot infer an empty bucket.
export const FLOWLOGS: Deriver = {
  rows: ["sensors.flowlogs"],
  derive(rows, ctx) {
    if (!ctx.signed_keys.has("sensors.flowlogs")) {
      if (ctx.hub_live === null || (ctx.hub_live.FlowLogBucket ?? "") !== "") return [];
    }
    const v = rows.get("sensors.flowlogs")?.value as { on?: unknown } | undefined;
    const out: EffectiveParam[] = [
      { stack: "hub", name: "FlowLogsSensor", value: v?.on === true ? "on" : "off", rows: ["sensors.flowlogs"] },
    ];
    return out;
  },
};
