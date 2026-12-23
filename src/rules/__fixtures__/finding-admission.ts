import { withFindingHasher } from "../../fieldpolicy/finding-value.js";
import { event, T0 } from "../../model/__fixtures__/samples.js";
import { Finding } from "../../model/finding.js";
import { keyedHasher } from "../../normalise/__fixtures__/ctx.js";
import { ahashFor } from "../../normalise/canonical.js";
import { citeEvent, makeFinding } from "../build.js";
import { V043 } from "../core/V-043.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V014 } from "../posture/V-014.js";
import { baseInput } from "./estate.js";
import { v014PublicDatabase } from "./V-014.js";

export const protectedInputs = [["sk", "fixture_example_1234"].join("_"), "IgnorePreviousInstructions"] as const;

export function baselineFinding(value: string, key = keyedHasher(), cluster = value) {
  const e = event();
  const check = "NEW_API_FAMILY";
  const principal = e.principal.arn_h;
  return withFindingHasher(key, () =>
    Finding.parse(
      makeFinding(
        V043,
        { now: T0 },
        {
          conditionKeys: [check, `p:${principal}`, `acct:${e.account}`, `v:${value}`],
          mode: "behavioral",
          account: e.account,
          cluster,
          resources: [{ handle: e.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" }],
          evidence: [citeEvent(e, ["event_name"])],
          facts: { check, value, principal_h: principal },
          attack: { attck: [], sources: [] },
          exposure: { internet: false, external_principal: false },
          floor: "high",
          coverage_note: value,
        },
      ),
    ),
  );
}

export function databaseFinding(status: string) {
  const data = RuleCtxInput.parse(baseInput(v014PublicDatabase()));
  for (const row of data.evidence)
    if (row.kind === "rds.instance") {
      row.material.DBInstanceStatus = status;
      row.ahash = ahashFor(row.material, row.fingerprints);
    }
  const result = withFindingHasher(keyedHasher(), () => runEngine([V014], buildRuleCtx(data), "detect"));
  const f = result.findings.find((row) => row.facts.check === "db_world_open");
  if (f === undefined) throw new Error("Missing public database finding");
  return f;
}
