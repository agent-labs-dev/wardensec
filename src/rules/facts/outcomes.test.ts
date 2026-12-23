import { expect, it } from "vitest";
import { type EventRecord, sevRank } from "../../model/index.js";
import { ACCOUNT, baseInput, NOW, REGION, REGION2, receipt } from "../__fixtures__/estate.js";
import { healthyEvidence, tamperEvent } from "../__fixtures__/V-002.js";
import { revocationEstate } from "../__fixtures__/V-004.js";
import { kms, PLAIN_KEY_H, warmSigners } from "../__fixtures__/V-005.js";
import { CWLOGS, keyUsedAfterDeletion } from "../__fixtures__/V-016.js";
import { probeEstate } from "../__fixtures__/V-017a.js";
import { call as pathCall, warmStores } from "../__fixtures__/V-018.js";
import { call, computeHistory } from "../__fixtures__/V-026.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RULES } from "../index.js";

interface Sample {
  id: string;
  code: string;
  setup: () => { input: RuleCtxInput; success: EventRecord };
}
const samples: Sample[] = [
  {
    id: "V-002",
    code: "ev_trail_stop",
    setup: () => ({ input: baseInput({ evidence: healthyEvidence() }), success: tamperEvent("StopLogging") }),
  },
  {
    id: "V-004",
    code: "post_revocation",
    setup: () => {
      const estate = revocationEstate();
      const revoke = estate.events?.[1],
        success = estate.events?.[2];
      if (!revoke || !success) throw Error("missing revocation");
      return { input: baseInput({ ...estate, events: [revoke], run: CWLOGS }), success };
    },
  },
  {
    id: "V-005",
    code: "SIGN_PAIR_NEW",
    setup: () => ({
      input: baseInput({ aggregates: warmSigners(10) }),
      success: kms("Sign", PLAIN_KEY_H, { type: "Root" }),
    }),
  },
  {
    id: "V-016",
    code: "POST_REVOCATION_USE",
    setup: () => {
      const [revoke, success] = keyUsedAfterDeletion();
      if (!revoke || !success) throw Error("missing revocation");
      return { input: baseInput({ events: [revoke], run: CWLOGS }), success };
    },
  },
  {
    id: "V-017a",
    code: "LOGIN_PROBE",
    setup: () => {
      const events = probeEstate().events ?? [],
        success = events.find((e) => e.request.ConsoleLogin === "Success");
      if (!success) throw Error("missing successful console sign-in");
      return { input: baseInput({ events: events.filter((e) => e !== success) }), success };
    },
  },
  {
    id: "V-018",
    code: "PARAMETER_PATH_DECRYPT",
    setup: () => ({
      input: baseInput({ scoped_history: { [`${ACCOUNT}|${REGION}`]: warmStores(10) } }),
      success: pathCall("ssm", "GetParametersByPath", { request: { withDecryption: true }, type: "Root" }),
    }),
  },
  {
    id: "V-026",
    code: "FLEET_REQUEST_NEW",
    setup: () => ({
      input: baseInput({ scoped_history: computeHistory(REGION2) }),
      success: call("ec2", "RequestSpotFleet", { type: "Root" }),
    }),
  },
];

it.each(samples)(
  "$id $code keeps the worst observed outcome when another Region refuses the request",
  ({ id, code, setup }) => {
    const rule = RULES.find((r) => r.id === id);
    if (!rule) throw Error(id);
    const { input, success } = setup();
    const refused: EventRecord = {
      ...success,
      region: REGION2,
      tid: "t/ffffffff-ffff-4fff-8fff-ffffffffffff",
      time: NOW,
      error_code: "AccessDenied",
      request:
        success.event_name === "ConsoleLogin"
          ? { ...success.request, ConsoleLogin: "Failure", LoginFailure: "bad_credentials" }
          : success.request,
    };
    const floor = (events: EventRecord[]) => {
      const ctx = buildRuleCtx(
        RuleCtxInput.parse({
          ...input,
          events: [...(input.events ?? []), ...events],
          regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
          receipts: [...(input.receipts ?? []), receipt("cloudtrail-events", { region: REGION2 })],
        }),
      );
      const out = runEngine([rule], ctx, "detect");
      expect(out.errors).toEqual([]);
      expect(out.rejected).toEqual([]);
      return Math.max(
        -1,
        ...out.findings
          .filter((f) => [f.facts.check, f.facts.code].includes(code))
          .map((f) => sevRank(f.severity.floor)),
      );
    };
    const worst = floor([success]);
    expect(worst).toBeGreaterThan(floor([refused]));
    expect(floor([success, refused])).toBe(worst);
    expect(floor([refused, success])).toBe(worst);
  },
);
