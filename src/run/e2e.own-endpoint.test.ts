import { describe, expect, it } from "vitest";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";

// A full scan reads the install's own read role working through the estate's VPC endpoint, one session per scan pod,
// from a private address. The endpoint was replaced before the run read its list of endpoints; CloudTrail still names
// the hub as its owner, so the calls are the estate's own egress and no fleet. The same calls through an endpoint an
// outside account owns are a fleet.

const MIN = 60_000;
const TIMEOUT = 240_000;
const OUTSIDE = "444455556666";
const ROLE = "Wardensec-Hub-ReadOnly";

let serial = 0;
function call(session: number, at: number, owner: string): TrailEvent {
  serial += 1;
  const name = `eks-demo-eks-wardensec-scan-${session}`;
  return {
    eventVersion: "1.09",
    eventID: `7d2e3f40-5162-4a73-8c84-${serial.toString(16).padStart(12, "0")}`,
    eventTime: new Date(at).toISOString(),
    eventName: "ListRoles",
    eventSource: "iam.amazonaws.com",
    awsRegion: HOME_REGION,
    readOnly: true,
    sourceIPAddress: `10.0.12.${10 + session}`,
    userAgent: "aws-sdk-js/3.600.0 ua/2.1 os/linux lang/js md/nodejs#22",
    recipientAccountId: HUB,
    vpcEndpointId: "vpce-0replaced",
    vpcEndpointAccountId: owner,
    userIdentity: {
      type: "AssumedRole",
      principalId: `AROAEXAMPLEREADROLE01:${name}`,
      arn: `arn:aws:sts::${HUB}:assumed-role/${ROLE}/${name}`,
      accountId: HUB,
      accessKeyId: `ASIAEXAMPLESESSION0${session}`,
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: "AROAEXAMPLEREADROLE01",
          arn: `arn:aws:iam::${HUB}:role/${ROLE}`,
          accountId: HUB,
          userName: ROLE,
        },
        attributes: { creationDate: new Date(at - MIN).toISOString(), mfaAuthenticated: "false" },
      },
    },
    requestParameters: null,
    responseElements: null,
  } as TrailEvent;
}

async function scan(owner: string) {
  const estate = makeOfflineEstate();
  const end = estate.clock.now() - 20 * MIN;
  const history: TrailEvent[] = [];
  for (let s = 0; s < 3; s++) for (let n = 0; n < 3; n++) history.push(call(s, end - (s * 3 + n) * MIN, owner));
  estate.scenario.history = history;
  const r = await liveRun(estate, 1);
  const ours = r.artifacts.events.filter((e) => e.event_name === "ListRoles" && e.principal.type === "AssumedRole");
  const fleets = r.artifacts.findings.filter((f) => f.rule_id === "V-017a" && f.facts.code === "SHARED_NETWORK_FLEET");
  return { classes: [...new Set(ours.map((e) => e.src.ip_class))], count: ours.length, fleets };
}

describe("the full scan's read of the install's own calls through a replaced VPC endpoint", () => {
  it(
    "classes them the estate's own egress when CloudTrail names the hub as the endpoint's owner, and files no fleet",
    async () => {
      const r = await scan(HUB);
      expect(r.count).toBe(9);
      expect(r.classes).toEqual(["org_egress"]);
      expect(r.fleets).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "files the fleet when an outside account owns the endpoint",
    async () => {
      const r = await scan(OUTSIDE);
      expect(r.classes).toEqual(["unknown"]);
      expect(r.fleets).toHaveLength(1);
    },
    TIMEOUT,
  );
});
