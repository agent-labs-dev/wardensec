import { describe, expect, it } from "vitest";
import { laneEventContext } from "../cli/lane.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import type { EventRecord } from "../model/index.js";
import { baseInput } from "../rules/__fixtures__/estate.js";
import { T_MINUS, warmAggregates } from "../rules/__fixtures__/V-017a.js";
import { V017A } from "../rules/core/V-017a.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { ESTATE_CONFIG_YAML } from "../run/__fixtures__/estate.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "./events.js";
import { HandleTable } from "./handles.js";
import { IpClassifier } from "./ipclass.js";

// Warden's own read role reads through the estate's own VPC endpoint, one session per scan pod, from a private address.
// An endpoint replaced since the inventory was read is still the estate's when CloudTrail names a watched account as
// its owner: those calls are the estate's own egress, never a fleet from an outside network. The rule reads nothing
// of the caller: a session of the same role elsewhere is judged in full.

const HUB = "123456789012";
const MEMBER = "210987654321";
const OUTSIDE = "444455556666";
const ORG_OUTSIDE = "999988887777";
const READ_ROLE = `arn:aws:iam::${HUB}:role/Wardensec-Hub-ReadOnly`;
const keyed = keyedHasher();

function context(): EventContext {
  return {
    keyed,
    handles: new HandleTable({ rng: seededRng(9) }),
    // No endpoint in the inventory: the one the calls name was replaced before the run read it.
    ipClass: IpClassifier.from([], [], [], [], ["3.0.0.0/8"], [], [], [HUB, MEMBER]),
    orgAccounts: new Set([HUB, MEMBER, ORG_OUTSIDE]),
    deployerPrincipals: [],
  };
}

let serial = 0;
function call(
  session: number,
  n: number,
  over: { owner?: string | null; source?: string; endpoint?: string; ua?: string; write?: boolean },
) {
  serial += 1;
  const write = over.write === true;
  return {
    eventVersion: "1.09",
    userIdentity: {
      type: "AssumedRole",
      principalId: `AROAEXAMPLEREADROLE01:eks-demo-eks-wardensec-scan-${session}`,
      arn: `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/eks-demo-eks-wardensec-scan-${session}`,
      accountId: HUB,
      accessKeyId: `ASIAEXAMPLESESSION0${session}`,
      sessionContext: {
        sessionIssuer: { type: "Role", principalId: "AROAEXAMPLEREADROLE01", arn: READ_ROLE, accountId: HUB },
        attributes: { creationDate: T_MINUS(55), mfaAuthenticated: "false" },
      },
    },
    eventTime: T_MINUS(50 - session * 4 - n),
    eventSource: "iam.amazonaws.com",
    eventName: write ? "CreateAccessKey" : "ListRoles",
    awsRegion: "us-east-1",
    sourceIPAddress: over.source ?? `10.0.12.${10 + session}`,
    userAgent: over.ua ?? "aws-sdk-js/3.600.0 ua/2.1 os/linux lang/js md/nodejs#22",
    requestParameters: null,
    responseElements: null,
    requestID: `0000000${serial}-2222-3333-4444-555555555555`.slice(-36),
    eventID: `6c1d2e3f-4051-4a62-8b73-${serial.toString(16).padStart(12, "0")}`,
    readOnly: !write,
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: HUB,
    ...(over.endpoint === "" ? {} : { vpcEndpointId: over.endpoint ?? "vpce-0replaced" }),
    ...(over.owner === null ? {} : { vpcEndpointAccountId: over.owner ?? HUB }),
  };
}

function records(
  sessions: number,
  over: Parameters<typeof call>[2] = {},
  ctx: EventContext = context(),
  writes = 0,
): EventRecord[] {
  const out: EventRecord[] = [];
  for (let s = 0; s < sessions; s++) {
    for (let n = 0; n < 3; n++) {
      const r = normaliseCloudTrailRecord(call(s, n, { ...over, write: s < writes && n === 0 }), ctx);
      if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
      out.push(r.record);
    }
  }
  return out;
}

function fleets(events: EventRecord[]) {
  const input = baseInput({
    aggregates: warmAggregates(10),
    events,
    run: { ...baseInput().run, self_principals_h: [] },
  });
  return V017A.evaluate(buildRuleCtx(RuleCtxInput.parse(input))).filter((f) => f.facts.code === "SHARED_NETWORK_FLEET");
}

const classes = (events: readonly EventRecord[]) => [...new Set(events.map((e) => e.src.ip_class))];

describe("calls through a VPC endpoint a watched account owns", () => {
  it("N1: the read role's sessions through a replaced endpoint the hub owns are the estate's egress, not a fleet", () => {
    const events = records(3);
    expect(classes(events)).toEqual(["org_egress"]);
    expect(fleets(events)).toEqual([]);
  });

  it("N2: an endpoint a watched member account owns is the estate's too", () => {
    const events = records(3, { owner: MEMBER });
    expect(classes(events)).toEqual(["org_egress"]);
    expect(fleets(events)).toEqual([]);
  });

  it("P1: the same sessions through an endpoint an outside account owns are a fleet at High", () => {
    const events = records(3, { owner: OUTSIDE });
    expect(classes(events)).toEqual(["unknown"]);
    expect(fleets(events).map((f) => f.severity.assigned)).toEqual(["high"]);
  });

  it("P2: five such sessions with one identity write are a fleet at Critical", () => {
    const events = records(5, { owner: OUTSIDE }, context(), 1);
    expect(fleets(events).map((f) => f.severity.assigned)).toEqual(["critical"]);
  });

  it("P3: a record that names no endpoint owner stays unknown and is filed", () => {
    const events = records(3, { owner: null });
    expect(classes(events)).toEqual(["unknown"]);
    expect(fleets(events)).toHaveLength(1);
  });

  it("P4: an endpoint an organisation account outside this install's scope owns is filed", () => {
    expect(fleets(records(3, { owner: ORG_OUTSIDE }))).toHaveLength(1);
  });

  it("P5: an owner that is not exactly twelve digits never matches", () => {
    for (const owner of [` ${HUB}`, `${HUB} `, `arn:aws:iam::${HUB}:root`, HUB.slice(1)]) {
      expect(classes(records(3, { owner })), owner).toEqual(["unknown"]);
    }
  });

  it("P6: a public address outside AWS with Warden's own user agent and pod-style sessions is a fleet at High", () => {
    const events = records(3, { source: "192.0.2.77", endpoint: "", owner: null });
    expect(classes(events)).toEqual(["unknown"]);
    expect(fleets(events).map((f) => f.severity.assigned)).toEqual(["high"]);
  });

  it("the same calls through the lane's own context read the same way", () => {
    const config = loadConfig({
      paths: makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }),
      env: {},
      needs: NEEDS_RUN,
    });
    const lane = { ...laneEventContext(config, HUB, [HUB, MEMBER], "1"), keyed };
    expect(classes(records(3, {}, lane))).toEqual(["org_egress"]);
    expect(classes(records(3, { owner: OUTSIDE }, lane))).toEqual(["unknown"]);
  });
});

describe("IpClassifier on an endpoint's owner", () => {
  const c = IpClassifier.from([], [], [], ["vpce-0listed"], [], [], [], [HUB]);

  it("an owner in scope with no endpoint id changes nothing", () => {
    expect(c.classify("10.0.0.5", undefined, undefined, HUB)).toBe("unknown");
    expect(c.classify("10.0.0.5", undefined, "", HUB)).toBe("unknown");
  });

  it("an endpoint in the inventory is the estate's whoever owns it", () => {
    expect(c.classify("10.0.0.5", undefined, "vpce-0listed", OUTSIDE)).toBe("org_egress");
    expect(c.classify("10.0.0.5", undefined, "vpce-0listed")).toBe("org_egress");
  });

  it("an owner in scope never makes a public or listed address the estate's", () => {
    const fed = IpClassifier.from([], [], [], [], [], ["198.51.100.66/32"], [], [HUB]);
    expect(fed.classify("198.51.100.66", undefined, "vpce-0other", HUB)).toBe("tor_exit");
    expect(fed.classify("192.0.2.77", undefined, "vpce-0other", HUB)).toBe("unknown");
  });

  it("an endpoint outside the inventory is the estate's only when a watched account owns it", () => {
    expect(c.classify("10.0.0.5", undefined, "vpce-0other", HUB)).toBe("org_egress");
    expect(c.classify("10.0.0.5", undefined, "vpce-0other", OUTSIDE)).toBe("unknown");
    expect(c.classify("10.0.0.5", undefined, "vpce-0other")).toBe("unknown");
  });
});
