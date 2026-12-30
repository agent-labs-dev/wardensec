import { describe, expect, it } from "vitest";
import { laneEstateOf, laneEventContext } from "../cli/lane.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { event, context as laneContext } from "../lane/rules/__fixtures__/lane.js";
import { evaluate } from "../lane/rules/index.js";
import { LaneWindow } from "../lane/window.js";
import type { AccountId, EventRecord } from "../model/index.js";
import { baseInput, regionalInput } from "../rules/__fixtures__/estate.js";
import { T_MINUS, warmAggregates } from "../rules/__fixtures__/V-017a.js";
import { V017A } from "../rules/core/V-017a.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { ESTATE_CONFIG_YAML } from "../run/__fixtures__/estate.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "./events.js";
import { HandleTable } from "./handles.js";
import { IpClassifier, networkBehind } from "./ipclass.js";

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

describe("the network of a call through a VPC endpoint", () => {
  const ENDPOINT = "vpce-0123456789abcdef0";
  const COPIED = "203.0.113.7";
  const network = (over: Parameters<typeof call>[2]) => records(1, { source: COPIED, ...over })[0]?.src.net_h;

  it("is the endpoint's own unless a watched account owns it", () => {
    const behind = keyed(networkBehind(ENDPOINT, "203.0.113.0/24"));
    expect(network({ endpoint: ENDPOINT, owner: OUTSIDE })).toBe(behind);
    expect(network({ endpoint: ENDPOINT, owner: null })).toBe(behind);
    expect(network({ endpoint: ENDPOINT, owner: MEMBER })).toBe(keyed("203.0.113.0/24"));
    expect(network({ endpoint: "", owner: null })).toBe(keyed("203.0.113.0/24"));
    expect(network({ endpoint: ENDPOINT, owner: OUTSIDE, source: "cloudformation.amazonaws.com" })).toBeUndefined();
  });

  it("keeps the subnets behind one endpoint apart, so a busy shared endpoint is no fleet", () => {
    const events = [0, 1, 2].flatMap((s) =>
      records(s + 1, { endpoint: ENDPOINT, owner: OUTSIDE, source: `10.0.${s}.5` }).slice(-3),
    );
    expect(new Set(events.map((e) => e.principal.arn_h)).size).toBe(3);
    expect(fleets(events)).toEqual([]);
  });

  it("is read alike by the lane and the scan for every watched account, in the organisation or not", () => {
    const config = loadConfig({
      paths: makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }),
      env: {},
      needs: NEEDS_RUN,
    });
    const id = (a: string) => a as AccountId;
    const listed = { ...config, config: { ...config.config, accounts: [{ id: id(HUB) }, { id: id(MEMBER) }] } };
    const org = {
      configured: "none" as const,
      mode: "none" as const,
      org_id: null,
      management_account: null,
      accounts: null,
      api_calls: 0,
      errors: [],
      issues: [],
    };
    const { ectx } = laneEstateOf(listed, org, id(HUB), "1");
    const over = { endpoint: ENDPOINT, owner: MEMBER, source: COPIED };
    expect(records(1, over, { ...ectx, keyed })[0]?.src.net_h).toBe(network(over));
  });

  it("is the one the live first-network rule asks its history for", () => {
    for (const owner of [OUTSIDE, MEMBER, null]) {
      const asked: string[] = [];
      const ctx = laneContext({
        networkBaseline: (_p, net) => {
          asked.push(net);
          return "seen";
        },
      });
      const extra = {
        sourceIPAddress: COPIED,
        vpcEndpointId: ENDPOINT,
        ...(owner === null ? {} : { vpcEndpointAccountId: owner }),
      };
      evaluate(event({ name: "CreateTags", source: "ec2.amazonaws.com", extra }), new LaneWindow(), {
        ...ctx,
        estateAccounts: new Set([HUB, MEMBER]),
      });
      expect(
        asked.map((net) => keyed(net)),
        String(owner),
      ).toEqual([network({ endpoint: ENDPOINT, owner })]);
    }
  });

  it("is new for a known user when the office range is copied behind an outside account's endpoint", () => {
    const user = `arn:aws:iam::${HUB}:user/ana`;
    const aggregates = warmAggregates(10);
    for (const day of Object.values(aggregates.daily)) {
      day.principal_event[`${keyed(user)}|ListRoles`] = 4;
      day.principal_net[`${keyed(user)}|${keyed("203.0.113.0/24")}`] = 3;
    }
    const found = (over: Parameters<typeof call>[2]) => {
      const r = normaliseCloudTrailRecord(
        {
          ...call(0, 0, { source: COPIED, ...over }),
          userIdentity: {
            type: "IAMUser",
            principalId: "AIDAEXAMPLEUSER000001",
            arn: user,
            accountId: HUB,
            accessKeyId: "AKIAEXAMPLEUSER00001",
          },
        },
        context(),
      );
      if (!r.ok) throw new Error(r.detail);
      const input = regionalInput({
        aggregates,
        events: [r.record],
        run: { ...baseInput().run, self_principals_h: [] },
      });
      return V017A.evaluate(buildRuleCtx(RuleCtxInput.parse(input))).map((f) => f.facts.code);
    };
    expect(found({ endpoint: ENDPOINT, owner: OUTSIDE })).toEqual(["PRINCIPAL_NEW_NETWORK"]);
    expect(found({ endpoint: ENDPOINT, owner: MEMBER })).toEqual([]);
    expect(found({ endpoint: "", owner: null })).toEqual([]);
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

  it("a public address through a watched account's endpoint is the estate's, unless a threat list names it", () => {
    const fed = IpClassifier.from([], [], [], [], [], ["198.51.100.66/32"], [], [HUB]);
    expect(fed.classify("198.51.100.66", undefined, "vpce-0other", HUB)).toBe("tor_exit");
    // A dual-stack VPC gives its hosts public IPv6 addresses.
    for (const address of ["2600:1f18:1234:5600::10", "192.0.2.77"]) {
      expect(fed.classify(address, undefined, "vpce-0other", HUB), address).toBe("org_egress");
      expect(fed.classify(address, undefined, "vpce-0other", OUTSIDE), address).toBe("unknown");
      expect(fed.classify(address, undefined, "vpce-0other"), address).toBe("unknown");
      expect(fed.classify(address, undefined, undefined, HUB), address).toBe("unknown");
    }
  });

  it("an endpoint outside the inventory is the estate's only when a watched account owns it", () => {
    expect(c.classify("10.0.0.5", undefined, "vpce-0other", HUB)).toBe("org_egress");
    expect(c.classify("10.0.0.5", undefined, "vpce-0other", OUTSIDE)).toBe("unknown");
    expect(c.classify("10.0.0.5", undefined, "vpce-0other")).toBe("unknown");
  });
});
