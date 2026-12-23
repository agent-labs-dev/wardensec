// V-017a scenarios: sign-in probes, a known principal on a new network, out-of-org refusals and instance credentials
// used off their host — and the fixtures/rules/V-017a/* files tools/gen-rule-fixtures.ts writes from V017A_FIXTURES.
// Nothing here names a real estate; ids are 123456789012-style.
import type { z } from "zod";
import { rollAggregates } from "../../diff/aggregates.js";
import type { BehavioralAggregates, EventRecord, KeyedHash } from "../../model/index.js";
import { emptyDailyAggregate, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import { historyKey } from "../facts/scope.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  regionalInput as baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  OTHER_ACCOUNT,
  receipt,
} from "./estate.js";
import { flowSourceRecord } from "./flow.js";

const h = (s: string): KeyedHash => sha256Hex(s).slice(0, 32);

// An estate whose every sensor read, the flow-log sensor included: the two flow codes are their own checks, and a
// fixture that never read flow logs would leave them skipped.
function sensed(o: Partial<RuleCtxInput>): RuleCtxInput {
  return baseInput({ receipts: [...healthyReceipts(), receipt("flowlogs")], ...o });
}

export const ALICE_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/alice`);
export const BOB_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/bob`);
export const ROOT_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:root`);
export const CI_ROLE_H: KeyedHash = h(`arn:aws:sts::${ACCOUNT}:assumed-role/ci-deploy/run-77`);
export const NODE_ROLE_H: KeyedHash = h(`arn:aws:sts::${ACCOUNT}:assumed-role/eks-node/i-0abc`);
export const STRANGER_H: KeyedHash = h(`arn:aws:iam::${OTHER_ACCOUNT}:user/stranger`);
export const HIDDEN_H: KeyedHash = h("HIDDEN_DUE_TO_SECURITY_REASONS");

export const OFFICE_NET: KeyedHash = h("203.0.113.0/24");
export const HOME_NET: KeyedHash = h("198.51.100.0/24");
export const NEW_NET: KeyedHash = h("192.0.2.0/24");
export const NAT_NET: KeyedHash = h("100.64.0.0/24");
export const KNOCKER_IP: KeyedHash = h("192.0.2.44");
export const KNOCKER_IP_2: KeyedHash = h("192.0.2.45");
export const NEW_IP: KeyedHash = h("192.0.2.9");
export const FLEET_NET: KeyedHash = h("198.51.100.0/24");
export const OFFICE_IP: KeyedHash = h("203.0.113.5");

const minutes = (n: number, from: string = NOW): string => new Date(Date.parse(from) + n * 60_000).toISOString();
export const T_MINUS = (n: number): string => minutes(-n);

const dayBefore = (n: number): string => new Date(Date.parse(NOW) - n * 86_400_000).toISOString().slice(0, 10);

// A baseline of `days` retained days before NOW in which alice works from the office and from home, bob from the
// office, the CI role from the NAT, and nobody has seen NEW_NET.
// `legacyDays` older days stored before principal_net existed: principals and events, no networks. They make the
// principals known and count for nothing toward the network warm floor.
export function warmAggregates(days: number, legacyDays = 0): BehavioralAggregates {
  const daily: BehavioralAggregates["daily"] = {};
  for (let i = days + legacyDays; i > days; i--) {
    const day = emptyDailyAggregate();
    day.principal_event[`${ALICE_H}|ListBuckets`] = 4;
    day.principal_event[`${BOB_H}|ListBuckets`] = 2;
    day.first_seen[ALICE_H] = "2026-08-01T00:00:00.000Z";
    daily[dayBefore(i)] = day;
  }
  for (let i = days; i >= 1; i--) {
    const day = emptyDailyAggregate();
    day.principal_event[`${ALICE_H}|ListBuckets`] = 4;
    day.principal_event[`${BOB_H}|ListBuckets`] = 2;
    day.principal_event[`${CI_ROLE_H}|CreateStack`] = 1;
    day.principal_net[`${ALICE_H}|${OFFICE_NET}`] = 3;
    day.principal_net[`${ALICE_H}|${HOME_NET}`] = 1;
    day.principal_net[`${BOB_H}|${OFFICE_NET}`] = 2;
    day.principal_net[`${CI_ROLE_H}|${NAT_NET}`] = 1;
    day.first_seen[ALICE_H] = "2026-08-01T00:00:00.000Z";
    daily[dayBefore(i)] = day;
  }
  return { fingerprint_key_id: "0123456789abcdef", warm_days: days + legacyDays, daily };
}

const ev = (opts: EventOpts): EventRecord => event(opts);

function knock(
  ip_h: KeyedHash,
  net_h: KeyedHash,
  reason: "no_such_user" | "bad_credentials",
  time: string,
): EventRecord {
  return ev({
    name: "ConsoleLogin",
    source: "signin.amazonaws.com",
    principal_h: HIDDEN_H,
    ip_h,
    net_h,
    ip_class: "unknown",
    ua_class: "console",
    time,
    request: { ConsoleLogin: "Failure", LoginFailure: reason, MFAUsed: "No" },
  });
}

// Three failed sign-ins from one address with names the account does not hold, then a success from the same
// address: the answered knock.
export function probeEstate(opts: { answered: boolean } = { answered: true }): Pick<RuleCtxInput, "events"> {
  return {
    events: [
      knock(KNOCKER_IP, NEW_NET, "no_such_user", T_MINUS(200)),
      knock(KNOCKER_IP, NEW_NET, "no_such_user", T_MINUS(199)),
      knock(KNOCKER_IP, NEW_NET, "bad_credentials", T_MINUS(190)),
      // One try from a second address: its own row, low.
      knock(KNOCKER_IP_2, NEW_NET, "bad_credentials", T_MINUS(120)),
      ...(opts.answered
        ? [
            ev({
              name: "ConsoleLogin",
              source: "signin.amazonaws.com",
              principal_h: BOB_H,
              ip_h: KNOCKER_IP,
              net_h: NEW_NET,
              ip_class: "unknown",
              ua_class: "console",
              mfa: false,
              time: T_MINUS(60),
              request: { ConsoleLogin: "Success", MFAUsed: "No" },
            }),
          ]
        : []),
    ],
  };
}

// Alice, known from the office and from home, active from a network nobody in the estate has used — with a write
// to IAM and no second factor; bob from the office, as every day; the CI role from the NAT, as every day.
export function newNetworkEstate(): Pick<RuleCtxInput, "events" | "aggregates"> {
  return {
    aggregates: warmAggregates(10),
    events: [
      ev({
        principal_h: ALICE_H,
        ip_h: NEW_IP,
        net_h: NEW_NET,
        ip_class: "unknown",
        name: "ListBuckets",
        read_only: true,
        time: T_MINUS(90),
      }),
      ev({
        principal_h: ALICE_H,
        ip_h: NEW_IP,
        net_h: NEW_NET,
        ip_class: "unknown",
        name: "CreateAccessKey",
        read_only: false,
        time: T_MINUS(80),
      }),
      // Her MFA step from the same connection: a write with no factor on it yet, counted as neither.
      ev({
        principal_h: ALICE_H,
        ip_h: NEW_IP,
        net_h: NEW_NET,
        ip_class: "unknown",
        name: "GetSessionToken",
        source: "sts.amazonaws.com",
        read_only: false,
        time: T_MINUS(95),
      }),
      ev({
        principal_h: BOB_H,
        ip_h: OFFICE_IP,
        net_h: OFFICE_NET,
        ip_class: "unknown",
        name: "ListBuckets",
        read_only: true,
        time: T_MINUS(70),
      }),
      ev({
        principal_h: CI_ROLE_H,
        type: "AssumedRole",
        ip_class: "org_egress",
        net_h: NAT_NET,
        name: "CreateStack",
        source: "cloudformation.amazonaws.com",
        time: T_MINUS(50),
      }),
    ],
  };
}

// Baseline poisoning: for ten days someone holding alice's key calls from NEW_NET and is refused every time, while
// alice works from the office. The days are rolled by the real roll, which learns only calls that succeeded, so NEW_NET
// is never taught; today the key succeeds from NEW_NET and the network is still new.
const KEY_ID = "0123456789abcdef";
export const ALICE_KEY: KeyedHash = h("AKIAEXAMPLEALICE0001");
export function poisonedNetworkEstate(): Pick<RuleCtxInput, "events" | "aggregates"> {
  let aggregates: BehavioralAggregates | null = null;
  for (let i = 10; i >= 1; i--) {
    const day = dayBefore(i);
    const at = (hh: number): string => `${day}T${String(hh).padStart(2, "0")}:00:00.000Z`;
    const office = ev({
      principal_h: ALICE_H,
      access_key_h: ALICE_KEY,
      ip_h: OFFICE_IP,
      net_h: OFFICE_NET,
      ip_class: "unknown",
      name: "ListBuckets",
      read_only: true,
      time: at(9),
    });
    const refused = [10, 11, 12].map((hh) =>
      ev({
        principal_h: ALICE_H,
        access_key_h: ALICE_KEY,
        ip_h: NEW_IP,
        net_h: NEW_NET,
        ip_class: "unknown",
        name: "CreateAccessKey",
        read_only: false,
        error_code: "AccessDenied",
        time: at(hh),
      }),
    );
    aggregates = rollAggregates({
      previous: aggregates,
      date: day,
      events: [office, ...refused],
      receipts: [receipt("cloudtrail-events")],
      fingerprintKeyId: KEY_ID,
    }).aggregates;
  }
  return {
    aggregates,
    events: [
      ev({
        principal_h: ALICE_H,
        access_key_h: ALICE_KEY,
        ip_h: NEW_IP,
        net_h: NEW_NET,
        ip_class: "unknown",
        name: "CreateAccessKey",
        read_only: false,
        time: T_MINUS(60),
      }),
    ],
  };
}

// A user of another account refused by six services in two regions; a node role's session used from an address that
// is not the estate's, writing.
export function foreignAndOffHostEstate(): Pick<RuleCtxInput, "events"> {
  const denied = (name: string, source: string, region: string, n: number): EventRecord =>
    ev({
      principal_h: STRANGER_H,
      account: ACCOUNT,
      principal_account: OTHER_ACCOUNT,
      in_org: false,
      ip_h: NEW_IP,
      net_h: NEW_NET,
      ip_class: "unknown",
      name,
      source,
      region,
      error_code: "AccessDenied",
      time: T_MINUS(300 - n),
    });
  return {
    events: [
      denied("ListBuckets", "s3.amazonaws.com", "us-east-1", 1),
      denied("DescribeInstances", "ec2.amazonaws.com", "us-east-1", 2),
      denied("ListSecrets", "secretsmanager.amazonaws.com", "us-east-1", 3),
      denied("ListUsers", "iam.amazonaws.com", "us-east-1", 4),
      denied("DescribeDBInstances", "rds.amazonaws.com", "us-west-2", 5),
      denied("ListFunctions", "lambda.amazonaws.com", "us-west-2", 6),
      ev({
        principal_h: NODE_ROLE_H,
        type: "AssumedRole",
        ec2_role_delivery: true,
        ip_h: NEW_IP,
        net_h: NEW_NET,
        ip_class: "unknown",
        name: "ListBuckets",
        source: "s3.amazonaws.com",
        read_only: true,
        time: T_MINUS(40),
      }),
      ev({
        principal_h: NODE_ROLE_H,
        type: "AssumedRole",
        ec2_role_delivery: true,
        ip_h: NEW_IP,
        net_h: NEW_NET,
        ip_class: "unknown",
        name: "CreateAccessKey",
        source: "iam.amazonaws.com",
        read_only: false,
        time: T_MINUS(30),
      }),
    ],
  };
}

// Everything the rule must stay silent on: the estate's own egress (EKS validating an operator's token from a
// NAT, CloudFormation acting for a principal), known networks, a refusal to a principal of the organisation, an
// instance role on its own machine, a failed sign-in from the estate's own address, and a node booting from an AWS
// address.
export function quietEstate(): Pick<RuleCtxInput, "events" | "aggregates"> {
  return {
    aggregates: warmAggregates(10),
    events: [
      ev({
        principal_h: ALICE_H,
        ip_class: "org_egress",
        net_h: NAT_NET,
        name: "GetCallerIdentity",
        source: "sts.amazonaws.com",
        read_only: true,
        ua_class: "aws_sdk_go",
        time: T_MINUS(100),
      }),
      ev({
        principal_h: ALICE_H,
        ip_h: OFFICE_IP,
        net_h: OFFICE_NET,
        ip_class: "unknown",
        name: "CreateAccessKey",
        read_only: false,
        time: T_MINUS(90),
      }),
      ev({
        principal_h: ALICE_H,
        ip_class: "aws_service",
        invoked_by: "cloudformation.amazonaws.com",
        name: "CreateRole",
        time: T_MINUS(80),
      }),
      ev({
        principal_h: BOB_H,
        ip_h: OFFICE_IP,
        net_h: OFFICE_NET,
        ip_class: "unknown",
        name: "ListBuckets",
        read_only: true,
        error_code: "AccessDenied",
        time: T_MINUS(70),
      }),
      ev({
        principal_h: NODE_ROLE_H,
        type: "AssumedRole",
        ec2_role_delivery: true,
        ip_class: "org_egress",
        net_h: NAT_NET,
        name: "DescribeInstances",
        read_only: true,
        time: T_MINUS(60),
      }),
      ev({
        name: "ConsoleLogin",
        source: "signin.amazonaws.com",
        principal_h: HIDDEN_H,
        ip_class: "org_egress",
        net_h: NAT_NET,
        ua_class: "console",
        time: T_MINUS(50),
        request: { ConsoleLogin: "Failure", LoginFailure: "bad_credentials", MFAUsed: "No" },
      }),
      // A node's role session writing from an address inside AWS's published ranges: a node that booted from its
      // auto-assigned address, or a caller on someone else's instance — the rule cannot tell, and says nothing.
      ev({
        principal_h: NODE_ROLE_H,
        type: "AssumedRole",
        ec2_role_delivery: true,
        ip_h: h("3.248.100.100"),
        net_h: h("3.248.100.0/24"),
        ip_class: "aws_cloud",
        name: "RegisterManagedInstance",
        source: "ssm.amazonaws.com",
        read_only: false,
        time: T_MINUS(25),
      }),
    ],
  };
}

// Alice on a new network with two days of network history behind her and ten older days that recorded none (the
// upgrade day of an install with a month of aggregates): the rule says what it would say, as LEARNING.
export function coldEstate(): Pick<RuleCtxInput, "events" | "aggregates"> {
  return {
    aggregates: warmAggregates(2, 10),
    events: [
      ev({
        principal_h: ALICE_H,
        ip_h: NEW_IP,
        net_h: NEW_NET,
        ip_class: "unknown",
        name: "ListBuckets",
        read_only: true,
        time: T_MINUS(90),
      }),
    ],
  };
}

// Three users the baseline knows, each making the same four identity calls from one network nobody in the estate
// uses, in the same minute: a work queue over stolen credentials. Two users from another new network are a pair,
// not a fleet.
export function fleetEstate(): Pick<RuleCtxInput, "events" | "aggregates"> {
  const worker = (who: KeyedHash, net: KeyedHash, ip: KeyedHash, n: number, minute: number): EventRecord =>
    ev({
      principal_h: who,
      ip_h: ip,
      net_h: net,
      ip_class: "unknown",
      name: n % 2 === 0 ? "ListUsers" : "CreateAccessKey",
      source: "iam.amazonaws.com",
      read_only: n % 2 === 0,
      ua_class: "aws_sdk_python",
      time: T_MINUS(60 - minute),
    });
  const events: EventRecord[] = [];
  const crew: [KeyedHash, KeyedHash][] = [
    [ALICE_H, h("198.51.100.201")],
    [BOB_H, h("198.51.100.202")],
    [CI_ROLE_H, h("198.51.100.203")],
  ];
  crew.forEach(([who, ip], i) => {
    for (let n = 0; n < 4; n++) events.push(worker(who, FLEET_NET, ip, n, i * 4 + n));
  });
  for (let n = 0; n < 4; n++) events.push(worker(ALICE_H, NEW_NET, NEW_IP, n, 30 + n));
  for (let n = 0; n < 4; n++) events.push(worker(BOB_H, NEW_NET, NEW_IP, n, 40 + n));
  return { aggregates: warmAggregates(10), events };
}

// A service user of the organisation, refused on six different identity and key writes within four minutes from
// a network nobody in the estate uses: somebody finding out what a stolen credential can do. Beside it, alice
// refused once on one write and bob refused on three reads: neither is a burst.
export const SERVICE_USER_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/svc-pipeline`);
export function deniedBurstEstate(): Pick<RuleCtxInput, "events"> {
  const refused = (
    who: KeyedHash,
    name: string,
    source: string,
    minute: number,
    read_only = false,
    ip_class: EventRecord["src"]["ip_class"] = "unknown",
  ): EventRecord =>
    ev({
      principal_h: who,
      ip_h: NEW_IP,
      net_h: NEW_NET,
      ip_class,
      name,
      source,
      read_only,
      error_code: "AccessDenied",
      ua_class: "aws_sdk_python",
      time: T_MINUS(120 - minute),
    });
  return {
    events: [
      refused(SERVICE_USER_H, "CreateAccessKey", "iam.amazonaws.com", 0),
      refused(SERVICE_USER_H, "CreateRole", "iam.amazonaws.com", 1),
      refused(SERVICE_USER_H, "AttachUserPolicy", "iam.amazonaws.com", 1),
      refused(SERVICE_USER_H, "PutUserPolicy", "iam.amazonaws.com", 2),
      refused(SERVICE_USER_H, "CreateKey", "kms.amazonaws.com", 3),
      refused(SERVICE_USER_H, "CreateLoginProfile", "iam.amazonaws.com", 4),
      refused(ALICE_H, "CreateAccessKey", "iam.amazonaws.com", 30, false, "org_egress"),
      refused(BOB_H, "ListUsers", "iam.amazonaws.com", 40, true, "org_egress"),
      refused(BOB_H, "ListRoles", "iam.amazonaws.com", 41, true, "org_egress"),
      refused(BOB_H, "ListPolicies", "iam.amazonaws.com", 42, true, "org_egress"),
    ],
  };
}

// The same refusals from an account the estate has recorded as a vendor (V-009's list): reported one step lower.
export function knownVendorPolicy(): RuleCtxInput["policy"] {
  return {
    allowlists: {
      known_external_accounts: [{ id: OTHER_ACCOUNT, reason: "managed security vendor", expires: "2026-12-01" }],
    },
  };
}

type FixtureInput = z.input<typeof RuleFixture>;

export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

// The flow-log sensor's day: one residential /24 walking 4 120 ports on the public host, refused on 4 106
// of them, a second address from the same network hammering SSH with 820 accepted flows, and an AWS-hosted box that
// only used the web port.
export function flowEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      flowSourceRecord("public", "scanner", {
        ports: 4120,
        refused_ports: 4106,
        flows: 4300,
        rejected: 4290,
        top_port: 22,
        network: "bots",
      }),
      flowSourceRecord("public", "brute", { ports: 1, flows: 820, rejected: 0, top_port: 22, network: "bots" }),
      flowSourceRecord("public", "cloud", { ports: 2, flows: 64, rejected: 0, top_port: 443, src_class: "aws_cloud" }),
    ],
  };
}

// The same sensor on a quiet day: the estate's own egress walking its own ports (a scanner of ours), the internet's
// daily inventory scanner (refused on 240 ports: carried, not a scan), a peer that answered on many of our ports
// (replies to connections we opened: nothing refused), and a cloud box on the web port.
export function quietFlowEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      flowSourceRecord("public", "ours", {
        ports: 400,
        refused_ports: 400,
        flows: 900,
        rejected: 0,
        top_port: 22,
        src_class: "org_egress",
      }),
      flowSourceRecord("public", "few", { ports: 240, refused_ports: 240, flows: 260, rejected: 258, top_port: 22 }),
      flowSourceRecord("public", "peer", { ports: 300, refused_ports: 0, flows: 40, rejected: 0, top_port: 8545 }),
      flowSourceRecord("public", "web", { ports: 1, flows: 300, rejected: 0, top_port: 443, src_class: "aws_cloud" }),
    ],
  };
}

export const TOR_NET: KeyedHash = h("192.0.2.128/24");
export const TOR_IP: KeyedHash = h("192.0.2.130");

// The threat feeds' day: bob's key used from a Tor exit for a listing and an IAM write. (A refused call from a listed
// address is the denied checks' business; it is not in this estate so the two findings here are bob's alone.)
export function knownBadEstate(): Pick<RuleCtxInput, "events" | "aggregates"> {
  return {
    aggregates: warmAggregates(10),
    events: [
      event({
        time: T_MINUS(50),
        name: "ListUsers",
        source: "iam.amazonaws.com",
        principal_h: BOB_H,
        ip_class: "tor_exit",
        ip_h: TOR_IP,
        net_h: TOR_NET,
        read_only: true,
        mfa: false,
      }),
      event({
        time: T_MINUS(48),
        name: "CreateAccessKey",
        source: "iam.amazonaws.com",
        principal_h: BOB_H,
        ip_class: "tor_exit",
        ip_h: TOR_IP,
        net_h: TOR_NET,
        read_only: false,
        mfa: false,
      }),
    ],
  };
}

export const V017A_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-017a/pos/login-probe-and-answered-knock.json",
    fixture: {
      name: "failed sign-ins from an unknown address, then a success from the same address",
      rule_id: "V-017a",
      kind: "positive",
      input: sensed({ ...probeEstate() }),
      expect: {
        findings: 2,
        severities: { "attempts=3": "high", "attempts=1": "low" },
        facts: [
          { code: "LOGIN_PROBE", attempts: 3, no_such_user: 2, bad_credentials: 1, later_success: true, principals: 1 },
          { code: "LOGIN_PROBE", attempts: 1, no_such_user: 0, bad_credentials: 1, later_success: false },
        ],
        titles: ["Console sign-in attempts from an unknown network"],
      },
    },
  },
  {
    path: "fixtures/rules/V-017a/pos/principal-new-network.json",
    fixture: {
      name: "a known user writes to IAM from a network nobody in the environment has used",
      rule_id: "V-017a",
      kind: "positive",
      input: sensed({ ...newNetworkEstate() }),
      expect: {
        findings: 1,
        codes: ["PRINCIPAL_NEW_NETWORK"],
        severities: { PRINCIPAL_NEW_NETWORK: "critical" },
        facts: [
          {
            code: "PRINCIPAL_NEW_NETWORK",
            principal_type: "IAMUser",
            writes: 1,
            identity_writes: 1,
            mfa: false,
            net_shared_by: 0,
            networks_known: 2,
            baseline_days: 10,
            learning: false,
          },
        ],
        titles: ["Principal active from a network it has never used"],
      },
    },
  },
  {
    path: "fixtures/rules/V-017a/pos/denied-out-of-org-and-instance-creds.json",
    fixture: {
      name: "a foreign account's user refused by six services; a node role's session writing from off its host",
      rule_id: "V-017a",
      kind: "positive",
      input: sensed({ ...foreignAndOffHostEstate() }),
      expect: {
        findings: 2,
        codes: ["DENIED_OUT_OF_ORG", "INSTANCE_CREDS_OFF_HOST"],
        severities: { DENIED_OUT_OF_ORG: "critical", INSTANCE_CREDS_OFF_HOST: "critical" },
        facts: [
          { code: "DENIED_OUT_OF_ORG", denied: 6, event_names: 6, regions: 2, in_org: false },
          { code: "INSTANCE_CREDS_OFF_HOST", writes: 1, networks: 1, regions: 1 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-017a/pos/known-vendor-refused.json",
    fixture: {
      name: "six refusals from an account recorded as a vendor: reported one step lower, stating the floor without the entry",
      rule_id: "V-017a",
      kind: "positive",
      input: sensed({ events: (foreignAndOffHostEstate().events ?? []).slice(0, 6), policy: knownVendorPolicy() }),
      expect: {
        findings: 1,
        codes: ["DENIED_OUT_OF_ORG"],
        severities: { DENIED_OUT_OF_ORG: "high" },
        facts: [
          {
            code: "DENIED_OUT_OF_ORG",
            denied: 6,
            known_external: true,
            known_external_expires: "2026-12-01",
            floor_without_allowlist: "critical",
          },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-017a/pos/fleet-from-one-network.json",
    fixture: {
      name: "three known users doing the same work from one unknown network are a fleet; a pair elsewhere is not",
      rule_id: "V-017a",
      kind: "positive",
      input: sensed({ ...fleetEstate() }),
      expect: {
        min_findings: 1,
        severities: { SHARED_NETWORK_FLEET: "critical" },
        facts: [
          {
            code: "SHARED_NETWORK_FLEET",
            principals: 3,
            min_per_principal: 4,
            max_per_principal: 4,
            evenness: 100,
            ua_classes: 1,
            writes: 6,
            identity_writes: 6,
          },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-017a/pos/denied-identity-burst.json",
    fixture: {
      name: "six different refused identity writes in four minutes are a burst; one refusal or three refused reads are not",
      rule_id: "V-017a",
      kind: "positive",
      input: sensed({ ...deniedBurstEstate() }),
      expect: {
        findings: 1,
        codes: ["DENIED_IDENTITY_BURST"],
        severities: { DENIED_IDENTITY_BURST: "critical" },
        facts: [
          {
            code: "DENIED_IDENTITY_BURST",
            denied: 6,
            event_names: 6,
            identity_writes: 5,
            span_minutes: 4,
            in_org: true,
            principal_type: "IAMUser",
          },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-017a/neg/own-egress-and-known-networks.json",
    fixture: {
      name: "the environment's own egress, known networks, an in-org refusal and a node on its own machine are silent",
      rule_id: "V-017a",
      kind: "negative",
      input: sensed({ ...quietEstate() }),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-017a/pos/cold-baseline-learning.json",
    fixture: {
      name: "two days of network history behind ten legacy days without it: LEARNING, and nothing posts",
      rule_id: "V-017a",
      kind: "positive",
      input: sensed({ ...coldEstate() }),
      expect: {
        findings: 1,
        codes: ["PRINCIPAL_NEW_NETWORK"],
        facts: [{ code: "PRINCIPAL_NEW_NETWORK", learning: true, baseline_days: 2 }],
      },
    },
  },
  {
    path: "fixtures/rules/V-017a/empty/events-receipt-failed.json",
    fixture: {
      name: "the cloudtrail-events receipt failed: nothing is decided",
      rule_id: "V-017a",
      kind: "empty",
      input: baseInput({
        ...probeEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-017a/pos/calls-answered-from-a-tor-exit.json",
    fixture: {
      name: "a known user's key lists IAM and creates an access key from a Tor exit",
      rule_id: "V-017a",
      kind: "positive",
      input: sensed({ ...knownBadEstate() }),
      expect: {
        findings: 2,
        codes: ["KNOWN_BAD_CALLER", "PRINCIPAL_NEW_NETWORK"],
        severities: { KNOWN_BAD_CALLER: "critical", PRINCIPAL_NEW_NETWORK: "critical" },
        facts: [
          {
            code: "KNOWN_BAD_CALLER",
            principal_type: "IAMUser",
            in_org: true,
            ip_class: "tor_exit",
            networks: 1,
            calls: 2,
            event_names: 2,
            writes: 1,
            identity_writes: 1,
            sign_ins: 0,
            mfa: false,
          },
          { code: "PRINCIPAL_NEW_NETWORK", writes: 1, identity_writes: 1, mfa: false },
        ],
        titles: [
          "Calls answered from a Tor exit or a known-bad address",
          "Principal active from a network it has never used",
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-017a/pos/scan-and-brute-force-from-flow-logs.json",
    fixture: {
      name: "the flow logs: one network walked hundreds of ports on the public host, and one address of it hammered SSH",
      rule_id: "V-017a",
      kind: "positive",
      input: baseInput({ ...flowEstate(), receipts: [...healthyReceipts(), receipt("flowlogs")] }),
      expect: {
        findings: 2,
        codes: ["PORT_SCAN", "BRUTE_FORCE"],
        severities: { PORT_SCAN: "medium", BRUTE_FORCE: "high" },
        facts: [
          {
            code: "PORT_SCAN",
            sources: 1,
            interfaces: 1,
            ports: 4120,
            refused_ports: 4106,
            flows: 4300,
            rejected: 4290,
            ip_class: "unknown",
          },
          { code: "BRUTE_FORCE", port: 22, flows: 820, accepted: 820, rejected: 0, interfaces: 1 },
        ],
        titles: [
          "Port scan against a public host from one network",
          "Repeated connections to an admin or database port from one source",
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-017a/neg/flows-from-own-egress-and-quiet-sources.json",
    fixture: {
      name: "the flow logs on a quiet day: our own scanner, the daily inventory scanner, a busy peer, a cloud box",
      rule_id: "V-017a",
      kind: "negative",
      input: baseInput({ ...quietFlowEstate(), receipts: [...healthyReceipts(), receipt("flowlogs")] }),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-017a/pos/poisoned-network-still-new.json",
    fixture: {
      name: "ten days of refused calls from a network teach nothing: the key's first success there is still new",
      rule_id: "V-017a",
      kind: "positive",
      input: sensed({ ...poisonedNetworkEstate() }),
      expect: {
        findings: 1,
        codes: ["PRINCIPAL_NEW_NETWORK"],
        severities: { PRINCIPAL_NEW_NETWORK: "critical" },
        facts: [
          {
            code: "PRINCIPAL_NEW_NETWORK",
            principal_type: "IAMUser",
            writes: 1,
            identity_writes: 1,
            networks_known: 1,
            baseline_days: 10,
            learning: false,
          },
        ],
      },
    },
  },
];

// The per-Region history V-017a reads its network baseline from (facts/scope.ts), keyed for each event's account and
// Region: what the scoped history writer holds for a day whose aggregates these are.
export function scopedHistoryFor(
  aggregates: BehavioralAggregates | null,
  events: readonly EventRecord[],
): Record<string, BehavioralAggregates> {
  if (aggregates === null) return {};
  return Object.fromEntries(events.map((e) => [historyKey("V-017a", e.account, e.region), aggregates]));
}
