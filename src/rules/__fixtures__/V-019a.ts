// V-019a scenarios: GuardDuty findings beside what Warden's own sensors saw — and the fixtures/rules/V-019a/* files
// tools/gen-rule-fixtures.ts writes from V019A_FIXTURES. Nothing here names a real estate.
import type { z } from "zod";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { baseInput, event, healthyReceipts, receipt } from "./estate.js";
import { flowInboundRecord } from "./flow.js";
import { instanceRecord, probeFindingRecord } from "./V-014b.js";
import { ALICE_H, NODE_ROLE_H, ROOT_H, T_MINUS, TOR_IP, TOR_NET } from "./V-017a.js";

type FixtureInput = z.input<typeof RuleFixture>;

const nativeInput = (over: Parameters<typeof baseInput>[0] = {}) => {
  const input = baseInput(over);
  return {
    ...input,
    run: { ...input.run, event_window: { from: "2026-09-07T05:00:00.000Z", to: "2026-09-08T06:00:00.000Z" } },
  };
};

export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

// Two public hosts, both probed by the internet according to GuardDuty; the flow logs carry rows for one of them.
export function probeEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      instanceRecord("web", { publicAddress: true, interfaces: ["web"] }),
      instanceRecord("db", { publicAddress: true, interfaces: ["db"] }),
      probeFindingRecord("web-probe", "web", { ports: [22, 3389] }),
      probeFindingRecord("db-probe", "db", { ports: [5432] }),
      flowInboundRecord("db", 5432, "REJECT", { flows: 40, sources: 12 }),
    ],
  };
}

// GuardDuty's credential families beside the trail: a Tor caller, root usage and an instance credential off its
// host, each with the event Warden's own checks read; and a trail-tamper finding with no tamper event in the window.
export function credentialEstate(): Pick<RuleCtxInput, "evidence" | "events"> {
  return {
    evidence: [
      probeFindingRecord("tor", "none", { type: "UnauthorizedAccess:IAMUser/TorIPCaller" }),
      probeFindingRecord("root", "none", { type: "Policy:IAMUser/RootCredentialUsage" }),
      probeFindingRecord("exfil", "none", {
        type: "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
      }),
      probeFindingRecord("trail", "none", { type: "Stealth:IAMUser/CloudTrailLoggingDisabled" }),
    ],
    events: [
      event({
        time: T_MINUS(50),
        name: "ListUsers",
        source: "iam.amazonaws.com",
        principal_h: ALICE_H,
        ip_class: "tor_exit",
        ip_h: TOR_IP,
        net_h: TOR_NET,
        read_only: true,
      }),
      event({
        time: T_MINUS(45),
        name: "GetCallerIdentity",
        source: "sts.amazonaws.com",
        principal_h: ROOT_H,
        type: "Root",
      }),
      event({
        time: T_MINUS(40),
        name: "DescribeInstances",
        source: "ec2.amazonaws.com",
        principal_h: NODE_ROLE_H,
        type: "AssumedRole",
        ec2_role_delivery: true,
        ip_class: "unknown",
        read_only: true,
      }),
    ],
  };
}

// A DNS-family finding Warden cannot cover by design, a probe finding with the flow-log sensor not installed, and a
// probe finding about an instance the run does not hold: all counted, none a miss.
export function declaredEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      instanceRecord("web", { publicAddress: true, interfaces: ["web"] }),
      probeFindingRecord("dns", "web", { type: "Trojan:EC2/DriveBySourceTraffic!DNS" }),
      probeFindingRecord("probe", "web", { ports: [22] }),
      probeFindingRecord("gone", "retired", { ports: [22] }),
    ],
  };
}

// A probe finding naming no instance, and one about an absent instance while the ec2 read of the region was only
// partial: neither can be judged, neither is a miss, and neither is "gone".
export function unobservedEstate(): Pick<RuleCtxInput, "evidence" | "receipts"> {
  return {
    evidence: [
      instanceRecord("web", { publicAddress: true, interfaces: ["web"] }),
      probeFindingRecord("noid", "web", { ports: [22], noInstance: true }),
      probeFindingRecord("gone", "retired", { ports: [22] }),
    ],
    receipts: [
      ...healthyReceipts().filter((r) => r.collector !== "ec2"),
      receipt("ec2", { status: "PARTIAL" }),
      receipt("flowlogs"),
    ],
  };
}

export const V019A_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-019a/pos/probe-unseen-by-the-flow-logs.json",
    fixture: {
      name: "two hosts GuardDuty saw probed; the flow logs carry rows for one, the other is a miss",
      rule_id: "V-019a",
      kind: "positive",
      input: nativeInput({ ...probeEstate(), receipts: [...healthyReceipts(), receipt("flowlogs")] }),
      expect: {
        findings: 2,
        codes: ["PARITY_MISS", "PARITY_SUMMARY"],
        severities: { PARITY_MISS: "low", PARITY_SUMMARY: "info" },
        facts: [
          { code: "PARITY_MISS", family: "port_probe", sensor: "flowlogs", subject: "instance", gd_severity: 2 },
          { code: "PARITY_SUMMARY", guardduty_findings: 2, matched: 1, unmatched: 1, declared_gap: 0, sensor_off: 0 },
        ],
        titles: ["GuardDuty finding Warden's own sensors did not see", "GuardDuty parity for the window"],
      },
    },
  },
  {
    path: "fixtures/rules/V-019a/pos/credential-findings-seen-by-the-trail.json",
    fixture: {
      name: "a Tor caller, root usage and an instance credential off host, each seen in the trail; a trail-tamper finding not",
      rule_id: "V-019a",
      kind: "positive",
      input: nativeInput({ ...credentialEstate() }),
      expect: {
        findings: 2,
        codes: ["PARITY_MISS", "PARITY_SUMMARY"],
        facts: [
          { code: "PARITY_MISS", family: "trail_tamper", sensor: "cloudtrail", subject: "account" },
          { code: "PARITY_SUMMARY", guardduty_findings: 4, matched: 3, unmatched: 1 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-019a/pos/dns-family-declared-and-sensor-off.json",
    fixture: {
      name: "a DNS-family finding, a probe with no flow-log sensor and a probe on a gone instance are counted, not missed",
      rule_id: "V-019a",
      kind: "positive",
      input: nativeInput({ ...declaredEstate() }),
      expect: {
        findings: 1,
        codes: ["PARITY_SUMMARY"],
        facts: [
          {
            code: "PARITY_SUMMARY",
            guardduty_findings: 3,
            matched: 0,
            unmatched: 0,
            declared_gap: 1,
            sensor_off: 1,
            subject_gone: 1,
          },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-019a/pos/gone-instance-under-a-partial-ec2-read.json",
    fixture: {
      name: "a probe naming no instance is undecidable; an absent instance under a partial ec2 read is unobserved, not gone",
      rule_id: "V-019a",
      kind: "positive",
      input: nativeInput({ ...unobservedEstate() }),
      expect: {
        findings: 1,
        codes: ["PARITY_SUMMARY"],
        facts: [
          {
            code: "PARITY_SUMMARY",
            guardduty_findings: 2,
            matched: 0,
            unmatched: 0,
            subject_gone: 0,
            unobserved: 1,
            undecidable: 1,
          },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-019a/neg/no-guardduty-findings.json",
    fixture: {
      name: "GuardDuty found nothing in the window: no row at all",
      rule_id: "V-019a",
      kind: "negative",
      input: nativeInput({ evidence: [instanceRecord("web", { publicAddress: true })] }),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-019a/empty/guardduty-receipt-failed.json",
    fixture: {
      name: "the guardduty collector FAILED: the rule is UNOBSERVED, never a clean parity",
      rule_id: "V-019a",
      kind: "empty",
      input: nativeInput({
        ...probeEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "guardduty"),
          receipt("guardduty", { status: "FAILED" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
