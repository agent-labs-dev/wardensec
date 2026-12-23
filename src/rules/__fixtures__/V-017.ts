import type { z } from "zod";
import type { EventRecord, KeyedHash } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { baseInput, event, healthyReceipts, NOW, receipt } from "./estate.js";
import { flowEgressRecord } from "./flow.js";

// V-017 scenarios. Two checks: an interface of the estate opening connections to a Tor exit or a listed address (the
// flow-log sensor's egress rows), and one principal calling into five or more regions inside a minute from a network
// that is not the estate's own (the event window). Every address and principal is synthetic.
const RULE_ID = "V-017";
export const SWEEPER_H: KeyedHash = "77777777777777777777777777777777";
export const AUTOMATION_H: KeyedHash = "88888888888888888888888888888888";
export const SWEEP_NET_H: KeyedHash = "99999999999999999999999999999999";
export const SWEEP_REGIONS = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-central-1"];

// Seconds after an anchor ten minutes before NOW.
export function at(seconds: number): string {
  return new Date(Date.parse(NOW) - 600_000 + seconds * 1000).toISOString();
}

export function flowReceipts(): RuleCtxInput["receipts"] {
  return [...healthyReceipts(), receipt("flowlogs")];
}

// A web host that sent a trickle to a Tor exit and a bulk of bytes to three listed addresses; a worker that only
// reached AWS and unknown hosts.
export function egressEstate(): Pick<RuleCtxInput, "evidence" | "receipts"> {
  return {
    receipts: flowReceipts(),
    evidence: [
      flowEgressRecord("web", "tor_exit", { peers_count: 1, peers_total: 40, flows: 12, bytes: 9_000 }),
      flowEgressRecord("web", "known_bad", { peers_count: 3, peers_total: 40, flows: 300, bytes: 90_000_000 }),
      flowEgressRecord("web", "aws_cloud", { peers_count: 12, peers_total: 40, flows: 9_000, bytes: 4_000_000_000 }),
      flowEgressRecord("worker", "unknown", { peers_count: 20, peers_total: 300, flows: 4_000, bytes: 70_000_000 }),
      flowEgressRecord("worker", "aws_service", { peers_count: 5, peers_total: 300, flows: 800, bytes: 8_000_000 }),
    ],
  };
}

// Calls by one principal from an outside network into six regions inside forty seconds, one of them a write.
export function sweepEvents(opts: { ip_class?: EventRecord["src"]["ip_class"]; writes?: number } = {}): EventRecord[] {
  return SWEEP_REGIONS.map((region, i) =>
    event({
      principal_h: SWEEPER_H,
      type: "IAMUser",
      region,
      time: at(i * 8),
      name: i < (opts.writes ?? 1) ? "RunInstances" : "DescribeInstances",
      source: "ec2.amazonaws.com",
      read_only: i >= (opts.writes ?? 1),
      ip_class: opts.ip_class ?? "unknown",
      net_h: SWEEP_NET_H,
    }),
  );
}

export function sweepEstate(): Pick<RuleCtxInput, "events"> {
  return { events: sweepEvents() };
}

// Ordinary days: the estate's own automation sweeping every region from its own egress, a service acting for a
// principal, an outside principal in four regions, and five regions spread over ten minutes.
export function quietEstate(): Pick<RuleCtxInput, "events" | "evidence" | "receipts"> {
  const own = SWEEP_REGIONS.map((region, i) =>
    event({ principal_h: AUTOMATION_H, region, time: at(i * 2), ip_class: "org_egress", read_only: false }),
  );
  const service = SWEEP_REGIONS.map((region, i) =>
    event({
      principal_h: AUTOMATION_H,
      region,
      time: at(i * 2),
      ip_class: "aws_service",
      invoked_by: "cloudformation.amazonaws.com",
    }),
  );
  const four = SWEEP_REGIONS.slice(0, 4).map((region, i) =>
    event({ principal_h: SWEEPER_H, region, time: at(i * 5), ip_class: "unknown", net_h: SWEEP_NET_H }),
  );
  const slow = SWEEP_REGIONS.slice(0, 5).map((region, i) =>
    event({ principal_h: SWEEPER_H, region, time: at(100 + i * 120), ip_class: "unknown", net_h: SWEEP_NET_H }),
  );
  return {
    receipts: flowReceipts(),
    events: [...own, ...service, ...four, ...slow],
    evidence: [
      flowEgressRecord("web", "aws_cloud", { peers_count: 12, flows: 9_000, bytes: 4_000_000_000 }),
      flowEgressRecord("web", "org_egress", { peers_count: 2, flows: 90, bytes: 9_000_000 }),
      flowEgressRecord("worker", "unknown", { peers_count: 20, flows: 4_000, bytes: 70_000_000 }),
    ],
  };
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V017_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-017/pos/egress-to-listed-peers.json",
    fixture: {
      name: "a web host opened connections to a Tor exit and to three listed addresses: two rows, the bulk one CRITICAL",
      rule_id: RULE_ID,
      kind: "positive",
      input: baseInput(egressEstate()),
      expect: {
        findings: 2,
        severities: { "peer_class=known_bad": "critical", "peer_class=tor_exit": "high" },
        facts: [
          { code: "EGRESS_LISTED_PEER", peer_class: "known_bad", peers: 3 },
          { code: "EGRESS_LISTED_PEER", peer_class: "tor_exit", peers: 1 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-017/pos/region-sweep-from-outside.json",
    fixture: {
      name: "one principal from an unknown network called into six regions inside forty seconds: HIGH",
      rule_id: RULE_ID,
      kind: "positive",
      input: baseInput({ ...sweepEstate(), receipts: flowReceipts() }),
      expect: {
        findings: 1,
        severities: { REGION_SWEEP: "high" },
        facts: [{ code: "REGION_SWEEP", regions: 6, regions_written: 1, ip_class: "unknown" }],
      },
    },
  },
  {
    path: "fixtures/rules/V-017/neg/own-egress-and-slow-calls.json",
    fixture: {
      name: "the environment's own automation, a service acting for a principal, four regions, a slow walk and ordinary egress",
      rule_id: RULE_ID,
      kind: "negative",
      input: baseInput(quietEstate()),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-017/empty/sensors-receipts-failed.json",
    fixture: {
      name: "the flow logs and the events were both unread: nothing is called quiet",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        ...egressEstate(),
        ...sweepEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
          receipt("flowlogs", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
