// V-019 scenarios for src/rules/core/V-019.test.ts and the generated fixtures/rules/V-019/* files. GuardDuty findings
// are shaped as the normaliser keeps them (typed material, title and description as handles), detectors as V-002's
// fixture builds them, ArchiveFindings calls as normalise/events.ts emits them. Nothing here names a real estate.
import type { z } from "zod";
import type { EventRecord, EvidenceRecord, JsonValue } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  event,
  healthyReceipts,
  NOW,
  nextHandle,
  REGION,
  RUN_ID,
  receipt,
} from "./estate.js";
import { DETECTOR_ID, detectorRecord, h } from "./V-002.js";

export const keyed = (label: string): string => sha256Hex(label).slice(0, 32);
export const OPERATOR_H = keyed("arn:operator");
const NOW_MS = Date.parse(NOW);
export const minutesAgo = (m: number): string => new Date(NOW_MS - m * 60_000).toISOString();

export interface GdOpts {
  severity?: number;
  archived?: boolean;
  type?: string;
  region?: string;
  updated?: string;
}

export function gdFinding(name: string, opts: GdOpts = {}): EvidenceRecord {
  const id = `gd|${name}`;
  const region = opts.region ?? REGION;
  const material: Record<string, JsonValue> = {
    Type: opts.type ?? "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
    Severity: opts.severity ?? 8,
    Region: region,
    AccountId: ACCOUNT,
    Resource: { ResourceType: "AccessKey", InstanceDetails: {} },
    Service: { Archived: opts.archived ?? false, ServiceName: "guardduty", Action: { ActionType: "AWS_API_CALL" } },
    CreatedAt: "2026-08-01T03:12:00.000Z",
  };
  const volatile: Record<string, JsonValue> = {
    UpdatedAt: opts.updated ?? minutesAgo(30),
    Service: {
      DetectorId_h: h(region === REGION ? DETECTOR_ID : "d-west"),
      Count: 3,
      EventFirstSeen: minutesAgo(300),
      EventLastSeen: minutesAgo(40),
    },
  };
  return {
    eid: eidFor("guardduty.finding", ACCOUNT, region, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind: "guardduty.finding",
    source: {
      api: "guardduty:GetFindings",
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${id}`),
      request: { Ids: 1 },
    },
    resource: { type: "AWS::GuardDuty::Finding", stable_id_h: keyed(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile,
    untrusted: { "material.Title": "STR#0401", "material.Description": "STR#0402" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function archiveCall(
  at: string,
  opts: { error_code?: string; principal_h?: string; target?: string } = {},
): EventRecord {
  return event({
    time: at,
    source: "guardduty.amazonaws.com",
    name: "ArchiveFindings",
    principal_h: opts.principal_h ?? OPERATOR_H,
    type: "AssumedRole",
    request: {
      detectorId_h: h(DETECTOR_ID),
      "findingIds.count": 1,
      "findingIds_h.count": 1,
      "findingIds_h.0": keyed(`gd|${opts.target ?? "archived-by-call"}`),
    },
    ...(opts.error_code === undefined ? {} : { error_code: opts.error_code }),
  });
}

// A critical and a high finding open; a high one archived by a person's call while the detector holds an ARCHIVE
// filter; in another scope with no filter, one archived with no call read.
export function triageEstate(): Pick<RuleCtxInput, "evidence" | "events" | "regions_by_account" | "receipts"> {
  return {
    regions_by_account: { [ACCOUNT]: [REGION, "us-west-2"] },
    receipts: [...healthyReceipts(), receipt("guardduty", { region: "us-west-2" })],
    evidence: [
      detectorRecord({ archive_filter: true }),
      detectorRecord({ region: "us-west-2", id: "d-west" }),
      gdFinding("critical", { severity: 9.2 }),
      gdFinding("high", { severity: 7.5 }),
      gdFinding("archived-by-call", { archived: true }),
      gdFinding("archived-west", { archived: true, region: "us-west-2" }),
    ],
    events: [archiveCall(minutesAgo(20))],
  };
}

// One below the floor and a severe archive on a detector with a suppression rule. The matching call was refused.
export function quietEstate(): Pick<RuleCtxInput, "evidence" | "events"> {
  return {
    evidence: [
      detectorRecord({ archive_filter: true }),
      gdFinding("medium", { severity: 5 }),
      gdFinding("filtered", { archived: true }),
    ],
    events: [archiveCall(minutesAgo(20), { target: "filtered", error_code: "AccessDenied" })],
  };
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V019_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-019/pos/severe-and-archived-by-hand.json",
    fixture: {
      name: "a critical and a high finding to triage, one archived by a call, one with unknown archive attribution",
      rule_id: "V-019",
      kind: "positive",
      input: baseInput(triageEstate()),
      expect: {
        findings: 4,
        severities: { "gd_severity=9.2": "critical", "check=GD_ARCHIVED": "high" },
        facts: [{ check: "GD_ARCHIVED", archive_calls: 1, archive_filter: true }],
        titles: ["GuardDuty finding of high or critical severity to triage", "Severe GuardDuty finding archived"],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-019/neg/below-floor-and-filter-archived.json",
    fixture: {
      name: "a medium finding, one a standing filter may have archived, and a refused archive call",
      rule_id: "V-019",
      kind: "negative",
      input: baseInput(quietEstate()),
      expect: { findings: 0, unobserved: false },
    },
  },
  {
    path: "fixtures/rules/V-019/empty/guardduty-receipt-failed.json",
    fixture: {
      name: "the guardduty receipt failed",
      rule_id: "V-019",
      kind: "empty",
      input: baseInput({
        ...triageEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "guardduty"),
          receipt("guardduty", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true },
    },
  },
];
