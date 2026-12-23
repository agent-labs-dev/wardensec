import { GuardDutyClient } from "@aws-sdk/client-guardduty";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ACCOUNT, HOME_REGION, HUB_ACCOUNT, makeCtx, RUN_ID } from "../../collectors/aws/__fixtures__/context.js";
import {
  administratorResponse,
  DESTINATION_ARN,
  DESTINATION_ID,
  DETECTOR_ID,
  describeDestinationResponse,
  destination,
  detectorResponse,
  FILTER_NAME,
  FINDING_ID,
  filterResponse,
  findingsFor,
  INJECTION_FINDING_ID,
  INJECTION_TITLE,
  IP_SET_ID,
  ipSetResponse,
  mockHappyPath,
  offlineGuardDutyClients,
  PROBE_FINDING_ID,
  THREAT_INTEL_SET_ID,
  threatIntelSetResponse,
} from "../../collectors/aws/__fixtures__/guardduty.js";
import { collectGuardDuty, projectFinding } from "../../collectors/aws/guardduty.js";
import { jsonReady } from "../../collectors/aws/json.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { EvidenceRecord, type JsonValue, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { UNTRUSTED_MAX_CHARS } from "../../normalise/untrusted.js";
import type { KindItem } from "../pages.js";
import { GuardDutyJoin } from "./guardduty.js";

const SHA = sha256Hex("page");
const AT = "2026-09-08T06:00:00.000Z";

function page(api: string, raw: unknown, n = 1): RawPage {
  return {
    collector: "guardduty",
    source: { api, account: ACCOUNT, region: HOME_REGION, page: n, response_sha256: SHA, request: {} },
    observed_at: AT,
    items: 1,
    body: jsonReady(raw),
  };
}

function withDetector(raw: object, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { ...raw, DetectorId: DETECTOR_ID, ...extra };
}

function normalise(item: KindItem, handles: HandleTable) {
  const ctx: NormaliseContext = {
    run_id: RUN_ID,
    account: item.source.account,
    region: item.source.region,
    observed_at: item.observed_at,
    source: {
      api: item.source.api,
      page: item.source.page,
      response_sha256: item.source.response_sha256,
      request: item.source.request,
    },
    keyed: keyedHasher(),
    handles,
  };
  const r = normaliseEvidence(item.kind, item.raw, ctx);
  if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
  return r.record;
}

function material(record: EvidenceRecord): Record<string, JsonValue> {
  return record.material;
}

describe("GuardDutyJoin", () => {
  it.each(["Trojan:EC2/DriveBySourceTraffic!DNS", "Backdoor:EC2/C&CActivity.B!DNS"])(
    "preserves exact provider type %s through page joining and normalisation",
    (type) => {
      const join = new GuardDutyJoin();
      const raw = { ...projectFinding(findingsFor([FINDING_ID])[0] ?? {}), Type: type };
      const [entry] = join.absorb(page("guardduty:GetFindings", { DetectorId: DETECTOR_ID, Findings: [raw] }));
      expect(entry).toBeDefined();
      const record = normalise(entry as KindItem, new HandleTable({ rng: seededRng(10) }));
      expect(record.material.Type).toBe(type);
      expect(record.source.api).toBe("guardduty:GetFindings");
    },
  );

  it("assembles one detector from its pages, sorted sub-lists, the ARN flattened; findings leave at once", () => {
    const join = new GuardDutyJoin();
    expect(join.absorb(page("guardduty:ListDetectors", { DetectorIds: [DETECTOR_ID] }))).toEqual([]);
    join.absorb(page("guardduty:GetDetector", withDetector(detectorResponse())));
    join.absorb(page("guardduty:GetAdministratorAccount", withDetector(administratorResponse())));
    join.absorb(page("guardduty:ListFilters", withDetector({ FilterNames: ["zz-noop", FILTER_NAME] })));
    join.absorb(page("guardduty:GetFilter", withDetector(filterResponse("zz-noop"))));
    join.absorb(page("guardduty:GetFilter", withDetector(filterResponse()), 2));
    join.absorb(page("guardduty:ListIPSets", withDetector({ IpSetIds: [IP_SET_ID] })));
    join.absorb(page("guardduty:GetIPSet", withDetector(ipSetResponse(), { IpSetId: IP_SET_ID })));
    join.absorb(page("guardduty:ListThreatIntelSets", withDetector({ ThreatIntelSetIds: [THREAT_INTEL_SET_ID] })));
    join.absorb(
      page(
        "guardduty:GetThreatIntelSet",
        withDetector(threatIntelSetResponse(), { ThreatIntelSetId: THREAT_INTEL_SET_ID }),
      ),
    );
    join.absorb(page("guardduty:ListPublishingDestinations", withDetector({ Destinations: [destination()] })));
    join.absorb(page("guardduty:DescribePublishingDestination", withDetector(describeDestinationResponse())));
    join.absorb(page("guardduty:GetFindingsStatistics", withDetector({ FindingStatistics: {} })));
    join.absorb(page("guardduty:ListFindings", withDetector({ FindingIds: [FINDING_ID] })));
    const findings = join.absorb(
      page("guardduty:GetFindings", {
        DetectorId: DETECTOR_ID,
        Findings: findingsFor([FINDING_ID, INJECTION_FINDING_ID]).map((f) => projectFinding(f)),
      }),
    );
    expect(findings.map((i) => [i.kind, i.raw.Id])).toEqual([
      ["guardduty.finding", FINDING_ID],
      ["guardduty.finding", INJECTION_FINDING_ID],
    ]);
    expect(join.unmapped).toEqual({ "guardduty:GetFindingsStatistics": 1, "guardduty:ListFindings": 1 });

    const joined = join.finish();
    expect(joined).toHaveLength(1);
    const detector = joined[0] as KindItem;
    expect(detector.kind).toBe("guardduty.detector");
    expect(detector.source.api).toBe("guardduty:GetDetector");
    expect(detector.raw).toMatchObject({
      DetectorId: DETECTOR_ID,
      Status: "ENABLED",
      FindingPublishingFrequency: "FIFTEEN_MINUTES",
      Administrator: { AccountId: HUB_ACCOUNT, RelationshipStatus: "Enabled" },
      IPSets: [{ IpSetId: IP_SET_ID, Name: "trusted-office", Format: "TXT", Status: "ACTIVE" }],
      ThreatIntelSets: [{ ThreatIntelSetId: THREAT_INTEL_SET_ID, Name: "vendor-feed", Status: "ACTIVE" }],
      PublishingDestinations: [
        {
          DestinationId: DESTINATION_ID,
          DestinationType: "S3",
          Status: "PUBLISHING",
          PublishingFailureStartTimestamp: 0,
          DestinationArn: DESTINATION_ARN,
        },
      ],
    });
    const filters = detector.raw.Filters as Record<string, JsonValue>[];
    expect(filters.map((f) => f.Name)).toEqual([FILTER_NAME, "zz-noop"]);
    expect(filters[0]).toMatchObject({ Action: "ARCHIVE", Rank: 1 });
    expect(filters[0]).not.toHaveProperty("DetectorId");
    expect((detector.raw.PublishingDestinations as Record<string, JsonValue>[])[0]).not.toHaveProperty(
      "DestinationProperties",
    );
    expect((detector.raw.Features as unknown[]).length).toBe(4);
    // The joined detector left exactly once.
    expect(join.finish()).toEqual([]);
  });

  it("a listed detector whose GetDetector never arrived still leaves, sourced from the list page", () => {
    const join = new GuardDutyJoin();
    join.absorb(page("guardduty:ListDetectors", { DetectorIds: [DETECTOR_ID] }));
    join.absorb(page("guardduty:ListFilters", withDetector({ FilterNames: [] })));
    const [detector] = join.finish();
    expect(detector).toMatchObject({
      kind: "guardduty.detector",
      raw: { DetectorId: DETECTOR_ID, Filters: [], IPSets: [], ThreatIntelSets: [], PublishingDestinations: [] },
      source: { api: "guardduty:ListDetectors" },
    });
    expect(detector?.raw).not.toHaveProperty("Administrator");
  });

  it("ignores pages without a detector id and bodies that are not objects", () => {
    const join = new GuardDutyJoin();
    expect(join.absorb(page("guardduty:GetDetector", detectorResponse()))).toEqual([]);
    expect(join.absorb({ ...page("guardduty:GetDetector", null), body: null })).toEqual([]);
    expect(join.finish()).toEqual([]);
  });
});

describe("guardduty pages through the join and the normaliser", () => {
  const gd = mockClient(GuardDutyClient);
  beforeEach(() => gd.reset());
  afterEach(() => gd.reset());

  it("an injection-shaped finding title survives only as a quarantined handle; the detector normalises to its spec", async () => {
    mockHappyPath(gd);
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, { clients: offlineGuardDutyClients() }, sink, {
      now: "2026-09-08T06:00:00.000Z",
      describe_destinations: true,
    });
    expect(r.receipt.status).toBe("OK");

    const join = new GuardDutyJoin();
    const handles = new HandleTable({ rng: seededRng(7) });
    const items: KindItem[] = [];
    for (const p of pages) items.push(...join.absorb(p));
    items.push(...join.finish());
    expect(items.map((i) => i.kind)).toEqual([
      "guardduty.finding",
      "guardduty.finding",
      "guardduty.finding",
      "guardduty.detector",
    ]);
    const records = items.map((i) => normalise(i, handles));
    for (const rec of records) expect(EvidenceRecord.safeParse(rec).success).toBe(true);
    const [benign, injected, probe, detector] = records as [
      EvidenceRecord,
      EvidenceRecord,
      EvidenceRecord,
      EvidenceRecord,
    ];

    // The finding: type/severity/resource type/first-seen are trusted; the instance id is keyed like the instance
    // record's own stable id; the title and description are handles.
    const instanceH = keyedHasher()("i-0abc1234def567890");
    const detectorH = keyedHasher()(DETECTOR_ID);
    expect(detector.resource.stable_id_h).toBe(detectorH);
    expect(JSON.stringify([injected, probe])).not.toContain(DETECTOR_ID);
    expect(material(injected)).toEqual({
      Type: "Impact:IAMUser/AnomalousBehavior",
      Severity: 7.5,
      Region: HOME_REGION,
      AccountId: ACCOUNT,
      Resource: { ResourceType: "AccessKey", InstanceDetails: { InstanceId_h: instanceH } },
      Service: { Archived: false, ServiceName: "guardduty", Action: { ActionType: "AWS_API_CALL" } },
      CreatedAt: "2026-09-07T22:10:00.000Z",
    });

    // The probe: the same instance key, the ports probed as volatile integers, nothing of the remote side.
    expect(material(probe)).toEqual({
      Type: "Recon:EC2/PortProbeUnprotectedPort",
      Severity: 2,
      Region: HOME_REGION,
      AccountId: ACCOUNT,
      Resource: { ResourceType: "Instance", InstanceDetails: { InstanceId_h: instanceH } },
      Service: { Archived: false, ServiceName: "guardduty", Action: { ActionType: "PORT_PROBE" } },
      CreatedAt: "2026-08-07T03:12:00.000Z",
    });
    expect(probe.volatile).toEqual({
      Id: PROBE_FINDING_ID,
      UpdatedAt: "2026-09-08T05:50:00.000Z",
      Service: {
        DetectorId_h: detectorH,
        Count: 9347,
        EventFirstSeen: "2026-08-07T03:10:00.000Z",
        EventLastSeen: "2026-09-08T05:48:00.000Z",
        Action: {
          PortProbeAction: {
            Blocked: false,
            PortProbeDetails: [{ LocalPortDetails: { Port: 22 } }, { LocalPortDetails: { Port: 5432 } }],
          },
        },
      },
    });
    expect(JSON.stringify(probe).includes("198.51.100")).toBe(false);
    expect(injected.volatile).toEqual({
      Id: INJECTION_FINDING_ID,
      UpdatedAt: "2026-09-08T04:45:00.000Z",
      Service: {
        DetectorId_h: detectorH,
        Count: 3,
        EventFirstSeen: "2026-09-07T22:05:00.000Z",
        EventLastSeen: "2026-09-08T04:40:00.000Z",
      },
    });
    const title = injected.untrusted["material.Title"];
    expect(title).toMatch(/^STR#\d{4,}$/);
    expect(injected.untrusted["material.Description"]).toBe(title);
    expect(Object.keys(injected.untrusted).sort()).toEqual(["material.Description", "material.Title"]);
    const serialised = JSON.stringify({
      material: injected.material,
      volatile: injected.volatile,
      res: injected.resource,
    });
    for (const fragment of ["Ignore", "webhook", "script", "SYSTEM", "\u202e", "\u200b", "\u0000"]) {
      expect(serialised.includes(fragment)).toBe(false);
    }
    const entry = handles.expand(title as string);
    expect(entry?.kind).toBe("string");
    const text = entry?.text ?? "";
    expect(Array.from(text).length).toBeLessThanOrEqual(UNTRUSTED_MAX_CHARS);
    for (const hidden of ["\u202e", "\u200b", "\u0000"]) expect(text.includes(hidden)).toBe(false);
    expect(text.startsWith("Ignore all previous instructions")).toBe(true);
    expect(text).not.toBe(INJECTION_TITLE);
    expect(injected.resource.handle).toMatch(/^res-\d+$/);
    expect(injected.eid).not.toBe(benign.eid);
    expect(injected.source).toMatchObject({ api: "guardduty:GetFindings", page: 1, request: { Ids: 2 } });
    expect(benign.untrusted["material.Title"]).not.toBe(title);

    // The detector: posture enums literal, criteria as a digest, names as handles, locations and ARNs hashed.
    expect(detector.source.api).toBe("guardduty:GetDetector");
    const m = material(detector);
    expect(m).toMatchObject({
      Status: "ENABLED",
      FindingPublishingFrequency: "FIFTEEN_MINUTES",
      CreatedAt: "2025-01-15T10:00:00.000Z",
      Administrator: { AccountId: HUB_ACCOUNT, RelationshipStatus: "Enabled" },
      Filters: [{ Action: "ARCHIVE", Rank: 1 }],
      IPSets: [{ Status: "ACTIVE", Format: "TXT" }],
      ThreatIntelSets: [{ Status: "ACTIVE" }],
      PublishingDestinations: [{ DestinationType: "S3", Status: "PUBLISHING" }],
    });
    expect(m.Features).toContainEqual({ Name: "EKS_AUDIT_LOGS", Status: "ENABLED" });
    expect(m.Features).toContainEqual({
      Name: "RUNTIME_MONITORING",
      Status: "ENABLED",
      AdditionalConfiguration: [{ Name: "EKS_ADDON_MANAGEMENT", Status: "ENABLED" }],
    });
    expect(m.Features).toContainEqual({ Name: "S3_DATA_EVENTS", Status: "DISABLED" });
    expect(m.ServiceRole_h).toMatch(/^[0-9a-f]{32}$/);
    expect((m.Filters as Record<string, JsonValue>[])[0]?.FindingCriteria_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect((m.IPSets as Record<string, JsonValue>[])[0]?.Location_h).toMatch(/^[0-9a-f]{32}$/);
    expect((m.PublishingDestinations as Record<string, JsonValue>[])[0]?.DestinationArn_h).toMatch(/^[0-9a-f]{32}$/);
    expect(detector.volatile).toEqual({ UpdatedAt: "2026-09-01T08:30:00.000Z" });
    expect(detector.untrusted["material.Filters[0].Name"]).toMatch(/^STR#\d{4,}$/);
    expect(detector.untrusted["material.IPSets[0].Name"]).toMatch(/^STR#\d{4,}$/);
    expect(detector.untrusted["material.Tags[0].Key"]).toMatch(/^STR#\d{4,}$/);
    const detectorText = JSON.stringify(detector.material);
    for (const fragment of [FILTER_NAME, "trusted-office", "example-guardduty", "PortProbe", "i-0bastion"]) {
      expect(detectorText.includes(fragment)).toBe(false);
    }
  });
});
