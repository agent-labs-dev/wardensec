import {
  DescribePublishingDestinationCommand,
  GetDetectorCommand,
  GetFilterCommand,
  GetFindingsCommand,
  type GetFindingsCommandInput,
  GetFindingsStatisticsCommand,
  type GetFindingsStatisticsCommandInput,
  GetIPSetCommand,
  GetThreatIntelSetCommand,
  GuardDutyClient,
  ListDetectorsCommand,
  ListFiltersCommand,
  ListFindingsCommand,
  type ListFindingsCommandInput,
} from "@aws-sdk/client-guardduty";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EvidenceSource } from "../../model/evidence.js";
import { PROBE_FINDING_TYPES } from "../../model/guardduty.js";
import { CollectorReceipt } from "../../model/receipt.js";
import {
  ACCOUNT,
  accessDenied,
  HOME_REGION,
  HUB_ACCOUNT,
  makeCtx,
  notFound,
  throttled,
} from "./__fixtures__/context.js";
import {
  DESTINATION_ARN,
  DESTINATION_ID,
  DETECTOR_ID,
  FILTER_NAME,
  FINDING_ID,
  finding,
  findingArn,
  hexIds,
  INJECTION_FINDING_ID,
  INJECTION_TITLE,
  IP_SET_ID,
  isArchivedPass,
  isProbePass,
  mockHappyPath,
  offlineGuardDutyClients,
  PROBE_FINDING_ID,
  PROBED_INSTANCE_ID,
  statisticsResponse,
} from "./__fixtures__/guardduty.js";
import {
  archivedCriteria,
  collectGuardDuty,
  DEFAULT_MAX_FINDING_PAGES,
  FINDING_SEVERITY_MIN,
  type FindingFields,
  findingCriteria,
  projectFinding,
  statisticsTotal,
} from "./guardduty.js";
import { ApiCallBudget, type RawPage } from "./types.js";

const gd = mockClient(GuardDutyClient);
const NOW = "2026-09-08T06:00:00.000Z";
const SINCE_MS = Date.parse(NOW) - 24 * 3_600_000;
const deps = { clients: offlineGuardDutyClients() };
const CRITERIA = { SeverityGte: 7, ArchivedEquals: false };
const PROBE_CRITERIA = {
  ProbeTypes: PROBE_FINDING_TYPES.length,
  SeverityLt: 7,
  ArchivedEquals: false,
  UpdatedAtGte: SINCE_MS,
};

function apisOf(pages: RawPage[]): string[] {
  return pages.map((p) => p.source.api);
}

function body(pages: RawPage[], api: string, n = 0): Record<string, unknown> {
  return pages.filter((p) => p.source.api === api)[n]?.body as Record<string, unknown>;
}

describe("guardduty collector", () => {
  beforeEach(() => gd.reset());
  afterEach(() => gd.reset());

  // the archived pass and the archive filters V-019 reads, and the per-detector record of what each pass saw.
  it("reads severe archived findings in a pass of their own, beside the ARCHIVE filter that may have archived them", async () => {
    const ARCHIVED_ID = "3df4e5f60718293a4b5c6d7e8f901234";
    mockHappyPath(gd);
    gd.on(GetFindingsStatisticsCommand).callsFake((input: GetFindingsStatisticsCommandInput) =>
      isArchivedPass(input)
        ? statisticsResponse(1, 9)
        : isProbePass(input)
          ? statisticsResponse(1, 2)
          : statisticsResponse(2),
    );
    gd.on(ListFindingsCommand).callsFake((input: ListFindingsCommandInput) =>
      isArchivedPass(input)
        ? { FindingIds: [ARCHIVED_ID] }
        : isProbePass(input)
          ? { FindingIds: [PROBE_FINDING_ID] }
          : input.NextToken === undefined
            ? { FindingIds: [FINDING_ID], NextToken: "n2" }
            : { FindingIds: [INJECTION_FINDING_ID] },
    );
    const archived = finding({
      Id: ARCHIVED_ID,
      Arn: findingArn(ARCHIVED_ID),
      Severity: 9,
      Service: { ...finding().Service, Archived: true },
    });
    gd.on(GetFindingsCommand).callsFake((input: GetFindingsCommandInput) => ({
      Findings: (input.FindingIds ?? []).includes(ARCHIVED_ID)
        ? [archived]
        : (input.FindingIds ?? []).map((id) => finding({ Id: id })),
    }));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt.status).toBe("OK");

    // Its own criteria: the severe floor, archived only, the same window; the severe pass keeps asking unarchived.
    const lists = gd.commandCalls(ListFindingsCommand).map((c) => c.args[0].input.FindingCriteria);
    expect(lists.at(-1)).toEqual(archivedCriteria(SINCE_MS));
    expect(archivedCriteria(SINCE_MS)).toEqual({
      Criterion: {
        severity: { GreaterThanOrEqual: 7 },
        "service.archived": { Equals: ["true"] },
        updatedAt: { GreaterThanOrEqual: SINCE_MS },
      },
    });
    expect(lists[0]).toEqual(findingCriteria());
    const archivedStats = pages.filter((p) => p.source.api === "guardduty:GetFindingsStatistics")[2];
    expect(archivedStats?.source.request).toEqual({
      SeverityGte: 7,
      ArchivedEquals: true,
      UpdatedAtGte: SINCE_MS,
      GroupBy: "SEVERITY",
      MaxResults: 100,
    });

    // The archived finding travels with Archived kept; the filter that could have archived it with its action.
    const fetched = pages.filter((p) => p.source.api === "guardduty:GetFindings").at(-1)?.body as {
      Findings: { Id: string; Service: { Archived: boolean } }[];
    };
    expect(fetched.Findings.map((f) => [f.Id, f.Service.Archived])).toEqual([[ARCHIVED_ID, true]]);
    expect(body(pages, "guardduty:GetFilter")).toMatchObject({ Name: FILTER_NAME, Action: "ARCHIVE" });

    // The record of what each pass counted and listed, per detector; holds the three sums to each other.
    expect(r.detectors[0]).toMatchObject({
      statistics_total: 2,
      findings_listed: 2,
      probes_counted: 1,
      probes_listed: 1,
      archived_counted: 1,
      archived_listed: 1,
      archived_fetched: 1,
    });
    expect(r.c6).toMatchObject({ status: "PASS", observed: { statistics_total: 4, findings_listed: 4 } });
  });

  it.each([HOME_REGION, "us-west-2"] as const)(
    "reads a 14-day-old open severe backlog in %s without changing activity or import time",
    async (region) => {
      mockHappyPath(gd);
      const oldAt = new Date(Date.parse(NOW) - 14 * 24 * 3_600_000).toISOString();
      const ids = hexIds(3);
      gd.on(GetFindingsStatisticsCommand).callsFake((input: GetFindingsStatisticsCommandInput) =>
        isProbePass(input) || isArchivedPass(input) ? statisticsResponse(0) : statisticsResponse(3),
      );
      // Model the service's freshness filter: the old backlog is returned only when no updatedAt floor excludes it.
      gd.on(ListFindingsCommand).callsFake((input: ListFindingsCommandInput) => ({
        FindingIds:
          isProbePass(input) || isArchivedPass(input) || input.FindingCriteria?.Criterion?.updatedAt !== undefined
            ? []
            : ids,
      }));
      gd.on(GetFindingsCommand).callsFake((input: GetFindingsCommandInput) => ({
        Findings: (input.FindingIds ?? []).map((id, i) =>
          finding({
            Id: id,
            Arn: findingArn(id),
            Region: region,
            Severity: i === 0 ? 9 : 8,
            CreatedAt: oldAt,
            UpdatedAt: oldAt,
            Service: { ...finding().Service, Archived: false, EventFirstSeen: oldAt, EventLastSeen: oldAt },
          }),
        ),
      }));
      const { ctx, sink, pages } = makeCtx({ region });
      const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
      expect(r.receipt).toMatchObject({ status: "OK", region, next_token_exhausted: true });
      expect(r.detectors[0]).toMatchObject({ statistics_total: 3, findings_listed: 3, findings_fetched: 3 });
      const imported = body(pages, "guardduty:GetFindings").Findings as Record<string, unknown>[];
      expect(imported).toHaveLength(3);
      expect(imported.map((f) => f.Severity)).toEqual([9, 8, 8]);
      for (const row of imported) {
        expect(row).toMatchObject({
          Region: region,
          CreatedAt: oldAt,
          UpdatedAt: oldAt,
          Service: { Archived: false, EventFirstSeen: oldAt, EventLastSeen: oldAt },
        });
      }
      expect(gd.commandCalls(GetFindingsStatisticsCommand)[0]?.args[0].input.FindingCriteria).toEqual(
        findingCriteria(),
      );
      expect(r.c6).toMatchObject({ status: "PASS", observed: { statistics_total: 3, findings_listed: 3 } });
    },
  );

  it.each(["denied", "not-found", "missing-row"] as const)(
    "a %s finding detail read keeps the scope partial without inventing archive state",
    async (failure) => {
      mockHappyPath(gd);
      if (failure === "denied") gd.on(GetFindingsCommand).rejects(accessDenied());
      else if (failure === "not-found") gd.on(GetFindingsCommand).rejects(notFound("NotFoundException"));
      else gd.on(GetFindingsCommand).resolves({ Findings: [] });
      const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
      const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
      expect(r.receipt).toMatchObject({
        status: "PARTIAL",
        reason: failure === "denied" ? "AccessDenied" : "ReadFailed",
        next_token_exhausted: false,
      });
      expect(r.detectors[0]).toMatchObject({ statistics_total: 2, findings_listed: 2, findings_fetched: 0 });
      expect(r.receipt.errors.some((e) => e.api === "guardduty:GetFindings")).toBe(true);
      for (const page of pages.filter((p) => p.source.api === "guardduty:GetFindings")) {
        expect((page.body as { Findings: unknown[] }).Findings).toEqual([]);
      }
    },
  );

  it.each(["Type", "Severity", "Archived"] as const)(
    "a finding missing deciding detail %s cannot make an authoritative complete read",
    async (field) => {
      mockHappyPath(gd);
      gd.on(GetFindingsCommand).callsFake((input: GetFindingsCommandInput) => ({
        Findings: (input.FindingIds ?? []).map((id) => {
          const row = finding({ Id: id });
          if (field === "Archived") delete row.Service?.[field];
          else Reflect.deleteProperty(row, field);
          return row;
        }),
      }));
      const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
      const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
      expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "ReadFailed", next_token_exhausted: false });
      expect(r.detectors[0]?.findings_fetched).toBe(0);
      for (const page of pages.filter((p) => p.source.api === "guardduty:GetFindings")) {
        expect((page.body as { Findings: unknown[] }).Findings).toEqual([]);
      }
    },
  );

  it("keeps valid siblings and unknown chronology while a malformed detail makes the scope partial", async () => {
    mockHappyPath(gd);
    gd.on(GetFindingsCommand).callsFake((input: GetFindingsCommandInput) => ({
      Findings: (input.FindingIds ?? []).map((id, i) => {
        const row = finding({ Id: id, Severity: 9 });
        if (i === 0) Reflect.deleteProperty(row, "Severity");
        else Reflect.deleteProperty(row.Service ?? {}, "EventLastSeen");
        return row;
      }),
    }));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "ReadFailed" });
    expect(r.detectors[0]?.findings_fetched).toBe(1);
    const severe = body(pages, "guardduty:GetFindings").Findings as Record<string, unknown>[];
    expect(severe).toHaveLength(1);
    expect(severe[0]).toMatchObject({ Id: INJECTION_FINDING_ID, Severity: 9, Service: { Archived: false } });
    expect((severe[0]?.Service as Record<string, unknown> | undefined)?.EventLastSeen).toBeUndefined();
  });

  it("holds the archived pass to C6 like the others: archived findings counted and none listed is a FAIL", async () => {
    mockHappyPath(gd);
    gd.on(GetFindingsStatisticsCommand).callsFake((input: GetFindingsStatisticsCommandInput) =>
      isArchivedPass(input) ? statisticsResponse(3, 9) : statisticsResponse(0),
    );
    gd.on(ListFindingsCommand).resolves({ FindingIds: [] });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.detectors[0]).toMatchObject({ archived_counted: 3, archived_listed: 0 });
    expect(r.c6).toMatchObject({ status: "FAIL", observed: { statistics_total: 3, findings_listed: 0 } });
  });

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(collectGuardDuty(ctx, deps, sink)).rejects.toThrow(/per region/);
  });

  it("reads the detector, its inventories, then the statistics and findings under the severe, probe and archived criteria; C6 passes over the sums", async () => {
    mockHappyPath(gd);
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "guardduty",
      account: ACCOUNT,
      region: HOME_REGION,
      status: "OK",
      next_token_exhausted: true,
      // the archived pass adds its counter and one empty list page.
      pages: 19,
      api_calls: 19,
      errors: [],
      expected_actions_denied: [],
      controls: [r.c6],
    });
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(r.c6).toMatchObject({
      control_id: "C6",
      scope: { account: ACCOUNT, region: HOME_REGION },
      status: "PASS",
      observed: { detectors: 1, statistics_total: 3, findings_listed: 3 },
    });
    expect(r.criteria).toEqual({
      updated_since: null,
      probe_updated_since: new Date(SINCE_MS).toISOString(),
      severity_min: 7,
      archived: false,
      probe_types: [...PROBE_FINDING_TYPES],
      archived_pass: { severity_min: 7, archived: true, updated_since: new Date(SINCE_MS).toISOString() },
    });
    expect(r.detectors).toEqual([
      {
        detector_id: DETECTOR_ID,
        status: "ENABLED",
        features: [
          { name: "EKS_AUDIT_LOGS", status: "ENABLED" },
          { name: "RUNTIME_MONITORING", status: "ENABLED" },
          { name: "S3_DATA_EVENTS", status: "DISABLED" },
          { name: "EBS_MALWARE_PROTECTION", status: "ENABLED" },
        ],
        administrator_account: HUB_ACCOUNT,
        filters: 1,
        ip_sets: 1,
        threat_intel_sets: 1,
        publishing_destinations: 1,
        statistics_total: 2,
        findings_listed: 2,
        findings_fetched: 2,
        probes_counted: 1,
        probes_listed: 1,
        probes_fetched: 1,
        archived_counted: 0,
        archived_listed: 0,
        archived_fetched: 0,
      },
    ]);

    expect(apisOf(pages)).toEqual([
      "guardduty:ListDetectors",
      "guardduty:GetDetector",
      "guardduty:GetAdministratorAccount",
      "guardduty:ListFilters",
      "guardduty:GetFilter",
      "guardduty:ListIPSets",
      "guardduty:GetIPSet",
      "guardduty:ListThreatIntelSets",
      "guardduty:GetThreatIntelSet",
      "guardduty:ListPublishingDestinations",
      "guardduty:GetFindingsStatistics",
      "guardduty:ListFindings",
      "guardduty:ListFindings",
      "guardduty:GetFindings",
      "guardduty:GetFindingsStatistics",
      "guardduty:ListFindings",
      "guardduty:GetFindings",
      "guardduty:GetFindingsStatistics",
      "guardduty:ListFindings",
    ]);
    for (const p of pages) {
      expect(EvidenceSource.parse(p.source)).toEqual(p.source);
      expect(p.collector).toBe("guardduty");
      expect(p.source.region).toBe(HOME_REGION);
    }
    expect(pages.filter((p) => p.source.api === "guardduty:ListFindings").map((p) => p.source.page)).toEqual([
      1, 2, 3, 4,
    ]);
    // The probe pass travels the same way: its own criteria in source.request and in the commands, ids below the floor.
    const probeStats = pages.filter((p) => p.source.api === "guardduty:GetFindingsStatistics")[1];
    expect(probeStats?.source.request).toEqual({ ...PROBE_CRITERIA, GroupBy: "SEVERITY", MaxResults: 100 });
    const probeList = pages.filter((p) => p.source.api === "guardduty:ListFindings")[2];
    expect(probeList?.source.request).toEqual({
      ...PROBE_CRITERIA,
      SortBy: "updatedAt",
      OrderBy: "DESC",
      MaxResults: 50,
    });
    expect(gd.commandCalls(ListFindingsCommand)[2]?.args[0].input.FindingCriteria).toEqual({
      Criterion: {
        type: { Equals: [...PROBE_FINDING_TYPES] },
        severity: { LessThan: 7 },
        "service.archived": { Equals: ["false"] },
        updatedAt: { GreaterThanOrEqual: SINCE_MS },
      },
    });
    expect(gd.commandCalls(GetFindingsCommand)[1]?.args[0].input.FindingIds).toEqual([PROBE_FINDING_ID]);
    expect(gd.commandCalls(DescribePublishingDestinationCommand)).toHaveLength(0);

    // Every page carries the detector it belongs to; per-entity reads carry their entity id as well.
    expect(body(pages, "guardduty:GetDetector")).toMatchObject({ DetectorId: DETECTOR_ID, Status: "ENABLED" });
    expect(body(pages, "guardduty:GetAdministratorAccount")).toMatchObject({
      DetectorId: DETECTOR_ID,
      Administrator: { AccountId: HUB_ACCOUNT, RelationshipStatus: "Enabled" },
    });
    expect(body(pages, "guardduty:ListFilters")).toEqual({ DetectorId: DETECTOR_ID, FilterNames: [FILTER_NAME] });
    expect(body(pages, "guardduty:GetFilter")).toMatchObject({
      DetectorId: DETECTOR_ID,
      Name: FILTER_NAME,
      Action: "ARCHIVE",
    });
    expect(body(pages, "guardduty:GetIPSet")).toMatchObject({
      DetectorId: DETECTOR_ID,
      IpSetId: IP_SET_ID,
      Status: "ACTIVE",
    });
    expect(body(pages, "guardduty:ListPublishingDestinations")).toEqual({
      DetectorId: DETECTOR_ID,
      Destinations: [{ DestinationId: DESTINATION_ID, DestinationType: "S3", Status: "PUBLISHING" }],
    });
    expect(body(pages, "guardduty:GetFindingsStatistics")).toMatchObject({
      DetectorId: DETECTOR_ID,
      FindingStatistics: { GroupedBySeverity: [{ Severity: 8, TotalFindings: 2 }] },
    });
    expect(body(pages, "guardduty:ListFindings", 0)).toEqual({
      DetectorId: DETECTOR_ID,
      FindingIds: [FINDING_ID],
      NextToken: "n2",
    });

    // The one criteria set travels in source.request and in both commands; the list is newest first.
    const stats = pages.find((p) => p.source.api === "guardduty:GetFindingsStatistics");
    expect(stats?.source.request).toEqual({ ...CRITERIA, GroupBy: "SEVERITY", MaxResults: 100 });
    const listed = pages.find((p) => p.source.api === "guardduty:ListFindings");
    expect(listed?.source.request).toEqual({ ...CRITERIA, SortBy: "updatedAt", OrderBy: "DESC", MaxResults: 50 });
    expect(gd.commandCalls(GetFindingsStatisticsCommand)[0]?.args[0].input).toEqual({
      DetectorId: DETECTOR_ID,
      FindingCriteria: findingCriteria(),
      GroupBy: "SEVERITY",
      MaxResults: 100,
    });
    expect(gd.commandCalls(ListFindingsCommand)[0]?.args[0].input).toEqual({
      DetectorId: DETECTOR_ID,
      FindingCriteria: {
        Criterion: {
          severity: { GreaterThanOrEqual: FINDING_SEVERITY_MIN },
          "service.archived": { Equals: ["false"] },
        },
      },
      SortCriteria: { AttributeName: "updatedAt", OrderBy: "DESC" },
      MaxResults: 50,
      NextToken: undefined,
    });
    expect(gd.commandCalls(ListFindingsCommand)[1]?.args[0].input.NextToken).toBe("n2");
    expect(gd.commandCalls(GetFindingsCommand)[0]?.args[0].input).toEqual({
      DetectorId: DETECTOR_ID,
      FindingIds: [FINDING_ID, INJECTION_FINDING_ID],
      SortCriteria: { AttributeName: "updatedAt", OrderBy: "DESC" },
    });
  });

  it("keeps only the projected finding fields on the page: no key ids, IPs, instance detail or runtime context", async () => {
    mockHappyPath(gd);
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    await collectGuardDuty(ctx, deps, sink, { now: NOW });
    const page = pages.find((p) => p.source.api === "guardduty:GetFindings");
    expect(page?.items).toBe(2);
    expect(page?.source.request).toEqual({ Ids: 2 });
    const findings = body(pages, "guardduty:GetFindings").Findings as Record<string, unknown>[];
    expect(findings[0]).toEqual({
      Id: FINDING_ID,
      Arn: findingArn(FINDING_ID),
      Type: "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
      Severity: 8,
      Confidence: 5,
      Region: HOME_REGION,
      AccountId: ACCOUNT,
      CreatedAt: "2026-09-07T22:10:00.000Z",
      UpdatedAt: "2026-09-08T04:45:00.000Z",
      Title: "Credentials created exclusively for an EC2 instance were used from an external IP address.",
      Description: "Credentials for instance i-0abc1234def567890 were used from 198.51.100.7 by AKIAEXAMPLE000000009.",
      Resource: { ResourceType: "AccessKey", InstanceDetails: { InstanceId: PROBED_INSTANCE_ID } },
      Service: {
        ServiceName: "guardduty",
        DetectorId: DETECTOR_ID,
        Archived: false,
        Count: 3,
        EventFirstSeen: "2026-09-07T22:05:00.000Z",
        EventLastSeen: "2026-09-08T04:40:00.000Z",
        ResourceRole: "TARGET",
        FeatureName: "CloudTrail",
        Action: { ActionType: "AWS_API_CALL" },
      },
    });
    // Structured detail is gone but for the instance id (the normaliser hashes it); the free-text description (which
    // GuardDuty seeds with names and addresses) stays, and the normaliser turns it into a handle.
    const text = JSON.stringify(page?.body);
    for (const leaked of [
      "AccessKeyDetails",
      "NetworkInterfaces",
      "Tags",
      "example-node",
      "203.0.113.20",
      "10.0.1.5",
    ]) {
      expect(text.includes(leaked)).toBe(false);
    }
    expect(text.includes("example-node-role")).toBe(false);
    for (const leaked of ["RemoteIpDetails", "RuntimeDetails", "Bearer", "AdditionalInfo", "recentApiCalls"]) {
      expect(text.includes(leaked)).toBe(false);
    }
    // The title and description reach the page untouched: the normaliser quarantines them into handles (I5).
    expect(findings[1]).toMatchObject({ Id: INJECTION_FINDING_ID, Title: INJECTION_TITLE, Severity: 7.5 });

    // The probe page: the instance and the local ports it was probed on, sorted and bounded; the remote side, the
    // port names and the local addresses are gone.
    const probePage = pages.filter((p) => p.source.api === "guardduty:GetFindings")[1];
    const probe = (probePage?.body as { Findings?: Record<string, unknown>[] } | undefined)?.Findings?.[0];
    expect(probe).toMatchObject({
      Id: PROBE_FINDING_ID,
      Type: "Recon:EC2/PortProbeUnprotectedPort",
      Severity: 2,
      Resource: { ResourceType: "Instance", InstanceDetails: { InstanceId: PROBED_INSTANCE_ID } },
      Service: {
        Count: 9347,
        EventFirstSeen: "2026-08-07T03:10:00.000Z",
        Action: {
          ActionType: "PORT_PROBE",
          PortProbeAction: {
            Blocked: false,
            PortProbeDetails: [{ LocalPortDetails: { Port: 22 } }, { LocalPortDetails: { Port: 5432 } }],
          },
        },
      },
    });
    const probeText = JSON.stringify(probePage?.body);
    for (const leaked of [
      "PortName",
      "LocalIpDetails",
      "RemoteIpDetails",
      "198.51.100",
      "10.0.1.5",
      "Tags",
      "NetworkInterfaces",
    ]) {
      expect(probeText.includes(leaked)).toBe(false);
    }
  });

  it("projects a probe's ports as bounded integers only, and a connection's local port the same way", () => {
    const f: FindingFields = {
      Service: {
        Action: {
          ActionType: "PORT_PROBE",
          PortProbeAction: {
            PortProbeDetails: [
              { LocalPortDetails: { Port: 5432 } },
              { LocalPortDetails: { Port: 22 } },
              { LocalPortDetails: { Port: 22 } },
              { LocalPortDetails: { Port: 70000 } },
              { LocalPortDetails: { Port: -1 } },
              { LocalPortDetails: {} },
            ],
          },
          NetworkConnectionAction: { Blocked: true, LocalPortDetails: { Port: 3389 } },
        },
      },
    };
    expect(projectFinding(f).Service).toMatchObject({
      Action: {
        PortProbeAction: {
          PortProbeDetails: [{ LocalPortDetails: { Port: 22 } }, { LocalPortDetails: { Port: 5432 } }],
        },
        NetworkConnectionAction: { Blocked: true, LocalPortDetails: { Port: 3389 } },
      },
    });
    expect(
      projectFinding({ Service: { Action: { NetworkConnectionAction: { LocalPortDetails: { Port: 99999 } } } } })
        .Service,
    ).toEqual({
      ServiceName: undefined,
      DetectorId: undefined,
      Archived: undefined,
      Count: undefined,
      EventFirstSeen: undefined,
      EventLastSeen: undefined,
      ResourceRole: undefined,
      FeatureName: undefined,
      Action: { ActionType: undefined, NetworkConnectionAction: {} },
    });
    expect(projectFinding({}).Resource).toEqual({ ResourceType: undefined });
  });

  it("a region without a detector is OK with zero items and C6 NA: the absence is a fact, not an error", async () => {
    gd.on(ListDetectorsCommand).resolves({ DetectorIds: [] });
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt).toMatchObject({
      status: "OK",
      next_token_exhausted: true,
      pages: 1,
      items: 0,
      api_calls: 1,
      errors: [],
      expected_actions_denied: [],
    });
    expect(r.receipt.reason).toBeUndefined();
    expect(r.c6).toMatchObject({ status: "NA", observed: { detectors: 0, reason: "no_detector" } });
    expect(r.receipt.controls).toEqual([r.c6]);
    expect(r.detectors).toEqual([]);
    expect(apisOf(pages)).toEqual(["guardduty:ListDetectors"]);
    expect(gd.commandCalls(GetDetectorCommand)).toHaveLength(0);
  });

  it("FAILS with AccessDenied when ListDetectors is denied and calls nothing else", async () => {
    mockHappyPath(gd);
    gd.on(ListDetectorsCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      api_calls: 1,
      next_token_exhausted: false,
      expected_actions_denied: ["guardduty:ListDetectors"],
      errors: [{ api: "guardduty:ListDetectors", code: "AccessDeniedException", count: 1 }],
    });
    expect(r.c6).toMatchObject({ status: "NA", observed: { detectors: null, reason: "source_incomplete" } });
    expect(pages).toHaveLength(0);
    expect(gd.commandCalls(GetDetectorCommand)).toHaveLength(0);
  });

  it("a counter above zero with an empty list is C6 FAIL and the scope SUSPECT_ZERO", async () => {
    mockHappyPath(gd);
    gd.on(ListFindingsCommand).resolves({ FindingIds: [] });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.c6).toMatchObject({
      status: "FAIL",
      observed: { detectors: 1, statistics_total: 3, findings_listed: 0 },
      expected: { findings_listed_min: 1 },
    });
    expect(r.receipt).toMatchObject({ status: "SUSPECT_ZERO", reason: "ControlFailed", controls: [r.c6] });
    expect(gd.commandCalls(GetFindingsCommand)).toHaveLength(0);
    expect(r.detectors[0]).toMatchObject({
      statistics_total: 2,
      findings_listed: 0,
      findings_fetched: 0,
      probes_counted: 1,
      probes_listed: 0,
      probes_fetched: 0,
    });
  });

  it("a denied ListFindings is PARTIAL(AccessDenied) with the action named; C6 cannot conclude", async () => {
    mockHappyPath(gd);
    gd.on(ListFindingsCommand).rejects(accessDenied("AccessDenied"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      next_token_exhausted: false,
      expected_actions_denied: ["guardduty:ListFindings"],
    });
    expect(r.c6).toMatchObject({
      status: "NA",
      observed: { statistics_total: 3, findings_listed: null, reason: "source_incomplete" },
    });
    expect(r.detectors[0]?.findings_listed).toBeNull();
    expect(r.detectors[0]?.probes_listed).toBeNull();
    expect(apisOf(pages)).toContain("guardduty:GetFindingsStatistics");
    expect(gd.commandCalls(GetFindingsCommand)).toHaveLength(0);
  });

  it("a denied GetDetector is PARTIAL(AccessDenied); inventories and findings are still collected", async () => {
    mockHappyPath(gd);
    gd.on(GetDetectorCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: ["guardduty:GetDetector"],
    });
    expect(r.detectors[0]).toMatchObject({ status: null, features: [], filters: 1, findings_fetched: 2 });
    expect(r.c6.status).toBe("PASS");
    expect(apisOf(pages)).not.toContain("guardduty:GetDetector");
    expect(apisOf(pages)).toContain("guardduty:GetFindings");
  });

  it("persistent throttling on an inventory list is PARTIAL(Throttled) with the errors counted and the rate cut", async () => {
    mockHappyPath(gd);
    gd.on(ListFiltersCommand).rejects(throttled());
    const { ctx, sink, clock } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    expect(r.receipt.errors).toContainEqual({ api: "guardduty:ListFilters", code: "ThrottlingException", count: 3 });
    expect(gd.commandCalls(GetFilterCommand)).toHaveLength(0);
    expect(r.detectors[0]).toMatchObject({ filters: null, ip_sets: 1, findings_fetched: 2 });
    expect(r.c6.status).toBe("PASS");
    expect(clock.sleeps.length).toBeGreaterThanOrEqual(2);
    expect(ctx.limiters.bucket(`guardduty/${ACCOUNT}/${HOME_REGION}`).currentRate).toBe(0.625);
  });

  it("a filter deleted between the listing and its read is an error entry on an OK receipt; the rest is read", async () => {
    mockHappyPath(gd);
    gd.on(GetFilterCommand).rejects(notFound("NotFoundException"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt).toMatchObject({
      status: "OK",
      next_token_exhausted: true,
      expected_actions_denied: [],
      errors: [{ api: "guardduty:GetFilter", code: "NotFoundException", count: 1 }],
    });
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(r.detectors[0]).toMatchObject({ filters: 1, ip_sets: 1, threat_intel_sets: 1, findings_fetched: 2 });
    expect(r.c6.status).toBe("PASS");
    expect(apisOf(pages)).not.toContain("guardduty:GetFilter");
    expect(apisOf(pages)).toContain("guardduty:GetIPSet");
  });

  it("persistent throttling on a per-entity read halts the rest of the scope: PARTIAL(Throttled), the remainder pages_skipped, C6 NA", async () => {
    mockHappyPath(gd);
    gd.on(GetIPSetCommand).rejects(throttled());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "Throttled",
      next_token_exhausted: false,
      pages_skipped: 1,
      errors: [{ api: "guardduty:GetIPSet", code: "ThrottlingException", count: 3 }],
    });
    expect(gd.commandCalls(GetIPSetCommand)).toHaveLength(3);
    expect(gd.commandCalls(GetThreatIntelSetCommand)).toHaveLength(0);
    expect(gd.commandCalls(GetFindingsStatisticsCommand)).toHaveLength(0);
    expect(gd.commandCalls(ListFindingsCommand)).toHaveLength(0);
    expect(apisOf(pages)).not.toContain("guardduty:ListThreatIntelSets");
    expect(r.detectors[0]).toMatchObject({
      filters: 1,
      ip_sets: 1,
      threat_intel_sets: null,
      statistics_total: null,
      findings_listed: null,
    });
    expect(r.c6).toMatchObject({ status: "NA", observed: { reason: "source_incomplete" } });
  });

  it("caps ListFindings at max_finding_pages per pass and reports the pages the statistics say were left unread", async () => {
    mockHappyPath(gd);
    gd.on(GetFindingsStatisticsCommand).callsFake((input: GetFindingsStatisticsCommandInput) =>
      isProbePass(input) || isArchivedPass(input) ? statisticsResponse(0) : statisticsResponse(120),
    );
    gd.on(ListFindingsCommand).callsFake((input: ListFindingsCommandInput) =>
      isProbePass(input) || isArchivedPass(input) ? { FindingIds: [] } : { FindingIds: hexIds(50), NextToken: "more" },
    );
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW, max_finding_pages: 1 });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "PaginationIncomplete",
      next_token_exhausted: false,
      pages_skipped: 2,
      errors: [],
    });
    expect(gd.commandCalls(ListFindingsCommand)).toHaveLength(3);
    expect(gd.commandCalls(GetFindingsCommand)).toHaveLength(1);
    expect(r.detectors[0]).toMatchObject({ statistics_total: 120, findings_listed: 50, findings_fetched: 50 });
    expect(r.c6).toMatchObject({ status: "PASS", observed: { statistics_total: 120, findings_listed: 50 } });
    expect(DEFAULT_MAX_FINDING_PAGES).toBe(20);

    // The same cap holds the probe and archived passes: a stub answering every pass alike is capped three times,
    // counted apart (added the archived pass).
    gd.on(GetFindingsStatisticsCommand).resolves(statisticsResponse(120));
    gd.on(ListFindingsCommand).resolves({ FindingIds: hexIds(50), NextToken: "more" });
    const again = await collectGuardDuty(makeCtx({ region: HOME_REGION }).ctx, deps, sink, {
      now: NOW,
      max_finding_pages: 1,
    });
    expect(again.receipt).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete", pages_skipped: 6 });
    expect(again.detectors[0]).toMatchObject({
      findings_listed: 50,
      probes_counted: 120,
      probes_listed: 50,
      probes_fetched: 50,
      archived_counted: 120,
      archived_listed: 50,
      archived_fetched: 50,
    });
    expect(again.c6).toMatchObject({ status: "PASS", observed: { statistics_total: 360, findings_listed: 150 } });
  });

  it("fetches findings in batches of at most 50 ids across every listed page", async () => {
    mockHappyPath(gd);
    gd.on(GetFindingsStatisticsCommand).callsFake((input: GetFindingsStatisticsCommandInput) =>
      isProbePass(input) || isArchivedPass(input) ? statisticsResponse(0) : statisticsResponse(60),
    );
    gd.on(ListFindingsCommand).callsFake((input: ListFindingsCommandInput) =>
      isProbePass(input) || isArchivedPass(input)
        ? { FindingIds: [] }
        : input.NextToken === undefined
          ? { FindingIds: hexIds(50), NextToken: "n2" }
          : { FindingIds: hexIds(10, 50) },
    );
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt).toMatchObject({ status: "OK", next_token_exhausted: true });
    const calls = gd.commandCalls(GetFindingsCommand).map((c) => c.args[0].input.FindingIds?.length);
    expect(calls).toEqual([50, 10]);
    expect(pages.filter((p) => p.source.api === "guardduty:GetFindings").map((p) => p.items)).toEqual([50, 10]);
    expect(r.detectors[0]).toMatchObject({ findings_listed: 60, findings_fetched: 60 });
    expect(r.c6).toMatchObject({ status: "PASS", observed: { statistics_total: 60, findings_listed: 60 } });
  });

  it("stops with BudgetExhausted when the account's call budget runs out", async () => {
    mockHappyPath(gd);
    const { ctx, sink } = makeCtx({ region: HOME_REGION, budget: { api_calls: new ApiCallBudget(3) } });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted", api_calls: 3 });
    expect(r.c6).toMatchObject({ status: "NA", observed: { reason: "source_incomplete" } });
  });

  it("reads the destination ARN only when told the ceiling carries DescribePublishingDestination", async () => {
    mockHappyPath(gd);
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectGuardDuty(ctx, deps, sink, { now: NOW, describe_destinations: true });
    expect(r.receipt.status).toBe("OK");
    expect(gd.commandCalls(DescribePublishingDestinationCommand)[0]?.args[0].input).toEqual({
      DetectorId: DETECTOR_ID,
      DestinationId: DESTINATION_ID,
    });
    expect(body(pages, "guardduty:DescribePublishingDestination")).toMatchObject({
      DetectorId: DETECTOR_ID,
      DestinationId: DESTINATION_ID,
      DestinationProperties: { DestinationArn: DESTINATION_ARN },
    });
    expect(apisOf(pages).indexOf("guardduty:DescribePublishingDestination")).toBe(
      apisOf(pages).indexOf("guardduty:ListPublishingDestinations") + 1,
    );
  });

  it("sums GroupedBySeverity, falls back to the deprecated CountBySeverity, and is null without either", () => {
    expect(
      statisticsTotal({ FindingStatistics: { GroupedBySeverity: [{ TotalFindings: 2 }, { TotalFindings: 3 }] } }),
    ).toBe(5);
    expect(statisticsTotal({ FindingStatistics: { GroupedBySeverity: [] } })).toBe(0);
    expect(statisticsTotal({ FindingStatistics: { CountBySeverity: { "7": 1, "8": 4 } } })).toBe(5);
    expect(statisticsTotal({ FindingStatistics: {} })).toBeNull();
    expect(statisticsTotal({})).toBeNull();
  });

  it("carries the EKS cluster name a finding is about, and nothing else out of EksClusterDetails", () => {
    const eks = projectFinding({
      Id: FINDING_ID,
      Type: "Discovery:Kubernetes/SuccessfulAnonymousAccess",
      Resource: {
        ResourceType: "EKSCluster",
        EksClusterDetails: {
          Name: "example-cluster",
          Arn: `arn:aws:eks:${HOME_REGION}:${ACCOUNT}:cluster/example-cluster`,
          Status: "ACTIVE",
          Tags: [{ Key: "owner", Value: "team-x" }],
        },
      } as FindingFields["Resource"],
    });
    expect(eks.Resource).toEqual({
      ResourceType: "EKSCluster",
      EksClusterDetails: { Name: "example-cluster" },
    });
    const text = JSON.stringify(eks);
    for (const dropped of ["Arn", "Status", "Tags", "team-x"]) expect(text.includes(dropped)).toBe(false);
  });

  it("omits EksClusterDetails entirely for a finding about anything else: an unrelated finding keeps the page it had", () => {
    expect(projectFinding({ Id: FINDING_ID, Resource: { ResourceType: "AccessKey" } }).Resource).toEqual({
      ResourceType: "AccessKey",
    });
    expect(projectFinding({ Id: FINDING_ID, Resource: { ResourceType: "EKSCluster" } }).Resource).toEqual({
      ResourceType: "EKSCluster",
    });
    const empty = { ResourceType: "EKSCluster", EksClusterDetails: { Name: "" } };
    expect(projectFinding({ Id: FINDING_ID, Resource: empty }).Resource).toEqual({ ResourceType: "EKSCluster" });
  });
});
