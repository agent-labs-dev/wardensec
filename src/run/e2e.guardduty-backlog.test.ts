import {
  type Finding,
  type FindingCriteria,
  GetDetectorCommand,
  GetFindingsCommand,
  GetFindingsStatisticsCommand,
  GuardDutyClient,
  ListDetectorsCommand,
  ListFindingsCommand,
} from "@aws-sdk/client-guardduty";
import { mockClient } from "aws-sdk-client-mock";
import { expect, it } from "vitest";
import { accessDenied } from "../collectors/aws/__fixtures__/context.js";
import {
  DETECTOR_ID,
  detectorResponse,
  finding,
  statisticsResponse,
} from "../collectors/aws/__fixtures__/guardduty.js";
import { consoleHarness, VIEWER } from "../console/__fixtures__/signing.js";
import { readSnapshot } from "../console/model/cases.js";
import { guardDutyBoard } from "../console/model/guardduty.js";
import { eidFor, stateKeys } from "../model/index.js";
import { HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";

const OTHER_REGION = "eu-west-1";
const DAY = 86_400_000;
const MIN = 60_000;
const INSTANCE = "i-0abc1234def567890";
const REPEATED = "Behavior:EC2/TrafficVolumeUnusual!DNS";
const SEQUENCE = "AttackSequence:EC2/CompromisedInstance";
const PROBE = "Recon:EC2/PortProbeUnprotectedPort";

function listed(rows: readonly Finding[], region: string, criteria: FindingCriteria | undefined): Finding[] {
  const q = criteria?.Criterion;
  return rows
    .filter(
      (f) =>
        f.Region === region &&
        (q?.["service.archived"]?.Equals?.includes(String(f.Service?.Archived)) ?? true) &&
        (q?.type?.Equals?.includes(f.Type ?? "") ?? true) &&
        (f.Severity ?? 0) >= (q?.severity?.GreaterThanOrEqual ?? 0) &&
        (f.Severity ?? 0) < (q?.severity?.LessThan ?? 10) &&
        Date.parse(f.UpdatedAt ?? "") >= (q?.updatedAt?.GreaterThanOrEqual ?? 0),
    )
    .sort((a, b) => Date.parse(b.UpdatedAt ?? "") - Date.parse(a.UpdatedAt ?? ""));
}

function mockProvider(rows: readonly Finding[], deny: boolean) {
  const gd = mockClient(GuardDutyClient);
  const reads: { region: string; count: number; token?: string; criteria?: FindingCriteria }[] = [];
  gd.onAnyCommand().resolves({});
  gd.on(ListDetectorsCommand).callsFake(async (_i, client) => ({
    DetectorIds: [HOME_REGION, OTHER_REGION].includes(await client().config.region()) ? [DETECTOR_ID] : [],
  }));
  gd.on(GetDetectorCommand).resolves(detectorResponse());
  gd.on(GetFindingsStatisticsCommand).callsFake(async (i, client) =>
    statisticsResponse(listed(rows, await client().config.region(), i.FindingCriteria).length),
  );
  gd.on(ListFindingsCommand).callsFake(async (i, client) => {
    const region = await client().config.region();
    const all = listed(rows, region, i.FindingCriteria);
    reads.push({ region, count: all.length, token: i.NextToken, criteria: i.FindingCriteria });
    if (all.length <= 2) return { FindingIds: all.map((f) => f.Id) };
    // The second page repeats the last ID of the first. The detail response also repeats one row.
    return i.NextToken === undefined
      ? { FindingIds: all.slice(0, 2).map((f) => f.Id), NextToken: "page-2" }
      : { FindingIds: all.slice(1).map((f) => f.Id) };
  });
  gd.on(GetFindingsCommand).callsFake(async (i, client) => {
    const region = await client().config.region();
    if (deny && region === OTHER_REGION) throw accessDenied();
    const hits = rows.filter((f) => f.Region === region && i.FindingIds?.includes(f.Id ?? ""));
    return { Findings: region === HOME_REGION && hits.length > 1 ? [...hits, hits[0]] : hits };
  });
  return reads;
}

it("reconciles open severe GuardDuty backlog on the persisted full scan, with grouped native evidence and a denied reread", async () => {
  const estate = makeOfflineEstate({ signed: true });
  const now = estate.clock.now();
  const at = (t: number) => new Date(t).toISOString();
  const make = (n: number, region: string, severity: number, type: string, ago: number, archived = false) => {
    const id = n.toString(16).padStart(32, "0");
    return finding({
      Id: id,
      AccountId: HUB,
      Region: region,
      Arn: `arn:aws:guardduty:${region}:${HUB}:detector/${DETECTOR_ID}/finding/${id}`,
      Type: type,
      Severity: severity,
      CreatedAt: at(now - ago + MIN),
      UpdatedAt: at(now - ago + 2 * MIN),
      Title: "Sample provider title",
      Description: "Synthetic observation for the scanner fixture.",
      Resource: { ResourceType: "Instance", InstanceDetails: { InstanceId: INSTANCE } },
      Service: {
        ServiceName: "guardduty",
        DetectorId: DETECTOR_ID,
        Archived: archived,
        Count: 1,
        EventFirstSeen: at(now - ago - MIN),
        EventLastSeen: at(now - ago),
      },
    });
  };
  const sequence = make(1, HOME_REGION, 9, SEQUENCE, 14 * DAY);
  const repeated = [2, 3, 4].map((n) => make(n, HOME_REGION, 8, REPEATED, (14 - n) * DAY));
  // Same subject and native type in another Region, where this is a recent standalone triage record.
  const recent = make(5, OTHER_REGION, 8, REPEATED, 45 * MIN);
  const archived = make(6, HOME_REGION, 8, REPEATED, 70 * MIN, true);
  const oldArchive = make(7, HOME_REGION, 9, SEQUENCE, 16 * DAY, true);
  const recentProbe = make(8, OTHER_REGION, 4, PROBE, 60 * MIN);
  const rows = [sequence, ...repeated, recent, archived, oldArchive, recentProbe];
  let reads: ReturnType<typeof mockProvider> = [];
  const run = (n: number, denied = false) =>
    liveRun(estate, n, {
      again: n > 1,
      around: (stages) => {
        reads = mockProvider(rows, denied);
        return stages;
      },
    });
  const first = await run(1);
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true });
  h.clock.now = new Date(estate.clock.now());
  const persisted = await h.state.getFindings(first.run_id);
  const board = await h.state.getDashboardRunInput(first.run_id);
  const manifest = await h.state.getManifest(first.run_id);
  if (persisted === null || board === null || manifest === null)
    throw Error("The full scan did not persist its board and evidence.");
  const receipts = manifest.coverage.receipts.filter(
    (r) => r.collector === "guardduty" && [HOME_REGION, OTHER_REGION].includes(r.region ?? ""),
  );
  expect(receipts.map((r) => [r.region, r.status])).toEqual(
    expect.arrayContaining([
      [HOME_REGION, "OK"],
      [OTHER_REGION, "OK"],
    ]),
  );
  for (const [region, n] of [
    [HOME_REGION, 4],
    [OTHER_REGION, 1],
  ] as const) {
    const receipt = receipts.find((r) => r.region === region);
    expect(receipt?.controls.find((c) => c.control_id === "C6")?.observed).toMatchObject({
      open_severe_counted: n,
      open_severe_listed: n,
      open_severe_fetched: n,
    });
    expect(
      reads.some((r) => r.region === region && r.count === n && r.criteria?.Criterion?.updatedAt === undefined),
    ).toBe(true);
  }
  expect(reads.some((r) => r.region === HOME_REGION && r.token === "page-2")).toBe(true);
  const native = persisted.findings.filter((f) => f.rule_id === "V-019" && f.facts.check === "GD_SEVERE");
  expect(native).toHaveLength(5);
  const nativeRow = (raw: Finding) => native.find((f) => f.facts.native_id === raw.Id);
  for (const raw of [sequence, ...repeated, recent]) {
    const f = nativeRow(raw);
    const archivedActivity = raw !== recent;
    expect(f).toMatchObject({
      account: HUB,
      region: raw.Region,
      severity: { assigned: raw === sequence ? "critical" : "high" },
      facts: {
        native_id: raw.Id,
        native_account: HUB,
        native_region: raw.Region,
        native_open: true,
        native_created_at: raw.CreatedAt,
        native_updated_at: raw.UpdatedAt,
        native_first_activity: raw.Service?.EventFirstSeen,
        native_last_activity: raw.Service?.EventLastSeen,
        ...(archivedActivity ? { before_install: true, native_backlog: true } : {}),
      },
      evidence: [{ ref: eidFor("guardduty.finding", HUB, raw.Region ?? "", raw.Id ?? "") }],
    });
    if (f === undefined) throw Error("The native record was absent.");
    const row = board.findings.find((row) => row.fid === f.finding_id);
    expect(row?.severity).toBe(f.severity.assigned);
    if (archivedActivity) expect(row?.observed).toContain("GuardDuty backlog.");
  }
  expect(persisted.findings.find((f) => f.facts.native_id === archived.Id)?.facts.check).toBe("GD_ARCHIVED");
  expect(first.artifacts.evidence.some((r) => r.volatile.Id === oldArchive.Id)).toBe(false);
  expect(first.artifacts.evidence.some((r) => r.volatile.Id === recentProbe.Id)).toBe(true);

  const scan = await h.get(VIEWER, "/findings?rule=V-019");
  expect(scan.status).toBe(200);
  const { parity } = guardDutyBoard(board, persisted.findings, manifest);
  for (const [region, n] of [
    [HOME_REGION, 4],
    [OTHER_REGION, 1],
  ] as const) {
    expect(parity.find((row) => row.region === region)).toMatchObject({
      counted: n,
      listed: n,
      fetched: n,
      triaged: n,
      complete: true,
    });
  }
  expect(scan.body).toContain("GuardDuty · 5 open findings of severity 7 or above");
  expect(scan.body).not.toContain("Provider count");
  // The secret check withholds this provider type, so the row says it in plain words and shows no type at all.
  expect(scan.body).not.toContain(REPEATED);
  expect(scan.body).toContain(": GuardDuty says that something is wrong here.");
  expect(scan.body).toContain("From GuardDuty, not confirmed by Warden");
  // One of the three alerts of one type is the row. The other two stand below it, each with its own link.
  const fold = /<summary>&nbsp;2 more alerts of this type<\/summary>([\s\S]*?)<\/details>/.exec(scan.body)?.[1] ?? "";
  const alike = repeated.map((raw) => nativeRow(raw)?.finding_id);
  const below = alike.filter((id) => fold.includes(`href="/${id}"`));
  expect(below).toHaveLength(2);
  for (const id of [alike.find((x) => !below.includes(x)), nativeRow(recent)?.finding_id]) {
    expect(fold).not.toContain(`href="/${id}"`);
    expect(scan.body).toContain(`<a href="/${id}" class="row`);
  }
  const older = nativeRow(sequence);
  const fresh = nativeRow(recent);
  if (older === undefined || fresh === undefined) throw Error("Missing GuardDuty triage links.");
  const detail = await h.get(VIEWER, `/${older.finding_id}`);
  expect(detail.status).toBe(200);
  for (const fragment of [
    "Critical",
    "Backlog",
    "<dt>Native type</dt><dd>Value withheld by the secret check.</dd>",
    sequence.Id,
    sequence.CreatedAt,
    sequence.Service?.EventLastSeen,
  ]) {
    expect(detail.body).toContain(fragment);
  }
  expect(detail.body).not.toContain(SEQUENCE);
  const recentPage = await h.get(VIEWER, `/${fresh.finding_id}`);
  expect(recentPage.body).toContain("Recent activity");
  expect(board.findings.find((row) => row.fid === fresh.finding_id)?.observed).toContain("Recent activity");
  const live = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
  if (!live.ok) throw Error("Missing persisted case snapshot.");
  const nativeLinks = new Set(live.value.cases.flatMap((c) => c.findings));
  expect(native.filter((f) => f.facts.native_backlog === true).every((f) => !nativeLinks.has(f.finding_id))).toBe(true);
  const recentCase = live.value.cases.find((c) => c.findings.includes(fresh.finding_id));
  expect(recentCase?.status).toBe("suspected");
  expect(live.value.cases.some((c) => c.status === "active_attack")).toBe(false);
  h.deps.live = { version: () => Promise.resolve(live.value.version), snapshot: () => Promise.resolve(live.value) };
  const cases = await h.get(VIEWER, "/cases");
  expect(cases.status).toBe(200);
  expect(cases.body).toContain(`/c/${recentCase?.case_id}`);

  estate.clock.advance(2 * MIN);
  const denied = await run(2, true);
  h.clock.now = new Date(estate.clock.now());
  const partial = await h.state.getFindings(denied.run_id);
  expect(partial?.findings.find((f) => f.finding_id === fresh.finding_id)).toMatchObject({
    state: "UNOBSERVED",
    severity: { assigned: "high" },
  });
  expect(partial?.findings.find((f) => f.finding_id === older.finding_id)?.state).not.toBe("UNOBSERVED");
  const gaps = await h.get(VIEWER, "/findings?rule=V-019");
  expect(gaps.body).toContain(
    `<td>${OTHER_REGION}</td><td>1</td><td>1</td><td>0</td><td>0</td><td>Read incomplete</td>`,
  );
  const held = await h.get(VIEWER, `/${fresh.finding_id}`);
  expect(held.status).toBe(200);
  expect(held.body).toContain("carried from the previous read");
  expect(held.body).toContain(recent.Id);
}, 120_000);
