import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { readSnapshot } from "../console/model/cases.js";
import { renderFinding } from "../console/pages/finding.js";
import { findingRow } from "../console/pages/findings.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { type InstanceId, type RunId, stateKeys } from "../model/index.js";
import { RunContain } from "../model/run-contain.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import { StateStore } from "../state/s3.js";
import { type Estate, HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { TICK_PERIOD_MS } from "./tick.js";

// A finding names what its event names for as long as it is open. A session makes a role and sets an expiry rule on a
// bucket; an hourly check files both and names them. Later checks hold the rows again: an hourly whose read is partly
// capped, and a change check a tick started, which reads only the lane and carries the rows it did not see. Each board
// still names the role, the bucket and the session; the containment offer stays while the role is there, and once a
// read holds the role's deletion the page says so instead of offering it.

const MIN = 60_000;
const HOUR = 60 * MIN;
const TIMEOUT = 600_000;
const ROLE = "wd-c2-target";
const ROLE_ARN = `arn:aws:iam::${HUB}:role/${ROLE}`;
const BUCKET = "orders-archive-0001";
const SESSION = `arn:aws:sts::${HUB}:assumed-role/ops-admin/ops`;
let serial = 0;
const uuid = () => `5e6f7081-92a3-4b4c-9d5e-${(++serial).toString(16).padStart(12, "0")}`;

function call(name: string, source: string, at: number, extra: Partial<TrailEvent> = {}): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: uuid(),
    eventTime: new Date(at).toISOString(),
    eventName: name,
    eventSource: `${source}.amazonaws.com`,
    awsRegion: HOME_REGION,
    readOnly: false,
    sourceIPAddress: "203.0.113.9",
    userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: HUB,
    userIdentity: {
      type: "AssumedRole",
      principalId: "AROAEXAMPLEOPS:ops",
      arn: SESSION,
      accountId: HUB,
      accessKeyId: "ASIAOPSSESSION000011",
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: "AROAEXAMPLEOPS",
          arn: `arn:aws:iam::${HUB}:role/ops-admin`,
          accountId: HUB,
          userName: "ops-admin",
        },
        attributes: { creationDate: new Date(at).toISOString(), mfaAuthenticated: "false" },
      },
    },
    requestParameters: {},
    responseElements: null,
    ...extra,
  } as TrailEvent;
}

const makeRole = (at: number, id = "AROAEXAMPLETARGET001") =>
  call("CreateRole", "iam", at, {
    requestParameters: { roleName: ROLE },
    responseElements: { role: { arn: ROLE_ARN, roleName: ROLE, roleId: id } },
  });
const dropRole = (at: number) => call("DeleteRole", "iam", at, { requestParameters: { roleName: ROLE } });
const expiry = (at: number) =>
  call("PutBucketLifecycleConfiguration", "s3", at, {
    requestParameters: {
      bucketName: BUCKET,
      LifecycleConfiguration: { Rule: [{ Expiration: { Days: 1 }, Status: "Enabled", ID: "expire-all" }] },
    },
    resources: [{ type: "AWS::S3::Bucket", ARN: `arn:aws:s3:::${BUCKET}`, accountId: HUB }],
  } as Partial<TrailEvent>);

const stamp = (ms: number) =>
  new Date(ms)
    .toISOString()
    .replace(/[-:]/gu, "")
    .replace(/\.\d{3}Z$/u, "Z");
const hourPath = (ms: number) => new Date(ms).toISOString().slice(0, 13).replace(/[-T]/gu, "/");

// The calls as the lane's drain persists them: one object, one line per call.
function drained(estate: Estate, calls: readonly TrailEvent[]): void {
  const at = estate.clock.now() - MIN;
  const lines = calls.map((e, i) => {
    const p = parseLaneMessage(
      JSON.stringify({
        version: "0",
        id: uuid(),
        "detail-type": "AWS API Call via CloudTrail",
        source: `aws.${e.eventSource.split(".")[0]}`,
        account: HUB,
        time: e.eventTime,
        region: HOME_REGION,
        resources: [],
        detail: e,
      }),
      { accounts: new Set([HUB]), regions: new Set([HOME_REGION]) },
    );
    if (!p.ok) throw new Error(`fixture rejected: ${p.reason}`);
    return objectLine(p.event, { queue: "lane", messageId: `m-${serial}-${i}` });
  });
  const key = `wardensec/${LIVE_INSTANCE}/events/${hourPath(at)}/${stamp(at)}-0a0b0d${(serial % 256).toString(16).padStart(2, "0")}-0000.ndjson.gz`;
  estate.bucket.objects.set(key, gzipSync(Buffer.from(`${lines.join("\n")}\n`, "utf8")));
}

type Row = DashboardInput["findings"][number];
type Run = Awaited<ReturnType<typeof liveRun>>;

async function boardOf(estate: Estate, r: Run) {
  const store = new StateStore({
    s3: estate.bucket.client,
    bucket: "unused",
    instance_id: LIVE_INSTANCE as InstanceId,
  });
  return await store.withProfile("log").getDashboardRunInput(r.run_id as RunId);
}

function containOf(estate: Estate, r: Run) {
  const key = stateKeys.runContain({ instance_id: LIVE_INSTANCE, profile: "log" } as never, r.run_id as RunId);
  const bytes = estate.bucket.objects.get(key);
  return bytes === undefined ? null : RunContain.parse(JSON.parse(Buffer.from(bytes).toString("utf8")));
}

const names = (row: Row | undefined) => (row?.resources ?? []).map((r) => r.name ?? "-");
const created = (rows: readonly Row[]) => rows.find((x) => x.rule_id === "V-003" && x.title === "IAM role created");
const expired = (rows: readonly Row[]) =>
  rows.find((x) => x.rule_id === "V-027" && x.title.startsWith("Lifecycle rule set to expire"));

function caseText(estate: Estate): string {
  const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
  if (!read.ok) throw new Error(`snapshot: ${read.path}`);
  return JSON.stringify(read.value.cases);
}

// The run a tick started over the lane's last window: it reads only that window and carries what it did not see.
async function tickCheck(estate: Estate, index: number, calls: readonly TrailEvent[]): Promise<Run> {
  estate.clock.advance(5 * MIN);
  if (calls.length > 0) drained(estate, calls);
  const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
  return await liveRun(estate, index, {
    again: true,
    profile: "log",
    tick: { mark, window: { from: mark - TICK_PERIOD_MS, to: mark }, fresh: calls.length, last_triggered_mark: null },
  });
}

// The write, the hourly check that files and names it, and a later hourly whose read is partly capped.
async function namedDay(o: { deleted: boolean }) {
  const estate = makeOfflineEstate();
  await liveRun(estate, 1);
  estate.clock.advance(HOUR / 4);
  await liveRun(estate, 2, { again: true, profile: "log" });
  estate.clock.advance((3 * HOUR) / 4);
  const t = estate.clock.now() - 20 * MIN;
  const history: TrailEvent[] = [makeRole(t), expiry(t + 8_000)];
  estate.scenario.history = history;
  const first = await liveRun(estate, 3, { again: true, profile: "log" });
  estate.clock.advance(HOUR);
  // AssumeRole past its page cap: the read ends PARTIAL, as on a busy live day. The role is deleted after the end of
  // this read and before the check starts: the deletion reaches a later read.
  estate.scenario.flooded = { names: ["AssumeRole"], everyMs: 5_000, pageCostMs: 3_000 };
  const deleted = dropRole(estate.clock.now() - 2 * MIN);
  if (o.deleted) history.push(deleted);
  const partial = await liveRun(estate, 4, { again: true, profile: "log" });
  return { estate, history, first, partial, deleted };
}

const homeRead = (r: Run) =>
  r.artifacts.receipts.find(
    (x) => x.collector === "cloudtrail-events" && x.account === HUB && x.region === HOME_REGION,
  );
const targetArns = (estate: Estate, r: Run, fid: string | undefined) =>
  (containOf(estate, r)?.findings.find((x) => x.finding_id === fid)?.targets ?? [])
    .map((t) => (t.cloud === "aws" ? t.arn : t.cluster_arn))
    .sort();
const goneOf = (estate: Estate, r: Run, fid: string | undefined) =>
  containOf(estate, r)?.findings.find((x) => x.finding_id === fid)?.gone ?? [];
const OPS_ROLE = `arn:aws:iam::${HUB}:role/ops-admin`;
const pinOf = (estate: Estate, r: Run, fid: string | undefined) =>
  containOf(estate, r)
    ?.findings.find((x) => x.finding_id === fid)
    ?.targets.flatMap((t) => ("unique_id" in t && t.arn === ROLE_ARN ? [t.unique_id] : []))[0];

describe("a finding a change check filed keeps its names on every later board", () => {
  it(
    "names the role, the bucket and the session after a capped hourly and a tick's check, and says the role was deleted",
    async () => {
      const { estate, first, partial, deleted } = await namedDay({ deleted: true });
      expect(homeRead(partial)?.status).toBe("PARTIAL");
      // The partial read ends before the deletion: it holds the role's creation, not its deletion.
      expect(partial.artifacts.events.map((e) => e.event_name)).toContain("CreateRole");
      expect(partial.artifacts.events.map((e) => e.event_name)).not.toContain("DeleteRole");
      const tick = await tickCheck(estate, 5, [deleted]);
      const boards = [
        ["hourly", await boardOf(estate, first)],
        ["capped hourly", await boardOf(estate, partial)],
        ["tick's check", await boardOf(estate, tick)],
      ] as const;
      for (const [label, board] of boards) {
        const rows = board?.findings ?? [];
        expect(names(created(rows)).sort(), label).toEqual([ROLE_ARN, SESSION].sort());
        expect(created(rows)?.observed, label).toContain(ROLE_ARN);
        expect(created(rows)?.observed, label).toContain(SESSION);
        expect(names(expired(rows)).sort(), label).toEqual([BUCKET, SESSION].sort());
        for (const row of [created(rows), expired(rows)])
          expect(findingRow(row as Row).replace(/<[^>]*>/g, " "), label).not.toMatch(HANDLE);
      }
      // Each board leads with the role the session made, the session after it.
      for (const [label, board] of boards)
        expect(names(created(board?.findings ?? [])), label).toEqual([ROLE_ARN, SESSION]);
      expect(caseText(estate)).toContain(ROLE);
      const fid = created(boards[2][1]?.findings ?? [])?.fid;
      expect(targetArns(estate, partial, fid)).toEqual([OPS_ROLE, ROLE_ARN]);
      // The tick's lane read holds the deletion: the role leaves the offer, said with when and by whom.
      expect(targetArns(estate, tick, fid)).toEqual([OPS_ROLE]);
      expect(goneOf(estate, tick, fid)).toEqual([
        { arn: ROLE_ARN, type: "iam.role", why: "deleted", at: deleted.eventTime, by: SESSION },
      ]);
    },
    TIMEOUT,
  );

  it(
    "keeps the offer for a role still there through the capped hourly and the tick's check",
    async () => {
      const { estate, partial } = await namedDay({ deleted: false });
      const tick = await tickCheck(estate, 5, []);
      const board = await boardOf(estate, tick);
      const fid = created(board?.findings ?? [])?.fid;
      expect(names(created(board?.findings ?? []))).toEqual([ROLE_ARN, SESSION]);
      expect(targetArns(estate, partial, fid)).toEqual([OPS_ROLE, ROLE_ARN]);
      expect(targetArns(estate, tick, fid)).toEqual([OPS_ROLE, ROLE_ARN]);
      expect(goneOf(estate, tick, fid)).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "never takes a role made again under the same name for the first: its own finding offers it, the first does not",
    async () => {
      const { estate, partial } = await namedDay({ deleted: false });
      const again = makeRole(estate.clock.now() + 2 * MIN, "AROAEXAMPLETARGET002");
      const tick = await tickCheck(estate, 5, [dropRole(estate.clock.now() + MIN), again]);
      const rows = (await boardOf(estate, tick))?.findings ?? [];
      const all = rows.filter((x) => x.rule_id === "V-003" && x.title === "IAM role created");
      expect(all).toHaveLength(2);
      const firstFid = created((await boardOf(estate, partial))?.findings ?? [])?.fid;
      const second = all.find((x) => x.fid !== firstFid);
      for (const row of all) expect(names(row).sort()).toEqual([ROLE_ARN, SESSION].sort());
      const made = { arn: ROLE_ARN, type: "iam.role", why: "again", at: again.eventTime, by: SESSION };
      expect(targetArns(estate, tick, firstFid)).toEqual([OPS_ROLE]);
      expect(goneOf(estate, tick, firstFid)).toEqual([made]);
      // Each finding's role is pinned to the id AWS gave it at its own creation.
      expect(pinOf(estate, partial, firstFid)).toBe("AROAEXAMPLETARGET001");
      expect(targetArns(estate, tick, second?.fid)).toEqual([OPS_ROLE, ROLE_ARN]);
      expect(pinOf(estate, tick, second?.fid)).toBe("AROAEXAMPLETARGET002");
      expect(goneOf(estate, tick, second?.fid)).toEqual([]);
      // The next hourly's read holds the first creation and neither the deletion nor the second creation: it files the
      // first finding again, and keeps the role out of its offer.
      estate.clock.advance(HOUR);
      const hourly = await liveRun(estate, 6, { again: true, profile: "log" });
      expect(hourly.artifacts.events.map((e) => e.event_name)).not.toContain("DeleteRole");
      expect(targetArns(estate, hourly, firstFid)).toEqual([OPS_ROLE]);
      expect(goneOf(estate, hourly, firstFid)).toEqual([made]);
    },
    TIMEOUT,
  );
});

// The benchmark's writes as CloudTrail records them, each by the administrator's session, read by a check a tick started.
const KEY = `arn:aws:kms:${HOME_REGION}:${HUB}:key/8a82641a-0f3e-4c1a-9d2b-5e6f70819203`;
const GRANTEE = `arn:aws:iam::${HUB}:role/bench-grantee`;
const ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess";
const benchWrites = (at: number): TrailEvent[] => [
  call("UpdateAssumeRolePolicy", "iam", at, {
    requestParameters: {
      roleName: "bench-trusting",
      policyDocument: JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Principal: { AWS: "arn:aws:iam::444455556666:root" }, Action: "sts:AssumeRole" },
        ],
      }),
    },
  }),
  call("CreateGrant", "kms", at + 1_000, {
    requestParameters: { keyId: KEY, granteePrincipal: GRANTEE, operations: ["Sign", "Verify"] },
    responseElements: { grantId: "0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c", keyId: KEY },
    resources: [{ accountId: HUB, type: "AWS::KMS::Key", ARN: KEY }],
  } as Partial<TrailEvent>),
  call("AttachUserPolicy", "iam", at + 2_000, { requestParameters: { userName: "bench-user", policyArn: ADMIN } }),
  call("AddRoleToInstanceProfile", "iam", at + 3_000, {
    requestParameters: { instanceProfileName: "bench-profile", roleName: "bench-host" },
  }),
  call("AttachRolePolicy", "iam", at + 4_000, { requestParameters: { roleName: "bench-host", policyArn: ADMIN } }),
];

const HANDLE = /(?<![\w-])(res|user|STR)[-#]\d+(?![\w-])/;

describe("a finding names what the write it cites names", () => {
  // One estate for the three: the writes, read by a check a tick started.
  let read: Promise<{ rows: Row[]; board: DashboardInput }> | null = null;
  const benchDay = () => {
    read ??= (async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });
      estate.clock.advance(HOUR / 4);
      const tick = await tickCheck(estate, 3, benchWrites(estate.clock.now() + MIN));
      const board = (await boardOf(estate, tick)) as DashboardInput;
      return { rows: board.findings, board };
    })();
    return read;
  };

  it(
    "names the role a trust edit names, before its caller",
    async () => {
      const { rows } = await benchDay();
      const trust = rows.find((x) => x.rule_id === "V-009" && x.title === "Role trust policy updated");
      expect(names(trust)).toEqual([`arn:aws:iam::${HUB}:role/bench-trusting`, SESSION]);
    },
    TIMEOUT,
  );

  it(
    "names the key and the grantee a signing grant names, before its caller",
    async () => {
      const { rows } = await benchDay();
      const grant = rows.find((x) => x.rule_id === "V-006" && x.title.startsWith("Grant created"));
      expect(names(grant)).toEqual([KEY, GRANTEE, SESSION]);
    },
    TIMEOUT,
  );

  it(
    "prints no handle on any row of Findings or any finding page",
    async () => {
      const { rows, board } = await benchDay();
      const text = (html: string) => html.replace(/<[^>]*>/g, " ");
      for (const row of rows) {
        expect(row.resources.map((r) => r.name ?? "").join(" "), row.title).not.toMatch(HANDLE);
        expect(text(findingRow(row)), row.title).not.toMatch(HANDLE);
        const page = renderFinding({ board, finding: row, runs: [], role: "viewer", intent: null, now: new Date() });
        expect(text(page.body), row.title).not.toMatch(HANDLE);
      }
    },
    TIMEOUT,
  );
});
