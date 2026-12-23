import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { type Case, readSnapshot } from "../console/model/cases.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { CaseIndex, type CaseIndexEntry } from "../model/case-index.js";
import { stateKeys } from "../model/index.js";
import {
  type Estate,
  HOME_REGION,
  HUB,
  makeOfflineEstate,
  NOTICE_PUBLISHED,
  TRAIL_ARN,
} from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { TICK_PERIOD_MS } from "./tick.js";

// The lane's five-minute ticks and the hourly change check decide the same open cases, each on what it read. A tick reads
// only the lane's last few minutes; the hourly reads a day of CloudTrail with every trail stop and start. Over the live
// shape (an hourly check opens an attack on a session that stops and restarts the trail; ticks, an hourly, more ticks,
// a no-op StartLogging between them) the case keeps, after every check, what the wider read decided: its status is never
// lowered by a tick, its starting point and first sighting stay, the trail gap is told on it once, nothing reads
// Blinded, and the case pages Under attack once, with one start time.

const MIN = 60_000;
const HOUR = 60 * MIN;
let serial = 0;
const uuid = () => `3c4d5e6f-7081-4a92-8ba3-${(++serial).toString(16).padStart(12, "0")}`;

const SESSION_KEY = "ASIAOPSSESSION000007";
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
      arn: `arn:aws:sts::${HUB}:assumed-role/ops-admin/ops`,
      accountId: HUB,
      accessKeyId: SESSION_KEY,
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

const TRAIL = { resources: [{ type: "AWS::CloudTrail::Trail", ARN: TRAIL_ARN, accountId: HUB }] };
const role = (at: number, name: string) =>
  call("CreateRole", "iam", at, {
    requestParameters: { roleName: name },
    responseElements: { role: { arn: `arn:aws:iam::${HUB}:role/${name}`, roleName: name } },
  });
const stop = (at: number) =>
  call("StopLogging", "cloudtrail", at, { requestParameters: { name: TRAIL_ARN }, ...TRAIL } as Partial<TrailEvent>);
const start = (at: number) =>
  call("StartLogging", "cloudtrail", at, { requestParameters: { name: TRAIL_ARN }, ...TRAIL } as Partial<TrailEvent>);
const dropRole = (at: number, name: string) =>
  call("DeleteRole", "iam", at, { requestParameters: { roleName: name } } as Partial<TrailEvent>);

const stamp = (ms: number) =>
  new Date(ms)
    .toISOString()
    .replace(/[-:]/gu, "")
    .replace(/\.\d{3}Z$/u, "Z");
const hourPath = (ms: number) => new Date(ms).toISOString().slice(0, 13).replace(/[-T]/gu, "/");

// The calls as the lane's drain persists them: one object, one line per call, under the state prefix's events/.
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
  const key = `wardensec/${LIVE_INSTANCE}/events/${hourPath(at)}/${stamp(at)}-0a0b0c${(serial % 256).toString(16).padStart(2, "0")}-0000.ndjson.gz`;
  estate.bucket.objects.set(key, gzipSync(Buffer.from(`${lines.join("\n")}\n`, "utf8")));
}

function indexOf(estate: Estate, profile: "full" | "log", run_id: string): CaseIndexEntry[] {
  const raw = estate.bucket.getJson(stateKeys.runCases({ instance_id: LIVE_INSTANCE, profile }, run_id));
  return raw === undefined || raw === null ? [] : CaseIndex.parse(raw).cases;
}

function shown(estate: Estate) {
  const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
  if (!read.ok) throw new Error(`snapshot: ${read.path}`);
  return read.value;
}

const text = (x: unknown) => JSON.stringify(x);
const gapLines = (c: Case) => c.could_not_check.filter((s) => text(s).includes("was off from"));

describe("the ticks and the hourly checks decide one open case without undoing each other", () => {
  it("an attack the hourly opens on a trail stop keeps its status, starting point, gap line and one page through ticks and hourlies", async () => {
    const estate = makeOfflineEstate();
    const pages: string[] = [];
    const collect = () => {
      for (const n of NOTICE_PUBLISHED) {
        const t = `${n.subject}\n${n.message}`;
        if (t.includes("Under attack")) pages.push(t);
      }
    };
    const fullScan = await liveRun(estate, 1);
    estate.clock.advance(HOUR);
    await liveRun(estate, 2, { again: true, profile: "log" });
    estate.clock.advance(HOUR);
    // The session makes a role, stops the trail for ninety seconds and starts it again; the hourly check reads it all.
    const t = estate.clock.now() - 20 * MIN;
    const history: TrailEvent[] = [role(t, "x1"), stop(t + MIN), start(t + MIN + 90_000)];
    estate.scenario.history = history;
    const hourly = await liveRun(estate, 3, { again: true, profile: "log" });
    collect();
    // the change check records the full scan whose held state it read, by id and start.
    const post = estate.bucket.getJson(
      stateKeys.post({ instance_id: LIVE_INSTANCE, profile: "log" }, hourly.run_id),
    ) as {
      full_baseline?: { run_id: string; started: string };
    } | null;
    expect(post?.full_baseline?.run_id).toBe(fullScan.run_id);
    const opened = indexOf(estate, "log", hourly.run_id).filter((c) => c.status === "active_attack");
    expect(opened).toHaveLength(1);
    const id = (opened[0] as CaseIndexEntry).case_id;
    const first = shown(estate).cases.find((c) => c.case_id === id) as Case;
    expect(first.status).toBe("active_attack");
    expect(gapLines(first)).toHaveLength(1);
    const origin = first.actors.filter((a) => a.role_in_case === "origin");
    expect(origin.length).toBeGreaterThan(0);
    const firstSeen = Object.fromEntries(first.actors.map((a) => [a.actor_id, a.first_seen]));
    const ref = id.slice(0, 8);
    expect(pages.filter((p) => p.includes(ref))).toHaveLength(1);

    // What must hold after every check, whichever kind ran last.
    const failures: string[] = [];
    const holds = (label: string, run_id: string, profile: "full" | "log") => {
      const live = shown(estate);
      const c = live.cases.find((x) => x.case_id === id);
      const entry = indexOf(estate, profile, run_id).find((x) => x.case_id === id);
      const check = (what: string, ok: boolean) => {
        if (!ok) failures.push(`${label}: ${what}`);
      };
      check("index keeps the attack", entry?.status === "active_attack");
      check("index keeps the opening", entry?.opened_at === first.opened_at);
      check("Now keeps the attack", c?.status === "active_attack");
      check("Now keeps the opening", c?.opened_at === first.opened_at);
      for (const a of origin) {
        const now = c?.actors.find((x) => x.actor_id === a.actor_id);
        check(`starting point ${a.actor_id} kept`, now !== undefined && now.role_in_case === "origin");
        check(`starting point ${a.actor_id} first seen kept`, now?.first_seen === firstSeen[a.actor_id]);
      }
      check("gap told once", c !== undefined && gapLines(c).length === 1);
      check(
        "no case reads Blinded",
        live.cases.every((x) => x.status === "closed" || x.phase !== "blind"),
      );
      check("Now does not read Blinded", live.now.state !== "blinded");
      const mine = pages.filter((p) => p.includes(ref));
      check("one Under attack page", mine.length === 1);
      const since = new Set(mine.map((p) => /Under attack since (\S+),/u.exec(p)?.[1]));
      check("one Under attack start", since.size === 1);
    };

    // Two ticks: the session deletes the role it made and calls StartLogging on a trail that is already logging.
    let n = 4;
    const tick = async (calls: readonly TrailEvent[]) => {
      estate.clock.advance(5 * MIN);
      history.push(...calls);
      if (calls.length > 0) drained(estate, calls);
      const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
      const r = await liveRun(estate, n, {
        again: true,
        profile: "log",
        tick: {
          mark,
          window: { from: mark - TICK_PERIOD_MS, to: mark },
          fresh: calls.length,
          last_triggered_mark: null,
        },
      });
      collect();
      holds(`tick ${n}`, r.run_id, "log");
      n += 1;
    };
    const hourlyCheck = async () => {
      estate.clock.advance(HOUR - 10 * MIN);
      const r = await liveRun(estate, n, { again: true, profile: "log" });
      collect();
      holds(`hourly ${n}`, r.run_id, "log");
      n += 1;
    };
    await tick([dropRole(estate.clock.now() + 4 * MIN, "x1"), start(estate.clock.now() + 4 * MIN + 1_000)]);
    await tick([]);
    await hourlyCheck();
    await tick([role(estate.clock.now() + 4 * MIN, "x2")]);
    await tick([start(estate.clock.now() + 4 * MIN)]);
    await hourlyCheck();
    expect(failures).toEqual([]);
  }, 900_000);
});
