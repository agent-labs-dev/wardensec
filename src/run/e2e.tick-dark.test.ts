import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { type Case, readSnapshot } from "../console/model/cases.js";
import { caseBody } from "../console/pages/case.js";
import { casesBody } from "../console/pages/cases.js";
import { trailBackOf } from "../console/pages/finding.js";
import type { BoardFinding } from "../console/pages/findings.js";
import { liveSections, needsSection } from "../console/pages/now.js";
import { dateTimeWords } from "../console/words/when.js";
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

// A trail that went dark under an hourly check and comes back: the check that reads the start says so on every open
// case the window overlaps. An hourly check opens an attack case and a second open case; the next hourly reads a trail
// stop with no start (both cases Blinded, one notice each); a tick with nothing new keeps them Blinded; the tick that
// reads the start clears it and tells the closed window on both; a tick that reads a stop and its start tells that
// window on both; the next hourly holds all of it.

const MIN = 60_000;
const HOUR = 60 * MIN;
let serial = 0;
const uuid = () => `5e6f7081-92a3-4b4c-8d5e-${(++serial).toString(16).padStart(12, "0")}`;

interface Who {
  readonly key: string;
  readonly role: string;
  readonly session: string;
  readonly ip: string;
  readonly agent: string;
}
const OPS: Who = {
  key: "ASIAOPSSESSION000009",
  role: "ops-admin",
  session: "ops",
  ip: "203.0.113.9",
  agent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
};
const COST: Who = {
  key: "ASIACOSTSESSION00002",
  role: "cost-reporter",
  session: "cost",
  ip: "192.0.2.77",
  agent: "aws-sdk-go-v2/1.30.0 os/linux",
};
const DEV: Who = {
  key: "ASIADEVSESSION000004",
  role: "dev-builder",
  session: "dev",
  ip: "198.51.100.23",
  agent: "Boto3/1.34.0 Python/3.12.1 Linux/6.1",
};

function call(who: Who, name: string, source: string, at: number, extra: Partial<TrailEvent> = {}): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: uuid(),
    eventTime: new Date(at).toISOString(),
    eventName: name,
    eventSource: `${source}.amazonaws.com`,
    awsRegion: HOME_REGION,
    readOnly: false,
    sourceIPAddress: who.ip,
    userAgent: who.agent,
    recipientAccountId: HUB,
    userIdentity: {
      type: "AssumedRole",
      principalId: `AROAEXAMPLE${who.session.toUpperCase()}:${who.session}`,
      arn: `arn:aws:sts::${HUB}:assumed-role/${who.role}/${who.session}`,
      accountId: HUB,
      accessKeyId: who.key,
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: `AROAEXAMPLE${who.session.toUpperCase()}`,
          arn: `arn:aws:iam::${HUB}:role/${who.role}`,
          accountId: HUB,
          userName: who.role,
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
const role = (who: Who, at: number, name: string) =>
  call(who, "CreateRole", "iam", at, {
    requestParameters: { roleName: name },
    responseElements: { role: { arn: `arn:aws:iam::${HUB}:role/${name}`, roleName: name } },
  });
const stop = (at: number) =>
  call(OPS, "StopLogging", "cloudtrail", at, {
    requestParameters: { name: TRAIL_ARN },
    ...TRAIL,
  } as Partial<TrailEvent>);
const start = (at: number) =>
  call(OPS, "StartLogging", "cloudtrail", at, {
    requestParameters: { name: TRAIL_ARN },
    ...TRAIL,
  } as Partial<TrailEvent>);
// The same trail's start, named by its bare name as the console and the CLI send it.
const startByName = (at: number) =>
  call(OPS, "StartLogging", "cloudtrail", at, { requestParameters: { name: TRAIL_ARN.split("/")[1] } });
// The attacker's own trail in the same region, made and started; and a start that names no trail.
const DECOY = "audit-copy";
const decoyTrail = (at: number) =>
  call(OPS, "CreateTrail", "cloudtrail", at, {
    requestParameters: { name: DECOY, s3BucketName: "bucket-copy" },
    responseElements: { name: DECOY, trailARN: TRAIL_ARN.replace("org-trail", DECOY) },
  } as Partial<TrailEvent>);
const decoyStart = (at: number) =>
  call(OPS, "StartLogging", "cloudtrail", at, { requestParameters: { name: DECOY } } as Partial<TrailEvent>);
const namelessStart = (at: number) =>
  call(OPS, "StartLogging", "cloudtrail", at, { requestParameters: {} } as Partial<TrailEvent>);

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
        region: e.awsRegion ?? HOME_REGION,
        resources: [],
        detail: e,
      }),
      { accounts: new Set([HUB]), regions: new Set([HOME_REGION, e.awsRegion ?? HOME_REGION]) },
    );
    if (!p.ok) throw new Error(`fixture rejected: ${p.reason}`);
    return objectLine(p.event, { queue: "lane", messageId: `m-${serial}-${i}` });
  });
  const key = `wardensec/${LIVE_INSTANCE}/events/${hourPath(at)}/${stamp(at)}-0b0c0d${(serial % 256).toString(16).padStart(2, "0")}-0000.ndjson.gz`;
  estate.bucket.objects.set(key, gzipSync(Buffer.from(`${lines.join("\n")}\n`, "utf8")));
}

function indexOfProfile(estate: Estate, profile: "full" | "log", run_id: string): CaseIndexEntry[] {
  const raw = estate.bucket.getJson(stateKeys.runCases({ instance_id: LIVE_INSTANCE, profile }, run_id));
  return raw === undefined || raw === null ? [] : CaseIndex.parse(raw).cases;
}

function indexOf(estate: Estate, run_id: string): CaseIndexEntry[] {
  const raw = estate.bucket.getJson(stateKeys.runCases({ instance_id: LIVE_INSTANCE, profile: "log" }, run_id));
  return raw === undefined || raw === null ? [] : CaseIndex.parse(raw).cases;
}

function shown(estate: Estate) {
  const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
  if (!read.ok) throw new Error(`snapshot: ${read.path}`);
  return read.value;
}

const text = (x: unknown) => JSON.stringify(x);
const gapLines = (c: Case | undefined) =>
  (c?.could_not_check ?? []).filter((s) => text(s).includes("was off from")).map(text);
const hhmm = (ms: number) => new Date(ms).toISOString().slice(11, 16);

describe("a trail that went dark under an hourly check is back at the next check that reads its start", () => {
  it("every open case it overlaps clears Blinded and tells the closed window, at that check, through ticks and hourlies", async () => {
    const estate = makeOfflineEstate();
    let mails: string[] = [];
    const collect = () => {
      mails = NOTICE_PUBLISHED.map((n) => `${n.subject}\n${n.message}`);
    };
    await liveRun(estate, 1);
    estate.clock.advance(HOUR);
    await liveRun(estate, 2, { again: true, profile: "log" });
    estate.clock.advance(HOUR);
    // The attacker's session makes a role and stops the trail for ninety seconds; a second session makes a role of its
    // own. The hourly check reads it all: an attack case and a second open case, the window told on both.
    const t = estate.clock.now() - 20 * MIN;
    const history: TrailEvent[] = [
      role(DEV, t - 5 * MIN, "y1"),
      role(OPS, t, "x1"),
      stop(t + MIN),
      start(t + MIN + 90_000),
    ];
    estate.scenario.history = history;
    const hourly = await liveRun(estate, 3, { again: true, profile: "log" });
    collect();
    const opened = indexOf(estate, hourly.run_id).filter((c) => c.status !== "closed");
    const attack = opened.find((c) => c.status === "active_attack");
    expect(attack).toBeDefined();
    const id = (attack as CaseIndexEntry).case_id;
    const devActor = (c: Case) =>
      c.actors.some((a) => text(a.value).includes(DEV.session) || text(a.value).includes(DEV.role));
    const second = shown(estate).cases.find((c) => c.case_id !== id && c.status !== "closed" && devActor(c));
    expect(second).toBeDefined();
    const other = (second as Case).case_id;
    const ids = [id, other];
    const firstGap = hhmm(t + MIN);
    for (const c of ids) expect(gapLines(shown(estate).cases.find((x) => x.case_id === c))).toHaveLength(1);

    const failures: string[] = [];
    const blindedMails = (c: string) => mails.filter((m) => m.includes("Blinded") && m.includes(c.slice(0, 8)));
    // After each check: the phase and the dark list on both cases, in the index and on Now; the gap lines on both
    // cases; Now's state; the Blinded notices this check sent.
    const holds = (
      label: string,
      run_id: string,
      want: { blind: boolean; gaps: readonly string[]; blindedNow: number; since?: string },
    ) => {
      const live = shown(estate);
      const check = (what: string, ok: boolean) => {
        if (!ok) failures.push(`${label}: ${what}`);
      };
      for (const c of ids) {
        const entry = indexOf(estate, run_id).find((x) => x.case_id === c);
        const v = live.cases.find((x) => x.case_id === c);
        const ref = c.slice(0, 8);
        check(`${ref} open in the index`, entry !== undefined && entry.status !== "closed");
        check(`${ref} index phase blind=${want.blind}`, (entry?.phase === "blind") === want.blind);
        check(`${ref} Now phase blind=${want.blind}`, (v?.phase === "blind") === want.blind);
        check(
          `${ref} dark list ${want.blind ? "names the trail" : "empty"}`,
          (v?.dark?.length ?? 0) > 0 === want.blind,
        );
        if (want.since !== undefined)
          check(
            `${ref} dark since ${want.since}`,
            (v?.dark ?? []).every((d) => d.from === want.since),
          );
        const lines = gapLines(v);
        check(`${ref} ${want.gaps.length} gap lines (has ${lines.length})`, lines.length === want.gaps.length);
        for (const g of want.gaps)
          check(`${ref} gap from ${g} told once`, lines.filter((l) => l.includes(g)).length === 1);
        check(`${ref} ${want.blindedNow} Blinded notices`, blindedMails(c).length === want.blindedNow);
      }
      check(`Now blinded=${want.blind}`, (live.now.state === "blinded") === want.blind);
    };

    let n = 4;
    // `laneOnly`: calls the lane hands the tick that the fixture's trail status must not read as the read trail's.
    const tick = async (calls: readonly TrailEvent[], laneOnly: readonly TrailEvent[] = []) => {
      estate.clock.advance(5 * MIN);
      history.push(...calls);
      if (calls.length + laneOnly.length > 0) drained(estate, [...calls, ...laneOnly]);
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
      n += 1;
      return r.run_id;
    };
    // A tick that reads a stop and its start while no case is Blinded: the window is told on both cases at that tick.
    const stopA = estate.clock.now() + 5 * MIN - 3 * MIN;
    let run = await tick([stop(stopA), start(stopA + 90_000)]);
    const tickGap = hhmm(stopA);
    holds("tick 4 (stop and start)", run, { blind: false, gaps: [firstGap, tickGap], blindedNow: 0 });

    // The next hourly: the stop lands just before its read, and the trail is still off when it reads it.
    estate.clock.advance(HOUR);
    const stop2 = estate.clock.now() - 40_000;
    history.push(stop(stop2));
    const h4 = await liveRun(estate, n, { again: true, profile: "log" });
    n += 1;
    collect();
    const since = new Date(stop2).toISOString();
    holds("hourly 5 (stop, no start)", h4.run_id, { blind: true, gaps: [firstGap, tickGap], blindedNow: 1, since });

    // A tick that reads no start: the source is still dark, with its since; no notice again.
    run = await tick([]);
    holds("tick 6 (no start)", run, { blind: true, gaps: [firstGap, tickGap], blindedNow: 0, since });
    // The attacker makes and starts a trail of his own in the same region, and calls a start that names no trail: the
    // read trail is still off. Blinded stays, with its since, and no window is told.
    const decoyAt = estate.clock.now() + MIN;
    run = await tick([], [decoyTrail(decoyAt), decoyStart(decoyAt + 30_000), namelessStart(decoyAt + 40_000)]);
    holds("tick 7 (another trail's start)", run, { blind: true, gaps: [firstGap, tickGap], blindedNow: 0, since });
    // The tick that reads the read trail's own start, named by its bare name where the stop named its ARN: back on
    // both cases, the window told on both.
    const start2 = estate.clock.now() + 2 * MIN;
    run = await tick([startByName(start2)]);
    const secondGap = hhmm(stop2);
    holds("tick 8 (start)", run, { blind: false, gaps: [firstGap, tickGap, secondGap], blindedNow: 0 });
    run = await tick([]);
    holds("tick 9 (nothing)", run, { blind: false, gaps: [firstGap, tickGap, secondGap], blindedNow: 0 });
    // A tick that reads a stop and its start: a closed window, told on both cases, and never Blinded.
    const stop3 = estate.clock.now() + MIN;
    run = await tick([stop(stop3), start(stop3 + 90_000)]);
    const thirdGap = hhmm(stop3);
    holds("tick 10 (stop and start)", run, {
      blind: false,
      gaps: [firstGap, tickGap, secondGap, thirdGap],
      blindedNow: 0,
    });
    estate.clock.advance(HOUR - 15 * MIN);
    const h9 = await liveRun(estate, n, { again: true, profile: "log" });
    collect();
    holds("hourly 11", h9.run_id, { blind: false, gaps: [firstGap, tickGap, secondGap, thirdGap], blindedNow: 0 });
    expect(failures).toEqual([]);
  }, 900_000);

  it("an index written without the trails that hold its sources dark: the tick that reads a start clears nothing", async () => {
    const estate = makeOfflineEstate();
    await liveRun(estate, 1);
    estate.clock.advance(HOUR);
    await liveRun(estate, 2, { again: true, profile: "log" });
    estate.clock.advance(HOUR);
    const t = estate.clock.now() - 20 * MIN;
    const history: TrailEvent[] = [role(OPS, t, "x1"), stop(estate.clock.now() - 40_000)];
    estate.scenario.history = history;
    const hourly = await liveRun(estate, 3, { again: true, profile: "log" });
    const blind = indexOf(estate, hourly.run_id).filter((c) => c.phase === "blind");
    expect(blind.length).toBeGreaterThan(0);
    expect(blind.every((c) => (c.dark?.[0]?.trails.length ?? 0) > 0)).toBe(true);
    // The same index as a writer that did not keep the trails left it, under the pointer the next run reads.
    const scope = { instance_id: LIVE_INSTANCE, profile: "log" as const };
    const key = stateKeys.runCases(scope, hourly.run_id);
    const older = estate.bucket.getJson(key) as { cases: Record<string, unknown>[] };
    estate.bucket.putJson(key, { ...older, cases: older.cases.map(({ dark: _dark, ...line }) => line) });
    const bytes = estate.bucket.objects.get(key) as Uint8Array;
    const pointer = estate.bucket.getJson(stateKeys.casesCurrent(scope)) as Record<string, unknown>;
    estate.bucket.putJson(stateKeys.casesCurrent(scope), {
      ...pointer,
      sha256: createHash("sha256").update(bytes).digest("hex"),
    });
    estate.clock.advance(5 * MIN);
    const calls = [startByName(estate.clock.now() - 2 * MIN)];
    history.push(...calls);
    drained(estate, calls);
    const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
    const r = await liveRun(estate, 4, {
      again: true,
      profile: "log",
      tick: { mark, window: { from: mark - TICK_PERIOD_MS, to: mark }, fresh: 1, last_triggered_mark: null },
    });
    for (const c of blind) expect(indexOf(estate, r.run_id).find((x) => x.case_id === c.case_id)?.phase).toBe("blind");
    expect(shown(estate).now.state).toBe("blinded");
  }, 900_000);
});

describe("a tick closes a window the hourly held, and opens only what it decides itself", () => {
  // An hourly check opens two cases from two sessions; ticks and hourlies after it, with the calls each reads.
  async function twoCases(trails?: NonNullable<Estate["scenario"]["trails"]>) {
    const estate = makeOfflineEstate();
    if (trails !== undefined) estate.scenario.trails = trails;
    await liveRun(estate, 1);
    estate.clock.advance(HOUR);
    await liveRun(estate, 2, { again: true, profile: "log" });
    estate.clock.advance(HOUR);
    const t = estate.clock.now() - 20 * MIN;
    const history: TrailEvent[] = [role(DEV, t - 5 * MIN, "y1"), role(OPS, t, "x1")];
    estate.scenario.history = history;
    const first = await liveRun(estate, 3, { again: true, profile: "log" });
    const open = indexOf(estate, first.run_id).filter((c) => c.status !== "closed");
    expect(open.length).toBeGreaterThanOrEqual(2);
    expect(open.every((c) => c.phase !== "blind")).toBe(true);
    let n = 4;
    const read = (run_id: string) => ({
      index: indexOf(estate, run_id),
      live: shown(estate),
      mails: NOTICE_PUBLISHED.filter((m) => m.subject.includes("Blinded")).map((m) => m.subject),
    });
    // `laneOnly`: calls the lane hands the tick that the fixture's trail status must not read.
    const tick = async (calls: readonly TrailEvent[], laneOnly: readonly TrailEvent[] = []) => {
      estate.clock.advance(5 * MIN);
      history.push(...calls);
      drained(estate, [...calls, ...laneOnly]);
      const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
      const r = await liveRun(estate, n, {
        again: true,
        profile: "log",
        tick: { mark, window: { from: mark - TICK_PERIOD_MS, to: mark }, fresh: 1, last_triggered_mark: null },
      });
      n += 1;
      return read(r.run_id);
    };
    // An hourly whose read holds `calls` (a stop just before it reads, the trail still off).
    const hourly = async (calls: readonly TrailEvent[]) => {
      estate.clock.advance(HOUR - 10 * MIN);
      history.push(...calls);
      const r = await liveRun(estate, n, { again: true, profile: "log" });
      n += 1;
      return read(r.run_id);
    };
    // A full run whose read holds `calls`: it reads every trail's status and selectors again.
    const full = async (calls: readonly TrailEvent[]) => {
      estate.clock.advance(HOUR - 10 * MIN);
      history.push(...calls);
      const r = await liveRun(estate, n, { again: true });
      n += 1;
      return {
        index: indexOfProfile(estate, "full", r.run_id),
        live: shown(estate),
        mails: NOTICE_PUBLISHED.filter((m) => m.subject.includes("Blinded")).map((m) => m.subject),
      };
    };
    const phaseOf = (after: ReturnType<typeof read>, id: string) => after.index.find((x) => x.case_id === id)?.phase;
    const opsCase = (after: ReturnType<typeof read>) =>
      after.live.cases.find((c) => c.actors.some((a) => JSON.stringify(a.value).includes(OPS.role)))?.case_id;
    return { estate, open, tick, hourly, full, phaseOf, opsCase };
  }

  // The fault's shape: the stop lands inside an hourly, which reads it with the trail still off: both cases Blinded.
  async function heldDark(trails?: NonNullable<Estate["scenario"]["trails"]>, stops = [stop]) {
    const run = await twoCases(trails);
    const at = run.estate.clock.now() + HOUR - 10 * MIN - 40_000;
    const h = await run.hourly(stops.map((f) => f(at)));
    for (const c of run.open) expect(run.phaseOf(h, c.case_id)).toBe("blind");
    expect(h.live.now.state).toBe("blinded");
    return { ...run, stopAt: at, blinded: h.mails.length };
  }
  const cleared = (run: Awaited<ReturnType<typeof heldDark>>, after: Awaited<ReturnType<typeof run.tick>>) => {
    for (const c of run.open) expect(run.phaseOf(after, c.case_id)).not.toBe("blind");
    expect(after.live.now.state).not.toBe("blinded");
    const window = hhmm(run.stopAt);
    for (const c of run.open) {
      const lines = gapLines(after.live.cases.find((x) => x.case_id === c.case_id)).filter((l) => l.includes(window));
      expect(lines).toHaveLength(1);
    }
  };
  const still = (run: Awaited<ReturnType<typeof heldDark>>, after: Awaited<ReturnType<typeof run.tick>>) => {
    for (const c of run.open) expect(run.phaseOf(after, c.case_id)).toBe("blind");
    expect(after.live.now.state).toBe("blinded");
    const since = new Date(run.stopAt).toISOString();
    for (const c of after.live.cases.filter((x) => run.open.some((o) => o.case_id === x.case_id)))
      expect((c.dark ?? []).every((d) => d.from === since)).toBe(true);
    const window = hhmm(run.stopAt);
    for (const c of run.open)
      expect(gapLines(after.live.cases.find((x) => x.case_id === c.case_id)).some((l) => l.includes(window))).toBe(
        false,
      );
  };

  it("the fault: the tick that reads the start two minutes after the stop clears every held case and tells the window once", async () => {
    const run = await heldDark();
    cleared(run, await run.tick([startByName(run.stopAt + 2 * MIN)]));
    // The same start read again at the next tick adds nothing.
    const again = await run.tick([], [startByName(run.stopAt + 2 * MIN)]);
    cleared(run, again);
  }, 900_000);

  it("a start of another trail, an old start re-read from before the stop, or a failed start: Blinded until the hourly", async () => {
    const run = await heldDark();
    still(run, await run.tick([], [decoyTrail(run.stopAt + MIN), decoyStart(run.stopAt + 90_000)]));
    still(run, await run.tick([], [start(run.stopAt - 5 * MIN)]));
    const failed = call(OPS, "StartLogging", "cloudtrail", run.stopAt + 3 * MIN, {
      requestParameters: { name: TRAIL_ARN },
      errorCode: "AccessDenied",
      errorMessage: "denied",
      ...TRAIL,
    } as Partial<TrailEvent>);
    still(run, await run.tick([], [failed]));
  }, 900_000);

  it("a selector change that drops management events, then a start of the same trail: Blinded until the hourly", async () => {
    const run = await heldDark();
    const at = run.estate.clock.now() + 2 * MIN;
    const selectors = call(OPS, "PutEventSelectors", "cloudtrail", at, {
      requestParameters: {
        trailName: TRAIL_ARN,
        advancedEventSelectors: [{ name: "data", fieldSelectors: [{ field: "eventCategory", equals: ["Data"] }] }],
      },
      ...TRAIL,
    } as Partial<TrailEvent>);
    still(run, await run.tick([], [selectors, start(at + MIN)]));
  }, 900_000);

  it("a trail a wider read reads logging with selectors that drop management events, then its start: Blinded until the next wider read", async () => {
    const run = await twoCases([{ name: "m", records: "management" }]);
    // The session cuts the trail's selectors to data events before a full run reads them; the trail keeps logging.
    run.estate.scenario.trails = [{ name: "m", records: "data" }];
    const at = run.estate.clock.now() + HOUR - 30 * MIN;
    const cut = call(OPS, "PutEventSelectors", "cloudtrail", at, {
      requestParameters: {
        trailName: "m",
        advancedEventSelectors: [{ name: "data", fieldSelectors: [{ field: "eventCategory", equals: ["Data"] }] }],
      },
    } as Partial<TrailEvent>);
    const h = await run.full([cut]);
    for (const c of run.open) expect(run.phaseOf(h, c.case_id)).toBe("blind");
    // The line names no trail a start could bring back.
    for (const c of run.open)
      expect(h.index.find((x) => x.case_id === c.case_id)?.dark?.flatMap((d) => d.trails)).toEqual([]);
    const begin = call(OPS, "StartLogging", "cloudtrail", at + 2 * MIN, {
      requestParameters: { name: "m" },
    } as Partial<TrailEvent>);
    const after = await run.tick([begin]);
    for (const c of run.open) expect(run.phaseOf(after, c.case_id)).toBe("blind");
    expect(after.live.now.state).toBe("blinded");
  }, 900_000);

  it("a start then a stop again in one tick: Blinded until the hourly", async () => {
    const run = await heldDark();
    const at = run.estate.clock.now() + 2 * MIN;
    still(run, await run.tick([start(at), stop(at + MIN)]));
  }, 900_000);

  it("a start at one tick and a stop at the next: the first clears; the next Blinds only the stopper's case until the hourly", async () => {
    const run = await heldDark();
    cleared(run, await run.tick([startByName(run.stopAt + 2 * MIN)]));
    const again = await run.tick([stop(run.estate.clock.now() + 4 * MIN)]);
    const ops = run.opsCase(again) as string;
    expect(run.phaseOf(again, ops)).toBe("blind");
    for (const c of run.open.filter((x) => x.case_id !== ops)) expect(run.phaseOf(again, c.case_id)).not.toBe("blind");
    const h = await run.hourly([]);
    for (const c of run.open) expect(run.phaseOf(h, c.case_id)).toBe("blind");
  }, 900_000);

  it("two trails holding one Region: a start of either closes the window", async () => {
    const trails = [
      { name: "m", records: "management" as const },
      { name: "m2", records: "management" as const },
    ];
    const stopOf = (name: string) => (at: number) =>
      call(OPS, "StopLogging", "cloudtrail", at, { requestParameters: { name } } as Partial<TrailEvent>);
    const run = await heldDark(trails, [stopOf("m"), stopOf("m2")]);
    const startOf = call(OPS, "StartLogging", "cloudtrail", run.stopAt + 2 * MIN, {
      requestParameters: { name: "m2" },
    } as Partial<TrailEvent>);
    cleared(run, await run.tick([startOf]));
  }, 900_000);

  it("a stop of a data-only trail by an identity in no case changes no open case", async () => {
    const run = await twoCases([
      { name: "m", records: "management" },
      { name: "cost", records: "data" },
    ]);
    const after = await run.tick([
      call(COST, "StopLogging", "cloudtrail", run.estate.clock.now() + 4 * MIN, {
        requestParameters: { name: "cost" },
      } as Partial<TrailEvent>),
    ]);
    for (const c of run.open) expect(run.phaseOf(after, c.case_id)).toBe(c.phase);
    // As on main, the tick decides the stopper's own new case on its short read: that case alone is Blinded, and mailed.
    const others = after.index.filter((c) => !run.open.some((o) => o.case_id === c.case_id) && c.phase === "blind");
    expect(after.mails.length).toBe(others.length);
  }, 900_000);

  it("a stop by a case's actor Blinds that case only, as on main", async () => {
    const run = await twoCases();
    const after = await run.tick([stop(run.estate.clock.now() + 4 * MIN)]);
    const ops = run.opsCase(after) as string;
    expect(run.phaseOf(after, ops)).toBe("blind");
    for (const c of run.open.filter((x) => x.case_id !== ops)) expect(run.phaseOf(after, c.case_id)).not.toBe("blind");
  }, 900_000);
});

describe("a trail stop first read by a tick: the tick that reads the same trail's start closes the window", () => {
  // An hourly opens two cases from two sessions; then ticks, each with the calls its lane holds.
  async function opened() {
    const estate = makeOfflineEstate();
    await liveRun(estate, 1);
    estate.clock.advance(HOUR);
    await liveRun(estate, 2, { again: true, profile: "log" });
    estate.clock.advance(HOUR);
    const t = estate.clock.now() - 20 * MIN;
    const history: TrailEvent[] = [role(DEV, t - 5 * MIN, "y1"), role(OPS, t, "x1")];
    estate.scenario.history = history;
    const first = await liveRun(estate, 3, { again: true, profile: "log" });
    const open = indexOf(estate, first.run_id).filter((c) => c.status !== "closed");
    expect(open.length).toBeGreaterThanOrEqual(2);
    let n = 4;
    const tick = async (calls: readonly TrailEvent[]) => {
      estate.clock.advance(5 * MIN);
      history.push(...calls);
      if (calls.length > 0) drained(estate, calls);
      const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
      const r = await liveRun(estate, n, {
        again: true,
        profile: "log",
        tick: { mark, window: { from: mark - TICK_PERIOD_MS, to: mark }, fresh: 1, last_triggered_mark: null },
      });
      n += 1;
      return { index: indexOf(estate, r.run_id), live: shown(estate) };
    };
    const opsOf = (after: Awaited<ReturnType<typeof tick>>) =>
      after.live.cases.find((c) => c.actors.some((a) => text(a.value).includes(OPS.role))) as Case;
    // The tick that reads the stop: the stopper's case is Blinded since the stop, its line naming the stopped trail.
    const stopped = async (at: number, make = stop) => {
      const event = make(at);
      const after = await tick([event]);
      const ops = opsOf(after);
      expect(ops.phase).toBe("blind");
      expect(after.live.now.state).toBe("blinded");
      expect((ops.dark ?? []).every((d) => d.from === new Date(at).toISOString())).toBe(true);
      return { after, ops, event };
    };
    return { estate, tick, opsOf, stopped };
  }

  const pages = (live: ReturnType<typeof shown>, c: Case) => ({
    now: liveSections({ page: "now", snapshot: live, board: null, boardNotice: "", now: new Date(live.at) }),
    cases: casesBody(live),
    page: caseBody(live, c),
  });
  const blinded = (html: string) => /Blinded|went dark|Turn the source back on/u.test(html);
  const backSteps = (c: Case) => c.timeline.filter((t) => t.id.startsWith("t/back-"));

  it("the fault: a stop read by a tick, its start read by the next: no Blinded anywhere, the span told, still an attack", async () => {
    const run = await opened();
    const stopAt = run.estate.clock.now() + 4 * MIN;
    const { after: dark, ops: was, event } = await run.stopped(stopAt);
    // The trail-stop finding's page, as the console reads it beside the snapshot: nothing to say while it is stopped.
    const finding = { evidence: [`t/${event.eventID}`] } as unknown as BoardFinding;
    expect(trailBackOf(dark.live, finding)).toBeNull();
    const line = dark.index.find((x) => x.case_id === was.case_id);
    // The window carries the trail its stop named.
    expect(line?.dark?.flatMap((d) => d.trails)).toHaveLength(1);
    const status = line?.status;
    // While the trail is stopped, Now, the cases list and the case page all say Blinded.
    const before = pages(dark.live, was);
    expect(blinded(before.now)).toBe(true);
    expect(before.cases).toContain("Blinded");
    expect(before.page).toContain("Blinded");

    // StartLogging of the same trail, by its bare name, ninety seconds after the stop: read by the next tick.
    const startAt = stopAt + 90_000;
    const back = await run.tick([startByName(startAt)]);
    for (const c of back.index.filter((x) => x.status !== "closed")) expect(c.phase).not.toBe("blind");
    expect(back.live.now.state).not.toBe("blinded");
    const ops = run.opsOf(back);
    expect(ops.case_id).toBe(was.case_id);
    expect(ops.phase).not.toBe("blind");
    expect(ops.dark ?? []).toEqual([]);
    // Cutting the log is still what happened: the case keeps its status.
    expect(back.index.find((x) => x.case_id === was.case_id)?.status).toBe(status);
    // The window, dark from the stop to the start, told once and as past.
    const gaps = gapLines(ops);
    expect(gaps.filter((g) => g.includes(`${hhmm(stopAt)} UTC to`) && g.includes(`${hhmm(startAt)} UTC`))).toHaveLength(
      1,
    );
    expect(gaps.every((g) => g.includes("it is logging again") && g.includes("Nothing needs turning back on."))).toBe(
      true,
    );
    // The start is the case's own timeline step, citing the call, naming who made it.
    const steps = backSteps(ops);
    expect(steps).toHaveLength(1);
    expect(steps[0]?.at).toBe(new Date(startAt).toISOString());
    expect(text(steps[0]?.sentence)).toContain("started the trail again");
    expect(text(steps[0]?.sentence)).toContain(OPS.role);
    expect(ops.evidence.some((e) => e.id === steps[0]?.cites[0] && e.name === "StartLogging")).toBe(true);
    // Now, the cases list and the case page say no Blinded; the case page tells the span and the start.
    const after = pages(back.live, ops);
    expect(blinded(after.now)).toBe(false);
    expect(blinded(after.cases)).toBe(false);
    const history = after.page.match(/<section[^>]*id="timeline"[\s\S]*?<\/section>/u)?.[0];
    expect(history).toContain("A covering log source went dark.");
    expect(history).toContain("A later read closed a recorded coverage gap.");
    expect(blinded(after.page.replace(history ?? "", ""))).toBe(false);
    expect(after.page).toContain("was off from");
    expect(after.page).toContain("started the trail again");
    // The finding says the span the trail was off and since when it logs again.
    expect(trailBackOf(back.live, finding)).toMatchObject({
      from: new Date(stopAt).toISOString(),
      to: new Date(startAt).toISOString(),
    });

    // The next tick with nothing new keeps all of it, the step once.
    const quiet = await run.tick([]);
    const still = run.opsOf(quiet);
    expect(still.phase).not.toBe("blind");
    expect(quiet.live.now.state).not.toBe("blinded");
    expect(backSteps(still)).toHaveLength(1);
    expect(gapLines(still)).toHaveLength(1);
  }, 900_000);

  it("a suspected case a tick makes an attack with a stop and its start: every page dates the attack as its mail does", async () => {
    const run = await opened();
    const before = run.opsOf({ index: [], live: shown(run.estate) });
    expect(before.status).toBe("suspected");
    const stopAt = run.estate.clock.now() + 2 * MIN;
    const startAt = stopAt + 90_000;
    const stopCall = stop(stopAt);
    const after = await run.tick([stopCall, start(startAt)]);
    const mails = NOTICE_PUBLISHED.map((n) => n.message);
    const ops = run.opsOf(after);
    expect(ops.case_id).toBe(before.case_id);
    expect(ops.status).toBe("active_attack");
    // The live record carries the moment the case became an attack: the one the Under attack mail names.
    const since = ops.active_since as string;
    expect(Date.parse(since)).toBeGreaterThanOrEqual(stopAt);
    expect(mails.some((m) => m.includes(`Under attack since ${dateTimeWords(Date.parse(since))}`))).toBe(true);
    expect(Date.parse(ops.opened_at)).toBeLessThan(Date.parse(since));
    // On Home the words begin a line, so they begin with a capital letter there.
    const age = new RegExp(`since ${hhmm(Date.parse(since))} UTC, for`, "iu");
    const openedAs = `(the case was opened ${hhmm(Date.parse(ops.opened_at))} UTC as suspected)`;
    const at = Date.parse(after.live.at);
    const drawn = { ...pages(after.live, ops), needs: needsSection(after.live, at) };
    for (const [where, html] of Object.entries(drawn)) {
      expect(html, where).toMatch(age);
      expect(html, where).toContain(openedAs);
      expect(html, where).not.toMatch(/case open for/iu);
    }
    // The severity's reason names the case's most severe finding by its title, linked, its rule id in small print.
    const worst = ops.severity.finding;
    expect(worst).toMatchObject({ rule: "V-003", title: "IAM role created" });
    expect(ops.findings).toContain(worst?.id);
    const named = `As severe as its most severe finding: <a href="/${worst?.id}">IAM role created</a> <span class="mono muted">V-003</span>`;
    for (const [where, html] of Object.entries(drawn).filter(([w]) => w !== "needs")) {
      expect(html, where).toContain(named);
      expect(html, where).not.toContain("most severe finding, V-003");
    }
    expect(drawn.cases).toContain(`<p class="case-sev-why">${named}</p>`);
    // A record written without the moment reads the case's own age, never a guessed start.
    const old = {
      ...after.live,
      cases: after.live.cases.map((c) => {
        const { active_since: _drop, ...rest } = c;
        return rest;
      }),
    };
    const was = old.cases.find((c) => c.case_id === ops.case_id) as Case;
    const plain = { ...pages(old, was), needs: needsSection(old, at) };
    expect(plain.now).toMatch(/case open for/iu);
    expect(plain.needs).toContain("Waiting");
    for (const html of Object.values(plain)) expect(html).not.toMatch(age);
    // The stop and its start, read by one tick: the start is the case's step, and the finding says the trail is back.
    expect(backSteps(ops)).toHaveLength(1);
    const finding = { evidence: [`t/${stopCall.eventID}`] } as unknown as BoardFinding;
    const back = trailBackOf(after.live, finding);
    expect(back?.from).toBe(new Date(stopAt).toISOString());
    expect(back?.to).toBe(new Date(startAt).toISOString());
    expect(text(back?.stopped_by)).toContain(OPS.session);
    expect(text(back?.started)).toContain("started the trail again");
  }, 900_000);

  it("an attack decided again the next day, its first calls out of the read: one start, the one its mail named", async () => {
    const run = await opened();
    const stopAt = run.estate.clock.now() + 2 * MIN;
    await run.tick([stop(stopAt), start(stopAt + 90_000)]);
    const was = run.opsOf({ index: [], live: shown(run.estate) });
    const since = was.active_since as string;
    expect(was.status).toBe("active_attack");
    const mailed = (m: string) =>
      /Under attack since ([0-9]{1,2} [A-Z][a-z]{2} [0-9]{4}, [0-9]{2}:[0-9]{2} UTC),/u.exec(m)?.[1];
    const told = dateTimeWords(Date.parse(since));
    expect(NOTICE_PUBLISHED.map((n) => mailed(n.message)).filter((x) => x !== undefined)).toEqual([told]);
    // The session goes on: the next hourly re-reads the hour and another of its calls; the stated start stands.
    run.estate.clock.advance(HOUR);
    run.estate.scenario.history = [
      ...(run.estate.scenario.history ?? []),
      role(OPS, run.estate.clock.now() - 10 * MIN, "x9"),
    ];
    await liveRun(run.estate, 30, { again: true, profile: "log" });
    expect(shown(run.estate).cases.find((c) => c.case_id === was.case_id)?.active_since).toBe(since);
    // Two days on, the same session makes its first role again: the hourly reads only that day's calls and decides the
    // case again from that day's finding of it, the attack held from the earlier verdict.
    run.estate.clock.advance(49 * HOUR);
    run.estate.scenario.history = [role(OPS, run.estate.clock.now() - 20 * MIN, "x1")];
    await liveRun(run.estate, 40, { again: true, profile: "log" });
    const live = shown(run.estate);
    const kept = live.cases.find((c) => c.case_id === was.case_id) as Case;
    expect(kept.status).toBe("active_attack");
    expect(kept.active_since).toBe(since);
    // No Under attack mail names another start for it.
    for (const m of NOTICE_PUBLISHED.map((n) => mailed(n.message)).filter((x) => x !== undefined)) expect(m).toBe(told);
    const now = liveSections({ page: "now", snapshot: live, board: null, boardNotice: "", now: new Date(live.at) });
    expect(now.replace(/<[^>]*>/gu, "")).toContain(`Since 8 Sep 2026, ${hhmm(Date.parse(since))} UTC, for 2 days`);
  }, 900_000);

  it("an hourly check that reads a stop and its start: its case holds the start as a step, and the finding says the trail is back", async () => {
    const estate = makeOfflineEstate();
    await liveRun(estate, 1);
    estate.clock.advance(HOUR);
    await liveRun(estate, 2, { again: true, profile: "log" });
    estate.clock.advance(HOUR);
    const t = estate.clock.now() - 20 * MIN;
    const stopCall = stop(t + MIN);
    estate.scenario.history = [role(OPS, t, "x1"), stopCall, start(t + MIN + 90_000)];
    await liveRun(estate, 3, { again: true, profile: "log" });
    const live = shown(estate);
    const ops = live.cases.find((c) => c.actors.some((a) => text(a.value).includes(OPS.role))) as Case;
    expect(backSteps(ops)).toHaveLength(1);
    const finding = { evidence: [`t/${stopCall.eventID}`] } as unknown as BoardFinding;
    expect(trailBackOf(live, finding)?.to).toBe(new Date(t + MIN + 90_000).toISOString());
  }, 900_000);

  it("another trail's start, or a start naming no trail, leaves it Blinded; so does no start at all", async () => {
    const run = await opened();
    const stopAt = run.estate.clock.now() + 4 * MIN;
    await run.stopped(stopAt);
    const since = new Date(stopAt).toISOString();
    const held = (after: Awaited<ReturnType<typeof run.tick>>) => {
      const ops = run.opsOf(after);
      expect(ops.phase).toBe("blind");
      expect(after.live.now.state).toBe("blinded");
      expect((ops.dark ?? []).every((d) => d.from === since)).toBe(true);
      expect(backSteps(ops)).toEqual([]);
    };
    held(await run.tick([]));
    const at = run.estate.clock.now() + MIN;
    held(await run.tick([decoyTrail(at), decoyStart(at + 30_000)]));
    held(await run.tick([namelessStart(run.estate.clock.now() + MIN)]));
  }, 900_000);

  it("a second stop after the start opens a new window, and its own start closes it", async () => {
    const run = await opened();
    const stopAt = run.estate.clock.now() + 4 * MIN;
    await run.stopped(stopAt);
    const back = await run.tick([startByName(stopAt + 90_000)]);
    expect(run.opsOf(back).phase).not.toBe("blind");
    const again = run.estate.clock.now() + 4 * MIN;
    await run.stopped(again);
    const second = await run.tick([start(again + 60_000)]);
    const ops = run.opsOf(second);
    expect(ops.phase).not.toBe("blind");
    expect(second.live.now.state).not.toBe("blinded");
    const gaps = gapLines(ops);
    expect(gaps.filter((g) => g.includes(`${hhmm(stopAt)} UTC to`))).toHaveLength(1);
    expect(gaps.filter((g) => g.includes(`${hhmm(again)} UTC to`))).toHaveLength(1);
    expect(backSteps(ops)).toHaveLength(2);
  }, 900_000);

  it("a stop naming no trail, a selector cut, or two trails stopped at once: the line names none, and a start leaves it Blinded", async () => {
    const nameless = (at: number) =>
      call(OPS, "StopLogging", "cloudtrail", at, { requestParameters: {} } as Partial<TrailEvent>);
    const run = await opened();
    const stopAt = run.estate.clock.now() + 4 * MIN;
    const { after, ops } = await run.stopped(stopAt, nameless);
    expect(after.index.find((x) => x.case_id === ops.case_id)?.dark?.flatMap((d) => d.trails)).toEqual([]);
    const held = await run.tick([startByName(stopAt + 90_000)]);
    expect(run.opsOf(held).phase).toBe("blind");
    expect(held.live.now.state).toBe("blinded");

    // A selector cut read by a tick: a start does not answer it.
    const cutRun = await opened();
    const cutAt = cutRun.estate.clock.now() + 4 * MIN;
    const cut = (at: number) =>
      call(OPS, "PutEventSelectors", "cloudtrail", at, {
        requestParameters: {
          trailName: TRAIL_ARN,
          advancedEventSelectors: [{ name: "data", fieldSelectors: [{ field: "eventCategory", equals: ["Data"] }] }],
        },
        ...TRAIL,
      } as Partial<TrailEvent>);
    const { after: cutDark, ops: cutOps } = await cutRun.stopped(cutAt, cut);
    expect(cutDark.index.find((x) => x.case_id === cutOps.case_id)?.dark?.flatMap((d) => d.trails)).toEqual([]);
    const cutStill = await cutRun.tick([startByName(cutAt + 90_000)]);
    expect(cutRun.opsOf(cutStill).phase).toBe("blind");

    const two = await opened();
    const at = two.estate.clock.now() + 4 * MIN;
    const both = (t: number) => [
      stop(t),
      decoyTrail(t + 1000),
      call(OPS, "StopLogging", "cloudtrail", t + 2000, { requestParameters: { name: DECOY } } as Partial<TrailEvent>),
    ];
    const dark = await two.tick(both(at));
    const opsTwo = two.opsOf(dark);
    expect(opsTwo.phase).toBe("blind");
    expect(dark.index.find((x) => x.case_id === opsTwo.case_id)?.dark?.flatMap((d) => d.trails)).toEqual([]);
    const one = await two.tick([startByName(at + 90_000)]);
    expect(two.opsOf(one).phase).toBe("blind");
  }, 900_000);
  it("two trails stopped, one started again: no finding says logging again until the Region is back", async () => {
    const run = await opened();
    const stopA = run.estate.clock.now() + 4 * MIN;
    const { event: a } = await run.stopped(stopA);
    // The stopper's own second trail, made and stopped while the first is off.
    const stopB = run.estate.clock.now() + 3 * MIN;
    const b = call(OPS, "StopLogging", "cloudtrail", stopB, {
      requestParameters: { name: DECOY },
    } as Partial<TrailEvent>);
    await run.tick([decoyTrail(stopB - 30_000), b]);
    // The first trail is started again; the second stays off.
    const after = await run.tick([startByName(run.estate.clock.now() + 2 * MIN)]);
    const ops = run.opsOf(after);
    expect(ops.phase).toBe("blind");
    expect(after.live.now.state).toBe("blinded");
    const of = (...events: TrailEvent[]) =>
      ({ evidence: events.map((e) => `t/${e.eventID}`) }) as unknown as BoardFinding;
    // The Region is dark from the first stop on, one window over both trails: no finding says logging again.
    expect(trailBackOf(after.live, of(b))).toBeNull();
    expect(trailBackOf(after.live, of(a, b))).toBeNull();
    expect(trailBackOf(after.live, of(a))).toBeNull();
    // Once the second trail is started too, the first trail's finding says its own span.
    const startB = run.estate.clock.now() + 2 * MIN;
    const back = await run.tick([decoyStart(startB)]);
    expect(run.opsOf(back).phase).not.toBe("blind");
    expect(trailBackOf(back.live, of(a))?.from).toBe(new Date(stopA).toISOString());
    expect(trailBackOf(back.live, of(b))).toBeNull();
  }, 900_000);

  it("a failed start, or a start of a trail of the same name in another Region, leaves it Blinded", async () => {
    const run = await opened();
    const stopAt = run.estate.clock.now() + 4 * MIN;
    await run.stopped(stopAt);
    const failed = call(OPS, "StartLogging", "cloudtrail", stopAt + 90_000, {
      requestParameters: { name: TRAIL_ARN.split("/")[1] },
      errorCode: "AccessDenied",
      errorMessage: "denied",
    } as Partial<TrailEvent>);
    const held = (after: Awaited<ReturnType<typeof run.tick>>) => {
      expect(run.opsOf(after).phase).toBe("blind");
      expect(after.live.now.state).toBe("blinded");
      expect(backSteps(run.opsOf(after))).toEqual([]);
    };
    held(await run.tick([failed]));
    const elsewhere = call(OPS, "StartLogging", "cloudtrail", run.estate.clock.now() + MIN, {
      awsRegion: "us-west-2",
      requestParameters: { name: TRAIL_ARN.split("/")[1] },
    } as Partial<TrailEvent>);
    held(await run.tick([elsewhere]));
  }, 900_000);
});
