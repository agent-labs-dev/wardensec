import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { type Case, type LiveSnapshot, readSnapshot } from "../console/model/cases.js";
import { caseBody } from "../console/pages/case.js";
import { utcWords } from "../console/pages/findings.js";
import { dateTimeWords } from "../console/words/when.js";
import { objectLine, parseLaneMessage } from "../lane/event.js";
import { CaseIndex, type CaseIndexEntry } from "../model/case-index.js";
import { stateKeys } from "../model/index.js";
import { type Estate, HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { TICK_PERIOD_MS } from "./tick.js";

// A run decides every open case again, and decides it from what its own event read holds. The hourly check and the
// daily run read CloudTrail up to a quarter hour before they start, so a case a change check opened from the lane's last
// minutes is decided again by a read that ends before its calls. Such a run keeps the case as Now last showed it (its
// actors, records, timeline and confidence) and says on the case which read it made. A run that read its whole window
// and lacks the calls because they are older than the window shows what it read. A run whose read holds the calls the
// case rests on reads them again, whatever later calls of its actors the lane added after its read's end. A check is
// named as Runs names it: its kind and its start.

const MIN = 60_000;
const HOUR = 60 * MIN;
const TIMEOUT = 300_000;
let serial = 0;
const uuid = () => `5b6c7d8e-9fa0-4b1c-8d2e-${(++serial).toString(16).padStart(12, "0")}`;

// A person's session, after the install watches, makes a role.
function role(at: number): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: uuid(),
    eventTime: new Date(at).toISOString(),
    eventName: "CreateRole",
    eventSource: "iam.amazonaws.com",
    awsRegion: HOME_REGION,
    readOnly: false,
    sourceIPAddress: "203.0.113.9",
    userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: HUB,
    userIdentity: {
      type: "AssumedRole",
      principalId: "AROAEXAMPLEADMIN:admin",
      arn: `arn:aws:sts::${HUB}:assumed-role/site-admin/admin`,
      accountId: HUB,
      accessKeyId: "ASIAADMINSESSION0001",
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: "AROAEXAMPLEADMIN",
          arn: `arn:aws:iam::${HUB}:role/site-admin`,
          accountId: HUB,
          userName: "site-admin",
        },
        attributes: { creationDate: new Date(at).toISOString(), mfaAuthenticated: "true" },
      },
    },
    requestParameters: { roleName: "test-target" },
    responseElements: { role: { arn: `arn:aws:iam::${HUB}:role/test-target`, roleName: "test-target" } },
  } as TrailEvent;
}

// Another call of the same session: a bucket's lifecycle, or a policy put on the role.
function sameSession(at: number, eventName: string, eventSource: string, requestParameters: object): TrailEvent {
  return {
    ...role(at),
    eventID: uuid(),
    eventName,
    eventSource,
    requestParameters,
    responseElements: null,
  } as TrailEvent;
}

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

function shown(estate: Estate): LiveSnapshot {
  const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
  if (!read.ok) throw new Error(`snapshot: ${read.path}`);
  return read.value;
}

function caseOf(estate: Estate, id: string): Case {
  const c = shown(estate).cases.find((x) => x.case_id === id);
  if (c === undefined) throw new Error(`case ${id} not shown`);
  return c;
}

const words = (s: Case["could_not_check"][number]) => s.map((p) => (typeof p === "string" ? p : p.estate)).join("");
const earlierLines = (c: Case) => c.could_not_check.map(words).filter((w) => w.endsWith(" from an earlier check."));

// A change check as Runs names it: its kind and its start.
const changeCheck = (run: Awaited<ReturnType<typeof liveRun>>) => {
  const started = run.artifacts.manifest?.started;
  if (started === undefined) throw new Error("no manifest");
  return `change check of ${utcWords(started)}`;
};

// What explains the case: who, which records, which steps, how sure, and the heading that names the principal.
const explained = (c: Case) => ({
  headline: c.headline,
  actors: c.actors.map((a) => a.actor_id).sort(),
  evidence: c.evidence.map((e) => e.id).sort(),
  timeline: c.timeline.map((t) => t.id).sort(),
  confidence: c.confidence,
});

// The calls' own read: the home region's events receipt of a run, with the run's event window.
function homeRead(run: Awaited<ReturnType<typeof liveRun>>) {
  const r = run.artifacts.receipts.find(
    (x) => x.collector === "cloudtrail-events" && x.account === HUB && x.region === HOME_REGION,
  );
  const window = run.artifacts.manifest?.event_window;
  if (r === undefined || window === undefined) throw new Error("no home region read");
  return { ...r, window };
}

// The first full run, the change checks' first (bootstrap) run, then a change check that reads the session's call in
// the lane's last minutes and opens a suspected case of it.
async function openedByChangeCheck(estate: Estate): Promise<{ id: string; at: number; view: Case }> {
  await liveRun(estate, 1);
  estate.clock.advance(HOUR / 4);
  await liveRun(estate, 2, { again: true, profile: "log" });
  estate.clock.advance(10 * MIN);
  const at = estate.clock.now() - 2 * MIN;
  const calls = [role(at)];
  estate.scenario.history = [...calls];
  drained(estate, calls);
  const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
  const tick = await liveRun(estate, 3, {
    again: true,
    profile: "log",
    tick: { mark, window: { from: mark - TICK_PERIOD_MS, to: mark }, fresh: 1, last_triggered_mark: null },
  });
  const open = indexOf(estate, "log", tick.run_id).filter((c) => c.status === "suspected");
  expect(open).toHaveLength(1);
  const id = (open[0] as CaseIndexEntry).case_id;
  const view = caseOf(estate, id);
  expect(view.actors.length).toBeGreaterThan(0);
  expect(view.timeline.length).toBeGreaterThan(0);
  expect(view.evidence.some((e) => e.name === "CreateRole")).toBe(true);
  expect(earlierLines(view)).toEqual([]);
  return { id, at, view };
}

// An hourly check that opens a suspected case of the session's call, twenty minutes before it, in its own read.
async function openedByHourly(estate: Estate): Promise<{ id: string; at: number; view: Case }> {
  await liveRun(estate, 1);
  estate.clock.advance(HOUR);
  await liveRun(estate, 2, { again: true, profile: "log" });
  estate.clock.advance(HOUR);
  const at = estate.clock.now() - 20 * MIN;
  estate.scenario.history = [role(at)];
  const hourly = await liveRun(estate, 3, { again: true, profile: "log" });
  const open = indexOf(estate, "log", hourly.run_id).filter((c) => c.status === "suspected");
  expect(open).toHaveLength(1);
  const id = (open[0] as CaseIndexEntry).case_id;
  const view = caseOf(estate, id);
  expect(view.actors.length).toBeGreaterThan(0);
  return { id, at, view };
}

describe("a case decided again by a read that did not reach its calls keeps what it showed", () => {
  it(
    "the hourly check whose read ends before a change check's calls keeps the case's actors, records, timeline and confidence, and says which read it made",
    async () => {
      const estate = makeOfflineEstate();
      const { id, at, view } = await openedByChangeCheck(estate);
      estate.clock.advance(2 * MIN);
      const hourly = await liveRun(estate, 4, { again: true, profile: "log" });
      const read = homeRead(hourly);
      // Its read ends before the call: the case is decided again, not dropped.
      expect(Date.parse(read.window.to)).toBeLessThan(at);
      const entry = indexOf(estate, "log", hourly.run_id).find((c) => c.case_id === id);
      expect(entry?.status).toBe("suspected");
      expect(entry?.severity).toBe(view.severity.word);
      const after = caseOf(estate, id);
      expect(explained(after)).toEqual(explained(view));
      expect(after.status).toBe("suspected");
      expect(shown(estate).now.state).toBe("suspected");
      // One plain line, first among what cannot be seen, names the read this check made.
      const from = dateTimeWords(Date.parse(read.window.from));
      const to = dateTimeWords(Date.parse(read.window.to));
      expect(earlierLines(after)).toEqual([
        `The ${changeCheck(hourly)} read events from ${from} to ${to} and did not read this case's calls again, so what is shown is from an earlier check.`,
      ]);
      expect(words(after.could_not_check[0] ?? [])).toBe(earlierLines(after)[0]);
      // The case page a person opens shows the actor, the call and the line.
      const page = caseBody(shown(estate), after);
      expect(page).toContain("did not read this case&#39;s calls again");
      expect(page).toContain("site-admin/admin");
      expect(page).not.toContain("Nothing recorded yet.");
      expect(page).not.toContain("No actor is named yet.");

      // The next hourly check reads the call: the case is its own view again, with no such line.
      estate.clock.advance(HOUR);
      await liveRun(estate, 5, { again: true, profile: "log" });
      const read5 = caseOf(estate, id);
      expect(explained(read5).actors).toEqual(explained(view).actors);
      expect(explained(read5).evidence).toEqual(explained(view).evidence);
      expect(earlierLines(read5)).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "a daily run whose read ends before the calls keeps the case too, and a second such read says only its own read",
    async () => {
      const estate = makeOfflineEstate();
      const { id, view } = await openedByChangeCheck(estate);
      estate.clock.advance(2 * MIN);
      const full = await liveRun(estate, 4, { again: true });
      expect(indexOf(estate, "full", full.run_id).find((c) => c.case_id === id)?.status).toBe("suspected");
      const after = caseOf(estate, id);
      expect(explained(after)).toEqual(explained(view));
      expect(earlierLines(after)).toHaveLength(1);
      expect(earlierLines(after)[0]).toMatch(
        new RegExp(`^The full scan of ${utcWords(full.artifacts.manifest?.started ?? "")} read events`, "u"),
      );
      // An hourly check a minute later still reads only to before the call: one line, its own read.
      estate.clock.advance(MIN);
      const hourly = await liveRun(estate, 5, { again: true, profile: "log" });
      const again = caseOf(estate, id);
      expect(explained(again)).toEqual(explained(view));
      const to = dateTimeWords(Date.parse(homeRead(hourly).window.to));
      expect(earlierLines(again)).toHaveLength(1);
      expect(earlierLines(again)[0]).toContain(`to ${to} and did not read`);
      expect(earlierLines(again)[0]).toMatch(new RegExp(`^The ${changeCheck(hourly)} `, "u"));
    },
    TIMEOUT,
  );

  it(
    "an hourly check whose read holds the calls the case rests on says it read them again, and keeps the earlier view of a later call its read did not reach",
    async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });
      estate.clock.advance(20 * MIN);
      // The session makes a role and sets a bucket's lifecycle seven seconds later, and puts a policy on the role
      // eleven minutes after that; one tick reads all three from the lane and opens the case.
      const at = estate.clock.now() - 12 * MIN;
      const later = sameSession(estate.clock.now() - MIN, "PutRolePolicy", "iam.amazonaws.com", {
        roleName: "test-target",
        policyName: "inline",
      });
      const calls = [
        role(at),
        sameSession(at + 7_000, "PutBucketLifecycle", "s3.amazonaws.com", { bucketName: "example-bucket" }),
        later,
      ];
      estate.scenario.history = [...calls];
      drained(estate, calls);
      const mark = Math.floor(estate.clock.now() / TICK_PERIOD_MS) * TICK_PERIOD_MS;
      const tick = await liveRun(estate, 3, {
        again: true,
        profile: "log",
        tick: { mark, window: { from: mark - TICK_PERIOD_MS, to: mark }, fresh: 1, last_triggered_mark: null },
      });
      const open = indexOf(estate, "log", tick.run_id).filter((c) => c.status === "suspected");
      expect(open).toHaveLength(1);
      const id = (open[0] as CaseIndexEntry).case_id;
      const view = caseOf(estate, id);
      expect(view.evidence.map((e) => e.name).sort()).toEqual(["CreateRole", "PutBucketLifecycle", "PutRolePolicy"]);

      // The hourly check's read holds the two calls the case rests on and ends before the policy.
      estate.clock.advance(5 * MIN);
      const hourly = await liveRun(estate, 4, { again: true, profile: "log" });
      const read = homeRead(hourly);
      expect(read.status).toBe("OK");
      expect(Date.parse(read.window.from)).toBeLessThan(at);
      expect(Date.parse(read.window.to)).toBeGreaterThan(at + 7_000);
      expect(Date.parse(read.window.to)).toBeLessThan(Date.parse(later.eventTime));
      const after = caseOf(estate, id);
      const lines = earlierLines(after);
      expect(lines.join(" ")).not.toContain("did not read this case's calls again");
      expect(lines.join(" ")).not.toContain("what is shown is from an earlier check");
      // The view is the earlier view, whole, as it was laid before: only the sentence differs.
      const whole = (c: Case) => ({
        headline: c.headline,
        actors: c.actors.map((a) => [a.actor_id, a.first_seen, a.last_seen, a.evidence]),
        timeline: c.timeline,
        evidence: c.evidence,
        severity: c.severity,
        confidence: c.confidence,
      });
      expect(whole(after)).toEqual(whole(view));
      const from = dateTimeWords(Date.parse(read.window.from));
      const to = dateTimeWords(Date.parse(read.window.to));
      expect(lines).toEqual([
        `The ${changeCheck(hourly)} read this case's calls again; it read events from ${from} to ${to}, so the case's records from outside that read are from an earlier check.`,
      ]);
      expect(words(after.could_not_check[0] ?? [])).toBe(lines[0]);
      const page = caseBody(shown(estate), after);
      expect(page).toContain("read this case&#39;s calls again; it read events from");
      expect(page).not.toContain("did not read this case&#39;s calls again");

      // An hourly check a minute later still reads to before the policy: one line, its own, and the policy kept.
      estate.clock.advance(MIN);
      const again = await liveRun(estate, 5, { again: true, profile: "log" });
      const twice = caseOf(estate, id);
      expect(Date.parse(homeRead(again).window.to)).toBeLessThan(Date.parse(later.eventTime));
      expect(earlierLines(twice)).toHaveLength(1);
      expect(earlierLines(twice)[0]).toMatch(
        new RegExp(`^The ${changeCheck(again)} read this case's calls again;`, "u"),
      );
      expect(twice.evidence.map((e) => e.name).sort()).toEqual(["CreateRole", "PutBucketLifecycle", "PutRolePolicy"]);

      // The next hourly check reads the policy too: its own view, with no line.
      estate.clock.advance(HOUR);
      await liveRun(estate, 6, { again: true, profile: "log" });
      const next = caseOf(estate, id);
      expect(earlierLines(next)).toEqual([]);
      expect(next.evidence.map((e) => e.name)).toContain("CreateRole");
    },
    TIMEOUT,
  );

  it(
    "a read of the whole window that lacks the calls because they are older than it shows what it read, with no such line",
    async () => {
      const estate = makeOfflineEstate();
      const { id, at } = await openedByHourly(estate);
      estate.clock.advance(26 * HOUR);
      const hourly = await liveRun(estate, 4, { again: true, profile: "log" });
      const read = homeRead(hourly);
      expect(read.status).toBe("OK");
      expect(Date.parse(read.window.from)).toBeGreaterThan(at);
      expect(indexOf(estate, "log", hourly.run_id).find((c) => c.case_id === id)?.status).toBe("suspected");
      const after = caseOf(estate, id);
      expect(earlierLines(after)).toEqual([]);
      expect(after.evidence.some((e) => e.name === "CreateRole")).toBe(false);
    },
    TIMEOUT,
  );
});
