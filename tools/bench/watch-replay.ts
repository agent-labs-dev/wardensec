import { pathToFileURL } from "node:url";
import { laneStore } from "../../src/cli/lane.js";
import { FakeClock } from "../../src/collectors/aws/__fixtures__/clock.js";
import { makeCtx } from "../../src/collectors/aws/__fixtures__/context.js";
import { collectLaneObjects } from "../../src/collectors/aws/trail-stream.js";
import { parseUnknown } from "../../src/json/parse.js";
import { LANE, world } from "../../src/lane/__fixtures__/worker.js";
import { ACCT, messageBody, OTHER, ROLE, SCOPE, T0, uuid } from "../../src/lane/rules/__fixtures__/lane.js";
import { CustomState, laneCycle } from "../../src/lane/run.js";
import type { EventRecord } from "../../src/model/event.js";
import { stateKeys } from "../../src/model/manifest.js";
import { ulid } from "../../src/model/ulid.js";
import { normaliseCloudTrailRecord } from "../../src/normalise/events.js";
import { rule } from "../../src/rules/custom/__fixtures__/estate.js";
import { customLaneFindings } from "../../src/rules/custom/lane-findings.js";
import { readLaneCustomHits } from "../../src/run/lane-custom-hits.js";
import { laneReader } from "../../src/run/lane-store.js";
import { eventsOf } from "../../src/run/pages.js";
import { BUCKET, boardFor, fakeBucket, INSTANCE, silentLog } from "../../src/state/__fixtures__/fakes.js";
import { StateStore } from "../../src/state/s3.js";
import {
  type BoardObservation,
  type ClockMark,
  measureWatch,
  readArrivals,
  selectedWatchEvent,
  type Trial,
} from "./watch.js";

export const WATCH_RULE = rule(
  { over: "event", calls: ["iam.amazonaws.com|ListRoles"], where: { eq: ["failed", false] } },
  {
    id: "CR-001",
    title: "Synthetic role inventory canary",
    what: "A benign fixture was read during the offline qualification.",
    severity: "low",
  },
);
const ENTRY = {
  body: WATCH_RULE,
  provenance: "custom",
  enabled_by: "a".repeat(64),
  severity: WATCH_RULE.severity,
} as const;
const detector = { rule_id: WATCH_RULE.id, version: WATCH_RULE.version, enabled_by: ENTRY.enabled_by };
const sessions = 11;
const observationStart = T0 - 60_000;

function fixture(n: number, control: boolean) {
  const account = n % 2 === 0 ? OTHER : ACCT;
  const region = account === ACCT ? "us-east-1" : "us-west-2";
  const session = `session-${n}`;
  // Both reads belong to the same session; session windows overlap on the virtual clock.
  const at = control ? T0 - 4_000 : n === 3 ? T0 + 3_000 : n === 4 ? T0 + 30_000 : T0 - 3_000;
  const id = 2 * n + Number(control);
  const envelope = parseUnknown(
    messageBody({
      id: uuid(id),
      who: ROLE(session, account),
      name: control ? "ListUsers" : "ListRoles",
      account,
      region,
      at,
      readOnly: true,
      extra: { requestID: uuid(1_000 + id) },
    }),
  );
  if (envelope === null || typeof envelope !== "object") throw new Error("Invalid fixture envelope");
  const body = JSON.stringify({ ...envelope, id: uuid(2_000 + id) });
  const event = selectedWatchEvent(body, SCOPE);
  if (event === null) throw new Error("Invalid Watch benchmark fixture");
  const trial: Trial = {
    session,
    event,
    source: { at_ms: at, uncertainty_ms: 1_000, provenance: "synthetic CloudTrail eventTime" },
    deadline_ms: T0 + (control ? 6_000 : n === 2 ? 1_000 : n <= 8 ? 6_000 : 20_000),
    expect_detection: !control,
    gaps: [],
  };
  return { n, trial, body };
}

export async function replayWatch() {
  const bucket = fakeBucket();
  const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  let failHitWrite = false;
  let cycleNumber = 0;
  const w = world({
    store: laneStore(state),
    budgetMs: 4_000,
    suffix: () => (++cycleNumber).toString(16).padStart(8, "0"),
    custom: () => ({ version: "fixture", entries: [ENTRY], read_calls_on: true, cpu_ms: () => 0 }),
    fetch: () => Promise.reject(new Error("Replay has no CloudTrail fetch")),
  });
  const context = w.d.handOff.events();
  const deps = {
    ...w.d,
    handOff: {
      ...w.d.handOff,
      events: () => context,
      writer: {
        getBytes: state.getBytes.bind(state),
        putBytesOnce: () => Promise.reject(new Error("Watch benchmark forbids plan writes")),
      },
    },
  };
  bucket.failPut = (key) => {
    if (failHitWrite && key.includes("/lane/custom/")) return new Error("Synthetic hit-store write failure");
    w.clock.advance(25);
    // Deterministic store-clock metadata. Only bytes read back from the fake bucket can establish a receipt.
    bucket.lastModified.set(key, w.clock.now);
    return null;
  };
  const mark = async (key: string): Promise<ClockMark | null> => {
    const time = await state.headLastModified(key);
    return time === null
      ? null
      : { at_ms: time, uncertainty_ms: 0, provenance: "fake S3 LastModified (virtual clock)" };
  };
  if (!(await w.lease.tryAcquire())) throw new Error("Replay could not acquire fake lane lease");
  const custom = new CustomState();
  const boards: BoardObservation[] = [];
  const sweep = async (partial: boolean) => {
    const now = new Date(w.clock.now).toISOString();
    const { ctx, pages, sink } = makeCtx({
      account: ACCT,
      region: "us-east-1",
      clock: new FakeClock(w.clock.now),
    });
    const reader = laneReader(state);
    const collected = await collectLaneObjects(
      ctx,
      {
        lane: {
          ...reader,
          list: (dir) => (partial ? Promise.reject(new Error("Synthetic lane listing failure")) : reader.list(dir)),
        },
      },
      sink,
      {
        now,
        window_hours: 1,
        families: ["iam_recon"],
        readManagementEvidence: true,
      },
    );
    const events: EventRecord[] = [];
    for (const page of pages) {
      for (const raw of eventsOf(page)) {
        const r = normaliseCloudTrailRecord(raw, context);
        if (r.ok) events.push(r.record);
      }
    }
    const lane = await readLaneCustomHits(state, observationStart, w.clock.now);
    const built = customLaneFindings({ lane, entries: [ENTRY], events, previous: new Set(), now, hub_account: ACCT });
    const runId = ulid(w.clock.now, new Uint8Array(10));
    await state.putFindings(boardFor(runId, [...built.findings]));
    const board = await state.getFindings(runId);
    if (board === null) throw new Error("Replay board was not durable");
    const key = stateKeys.findings(state.scope, runId);
    boards.push({ key, board, last_modified: await mark(key) });
    return {
      run_id: runId,
      lane_objects_complete: collected.complete,
      event_family_status: collected.families[0]?.coverage.status,
      selected_reads: [...(collected.selected_reads ?? [])].map(([scope, counts]) => ({
        scope,
        counts: Object.fromEntries(counts),
      })),
      hit_read_complete: !lane.unread,
      uncited_hits: built.uncited,
      findings: board.findings.length,
    };
  };
  const run = async (previous: string | null) => {
    const out = await laneCycle(deps, previous, undefined, undefined, custom);
    return {
      cycle_id: out.cycleId,
      received: out.result.receipt.received,
      persisted: out.result.receipt.persisted,
      deleted: out.result.receipt.deleted,
      vendor_hits: out.result.hits.length,
      plan_requests: out.result.receipt.plans_requested,
      custom_hits_written: out.customHitsWritten,
    };
  };
  const fixtures = Array.from({ length: sessions }, (_, i) => [fixture(i + 1, true), fixture(i + 1, false)]).flat();
  for (const f of fixtures.filter((f) => !f.trial.expect_detection || f.n <= 8)) w.queues.send(LANE, f.body);
  const firstHit = fixtures.find((f) => f.n === 1 && f.trial.expect_detection);
  if (firstHit === undefined) throw new Error("Missing duplicate fixture");
  w.queues.send(LANE, firstHit.body);
  const one = await run(null);
  const firstSweep = await sweep(false);

  const missing = fixtures.find((f) => f.n === 9 && f.trial.expect_detection);
  const partial = fixtures.find((f) => f.n === 10 && f.trial.expect_detection);
  if (missing === undefined || partial === undefined) throw new Error("Missing fault fixtures");
  w.queues.send(LANE, firstHit.body);
  w.queues.send(LANE, missing.body);
  failHitWrite = true;
  const two = await run(one.cycle_id);
  failHitWrite = false;
  const secondSweep = await sweep(false);

  w.queues.send(LANE, partial.body);
  const three = await run(two.cycle_id);
  w.clock.advance(15_000);
  const lastSweep = await sweep(true);

  const arrivals = [];
  for (const key of bucket.objects.keys()) {
    if (!key.startsWith(`${state.prefix}/events/`)) continue;
    const bytes = await state.getBytes(key);
    if (bytes === null) throw new Error("Replay lane object vanished");
    arrivals.push(...readArrivals({ key, last_modified: await mark(key) }, bytes, SCOPE, context));
  }
  const trials = fixtures.map((f) =>
    f === partial && !lastSweep.lane_objects_complete
      ? { ...f.trial, gaps: ["decision sweep could not list lane event objects"] }
      : f.trial,
  );
  const report = measureWatch(trials, arrivals, boards, detector, w.clock.now);
  return {
    mode: "offline synthetic Watch replay",
    detector,
    overlapping_sessions: sessions,
    duplicate_deliveries_injected: 2,
    forwarding_rule: null,
    observation: { from_ms: observationStart, through_ms: w.clock.now },
    unavailable: {
      t0: "no external driver action",
      td_console: "no installed operator readback",
      tn: "no notification provider or recipient timing",
      ta_tw_tv: "authority, execution and effective denial outside this replay benchmark",
      to: "no external objective",
    },
    cycles: [one, two, three],
    sweeps: [firstSweep, secondSweep, lastSweep],
    ...report,
  };
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(`${JSON.stringify(await replayWatch(), null, 2)}\n`);
}
