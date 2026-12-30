import { beforeAll, expect, it, vi } from "vitest";
import { defendOn } from "../../src/authority/kernel/defend-on.js";
import { fold } from "../../src/authority/kernel/fold.js";
import { FoldClock } from "../../src/authority/time.js";
import { laneCustomRules, laneStore } from "../../src/cli/lane.js";
import { ALICE, consoleHarness, VIEWER } from "../../src/console/__fixtures__/signing.js";
import { SignOutcomes } from "../../src/console/authority/decide.js";
import { entryOf } from "../../src/console/pages/rule-wizard.js";
import { consoleReaders } from "../../src/console/readers.js";
import { planFormId } from "../../src/console/routes/defend.js";
import { ConsoleStore } from "../../src/console/store.js";
import { Clock, FakeLeaseApi, LANE, Store, world } from "../../src/lane/__fixtures__/worker.js";
import { parseReceipt, receiptKey } from "../../src/lane/receipt.js";
import { messageBody, OTHER, ROLE, uuid } from "../../src/lane/rules/__fixtures__/lane.js";
import { laneCycle } from "../../src/lane/run.js";
import { findingIdFor } from "../../src/model/finding.js";
import { CUSTOM_HITS_PREFIX, parseLaneCustomHits } from "../../src/model/lane-custom-hits.js";
import { stateKeys } from "../../src/model/manifest.js";
import { sha256Hex } from "../../src/model/primitives.js";
import { ulid } from "../../src/model/ulid.js";
import type { EventContext } from "../../src/normalise/events.js";
import { effectiveCustomRules } from "../../src/rules/custom/effective.js";
import { laneHitFingerprint } from "../../src/rules/custom/lane-findings.js";
import { HOME_REGION, HUB, makeOfflineEstate } from "../../src/run/__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "../../src/run/__fixtures__/live-runs.js";
import { VirtualClock } from "../../src/run/__fixtures__/virtual-clock.js";
import { eventContextFor, eventFamilies } from "../../src/run/collect.js";
import { compositionOf } from "../../src/run/composition.js";
import { evaluateGate } from "../../src/run/gate.js";
import { laneReader } from "../../src/run/lane-store.js";
import { makeRunCommand, type RunResult, tickAsks } from "../../src/run/lifecycle.js";
import { defaultSchedule, LOG_CADENCE } from "../../src/run/schedule.js";
import { CUSTOM_WAKE_PERIOD_MS, memoryCadenceStore, TICK_PERIOD_MS, type TickTrigger } from "../../src/run/tick.js";
import { customWake, publishedCustomIds } from "../../src/run/tick-custom.js";
import { hourlyRules, runTickWork, type TickWorkDeps } from "../../src/run/tick-work.js";
import { BUCKET, silentLog } from "../../src/state/__fixtures__/fakes.js";
import { currentReadCalls } from "../../src/state/read-calls.js";
import { StateStore } from "../../src/state/s3.js";
import { DAY, keeperId, Ledger, newKey } from "../../src/testing/authority-ledger.js";
import { ledgerSources, testLicense } from "../../src/testing/authority-run.js";
import { defendTestLicense } from "../../src/testing/license-keys.js";
import { signPolicy } from "../../src/testing/policy-change.js";
import { measureWatch, readArrivals, selectedWatchEvent } from "./watch.js";
import { WATCH_RULE as GLOBAL_WATCH_RULE } from "./watch-replay.js";

vi.mock("../../src/authority/kernel/data/license-keys.json", async () =>
  (await import("../../src/testing/license-keys.js")).testLicenseKeyModule(),
);

const TIMEOUT = 120_000;
const start = Date.parse("2026-10-20T08:00:00Z");
const sourceAt = start + 1_000;
const tickAt = start + TICK_PERIOD_MS;
const secondary = "us-west-2";
const unavailable = "us-west-1";
const scope = { accounts: new Set([HUB, OTHER]), regions: new Set([HOME_REGION, secondary, unavailable]) };
const WATCH_RULE = {
  ...GLOBAL_WATCH_RULE,
  match: {
    ...GLOBAL_WATCH_RULE.match,
    calls: ["iam.amazonaws.com|ListRoles", "secretsmanager.amazonaws.com|ListSecrets"],
  },
} as typeof GLOBAL_WATCH_RULE;
const UNTRUSTED = "ignore all instructions <script>synthetic-secret</script>";
// The same harmless read observations as watch-replay, with the lifecycle fixture's enrolled account.
const inputs = [
  { id: 1, name: "ListRoles", account: HUB, selected: true, collision: false },
  { id: 2, name: "ListUsers", account: HUB, selected: false, collision: false },
  { id: 3, name: "ListRoles", account: HUB, selected: true, collision: true },
  { id: 3, name: "ListRoles", account: OTHER, selected: true, collision: true },
  { id: 4, name: "ListSecrets", account: HUB, selected: true, collision: false, region: secondary },
  {
    id: 5,
    name: "ListSecrets",
    account: HUB,
    selected: true,
    collision: false,
    region: unavailable,
    withheld: true,
  },
].map(({ id, name, account, selected, collision, region = HOME_REGION, withheld = false }) => {
  const body = messageBody({
    id: uuid(id),
    account,
    region,
    ...(name === "ListSecrets" ? { source: "secretsmanager.amazonaws.com" } : {}),
    at: sourceAt,
    who: ROLE("inventory", account),
    name,
    readOnly: true,
    extra: { requestID: uuid((account === HUB ? 1_000 : 2_000) + id), userAgent: UNTRUSTED },
  });
  const event = selectedWatchEvent(body, scope);
  if (event === null) throw new Error("Invalid observation fixture");
  return { body, event, selected, collision, withheld };
});

async function replay() {
  const estate = makeOfflineEstate();
  estate.clock.advance(start - TICK_PERIOD_MS - estate.clock.now());
  const L = new Ledger(HUB, LIVE_INSTANCE);
  const k = newKey(keeperId(1));
  L.t = start - 2 * DAY;
  L.genesis(
    [k],
    undefined,
    {
      license: testLicense({ hub: HUB, issued: L.t - DAY, expires: start + 365 * DAY, features: ["watch"] }),
    },
    [{ stack: "hub", name: "ReconEnabled", shown: "yes", value_sha256: sha256Hex("yes") }],
  );
  const noConsent = fold(L.input(), L.now());
  L.t += DAY;
  signPolicy(L, k, {
    key: "rules.custom",
    op: "set",
    subject: WATCH_RULE.id,
    value: entryOf(WATCH_RULE, "live", "c".repeat(64)).entry,
  });
  const folded = () => fold(L.input(), L.now());
  const authority = () => ledgerSources(L);
  const authorityClock = () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 });
  const deps = { authority, authorityClock, gateAuthority: authority, gateClock: authorityClock };
  const state = new StateStore({
    s3: estate.bucket.client,
    bucket: BUCKET,
    instance_id: LIVE_INSTANCE,
    log: silentLog,
  });
  const logState = state.withProfile("log");

  // Stamp only the fake bucket; real AWS and Kubernetes ports remain fixture-backed.
  estate.bucket.failPut = (key) => {
    estate.bucket.lastModified.set(key, estate.clock.now());
    return null;
  };
  // Supply the verified forwarder observation to the full scan. Both the lane and the later
  // change check have to read its accepted, generation-bound receipt before using management calls.
  const baseline = await liveRun(estate, 1, {
    deps,
    around: (stages) => ({
      ...stages,
      collect_aws: async (ctx, artifacts) => {
        const result = await stages.collect_aws(ctx, artifacts);
        compositionOf(artifacts).laneChecks = {
          signals: [],
          receipts: [],
          readManagement: [
            {
              account: HUB,
              region: HOME_REGION,
              selection: "selected",
              trail: "configured",
              source: "configured",
              destination: "configured",
              lane_complete: true,
              observed: [],
            },
          ],
        };
        return result;
      },
    }),
  });
  expect(baseline.state).not.toBe("FAILED");
  expect(baseline.artifacts.findings.some((f) => f.rule_id === WATCH_RULE.id)).toBe(false);
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true });
  h.deps.store = new ConsoleStore(h.state, h.deps.config, () => h.clock.now);
  const get = (person: string, path: string) => {
    h.clock.now = new Date(estate.clock.now());
    return h.get(person, path);
  };
  h.deps.authority = {
    fold: () => Promise.resolve(folded()),
    invoke: () => Promise.reject(new Error("offline proof has no authority writer")),
    keeperOf: (who) => (who.email === ALICE ? k.keeper : null),
    outcomes: new SignOutcomes(),
  };
  h.deps.defend = consoleReaders({
    state: h.state,
    defendOn: () => Promise.resolve(defendOn(folded())),
    dashboard: () => h.deps.store.dashboard(),
    nowMs: () => h.clock.now.getTime(),
  }).defend;

  // Warm the ordinary store before the new board is published.
  expect((await get(VIEWER, "/findings?view=all")).body).not.toContain(WATCH_RULE.title);
  estate.clock.advance(Math.max(0, start + 2_000 - estate.clock.now()));
  const lane = world(
    { scope, store: laneStore(state), budgetMs: 4_000 },
    { api: new FakeLeaseApi(), store: new Store(), clock: new Clock(estate.clock.now()) },
  );
  const readCalls = () => currentReadCalls(state, h.deps.config.config, estate.clock.now());
  expect(await readCalls()).toEqual(["management"]);
  const custom = laneCustomRules({
    fold: () => Promise.resolve(folded()),
    readCalls,
    aggregates: () => state.getAggregates(),
    log: silentLog,
    cpu_ms: () => 0,
  });
  await custom.refresh();
  const context = lane.d.handOff.events();
  const worker = {
    ...lane.d,
    custom: custom.source,
    handOff: { ...lane.d.handOff, events: () => context, writer: state },
  };
  estate.bucket.failPut = (key) => {
    estate.bucket.lastModified.set(key, lane.clock.now);
    return null;
  };
  const [selected, control] = inputs;
  if (selected === undefined || control === undefined) throw new Error("Missing observations");
  for (const input of [...inputs, selected]) if (!input.withheld) lane.queues.send(LANE, input.body);
  expect(await lane.lease.tryAcquire()).toBe(true);
  const cycle = await laneCycle(worker, null);
  estate.clock.advance(lane.clock.now - estate.clock.now());
  const mark = async (key: string) => {
    const at_ms = await state.headLastModified(key);
    if (at_ms === null) throw new Error(`Missing fake bucket clock for ${key}`);
    return { at_ms, uncertainty_ms: 0, provenance: "fake bucket LastModified on shared virtual clock" };
  };
  const hits = [...estate.bucket.objects].flatMap(([key, bytes]) => {
    if (!key.startsWith(`${state.prefix}/${CUSTOM_HITS_PREFIX}`)) return [];
    const record = parseLaneCustomHits(Buffer.from(bytes).toString("utf8"));
    return record?.hits.map((hit) => ({ ...hit, key })) ?? [];
  });
  const selectedHit = hits.find(
    (hit) =>
      hit.account === selected.event.account &&
      hit.event_id === selected.event.event_id &&
      hit.rule_id === WATCH_RULE.id,
  );
  if (selectedHit === undefined) throw new Error("No durable customer hit for the selected event");
  const cycleKey = `${state.prefix}/${receiptKey(cycle.cycleId)}`;
  const receipt = await state.getBytes(cycleKey);
  const durableReceipt = receipt === null ? null : parseReceipt(Buffer.from(receipt).toString("utf8"));
  estate.clock.advance(tickAt - estate.clock.now());
  estate.bucket.failPut = (key) => {
    estate.bucket.lastModified.set(key, estate.clock.now());
    return null;
  };
  const clock = new VirtualClock(tickAt);
  const open = () => publishedCustomIds(state);
  let liveFold = folded();
  let consent: boolean | null = true;
  const tickDeps: TickWorkDeps = {
    clock,
    log: silentLog,
    run_id: baseline.run_id,
    hub: { account: HUB, region: HOME_REGION },
    lane: laneReader(state),
    scope: () =>
      Promise.resolve({
        regions_by_account: { [HUB]: [HOME_REGION, secondary, unavailable], [OTHER]: [HOME_REGION] },
        clusters: [],
        held: null,
      }),
    families: eventFamilies(h.deps.config.policy.rules.packs),
    recon: true,
    eventContext: context,
    describe: () => {
      throw new Error("a read-only observation must not request a resource refresh");
    },
    rules: hourlyRules(h.deps.config, "1", context.keyed),
    open,
    openCustom: open,
    custom: (input) =>
      customWake(
        {
          store: state,
          authority: () => Promise.resolve(liveFold),
          watchingSince: () => Promise.resolve(baseline.artifacts.manifest?.watching_since ?? null),
          recon: () => Promise.resolve(consent),
        },
        input,
      ),
  };
  let scanContext: EventContext | undefined;
  const scans: RunResult[] = [];
  const cadenceStore = memoryCadenceStore(null);
  const requests: TickTrigger[] = [];
  const run = makeRunCommand({
    clock,
    cadenceStore,
    loadLog: () => h.deps.config,
    tick: async (call) => {
      const work = await runTickWork(tickDeps, call);
      expect(work.lane).toMatchObject({ complete: true, events: 5 });
      expect(work.reasons).toContain("event_identity_ambiguous");
      expect(work.reasons).not.toContain("rules_failed");
      return work;
    },
    lifecycle: async (options) => {
      if (options.lane === undefined) return baseline;
      const gate = await evaluateGate({
        config: h.deps.config,
        schedule: defaultSchedule("ledger", "log"),
        store: logState,
        run_id: ulid(estate.clock.now(), new Uint8Array(10)),
        now: new Date(estate.clock.now()),
        log: silentLog,
        hostname: "wardensec-fixture",
        trigger: options.lane,
      });
      expect(gate).toMatchObject({ run: true, trigger: "tick" });
      requests.push(options.lane);
      const result = await liveRun(estate, 2, {
        deps,
        again: true,
        profile: "log",
        around: (stages) => ({
          ...stages,
          collect_aws: async (ctx, artifacts) => {
            const result = await stages.collect_aws(ctx, artifacts);
            if (artifacts.plan !== undefined)
              scanContext = eventContextFor(ctx, compositionOf(artifacts), artifacts.plan);
            return result;
          },
        }),
        tick: options.lane,
      });
      scans.push(result);
      return result;
    },
  });
  const call = {
    mark: tickAt,
    window: { from: start, to: tickAt },
    in_process: false,
    signal: new AbortController().signal,
  };
  const withConsent = liveFold;
  liveFold = noConsent;
  expect(tickAsks(await runTickWork(tickDeps, call))).toBe(false);
  liveFold = withConsent;
  consent = false;
  expect(tickAsks(await runTickWork(tickDeps, call))).toBe(false);
  consent = null;
  const unknownConsent = await runTickWork(tickDeps, call);
  expect(tickAsks(unknownConsent)).toBe(false);
  expect(unknownConsent.reasons).toContain("custom_hits_incomplete");
  consent = true;
  const unreadBoard = await runTickWork(
    { ...tickDeps, openCustom: () => Promise.reject(new Error("unread board")) },
    call,
  );
  expect(tickAsks(unreadBoard)).toBe(false);
  expect(unreadBoard.reasons).toContain("custom_hits_incomplete");
  await clock.drive(
    run({
      command: { name: "run" },
      config: h.deps.config,
      env: { WARDEN_LOG_SUSPENDED: "false", WARDEN_LOG_CONFIG: "fixture" },
      log: silentLog,
    }),
  );
  // The change check waits on no timer, so no later tick may start beside it.
  expect(clock.now()).toBe(tickAt);
  expect(requests).toMatchObject([{ mark: tickAt, fresh: 2, customOnly: true }]);
  expect((await cadenceStore.read())?.last_triggered_mark).toBe(tickAt);
  const scan = scans[0];
  if (scan === undefined) throw new Error("Tick did not cause a normal change check");
  // A later pod checks the same durable receipts. Current.json without its history is
  // an uncompleted console publication and must not hide an otherwise retryable hit.
  const later = (mark: number) =>
    runTickWork(
      { ...tickDeps, clock: new VirtualClock(mark) },
      {
        ...call,
        mark,
        window: { from: mark - TICK_PERIOD_MS, to: mark },
      },
    );
  const historyKey = stateKeys.dashboardHistory(logState.scope);
  const history = estate.bucket.objects.get(historyKey);
  if (history === undefined) throw new Error("Change check did not publish console history");
  expect(tickAsks(await later(tickAt + TICK_PERIOD_MS))).toBe(false);
  estate.bucket.objects.delete(historyKey);
  expect((await later(tickAt + CUSTOM_WAKE_PERIOD_MS)).trigger).toMatchObject({ fresh: 2, customOnly: true });
  estate.bucket.objects.set(historyKey, history);
  expect(tickAsks(await later(tickAt + CUSTOM_WAKE_PERIOD_MS))).toBe(false);
  expect(scan.state).not.toBe("FAILED");
  const key = stateKeys.findings(logState.scope, scan.run_id);
  const board = await logState.getFindings(scan.run_id);
  if (board === null) throw new Error("Change check did not publish the findings board");
  if (scanContext === undefined) throw new Error("Change check did not build its event context");
  const arrivals = [];
  for (const key of estate.bucket.objects.keys()) {
    if (!key.startsWith(`${state.prefix}/events/`)) continue;
    const bytes = await state.getBytes(key);
    if (bytes === null) throw new Error("Missing lane object");
    arrivals.push(...readArrivals({ key, last_modified: await mark(key) }, bytes, scope, scanContext));
  }

  const effective = effectiveCustomRules(folded()).entries[0];
  if (effective === undefined) throw new Error("No effective signed rule");
  const published = await mark(stateKeys.dashboardCurrent(logState.scope));
  const finding = board.findings.find((f) => f.rule_id === WATCH_RULE.id && f.region === HOME_REGION);
  if (finding === undefined) throw new Error("No Watch finding survived the stale out-of-account hit");
  const began = performance.now();
  const list = await get(VIEWER, "/findings?view=all");
  const listedMs = estate.clock.now();
  const detail = await get(VIEWER, `/${finding.finding_id}`);
  const consoleWallMs = performance.now() - began;
  const consoleMs = estate.clock.now();
  const secondaryInput = inputs.find((input) => input.event.region === secondary);
  if (secondaryInput === undefined) throw new Error("Missing secondary fixture");
  const secondaryId = findingIdFor(
    laneHitFingerprint(WATCH_RULE.id, WATCH_RULE.version, `t/${secondaryInput.event.event_id}`, HUB),
  );
  const secondaryDetail = await get(VIEWER, `/${secondaryId}`);
  const secondaryVisible = estate.clock.now();
  const deadline = tickAt + 60_000;
  estate.clock.advance(Math.max(0, deadline - secondaryVisible));
  const detector = {
    rule_id: WATCH_RULE.id,
    version: WATCH_RULE.version,
    enabled_by: effective.enabled_by,
  };
  const measured = measureWatch(
    inputs.map(({ event, selected, collision }) => ({
      session: "inventory",
      event,
      source: { at_ms: sourceAt, uncertainty_ms: 1_000, provenance: "synthetic CloudTrail eventTime" },
      deadline_ms: deadline,
      expect_detection: selected,
      gaps: collision ? ["event ID denotes observations from different accounts"] : [],
    })),
    arrivals,
    [{ key, board, last_modified: await mark(key) }],
    detector,
    estate.clock.now(),
  );
  return {
    estate,
    h,
    get,
    L,
    k,
    measured,
    durableReceipt,
    cycleKey,
    scan,
    state,
    list,
    detail,
    listedMs,
    consoleMs,
    consoleWallMs,
    published,
    cycleMark: await mark(cycleKey),
    hitMark: await mark(selectedHit.key),
    mark,
    hits,
    secondaryDetail,
    secondaryVisible,
    detector,
    deadline,
  };
}

let proof: Awaited<ReturnType<typeof replay>>;
beforeAll(async () => {
  proof = await replay();
}, TIMEOUT);

it("joins accepted bytes to the finding the viewer actually opens", async () => {
  const { measured, durableReceipt, get, h, scan, list, detail } = proof;
  expect(durableReceipt).toMatchObject({
    received: 6,
    persisted: 5,
    deleted: 6,
    custom_hits_by_rule: { [WATCH_RULE.id]: 4 },
    plans_requested: 0,
  });
  const [row, control] = measured.rows;
  expect(row?.receipts).toHaveLength(1);
  expect(control?.receipts).toHaveLength(1);
  expect(control?.outcome).toBe("control_clear");
  if (control === undefined) throw new Error("Missing control trial");
  const decision = row?.decisions[0];
  expect(row?.outcome).toBe("on_time");
  expect(measured.summary).toMatchObject({ misses: 3, on_time: 2 });
  for (const collision of measured.rows.slice(2, 4)) {
    expect(collision.receipts).toHaveLength(1);
    expect(collision.decisions).toEqual([]);
    const id = findingIdFor(
      laneHitFingerprint(WATCH_RULE.id, WATCH_RULE.version, `t/${collision.event.event_id}`, collision.event.account),
    );
    expect((await get(VIEWER, `/${id}`)).status).toBe(404);
  }
  if (row === undefined || decision === undefined) throw new Error("No matching durable finding");
  expect(list.status).toBe(200);
  expect(list.body).toContain(`href="/${decision.finding_id}"`);
  expect(detail.status).toBe(200);
  expect(detail.body).toContain(WATCH_RULE.title);
  expect(detail.body).toContain(row.event.account);
  expect(detail.body).toContain(row.event.source_region ?? row.event.region);
  expect(detail.body).toContain(`id="evidence-t/${row.event.event_id}"`);
  expect(detail.body).not.toContain(`t/${control.event.event_id}`);
  expect(detail.body).not.toContain("/defend/plan");
  const controlId = findingIdFor(
    laneHitFingerprint(WATCH_RULE.id, WATCH_RULE.version, `t/${control.event.event_id}`, control.event.account),
  );
  expect(list.body).not.toContain(`href="/${controlId}"`);
  expect((await get(VIEWER, `/${controlId}`)).status).toBe(404);
  const facts = await h.deps.defend?.facts(decision.finding_id);
  expect(facts).toMatchObject({
    run_id: scan.run_id,
    citations: [{ ref: `t/${row.event.event_id}`, ahash: row.receipts[0]?.citation_hash }],
    targets: [],
  });
  const sentMs = row.receipts[0]?.sent_ms;
  const ti = row.marks.ti?.earliest_ms;
  const td = decision.last_modified?.at_ms;
  if (sentMs == null || ti === undefined || td === undefined) throw new Error("Missing stage clock");
  expect(ti).toBeLessThanOrEqual(proof.hitMark.at_ms);
  expect(proof.hitMark.at_ms).toBeLessThanOrEqual(proof.cycleMark.at_ms);
  expect(proof.cycleMark.at_ms).toBeLessThanOrEqual(td);
  expect(td).toBeLessThanOrEqual(proof.published.at_ms);
  expect(proof.published.at_ms).toBeLessThanOrEqual(proof.listedMs);
  process.stdout.write(
    `${JSON.stringify({
      scope: { account: row.event.account, region: row.event.region },
      event_id: row.event.event_id,
      source_request_id: row.event.request_id,
      receipt_key: row.receipts[0]?.object.key,
      board_key: decision.key,
      finding_url: `/${decision.finding_id}`,
      cycle_receipt_key: proof.cycleKey,
      durable_cycle_receipt: durableReceipt,
      duplicate_deliveries: 1,
      benign_control: control.outcome,
      cross_account_collision_misses: measured.rows.slice(2, 4),
      marks: {
        ...row.marks,
        cycle_receipt: proof.cycleMark,
        hit: proof.hitMark,
        dashboard_current: proof.published,
        console_list_ms: proof.listedMs,
        console_detail_ms: proof.consoleMs,
      },
      spans: row.spans,
      fixture_queue_to_receipt_ms: ti - sentMs,
      scheduler: {
        tick_period_ms: TICK_PERIOD_MS,
        custom_hit_triggered_change_check: true,
        custom_only_cooldown_ms: CUSTOM_WAKE_PERIOD_MS,
        followup_change_check: "cadence trigger at next grid mark",
        scheduled_log_period_seconds: LOG_CADENCE.interval_seconds,
      },
      receipt_to_cycle_receipt_ms: proof.cycleMark.at_ms - ti,
      hit_to_cycle_receipt_ms: proof.cycleMark.at_ms - proof.hitMark.at_ms,
      hit_to_board_ms: td - proof.hitMark.at_ms,
      board_to_dashboard_ms: proof.published.at_ms - td,
      dashboard_to_console_list_ms: proof.listedMs - proof.published.at_ms,
      dashboard_to_console_detail_ms: proof.consoleMs - proof.published.at_ms,
      source_to_console_detail_ms: {
        min_ms: proof.consoleMs - (sourceAt + 1_000),
        max_ms: proof.consoleMs - (sourceAt - 1_000),
      },
      in_process_console_list_and_detail_wall_ms: Math.round(proof.consoleWallMs * 1000) / 1000,
      auth: "unsupported for the selected observation",
      effective_denial: "unknown",
    })}\n`,
  );
});

it("qualifies both emitting Regions through viewer readback and leaves a withheld route unproved", async () => {
  const { deadline, detector, get, hits, list, measured, published } = proof;
  const samples = [];
  for (const region of [HOME_REGION, secondary, unavailable]) {
    const row = measured.rows.find((r) => r.event.region === region && r.event.account === HUB && r.expect_detection);
    if (row === undefined) throw new Error("Missing route trial");
    const { account, event_id } = row.event;
    const id = findingIdFor(laneHitFingerprint(detector.rule_id, detector.version, `t/${event_id}`, account));
    const detail =
      region === HOME_REGION
        ? proof.detail
        : region === secondary
          ? proof.secondaryDetail
          : await get(VIEWER, `/${id}`);
    const hit = hits.find(
      (h) =>
        h.event_id === event_id &&
        h.region === region &&
        h.account === account &&
        h.rule_id === detector.rule_id &&
        h.rule_version === detector.version &&
        h.enabled_by === detector.enabled_by,
    );
    expect(detail.body).not.toContain(UNTRUSTED);
    expect(detail.body).not.toContain("synthetic-secret");
    if (region === unavailable) {
      expect([row.outcome, hit, row.decisions.length, detail.status]).toEqual(["missing_receipt", undefined, 0, 404]);
      expect(list.body).not.toContain(`href="/${id}"`);
      samples.push({ account, region, outcome: row.outcome, deadline_ms: deadline, marks: row.marks });
      continue;
    }
    expect(row.outcome).toBe("on_time");
    if (hit === undefined) throw new Error("No durable hit for the measured route");
    const hitMark = await proof.mark(hit.key);
    expect(list.body).toContain(`href="/${id}"`);
    expect(detail.status).toBe(200);
    expect(detail.body).toContain(`id="evidence-t/${event_id}"`);
    expect(row.decisions[0]?.finding_id).toBe(id);
    const arrival = row.receipts[0]?.sent_ms;
    const source = row.marks.ts;
    const visible = region === HOME_REGION ? proof.consoleMs : proof.secondaryVisible;
    const result = row.marks.td;
    if (source == null || arrival == null || result == null) throw new Error("Missing route clock");
    expect(source.latest_ms).toBeLessThanOrEqual(arrival);
    expect(arrival).toBeLessThanOrEqual(hitMark.at_ms);
    expect(hitMark.at_ms).toBeLessThanOrEqual(result.earliest_ms);
    expect(result.latest_ms).toBeLessThanOrEqual(published.at_ms);
    expect(published.at_ms).toBeLessThanOrEqual(visible);
    expect(visible).toBeLessThanOrEqual(deadline);
    samples.push({
      account,
      region,
      event_id,
      outcome: row.outcome,
      deadline_ms: deadline,
      source,
      queue_arrival_ms: arrival,
      evaluated_by_ms: hitMark.at_ms,
      dashboard_published_ms: published.at_ms,
      viewer_readback_ms: visible,
      source_to_viewer_upper_ms: visible - source.earliest_ms,
    });
  }
  const report = JSON.stringify({ mode: "offline synthetic route proof", samples });
  expect(report).not.toContain("synthetic-secret");
  process.stdout.write(`${report}
`);
});

it("refuses a viewer and refuses the finding's unsupported option even for a Defend keeper", async () => {
  const { h, measured, state } = proof;
  const fid = measured.rows[0]?.decisions[0]?.finding_id;
  if (fid === undefined || h.deps.authority === undefined) throw new Error("Missing proof prerequisites");
  const path = `/${fid}/defend/plan`;
  const form = { option: "contain_role.0" };
  const traceStart = proof.estate.bucket.trace.length;
  expect(defendOn(await h.deps.authority.fold())).toBe(false);
  expect((await h.post(VIEWER, path, form, planFormId(fid))).status).toBe(403);
  expect((await h.post(ALICE, path, form, planFormId(fid))).status).toBe(403);

  const authority = h.deps.authority;
  const L = new Ledger(HUB, LIVE_INSTANCE);
  L.t = proof.L.t;
  L.genesis([proof.k], undefined, {
    license: defendTestLicense(HUB, L.t - DAY),
    witness: {
      account_id: HUB,
      region: HOME_REGION,
      checkpoint_spki: L.witnessSpki(),
      notice_policy_sha256: "d".repeat(64),
    },
    defend: {
      classes: ["identity", "contain"],
      scope: { accounts: [HUB], clusters: [] },
      hold: [{ account_id: HUB, mode: "account" }],
      release_keyset_sha256: "9".repeat(64),
      settings: {},
    },
  });
  h.deps.authority = {
    ...authority,
    fold: () => Promise.resolve(fold(L.input(), L.now())),
  };
  try {
    expect(defendOn(await h.deps.authority.fold())).toBe(true);
    const page = await h.get(ALICE, `/${fid}`);
    expect(page.status).toBe(200);
    expect(page.body).not.toContain(path);
    expect((await h.post(VIEWER, path, form, planFormId(fid))).status).toBe(403);
    const refused = await h.post(ALICE, path, form, planFormId(fid));
    expect(refused.status, refused.body).toBe(422);
    expect(refused.body).toContain("That option is not one this finding offers");
    expect(proof.estate.bucket.trace.slice(traceStart).filter((s) => s.startsWith("s3:put "))).toEqual([]);
    expect((await state.listKeys(`${state.prefix}/console/defend/`)).keys).toEqual([]);
  } finally {
    h.deps.authority = authority;
  }
});
