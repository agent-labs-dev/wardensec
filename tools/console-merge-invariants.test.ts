import { readFileSync } from "node:fs";
import { ListObjectsV2Command, type ListObjectsV2CommandInput, ListObjectVersionsCommand } from "@aws-sdk/client-s3";
import ts from "typescript";
import { expect, it, vi } from "vitest";
import { DemoScenario } from "../src/console/__fixtures__/scenarios.js";
import { consoleHarness, VIEWER } from "../src/console/__fixtures__/signing.js";
import { BlastRadius, type Case, type LiveSnapshot, readSnapshot } from "../src/console/model/cases.js";
import { reachFields, readReachForMerge, restoreSnapshot, storedSnapshot } from "../src/console/model/reach-storage.js";
import { noEvaluation, reachNotComputed, reachTest } from "../src/console/model/reach-test.js";
import { caseBody } from "../src/console/pages/case.js";
import { REACH_WORDS } from "../src/console/words/reach.js";
import { eksRemovalScan } from "../src/footprint/__fixtures__/uninstall.js";
import { newestInventory } from "../src/footprint/read.js";
import { inventoryKey, parseInventory } from "../src/footprint/record.js";
import type { AccountReads } from "../src/model/account-reads.js";
import { FindingId, stateKeys } from "../src/model/index.js";
import { AccountId, sha256Hex } from "../src/model/primitives.js";
import type { ReadManagement } from "../src/model/read-management.js";
import { ulid } from "../src/model/ulid.js";
import { dashboardInput } from "../src/render/__fixtures__/dashboard.js";
import {
  advanceLastEvent,
  earlierView,
  reachOf,
  snapshotBytes,
  withCasesOf,
  withKept,
  writeLiveSnapshot,
} from "../src/run/live-snapshot.js";
import { BUCKET, fakeBucket, INSTANCE, RUN_A, RUN_B, silentLog } from "../src/state/__fixtures__/fakes.js";
import { DETAIL_DEADLINE_MS, detailDeadline, optionalWrite } from "../src/state/optional-details.js";
import { StateStore } from "../src/state/s3.js";

const at = "2026-10-22T09:00:00Z";
const later = "2026-10-22T09:01:00Z";
const id = sha256Hex("jewel");
const radius: Case["blast_radius"] = {
  basis: "simulator",
  jewels: [
    {
      class: "secret",
      jewel: { estate: "Secret" },
      certainty: "allowed",
      how: ["The principal can access the secret."],
      since: at,
      evidence: [],
    },
  ],
  observed_count: 1,
  principals_reachable: 1,
  observed_ids: [id],
  principal_ids: [id],
  jewel_ids: [id],
  hidden_ids: [sha256Hex("hidden")],
  tested_count: 1,
  denied_count: 0,
  hidden_count: 1,
  evaluations: { [id]: true },
  complete: true,
  missing: [],
};

async function sample(): Promise<LiveSnapshot> {
  let now = Date.parse(at);
  const scenario = new DemoScenario("attack", { wall: () => now });
  now += 200_000;
  const snapshot = await scenario.snapshot();
  const c = snapshot.cases[0];
  if (!c) throw new Error("Expected case");
  return { ...snapshot, at, cases: [{ ...c, blast_radius: radius }] };
}

const fields = [...(Object.keys(reachFields) as (keyof typeof reachFields)[]), "observed_count"] as const;
it.each(fields)("preserves the known %s through each reach merge when omitted in the update", async (field) => {
  const full = await sample();
  const prior = full.cases[0] as Case;
  const next = { ...prior, blast_radius: { ...radius } };
  delete next.blast_radius[field];
  expect(reachOf(prior.blast_radius, next.blast_radius)[field]).toEqual(radius[field]);
  expect(withKept([next], new Map([[prior.case_id, prior]]))[0]?.blast_radius[field]).toEqual(radius[field]);
  expect(
    earlierView(prior, next, { read: null, check: { kind: "change_check", started: later } }).blast_radius[field],
  ).toEqual(radius[field]);
  expect(withCasesOf(full, { ...full, at: later, cases: [next] }).cases[0]?.blast_radius[field]).toEqual(radius[field]);

  if (field !== "observed_count") {
    const bytes = Buffer.from(
      JSON.stringify(
        [{ ...next.blast_radius, case_id: prior.case_id }].map((row) =>
          Object.fromEntries(
            Object.entries(row).filter(([key]) => key === "case_id" || Object.hasOwn(reachFields, key)),
          ),
        ),
      ),
    );
    const restored = await restoreSnapshot(full, "live/snapshot.json", sha256Hex(bytes), async () => bytes);
    expect(restored.cases[0]?.blast_radius[field]).toEqual(radius[field]);
  }
});

const countWords = {
  tested_count: (b: Case["blast_radius"]) => REACH_WORDS.tests(reachTest(b)),
  denied_count: (b: Case["blast_radius"]) => REACH_WORDS.tests(reachTest(b)),
  hidden_count: (b: Case["blast_radius"]) => REACH_WORDS.tests(reachTest(b)),
  observed_count: (b: Case["blast_radius"]) => REACH_WORDS.observed(b.observed_count, 0),
};
const countFields = Object.keys(BlastRadius.shape).filter((key): key is keyof typeof countWords =>
  key.endsWith("_count"),
);
it.each(countFields)("renders absent %s in words", (field) => {
  const partial = { ...radius };
  delete partial[field];
  delete partial.evaluations;
  const words = countWords[field](partial);
  expect(words).toMatch(field === "tested_count" ? /No access test was recorded/ : /were not counted/);
  if (field === "denied_count") expect(words).not.toContain("0 denied");
});

it("keeps a settled reach outcome while another case publishes a newer outcome", async () => {
  const full = await sample();
  const prior = full.cases[0] as Case;
  const target = { ...prior, case_id: sha256Hex("second case") };
  const objects = new Map<string, Uint8Array>();
  const liveSnapshotKey = () => "live/snapshot.json";
  const get = async (key: string) => objects.get(key) ?? null;
  let hold = false;
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const store = {
    liveSnapshotKey,
    putBytesOnce: async (key: string, body: Uint8Array) => {
      if (hold && !key.endsWith(".outcome.json")) await gate;
      objects.set(key, body);
      return "written" as const;
    },
  };
  const first = storedSnapshot(full, store);
  await new Promise((resolve) => setImmediate(resolve));
  const restored = await restoreSnapshot(first.snapshot, liveSnapshotKey(), first.reference, get);
  hold = true;
  try {
    const update = withCasesOf(restored, {
      ...full,
      at: later,
      cases: [
        target,
        {
          ...prior,
          blast_radius: {
            ...radius,
            tested_count: undefined,
            denied_count: undefined,
            evaluations: undefined,
            missing: [[noEvaluation]],
          },
        },
      ],
    });
    const changed = storedSnapshot(update, store, {
      snapshot: first.snapshot,
      reference: first.reference,
      touched: new Set([target.case_id]),
    });
    const result = await restoreSnapshot(changed.snapshot, liveSnapshotKey(), changed.reference, get);
    const byId = new Map(result.cases.map((c) => [c.case_id, c.blast_radius]));
    expect(byId.get(prior.case_id)?.tested_count).toBe(1);
    expect(byId.get(prior.case_id)?.missing).not.toContainEqual([noEvaluation]);
    expect(byId.get(target.case_id)?.missing).toContainEqual(["Reach details check is still pending."]);
  } finally {
    release();
  }
});

it.each(["create", "replace", "identical intervening write"] as const)("refuses a stale sweep on %s", async (mode) => {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const state = { v: 1, last_sweep_at: at, entries: [] } as const;
  const newSweep = { ...state, entries: [], last_sweep_at: mode === "identical intervening write" ? at : later };
  if (mode !== "create") await store.putBlastSweep({ ...state, entries: [] }, null);
  const etag = (await store.getBlastSweep())?.etag ?? null;
  await store.putBlastSweep(newSweep, etag);
  const report = vi.fn();
  optionalWrite(async () => {
    await store.putBlastSweep({ ...state, entries: [], last_sweep_at: "2026-10-22T09:00:10Z" }, etag);
    return "saved";
  }, report);
  await new Promise((resolve) => setImmediate(resolve));
  expect(report.mock.calls).toEqual([[{ state: "failed", reason: "superseded" }]]);
  expect((await store.getBlastSweep())?.sweep).toEqual(newSweep);
});

it.each(["invalid JSON", "invalid entry", "oversized"] as const)(
  "saves fresh sweep results against a held cache with %s",
  async (problem) => {
    const { store, bucket } = newStore();
    const key = stateKeys.blastSweep(store.scope);
    const entry = {
      principal_arn: "arn:aws:iam::111122223333:role/Operator",
      at,
      ok: true,
      sim_ref: null,
      pairs: [],
      checked: [],
      gaps: [],
    };
    const bad =
      problem === "oversized"
        ? Buffer.alloc(4 * 1024 * 1024 + 1)
        : Buffer.from(
            problem === "invalid JSON" ? "{" : JSON.stringify({ v: 1, last_sweep_at: at, entries: [entry, {}] }),
          );
    bucket.objects.set(key, bad);
    const prior = await store.getBlastSweep();
    expect(prior?.incomplete).toBe(true);
    expect(prior?.sweep?.entries).toEqual(problem === "invalid entry" ? [entry] : undefined);
    const next = { v: 1 as const, last_sweep_at: later, entries: [entry] };
    await store.putBlastSweep(next, prior?.etag ?? null);
    expect((await store.getBlastSweep())?.sweep).toEqual(next);
  },
);

it.each(["run copy", "current copy"] as const)("refuses a stale dashboard write to the %s", async (target) => {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const first = dashboardInput();
  const key =
    target === "run copy" ? stateKeys.dashboardRunInput(store.scope, RUN_B) : stateKeys.dashboardCurrent(store.scope);
  const held = store.putBytesConditional.bind(store);
  let raced = false;
  const condition = vi.spyOn(store, "putBytesConditional").mockImplementation(async (dest, ...args) => {
    if (!raced && dest === key) {
      raced = true;
      await store.putDashboardInput(RUN_B, {
        ...first,
        pack_inputs: [{ pack: "crypto-signing", kind: "kms.key", observed: 3 }],
      });
    }
    return held(dest, ...args);
  });
  try {
    await expect(store.putDashboardInput(RUN_B, first)).rejects.toMatchObject({ code: "STATE_PRECONDITION_FAILED" });
    expect((await store.getDashboardRunInput(RUN_B))?.pack_inputs?.[0]?.observed).toBe(3);
    expect((await store.getDashboardCurrent())?.input.pack_inputs?.[0]?.observed).toBe(3);
  } finally {
    condition.mockRestore();
  }
});

it("keeps the inventory from the first page and names an unread second page", async () => {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const key = `${store.prefix}/${inventoryKey(RUN_A)}`;
  const inventory = eksRemovalScan();
  bucket.putJson(key, inventory);
  const client = bucket.client;
  const send = client.send.bind(client);
  const listing = vi.spyOn(client, "send").mockImplementation((command, ...args) => {
    if (!(command instanceof ListObjectsV2Command)) return send(command, ...args);
    const input = command.input as ListObjectsV2CommandInput;
    return input.ContinuationToken
      ? Promise.reject(new Error("second page unavailable"))
      : Promise.resolve({ Contents: [{ Key: key }], IsTruncated: true, NextContinuationToken: "next" });
  });
  try {
    const result = parseInventory(await newestInventory(store, true)());
    expect(result).toMatchObject({
      ...inventory,
      inventory_listing_gap: "Inventory listing page 2 could not be read.",
    });
    await expect(newestInventory(store)()).rejects.toThrow("ListBucket");
  } finally {
    listing.mockRestore();
  }
});

const snapshotInput = (): Parameters<typeof writeLiveSnapshot>[2] => ({
  run_id: RUN_B,
  at,
  fold: null,
  plans: new Map(),
  cases: { cases: [], notices: [] },
  store: { coverage: { receipts: [] }, events: new Map() } as never,
  handles: { expand: () => undefined } as never,
  agents: {
    on: false,
    models: [],
    day_usd: 5,
    attack_reserve_usd: 0,
    spent_today_usd: 0,
    logging: "unknown",
  },
});

it.each(["full", "first cross-profile", "change check", "event clock"] as const)(
  "refuses a stale %s snapshot write",
  async (path) => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const snapshot = await sample();
    const key = store.liveSnapshotKey();
    const first = path === "first cross-profile";
    const bytes = Buffer.from(JSON.stringify({ ...snapshot, now: { ...snapshot.now, last_event_at: at } }));
    if (!first) await store.putLiveSnapshotBytes(bytes);
    const newer = Buffer.from(JSON.stringify({ ...snapshot, at: later }));
    const send = store.putBytesConditional.bind(store);
    const put = vi.spyOn(store, "putBytesConditional").mockImplementationOnce(async (key, ...args) => {
      const etag = await store.headEtag(key);
      await send(key, newer, "application/json", etag ? { ifMatch: etag } : { ifNoneMatch: true });
      return send(key, ...args);
    });
    try {
      const saved =
        path === "event clock"
          ? await advanceLastEvent(store, silentLog, later, Date.parse(later))
          : await writeLiveSnapshot(store, silentLog, snapshotInput(), path === "full" ? undefined : store, {
              firstFull: first,
            });
      expect(saved).toBe(false);
      expect(bucket.objects.get(key)).toEqual(new Uint8Array(newer));
    } finally {
      put.mockRestore();
    }
  },
);

const extras = {
  pack_inputs: [{ pack: "crypto-signing", kind: "kms.key", observed: 2 }],
  known_good_candidates: [
    {
      account: AccountId.parse("111122223333"),
      rule_id: "V-009" as const,
      fid: FindingId.parse("f/1111111111"),
    },
  ],
};

it.each(Object.keys(extras) as (keyof typeof extras)[])(
  "keeps dashboard %s omitted by a same-run update",
  async (field) => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const first = { ...dashboardInput(), ...extras };
    await store.putDashboardInput(RUN_B, first);
    await new Promise((resolve) => setImmediate(resolve));
    const next = { ...first };
    delete (next as Partial<typeof next>)[field];
    await store.putDashboardInput(RUN_B, next);
    await new Promise((resolve) => setImmediate(resolve));
    expect((await store.getDashboardRunInput(RUN_B))?.[field]).toEqual(extras[field]);
    expect((await store.getDashboardCurrent())?.input[field]).toEqual(extras[field]);
  },
);

it("fits independent reach outcomes for every case and follows their identities when cases move", async () => {
  const full = await sample();
  const prior = full.cases[0] as Case;
  const objects = new Map<string, Uint8Array>();
  const liveSnapshotKey = () => "live/snapshot.json";
  const store = {
    liveSnapshotKey,
    putBytesOnce: (key: string, bytes: Uint8Array) => {
      objects.set(key, bytes);
      return Promise.resolve("written" as const);
    },
  };
  let stored: ReturnType<typeof storedSnapshot> | undefined;
  for (let i = 0; i < 50; i++) {
    const c = { ...prior, case_id: sha256Hex(String(i)), blast_radius: { ...radius, tested_count: i + 1 } };
    const snapshot = { ...full, cases: [c, ...(stored?.snapshot.cases ?? [])] };
    stored = storedSnapshot(snapshot, store, stored && { ...stored, touched: new Set([c.case_id]) });
  }
  if (!stored?.reference) throw new Error("Expected outcomes");
  expect(Buffer.byteLength(stored.reference) + "reach".length).toBeLessThan(2048);
  await new Promise((resolve) => setImmediate(resolve));
  const reordered = storedSnapshot({ ...stored.snapshot, cases: [...stored.snapshot.cases].reverse() }, store, {
    ...stored,
    touched: new Set(),
  });
  const restored = await restoreSnapshot(
    reordered.snapshot,
    liveSnapshotKey(),
    reordered.reference,
    async (key) => objects.get(key) ?? null,
  );
  expect(restored.cases.map((c) => c.blast_radius.tested_count)).toEqual(Array.from({ length: 50 }, (_, i) => i + 1));
});

const stalls = ["ok", "fails", "times out"] as const;
const mergeMatrix = stalls.flatMap((read) => (["ok", "times out"] as const).map((write) => ({ read, write })));
const stalled = () => new Promise<never>(() => undefined);
const tick = () => new Promise((resolve) => setImmediate(resolve));

const newStore = () => {
  const bucket = fakeBucket();
  return {
    bucket,
    store: new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }),
  };
};

it.each(mergeMatrix)(
  "protects both board copies when the extras read $read and the replacement $write",
  async ({ read, write }) => {
    const { bucket, store } = newStore();
    const original = { ...dashboardInput(), ...extras };
    await store.putDashboardInput(RUN_B, original);
    await tick();
    const keys = [stateKeys.dashboardRunInput(store.scope, RUN_B), stateKeys.dashboardCurrent(store.scope)];
    const prior = keys.map((key) => bucket.objects.get(key));
    const get = store.getBytes.bind(store);
    const put = store.putBytesOnce.bind(store);
    let reading = true;
    const details = (key: string) => key.includes("/extras-v1/") && !key.endsWith(".outcome.json");
    vi.spyOn(store, "getBytes").mockImplementation((key, ...args) => {
      if (!reading || !details(key) || read === "ok") return get(key, ...args);
      return read === "fails" ? Promise.reject(new Error("read unavailable")) : stalled();
    });
    const replacement = vi
      .spyOn(store, "putBytesOnce")
      .mockImplementation((key, ...args) => (write === "times out" && details(key) ? stalled() : put(key, ...args)));
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
    try {
      const next = { ...dashboardInput(), pack_inputs: [{ pack: "crypto-signing", kind: "kms.key", observed: 3 }] };
      const update = store.putDashboardInput(RUN_B, next).then(
        () => true,
        () => false,
      );
      await vi.advanceTimersByTimeAsync(2 * DETAIL_DEADLINE_MS + 10);
      expect(await update).toBe(read === "ok");
      reading = false;
      if (read !== "ok") {
        expect(keys.map((key) => bucket.objects.get(key))).toEqual(prior);
        expect(replacement).not.toHaveBeenCalled();
      }
      const current = (await store.getDashboardCurrent())?.input;
      const history = await store.getDashboardRunInput(RUN_B);
      for (const board of [current, history]) {
        expect(board?.known_good_candidates).toEqual(extras.known_good_candidates);
        expect(board?.pack_inputs?.[0]?.observed).toBe(read === "ok" && write === "ok" ? 3 : 2);
        if (read === "ok" && write === "times out") expect(board?.extras_reason).toBe("timed out");
      }
    } finally {
      vi.useRealTimers();
    }
  },
);

it.each(mergeMatrix)("protects reach when its merge read $read and the replacement $write", async ({ read, write }) => {
  const { bucket, store } = newStore();
  const full = await sample();
  const c = full.cases[0] as Case;
  const first = storedSnapshot(full, store);
  const key = store.liveSnapshotKey();
  await store.putLiveSnapshotBytes(snapshotBytes(first.snapshot), first.reference);
  await tick();
  const prior = bucket.objects.get(key);
  const get = store.getBytes.bind(store);
  const put = store.putBytesOnce.bind(store);
  let reading = true;
  const details = (k: string) => k.includes("/reach-v1/") && !k.endsWith(".outcome.json");
  vi.spyOn(store, "getBytes").mockImplementation((k, ...args) => {
    if (!reading || !details(k) || read === "ok") return get(k, ...args);
    return read === "fails" ? Promise.reject(new Error("read unavailable")) : stalled();
  });
  const replacement = vi
    .spyOn(store, "putBytesOnce")
    .mockImplementation((k, ...args) => (write === "times out" && details(k) ? stalled() : put(k, ...args)));
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
  try {
    const update = async () => {
      const held = await store.getBytesWithEtag(key);
      if (!held) throw new Error("missing snapshot");
      const base = await readReachForMerge(first.snapshot, key, held.reach, (k) => store.getBytes(k), detailDeadline());
      const next = { ...c, blast_radius: { ...c.blast_radius, denied_count: 1, evaluations: { [id]: false } } };
      const stored = storedSnapshot({ ...base.snapshot, cases: [next] }, store, {
        snapshot: first.snapshot,
        reference: base.reference,
        touched: new Set([c.case_id]),
      });
      await store.putLiveSnapshotBytes(snapshotBytes(stored.snapshot), stored.reference, held.etag);
    };
    const updated = update().then(
      () => true,
      () => false,
    );
    await vi.advanceTimersByTimeAsync(2 * DETAIL_DEADLINE_MS + 10);
    expect(await updated).toBe(read === "ok");
    reading = false;
    if (read !== "ok") {
      expect(bucket.objects.get(key)).toEqual(prior);
      expect(replacement).not.toHaveBeenCalled();
    }
    const held = await store.getBytesWithEtag(key);
    const saved = await restoreSnapshot(bucket.getJson(key) as LiveSnapshot, key, held?.reach, (k) =>
      store.getBytes(k),
    );
    expect(saved.cases[0]?.blast_radius.denied_count).toBe(read === "ok" && write === "ok" ? 1 : 0);
  } finally {
    vi.useRealTimers();
  }
});

it.each(["older first", "newer first"] as const)("prefers a newer aggregate denial with %s", async (order) => {
  const full = await sample();
  const original = { ...(full.cases[0] as Case), updated_at: at };
  const denied = {
    ...original,
    updated_at: later,
    blast_radius: { ...original.blast_radius, denied_count: 1, evaluations: undefined },
  };
  const [held, update] = order === "older first" ? [original, denied] : [denied, original];
  for (const result of [
    withKept([update], new Map([[held.case_id, held]]))[0],
    earlierView(held, update, { read: null, check: { kind: "change_check", started: later } }),
    withCasesOf({ ...full, cases: [held] }, { ...full, at: later, cases: [update] }).cases[0],
  ]) {
    expect(result?.blast_radius.denied_count).toBe(1);
    expect(result?.blast_radius.evaluations).toBeUndefined();
  }
});

it("shows a known zero and an uncomputed principal count differently", async () => {
  const snap = await sample();
  const c = snap.cases[0] as Case;
  const unknown = { ...c, blast_radius: { ...radius, principals_reachable: 0, missing: [[reachNotComputed]] } };
  const measured = { ...c, blast_radius: { ...radius, principals_reachable: 0 } };
  expect(caseBody(snap, unknown)).toContain("Reachable users and roles not computed.");
  expect(caseBody(snap, unknown)).not.toContain("0 users and roles reachable.");
  expect(caseBody(snap, measured)).toContain("0 users and roles reachable.");
});

const projections = {
  AccountReads: async (store: StateStore, board: ReturnType<typeof dashboardInput>) => {
    const projection: AccountReads = {
      v: 2,
      generation: 1,
      scope_hash: id,
      total_accounts: board.accounts.length,
      rows: board.accounts.map(({ id }) => ({
        account: id,
        planned: 1,
        completed: 0,
        global: true,
        regions: [],
        result: "failed",
        last_full: null,
      })),
    };
    await store.putDashboardAccountReads(board, projection);
    return { get: (input: typeof board) => store.getDashboardAccountReads(input, 1), projection };
  },
  ReadManagement: async (store: StateStore, board: ReturnType<typeof dashboardInput>) => {
    const projection: ReadManagement = { v: 1, generation: 1, total: 0, rows: [] };
    await store.putDashboardReadManagement(board, projection);
    return { get: (input: typeof board) => store.getDashboardReadManagement(input, 1), projection };
  },
} as const;

const boardBindings = [
  ...readFileSync(new URL("../src/state/s3.ts", import.meta.url), "utf8").matchAll(
    /async putDashboard(\w+)\((?:(?!\n {2}(?:async|private) )[\s\S])*?board_sha256:/g,
  ),
].map((match) => match[1]);

it("covers each board binding from the store", () => {
  expect([...boardBindings].sort()).toEqual(Object.keys(projections).sort());
});

it.each(Object.keys(projections) as (keyof typeof projections)[])(
  "binds %s to the stored bytes in both board copies",
  async (name) => {
    const { bucket, store } = newStore();
    const board = dashboardInput();
    board.run = { ...board.run, run_id: RUN_A, instance_id: INSTANCE };
    await store.putDashboardInput(RUN_A, board);
    const { get, projection } = await projections[name](store, board);
    await store.putDashboardInput(RUN_A, board);
    const keys = [stateKeys.dashboardRunInput(store.scope, RUN_A), stateKeys.dashboardCurrent(store.scope)];
    const reads = [
      () => store.getDashboardRunInput(RUN_A),
      async () => (await store.getDashboardCurrent())?.input ?? null,
    ];
    for (const [i, read] of reads.entries()) {
      const parsed = await read();
      if (!parsed) throw new Error("missing board");
      expect(await get(parsed)).toEqual(projection);
      const key = keys[i] as string;
      bucket.objects.set(key, Buffer.concat([Buffer.from(bucket.objects.get(key) ?? []), Buffer.from(" ")]));
      const changed = await read();
      if (!changed) throw new Error("missing changed board");
      expect(await get(changed)).toBeNull();
    }
  },
);

const listingCases = {
  listKeys: (store: StateStore) => store.listKeys(`${store.prefix}/runs/`, { keepPartial: true }),
  listRunsPartial: (store: StateStore) => store.listRunsPartial(),
  listRunRequests: (store: StateStore) => store.listRunRequests(0, 8_640_000_000_000_000, { keepPartial: true }),
  listPreviewRequests: (store: StateStore) =>
    store.listPreviewRequests(0, 8_640_000_000_000_000, { keepPartial: true }),
  listVersions: (store: StateStore) => store.listVersions(),
} as const;

it("exercises every state listing that can report a failed page", () => {
  const source = ts.createSourceFile("s3.ts", readFileSync("src/state/s3.ts", "utf8"), ts.ScriptTarget.Latest, true);
  const methods = source.statements
    .filter(ts.isClassDeclaration)
    .filter((row) => row.name?.text === "StateStore")
    .flatMap((row) => row.members.filter(ts.isMethodDeclaration))
    .filter(
      (method) =>
        !method.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.PrivateKeyword) &&
        method.name.getText(source).startsWith("list") &&
        method.type?.getText(source).includes("ListingFailure"),
    )
    .map((method) => method.name.getText(source));
  expect(Object.keys(listingCases).sort()).toEqual(methods.sort());
});

it.each(Object.entries(listingCases))("keeps the first %s page and identifies the failed page", async (name, list) => {
  const { bucket, store } = newStore();
  const run = stateKeys.runStart(store.scope, RUN_A);
  const request = stateKeys.consoleRun(store.scope, RUN_A);
  const preview = stateKeys.consolePreviewRun(store.scope, RUN_A);
  const send = bucket.client.send.bind(bucket.client);
  vi.spyOn(bucket.client, "send").mockImplementation((command, ...args) => {
    if (command instanceof ListObjectVersionsCommand) {
      if (command.input.KeyMarker) return Promise.reject(new Error("second page"));
      return Promise.resolve({ Versions: [{ Key: run }], IsTruncated: true, NextKeyMarker: run });
    }
    if (!(command instanceof ListObjectsV2Command)) return send(command, ...args);
    if (command.input.ContinuationToken) return Promise.reject(new Error("second page"));
    const key = name === "listRunRequests" ? request : name === "listPreviewRequests" ? preview : run;
    return Promise.resolve({ Contents: [{ Key: key }], IsTruncated: true, NextContinuationToken: "next" });
  });
  const result = await list(store);
  expect(result.failure).toEqual({ page: 2, reason: "read failed" });
  if ("keys" in result) expect(result.keys).toEqual([run]);
  if ("runs" in result) expect(result.runs.map((row) => row.run_id)).toEqual([RUN_A]);
  if ("ids" in result) expect(result.ids).toEqual([RUN_A]);
  if ("index" in result) expect(result.index.has(run)).toBe(true);
});

it("shows the retained run and failed listing page on the Runs route", async () => {
  const bucket = fakeBucket();
  const h = await consoleHarness([], { bucket, empty: true });
  const key = stateKeys.runStart(h.state.scope, RUN_A);
  bucket.putJson(key, { v: 1, run_id: RUN_A, instance_id: h.state.instance_id, started: at, trigger: "scheduled" });
  const send = bucket.client.send.bind(bucket.client);
  vi.spyOn(bucket.client, "send").mockImplementation((command, ...args) => {
    if (
      !(command instanceof ListObjectsV2Command) ||
      command.input.Prefix !== stateKeys.runs(h.state.scope) ||
      command.input.MaxKeys !== undefined
    )
      return send(command, ...args);
    if (command.input.ContinuationToken) return Promise.reject(new Error("second page"));
    return Promise.resolve({ Contents: [{ Key: key }], IsTruncated: true, NextContinuationToken: "next" });
  });
  const response = await h.get(VIEWER, "/runs");
  expect(response.status).toBe(200);
  expect(response.body).toContain(`/runs/${RUN_A}`);
  expect(response.body).toContain("Page 2 could not be read (read failed).");
  expect(response.body).not.toContain("Stopped before it wrote its run summary");
  for (const path of ["/", "/now/live", "/rules", "/rules/V-009"]) {
    const page = await h.get(VIEWER, path);
    expect(page.status, path).toBe(200);
    expect(page.body, path).toContain("Page 2 could not be read (read failed).");
    // Home says it once, in the part that a live update draws again.
    if (!path.startsWith("/rules")) expect(page.body.match(/Page 2 could not be read/g), path).toHaveLength(1);
  }
});

it.each([
  "expired outcome",
  "missing object",
  "checksum mismatch",
  "invalid JSON",
  "invalid fields",
  "wrong case",
] as const)("advances the clock and drops a dead reach reference after %s", async (failure) => {
  const { store, bucket } = newStore();
  const stored = storedSnapshot(await sample(), store);
  await tick();
  const key = store.liveSnapshotKey();
  const wrongCase = [{ case_id: sha256Hex("another case"), tested_count: 1 }];
  const digest = sha256Hex(failure === "wrong case" ? JSON.stringify(wrongCase) : "expected");
  const reference =
    failure === "expired outcome"
      ? "outcome:1000000000000:00000000-0000-0000-0000-000000000001"
      : failure === "invalid fields"
        ? sha256Hex("{}")
        : digest;
  const detail = key.replace(/snapshot\.json$/, `reach-v1/${reference}.json`);
  if (failure === "checksum mismatch") bucket.putJson(detail, []);
  if (failure === "invalid fields") bucket.putJson(detail, {});
  if (failure === "invalid JSON") bucket.objects.set(detail, Buffer.from("{"));
  if (failure === "wrong case") bucket.objects.set(detail, Buffer.from(JSON.stringify(wrongCase)));
  await store.putLiveSnapshotBytes(
    snapshotBytes({ ...stored.snapshot, now: { ...stored.snapshot.now, last_event_at: at } }),
    reference,
  );
  expect(await advanceLastEvent(store, silentLog, later, Date.parse(later))).toBe(true);
  expect((await store.getBytesWithEtag(key))?.reach).toBeUndefined();
  const current = bucket.getJson(key) as LiveSnapshot;
  expect(current.now.last_event_at).toBe(later);
  expect(current.cases[0]?.blast_radius.tested_count).toBeUndefined();
  expect(current.cases[0]?.blast_radius.missing).toContainEqual(["Access test counts were not recorded."]);
});

it("reads a long run history within each page's deadline from the requested window", async () => {
  const { store, bucket } = newStore();
  const start = Date.parse(at);
  const prefix = stateKeys.runs(store.scope);
  let pages = 0;
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
  try {
    vi.spyOn(bucket.client, "send").mockImplementation(async (command) => {
      if (!(command instanceof ListObjectsV2Command)) throw new Error("unexpected read");
      expect(command.input.StartAfter).toBe(prefix + ulid(start).slice(0, 10));
      await new Promise((resolve) => setTimeout(resolve, 120));
      pages++;
      if (pages === 26) throw new Error("unavailable");
      return {
        Contents: [{ Key: stateKeys.manifest(store.scope, RUN_B) }],
        IsTruncated: true,
        NextContinuationToken: String(pages),
      };
    });
    const result = store.listRunsPartial(start);
    await vi.advanceTimersByTimeAsync(26 * 120 + 1);
    expect(await result).toMatchObject({ runs: [{ run_id: RUN_B }], failure: { page: 26, reason: "read failed" } });
  } finally {
    vi.useRealTimers();
  }
});

it.each(["invalid JSON", "invalid fields", "oversized"] as const)(
  "repairs a held snapshot with %s using its version",
  async (problem) => {
    for (const path of ["full", "change check"]) {
      const { bucket, store } = newStore();
      const key = store.liveSnapshotKey();
      // Placed in the bucket as an older release could have left it: the store itself refuses to write one this large.
      if (problem === "oversized") bucket.objects.set(key, Buffer.alloc(16 * 1024 * 1024 + 1, 32));
      else await store.putLiveSnapshotBytes(Buffer.from(problem === "invalid JSON" ? "{" : "{}"));
      const etag = await store.headEtag(key);
      const put = vi.spyOn(store, "putBytesConditional");
      expect(await writeLiveSnapshot(store, silentLog, snapshotInput(), path === "full" ? undefined : store)).toBe(
        true,
      );
      expect(put.mock.calls.find((call) => call[0] === key)?.[3]).toEqual({ ifMatch: etag });
      expect(readSnapshot(bucket.getJson(key)).ok).toBe(true);
    }
  },
);

it("keeps verified reach on a clock write without uploading it again", async () => {
  const { store } = newStore();
  const snapshot = await sample();
  const first = storedSnapshot(snapshot, store);
  const key = store.liveSnapshotKey();
  await store.putLiveSnapshotBytes(
    snapshotBytes({ ...first.snapshot, now: { ...snapshot.now, last_event_at: at } }),
    first.reference,
  );
  await tick();
  const uploads = vi.spyOn(store, "putBytesOnce");
  expect(await advanceLastEvent(store, silentLog, later, Date.parse(later))).toBe(true);
  expect((await store.getBytesWithEtag(key))?.reach).toBe(first.reference);
  expect(uploads).not.toHaveBeenCalled();
});

it("pairs unnamed identifiers only across the two reads", () => {
  const row = radius.jewels[0];
  if (!row) throw Error("missing jewel");
  const legacy = (count: number) => ({
    ...radius,
    jewel_ids: undefined,
    jewels: Array.from({ length: count }, () => row),
  });
  for (const a of [0, 1, 2, 3])
    for (const b of [0, 1, 2, 3]) {
      expect(reachOf(legacy(a), legacy(b)).jewels).toHaveLength(Math.max(a, b));
    }
});
