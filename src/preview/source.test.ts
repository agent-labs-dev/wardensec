import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { ACCT, messageBody, T0, USER } from "../lane/rules/__fixtures__/lane.js";
import { ACCOUNT, event, manifest, REGION, receipt } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import type { EventContext } from "../normalise/events.js";
import { eventIdsSha256 } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { instance } from "../rules/custom/__fixtures__/estate.js";
import type { PreviewDay } from "../rules/custom/preview.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore, ulidTimeMs } from "../state/s3.js";
import { stateSource } from "./source.js";

// the preview's reads of stored history. One UTC day at a time, the newest snapshot that reads, the day's lane objects
// normalised as the scanner normalises them, and a failure said as a failure.

const PREFIX = "wardensec/wardensec";
const DAY: PreviewDay = { day: "2026-10-20", at: Date.parse("2026-10-20T00:00:00Z") };
const ectx = (): EventContext => ({
  keyed: keyedHasher(),
  handles: new HandleTable({ rng: seededRng(5) }),
  ipClass: IpClassifier.from([], [], [], [], []),
  orgAccounts: new Set([ACCT]),
});

const run = (iso: string, tail = "0000000000000000"): string => {
  const ms = Date.parse(iso);
  // A ULID with the time of `iso` and the given randomness.
  const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  let t = ms;
  let head = "";
  for (let i = 0; i < 10; i++) {
    head = CROCKFORD[t % 32] + head;
    t = Math.floor(t / 32);
  }
  return head + tail;
};

async function collect<T>(it: AsyncIterable<T> | Iterable<T>): Promise<T[]> {
  const out: T[] = [];
  for await (const x of it) out.push(x);
  return out;
}

function reads(over: {
  runs?: { run_id: string; manifest: boolean }[];
  snapshots?: ReadonlyMap<string, EvidenceRecord[] | null | "throw">;
  objects?: Map<string, Uint8Array>;
  incomplete?: boolean;
}) {
  const objects = over.objects ?? new Map<string, Uint8Array>();
  return {
    prefix: PREFIX,
    listRunsSince: () => Promise.resolve({ runs: over.runs ?? [], truncated: false }),
    getBaselineSnapshot: (id: string) => {
      const s = over.snapshots?.get(id);
      if (s === "throw") return Promise.reject(new Error("unreadable"));
      return Promise.resolve(s === undefined || s === null ? null : { evidence: s });
    },
    listKeys: (dir: string) =>
      Promise.resolve({
        keys: [...objects.keys()].filter((k) => k.startsWith(dir)).sort(),
        complete: over.incomplete !== true,
      }),
    getBytes: (k: string) => Promise.resolve(objects.get(k) ?? null),
  };
}

const opts = (state: ReturnType<typeof reads>) => ({
  state: state as never,
  events: ectx(),
  ulidTimeMs,
  sinceMs: DAY.at - 86_400_000,
});

describe("the preview's reads of stored history", () => {
  it("reads the newest run of the day whose snapshot reads, and says so when none does", async () => {
    const a = run("2026-10-20T06:00:00Z", "AAAAAAAAAAAAAAAA");
    const b = run("2026-10-20T18:00:00Z", "BBBBBBBBBBBBBBBB");
    const other = run("2026-10-21T06:00:00Z", "CCCCCCCCCCCCCCCC");
    const runs = [a, b, other].map((run_id) => ({ run_id, manifest: true }));
    const recs = [instance(1, { tokens: "optional" })];
    const newest = stateSource(
      opts(
        reads({
          runs,
          snapshots: new Map([
            [b, recs],
            [a, []],
          ]),
        }),
      ),
    );
    const day = await newest.evidence(DAY);
    expect(day?.at).toBe("2026-10-20T18:00:00.000Z");
    expect((await collect(day?.records ?? [])).length).toBe(1);
    // The newest does not read: the older stands in for it.
    const fallback = stateSource(
      opts(
        reads({
          runs,
          snapshots: new Map<string, EvidenceRecord[] | null | "throw">([
            [b, "throw"],
            [a, recs],
          ]),
        }),
      ),
    );
    expect((await fallback.evidence(DAY))?.at).toBe("2026-10-20T06:00:00.000Z");
    // None reads: the day is unread, not empty.
    const none = stateSource(
      opts(
        reads({
          runs,
          snapshots: new Map([
            [b, "throw"],
            [a, null],
          ]),
        }),
      ),
    );
    await expect(none.evidence(DAY)).rejects.toThrow();
    // No run that day at all: nothing stored.
    expect(await stateSource(opts(reads({ runs: [] }))).evidence(DAY)).toBeNull();
    // A run without a manifest is not a snapshot.
    expect(await stateSource(opts(reads({ runs: [{ run_id: a, manifest: false }] }))).evidence(DAY)).toBeNull();
  });

  const line = (name: string, at: number, account = ACCT) =>
    `${JSON.stringify({ v: 1, queue: "lane", message_id: "m", omitted: [], event: JSON.parse(messageBody({ name, who: USER("alice", "AKIAALICE00000000001"), at, account })) })}\n`;
  const object = (hour: string, n: number, text: string): [string, Uint8Array] => [
    `${PREFIX}/events/2026/10/20/${hour}/20261020T${hour}0000Z-0000beef-${n}.ndjson.gz`,
    gzipSync(text),
  ];

  it("streams the day's event objects in key order, normalised, skipping a line that is not an event", async () => {
    const objects = new Map([
      object("09", 2, `${line("CreateRole", T0 + 2000)}not json\n${line("CreateUser", T0 + 3000)}`),
      object("08", 1, line("CreateAccessKey", T0 + 1000)),
    ]);
    const src = stateSource(opts(reads({ objects })));
    const events = await src.events(DAY);
    const got = await collect((events ?? []) as AsyncIterable<EventRecord>);
    expect(got.map((e) => e.event_name)).toEqual(["CreateAccessKey", "CreateRole", "CreateUser"]);
    expect(got[0]?.account).toBe(ACCT);
  });

  it("returns nothing for a day with no objects, and fails the day when an hour cannot be listed whole or an object is gone", async () => {
    expect(await stateSource(opts(reads({}))).events(DAY)).toBeNull();
    const objects = new Map([object("08", 1, line("CreateAccessKey", T0))]);
    await expect(stateSource(opts(reads({ objects, incomplete: true }))).events(DAY)).rejects.toThrow();
    const r = reads({ objects });
    const gone = { ...r, getBytes: () => Promise.resolve(null) };
    const events = await stateSource(opts(gone as never)).events(DAY);
    await expect(collect((events ?? []) as AsyncIterable<EventRecord>)).rejects.toThrow();
  });

  it("ignores objects whose keys are not the lane's grammar", async () => {
    const objects = new Map([
      [`${PREFIX}/events/2026/10/20/08/not-an-object.txt`, gzipSync(line("CreateAccessKey", T0))],
    ]);
    expect(await stateSource(opts(reads({ objects }))).events(DAY)).toBeNull();
  });
});

it("finds the newest snapshot beyond the first thousand objects and preserves the one-page gate limit", async () => {
  const bucket = fakeBucket();
  bucket.pageSize = 1000;
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  for (let i = 0; i <= 1000; i++) {
    const id = run(new Date(DAY.at + i * 1000).toISOString());
    bucket.putJson(`${store.prefix}/runs/${id}.manifest.json`, {});
  }
  expect((await store.listRunsSince(DAY.at)).truncated).toBe(true);
  expect((await store.listRunsSince(DAY.at, 100, undefined, 2)).truncated).toBe(true);
  const aborted = AbortSignal.abort();
  await expect(store.listRunsSince(DAY.at, 1000, aborted, 2)).rejects.toBe(aborted.reason);
  const newest = new Date(DAY.at + 1_000_000).toISOString();
  const state = {
    ...reads({ snapshots: new Map([[run(newest), []]]) }),
    listRunsSince: store.listRunsSince.bind(store),
  };
  expect((await stateSource({ ...opts(reads({})), state }).evidence(DAY))?.at).toBe(newest);
});

it("retries a failed listing on the next day and reuses the complete answer", async () => {
  let attempts = 0;
  const source = stateSource(
    opts({
      ...reads({}),
      listRunsSince: () => {
        attempts++;
        if (attempts === 1) return Promise.reject(new Error("transient"));
        return Promise.resolve({ runs: [], truncated: false });
      },
    }),
  );
  await expect(source.evidence(DAY)).rejects.toThrow("transient");
  await expect(source.evidence(DAY)).resolves.toBeNull();
  await expect(source.evidence(DAY)).resolves.toBeNull();
  expect(attempts).toBe(2);
});

it("cannot conclude that a day has no snapshots from a truncated run list", async () => {
  const state = { ...reads({}), listRunsSince: async () => ({ runs: [], truncated: true }) };
  await expect(stateSource(opts(state)).evidence(DAY)).rejects.toThrow("snapshot listing reached its read limit");
});

it("cancels hourly event listings promptly when aborted and issues no further hour reads", async () => {
  const ctl = new AbortController();
  const dirs: string[] = [];
  const signals: (AbortSignal | undefined)[] = [];
  const state = {
    ...reads({}),
    listKeys: (dir: string, listOpts?: { maxPages?: number; keepPartial?: true; signal?: AbortSignal }) => {
      dirs.push(dir);
      signals.push(listOpts?.signal);
      if (dirs.length === 2) {
        return new Promise<{ keys: string[]; complete: boolean }>(() => undefined);
      }
      return Promise.resolve({ keys: [], complete: true });
    },
  };
  const pending = stateSource({ ...opts(state as never), signal: ctl.signal }).events(DAY);
  await new Promise<void>((r) => setImmediate(r));
  expect(dirs).toHaveLength(2);
  expect(signals[1]?.aborted).toBe(false);
  ctl.abort();
  await expect(pending).rejects.toThrow();
  expect(signals[1]?.aborted).toBe(true);
  expect(dirs).toHaveLength(2);
});

it("propagates cancellation during snapshot reads instead of falling back to older snapshots", async () => {
  const ctl = new AbortController();
  const a = run("2026-10-20T06:00:00Z", "AAAAAAAAAAAAAAAA");
  const b = run("2026-10-20T18:00:00Z", "BBBBBBBBBBBBBBBB");
  const attempted: string[] = [];
  const state = {
    ...reads({ runs: [a, b].map((run_id) => ({ run_id, manifest: true })) }),
    getBaselineSnapshot: (id: string, _pin?: undefined, signal?: AbortSignal) => {
      attempted.push(id);
      return new Promise<{ evidence: readonly EvidenceRecord[] } | null>((_resolve, reject) => {
        signal?.addEventListener("abort", () => reject(signal.reason), { once: true });
      });
    },
  };
  const pending = stateSource(opts(state as never)).evidence(DAY, ctl.signal);
  await new Promise<void>((r) => setImmediate(r));
  expect(attempted).toEqual([b]);
  ctl.abort();
  await expect(pending).rejects.toThrow();
  expect(attempted).toEqual([b]);
});

it("uses verified snapshot events for a signing preview and refuses an uncovered day", async () => {
  const id = run("2026-10-21T01:00:00Z");
  const m = manifest();
  m.run_id = id;
  const events = [
    {
      ...event(),
      time: "2026-10-20T06:00:00Z",
      event_source: "kms.amazonaws.com",
      event_name: "Sign",
      read_only: true,
    },
  ];
  m.event_count = 1;
  m.event_ids_sha256 = eventIdsSha256(events);
  m.coverage.regions_by_account = { [ACCOUNT]: [REGION] };
  m.coverage.receipts = [{ ...receipt(), collector: "cloudtrail-events", region: REGION }];
  m.coverage.event_reads = [
    {
      account: ACCOUNT,
      region: REGION,
      from: "2026-10-20T00:00:00Z",
      to: "2026-10-21T00:00:00Z",
      source: "cwlogs",
      verified: ["sign"],
    },
  ];
  const state = {
    ...reads({ runs: [{ run_id: id, manifest: true }] }),
    getManifest: () => Promise.resolve(m),
    getSnapshot: () => Promise.resolve({ instance_id: m.instance_id, run_id: id, events }),
  };
  const source = stateSource(opts(state));
  const sign = () => source.events(DAY, undefined, ["kms.amazonaws.com|Sign"]);
  expect(await collect((await sign()) ?? [])).toEqual(events);
  expect(await source.events(DAY, undefined, ["s3.amazonaws.com|GetObject"])).toBeNull();
  m.coverage.receipts = [];
  expect(await sign()).toBeNull();
});
