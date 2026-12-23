import { describe, expect, it } from "vitest";
import { readPreview } from "../../console/pages/rule-wizard.js";
import { CustomLane, trailNormaliser } from "../../lane/custom.js";
import { ACCT, event, ROLE, T0, USER } from "../../lane/rules/__fixtures__/lane.js";
import { ACCOUNT } from "../../model/__fixtures__/samples.js";
import type { EventRecord } from "../../model/event.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import type { EventContext } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { property } from "../../testing/rng.js";
import { ctxWith, entry } from "./__fixtures__/ctx.js";
import { bucket, instance, keyed, kmsKey, NOW, randomEstate, role, rule } from "./__fixtures__/estate.js";
import { runCustomRules } from "./engine.js";
import { FIELD_TABLE, FIELDS_SHA256 } from "./fields.js";
import {
  backtest,
  type EvidenceDay,
  type PreviewDay,
  PreviewFile,
  type PreviewSource,
  previewBytes,
  previewKey,
  windowDays,
} from "./preview.js";
import { aliasesOf } from "./read.js";
import type { Wdc1Rule } from "./types.js";
import { replayFixtures } from "./upgrade.js";

// (step 3, 4.5 "Preview fixtures"): the back-test. Over unsampled windows it counts exactly what a full evaluation of
// each day's snapshot finds; over longer windows it reads one day in seven and says so; it stops at its CPU limit and
// says what it did not read; its fixture rows are typed values and keyed hashes, never text.

const NOW_MS = Date.parse(NOW);

async function* stream<T>(xs: readonly T[]): AsyncIterable<T> {
  for (const x of xs) yield await Promise.resolve(x);
}

interface History {
  readonly byDay: Map<string, EvidenceRecord[]>;
  readonly reads: string[];
}

function evidenceSource(h: History, over: Partial<PreviewSource> = {}): PreviewSource {
  return {
    evidence(day: PreviewDay): Promise<EvidenceDay | null> {
      h.reads.push(day.day);
      const rs = h.byDay.get(day.day);
      return Promise.resolve(rs === undefined ? null : { at: NOW, records: stream(rs) });
    },
    events() {
      return Promise.resolve(null);
    },
    ...over,
  };
}

const IMDS1: Wdc1Rule["match"] = {
  over: "asset",
  kind: "ec2.instance",
  where: { eq: ["MetadataOptions.HttpTokens", "optional"] },
};
const base = { fields_sha256: FIELDS_SHA256, keyed, now: NOW_MS };
const ZERO_CPU = () => 0;

describe("the preview over stored snapshots", () => {
  it("resolves a picked key only against that day's aliases, even when the bucket streams first", async () => {
    const key = kmsKey(1);
    const field = "Encryption.Rules[].ApplyServerSideEncryptionByDefault.KMSMasterKeyID";
    const match: Wdc1Rule["match"] = {
      over: "asset",
      kind: "s3.bucket",
      where: { is: [field, [key.resource.stable_id_h]] },
    };
    const days = windowDays(NOW_MS, 7);
    const byDay = new Map(days.map((d, i) => [d.day, [bucket(1, { key: 1 }), i === 6 ? key : kmsKey(2)]]));
    const file = await backtest({ ...base, match, window_days: 7, source: evidenceSource({ byDay, reads: [] }) });
    expect(file.days).toEqual([0, 0, 0, 0, 0, 0, 1]);
    expect(file.fixtures.matched).toHaveLength(1);
    expect(replayFixtures(rule(match, { tests: file.fixtures }), FIELD_TABLE, keyed)).toBe(0);
    expect(file.unread).toBe(0);
  });

  it("equals a full evaluation of each day's snapshot, on generated history, for an unsampled window", async () => {
    let total = 0;
    const rules: Wdc1Rule["match"][] = [
      IMDS1,
      { over: "asset", kind: "iam.role", where: { gt: ["CreateDate", 30] } },
      {
        over: "asset",
        kind: "ec2.instance",
        where: { eq: ["MetadataOptions.HttpTokens", "optional"] },
        join: { via: "instance_role", where: { gt: ["CreateDate", 30] }, mode: "any" },
      },
    ];
    const days = windowDays(NOW_MS, 7);
    for (const seed of [11, 12, 13]) {
      const history: History = { byDay: new Map(), reads: [] };
      const perDay: EvidenceRecord[][] = [];
      property({ seed, runs: 7 }, (rand) => perDay.push(randomEstate(rand)));
      for (const [i, d] of days.entries()) history.byDay.set(d.day, perDay[i] as EvidenceRecord[]);
      for (const match of rules) {
        const file = await backtest({
          ...base,
          match,
          window_days: 7,
          source: evidenceSource(history),
          cpu_ms: ZERO_CPU,
        });
        const full = days.map((d) => {
          const ctx = ctxWith(history.byDay.get(d.day) as EvidenceRecord[]);
          const r = runCustomRules({
            snapshot: ctx.snapshot,
            coverage: ctx.coverage,
            now: ctx.clock.now,
            hub_account: ctx.run.hub_account,
            keyed,
            pack: [],
            custom: [entry(rule(match))],
          });
          return r.findings.length;
        });
        expect(file.days, `seed ${seed}`).toEqual(full);
        expect(file.now).toBe(full[6]);
        expect(file.estimated).toBe(false);
        expect(file.unread).toBe(0);
        total += full.reduce((a, b) => a + b, 0);
      }
    }
    expect(total).toBeGreaterThan(20);
  });

  it("reads one day in seven past a week, fills the others with the mean of those read, and says so", async () => {
    const days = windowDays(NOW_MS, 30);
    const history: History = { byDay: new Map(), reads: [] };
    for (const [i, d] of days.entries())
      history.byDay.set(d.day, [
        instance(1, { tokens: i % 7 === 6 ? "optional" : "required" }),
        instance(2, { tokens: "optional" }),
      ]);
    const file = await backtest({
      ...base,
      match: IMDS1,
      window_days: 30,
      source: evidenceSource(history),
      cpu_ms: ZERO_CPU,
    });
    expect(history.reads).toHaveLength(5);
    expect(history.reads.sort()).toEqual([29, 22, 15, 8, 1].map((i) => (days[i] as PreviewDay).day).sort());
    expect(file.estimated).toBe(true);
    expect(file.days).toHaveLength(30);
    // The newest day (index 29) is read: i % 7 === 1 there, so one record matches; the others are the mean of the five read.
    expect(file.days[29]).toBe(1);
    expect(file.now).toBe(1);
  });

  it("stops at its CPU limit, newest days first, and counts what it did not read", async () => {
    const days = windowDays(NOW_MS, 7);
    const history: History = { byDay: new Map(), reads: [] };
    for (const d of days) history.byDay.set(d.day, [instance(1, { tokens: "optional" })]);
    let ms = 0;
    const source = evidenceSource(history, {
      evidence(day) {
        history.reads.push(day.day);
        ms += 25_000;
        return Promise.resolve({ at: NOW, records: stream(history.byDay.get(day.day) ?? []) });
      },
    });
    const file = await backtest({
      ...base,
      match: IMDS1,
      window_days: 7,
      source,
      cpu_ms: () => ms,
      cpu_limit_ms: 60_000,
    });
    // 25 s a day: three days read (the third ends at 75 s, over the limit), the other four are not.
    expect(history.reads).toEqual([days[6], days[5], days[4]].map((d) => (d as PreviewDay).day));
    expect(file.unread).toBe(4);
    expect(file.estimated).toBe(true);
    expect(file.now).toBe(1);
  });

  it("counts a day it could not read, and a stream that fails part way, as unread and not as zero matches", async () => {
    const days = windowDays(NOW_MS, 7);
    const history: History = { byDay: new Map(), reads: [] };
    for (const [i, d] of days.entries()) if (i !== 2) history.byDay.set(d.day, [instance(1, { tokens: "optional" })]);
    const source = evidenceSource(history, {
      evidence(day) {
        if (day.day === (days[4] as PreviewDay).day) {
          return Promise.resolve({
            at: NOW,
            records: (async function* () {
              yield await Promise.resolve(instance(1, { tokens: "optional" }));
              throw new Error("connection reset");
            })(),
          });
        }
        const rs = history.byDay.get(day.day);
        return Promise.resolve(rs === undefined ? null : { at: NOW, records: stream(rs) });
      },
    });
    const file = await backtest({ ...base, match: IMDS1, window_days: 7, source, cpu_ms: ZERO_CPU });
    expect(file.unread).toBe(2);
    expect(file.days[2]).toBe(0);
    expect(file.days[4]).toBe(0);
    expect(file.days[3]).toBe(1);
  });

  it("holds only the kinds a join needs while it streams, and answers the join as the engine does", async () => {
    const days = windowDays(NOW_MS, 1);
    const records = [
      instance(1, { tokens: "optional", profile: 1 }),
      instance(2, { tokens: "optional", profile: 2 }),
      role(1, { profiles: [1], created: "2020-01-01T00:00:00Z" }),
      role(2, { profiles: [2], created: "2026-10-20T00:00:00Z" }),
      bucket(1, { versioning: "Suspended" }),
    ];
    const match: Wdc1Rule["match"] = {
      over: "asset",
      kind: "ec2.instance",
      where: { eq: ["MetadataOptions.HttpTokens", "optional"] },
      join: { via: "instance_role", where: { gt: ["CreateDate", 30] }, mode: "any" },
    };
    const file = await backtest({
      ...base,
      match,
      window_days: 1,
      source: evidenceSource({ byDay: new Map([[(days[0] as PreviewDay).day, records]]), reads: [] }),
      cpu_ms: ZERO_CPU,
    });
    expect(file.now).toBe(1);
    expect(file.first).toEqual([{ name: (records[0] as EvidenceRecord).resource.handle }]);
    expect(file.fixtures.matched).toHaveLength(1);
    expect(file.fixtures.unmatched).toHaveLength(1);
    expect(file.fixtures.matched[0]?.joined).toHaveLength(1);
    expect(file.cost_per_run).toBeGreaterThan(0);
  });

  it("writes fixture rows with no text: attacker fields as keyed hashes, every value inside the fixture grammar", async () => {
    const days = windowDays(NOW_MS, 1);
    const recs = [bucket(1, { versioning: "Suspended" }), bucket(2, { versioning: "Enabled" })];
    const match: Wdc1Rule["match"] = {
      over: "asset",
      kind: "s3.bucket",
      where: { all: [{ ne: ["Versioning.Status", "Enabled"] }, { exists: "Arn" }] },
    };
    const file = await backtest({
      ...base,
      match,
      window_days: 1,
      source: evidenceSource({ byDay: new Map([[(days[0] as PreviewDay).day, recs]]), reads: [] }),
      cpu_ms: ZERO_CPU,
    });
    const text = JSON.stringify(file);
    expect(text).not.toContain("bucket-1");
    expect(text).not.toContain("bucket-2");
    for (const row of [...file.fixtures.matched, ...file.fixtures.unmatched]) {
      for (const [name, vs] of Object.entries(row.fields)) {
        for (const v of vs) {
          if (name === "Arn") expect(typeof v).toBe("object");
        }
      }
    }
    // The file is exactly what the wizard's strict reader takes, and it binds to the conditions.
    const key = previewKey(match, FIELDS_SHA256);
    expect(PreviewFile.safeParse(file).success).toBe(true);
    const read = readPreview(previewBytes(file), key);
    expect(read?.file).toEqual(file);
    expect(file.key).toBe(key);
  });

  it("is the same bytes for the same history, so a second write is idempotent", async () => {
    const days = windowDays(NOW_MS, 1);
    const h = (): History => ({
      byDay: new Map([[(days[0] as PreviewDay).day, [instance(1, { tokens: "optional" })]]]),
      reads: [],
    });
    const a = await backtest({ ...base, match: IMDS1, window_days: 1, source: evidenceSource(h()), cpu_ms: ZERO_CPU });
    const b = await backtest({ ...base, match: IMDS1, window_days: 1, source: evidenceSource(h()), cpu_ms: ZERO_CPU });
    expect(Buffer.from(previewBytes(a)).equals(Buffer.from(previewBytes(b)))).toBe(true);
  });
});

describe("the preview over stored events", () => {
  const ectx = (): EventContext => ({
    keyed: keyedHasher(),
    handles: new HandleTable({ rng: seededRng(5) }),
    ipClass: IpClassifier.from([], [], [], [], []),
    orgAccounts: new Set([ACCT]),
  });
  const mint = (i: number, who = USER("alice", "AKIAALICE00000000001"), ip = "198.51.100.7") =>
    event({ name: "CreateAccessKey", who, at: T0 + i * 1000, extra: { sourceIPAddress: ip } });

  function eventsSource(perDay: Map<string, EventRecord[]>, over: Partial<PreviewSource> = {}): PreviewSource {
    return {
      evidence() {
        return Promise.resolve(null);
      },
      events(day) {
        const rs = perDay.get(day.day);
        return Promise.resolve(rs === undefined ? null : stream(rs));
      },
      ...over,
    };
  }

  it("expands a picked role to its session issuer in both preview and the lane", async () => {
    const r = role(1);
    const match: Wdc1Rule["match"] = {
      over: "event",
      calls: ["iam.amazonaws.com|CreateAccessKey"],
      where: { is: ["principal", [r.resource.stable_id_h]] },
    };
    const norm = trailNormaliser(ectx());
    const events = [mint(0, ROLE("app-1", ACCOUNT)), mint(1, ROLE("app-2", ACCOUNT))];
    const lane = new CustomLane({
      entries: [entry(rule(match))],
      keyed,
      normalise: norm,
      aliases: aliasesOf([r]),
      cpu_ms: ZERO_CPU,
    });
    lane.startCycle();
    expect(events.map((e) => lane.evaluate(e).length)).toEqual([1, 0]);
    const day = (windowDays(T0, 1)[0] as PreviewDay).day;
    const source = eventsSource(new Map([[day, events.map((e) => norm(e) as EventRecord)]]), {
      evidence: async () => ({ at: NOW, records: stream([r]) }),
    });
    const file = await backtest({ ...base, now: T0, match, window_days: 1, source });
    expect(file.now).toBe(1);
    expect(file.fixtures.matched).toHaveLength(1);
    expect(file.fixtures.unmatched).toHaveLength(1);
    expect(replayFixtures(rule(match, { tests: file.fixtures }), FIELD_TABLE, keyed)).toBe(0);
  });

  it.each(["read failure", "abort", "CPU limit"])(
    "finishes principal evidence before opening events on %s",
    async (fault) => {
      const ctl = new AbortController();
      const calls: string[] = [];
      let reads = 0;
      const pending = backtest({
        ...base,
        now: T0,
        window_days: 1,
        signal: ctl.signal,
        cpu_limit_ms: 50,
        cpu_ms: () => (++reads >= 3 ? 100 : 0),
        match: {
          over: "event",
          calls: ["iam.amazonaws.com|CreateAccessKey"],
          where: { eq: ["failed", false] },
          principal: { where: { lt: ["CreateDate", 7] } },
        },
        source: {
          evidence() {
            calls.push("evidence");
            if (fault === "read failure") return Promise.reject(new Error("snapshot unavailable"));
            if (fault === "abort") ctl.abort(new Error("stopped"));
            return Promise.resolve({ at: NOW, records: Array(260).fill(role(1)) });
          },
          events() {
            calls.push("events");
            return Promise.resolve(stream([]));
          },
        },
      });
      if (fault === "abort") await expect(pending).rejects.toThrow("stopped");
      else expect((await pending).unread).toBe(1);
      expect(calls).toEqual(["evidence"]);
    },
  );

  it.each([{ later: [6, 6, 8, 7] }, { later: [6, 6, 7, 8] }])(
    "counts the earlier disjoint burst after the denser burst at $later",
    async ({ later }) => {
      const normalise = trailNormaliser(ectx());
      const events = [...later, 1, 2, 3, 3].map((minute) => normalise(mint(minute * 60)) as EventRecord);
      const day = (windowDays(T0, 1)[0] as PreviewDay).day;
      const file = await backtest({
        ...base,
        now: T0,
        window_days: 1,
        cpu_ms: ZERO_CPU,
        match: {
          over: "event",
          calls: ["iam.amazonaws.com|CreateAccessKey"],
          where: { eq: ["failed", false] },
          count: { at_least: 3, within_minutes: 5, per: "principal" },
        },
        source: eventsSource(new Map([[day, events]])),
      });
      expect(file.unread).toBe(0);
      expect(file.now).toBe(2);
    },
  );

  it("fires a count rule exactly where the lane fires it, on the same events", async () => {
    const c = ectx();
    const norm = trailNormaliser(c);
    const events = [
      ...[0, 1, 2, 3].map((i) => mint(i)),
      ...[10, 11, 12].map((i) => mint(i, ROLE("Builder"))),
      mint(500, USER("alice", "AKIAALICE00000000001")),
      mint(501, USER("alice", "AKIAALICE00000000001")),
      mint(502, USER("alice", "AKIAALICE00000000001")),
    ];
    const match = {
      over: "event" as const,
      calls: ["iam.amazonaws.com|CreateAccessKey"],
      where: { eq: ["failed", false] as [string, boolean] },
      count: { at_least: 3, within_minutes: 10, per: "principal" as const },
    };
    const lane = new CustomLane({
      entries: [entry(rule(match))],
      keyed: c.keyed,
      normalise: norm,
      cpu_ms: ZERO_CPU,
    });
    lane.startCycle();
    const laneHits = events.flatMap((e) => lane.evaluate(e)).length;
    const records = events.map((e) => norm(e) as EventRecord);
    const day = (windowDays(T0, 1)[0] as PreviewDay).day;
    const file = await backtest({
      ...base,
      now: T0,
      match,
      window_days: 1,
      source: eventsSource(new Map([[day, records]])),
      cpu_ms: ZERO_CPU,
    });
    expect(laneHits).toBe(2);
    expect(file.now).toBe(laneHits);
    expect(file.days).toEqual([laneHits]);
    expect(file.first).toHaveLength(2);
    expect(file.fixtures.matched).toHaveLength(2);
    expect(file.fixtures.unmatched.length).toBe(records.length - 2);
  });

  it("learns first_time from the stream itself: the first event of a principal in the window, and no other", async () => {
    const c = ectx();
    const norm = trailNormaliser(c);
    const events = [mint(0), mint(1), mint(2, ROLE("Builder")), mint(3, ROLE("Builder"))];
    const match = {
      over: "event" as const,
      calls: ["iam.amazonaws.com|CreateAccessKey"],
      where: { eq: ["failed", false] as [string, boolean] },
      first_time: { dimension: "principal_event" as const },
    };
    const day = (windowDays(T0, 1)[0] as PreviewDay).day;
    const file = await backtest({
      ...base,
      now: T0,
      match,
      window_days: 1,
      source: eventsSource(new Map([[day, events.map((e) => norm(e) as EventRecord)]])),
      cpu_ms: ZERO_CPU,
    });
    expect(file.now).toBe(2);
  });

  it("keeps a federated session's first use separate from its issuing user", async () => {
    const norm = trailNormaliser(ectx());
    const user = USER("alice", "AKIAALICE00000000001");
    const session = norm(
      event({
        name: "CreateAccessKey",
        who: {
          type: "FederatedUser",
          accountId: ACCT,
          arn: `arn:aws:sts::${ACCT}:federated-user/developer`,
          sessionContext: { sessionIssuer: user },
        },
      }),
    );
    const direct = norm(mint(1, user));
    if (!session || !direct) throw new Error("missing normalized caller");
    expect(session.principal.session_issuer_h).toBe(direct.principal.arn_h);
    const day = (windowDays(T0, 1)[0] as PreviewDay).day;
    const file = await backtest({
      ...base,
      now: T0,
      window_days: 1,
      cpu_ms: ZERO_CPU,
      match: {
        over: "event",
        calls: ["iam.amazonaws.com|CreateAccessKey"],
        where: { eq: ["failed", false] },
        first_time: { dimension: "principal_event" },
      },
      source: eventsSource(new Map([[day, [session, direct]]])),
    });
    expect(file.now).toBe(2);
  });

  it("learns a role's first use across different sessions on different days", async () => {
    const norm = trailNormaliser(ectx());
    const days = windowDays(T0, 7);
    const history = new Map(
      days.map(({ day, at }, i) => {
        const who = ROLE("Builder");
        const record = norm(event({ name: "CreateAccessKey", at: at + 1_000, who: { ...who, arn: `${who.arn}${i}` } }));
        if (!record) throw new Error("missing event");
        return [day, [record]] as [string, EventRecord[]];
      }),
    );
    const file = await backtest({
      ...base,
      now: T0,
      window_days: 7,
      cpu_ms: ZERO_CPU,
      source: eventsSource(history),
      match: {
        over: "event",
        calls: ["iam.amazonaws.com|CreateAccessKey"],
        where: { eq: ["failed", false] },
        first_time: { dimension: "principal_event" },
      },
    });
    expect(file.unread).toBe(0);
    expect(file.days).toEqual([1, 0, 0, 0, 0, 0, 0]);
  });

  it("uses the issuer's IAM record for that day and refuses a missing identity", async () => {
    const record = trailNormaliser(ectx())(mint(0, ROLE("app-1", "123456789012"))) as EventRecord;
    const day = (windowDays(T0, 1)[0] as PreviewDay).day;
    const check = (records: EvidenceRecord[]) =>
      backtest({
        ...base,
        now: T0,
        window_days: 1,
        match: {
          over: "event",
          calls: ["iam.amazonaws.com|CreateAccessKey"],
          where: { eq: ["failed", false] },
          principal: { where: { lt: ["CreateDate", 7] } },
        },
        source: eventsSource(new Map([[day, [record]]]), {
          evidence: async () => ({ at: NOW, records: stream(records) }),
        }),
        cpu_ms: ZERO_CPU,
      });
    expect(await check([role(1, { created: "2026-10-19T00:00:00Z" })])).toMatchObject({ now: 1, unread: 0 });
    expect(await check([role(1)])).toMatchObject({ now: 0, unread: 0 });
    expect(await check([role(2)])).toMatchObject({ now: 0, unread: 1 });
  });

  it("marks a principal rule unread without daily snapshots", async () => {
    const c = ectx();
    const norm = trailNormaliser(c);
    const match = {
      over: "event" as const,
      calls: ["iam.amazonaws.com|CreateAccessKey"],
      where: { eq: ["failed", false] as [string, boolean] },
      principal: { where: { lt: ["CreateDate", 7] as [string, number] } },
    };
    const day = (windowDays(T0, 7)[6] as PreviewDay).day;
    const file = await backtest({
      ...base,
      now: T0,
      match,
      window_days: 7,
      source: eventsSource(new Map([[day, [norm(mint(0)) as EventRecord]]])),
      cpu_ms: ZERO_CPU,
    });
    expect(file.unread).toBe(7);
    expect(file.now).toBe(0);
  });

  it("closes wrapped async iterators via return() on non-abort early exits under a live signal", async () => {
    const ctl = new AbortController();
    let assetReturns = 0;
    const assetIter = {
      [Symbol.asyncIterator]() {
        let i = 0;
        return {
          next() {
            i += 1;
            if (i > 1000) return Promise.resolve({ done: true as const, value: undefined });
            return Promise.resolve({ done: false as const, value: instance(i, { tokens: "optional" }) });
          },
          return() {
            assetReturns += 1;
            return Promise.resolve({ done: true as const, value: undefined });
          },
        };
      },
    };
    let reads = 0;
    const cpuLimited = await backtest({
      ...base,
      now: T0,
      match: IMDS1,
      window_days: 1,
      signal: ctl.signal,
      source: {
        evidence: () => Promise.resolve({ at: NOW, records: assetIter }),
        events: () => Promise.resolve(null),
      },
      cpu_ms: () => {
        reads += 1;
        // Reads 1 (t0) and 2 (pre-day check) pass; read 3 at record 256 trips the CPU cutoff mid-iteration.
        return reads >= 3 ? 100 : 0;
      },
      cpu_limit_ms: 50,
    });
    expect(cpuLimited.estimated).toBe(true);
    expect(assetReturns).toBe(1);

    // Early event verdict (missing principal evidence) also closes the async iterator cleanly.
    const c = ectx();
    const norm = trailNormaliser(c);
    let eventReturns = 0;
    const eventIter = {
      [Symbol.asyncIterator]() {
        let i = 0;
        return {
          next() {
            i += 1;
            if (i > 10) return Promise.resolve({ done: true as const, value: undefined });
            return Promise.resolve({ done: false as const, value: norm(mint(i)) as EventRecord });
          },
          return() {
            eventReturns += 1;
            return Promise.resolve({ done: true as const, value: undefined });
          },
        };
      },
    };
    const earlyVerdict = await backtest({
      ...base,
      now: T0,
      match: {
        over: "event",
        calls: ["iam.amazonaws.com|CreateAccessKey"],
        where: { eq: ["failed", false] },
        principal: { where: { lt: ["CreateDate", 7] } },
      },
      window_days: 1,
      signal: ctl.signal,
      source: {
        evidence: () => Promise.resolve(null),
        events: () => Promise.resolve(eventIter),
      },
      cpu_ms: ZERO_CPU,
    });
    expect(earlyVerdict.unread).toBe(1);
    expect(eventReturns).toBe(1);
  });
});
