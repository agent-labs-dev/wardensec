import { describe, expect, it } from "vitest";
import { DemoScenario } from "../console/__fixtures__/scenarios.js";
import { type Case, type LiveSnapshot, readSnapshot, sentenceParts } from "../console/model/cases.js";
import { withoutReach } from "../console/model/reach-storage.js";
import { buildEvidenceStore } from "../intel/store.js";
import {
  ACCOUNT,
  event,
  evidence,
  finding,
  OTHER_ACCOUNT,
  REGION,
  RUN_ID,
  receipt as sampleReceipt,
  T0,
  T1,
} from "../model/__fixtures__/samples.js";
import { sha256Hex } from "../model/primitives.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import {
  buildLiveSnapshot,
  earlierView,
  type LiveSnapshotInput,
  snapshotBytes,
  writeLiveSnapshot,
} from "./live-snapshot.js";
import { objectReadsChecked } from "./live-snapshot-reach.js";

// The snapshot's "what Warden cannot see" comes from the run's own receipts: an unfinished read is named, never an
// empty list that Now reads as "every source is reporting".

const receipt = (o: Record<string, unknown>) => ({
  account: "111122223333",
  pages: 1,
  next_token_exhausted: true,
  items: 1,
  bytes: 1,
  api_calls: 1,
  duration_ms: 1,
  controls: [],
  expected_actions_denied: [],
  ...o,
});

function inputWith(receipts: readonly Record<string, unknown>[]): LiveSnapshotInput {
  return {
    run_id: "01JBQ0000000000000000000RN" as never,
    at: "2026-11-12T15:48:00.000Z" as never,
    cases: { cases: [], notices: [] } as never,
    store: { events: new Map(), evidence: new Map(), findings: new Map(), coverage: { receipts } } as never,
    handles: { expand: () => undefined },
    fold: null,
    plans: new Map(),
    agents: {
      on: false,
      models: [],
      day_usd: 5,
      attack_reserve_usd: 5,
      spent_today_usd: 0,
      logging: "unknown",
    } as never,
  };
}

const notVisible = (receipts: readonly Record<string, unknown>[]) => {
  const read = buildLiveSnapshot(inputWith(receipts));
  if (!read.ok) throw new Error(`refused at ${read.path}`);
  return read.value.now.scope.not_visible.map((s) => s.map((p) => (typeof p === "string" ? p : p.estate)).join(""));
};

it("requires object reads in every relevant Region for the entire case", () => {
  const account = "111122223333",
    region = "us-east-1";
  const from = "2026-11-12T01:00:00Z",
    to = "2026-11-12T02:00:00Z";
  const entry = { account, region, source: "cwlogs", verified: ["object_data"], from, to };
  const read = receipt({ collector: "cloudtrail-events", region, status: "OK" });
  const c = {
    opened_at: from,
    updated_at: to,
    findings: ["f"],
    actors: [],
    timeline: [],
    still_exposed: [],
    blast_radius: null,
  };
  const checked = (r: object, extra: object = {}) =>
    objectReadsChecked(c, {
      findings: new Map([["f", { account }]]),
      coverage: {
        receipts: [read],
        regions_by_account: { [account]: [region] },
        event_reads: [{ ...entry, ...r }],
        ...extra,
      },
    } as never);
  expect(checked({})).toBe(true);
  for (const gap of [
    { account: "444455556666" },
    { region: "eu-west-1" },
    { source: "lookup" },
    { source: "lane" },
    { from: to },
    { verified: ["sign"] },
    { to: "2026-11-12T01:59:59Z" },
  ])
    expect(checked(gap)).toBe(false);
  expect(checked({}, { receipts: [{ ...read, status: "PARTIAL" }] })).toBe(false);
  expect(checked({}, { regions_by_account: { [account]: [region, "eu-west-1"] } })).toBe(false);
});

it("checks owners of reached data and accounts cited by still-exposed credentials over the whole interval", () => {
  const base = evidence();
  const bucket = {
    ...base,
    kind: "s3.bucket" as const,
    source: { ...base.source, account: OTHER_ACCOUNT, api: "s3:ListBuckets" },
    resource: { ...base.resource, type: "AWS::S3::Bucket" },
  };
  const exposed = { ...event(), account: OTHER_ACCOUNT };
  const seed = finding();
  const store = (otherTo?: string) =>
    buildEvidenceStore({
      run_id: RUN_ID,
      profile: "full",
      aws_now: T1,
      horizon: T1,
      evidence: [bucket],
      events: [exposed],
      findings: [seed],
      history: { baseline: [], resolved: [] },
      aggregates: null,
      coverage: {
        controls: [],
        clusters: [],
        regions_by_account: { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION] },
        receipts: [ACCOUNT, OTHER_ACCOUNT].map((account) => ({
          ...sampleReceipt(),
          account,
          collector: "cloudtrail-events",
          region: REGION,
        })),
        event_reads: (otherTo ? [ACCOUNT, OTHER_ACCOUNT] : [ACCOUNT]).map((account) => ({
          account,
          region: REGION,
          source: "cwlogs",
          verified: ["object_data"],
          from: T0,
          to: account === ACCOUNT ? T1 : (otherTo ?? T0),
        })),
      },
    });
  const read = (view: ReturnType<typeof store>, over: object = {}) =>
    objectReadsChecked(
      {
        opened_at: T0,
        updated_at: T1,
        findings: [seed.finding_id],
        actors: [],
        timeline: [],
        still_exposed: [],
        blast_radius: null,
        ...over,
      },
      view,
    );
  const reached = (handle: string) => ({
    blast_radius: { jewels: [{ jewel: handle, class: "data", certainty: "allowed", how: { path: "p/1" } }] },
  });
  const local = store();
  expect(read(local)).toBe(true);
  for (const implicated of [
    reached(bucket.resource.handle),
    { still_exposed: [{ cites: [exposed.tid] }] },
    { still_exposed: [{ cites: [bucket.eid] }] },
  ]) {
    expect(read(local, implicated)).toBe(false);
    expect(read(store("2026-09-08T06:19:59Z"), implicated)).toBe(false);
    expect(read(store(T1), implicated)).toBe(true);
  }
  expect(read(store(T1), reached("res-999"))).toBe(false);
  expect(read(store(T1), { still_exposed: [{ cites: ["missing"] }] })).toBe(false);
});

it("keeps the object-read gap when a narrower view loses coverage", async () => {
  const original = (await new DemoScenario("suspected", { wall: () => Date.parse(T1) }).snapshot()).cases[0];
  if (!original) throw new Error("Missing case fixture");
  const was = {
    ...original,
    object_reads_checked: true,
    could_not_check: Array.from({ length: 15 }, (_, i) => [`Earlier gap ${i}`]),
  };
  const gap = "Warden did not check whether these actors read S3 objects.";
  const next = { ...original, object_reads_checked: false, could_not_check: [[gap]] };
  const check = { read: null, check: { kind: "change_check", started: T1 } } as const;
  const kept = earlierView(was, next, check);
  expect(kept.object_reads_checked).toBe(false);
  expect(kept.could_not_check).toContainEqual([gap]);
  expect(earlierView(kept, next, check).could_not_check.filter((line) => line.join("") === gap)).toHaveLength(1);
});

describe("the live snapshot's not-visible list", () => {
  it("names each read the run did not finish, in plain words", () => {
    const lines = notVisible([
      receipt({ collector: "iam", region: "global", status: "OK" }),
      receipt({ collector: "cloudtrail-events", region: "us-east-1", status: "PARTIAL", reason: "BudgetExhausted" }),
      receipt({ collector: "orgs", region: "global", status: "PARTIAL", reason: "AccessDenied" }),
      receipt({
        collector: "eks-audit",
        region: "us-east-1",
        cluster: "prod",
        status: "PARTIAL",
        reason: "AuditLogAbsent",
      }),
    ]);
    expect(lines).toEqual([
      "The event trail in us-east-1 (the read stopped at its budget).",
      "The cluster audit log in cluster prod (the cluster writes no audit log).",
      "The organization's settings (Warden's role was refused).",
    ]);
  });

  it("is empty only when every read came back or was left out by the install's own settings", () => {
    expect(
      notVisible([
        receipt({ collector: "iam", region: "global", status: "OK" }),
        receipt({ collector: "orgs", region: "global", status: "SKIPPED", reason: "NoOrganization" }),
        receipt({
          collector: "cloudtrail-events",
          region: "us-east-1",
          status: "PARTIAL",
          reason: "FootprintUnverified",
        }),
      ]),
    ).toEqual([]);
  });

  // A stream capped at its volume is a read that did not finish, as the coverage cells count it (CAPPED).
  it("names a stream skipped for volume", () => {
    const lines = notVisible([
      receipt({ collector: "trail-stream", region: "us-east-1", status: "PARTIAL", reason: "HighVolumeSkipped" }),
    ]);
    expect(lines).toHaveLength(1);
    // By its own source: a stream with no setting of its own names only its budget.
    expect(lines[0]).toContain("read only within its volume budget");
    const flow = notVisible([
      receipt({ collector: "flowlogs", region: "us-east-1", status: "PARTIAL", reason: "HighVolumeSkipped" }),
    ]);
    expect(flow[0]).toContain("set in the install's configuration");
    expect(flow[0]).not.toContain("audit");
  });

  it("counts one source left unread in several regions once, with the count", () => {
    const lines = notVisible(
      ["us-east-1", "eu-west-1", "ap-south-1"].map((region) =>
        receipt({ collector: "guardduty", region, status: "FAILED", reason: "Timeout" }),
      ),
    );
    expect(lines).toEqual(["GuardDuty in 3 regions (the read ran out of time)."]);
  });
});

it("keeps a near-limit baseline snapshot readable when an hourly write carries advisory cases", async () => {
  const readerLimit = 8 * 1024 * 1024;
  const input = inputWith([]);
  const fixture = await new DemoScenario("suspected", { wall: () => Date.parse(input.at) }).snapshot();
  const original = fixture.cases[0];
  if (original === undefined) throw new Error("fixture has no case");
  const row: Case["evidence"][number] = {
    id: "ev/0000",
    at: input.at,
    source: "cloudtrail",
    account: null,
    region: "us-east-1",
    name: "GetObject",
    event_id: null,
    says: sentenceParts("e".repeat(12 * 1024)),
    fields: [],
    actor_ids: [],
  };
  const rows = (count: number) =>
    Array.from({ length: count }, (_, i) => ({ ...row, id: `ev/${String(i).padStart(4, "0")}` }));
  const emptyCase = { ...original, timeline: [], evidence: [] };
  const baseSize = snapshotBytes({ ...fixture, cases: [emptyCase] }).length;
  const rowSize = Buffer.byteLength(JSON.stringify(row)) + 1;
  const count = Math.floor((readerLimit - 64 * 1024 - baseSize) / rowSize);
  const baseline = { ...fixture, cases: [{ ...emptyCase, evidence: rows(count) }] };
  const baselineSize = snapshotBytes(baseline).length;
  expect(baselineSize).toBeGreaterThan(readerLimit - 96 * 1024);
  expect(baselineSize).toBeLessThan(readerLimit);
  const held = {
    ...baseline,
    advisory_cases: [
      { ...original, case_id: sha256Hex("large advisory"), origin: "model-found" as const, evidence: rows(12) },
      { ...original, case_id: sha256Hex("small advisory"), origin: "model-found" as const },
    ],
  };

  let saved = new Uint8Array(0);
  expect(
    await writeLiveSnapshot(
      { putLiveSnapshotBytes: () => Promise.reject(new Error("expected a full snapshot merge")) },
      silentLog,
      input,
      {
        liveSnapshotKey: () => "live/snapshot.json",
        getBytesWithEtag: () => Promise.resolve({ bytes: snapshotBytes(held), etag: '"current"' }),
        putBytesConditional: (_key, bytes) => {
          saved = new Uint8Array(bytes);
          return Promise.resolve();
        },
      },
    ),
  ).toBe(true);
  expect(saved.length).toBeLessThanOrEqual(readerLimit);
  const parsed = readSnapshot(JSON.parse(Buffer.from(saved).toString("utf8")));
  if (!parsed.ok) throw new Error(`snapshot refused at ${parsed.path}`);
  expect(parsed.value.cases).toEqual(baseline.cases);
  expect(parsed.value.advisory_cases?.map((c) => c.case_id)).toEqual([sha256Hex("small advisory")]);
});

it("counts the write version's bytes when it sizes the advisory cases a snapshot carries", async () => {
  const readerLimit = 8 * 1024 * 1024;
  const input = inputWith([]);
  const fixture = await new DemoScenario("suspected", { wall: () => Date.parse(input.at) }).snapshot();
  const original = fixture.cases[0];
  if (original === undefined) throw new Error("fixture has no case");
  const small = { ...original, case_id: sha256Hex("small advisory"), origin: "model-found" as const };
  const advisorySize = snapshotBytes(withoutReach(small) as never).length + 1;
  const row = (id: string, text: number): Case["evidence"][number] => ({
    id,
    at: input.at,
    source: "cloudtrail",
    account: null,
    region: "us-east-1",
    name: "GetObject",
    event_id: null,
    says: sentenceParts("e".repeat(text)),
    fields: [],
    actor_ids: [],
  });
  const write = async (held: LiveSnapshot) => {
    let saved = new Uint8Array(0);
    await writeLiveSnapshot(
      { putLiveSnapshotBytes: () => Promise.reject(new Error("expected a full snapshot merge")) },
      silentLog,
      input,
      {
        liveSnapshotKey: () => "live/snapshot.json",
        getBytesWithEtag: () => Promise.resolve({ bytes: snapshotBytes(held), etag: '"current"' }),
        putBytesConditional: (_key, bytes) => {
          saved = new Uint8Array(bytes);
          return Promise.resolve();
        },
      },
    );
    return saved;
  };
  // The stored baseline leaves room for the advisory case only if the write version's 128 bytes are forgotten.
  const target = readerLimit - 32 - advisorySize - 64;
  const boardOf = (rows: number, pad: number) => ({
    ...fixture,
    cases: [
      {
        ...original,
        timeline: [],
        evidence: [
          ...Array.from({ length: rows }, (_, i) => row(`ev/${String(i).padStart(4, "0")}`, 12 * 1024)),
          row("ev/last", pad),
        ],
      },
    ],
  });
  const stored = async (rows: number, pad: number) => (await write(boardOf(rows, pad))).length - 128;
  const one = await stored(0, 1024);
  const perRow = (await stored(1, 1024)) - one;
  const rows = Math.floor((target - one) / perRow);
  let pad = 1024;
  for (let i = 0; i < 4; i++) pad += target - (await stored(rows, pad));
  const baseline = boardOf(rows, pad);
  expect((await write(baseline)).length - 128).toBe(target);
  const saved = await write({ ...baseline, advisory_cases: [small] });
  expect(saved.length).toBeLessThanOrEqual(readerLimit);
  const parsed = readSnapshot(JSON.parse(Buffer.from(saved).toString("utf8")));
  if (!parsed.ok) throw new Error(`snapshot refused at ${parsed.path}`);
  expect(parsed.value.advisory_cases).toBeUndefined();
});

it("keeps no reach details inline on the advisory cases it carries", async () => {
  const input = inputWith([]);
  const fixture = await new DemoScenario("suspected", { wall: () => Date.parse(input.at) }).snapshot();
  const original = fixture.cases[0];
  if (original === undefined) throw new Error("fixture has no case");
  const reach = { tested_count: 3, denied_count: 1, hidden_count: 2, principal_ids: [sha256Hex("principal")] };
  const advisory = {
    ...original,
    case_id: sha256Hex("advisory with reach"),
    origin: "model-found" as const,
    blast_radius: { ...original.blast_radius, ...reach },
  };
  let saved = new Uint8Array(0);
  await writeLiveSnapshot(
    { putLiveSnapshotBytes: () => Promise.reject(new Error("expected a full snapshot merge")) },
    silentLog,
    input,
    {
      liveSnapshotKey: () => "live/snapshot.json",
      getBytesWithEtag: () =>
        Promise.resolve({ bytes: snapshotBytes({ ...fixture, advisory_cases: [advisory] }), etag: '"current"' }),
      putBytesConditional: (_key, bytes) => {
        saved = new Uint8Array(bytes);
        return Promise.resolve();
      },
    },
  );
  const parsed = readSnapshot(JSON.parse(Buffer.from(saved).toString("utf8")));
  if (!parsed.ok) throw new Error(`snapshot refused at ${parsed.path}`);
  const kept = parsed.value.advisory_cases?.[0];
  expect(kept?.case_id).toBe(sha256Hex("advisory with reach"));
  for (const field of Object.keys(reach)) expect(kept?.blast_radius, field).not.toHaveProperty(field);
});
