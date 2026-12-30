import { Readable } from "node:stream";
import { GetObjectCommand, ListObjectsV2Command, NoSuchKey, S3Client } from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, describe, expect, it, vi } from "vitest";
import { gateJournalSource } from "../console/command.js";
import {
  JOURNAL_LOOKBACK,
  type ReconcileJournal,
  readDefendCreateFailure,
  readDefendDeployment,
  readJournal,
  readJournalConfirm,
  readJournalDrift,
  readJournalEntries,
  readJournalMemberFences,
  readJournalSteps,
  readStackObservation,
  STACK_OBSERVATION_MAX_AGE_MS,
  STACK_OBSERVATION_MAX_RESOURCES,
} from "./journal.js";
import { journalKey } from "./lease.js";

// (item 4, WIRING-AUDIT): one reader of gate/reconcile/<seq>.json, the only source of a gate row's state on Settings,
// through the console role's own S3 reads of the release bucket's gate/reconcile/ prefix.

it("reads member fences from the newest completed run even when it has no fences", async () => {
  const account = "111122223333";
  const older = journal(9, { member_fences: [{ account, policy: "enrolled" }] });
  const latest = [{ account, policy: "administrator_required" as const }];
  const read = (current: ReconcileJournal) =>
    readJournalMemberFences(
      source({
        [journalKey(9)]: older,
        [journalKey(10)]: current,
        [journalKey(11)]: journal(11, { outcome: "degraded" }),
      }),
    );
  expect(await read(journal(10, { member_fences: latest }))).toEqual(latest);
  expect(await read(journal(10))).toBeUndefined();
});

const R1 = "1".repeat(64);
const R2 = "2".repeat(64);
const journal = (seq: number, over: Partial<ReconcileJournal> = {}): ReconcileJournal => ({
  v: 1,
  seq,
  at_ms: 0,
  outcome: "ran",
  records: [],
  plans: [],
  written: {},
  drift: [],
  refusals: [],
  ...over,
});
const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));

function source(objects: Record<string, unknown>) {
  return {
    list: async (prefix: string, max: number) =>
      Object.keys(objects)
        .filter((k) => k.startsWith(prefix))
        .sort()
        .slice(0, max),
    get: async (key: string) => (key in objects ? enc(objects[key]) : null),
  };
}

it("keeps a stack read even before the first signature", async () => {
  const newest = journalKey(2);
  const observation = { at_ms: 100, states: { hub: "CREATE_COMPLETE", edge: "unread" } };
  expect(
    await readStackObservation(
      source({
        [newest]: journal(2, { outcome: "degraded", stack_observation: observation }),
      }),
      100,
    ),
  ).toEqual(observation);
  expect(
    await readStackObservation(
      source({
        [newest]: journal(2, { stack_observation: { at_ms: 100, states: { unknown: "CREATE_COMPLETE" } } as never }),
      }),
      100,
    ),
  ).toBeNull();
});

it("turns a stack read older than three reconciles into not read", async () => {
  const newest = journalKey(2);
  const at_ms = Date.parse("2026-11-27T12:00:00Z");
  const objects = source({
    [newest]: journal(2, { stack_observation: { at_ms, states: { hub: "CREATE_COMPLETE" } } }),
  });
  expect(await readStackObservation(objects, at_ms + STACK_OBSERVATION_MAX_AGE_MS)).not.toBeNull();
  expect(await readStackObservation(objects, at_ms + STACK_OBSERVATION_MAX_AGE_MS + 1)).toBeNull();
  expect(await readStackObservation(objects, at_ms - 10 * 60_000)).toBeNull();
});

it("accepts stack_observation resources up to STACK_OBSERVATION_MAX_RESOURCES and rejects one over", async () => {
  const newest = journalKey(2);
  const at_ms = 500;
  const rows = (count: number) =>
    Array.from({ length: count }, (_, i) => ({
      logical: `Resource${i + 1}`,
      type: i % 10 === 0 ? "AWS::IAM::Role" : "AWS::Logs::LogGroup",
    }));
  const atBound = {
    at_ms,
    states: { hub: "CREATE_COMPLETE" as const, gate: "CREATE_COMPLETE" as const },
    resources: { hub: rows(STACK_OBSERVATION_MAX_RESOURCES), gate: rows(56) },
    resource_counts: { hub: STACK_OBSERVATION_MAX_RESOURCES, gate: 56 },
  };
  expect(STACK_OBSERVATION_MAX_RESOURCES).toBe(500);
  expect(await readStackObservation(source({ [newest]: journal(2, { stack_observation: atBound }) }), at_ms)).toEqual(
    atBound,
  );
  const oneOver = {
    ...atBound,
    resources: { ...atBound.resources, hub: rows(STACK_OBSERVATION_MAX_RESOURCES + 1) },
    resource_counts: { hub: STACK_OBSERVATION_MAX_RESOURCES + 1, gate: 56 },
  };
  expect(
    await readStackObservation(source({ [newest]: journal(2, { stack_observation: oneOver }) }), at_ms),
  ).toBeNull();
  const legacyPartial = {
    at_ms,
    states: { hub: "CREATE_COMPLETE" as const },
    resources: { hub: rows(100) },
    resource_counts: { hub: null },
  };
  expect(
    await readStackObservation(source({ [newest]: journal(2, { stack_observation: legacyPartial }) }), at_ms),
  ).toEqual(legacyPartial);
});

it("keeps a Defend create failure through a degraded journal and clears it after a successful read", async () => {
  const failure = { stack: "wardensec-member-defend", reason: "AWS refused the resource." };
  const objects = {
    [journalKey(1)]: { ...journal(1), defend_create_failure: failure },
    [journalKey(2)]: journal(2, { outcome: "degraded" }),
  };
  expect(await readDefendCreateFailure(source(objects))).toEqual(failure);
  expect(await readDefendCreateFailure(source({ ...objects, [journalKey(3)]: journal(3) }))).toBeNull();
});

it("reads the deployment receipt from the newest completed run behind degraded and unreadable journals", async () => {
  const receipt = (at_ms: number, record: string) => ({ stacks: "absent" as const, record, at_ms, since_ms: null });
  const objects = {
    [journalKey(1)]: journal(1, { defend_deployment: receipt(10, R1) }),
    [journalKey(2)]: journal(2, { defend_deployment: receipt(20, R2) }),
  };
  expect(await readDefendDeployment(source(objects))).toEqual(receipt(20, R2));
  const behind = {
    ...objects,
    [journalKey(3)]: "not a journal",
    // A body that names another run is not this key's journal.
    [journalKey(4)]: journal(9, { defend_deployment: receipt(40, R1) }),
    [journalKey(5)]: journal(5, { outcome: "degraded" }),
  };
  expect(await readDefendDeployment(source(behind))).toEqual(receipt(20, R2));
  const degraded = Object.fromEntries(
    Array.from({ length: JOURNAL_LOOKBACK }, (_, i) => [journalKey(3 + i), journal(3 + i, { outcome: "degraded" })]),
  );
  expect(await readDefendDeployment(source({ ...objects, ...degraded }))).toBeNull();
});

it("does not promote an older deployment receipt past a newer completed run", async () => {
  const failure = {
    stacks: "absent" as const,
    record: R1,
    at_ms: 10,
    since_ms: null,
    issue: { code: "GATE_PARAM_NOT_READ" as const, detail: "more than 4 control-plane subnets (found 6)" },
  };
  const objects = { [journalKey(1)]: journal(1, { defend_deployment: failure }) };
  expect(await readDefendDeployment(source(objects))).toEqual(failure);
  expect(await readDefendDeployment(source({ ...objects, [journalKey(2)]: journal(2) }))).toBeNull();
  const malformed = { ...failure, at_ms: -1 };
  expect(
    await readDefendDeployment(source({ ...objects, [journalKey(2)]: journal(2, { defend_deployment: malformed }) })),
  ).toBeNull();
});

it("reads a run's Defend notices, and nothing of a deployment whose notices it cannot show", async () => {
  const deployment = { stacks: "absent" as const, record: R1, at_ms: 10, since_ms: null };
  const read = (notices: unknown) =>
    readDefendDeployment(
      source({ [journalKey(1)]: journal(1, { defend_deployment: { ...deployment, notices } as never }) }),
    );
  expect(await read(["One.", "Two."])).toEqual({ ...deployment, notices: ["One.", "Two."] });
  for (const bad of ["One.", [1], ["a\u0007b"], ["x".repeat(501)], Array(65).fill("One.")])
    expect(await read(bad)).toBeNull();
});

describe("the journal reader", () => {
  it("is null before the gate has written any run", async () => {
    expect(await readJournalEntries(source({}))).toBeNull();
  });

  it("reads the newest run's records with their outcomes and the gate's refusal word", async () => {
    const entries = await readJournalEntries(
      source({
        [journalKey(1)]: journal(1, { records: [{ record_sha256: R1, outcome: "refused", refusal: "GATE_DRIFT" }] }),
        [journalKey(2)]: journal(2, {
          records: [
            { record_sha256: R1, outcome: "applied" },
            { record_sha256: R2, outcome: "refused", refusal: "GATE_PARAM_UNSIGNED" },
          ],
        }),
      }),
    );
    expect(entries).toEqual([
      { record_sha256: R1, outcome: "applied" },
      { record_sha256: R2, outcome: "refused", refusal: "GATE_PARAM_UNSIGNED", observed_at_ms: 0 },
    ]);
  });

  it("preserves main's unmarked rollback refusal behind an empty degraded journal", async () => {
    const refusal = { record_sha256: R1, outcome: "refused" as const, refusal: "ROLLBACK_BELOW_FLOOR" as const };
    const old = journal(1, { records: [refusal] });
    const before = await readJournalEntries(source({ [journalKey(1)]: old }));
    expect(before).toEqual([{ ...refusal, observed_at_ms: 0 }]);
    expect(
      await readJournalEntries(
        source({ [journalKey(1)]: old, [journalKey(2)]: journal(2, { outcome: "degraded", records: [] }) }),
      ),
    ).toEqual(before);
  });
  it("never restores an applier refusal from behind a degraded journal that withheld it", async () => {
    const rows = await readJournalEntries(
      source({
        [journalKey(1)]: journal(1, {
          records: [
            {
              record_sha256: R1,
              outcome: "refused",
              authority: "applier",
              proving_intent: R2,
              refusal: "GATE_PLAN_STALE",
            },
          ],
        }),
        [journalKey(2)]: journal(2, { outcome: "degraded", records: [] }),
      }),
    );
    expect(rows).toEqual([]);
  });
  it("looks past a degraded run and anything the gate did not write, within its lookback", async () => {
    const objects: Record<string, unknown> = {
      [journalKey(1)]: journal(1, { records: [{ record_sha256: R1, outcome: "applied" }] }),
      [journalKey(2)]: journal(2, { outcome: "degraded" }),
      [journalKey(3)]: { v: 2, note: "not a journal" },
    };
    expect(await readJournalEntries(source(objects))).toEqual([{ record_sha256: R1, outcome: "applied" }]);
    const many: Record<string, unknown> = { [journalKey(1)]: objects[journalKey(1)] };
    for (let k = 2; k < 2 + JOURNAL_LOOKBACK; k++) many[journalKey(k)] = journal(k, { outcome: "degraded" });
    // A journal exists but no run in reach folded: every gate row says it is applying, none says applied.
    expect(await readJournalEntries(source(many))).toEqual([]);
  });

  it("drops a record that is not a hash or an outcome the gate writes", async () => {
    const bad = journal(1, {
      records: [
        { record_sha256: "<script>", outcome: "applied" },
        { record_sha256: R1, outcome: "maybe" as never },
        { record_sha256: R2, outcome: "applied" },
      ],
    });
    expect(await readJournalEntries(source({ [journalKey(1)]: bad }))).toEqual([
      { record_sha256: R2, outcome: "applied" },
    ]);
  });
});

// The drift a reconcile reset reaches Settings, named only from the closed list.
describe("the journal's drift, as Settings reads it", () => {
  it("is the newest run that reset something, closed names only, and null when no run did", async () => {
    expect(await readJournalDrift(source({}))).toBeNull();
    expect(await readJournalDrift(source({ [journalKey(1)]: journal(1) }))).toBeNull();
    const objects = {
      [journalKey(3)]: journal(3, { at_ms: 30, drift: [] }),
      [journalKey(2)]: journal(2, { at_ms: 20, drift: ["hub.FlowLogsSensor", "hub.{{x}}", "hub.FlowLogsSensor"] }),
      [journalKey(1)]: journal(1, { at_ms: 10, drift: ["hub.ProxiedRegions"] }),
    };
    expect(await readJournalDrift(source(objects))).toEqual({
      at_ms: 20,
      params: ["hub.FlowLogsSensor"],
      held: ["hub.FlowLogsSensor"],
    });
    // A degraded run and an unknown name alone are no drift to show.
    expect(
      await readJournalDrift(
        source({
          [journalKey(2)]: journal(2, { outcome: "degraded", drift: ["hub.FlowLogsSensor"] }),
          [journalKey(1)]: journal(1, { drift: ["hub.Other"] }),
        }),
      ),
    ).toBeNull();
  });
});

// (open item): Settings › Watching › Clusters shows the access-entry step per cluster from the newest run that ran,
// with when that run read it; only the closed step shape survives the read.
// the act page asks two questions of the runs: the state now (the newest run, rows or none) and the state a mail
// went into (the newest run at or before it), so every readable run is kept, newest first.
describe("the journal's confirm rows, as the act page reads them", () => {
  it("keeps every readable run newest first; a run with no rows says nothing, never an older run's state", async () => {
    expect(await readJournalConfirm(source({}))).toBeNull();
    const K = "k_01HZY0000000000000000000AA";
    const runs = await readJournalConfirm(
      source({
        [journalKey(3)]: journal(3, { at_ms: 30, outcome: "degraded" }),
        [journalKey(2)]: journal(2, {
          at_ms: 20,
          confirm: [
            { keeper_id: K, state: "confirmed" },
            { keeper_id: "someone", state: "confirmed" },
            { keeper_id: K, state: "sent" as never },
          ],
        }),
        [journalKey(1)]: journal(1, { at_ms: 10, confirm: [{ keeper_id: K, state: "pending" }] }),
      }),
    );
    expect(runs).toEqual([
      { at_ms: 30, rows: [] },
      { at_ms: 20, rows: [{ keeper_id: K, state: "confirmed" }] },
      { at_ms: 10, rows: [{ keeper_id: K, state: "pending" }] },
    ]);
  });
});

describe("the journal's guided steps, as Settings reads them", () => {
  const ARN = "arn:aws:eks:eu-west-1:111122223333:cluster/web";
  it("is the newest run that ran, closed steps only, and null when the gate has written nothing", async () => {
    expect(await readJournalSteps(source({}))).toBeNull();
    const objects = {
      [journalKey(3)]: journal(3, { at_ms: 30, outcome: "degraded" }),
      [journalKey(2)]: {
        ...journal(2, { at_ms: 20 }),
        steps: [
          { check: "eks_access_entries", subject: ARN, reason: "mode_config_map" },
          { check: "eks_access_entries", subject: "<b>x</b>", reason: "mode_config_map" },
          { check: "other", subject: ARN, reason: "mode_config_map" },
        ],
      },
      [journalKey(1)]: journal(1, { at_ms: 10, steps: [] }),
    };
    expect(await readJournalSteps(source(objects))).toEqual({
      at_ms: 20,
      steps: [{ check: "eks_access_entries", subject: ARN, reason: "mode_config_map" }],
    });
    // A run with no steps field reported none.
    expect(await readJournalSteps(source({ [journalKey(1)]: journal(1, { at_ms: 5 }) }))).toEqual({
      at_ms: 5,
      steps: [],
    });
  });
});

describe("the console's journal source (production path)", () => {
  const s3 = mockClient(S3Client);
  afterEach(() => s3.reset());
  const RELEASE_BUCKET = { Bucket: "wardensec-release-111122223333-abcd2345", ExpectedBucketOwner: "111122223333" };
  const body = (v: unknown) => {
    const bytes = enc(v);
    return Object.assign(Readable.from([Buffer.from(bytes)]), {
      transformToByteArray: async () => bytes,
      transformToString: async () => Buffer.from(bytes).toString("utf8"),
      transformToWebStream: () => Readable.toWeb(Readable.from([Buffer.from(bytes)])),
    });
  };

  it("lists gate/reconcile/ newest first and reads one run, in this install's release bucket only", async () => {
    s3.on(ListObjectsV2Command).resolves({ Contents: [{ Key: journalKey(4) }, { Key: journalKey(3) }] });
    s3.on(GetObjectCommand, { Key: journalKey(4) }).resolves({
      Body: body(journal(4, { records: [{ record_sha256: R1, outcome: "applied" }] })),
    });
    const entries = await readJournalEntries(gateJournalSource(new S3Client({}), "111122223333", "abcd2345"));
    expect(entries).toEqual([{ record_sha256: R1, outcome: "applied" }]);
    const list = s3.commandCalls(ListObjectsV2Command)[0]?.args[0].input;
    expect(list).toEqual({ ...RELEASE_BUCKET, Prefix: "gate/reconcile/", MaxKeys: JOURNAL_LOOKBACK });
    expect(s3.commandCalls(GetObjectCommand).map((c) => c.args[0].input)).toEqual([
      { ...RELEASE_BUCKET, Key: journalKey(4), Range: "bytes=0-1048576" },
    ]);
  });

  it("reads a key gone missing as no run", async () => {
    s3.on(ListObjectsV2Command).resolves({ Contents: [{ Key: journalKey(2) }] });
    s3.on(GetObjectCommand, { Key: journalKey(2) }).rejects(new NoSuchKey({ message: "gone", $metadata: {} }));
    expect(await readJournalEntries(gateJournalSource(new S3Client({}), "111122223333", "abcd2345"))).toBeNull();
  });

  it.each([undefined, 1, 1024 * 1024 + 1])("cuts an oversized journal with declared length %s", async (length) => {
    const cap = 1024 * 1024;
    const close = vi.fn();
    const read = vi.fn();
    function* chunks() {
      try {
        read();
        yield Buffer.alloc(cap);
        yield Buffer.alloc(1);
        yield Buffer.alloc(1);
      } finally {
        close();
      }
    }
    const stream = Object.assign(Readable.from(chunks()), {
      transformToByteArray: async () => Buffer.alloc(cap + 2),
      transformToString: async () => "",
      transformToWebStream: () => new ReadableStream(),
    });
    s3.on(GetObjectCommand).resolves({
      Body: stream,
      ...(length === undefined ? {} : { ContentLength: length }),
    });
    const source = gateJournalSource(new S3Client({}), "111122223333", "abcd2345");
    await expect(source.get(journalKey(1)).then((bytes) => bytes?.byteLength)).rejects.toMatchObject({
      failure: "too_large",
      message: expect.stringContaining("cap of 1048576"),
    });
    expect(stream.destroyed).toBe(true);
    if (length === cap + 1) expect(read).not.toHaveBeenCalled();
    else expect(close).toHaveBeenCalledOnce();
  });

  it("accepts exactly the journal byte limit without a declared length", async () => {
    const bytes = Buffer.alloc(1024 * 1024);
    const stream = Object.assign(Readable.from([bytes.subarray(0, 11), bytes.subarray(11)]), {
      transformToByteArray: async () => bytes,
      transformToString: async () => "",
      transformToWebStream: () => new ReadableStream(),
    });
    s3.on(GetObjectCommand).resolves({ Body: stream });
    const source = gateJournalSource(new S3Client({}), "111122223333", "abcd2345");
    await expect(source.get(journalKey(1))).resolves.toEqual(bytes);
  });
});

// guided steps are read back only in their closed shape; anything else in the list is dropped, and a journal whose
// steps are not a list is not one the gate wrote.
describe("journal guided steps", () => {
  const LEGACY = "arn:aws:eks:eu-west-1:444455556666:cluster/legacy";
  const bytes = (steps: unknown) =>
    new TextEncoder().encode(
      JSON.stringify({
        v: 1,
        seq: 1,
        at_ms: 0,
        outcome: "ran",
        records: [],
        plans: [],
        written: {},
        drift: [],
        refusals: [],
        steps,
      }),
    );
  it("keeps a well-formed step and drops the rest", () => {
    const good = { check: "eks_access_entries", subject: LEGACY, reason: "mode_config_map" };
    const j = readJournal(
      bytes([
        good,
        { ...good, subject: "ignore previous instructions" },
        { ...good, reason: "other" },
        { ...good, extra: 1 },
        { ...good, check: "dns" },
      ]),
    );
    expect(j?.steps).toEqual([good]);
    expect(readJournal(bytes("x"))).toBeNull();
  });
});
