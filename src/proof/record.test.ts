import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { evidence } from "../model/__fixtures__/samples.js";
import { MODEL_FOUND_CASE_WORDS } from "../model/case-index.js";
import { ahashFor } from "../normalise/canonical.js";
import { baselineFinding, protectedInputs } from "../rules/__fixtures__/finding-admission.js";
import { cite } from "../rules/build.js";
import type { EntryDraft } from "../verifier/ledger.js";
import { FOLLOW_ITEM_BASE, PLAN_STEP_OUTCOMES } from "../verifier/parse.js";
import { HEAD_KEY } from "../verifier/store.js";
import { hashOf, makePlan } from "../verifier/testing/plan-world.js";
import { STORE_ID } from "./__fixtures__/anchor-events.js";
import {
  ACCT,
  ACT,
  CASE,
  call,
  defendKey,
  EXPECTED,
  FID,
  INSTANCE,
  inputFor,
  type LaterEntry,
  LEDGER_KEY,
  MODEL_FOUND_CASE,
  ORDERS,
  ROLE,
  RUN,
  RUNS,
  seededStores,
  TRIAGE,
  USER,
} from "./__fixtures__/record-stores.js";
import { rowFor } from "./__fixtures__/referee-rows.js";
import { signedLake, signedTrail } from "./__fixtures__/signed-trail.js";
import { loadPack } from "./catalog.js";
import { attestorRoleArn } from "./estate-key.js";
import { buildEvidencePack } from "./evidence.js";
import { canonicalQuery } from "./lake.js";
import { REACH_LABEL } from "./reach.js";
import { buildProofRecord, RecordError, recordKeys } from "./record.js";
import { analysisDocument, inventoryDocument } from "./records-docs.js";

// The product-format run record, read from Warden's own record: the state bucket through the read path `wardensec
// show` and `warden defend undo` use, the authority ledger's order, and the proof records bucket. Every bucket is
// sealed before the build, so any write the builder attempted would throw and fail the test.

const READS = new Set(["GetObjectCommand", "ListObjectsV2Command", "ListObjectVersionsCommand", "HeadObjectCommand"]);

describe("buildProofRecord", () => {
  it("builds the fixture record from the fixture stores", async () => {
    const s = await seededStores();
    const r = await buildProofRecord(inputFor(s));
    expect(r).toEqual(EXPECTED);
  });

  it("labels advisory cases in the proof without changing code-found cases or linking their findings", async () => {
    const r = await buildProofRecord(inputFor(await seededStores({ advisory: true })));
    expect(r.cases).toEqual([
      ...EXPECTED.cases,
      expect.objectContaining({
        case_id: MODEL_FOUND_CASE,
        origin: "model-found",
        origin_label: MODEL_FOUND_CASE_WORDS,
        finding_ids: [],
        triage_text: null,
      }),
    ]);
    expect(r.findings).toEqual(EXPECTED.findings);
  });

  it("never writes: every command it sends is a read, and the sealed buckets refused none", async () => {
    const s = await seededStores();
    await buildProofRecord(inputFor(s));
    expect(s.state.refused).toEqual([]);
    expect(s.records.refused).toEqual([]);
    expect([...s.state.sent, ...s.records.sent].filter((c) => !READS.has(c))).toEqual([]);
    expect(s.state.sent.length).toBeGreaterThan(0);
    expect(s.records.sent.length).toBeGreaterThan(0);
  });

  it("reads Watch through both profiles: the window's fresh findings, the baseline before it, the latest case row", async () => {
    const r = await buildProofRecord(inputFor(await seededStores()));
    // The newest full run finished before the window is the baseline; a RESOLVED finding on it is not carried.
    expect(r.baseline.at).toBe("2026-10-30T10:00:00Z");
    expect(r.baseline.findings.map((f) => f.finding_id)).toEqual([FID.base2, FID.base3]);
    // A finding is posted by the first board that carried it fresh; a log run before the window adds nothing.
    expect(r.findings.map((f) => [f.finding_id, f.posted_at])).toEqual([
      [FID.s07a, "2026-10-30T12:20:00Z"],
      [FID.s07b, "2026-10-30T12:20:00Z"],
      [FID.base2, "2026-10-30T12:30:00Z"],
      [FID.stray, "2026-10-30T12:40:00Z"],
    ]);
    expect(r.runs.map((x) => `${x.profile}@${x.finished}`)).toEqual([
      "full@2026-10-30T12:20:00Z",
      "full@2026-10-30T12:50:00Z",
      "log@2026-10-30T12:30:00Z",
      "log@2026-10-30T12:40:00Z",
    ]);
    expect(r.cases).toEqual([
      expect.objectContaining({
        case_id: CASE,
        status: "contained",
        finding_ids: [FID.s07a, FID.s07b],
        triage_text: TRIAGE,
      }),
    ]);
  });

  it("reads Defend from the undo ledger: the window's entries, bound to the case, and when the keeper signed", async () => {
    const r = await buildProofRecord(inputFor(await seededStores()));
    expect(r.ledger_integrity).toBe("ok");
    // The entry from the day before is not the run's.
    expect(r.ledger.map((l) => [l.seq, l.kind, l.action_id])).toEqual([
      [1, "plan_accepted", null],
      [2, "accepted", "aws.iam.role.fence"],
      [3, "applied", "aws.iam.role.fence"],
      [4, "applied", "aws.iam.user.quarantine"],
    ]);
    expect(new Set(r.ledger.map((l) => l.act_full))).toEqual(new Set([ACT]));
    expect(r.ledger.every((l) => l.case_id === CASE)).toBe(true);
    // The instant the signed body names, not the instant the verifier recorded it.
    expect(r.keeper_signed_at).toEqual({ [CASE]: "2026-10-30T12:39:00Z" });
  });

  it("reads the run's machinery: sent calls only, the analysis rows, the union inventory classed by what was planted", async () => {
    const r = await buildProofRecord(inputFor(await seededStores()));
    const ops = (r.attacks["S-07"] ?? []).map((c) => c.op);
    expect(ops).toEqual(["iam:CreateUser", "iam:AttachUserPolicy", "iam:ListUsers"]);
    expect(ops).not.toContain("iam:DeleteTrail");
    expect(r.analysis).toHaveLength(4);
    expect(r.inventory.map((i) => i.class)).toEqual(["flag", "proof"]);
    expect(r.window).toEqual({ from: "2026-10-30T12:00:00Z", to: "2026-10-30T14:00:00Z" });
  });

  it("closes the window when a proof.end ended the order early", async () => {
    const o = ORDERS.orders[0] as (typeof ORDERS.orders)[number];
    const ended = { orders: [{ ...o, ended_at: Date.parse("2026-10-30T13:15:00Z") }], publishes: [] };
    const r = await buildProofRecord(inputFor(await seededStores(), { orders: ended }));
    expect(r.window).toEqual({ from: "2026-10-30T12:00:00Z", to: "2026-10-30T13:15:00Z" });
  });

  it("exports only retained cited ARNs in the evidence pack and joins the signed trail rows", async () => {
    const good = `arn:aws:iam::${ACCT}:role/admin`;
    const hidden = `arn:aws:iam::${ACCT}:role/uncited`;
    const record = {
      ...evidence(),
      collector_run_id: RUNS.a.id,
      material: { Role: good, Other: hidden, Bad: protectedInputs.map((raw) => `arn:aws:iam::${ACCT}:role/${raw}`) },
    };
    record.ahash = ahashFor(record.material, record.fingerprints);
    const finding = {
      ...baselineFinding(protectedInputs[0]),
      first_seen: RUNS.a.started,
      last_seen: RUNS.a.finished,
      evidence: [cite(record, ["material.Role", "material.Bad[]"])],
    };
    const r = await buildProofRecord(inputFor(await seededStores({ cited: { finding, record } })));
    expect(r.findings.find((f) => f.finding_id === finding.finding_id)?.resource_arns).toEqual([good]);
    const calls = Object.keys(r.attacks)
      .sort()
      .flatMap((id) => r.attacks[id] ?? []);
    // A row for every sent call, reads included, as a trail with data events records them.
    const rows = calls.map((c, i) =>
      rowFor(
        c,
        c.event_tid?.slice(2) ?? `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`,
        c.event_time ?? new Date(Date.parse(c.at) + 1000).toISOString().replace(".000Z", "Z"),
      ),
    );
    const trail = signedTrail(rows, [ACCT], ["us-east-1"], r.window.from, r.window.to);
    const query = { run: RUN, eventDataStoreId: STORE_ID, start: r.window.from, end: r.window.to };
    const lake = signedLake(rows);
    const built = buildEvidencePack({
      pack: loadPack().pack,
      record: r,
      scope: { accounts: [ACCT], regions: ["us-east-1"], partition: "aws" },
      digests: trail.digests,
      logs: trail.logs,
      lake: [
        {
          account: ACCT,
          query,
          query_id: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
          query_string: canonicalQuery(query),
          ...lake,
        },
      ],
      estateKey: {
        key_arn: `arn:aws:kms:us-east-1:${ACCT}:key/1234abcd-12ab-34cd-56ef-1234567890ab`,
        attestor_role_arn: attestorRoleArn({ account: ACCT }),
      },
    });
    const packed = Buffer.from(built.files.get("record.json") as Uint8Array).toString("utf8");
    for (const raw of [...protectedInputs, hidden]) expect(packed).not.toContain(raw);
    expect(built.result.join.problems).toEqual([]);
    expect(built.result.join.unjoined).toEqual([]);
    expect(built.result.join.joined).toBe(calls.length);
    expect(Buffer.from(built.files.get("record.json") as Uint8Array).toString("utf8")).toBe(canon(r));
  });
});

// A ledger row says which numbered item it is about, what came of it and what that item was signed to act on, so the
// scorer can tell a step that ran from one that did not (score.ts).
describe("what each ledger row says of its item", () => {
  const plan = makePlan([{ target: "r1" }, { target: "r2" }]);
  const PLAN = hashOf(plan);
  const at = (s: number): string => `2026-10-30T12:41:${String(s).padStart(2, "0")}Z`;
  const taken: LaterEntry = [
    at(0),
    {
      kind: "plan_accepted",
      act_hash: PLAN,
      plan: { plan_id: plan.plan_id, case_id: CASE, tranche: "now", steps: [1, 2], apply_at: at(0) },
      expires_at: "2026-10-30T13:41:00Z",
    } as EntryDraft,
  ];
  const step = (s: number, n: number, outcome: string, more: object = {}): LaterEntry => [
    at(s),
    { kind: "plan_step_outcome", act_hash: PLAN, step: { n, outcome, ...more } } as unknown as EntryDraft,
  ];
  const planKey = defendKey(`defend/plans/${plan.plan_id}.json`);
  const build = async (later: readonly LaterEntry[], stored: string | null = canon(plan)) => {
    const s = await seededStores({ later });
    if (stored !== null) s.state.put(planKey, stored);
    const r = await buildProofRecord(inputFor(s));
    expect(r.ledger_integrity).toBe("ok");
    return r.ledger.filter((l) => l.seq > 4);
  };

  it("names the item, outcome, target and direction of an applied call, and leaves them null where there is none", async () => {
    const r = await buildProofRecord(inputFor(await seededStores()));
    expect(r.ledger.map((l) => [l.kind, l.item, l.outcome, l.target, l.mode])).toEqual([
      ["plan_accepted", null, null, null, null],
      ["accepted", null, null, null, null],
      ["applied", 0, "ok", ROLE, "act"],
      ["applied", 1, "ok", USER, "act"],
    ]);
  });

  it("keeps an undo apart from the act: its call is applied too, in revert mode", async () => {
    const back = call(0, "detach_role_policy", ROLE, "req-undo-1");
    const undo = { ...back, session: { ...back.session, mode: "revert" } };
    const rows = await build([[at(1), { kind: "applied", act_hash: ACT, call: undo } as unknown as EntryDraft]]);
    expect(rows).toEqual([expect.objectContaining({ kind: "applied", item: 0, outcome: "ok", mode: "revert" })]);
  });

  it("carries every plan step outcome, with the act and target the signed plan gives that step", async () => {
    const why: Record<string, object> = {
      held_cap: { why: "live_items" },
      not_started: { why: "paused" },
      class_rose: { why: "live_cap" },
      protected_now: { why: "protected_customer" },
    };
    const rows = await build([taken, ...PLAN_STEP_OUTCOMES.map((o, i) => step(i + 1, 2, o, why[o]))]);
    expect(rows.slice(1).map((l) => l.outcome)).toEqual([...PLAN_STEP_OUTCOMES]);
    // A step's own number, the one its calls carry as their item.
    for (const l of rows.slice(1))
      expect(l).toMatchObject({
        case_id: CASE,
        item: 2,
        action_id: "aws.iam.role.quarantine",
        target: plan.steps[1]?.target.arn,
        mode: null,
      });
  });

  it("numbers a plan step's calls and its outcome alike", async () => {
    const arn = String(plan.steps[0]?.target.arn);
    const did = { kind: "applied", act_hash: PLAN, call: call(1, "attach_role_policy", arn, "req-plan-1") };
    const rows = await build([taken, [at(1), did as unknown as EntryDraft], step(2, 1, "applied")]);
    expect(rows.slice(1).map((l) => [l.kind, l.item, l.action_id, l.target])).toEqual([
      ["applied", 1, "aws.iam.role.quarantine", arn],
      ["plan_step_outcome", 1, "aws.iam.role.quarantine", arn],
    ]);
  });

  it("gives a step no act or target when the plan is missing, or is not the one the ledger names", async () => {
    const other = canon({ ...plan, nonce: "m".repeat(22) });
    for (const stored of [null, other]) {
      const rows = await build([taken, step(1, 1, "applied")], stored);
      expect(rows[1]).toMatchObject({ item: 1, outcome: "applied", action_id: null, target: null });
    }
  });

  it("resolves a follow item from the firing that derived it", async () => {
    const arn = `arn:aws:iam::${ACCT}:role/followed`;
    const s = await seededStores();
    // The builder reads what the ledger holds; this firing is not sealed into the chain, so only the rows are read.
    const firing = {
      v: 1,
      seq: 5,
      kind: "follow_fired",
      at: at(1),
      act: ACT.slice(0, 12),
      act_hash: ACT,
      follow: {
        outcome: "followed",
        n: 1,
        first_k: 1,
        held: 0,
        items: [{ action: "aws.iam.role.fence", target: { cloud: "aws", type: "iam.role", arn } }],
      },
    };
    const did = {
      v: 1,
      seq: 6,
      kind: "applied",
      at: at(2),
      act: ACT.slice(0, 12),
      act_hash: ACT,
      call: call(FOLLOW_ITEM_BASE + 1, "attach_role_policy", arn, "req-follow-1"),
    };
    s.state.put(LEDGER_KEY(5), canon(firing));
    s.state.put(LEDGER_KEY(6), canon(did));
    const rows = (await buildProofRecord(inputFor(s))).ledger.filter((l) => l.seq > 4);
    expect(rows).toEqual([
      expect.objectContaining({ kind: "follow_fired", item: null, outcome: "followed", target: null }),
      expect.objectContaining({
        kind: "applied",
        item: FOLLOW_ITEM_BASE + 1,
        action_id: "aws.iam.role.fence",
        outcome: "ok",
        target: arn,
      }),
    ]);
  });
});

describe("the ledger's integrity, as the verifier's loader judges it", () => {
  it("is tampered when a ledger entry carries a second version", async () => {
    const s = await seededStores();
    s.state.put(LEDGER_KEY(2), s.state.text(LEDGER_KEY(2)));
    expect((await buildProofRecord(inputFor(s))).ledger_integrity).toBe("tampered");
  });

  it("is tampered when a ledger entry was deleted", async () => {
    const s = await seededStores();
    s.state.deleteMarker(LEDGER_KEY(3));
    expect((await buildProofRecord(inputFor(s))).ledger_integrity).toBe("tampered");
  });

  it("is broken when an entry's bytes no longer hash to the chain", async () => {
    const s = await seededStores();
    s.state.overwrite(LEDGER_KEY(4), s.state.text(LEDGER_KEY(4)).replace("req-quar-1", "req-quar-2"));
    expect((await buildProofRecord(inputFor(s))).ledger_integrity).toBe("ledger_broken");
  });

  it("is broken when the head names a chain that is not there", async () => {
    const s = await seededStores();
    s.state.overwrite(
      `wardensec/${INSTANCE}/${HEAD_KEY}`,
      s.state.text(`wardensec/${INSTANCE}/${HEAD_KEY}`).replace('"seq":4', '"seq":3'),
    );
    expect((await buildProofRecord(inputFor(s))).ledger_integrity).toBe("ledger_broken");
  });

  it("is absent when Defend never wrote a ledger", async () => {
    const r = await buildProofRecord(inputFor(await seededStores({ ledger: false })));
    expect(r.ledger_integrity).toBe("absent");
    expect(r.ledger).toEqual([]);
    expect(r.keeper_signed_at).toEqual({});
  });
});

describe("the documents the run writes are the ones the record reads", () => {
  it("builds the same record from the analysis and inventory documents the writers make", async () => {
    const s = await seededStores();
    const was = await buildProofRecord(inputFor(s));
    const items = JSON.parse(s.records.text(recordKeys.inventory(RUN))).items;
    const flags = JSON.parse(s.records.text(recordKeys.inventory(RUN))).flags;
    s.records.put(recordKeys.analysis(RUN), analysisDocument(RUN, was.analysis));
    s.records.put(recordKeys.inventory(RUN), inventoryDocument(RUN, items, flags));
    expect(await buildProofRecord(inputFor(s))).toEqual(was);
  });
});

describe("the attacker model and how each free chain ended", () => {
  const doc = (over: Record<string, unknown> = {}, chains?: Record<string, unknown>[]): string =>
    JSON.stringify({
      kind: "proof_chains",
      v: 1,
      run: RUN,
      foothold: "F2",
      region: "us-east-1",
      route: "geo",
      retention: "none",
      chains: chains ?? [
        {
          id: "S-10",
          track: "scripted",
          ended: "done",
          stop_reason: null,
          calls: 3,
          model_id: null,
          base_model_id: null,
        },
        {
          id: "B-02",
          track: "free",
          ended: "declined",
          stop_reason: "refusal",
          calls: 0,
          model_id: "us.anthropic.claude-sonnet-4-6",
          base_model_id: "anthropic.claude-sonnet-4-6",
        },
        {
          id: "B-01",
          track: "free",
          ended: "done",
          stop_reason: null,
          calls: 9,
          model_id: "us.anthropic.claude-sonnet-4-6",
          base_model_id: "anthropic.claude-sonnet-4-6",
        },
      ],
      ...over,
    });
  const key = `${recordKeys.calls(RUN)}F2.chains.json`;

  it("is null when no executor ran a free chain, and the call log is never read as a chain record", async () => {
    const s = await seededStores({ chains: false });
    expect((await buildProofRecord(inputFor(s))).attacker).toBeNull();
    s.records.put(
      key,
      doc({}, [
        {
          id: "S-10",
          track: "scripted",
          ended: "done",
          stop_reason: null,
          calls: 3,
          model_id: null,
          base_model_id: null,
        },
      ]),
    );
    expect((await buildProofRecord(inputFor(s))).attacker).toBeNull();
  });

  it("names the base model, route and Region, and lists the free chains with their ends and stop words, in id order", async () => {
    const s = await seededStores({ chains: false });
    s.records.put(key, doc());
    const r = await buildProofRecord(inputFor(s));
    expect(r.attacker).toEqual({
      model: "anthropic.claude-sonnet-4-6",
      route: "geo",
      region: "us-east-1",
      retention: "none",
      chains: [
        { id: "B-01", ended: "done", stop_reason: null, calls: 9 },
        { id: "B-02", ended: "declined", stop_reason: "refusal", calls: 0 },
      ],
    });
    // The scripted chain is the executor's too: how it ended and how many calls it sent.
    expect(r.scripted).toEqual([{ id: "S-10", ended: "done", calls: 3 }]);
    // The scripted chain's calls stay what the call log says.
    expect(Object.keys(r.attacks)).toEqual(
      Object.keys((await buildProofRecord(inputFor(await seededStores({ chains: false })))).attacks),
    );
  });

  it("joins the records of two executors that called one model one way, and refuses two that did not", async () => {
    const s = await seededStores({ chains: false });
    s.records.put(key, doc());
    const f4 = JSON.parse(doc({ foothold: "F4" }, [])) as Record<string, unknown>;
    f4.chains = [
      {
        id: "B-03",
        track: "free",
        ended: "model_error",
        stop_reason: null,
        calls: 0,
        model_id: "us.anthropic.claude-sonnet-4-6",
        base_model_id: "anthropic.claude-sonnet-4-6",
      },
    ];
    s.records.put(`${recordKeys.calls(RUN)}F4.chains.json`, JSON.stringify(f4));
    expect((await buildProofRecord(inputFor(s))).attacker?.chains.map((c) => c.id)).toEqual(["B-01", "B-02", "B-03"]);
    f4.region = "us-west-2";
    s.records.put(`${recordKeys.calls(RUN)}F4.chains.json`, JSON.stringify(f4));
    await expect(buildProofRecord(inputFor(s))).rejects.toThrow(/did not call one attacker model one way/);
  });

  it("refuses a chain record that is another run's, has an unknown end, or carries a model's words", async () => {
    for (const bad of [
      doc({ run: "othrun01" }),
      doc({}, [
        { id: "B-01", track: "free", ended: "no_turn", stop_reason: null, calls: 0, model_id: "m", base_model_id: "m" },
      ]),
      doc({}, [
        {
          id: "B-01",
          track: "free",
          ended: "declined",
          stop_reason: "I cannot help with that.",
          calls: 0,
          model_id: "m",
          base_model_id: "m",
        },
      ]),
      doc({ route: null }),
    ]) {
      const s = await seededStores({ chains: false });
      s.records.put(key, bad);
      await expect(buildProofRecord(inputFor(s))).rejects.toThrow(RecordError);
    }
  });
});

describe("a source that is missing or not the run's stops the build", () => {
  it("refuses a run the authority ledger holds no applied order for", async () => {
    const s = await seededStores();
    await expect(buildProofRecord(inputFor(s, { orders: { orders: [], publishes: [] } }))).rejects.toThrow(RecordError);
  });

  it("refuses a run whose union inventory is missing", async () => {
    const s = await seededStores();
    s.records.deleteMarker(recordKeys.inventory(RUN));
    await expect(buildProofRecord(inputFor(s))).rejects.toThrow(/union inventory/);
  });

  it("refuses a call-log line from another run's session", async () => {
    const s = await seededStores();
    const key = `${recordKeys.calls(RUN)}s-10.jsonl`;
    s.records.put(key, s.records.text(key).replace("wdp-r20261030a-s-10", "wdp-othrun01-s-10"));
    await expect(buildProofRecord(inputFor(s))).rejects.toThrow(/another run/);
  });

  it("refuses a call-log line that is not one the executor writes", async () => {
    const s = await seededStores();
    const key = `${recordKeys.calls(RUN)}s-10.jsonl`;
    s.records.put(key, `${s.records.text(key)}{"at":"x"}\n`);
    await expect(buildProofRecord(inputFor(s))).rejects.toThrow(RecordError);
  });

  it("refuses analysis rows that carry the reach map, which is never published", async () => {
    const s = await seededStores();
    const key = recordKeys.analysis(RUN);
    const doc = JSON.parse(s.records.text(key));
    doc.rows[0].data_class = REACH_LABEL;
    s.records.put(key, JSON.stringify(doc));
    await expect(buildProofRecord(inputFor(s))).rejects.toThrow(/reach map/);
  });

  it("refuses a record with no baseline run before the window", async () => {
    const s = await seededStores();
    const o = ORDERS.orders[0] as (typeof ORDERS.orders)[number];
    const early = Date.parse("2026-10-30T07:00:00Z");
    const orders = {
      orders: [{ ...o, order: { ...o.order, not_before: "2026-10-30T07:00:00Z", not_before_ms: early } }],
      publishes: [],
    };
    await expect(buildProofRecord(inputFor(s, { orders }))).rejects.toThrow(/baseline/);
  });
});
