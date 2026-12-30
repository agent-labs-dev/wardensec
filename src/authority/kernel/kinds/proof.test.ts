import { describe, expect, it, vi } from "vitest";
import type { S3Client } from "../../../awslite/s3.js";
import { Clock, notaryDeps } from "../../../notary/__fixtures__/notary.js";
import { createNotary, readAndFold } from "../../../notary/handler.js";
import { readPublicationState } from "../../../notary/publication-state.js";
import { awsStore, GENESIS_COMMITMENT_TAG } from "../../../notary/store.js";
import {
  DAY,
  HOUR,
  hex,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
  S,
} from "../../../testing/authority-ledger.js";
import { testLicense } from "../../../testing/license-keys.js";
import { fixtureObjects } from "../../__fixtures__/trust-release.js";
import { bodyText, facts } from "../../__fixtures__/warrant.js";
import { KIND_CLASSES } from "../body.js";
import { describeWarrant } from "../describe.js";
import { FOLD_REFUSALS, type FoldState, fold } from "../fold.js";
import { selectProofWithdrawal } from "../proof-records.js";
import type { Json } from "../strictjson.js";
import { lockRowFor } from "./index.js";
import {
  PROOF_BOUNDS,
  type ProofOrderView,
  proofOrderLiveAt,
  readProofEnd,
  readProofOrder,
  readProofPublish,
  readProofSeal,
  readProofWithdraw,
} from "./proof.js";
import type { JsonObject } from "./read.js";

// The licence key the test licences are signed with stands in for the shipped list.
vi.mock("../../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../../testing/license-keys.js")).testLicenseKeyModule(),
);

// A Proof run starts on a keeper-signed `proof.order` (any licence that verifies, so the free Watch licence runs
// privately), is sealed and published on `proof.seal`/`proof.publish` (the `proof` feature, which every Defend licence
// carries), and is ended or withdrawn by restraint that needs no licence.

const K1 = keeperId(1);
const K2 = keeperId(2);
const H = (c: string) => c.repeat(64);
const CREATED = Date.parse("2026-10-20T10:00:00Z");

const orderBody = (over: Record<string, Json> = {}, created = CREATED): JsonObject => ({
  run_id: "r7k2m9qa",
  pack_sha256: H("5"),
  boundary_sha256: H("6"),
  change_set_sha256: H("7"),
  scope: { accounts: ["111122223333", "444455556666"], regions: ["eu-west-1", "us-east-1"], clusters: [] },
  ceiling_usd_cents: 25_000,
  lake_line_cents: 1_200,
  scan_interval_s: 300,
  anchor: "lake",
  not_before: iso(created + 25 * HOUR),
  expires: iso(created + 37 * HOUR),
  ...over,
});

describe("the Proof readers", () => {
  it("reads an order bound to its run, pack, boundary, change set, scope, ceiling, interval, anchor and window", () => {
    const o = readProofOrder(orderBody(), CREATED);
    expect(o).toMatchObject({
      run_id: "r7k2m9qa",
      scope: { accounts: ["111122223333", "444455556666"], regions: ["eu-west-1", "us-east-1"], clusters: [] },
      ceiling_usd_cents: 25_000,
      scan_interval_s: 300,
      anchor: "lake",
      not_before_ms: CREATED + 25 * HOUR,
      expires_ms: CREATED + 37 * HOUR,
    });
    const cluster = "arn:aws:eks:eu-west-1:111122223333:cluster/prod";
    expect(
      readProofOrder(
        orderBody({ scope: { accounts: ["111122223333"], regions: ["eu-west-1"], clusters: [cluster] } }),
        CREATED,
      )?.scope.clusters,
    ).toEqual([cluster]);
  });

  it("refuses an order out of shape, never throwing", () => {
    const bad: Record<string, Json>[] = [
      { run_id: "R7K2M9QA" },
      { run_id: "r7k2" },
      { run_id: "r7k2m9qa-extra" },
      { pack_sha256: "5".repeat(63) },
      { boundary_sha256: 7 },
      { scope: { accounts: [], regions: ["eu-west-1"], clusters: [] } },
      { scope: { accounts: ["444455556666", "111122223333"], regions: ["eu-west-1"], clusters: [] } },
      { scope: { accounts: ["111122223333", "111122223333"], regions: ["eu-west-1"], clusters: [] } },
      { scope: { accounts: ["111122223333"], regions: ["eu-west-1"] } },
      { scope: { accounts: ["111122223333"], regions: ["eu-west-1"], clusters: ["prod"] } },
      { ceiling_usd_cents: 0 },
      { ceiling_usd_cents: 1.5 },
      // The signed Lake line: a whole non-negative amount, within the ceiling, and none on the trail.
      { lake_line_cents: -1 },
      { lake_line_cents: 1.5 },
      { lake_line_cents: "12" },
      { lake_line_cents: 25_001 },
      { anchor: "trail" },
      { anchor: "trail", lake_line_cents: 1 },
      { scan_interval_s: PROOF_BOUNDS.min_scan_interval_s - 1 },
      { scan_interval_s: PROOF_BOUNDS.max_scan_interval_s + 1 },
      { anchor: "none" },
      // The window: never before the order was drafted, never more than one day, never empty.
      { not_before: iso(CREATED - S) },
      { expires: iso(CREATED + 25 * HOUR) },
      { expires: iso(CREATED + 49 * HOUR + S) },
      { not_before: iso(CREATED + 31 * DAY), expires: iso(CREATED + 31 * DAY + HOUR) },
      { not_before: "2026-10-21T11:00:00.000Z" },
      { extra: true },
    ];
    for (const over of bad) expect(readProofOrder(orderBody(over), CREATED), JSON.stringify(over)).toBeNull();
    const { anchor: _a, ...noAnchor } = orderBody();
    expect(readProofOrder(noAnchor, CREATED)).toBeNull();
    const { lake_line_cents: _l, ...noLine } = orderBody();
    expect(readProofOrder(noLine, CREATED)).toBeNull();
  });

  it("carries the Lake ingestion line the meter charges: within the ceiling on Lake, zero on the trail", () => {
    expect(readProofOrder(orderBody(), CREATED)?.lake_line_cents).toBe(1_200);
    expect(readProofOrder(orderBody({ lake_line_cents: 25_000 }), CREATED)?.lake_line_cents).toBe(25_000);
    expect(readProofOrder(orderBody({ lake_line_cents: 0 }), CREATED)?.lake_line_cents).toBe(0);
    expect(readProofOrder(orderBody({ anchor: "trail", lake_line_cents: 0 }), CREATED)).toMatchObject({
      anchor: "trail",
      lake_line_cents: 0,
    });
  });

  it("reads a seal, a publication, an end and a withdrawal by the record they name", () => {
    const ref = { seq: 41, body_sha256: H("3") };
    expect(readProofSeal({ ref, statement_sha256: H("8") })).toEqual({ ref, statement_sha256: H("8") });
    expect(readProofPublish({ ref, statement_sha256: H("8"), level: "shared" })).toEqual({
      ref,
      statement_sha256: H("8"),
      level: "shared",
    });
    expect(readProofEnd({ ref })).toEqual(ref);
    expect(readProofWithdraw({ ref, reason: "superseded" })).toEqual({ ref, reason: "superseded" });
    expect(readProofSeal({ ref: { seq: -1, body_sha256: H("3") }, statement_sha256: H("8") })).toBeNull();
    expect(readProofSeal({ ref: { ...ref, extra: 1 }, statement_sha256: H("8") })).toBeNull();
    expect(readProofPublish({ ref, statement_sha256: H("8"), level: "everyone" })).toBeNull();
    expect(readProofEnd({ ref, reason: "x" })).toBeNull();
    expect(readProofWithdraw({ ref, reason: "because" })).toBeNull();
  });
});

describe("the Proof kinds' classes and rows", () => {
  it("orders as class defend waiting the standing-order row; seals loud; publishes access; ends and withdraws restraint", () => {
    expect(KIND_CLASSES["proof.order"]).toEqual(["defend"]);
    expect(lockRowFor("proof.order", "defend")).toBe("defend.order");
    expect(KIND_CLASSES["proof.seal"]).toEqual(["loud"]);
    expect(lockRowFor("proof.seal", "loud")).toBe("none");
    expect(KIND_CLASSES["proof.publish"]).toEqual(["access"]);
    expect(lockRowFor("proof.publish", "access")).toBe("access");
    expect(KIND_CLASSES["proof.end"]).toEqual(["restraint"]);
    expect(KIND_CLASSES["proof.withdraw"]).toEqual(["restraint"]);
  });

  it("renders a warrant that names the run, its scope, ceiling and window", () => {
    const text = bodyText("proof.order", orderBody({}, Date.parse("2026-10-03T08:00:00Z")) as Record<string, Json>);
    const r = describeWarrant(text, facts("defend", { lock_row: "defend.order" }));
    if (!r.ok) throw new Error(`refused: ${r.reason}`);
    expect(r.warrant.sentence).toContain("Allow test run r7k2m9qa in 2 accounts from 4 October 2026");
    expect(r.warrant.sentence).toContain("nothing becomes public unless you sign that separately");
    expect(r.warrant.rows.map((x) => x.label)).toEqual(
      expect.arrayContaining([
        "Run",
        "Script (hash)",
        "Accounts",
        "Regions",
        "Cost ceiling (US cents)",
        "Starts",
        "Ends",
      ]),
    );
  });
});

describe("the Proof kinds in the kernel", () => {
  const run = (L: Ledger): FoldState => {
    const s = fold(L.input(), L.now());
    for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
    return s;
  };
  const refusal = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
  const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
  // One keeper, with the licence `features` names (none for null), valid for `days` from a day ago.
  const ledger = (features: string[] | null, days = 365, notices = false): { L: Ledger; a: Key } => {
    const L = new Ledger();
    const a = newKey(K1);
    const license =
      features === null
        ? null
        : testLicense({
            hub: L.account,
            issued: L.t - DAY,
            expires: L.t + days * DAY,
            features,
            plan: features.includes("defend") ? "defend-early" : "watch",
          });
    L.genesis([a], undefined, {
      license,
      ...(notices
        ? {
            signing: { notice_hold: true },
            witness: {
              account_id: L.account,
              region: "eu-west-1",
              checkpoint_spki: L.witnessSpki(),
              notice_policy_sha256: H("d"),
            },
          }
        : {}),
    });
    return { L, a };
  };
  // The created time the next `put` will carry, so the order's window can be placed after it.
  const nextCreated = (L: Ledger) => Math.floor((L.t + MIN - 10 * S) / S) * S;
  const order = (L: Ledger, a: Key, over: Record<string, Json> = {}, refused = false) =>
    L.put("proof.order", K1, { ...orderBody(over, nextCreated(L)) }, { key: a, refused });
  const ref = (p: Placed): Json => ({ seq: p.seq ?? 0, body_sha256: p.body_sha256 });
  // One keeper waits the solo lock of each row: 1 hour for the order and the publication.
  const SOLO = HOUR + 10 * MIN;

  it("starts a private run on the free Watch licence, and refuses its publication without proof", () => {
    const { L, a } = ledger(["watch"]);
    const o = order(L, a);
    expect(decisionOf(run(L), o)).toMatchObject({ cls: "defend", status: "locked" });
    L.wait(SOLO);
    const s = run(L);
    expect(decisionOf(s, o)?.status).toBe("applied");
    expect(s.proof_records.orders).toHaveLength(1);
    expect(s.proof_records.orders[0]).toMatchObject({ body_sha256: o.body_sha256, ended_at: null, sealed: null });
    expect(s.proof_records.orders[0]?.order.run_id).toBe("r7k2m9qa");
    // The run took place; publishing it needs `proof`, which the Watch licence does not carry.
    L.wait(14 * HOUR);
    const seal = L.put("proof.seal", K1, { ref: ref(o), statement_sha256: H("8") }, { key: a, refused: true });
    expect(refusal(run(L), seal)).toBe("unlicensed");
  });

  it("refuses an order with no licence at all", () => {
    const { L, a } = ledger(null);
    const o = order(L, a, {}, true);
    expect(refusal(run(L), o)).toBe("unlicensed");
  });

  it("allows a fresh seal after a notice-held seal was withdrawn and still prevents duplicates", () => {
    const { L, a } = ledger(["watch", "defend"], 365, true);
    const o = order(L, a);
    const notices = [{ record_hash: o.hash, sent_at: iso(o.lm) }];
    L.wait(SOLO + 14 * HOUR);
    L.signCheckpoint({ account_id: L.account, notices });
    const first = L.put("proof.seal", K1, { ref: ref(o), statement_sha256: H("8") }, { key: a });
    expect(decisionOf(run(L), first)?.notice_held).toBe(true);
    const duplicate = L.put("proof.seal", K1, { ref: ref(o), statement_sha256: H("9") }, { key: a, refused: true });
    expect(refusal(run(L), duplicate)).toBe("proof_sealed");
    L.put("withdraw", K1, Ledger.ref(first), { key: a, mailbox: true });
    const next = L.put("proof.seal", K1, { ref: ref(o), statement_sha256: H("9") }, { key: a });
    L.signCheckpoint({
      account_id: L.account,
      notices: [...notices, { record_hash: next.hash, sent_at: iso(next.lm) }],
    });
    L.wait(SOLO);
    const state = run(L);
    expect(decisionOf(state, first)?.status).toBe("withdrawn");
    expect(decisionOf(state, next)?.status).toBe("applied");
    expect(state.proof_records.orders[0]?.sealed).toBe(H("9"));
  });

  it("refuses to end or withdraw a proof record already cancelled by its author", () => {
    const { L, a } = ledger(["watch", "defend"]);
    const cancelled = order(L, a);
    L.put("withdraw", K1, Ledger.ref(cancelled), { key: a, mailbox: true });
    const end = L.put("proof.end", K1, { ref: ref(cancelled) }, { key: a, link: "anchor", refused: true });
    expect(refusal(run(L), end)).toBe("unknown_target");
    const o = order(L, a, { run_id: "r7k2m9qb" });
    L.wait(SOLO + 14 * HOUR);
    const seal = L.put("proof.seal", K1, { ref: ref(o), statement_sha256: H("8") }, { key: a });
    const pub = L.put("proof.publish", K1, { ref: ref(seal), statement_sha256: H("8"), level: "public" }, { key: a });
    L.put("withdraw", K1, Ledger.ref(pub), { key: a, mailbox: true });
    const w = L.put(
      "proof.withdraw",
      K1,
      { ref: ref(pub), reason: "superseded" },
      { key: a, link: "anchor", refused: true },
    );
    expect(decisionOf(run(L), pub)?.status).toBe("withdrawn");
    expect(refusal(run(L), w)).toBe("unknown_target");
  });

  it("seals and publishes on the existing defend-early licence (watch, defend), and a withdrawal takes it back", async () => {
    const { L, a } = ledger(["watch", "defend"]);
    const o = order(L, a);
    L.wait(SOLO + 14 * HOUR);
    const seal = L.put("proof.seal", K1, { ref: ref(o), statement_sha256: H("8") }, { key: a });
    L.wait(MIN);
    let s = run(L);
    expect(decisionOf(s, seal)).toMatchObject({ cls: "loud", status: "applied" });
    expect(s.proof_records.orders[0]?.sealed).toBe(H("8"));
    // A second seal of the same run is refused; one run, one statement.
    const again = L.put("proof.seal", K1, { ref: ref(o), statement_sha256: H("9") }, { key: a, refused: true });
    expect(refusal(run(L), again)).toBe("proof_sealed");
    // A publication must name the statement the seal bound.
    const wrong = L.put(
      "proof.publish",
      K1,
      { ref: ref(seal), statement_sha256: H("9"), level: "public" },
      { key: a, refused: true },
    );
    expect(refusal(run(L), wrong)).toBe("proof_not_sealed");
    const pub = L.put("proof.publish", K1, { ref: ref(seal), statement_sha256: H("8"), level: "public" }, { key: a });
    expect(decisionOf(run(L), pub)).toMatchObject({ cls: "access", status: "locked" });
    L.wait(SOLO);
    s = run(L);
    expect(decisionOf(s, pub)?.status).toBe("applied");
    expect(s.proof_records.publishes).toEqual([
      expect.objectContaining({
        body_sha256: pub.body_sha256,
        order: o.body_sha256,
        statement_sha256: H("8"),
        level: "public",
        withdrawn_at: null,
        withdraw_reason: null,
      }),
    ]);
    const w = L.put("proof.withdraw", K1, { ref: ref(pub), reason: "superseded" }, { key: a, link: "anchor" });
    L.wait(MIN);
    s = run(L);
    expect(decisionOf(s, w)).toMatchObject({ cls: "restraint", status: "applied" });
    expect(s.proof_records.publishes[0]?.withdrawn_at).toBe(decisionOf(s, w)?.effective_at);
    expect(s.proof_records.publishes[0]?.withdraw_reason).toBe("superseded");
    const clock = new Clock(L.t);
    const { deps } = notaryDeps(L, clock);
    const handler = createNotary(deps);
    const request = { op: "read_publication", ref: { seq: pub.seq ?? 0, body_sha256: pub.body_sha256 } };
    await expect(handler(request)).resolves.toMatchObject({
      outcome: "publication_state",
      publication: { withdrawal: { signer_active: true } },
    });
    const invite = L.put(
      "keeper.invite",
      K1,
      {
        person: { keeper_id: K2, email_hmac: H("b"), display: "CD" },
        expires: iso(L.t + 6 * DAY),
      },
      { key: a },
    );
    expect(decisionOf(run(L), invite)).toBeDefined();
    clock.t = L.t;
    const release = fixtureObjects();
    const reads: string[] = [];
    const observe = createNotary({
      ...deps,
      config: { ...deps.config, trust: { models: [], release: release.running } },
      store: {
        read: () => {
          reads.push("ledger");
          return deps.store.read();
        },
        put: (key, bytes, inTime) => deps.store.put(key, bytes, inTime),
      },
      releaseObjects: {
        get: (key) => {
          reads.push(`get:${key}`);
          return release.store.get(key);
        },
        list: (prefix) => {
          reads.push(`list:${prefix}`);
          return release.store.list(prefix);
        },
      },
    });
    const fixed = Buffer.from(JSON.stringify({ status: 404, outcome: "no_such_publication" }));
    const absent = await observe({
      ...request,
      ref: { seq: invite.seq === null ? 0 : invite.seq + 1, body_sha256: H("d") },
    });
    expect(absent.status).toBe(404);
    expect(Buffer.from(JSON.stringify(absent))).toEqual(fixed);
    const absentReads = reads.splice(0);
    expect(absentReads.filter((read) => read === "ledger")).toEqual(["ledger"]);
    expect(absentReads).toContain(`get:sha256/${release.running.release_sha256}`);
    for (const reference of [
      ref(seal),
      ref(invite),
      ref(o),
      { ...request.ref, seq: request.ref.seq + 1 },
      { ...request.ref, body_sha256: H("d") },
    ]) {
      const result = await observe({ ...request, ref: reference });
      expect(result.status).toBe(absent.status);
      expect(Buffer.from(JSON.stringify(result))).toEqual(fixed);
      expect(reads.splice(0)).toEqual(absentReads);
    }
    const bad = { status: 400, outcome: "refused", reason: "bad_request" };
    await expect(observe({ ...request, ref: { ...request.ref, kind: "proof.seal" } })).resolves.toEqual(bad);
    await expect(observe({ ...request, ref: { ...request.ref, source: "mailbox" } })).resolves.toEqual(bad);
    expect(reads).toEqual([]);
    await expect(
      readPublicationState(request.ref, async (accepted) => {
        const read = await readAndFold(deps, accepted);
        return "unread" in read
          ? read
          : {
              ...read,
              state: {
                ...read.state,
                decisions: read.state.decisions.map((decision) =>
                  decision.body_sha256 === pub.body_sha256 ? { ...decision, source: "mailbox" as const } : decision,
                ),
              },
            };
      }),
    ).resolves.toBe("no_such_publication");
  });

  it.each([false, true])("observes mailbox veto and countermand order (%s)", async (laterVeto) => {
    const L = new Ledger();
    const a = newKey(K1);
    const b = newKey(K2);
    const license = testLicense({
      hub: L.account,
      issued: L.t - DAY,
      expires: L.t + 365 * DAY,
      features: ["watch", "defend"],
      plan: "defend-early",
    });
    L.genesis([a], undefined, {
      license,
      witness: {
        account_id: L.account,
        region: "eu-west-1",
        checkpoint_spki: L.witnessSpki(),
        notice_policy_sha256: H("d"),
      },
    });
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const person = { keeper_id: K2, email_hmac: "b".repeat(64), display: "CD" };
    const inv = L.put("keeper.invite", K1, { person, expires }, { key: a });
    const notices = [{ record_hash: inv.hash, sent_at: iso(inv.lm) }];
    L.signCheckpoint({ account_id: L.account, notices });
    L.wait(DAY + 10 * MIN);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
    const confirm = L.put(
      "keeper.confirm",
      K1,
      { ...Ledger.ref(acc), spki_sha256: [hex(Buffer.from(b.spki, "base64url"))] },
      { key: a },
    );
    notices.push({ record_hash: confirm.hash, sent_at: iso(confirm.lm) });
    L.signCheckpoint({ account_id: L.account, notices });
    L.wait(3 * DAY + 10 * MIN);
    // Two approvers: an order needs both, then takes effect at once; a pending order can still be vetoed.
    const stopped = order(L, a);
    L.put("veto", K2, { ...Ledger.ref(stopped), reason: "Not this window." }, { key: b, link: "anchor" });
    let s = run(L);
    expect(decisionOf(s, stopped)?.status).toBe("vetoed");
    const o = order(L, a, { run_id: "r7k2m9qb" });
    expect(decisionOf(run(L), o)).toMatchObject({ cls: "defend", status: "pending" });
    L.put("approve", K2, Ledger.ref(o), { key: b });
    expect(decisionOf(run(L), o)).toMatchObject({ cls: "defend", status: "applied", lock_s: 0 });
    L.wait(HOUR + 10 * MIN + 14 * HOUR);
    s = run(L);
    expect(s.proof_records.orders.map((x) => x.order.run_id)).toEqual(["r7k2m9qb"]);
    // A signed statement is loud: it waits for nothing and nobody cancels it.
    const seal = L.put("proof.seal", K1, { ref: ref(o), statement_sha256: H("8") }, { key: a });
    L.wait(MIN);
    s = run(L);
    expect(decisionOf(s, seal)).toMatchObject({ cls: "loud", status: "applied", lock_s: 0 });
    const late = L.put(
      "veto",
      K2,
      { ...Ledger.ref(seal), reason: "Too late." },
      { key: b, link: "anchor", refused: true },
    );
    expect(refusal(run(L), late)).toBeDefined();
    // With two approvers the publication takes effect at once, so the second approver's veto lands before the
    // second approval, while the record is still pending: there is no waiting window left to cancel in.
    const pub = L.put("proof.publish", K1, { ref: ref(seal), statement_sha256: H("8"), level: "public" }, { key: a });
    const veto = L.put(
      "veto",
      K2,
      { ...Ledger.ref(pub), reason: "Not yet." },
      { key: b, link: "anchor", mailbox: true },
    );
    s = run(L);
    expect(decisionOf(s, pub)).toMatchObject({ cls: "access", status: "vetoed", lock_s: 0 });
    const before = L.hub.length;
    const original = L.mailbox.at(-1);
    if (!original) throw new Error("expected mailbox record");
    L.mailbox.push({ ...original, key: "drop/ffffffffffffffff.json", version_id: "duplicate" });
    L.wait(2 * HOUR);
    const clock = new Clock(L.t);
    const { deps, lines, metrics } = notaryDeps(L, clock);
    const request = { op: "read_publication", ref: ref(pub) };
    const observed = await createNotary(deps)(request);
    expect(observed).toMatchObject({
      outcome: "publication_state",
      publication: {
        decision: "vetoed",
        mailbox: { count: 2 },
        head_start: { seq: L.head?.seq },
        head_end: { seq: L.head?.seq },
      },
    });
    if (observed.outcome !== "publication_state") throw new Error("no publication observation");
    const record = JSON.parse(observed.publication.signed ?? "");
    expect(record.body_c14n).toBe(veto.body_c14n);
    expect(Object.keys(observed.publication).sort()).toEqual([
      "decision",
      "head_end",
      "head_start",
      "mailbox",
      "signed",
      "signer_active",
    ]);
    expect(L.hub).toHaveLength(before);
    expect(lines).toEqual([]);
    expect(metrics).toEqual([]);

    let reads = 0;
    const changing = createNotary({
      ...deps,
      store: {
        put: (key, bytes, inTime) => deps.store.put(key, bytes, inTime),
        read: async () => {
          const read = await deps.store.read();
          return ++reads === 1 ? read : { ...read, hub: read.hub?.slice(0, -1) ?? null };
        },
      },
    });
    const moved = await changing(request);
    expect(moved).toMatchObject({ outcome: "publication_state", publication: { head_start: { seq: L.head?.seq } } });
    if (moved.outcome !== "publication_state") throw new Error("no publication observation");
    expect(moved.publication.head_start).not.toEqual(moved.publication.head_end);
    expect(reads).toBe(2);
    const incomplete = createNotary({
      ...deps,
      store: {
        put: (key, bytes, inTime) => deps.store.put(key, bytes, inTime),
        read: async () => ({ ...(await deps.store.read()), mailbox: null }),
      },
    });
    expect(await incomplete(request)).toEqual({ status: 503, outcome: "refused", reason: "unavailable" });
    expect(await createNotary(deps)({ ...request, ref: { seq: pub.seq, body_sha256: "invalid" } })).toMatchObject({
      status: 400,
      outcome: "refused",
    });
    s = run(L);
    expect(decisionOf(s, pub)?.status).toBe("vetoed");
    expect(s.proof_records.publishes).toEqual([]);

    L.put("countermand", K1, Ledger.ref(veto), { key: a, link: "anchor" });
    L.wait(10 * MIN);
    if (laterVeto) {
      const fresh = L.put("veto", K2, { ...Ledger.ref(pub), reason: "Changed again." }, { key: b, mailbox: true });
      L.wait(MIN);
      clock.t = L.t;
      const after = await createNotary(deps)(request);
      expect(after).toMatchObject({ outcome: "publication_state", publication: { decision: "vetoed" } });
      if (after.outcome !== "publication_state") throw new Error("no publication observation");
      expect(JSON.parse(after.publication.signed ?? "").body_c14n).toBe(fresh.body_c14n);
    } else {
      // The countermand lifts the veto but relocks the record for an hour; the second approval lands during the
      // relock and takes effect when it ends.
      L.put("approve", K2, Ledger.ref(pub), { key: b });
      expect(decisionOf(run(L), pub)).toMatchObject({ status: "locked", lock_s: 0 });
      L.wait(HOUR + 10 * MIN);
      clock.t = L.t;
      expect(decisionOf(run(L), pub)).toMatchObject({ status: "applied", lock_s: 0 });
      const after = await createNotary(deps)(request);
      expect(after).toMatchObject({
        outcome: "publication_state",
        publication: { decision: "applied", mailbox: { count: 2 } },
      });
      if (after.outcome !== "publication_state") throw new Error("no publication observation");
      expect(after.publication.signed).toBeUndefined();
    }
    const handler = createNotary(deps);
    const dry = await handler(request);
    const drained = await handler({ op: "drain" });
    expect(drained).toMatchObject({ outcome: "drained", landed: laterVeto ? 2 : 1, refused: 0 });
    const afterDrain = await handler(request);
    if (dry.outcome !== "publication_state" || afterDrain.outcome !== "publication_state")
      throw new Error("no publication observation");
    expect(afterDrain.publication.decision).toBe(dry.publication.decision);
    expect(afterDrain.publication.signer_active).toBe(dry.publication.signer_active);
    expect(afterDrain.publication.mailbox).toEqual(dry.publication.mailbox);
    if (!laterVeto) {
      const readCaches = async (event: unknown, outcome: string) => {
        const release = fixtureObjects();
        const releaseCache = new Map<string, Uint8Array>();
        const config = {
          ...deps.config,
          mailbox: "fixture-mailbox",
          checkpoint: { bucket: "fixture-checkpoint", prefix: "witness/" },
          trust: { models: [], release: release.running },
        };
        const checkpoint = Buffer.from(JSON.stringify(L.checkpoint));
        const hub = L.hub.map((row) => ({
          ...row,
          kind: "version",
          versionId: row.version_id,
          lastModified: new Date(row.lm),
          storageClass: row.storage_class,
        }));
        const mailbox = L.mailbox.map((row) => ({
          ...row,
          lastModified: new Date(row.lm),
          storageClass: row.storage_class,
        }));
        const getObject = vi.fn((bucket: string, key: string) => {
          const row = (bucket === config.bucket ? hub : mailbox).find((item) => item.key === key);
          if (!row?.bytes) return Promise.reject(new Error("fixture has no body"));
          return Promise.resolve({ body: Buffer.from(row.bytes), versionId: row.version_id });
        });
        const s3 = {
          listAllVersions: () => Promise.resolve(hub),
          listObjects: (bucket: string) =>
            Promise.resolve({
              entries:
                bucket === config.checkpoint.bucket
                  ? [{ key: "witness/checkpoint", size: checkpoint.length }]
                  : mailbox,
              truncated: false,
              nextContinuationToken: null,
            }),
          getObject: (bucket: string, key: string) =>
            bucket === config.checkpoint.bucket ? Promise.resolve({ body: checkpoint }) : getObject(bucket, key),
          putObjectIfAbsent: vi.fn(),
        } as unknown as S3Client;
        const store = awsStore(
          s3,
          {
            listRoleTags: () =>
              Promise.resolve({
                items: [{ key: GENESIS_COMMITMENT_TAG, value: L.genesisCommitment ?? "" }],
                next: null,
              }),
          },
          config,
        );
        const read = createNotary({ ...deps, config, store, releaseObjects: release.store, releaseCache });
        expect(await read(event)).toMatchObject({ outcome });
        const fetched = getObject.mock.calls.slice();
        expect(fetched).toHaveLength(hub.length + mailbox.length);
        expect(releaseCache.size).toBeGreaterThan(0);
        expect(s3.putObjectIfAbsent).not.toHaveBeenCalled();
        const cached = await store.read();
        expect(getObject.mock.calls).toEqual(fetched);
        return { fetched, cached, releaseCache };
      };
      const dryCaches = await readCaches(request, "publication_state");
      const drainCaches = await readCaches({ op: "drain" }, "drained");
      expect(dryCaches).toEqual(drainCaches);
    }
  });

  it("refuses a second order for a run id already used", () => {
    const { L, a } = ledger(["watch"]);
    order(L, a);
    const twice = order(L, a, {}, true);
    expect(refusal(run(L), twice)).toBe("proof_run_repeat");
    const other = order(L, a, { run_id: "r7k2m9qb" });
    expect(refusal(run(L), other)).toBeUndefined();
  });

  it("ends a waiting order before it ever applies, and an applied one with no licence left", () => {
    const { L, a } = ledger(["watch"], 2);
    const waitingOrder = order(L, a);
    const end = L.put("proof.end", K1, { ref: ref(waitingOrder) }, { key: a, link: "anchor" });
    L.wait(SOLO);
    let s = run(L);
    expect(decisionOf(s, end)?.status).toBe("applied");
    expect(decisionOf(s, waitingOrder)?.status).toBe("ended");
    expect(s.proof_records.orders).toEqual([]);
    // An applied order, ended after the licence lapsed: stopping is always allowed.
    const applied = order(L, a, { run_id: "r7k2m9qb" });
    L.wait(SOLO);
    expect(decisionOf(run(L), applied)?.status).toBe("applied");
    L.wait(2 * DAY);
    expect(run(L).license.state).toBe("expired");
    const stop = L.put("proof.end", K1, { ref: ref(applied) }, { key: a, link: "anchor" });
    L.wait(MIN);
    s = run(L);
    expect(refusal(s, stop)).toBeUndefined();
    expect(s.proof_records.orders[0]?.ended_at).toBe(decisionOf(s, stop)?.effective_at);
  });

  it("selects the same oldest applied withdrawal in fold and Notary observation when two withdrawals exist", async () => {
    const { L, a } = ledger(["watch", "defend"]);
    const o = order(L, a);
    L.wait(SOLO + 14 * HOUR);
    const seal = L.put("proof.seal", K1, { ref: ref(o), statement_sha256: H("8") }, { key: a });
    L.wait(MIN);
    const pub = L.put("proof.publish", K1, { ref: ref(seal), statement_sha256: H("8"), level: "public" }, { key: a });
    L.wait(SOLO);
    const first = L.put("proof.withdraw", K1, { ref: ref(pub), reason: "superseded" }, { key: a, link: "anchor" });
    // Put a second withdrawal at the exact same LastModified timestamp to test fold-index tie-breaking too.
    const second = L.put(
      "proof.withdraw",
      K1,
      { ref: ref(pub), reason: "keeper_choice" },
      { key: a, link: "anchor", lm: first.lm },
    );
    L.wait(MIN);
    const s = run(L);
    expect(decisionOf(s, first)?.status).toBe("applied");
    expect(decisionOf(s, second)?.status).toBe("applied");
    expect(s.proof_records.publishes[0]?.withdraw_reason).toBe("superseded");
    expect(s.proof_records.publishes[0]?.withdrawn_at).toBe(decisionOf(s, first)?.effective_at);

    const clock = new Clock(L.t);
    const { deps } = notaryDeps(L, clock);
    const observed = await readPublicationState({ seq: pub.seq ?? 0, body_sha256: pub.body_sha256 }, (accepted) =>
      readAndFold(deps, accepted),
    );
    if (!observed || typeof observed === "string" || !observed.withdrawal?.signed) {
      throw new Error("expected observed withdrawal");
    }
    const signedWithdraw = JSON.parse(observed.withdrawal.signed) as { body_c14n: string };
    expect(signedWithdraw.body_c14n).toBe(first.body_c14n);
    const selected = selectProofWithdrawal(
      s.decisions
        .map((d, idx) => ({ d, idx }))
        .filter(({ d }) => d.kind === "proof.withdraw")
        .reverse()
        .map(({ d, idx }) => ({ effective_at: d.effective_at, lm: d.lm, seq: d.seq, idx, body: d.body_sha256 })),
    );
    expect(selected?.body).toBe(first.body_sha256);
  });
});

describe("proofOrderLiveAt", () => {
  const view = (over: Partial<ProofOrderView> = {}, window = { from: 1_000, until: 5_000 }): ProofOrderView => ({
    seq: 1,
    body_sha256: H("a"),
    author: K1,
    effective_at: 500,
    order: {
      ...(readProofOrder(orderBody(), CREATED) as NonNullable<ReturnType<typeof readProofOrder>>),
      not_before_ms: window.from,
      expires_ms: window.until,
    },
    ended_at: null,
    sealed: null,
    ...over,
  });

  it("is the order whose window holds the instant, until a proof.end takes effect", () => {
    const o = view();
    expect(proofOrderLiveAt({ orders: [o], publishes: [] }, 999)).toBeNull();
    expect(proofOrderLiveAt({ orders: [o], publishes: [] }, 1_000)).toBe(o);
    expect(proofOrderLiveAt({ orders: [o], publishes: [] }, 4_999)).toBe(o);
    expect(proofOrderLiveAt({ orders: [o], publishes: [] }, 5_000)).toBeNull();
    const ended = view({ ended_at: 2_000 });
    expect(proofOrderLiveAt({ orders: [ended], publishes: [] }, 1_999)).toBe(ended);
    expect(proofOrderLiveAt({ orders: [ended], publishes: [] }, 2_000)).toBeNull();
    // Never before the order itself took effect.
    expect(proofOrderLiveAt({ orders: [view({ effective_at: 3_000 })], publishes: [] }, 2_000)).toBeNull();
  });
});
