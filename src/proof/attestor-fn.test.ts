import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { ProofPublishView, ProofRecords } from "../authority/kernel/kinds/proof.js";
import { trimLicenseText } from "../authority/kernel/license.js";
import { AwsError, type HttpRequest } from "../awslite/http.js";
import type { S3Client } from "../awslite/s3.js";
import type { CloudTrailClient } from "../awslite/svc/cloudtrail.js";
import type { KmsClient } from "../awslite/svc/kms.js";
import { ACCT, KEY_ARN, QUERY, QUERY_ID, record, SIGN_EVENT, START_QUERY } from "./__fixtures__/evidence-pack.js";
import { rowsFor } from "./__fixtures__/referee-rows.js";
import { keys, signedLake, signedTrail } from "./__fixtures__/signed-trail.js";
import { fixtureEnvelope, TEST_KEY } from "./__fixtures__/vectors.js";
import type { EstateKeyPort, LakePort } from "./attestor.js";
import {
  ATTESTOR_OWED,
  AttestorError,
  type AttestorPorts,
  attest,
  attestorKeys,
  awsliteLake,
  awsliteRecords,
  type CheckpointBody,
  checkpointId,
  checkpointMessage,
  handler,
  httpsProofLog,
  kmsEstateKey,
  lakeDelivery,
  publishMessage,
  type RecordsStore,
  type SealRequest,
  startMessage,
  withdrawMessage,
} from "./attestor-fn.js";
import { loadPack } from "./catalog.js";
import { verifyEvidence } from "./evidence.js";
import { canonicalQuery } from "./lake.js";
import { PROOF_MODULE_OWED } from "./module.js";
import { canonicalJson, type Envelope, startCommitment, statementSha256 } from "./statement.js";
import { verifyWdproof } from "./verify.js";

// The attestor function (R7) over fake ports: an in-memory records bucket, the test estate key, a Lake that answers
// from the fixture run's signed rows, a Proof log that records what it is sent, and a folded ledger the test writes.
// Nothing here talks to AWS or the network.

const { pack } = loadPack();
const sha = (s: string | Uint8Array): string => createHash("sha256").update(s).digest("hex");
const REC = record();
const RUN = REC.run;
const BUCKET = `wardensec-proof-${ACCT}-us-east-1`;
const ORDER_SHA = sha("proof.order body");
const START_AT = Date.parse(REC.window.from);
const ISSUED_AT = Date.parse("2026-10-30T14:30:00Z");
const LICENCE = "  eyJsaWNlbmNlIjoidGVzdCJ9.c2ln\n";
const VECTORS = new URL("./__fixtures__/attestor-vectors.v1.json", import.meta.url);

function keyPort(): EstateKeyPort & { signed: Uint8Array[] } {
  const port = {
    signed: [] as Uint8Array[],
    publicKey: async () => createPublicKey(TEST_KEY.privateKey).export({ format: "der", type: "spki" }),
    sign: (m: Uint8Array) => {
      port.signed.push(Uint8Array.from(m));
      return Promise.resolve(new Uint8Array(sign(null, m, TEST_KEY.privateKey)));
    },
  };
  return port;
}

class MemoryRecords implements RecordsStore {
  readonly objects = new Map<string, Uint8Array>();
  get(key: string): Promise<Uint8Array | null> {
    return Promise.resolve(this.objects.get(key) ?? null);
  }
  putIfAbsent(key: string, body: Uint8Array): Promise<"written" | "exists"> {
    if (!key.startsWith("records/")) throw new Error(`the attestor wrote outside records/: ${key}`);
    if (this.objects.has(key)) return Promise.resolve("exists");
    this.objects.set(key, Uint8Array.from(body));
    return Promise.resolve("written");
  }
  text(key: string): string {
    const b = this.objects.get(key);
    if (b === undefined) throw new Error(`no object ${key}`);
    return Buffer.from(b).toString("utf8");
  }
}

function lakePort(queryString?: string): LakePort {
  const { rows } = rowsFor(
    Object.keys(REC.attacks)
      .sort()
      .flatMap((id) => REC.attacks[id] ?? []),
  );
  const delivered = signedLake(rows);
  return {
    startQuery: async () => QUERY_ID,
    describeQuery: async () => ({
      status: "FINISHED",
      queryString: queryString ?? canonicalQuery(QUERY),
      deliveryStatus: "SUCCESS",
    }),
    delivered: async () => delivered,
    wait: () => Promise.resolve(),
  };
}

function orderOnly(over: Partial<ProofRecords["orders"][number]> = {}): ProofRecords {
  return {
    orders: [
      {
        seq: 41,
        body_sha256: ORDER_SHA,
        author: "keeper-1",
        effective_at: Date.parse("2026-10-30T10:55:00Z"),
        order: {
          run_id: RUN,
          pack_sha256: "1".repeat(64),
          boundary_sha256: "2".repeat(64),
          change_set_sha256: "3".repeat(64),
          scope: { accounts: [ACCT], regions: ["us-east-1"], clusters: [] },
          ceiling_usd_cents: 4000,
          lake_line_cents: 200,
          scan_interval_s: 60,
          anchor: "lake",
          not_before: "2026-10-30T11:00:00Z",
          not_before_ms: Date.parse("2026-10-30T11:00:00Z"),
          expires: "2026-10-30T18:00:00Z",
          expires_ms: Date.parse("2026-10-30T18:00:00Z"),
        },
        ended_at: null,
        sealed: null,
        ...over,
      },
    ],
    publishes: [],
  };
}

function publishView(statement: string, over: Partial<ProofPublishView> = {}): ProofPublishView {
  return {
    seq: 44,
    body_sha256: sha("proof.publish body"),
    effective_at: Date.parse("2026-10-30T15:00:00Z"),
    order: ORDER_SHA,
    statement_sha256: statement,
    level: "public",
    withdrawn_at: null,
    withdraw_reason: null,
    ...over,
  };
}

interface Harness {
  ports: AttestorPorts;
  records: MemoryRecords;
  key: ReturnType<typeof keyPort>;
  posted: { path: string; body: string }[];
  ledger: { value: ProofRecords };
  clock: { now: number };
}

function harness(over: Partial<AttestorPorts> = {}, logStatus = 201): Harness {
  const records = new MemoryRecords();
  const key = keyPort();
  const posted: { path: string; body: string }[] = [];
  const ledger = { value: orderOnly() };
  const clock = { now: START_AT };
  let n = 0;
  let held: Uint8Array | null = null;
  const ports: AttestorPorts = {
    estateKey: key,
    estateKeyArn: KEY_ARN,
    hubAccount: ACCT,
    recordsBucket: BUCKET,
    records,
    saltStore: {
      read: async () => held,
      writeIfAbsent: (b) => {
        if (held !== null) return Promise.resolve("exists");
        held = b;
        return Promise.resolve("written");
      },
    },
    lake: lakePort(),
    trail: {
      collect: () => {
        const { rows } = rowsFor(
          Object.keys(REC.attacks)
            .sort()
            .flatMap((id) => REC.attacks[id] ?? []),
        );
        return Promise.resolve(
          signedTrail([...rows, SIGN_EVENT, START_QUERY], [ACCT], ["us-east-1"], REC.window.from, REC.window.to),
        );
      },
    },
    log: {
      post: (path, body) => {
        posted.push({ path, body });
        return Promise.resolve({
          status: logStatus,
          body: JSON.stringify({ log_index: 7, leaf_hash: "ab".repeat(32) }),
        });
      },
    },
    ledger: async () => ledger.value,
    now: () => clock.now,
    random: (k) => Buffer.from(sha(`attestor test random ${n++}`), "hex").subarray(0, k),
    awsKeys: keys,
    ...over,
  };
  return { ports, records, key, posted, ledger, clock };
}

function sealRequest(over: Partial<SealRequest> = {}): SealRequest {
  return {
    pack,
    record: REC,
    id: "wdp-reference-0001",
    assurance: "sample",
    subject: {
      domain: null,
      plan: "defend-early",
      hub_account: ACCT,
      org_id: "o-exampleorg1",
      licence_id: "00000000-0000-4000-8000-000000000001",
    },
    scope: { accounts: [ACCT], regions: ["us-east-1"], accounts_in_org: 1, clusters_in_scope: 0, clusters_watched: 0 },
    release: { version: "0.1.0", release_sig: sha("release.sig") },
    estate: { defend: true, keepers: 2, warm_days: 0, sources: { cloudtrail: true }, cloudtrail_validation: true },
    lake: [{ account: ACCT, eventDataStoreId: QUERY.eventDataStoreId }],
    ...over,
  };
}

const b64u = (s: string): Buffer => Buffer.from(s, "base64url");
const verifiesUnderTestKey = (message: string, sig: string): boolean =>
  verify(null, Buffer.from(message), createPublicKey(TEST_KEY.privateKey), b64u(sig));

async function startedAndSealed(h: Harness) {
  await attest({ op: "start", run: RUN }, h.ports);
  h.clock.now = ISSUED_AT;
  return await attest({ op: "seal", run: RUN, input: sealRequest() }, h.ports);
}

describe("start: the salted commitment, logged before the first attack call", () => {
  it("commits to the estate key, the run and its start, signs WDP1.start.<commitment> and stores the receipt", async () => {
    const h = harness();
    const out = await attest({ op: "start", run: RUN }, h.ports);
    expect(out.op).toBe("start");
    if (out.op !== "start") return;
    const stored = JSON.parse(h.records.text(attestorKeys.start(RUN)));
    const value = { estate_key_sha256: sha(TEST_KEY.raw), run_id: RUN, start: REC.window.from };
    expect(stored.value).toEqual(value);
    expect(out.commitment).toBe(startCommitment(Buffer.from(stored.salt, "hex"), value));
    expect(verifiesUnderTestKey(`WDP1.start.${out.commitment}`, out.estate_sig)).toBe(true);
    expect(h.posted).toEqual([
      {
        path: "/starts",
        body: JSON.stringify({
          commitment: out.commitment,
          estate_key: TEST_KEY.publicKey,
          estate_sig: out.estate_sig,
        }),
      },
    ]);
    expect(JSON.parse(h.records.text(attestorKeys.startReceipt(RUN)))).toMatchObject({ status: 201, log_index: 7 });
  });

  it("is idempotent: a second start re-sends the same commitment and makes no new salt", async () => {
    const h = harness();
    const a = await attest({ op: "start", run: RUN }, h.ports);
    h.clock.now += 60_000;
    const b = await attest({ op: "start", run: RUN }, h.ports);
    expect(b).toEqual(a);
    expect(h.posted).toHaveLength(2);
    expect(h.posted[0]).toEqual(h.posted[1]);
  });

  it("refuses a run with no applied order, an ended order, or a time outside the order's window", async () => {
    for (const ledger of [
      { orders: [], publishes: [] },
      orderOnly({ ended_at: START_AT - 1 }),
      orderOnly({ order: { ...(orderOnly().orders[0] as ProofRecords["orders"][number]).order, run_id: "otherrun1" } }),
    ] satisfies ProofRecords[]) {
      const h = harness();
      h.ledger.value = ledger;
      await expect(attest({ op: "start", run: RUN }, h.ports)).rejects.toBeInstanceOf(AttestorError);
      expect(h.key.signed).toHaveLength(0);
      expect(h.posted).toHaveLength(0);
    }
    const late = harness();
    late.clock.now = Date.parse("2026-10-30T18:00:00Z");
    await expect(attest({ op: "start", run: RUN }, late.ports)).rejects.toThrow(/window/);
  });

  it("fails when the Proof log refuses the start, keeping the stored commitment for a retry", async () => {
    const h = harness({}, 409);
    await expect(attest({ op: "start", run: RUN }, h.ports)).rejects.toThrow(/Proof log answered 409/);
    expect(h.records.objects.has(attestorKeys.start(RUN))).toBe(true);
    expect(h.records.objects.has(attestorKeys.startReceipt(RUN))).toBe(false);
  });

  it("refuses an event it does not read exactly", async () => {
    const h = harness();
    for (const e of [
      null,
      { op: "start" },
      { op: "start", run: "BAD RUN" },
      { op: "start", run: RUN, extra: 1 },
      { op: "sign", run: RUN },
      { op: "authorise-publish", run: RUN, level: "sealed", licence: LICENCE },
    ]) {
      await expect(attest(e, h.ports)).rejects.toBeInstanceOf(AttestorError);
    }
    expect(h.key.signed).toHaveLength(0);
  });
});

describe("checkpoint: hash-chained and signed over the run's hashes", () => {
  const facts = (seq: number) => ({
    op: "checkpoint" as const,
    run: RUN,
    seq,
    call_log: { sha256: sha(`calls ${seq}`), lines: seq * 10 },
    findings_sha256: sha(`findings ${seq}`),
    plan_sha256: sha(`plan ${seq}`),
    ledger_sha256: sha(`ledger ${seq}`),
  });

  it("chains the first to the start commitment and each next to the one before, every one signed", async () => {
    const h = harness();
    const s = await attest({ op: "start", run: RUN }, h.ports);
    h.clock.now += 300_000;
    const c1 = await attest(facts(1), h.ports);
    h.clock.now += 300_000;
    const c2 = await attest(facts(2), h.ports);
    if (s.op !== "start" || c1.op !== "checkpoint" || c2.op !== "checkpoint") throw new Error("wrong op");
    const r1 = JSON.parse(h.records.text(attestorKeys.checkpoint(RUN, 1))) as {
      body: CheckpointBody;
      estate_sig: string;
    };
    const r2 = JSON.parse(h.records.text(attestorKeys.checkpoint(RUN, 2))) as {
      body: CheckpointBody;
      estate_sig: string;
    };
    expect(r1.body.prev).toBe(s.commitment);
    expect(r2.body.prev).toBe(checkpointId(r1.body));
    expect(r1.body).toMatchObject({ run: RUN, seq: 1, at: "2026-10-30T12:05:00Z", call_log: facts(1).call_log });
    expect(c2.id).toBe(sha(canonicalJson(r2.body)));
    expect(verifiesUnderTestKey(`WDP1.checkpoint.${c2.id}`, r2.estate_sig)).toBe(true);
    expect(Buffer.from(checkpointMessage(c2.id)).toString()).toBe(`WDP1.checkpoint.${c2.id}`);
  });

  it("refuses a checkpoint before the start, out of sequence, repeated, or after the seal", async () => {
    const h = harness();
    await expect(attest(facts(1), h.ports)).rejects.toThrow(/no start/);
    await attest({ op: "start", run: RUN }, h.ports);
    await expect(attest(facts(2), h.ports)).rejects.toThrow(/checkpoint 1/);
    await attest(facts(1), h.ports);
    await expect(attest(facts(1), h.ports)).rejects.toThrow(/already/);
    h.clock.now = ISSUED_AT;
    await attest({ op: "seal", run: RUN, input: sealRequest() }, h.ports);
    await expect(attest(facts(2), h.ports)).rejects.toThrow(/sealed/);
  });
});

describe("seal: the PW9 producer's statement and evidence pack, written under the run's records", () => {
  it("writes a .wdproof every verifier accepts and an evidence pack deep verify accepts", async () => {
    const h = harness();
    const out = await startedAndSealed(h);
    if (out.op !== "seal") throw new Error("wrong op");
    const sealed = JSON.parse(h.records.text(attestorKeys.sealed(RUN)));
    expect(sealed.statement_sha256).toBe(out.statement_sha256);
    const text = h.records.text(sealed.wdproof);
    const v = verifyWdproof(text, ISSUED_AT);
    expect(v).toMatchObject({ ok: true, statement_sha256: out.statement_sha256, view: "public" });
    const env = JSON.parse(text) as Envelope;
    // The start the attestor logged is the one the statement commits to; the order is the ledger's.
    const start = JSON.parse(h.records.text(attestorKeys.start(RUN)));
    expect(env.statement.cycle.start_commitments).toEqual([start.commitment]);
    expect(env.statement.order).toEqual({
      seal_of: ORDER_SHA,
      not_before: "2026-10-30T11:00:00Z",
      expires: "2026-10-30T18:00:00Z",
      ceiling_usd_cents: 4000,
      scan_interval_s: 60,
    });
    expect(env.statement.validity.issued).toBe("2026-10-30T14:30:00Z");
    const files = new Map<string, Uint8Array>();
    for (const name of Object.keys(sealed.evidence))
      files.set(name, h.records.objects.get(`${sealed.prefix}evidence/${name}`) as Uint8Array);
    const deep = verifyEvidence(files, keys, env.statement);
    expect(deep.checks.filter((c) => !c.ok)).toEqual([]);
    expect(deep.ok).toBe(true);
    const openings = JSON.parse(h.records.text(`${sealed.prefix}openings.json`));
    // The sealed openings hold the attestor's own start: the salt it made and the value it committed to.
    expect(openings.starts).toEqual([{ index: 0, salt: start.salt, value: start.value }]);
    for (const k of h.records.objects.keys()) expect(k.startsWith(`records/${RUN}/`)).toBe(true);
  });

  it("refuses a Lake query string that differs from the canonical query, and writes nothing", async () => {
    const h = harness({ lake: lakePort(`${canonicalQuery(QUERY)} `) });
    await attest({ op: "start", run: RUN }, h.ports);
    const before = new Set(h.records.objects.keys());
    h.clock.now = ISSUED_AT;
    await expect(attest({ op: "seal", run: RUN, input: sealRequest() }, h.ports)).rejects.toThrow(/canonical/);
    expect(new Set(h.records.objects.keys())).toEqual(before);
  });

  it("refuses a seal with no start, a second seal, a scope the order did not sign, or another run's record", async () => {
    const none = harness();
    none.clock.now = ISSUED_AT;
    await expect(attest({ op: "seal", run: RUN, input: sealRequest() }, none.ports)).rejects.toThrow(/no start/);

    const h = harness();
    await startedAndSealed(h);
    await expect(attest({ op: "seal", run: RUN, input: sealRequest() }, h.ports)).rejects.toThrow(/already sealed/);

    const wide = harness();
    await attest({ op: "start", run: RUN }, wide.ports);
    wide.clock.now = ISSUED_AT;
    const scope = { ...sealRequest().scope, regions: ["us-east-1", "eu-west-1"] };
    await expect(attest({ op: "seal", run: RUN, input: sealRequest({ scope }) }, wide.ports)).rejects.toThrow(/scope/);
    const lake = [{ account: "222222222222", eventDataStoreId: QUERY.eventDataStoreId }];
    await expect(attest({ op: "seal", run: RUN, input: sealRequest({ lake }) }, wide.ports)).rejects.toThrow(/scope/);
    await expect(
      attest({ op: "seal", run: RUN, input: sealRequest({ record: { ...REC, run: "otherrun1" } }) }, wide.ports),
    ).rejects.toThrow(/record/);
  });

  it("delivers each Lake query under lake/ in the records bucket", () => {
    expect(lakeDelivery(BUCKET, RUN, ACCT)).toBe(`s3://${BUCKET}/lake/${RUN}/${ACCT}`);
  });
});

describe("keep: a run's Lake rows kept so teardown can delete its stores, sealed or not", () => {
  const STORE = [{ account: ACCT, eventDataStoreId: QUERY.eventDataStoreId }];
  const ENDED = Date.parse(REC.window.to);
  /** The fixture record's window is 12:00 to 14:00: an order that opened at 12:00 and a proof.end at 14:00. */
  const ended = (h: Harness) => {
    const o = h.ledger.value.orders[0] as ProofRecords["orders"][number];
    h.ledger.value = orderOnly({
      order: { ...o.order, not_before: REC.window.from, not_before_ms: Date.parse(REC.window.from) },
      ended_at: ENDED,
    });
  };
  const counted = () => {
    const base = lakePort();
    const calls = { start: 0 };
    const port: LakePort = {
      ...base,
      startQuery: (sql, uri) => {
        calls.start += 1;
        return base.startQuery(sql, uri);
      },
    };
    return { port, calls };
  };

  it("refuses while the order's window may still change: no proof.end and not expired", async () => {
    const h = harness();
    h.clock.now = ISSUED_AT;
    await expect(attest({ op: "keep", run: RUN, lake: STORE }, h.ports)).rejects.toThrow(/window is still open/);
    expect(h.records.objects.size).toBe(0);
  });

  it("runs the seal's own canonical query for the record's window and copies its signed files, once", async () => {
    const { port, calls } = counted();
    const h = harness({ lake: port });
    ended(h);
    h.clock.now = ENDED + 60_000;
    expect(await attest({ op: "keep", run: RUN, lake: STORE }, h.ports)).toEqual({
      op: "keep",
      run: RUN,
      kept: [ACCT],
    });
    const m = JSON.parse(h.records.text(attestorKeys.kept(RUN, ACCT)));
    expect(m.query).toEqual({ ...QUERY });
    expect(m.query_id).toBe(QUERY_ID);
    expect(m.query_string).toBe(canonicalQuery(QUERY));
    expect(m.prefix).toBe(attestorKeys.keptFiles(RUN, ACCT, QUERY_ID));
    expect(m.prefix.startsWith(`records/${RUN}/kept/${ACCT}/`)).toBe(true);
    for (const name of ["result_sign.json", ...Object.keys(m.results)])
      expect(h.records.objects.has(`${m.prefix}${name}`)).toBe(true);
    expect(Object.keys(m.results).length).toBeGreaterThan(0);
    await attest({ op: "keep", run: RUN, lake: STORE }, h.ports);
    expect(calls.start).toBe(1);
  });

  it("is what a later seal anchors on: no query of a store teardown deleted, and deep verify accepts the pack", async () => {
    const { port, calls } = counted();
    const h = harness({ lake: port });
    ended(h);
    await attest({ op: "start", run: RUN }, h.ports);
    h.clock.now = ENDED + 60_000;
    await attest({ op: "keep", run: RUN, lake: STORE }, h.ports);
    // The store is gone: a query now would fail.
    h.ports = {
      ...h.ports,
      lake: { ...port, startQuery: () => Promise.reject(new Error("no such event data store")) },
    };
    h.clock.now = ISSUED_AT;
    const out = await attest({ op: "seal", run: RUN, input: sealRequest() }, h.ports);
    if (out.op !== "seal") throw new Error("wrong op");
    expect(calls.start).toBe(1);
    const sealed = JSON.parse(h.records.text(attestorKeys.sealed(RUN)));
    const env = JSON.parse(h.records.text(sealed.wdproof)) as Envelope;
    const files = new Map<string, Uint8Array>();
    for (const name of Object.keys(sealed.evidence))
      files.set(name, h.records.objects.get(`${sealed.prefix}evidence/${name}`) as Uint8Array);
    const deep = verifyEvidence(files, keys, env.statement);
    expect(deep.checks.filter((c) => !c.ok)).toEqual([]);
  });

  it("refuses a seal over kept rows that changed, and a keep of a store outside the order's scope", async () => {
    const h = harness();
    ended(h);
    await attest({ op: "start", run: RUN }, h.ports);
    h.clock.now = ENDED + 60_000;
    await expect(
      attest({ op: "keep", run: RUN, lake: [{ ...STORE[0], account: "222222222222" }] }, h.ports),
    ).rejects.toThrow(/outside the order's scope/);
    await attest({ op: "keep", run: RUN, lake: STORE }, h.ports);
    const m = JSON.parse(h.records.text(attestorKeys.kept(RUN, ACCT)));
    const first = Object.keys(m.results)[0] as string;
    h.records.objects.set(`${m.prefix}${first}`, new TextEncoder().encode("tampered"));
    h.clock.now = ISSUED_AT;
    await expect(attest({ op: "seal", run: RUN, input: sealRequest() }, h.ports)).rejects.toThrow(/changed/);
  });

  it("refuses a seal whose record's window is not the window the rows were kept for", async () => {
    // A Lake that answers whatever query it was asked, so the keep's own checks pass for a wider window.
    const base = lakePort();
    let asked = "";
    const echo: LakePort = {
      ...base,
      startQuery: (sql, uri) => {
        asked = sql;
        return base.startQuery(sql, uri);
      },
      describeQuery: async (id) => ({ ...(await base.describeQuery(id)), queryString: asked }),
    };
    const h = harness({ lake: echo });
    ended(h);
    await attest({ op: "start", run: RUN }, h.ports);
    const o = h.ledger.value.orders[0] as ProofRecords["orders"][number];
    h.ledger.value = orderOnly({ order: o.order, ended_at: ENDED + 3_600_000 });
    h.clock.now = ENDED + 3_700_000;
    await attest({ op: "keep", run: RUN, lake: STORE }, h.ports);
    h.clock.now = ISSUED_AT + 7_200_000;
    await expect(attest({ op: "seal", run: RUN, input: sealRequest() }, h.ports)).rejects.toThrow(
      /rows kept at teardown cover 2026-10-30T12:00:00Z to 2026-10-30T15:00:00Z, the record's window is/,
    );
  });
});

describe("authorise-publish: only after the keepers' applied proof.publish for that statement and level", () => {
  it("refuses without the applied record, for another level, another statement or a withdrawn one; signs with it", async () => {
    const h = harness();
    const s = await startedAndSealed(h);
    if (s.op !== "seal") throw new Error("wrong op");
    const ask = { op: "authorise-publish" as const, run: RUN, level: "public" as const, licence: LICENCE };
    const sealedLedger = (publishes: ProofPublishView[]): ProofRecords => ({
      orders: orderOnly({ sealed: s.statement_sha256 }).orders,
      publishes,
    });
    const signedBefore = h.key.signed.length;
    for (const ledger of [
      sealedLedger([]),
      sealedLedger([publishView(s.statement_sha256, { level: "shared" })]),
      sealedLedger([publishView(sha("another statement"))]),
      sealedLedger([publishView(s.statement_sha256, { order: sha("another order") })]),
      sealedLedger([publishView(s.statement_sha256, { withdrawn_at: ISSUED_AT + 1, withdraw_reason: "superseded" })]),
      { orders: orderOnly().orders, publishes: [publishView(s.statement_sha256)] },
    ]) {
      h.ledger.value = ledger;
      await expect(attest(ask, h.ports)).rejects.toBeInstanceOf(AttestorError);
    }
    expect(h.key.signed.length).toBe(signedBefore);

    h.ledger.value = sealedLedger([publishView(s.statement_sha256)]);
    const out = await attest(ask, h.ports);
    if (out.op !== "authorise-publish") throw new Error("wrong op");
    const licenceSha = sha(trimLicenseText(LICENCE));
    expect(out).toMatchObject({ statement_sha256: s.statement_sha256, level: "public", licence_sha256: licenceSha });
    expect(verifiesUnderTestKey(`WDP1.publish.${s.statement_sha256}.public.${licenceSha}`, out.authorisation)).toBe(
      true,
    );
    // A level the statement was not sealed at is refused even with a matching ledger record.
    h.ledger.value = sealedLedger([publishView(s.statement_sha256, { level: "shared" })]);
    await expect(attest({ ...ask, level: "shared" }, h.ports)).rejects.toThrow(/sealed at public/);
  });
});

describe("withdraw: a .wdwithdraw notice only after an applied proof.withdraw", () => {
  it("refuses without the applied withdrawal and writes the notice with it", async () => {
    const h = harness();
    const s = await startedAndSealed(h);
    if (s.op !== "seal") throw new Error("wrong op");
    const orders = orderOnly({ sealed: s.statement_sha256 }).orders;
    for (const ledger of [
      { orders, publishes: [] },
      { orders, publishes: [publishView(s.statement_sha256)] },
      {
        orders,
        publishes: [publishView(sha("x"), { withdrawn_at: ISSUED_AT + 9_000, withdraw_reason: "superseded" })],
      },
    ] satisfies ProofRecords[]) {
      h.ledger.value = ledger;
      await expect(attest({ op: "withdraw", run: RUN }, h.ports)).rejects.toThrow(/proof.withdraw/);
    }
    expect(h.records.objects.has(attestorKeys.withdraw(RUN))).toBe(false);
    const at = Date.parse("2026-10-31T09:00:00.750Z");
    h.ledger.value = {
      orders,
      publishes: [publishView(s.statement_sha256, { withdrawn_at: at, withdraw_reason: "estate_changed" })],
    };
    const out = await attest({ op: "withdraw", run: RUN }, h.ports);
    if (out.op !== "withdraw") throw new Error("wrong op");
    const notice = JSON.parse(out.notice);
    expect(Object.keys(notice)).toEqual(["format", "withdraw", "estate_sig"]);
    expect(notice.withdraw).toEqual({
      statement_sha256: s.statement_sha256,
      reason: "estate_changed",
      withdrawn: "2026-10-31T09:00:00Z",
    });
    expect(
      verifiesUnderTestKey(
        `WDP1.withdraw.${s.statement_sha256}.estate_changed.2026-10-31T09:00:00Z`,
        notice.estate_sig,
      ),
    ).toBe(true);
    expect(h.records.text(attestorKeys.withdraw(RUN))).toBe(out.notice);
  });
});

describe("the attestor's signed lines, byte for byte against the exported vectors (PW21 reads them)", () => {
  async function vectors() {
    const h = harness();
    const s = await attest({ op: "start", run: RUN }, h.ports);
    const start = JSON.parse(h.records.text(attestorKeys.start(RUN)));
    // A fixed statement: the fixture envelope under the test key, sealed for this run.
    const env = fixtureEnvelope();
    const stSha = statementSha256(env.statement);
    const prefix = `records/${RUN}/${stSha}/`;
    await h.records.putIfAbsent(`${prefix}${RUN}.wdproof`, Buffer.from(JSON.stringify(env)));
    await h.records.putIfAbsent(
      attestorKeys.sealed(RUN),
      Buffer.from(
        JSON.stringify({ statement_sha256: stSha, prefix, wdproof: `${prefix}${RUN}.wdproof`, evidence: {} }),
      ),
    );
    const orders = orderOnly({ sealed: stSha }).orders;
    h.ledger.value = { orders, publishes: [publishView(stSha)] };
    const p = await attest({ op: "authorise-publish", run: RUN, level: "public", licence: LICENCE }, h.ports);
    h.ledger.value = {
      orders,
      publishes: [
        publishView(stSha, { withdrawn_at: Date.parse("2026-10-31T09:00:00Z"), withdraw_reason: "superseded" }),
      ],
    };
    const w = await attest({ op: "withdraw", run: RUN }, h.ports);
    if (s.op !== "start" || p.op !== "authorise-publish" || w.op !== "withdraw") throw new Error("wrong op");
    const licenceSha = sha(trimLicenseText(LICENCE));
    return {
      format: "WDP1",
      note: "Signed lines the Proof attestor (R7) makes, under the WDP1 test estate key (src/proof/__fixtures__/vectors.ts TEST_KEY).",
      estate_key: TEST_KEY.publicKey,
      estate_key_sha256: sha(TEST_KEY.raw),
      start: {
        salt: start.salt,
        value: start.value,
        commitment: s.commitment,
        message: Buffer.from(startMessage(s.commitment)).toString(),
        estate_sig: s.estate_sig,
        request: h.posted[0]?.body,
      },
      publish: {
        statement_sha256: stSha,
        level: "public",
        licence: LICENCE,
        licence_sha256: licenceSha,
        message: Buffer.from(publishMessage(stSha, "public", licenceSha)).toString(),
        authorisation: p.authorisation,
      },
      withdraw: {
        statement_sha256: stSha,
        reason: "superseded",
        withdrawn: "2026-10-31T09:00:00Z",
        message: Buffer.from(withdrawMessage(stSha, "superseded", "2026-10-31T09:00:00Z")).toString(),
        notice: w.notice,
      },
    };
  }

  it("matches attestor-vectors.v1.json", async () => {
    const got = await vectors();
    if (process.env.WD_RECORD_PROTOCOLS === "1") writeFileSync(VECTORS, `${JSON.stringify(got, null, 2)}\n`);
    const want = JSON.parse(readFileSync(VECTORS, "utf8"));
    expect(got).toEqual(want);
    // Each signature verifies over its line under the exported key, as a verifier that reads only the file would.
    expect(verifiesUnderTestKey(want.start.message, want.start.estate_sig)).toBe(true);
    expect(verifiesUnderTestKey(want.publish.message, want.publish.authorisation)).toBe(true);
    const n = JSON.parse(want.withdraw.notice);
    expect(verifiesUnderTestKey(want.withdraw.message, n.estate_sig)).toBe(true);
  });
});

describe("the module", () => {
  it("lists the R7 seal as rendered", async () => {
    const { MODULE_PIECES } = await import("./module.js");
    expect(MODULE_PIECES.find((p) => p.id === "R7-seal")?.rendered).toBe(true);
    expect(PROOF_MODULE_OWED.some((p) => p.startsWith("R7"))).toBe(false);
  });
});

describe("the ports over awslite", () => {
  const ID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
  const objects = new Map<string, Buffer>();
  const s3 = {
    getObject: (_bucket: string, key: string) => {
      const body = objects.get(key);
      if (body === undefined)
        return Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
      return Promise.resolve({ body });
    },
    putObjectIfAbsent: (_bucket: string, key: string, body: Uint8Array) => {
      if (objects.has(key)) return Promise.resolve({ ok: false as const, reason: "exists" as const, date: null });
      objects.set(key, Buffer.from(body));
      return Promise.resolve({ ok: true as const, versionId: null, etag: null, date: null });
    },
  } as unknown as S3Client;
  const ct = (deliveryS3Uri: string | null) =>
    ({
      startQuery: async () => ID,
      describeQuery: async () => ({
        queryId: ID,
        queryString: "q",
        status: "FINISHED",
        deliveryS3Uri,
        deliveryStatus: "SUCCESS",
        errorMessage: null,
      }),
    }) as unknown as CloudTrailClient;

  it("reads the sign file and each result it lists from the folder CloudTrail named under lake/", async () => {
    const folder = `lake/${RUN}/${ACCT}/AWSLogs/${ACCT}/CloudTrail-Lake/Query/2026/10/30/${ID}`;
    const result = Buffer.from("rows");
    const signFile = Buffer.from(
      JSON.stringify({ files: [{ fileName: "result_1.csv.gz", fileHashValue: sha(result) }] }),
    );
    objects.set(`${folder}/result_sign.json`, signFile);
    objects.set(`${folder}/result_1.csv.gz`, result);
    const got = await awsliteLake(ct(`s3://${BUCKET}/${folder}`), s3, BUCKET).delivered(ID);
    expect(Buffer.from(got.sign)).toEqual(signFile);
    expect([...got.results.keys()]).toEqual(["result_1.csv.gz"]);
    for (const elsewhere of [
      `s3://other-bucket/${folder}`,
      `s3://${BUCKET}/records/${RUN}/${ID}`,
      `s3://${BUCKET}/${folder.replace(ID, "")}`,
      null,
    ]) {
      await expect(awsliteLake(ct(elsewhere), s3, BUCKET).delivered(ID)).rejects.toThrow(/lake\//);
    }
  });

  it("reads and writes only under records/, once", async () => {
    const r = awsliteRecords(s3, BUCKET);
    expect(await r.get(`records/${RUN}/x.json`)).toBeNull();
    expect(await r.putIfAbsent(`records/${RUN}/x.json`, Buffer.from("1"))).toBe("written");
    expect(await r.putIfAbsent(`records/${RUN}/x.json`, Buffer.from("2"))).toBe("exists");
    expect(Buffer.from((await r.get(`records/${RUN}/x.json`)) as Uint8Array).toString()).toBe("1");
    await expect(r.putIfAbsent("proof/x.json", Buffer.from("1"))).rejects.toThrow(/records/);
    await expect(r.get(`records/${RUN}/../../x`)).rejects.toThrow(/records/);
  });

  it("signs with KMS Ed25519 over the raw line, and POSTs a start to the Proof log over HTTPS", async () => {
    const asked: Uint8Array[] = [];
    const kms = {
      signEd25519: (_k: string, m: Uint8Array) => {
        asked.push(m);
        return Promise.resolve({ keyId: KEY_ARN, signature: Buffer.alloc(64, 1) });
      },
      getPublicKey: async () => ({ keyId: KEY_ARN, publicKey: Buffer.from("spki") }),
    } as unknown as KmsClient;
    const port = kmsEstateKey(kms, KEY_ARN);
    expect((await port.sign(Buffer.from("WDP1.start.x"))).length).toBe(64);
    expect(Buffer.from(asked[0] as Uint8Array).toString()).toBe("WDP1.start.x");

    const sent: HttpRequest[] = [];
    const log = httpsProofLog((req) => {
      sent.push(req);
      return Promise.resolve({ status: 201, headers: {}, body: Buffer.from("{}") });
    });
    expect(await log.post("/starts", '{"a":1}')).toEqual({ status: 201, body: "{}" });
    expect(sent[0]).toMatchObject({ method: "POST", host: "wardensec.ai", path: "/proof/log/v1/starts" });
    expect(() => httpsProofLog(undefined, "http://wardensec.ai/proof/log/v1")).toThrow(/HTTPS/);
  });
});

describe("the Lambda entry", () => {
  it("refuses every event before it signs while its ledger and trail readers are owed", async () => {
    const env = {
      AWS_REGION: "us-east-1",
      AWS_ACCESS_KEY_ID: "ASIAEXAMPLEEXAMPLE00",
      AWS_SECRET_ACCESS_KEY: "x".repeat(40),
      AWS_SESSION_TOKEN: "t".repeat(64),
      PROOF_KEY_ARN: KEY_ARN,
      PROOF_RECORDS_BUCKET: BUCKET,
      PROOF_STATE_BUCKET: `wardensec-state-${ACCT}-abcdefgh`,
    };
    const saved = { ...process.env };
    Object.assign(process.env, env);
    try {
      await expect(handler({ op: "start", run: RUN })).rejects.toThrow(/not wired/);
      await expect(handler({ op: "nope" })).rejects.toBeInstanceOf(AttestorError);
    } finally {
      for (const k of Object.keys(env)) if (saved[k] === undefined) delete process.env[k];
      Object.assign(process.env, saved);
    }
    expect(ATTESTOR_OWED).toHaveLength(2);
  });
});
