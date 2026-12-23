import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import { channelFingerprint, ownerChannel, ownerCommitment, ownerFingerprint } from "../authority/kernel/genesis.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { HttpResponse } from "../awslite/http.js";
import { secretsManagerClient } from "../awslite/svc/secretsmanager.js";
import { doorKey } from "../notary/door-address.js";
import { genesisOpening, openingBytes } from "../notary/opening.js";
import { Fake, jsonAnswer, serviceOptions } from "../testing/__fixtures__/awslite-fake.js";
import { keeperId, Ledger, newKey, SETUP_CODE } from "../testing/authority-ledger.js";
import { MemoryGateStore } from "./__fixtures__/gate-store.js";
import { journalKey } from "./lease.js";
import {
  channelOpeningReader,
  effectiveWebhookHosts,
  planPushStaged,
  pushStagedPort,
  pushStagedText,
  stagedSigningKeyFingerprint,
} from "./openings.js";
import { type ReconcileDeps, type ReconcileJournal, reconcile } from "./reconcile.js";

// the gate's channel openings come from the notary's door/ files for applied witness.channels records, and are the
// input the subscription deriver proves against each effective channel's fingerprint.

const K1 = keeperId(1);
const NONCE = "cd".repeat(16);
const ID = "C-0000000c";
const ADDRESS = "pager@example.com";
const GENESIS: Json = [
  { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
  { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 },
];

function world() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, { channels: GENESIS });
  const fp = channelFingerprint(ID, NONCE, ADDRESS);
  const p = L.put(
    "witness.channels",
    K1,
    { channels: [...(GENESIS as Json[]), { channel_id: ID, role: "alarm", kind: "email", fp }] },
    { key: a },
  );
  return { state: fold(L.input(), L.now()), p, fp };
}

describe("the gate reads channel openings the notary stored", () => {
  it("answers an applied record's opening, which proves the effective channel's fingerprint", async () => {
    const { state, p, fp } = world();
    const files = new Map([
      [doorKey(p.body_sha256), openingBytes({ v: 1, openings: [{ channel_id: ID, nonce: NONCE, address: ADDRESS }] })],
    ]);
    const read = channelOpeningReader((k) => Promise.resolve(files.get(k) ?? null), state);
    const o = await read(ID);
    expect(o).toEqual({ address: ADDRESS, nonce: NONCE });
    expect(channelFingerprint(ID, o?.nonce ?? "", o?.address ?? "")).toBe(fp);
    expect(state.witness_records.channels?.find((c) => c.channel_id === ID)?.fp).toBe(fp);
    expect(await read("C-0000000a")).toBeNull();
  });

  it("answers nothing for a missing or malformed file and reports a failed read", async () => {
    const { state, p } = world();
    for (const get of [
      () => Promise.resolve(null),
      () => Promise.resolve(new TextEncoder().encode('{"v":1,"openings":[{"channel_id":"C-0000000c"}]}')),
    ]) {
      expect(await channelOpeningReader(get, state)(ID)).toBeNull();
    }
    await expect(channelOpeningReader(() => Promise.reject(new Error("denied")), state)(ID)).rejects.toThrow();
    expect(p.body_sha256).toMatch(/^[0-9a-f]{64}$/);
  });
});

// a genesis that binds the owner address and carries no channel set makes the owner channel effective, and its
// opening, stored beside position 0, is what the reader answers for it.
describe("genesis's owner channel is effective and opened from position 0's store", () => {
  const OWNER = "owner@example.com";
  function owned() {
    const L = new Ledger();
    const fp = ownerFingerprint(SETUP_CODE, OWNER) as string;
    L.genesisCommitment = ownerCommitment(SETUP_CODE, fp);
    const g = L.genesis([newKey(K1)], undefined, { setup: { code: SETUP_CODE, owner_fp: fp } });
    return { g, fp, state: fold(L.input(), L.now()) };
  }

  it("folds the owner channel as the first keeper's notice channel, fingerprint only", () => {
    const { state, fp, g } = owned();
    const id = ownerChannel(SETUP_CODE)?.channel_id;
    expect(state.degraded).toBeNull();
    expect(state.witness_records.channels).toEqual([
      { channel_id: id, role: "notice", kind: "email", fp, format: null, events: null, keeper_id: K1 },
    ]);
    expect(state.install?.genesis_body_sha256).toBe(g.body_sha256);
    expect(JSON.stringify(state)).not.toContain(OWNER);
  });

  it("answers the genesis opening, and nothing when position 0 stored none", async () => {
    const { state, g, fp } = owned();
    const id = ownerChannel(SETUP_CODE)?.channel_id as string;
    const text = genesisOpening(g.body_c14n, OWNER) as string;
    const files = new Map([[doorKey(g.body_sha256), new TextEncoder().encode(text)]]);
    const o = await channelOpeningReader((k) => Promise.resolve(files.get(k) ?? null), state)(id);
    expect(o?.address).toBe(OWNER);
    expect(channelFingerprint(id, o?.nonce ?? "", OWNER)).toBe(fp);
    expect(await channelOpeningReader(() => Promise.resolve(null), state)(id)).toBeNull();
  });
});

// the push step's staged values. An applied `secret.stage` of notify_address or webhook_signing_key is opened from the
// notary's door/ store, proved against its fingerprint and written by the bell, through the production port over the
// awslite Secrets Manager client, to `wardensec/<InstallId>/push-staged` (the Secret the scanner mounts).
describe("the bell writes the proved staged values for the push step", () => {
  const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
  const SLACK = "https://hooks.slack.com/services/T000/B000/XXXX";
  const KEY = "k".repeat(43);
  const HOUR = 3_600_000;

  function staged(values: readonly { secret: string; value: string; fingerprint?: string }[]) {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], undefined, { channels: GENESIS });
    const puts = values.map((v, i) => {
      if (i && i % 5 === 0) L.wait(25 * HOUR);
      return L.put(
        "secret.stage",
        K1,
        { secret: v.secret, value_id: `v_${i}`, fingerprint: v.fingerprint ?? sha(v.value) },
        { key: a },
      );
    });
    L.wait(25 * HOUR);
    const files = new Map(
      values.map((v, i) => [doorKey(puts[i]?.body_sha256 ?? ""), openingBytes({ v: 1, value: v.value })]),
    );
    return { L, a, puts, files, state: () => fold(L.input(), L.now()) };
  }

  it.each([64, 65, 66])("reserves the active address and newest signing key across %i stages", async (count) => {
    const w = staged([
      { secret: "notify_address", value: SLACK },
      { secret: "webhook_signing_key", value: KEY },
      ...Array.from({ length: count - 2 }, (_, i) => ({
        secret: "notify_address",
        value: `https://inactive.example.test/${i}`,
      })),
    ]);
    const hook = { channel_id: ID, kind: "webhook", role: "report", fp: sha(SLACK), format: "chat" };
    w.L.put("witness.channels", K1, { channels: [...(GENESIS as Json[]), hook] }, { key: w.a });
    w.L.wait(25 * HOUR);
    const get = (key: string) => Promise.resolve(w.files.get(key) ?? null);
    const state = w.state();
    expect(state.secret_records.stages).toHaveLength(count);
    expect(await effectiveWebhookHosts(state, get)).toEqual(["hooks.slack.com"]);
    expect(stagedSigningKeyFingerprint(state)).toBe(sha(KEY));
    const plan = await planPushStaged(get, state);
    expect(plan.stages).toHaveLength(64);
    expect(JSON.parse(plan.text).notify_address.split("\n")).toContain(SLACK);
    expect(JSON.parse(plan.text).webhook_signing_key).toBe(KEY);
    w.L.put("witness.channels", K1, { channels: GENESIS }, { key: w.a });
    w.L.wait(25 * HOUR);
    expect(await effectiveWebhookHosts(w.state(), get)).toEqual([]);
    if (count > 64) expect((await planPushStaged(get, w.state())).text).not.toContain(SLACK);
  });

  async function bell(
    state: FoldState,
    files: Map<string, Uint8Array>,
    answer: (token: string) => HttpResponse,
    fails: (key: string) => boolean = () => false,
  ) {
    const fake = new Fake((req) => answer(JSON.parse(req.body.toString()).ClientRequestToken));
    const store = new MemoryGateStore(() => 1_000);
    const deps: ReconcileDeps = {
      store,
      now: () => 1_000,
      fold: async () => state,
      homeRegion: "eu-west-1",
      stacks: [],
      live: async () => null,
      plan: () => Promise.reject(new Error("no stack")),
      apply: () => Promise.reject(new Error("no stack")),
      pushStaged: pushStagedPort({
        get: (k) => (fails(k) ? Promise.reject(new Error("SlowDown")) : Promise.resolve(files.get(k) ?? null)),
        secrets: secretsManagerClient(serviceOptions(fake.transport)),
        installId: "wd-1",
      }),
    };
    await reconcile(deps);
    const j = store.json(journalKey(1)) as ReconcileJournal;
    return { fake, j, store, ring: (next = state) => reconcile({ ...deps, fold: async () => next }) };
  }
  const ok = (token: string) =>
    jsonAnswer({ ARN: "arn:aws:secretsmanager:eu-west-1:111122223333:secret:x", VersionId: token });

  it("opens and proves each applied stage and writes both data keys, once, by the reconcile", async () => {
    const w = staged([
      { secret: "notify_address", value: SLACK },
      { secret: "webhook_signing_key", value: KEY },
      { secret: "model_key", value: "m".repeat(40) },
    ]);
    const { fake, j } = await bell(w.state(), w.files, ok);
    expect(fake.requests).toHaveLength(1);
    const body = JSON.parse(new TextDecoder().decode(fake.requests[0]?.body as Uint8Array)) as Record<string, string>;
    expect(fake.requests[0]?.headers["x-amz-target"]).toBe("secretsmanager.PutSecretValue");
    expect(body.SecretId).toBe("wardensec/wd-1/push-staged");
    expect(JSON.parse(body.SecretString ?? "")).toEqual({ notify_address: SLACK, webhook_signing_key: KEY });
    expect(body.ClientRequestToken).toMatch(/^[0-9a-f]{64}$/);
    const by = new Map(j.records.map((r) => [r.record_sha256, r]));
    expect(by.get(w.puts[0]?.body_sha256 ?? "")?.outcome).toBe("recorded");
    expect(by.get(w.puts[1]?.body_sha256 ?? "")?.outcome).toBe("recorded");
    // The egress pod's model key is not this path's: no record, and no value in the push step's secret.
    expect(by.has(w.puts[2]?.body_sha256 ?? "")).toBe(false);
    expect(JSON.stringify(j)).not.toContain(SLACK);
  });

  it("refuses a superseded key that was never sent and writes only the newest key once", async () => {
    const w = staged([
      { secret: "webhook_signing_key", value: KEY },
      { secret: "webhook_signing_key", value: `${KEY}2` },
    ]);
    const h = await bell(w.state(), w.files, ok);
    const first = w.puts[0]?.body_sha256;
    const last = w.puts[1]?.body_sha256;
    expect(h.j.records).toContainEqual({
      record_sha256: first,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_STAGE_SUPERSEDED",
    });
    expect(h.j.records).toContainEqual({ record_sha256: last, outcome: "recorded" });
    const written = JSON.parse(new TextDecoder().decode(h.fake.requests[0]?.body as Uint8Array));
    expect(JSON.parse(written.SecretString).webhook_signing_key).toBe(`${KEY}2`);
    await h.ring();
    expect(h.fake.requests).toHaveLength(1);
    expect(JSON.stringify(h.j)).not.toContain(KEY);
  });

  it.each([false, true])(
    "preserves the outcome of an earlier attempted key after rotation (reply known %s)",
    async (known) => {
      const w = staged([{ secret: "webhook_signing_key", value: KEY }]);
      let answered = known;
      const h = await bell(w.state(), w.files, (token) =>
        answered ? ok(token) : jsonAnswer({ __type: "InternalServiceError" }, 500),
      );
      if (!known) {
        await h.ring();
        expect(h.fake.requests).toHaveLength(1);
      }
      const first = w.puts[0]?.body_sha256;
      const value = `${KEY}2`;
      const next = w.L.put(
        "secret.stage",
        K1,
        { secret: "webhook_signing_key", value_id: "v_2", fingerprint: sha(value) },
        { key: w.a },
      );
      w.L.wait(25 * HOUR);
      w.files.set(doorKey(next.body_sha256), openingBytes({ v: 1, value }));
      answered = true;
      await h.ring(w.state());
      const j = h.store.json(journalKey(known ? 2 : 3)) as ReconcileJournal;
      expect(j.records).toContainEqual({ record_sha256: next.body_sha256, outcome: "recorded" });
      if (known) expect(j.records).toContainEqual({ record_sha256: first, outcome: "recorded" });
      else {
        expect(j.records.some((r) => r.record_sha256 === first)).toBe(false);
        expect(j.refusals).toContainEqual({
          code: "GATE_EXECUTE_PENDING",
          detail: expect.stringContaining(first as string),
        });
      }
      const calls = h.fake.requests.length;
      await h.ring(w.state());
      expect(h.fake.requests).toHaveLength(calls);
    },
  );

  it("writes nothing for a stage still under its access lock, and nothing before any stage", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], undefined, { channels: GENESIS });
    const before = await bell(fold(L.input(), L.now()), new Map(), ok);
    expect(before.fake.requests).toHaveLength(0);
    L.put("secret.stage", K1, { secret: "notify_address", value_id: "v_1", fingerprint: sha(SLACK) }, { key: a });
    const locked = await bell(fold(L.input(), L.now()), new Map(), ok);
    expect(locked.fake.requests).toHaveLength(0);
  });

  it("keeps a missing stage pending and refuses stages that do not prove", async () => {
    const spaced = "a b";
    const w = staged([
      { secret: "notify_address", value: SLACK },
      { secret: "notify_address", value: `${SLACK}/other` },
      { secret: "webhook_signing_key", value: spaced },
    ]);
    w.files.delete(doorKey(w.puts[0]?.body_sha256 ?? ""));
    w.files.set(doorKey(w.puts[1]?.body_sha256 ?? ""), openingBytes({ v: 1, value: `${SLACK}/edited` }));
    const { fake, j } = await bell(w.state(), w.files, ok);
    expect(fake.requests).toHaveLength(0);
    expect(j.records.map((r) => r.refusal).sort()).toEqual(["GATE_STAGE_UNPROVED", "GATE_STAGE_UNPROVED"]);
  });

  // A door/ read that failed is not an opening that failed its proof. Writing then would empty the secret's channels
  // until a later reconcile; the gate writes nothing and says GATE_PARAM_NOT_READ for that stage.
  it("writes nothing when an applied stage's opening could not be read, and says GATE_PARAM_NOT_READ", async () => {
    const w = staged([
      { secret: "notify_address", value: SLACK },
      { secret: "webhook_signing_key", value: KEY },
    ]);
    const throttled = doorKey(w.puts[1]?.body_sha256 ?? "");
    const { fake, j } = await bell(w.state(), w.files, ok, (k) => k === throttled);
    expect(fake.requests).toHaveLength(0);
    for (const record of w.puts) expect(j.records.some((r) => r.record_sha256 === record.body_sha256)).toBe(false);
    expect(j.refusals).toContainEqual({
      code: "GATE_PARAM_NOT_READ",
      detail: "Waiting for the staged value's opening to be readable.",
    });
  });

  // Keepers rotated a leaked signing key; the new stage's opening is missing. The leaked key must not stay in service:
  // the secret carries no signing key rather than the older one.
  it("never falls back to an older signing key when the newest applied stage does not prove", async () => {
    const w = staged([
      { secret: "webhook_signing_key", value: KEY },
      { secret: "webhook_signing_key", value: `${KEY}2` },
    ]);
    w.files.delete(doorKey(w.puts[1]?.body_sha256 ?? ""));
    const plan = await planPushStaged(async (k) => w.files.get(k) ?? null, w.state());
    expect(plan.unread).toBe(true);
    expect(JSON.parse(plan.text)).toEqual({ notify_address: "", webhook_signing_key: "" });
    expect(stagedSigningKeyFingerprint(w.state())).toBe(sha(`${KEY}2`));
  });

  it("says GATE_STAGE_UNWRITTEN when Secrets Manager refuses, and never throws", async () => {
    const w = staged([{ secret: "notify_address", value: SLACK }]);
    const { j } = await bell(w.state(), w.files, () =>
      jsonAnswer({ __type: "AccessDeniedException", message: "no" }, 400),
    );
    expect(j.records).toEqual([
      { record_sha256: w.puts[0]?.body_sha256, authority: "gate", outcome: "refused", refusal: "GATE_STAGE_UNWRITTEN" },
    ]);
  });

  it("keeps every proved notify value, one per line, and the newest signing key; the token follows the history", async () => {
    const w = staged([
      { secret: "notify_address", value: SLACK },
      { secret: "webhook_signing_key", value: KEY },
      { secret: "notify_address", value: `${SLACK}2` },
      { secret: "webhook_signing_key", value: `${KEY}2` },
    ]);
    const plan = await planPushStaged(async (k) => w.files.get(k) ?? null, w.state());
    expect(JSON.parse(plan.text)).toEqual({ notify_address: `${SLACK}\n${SLACK}2`, webhook_signing_key: `${KEY}2` });
    expect(pushStagedText({ notify_address: [], webhook_signing_key: null })).toBe(
      '{"notify_address":"","webhook_signing_key":""}',
    );
    const again = await planPushStaged(async (k) => w.files.get(k) ?? null, w.state());
    expect(again.token).toBe(plan.token);
    w.L.put("secret.stage", K1, { secret: "notify_address", value_id: "v_9", fingerprint: sha("x") }, { key: w.a });
    expect((await planPushStaged(async (k) => w.files.get(k) ?? null, w.state())).token).not.toBe(plan.token);
  });

  it("without the port, an applied stage is GATE_OP_UNAVAILABLE and nothing is written", async () => {
    const w = staged([{ secret: "notify_address", value: SLACK }]);
    const store = new MemoryGateStore(() => 1_000);
    const state = w.state();
    await reconcile({
      store,
      now: () => 1_000,
      fold: async () => state,
      homeRegion: "eu-west-1",
      stacks: [],
      live: async () => null,
      plan: () => Promise.reject(new Error("no stack")),
      apply: () => Promise.reject(new Error("no stack")),
    });
    const j = store.json(journalKey(1)) as ReconcileJournal;
    expect(j.records).toEqual([
      { record_sha256: w.puts[0]?.body_sha256, authority: "gate", outcome: "refused", refusal: "GATE_OP_UNAVAILABLE" },
    ]);
  });
});
