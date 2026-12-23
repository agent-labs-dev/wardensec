import { describe, expect, it } from "vitest";
import {
  channelFingerprint,
  ownerChannel,
  ownerCommitment,
  ownerFingerprint,
  setupCommitment,
} from "../authority/kernel/genesis.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { HttpRequest, Transport } from "../awslite/http.js";
import { s3Client } from "../awslite/s3.js";
import { retirementS3 } from "../awslite/s3-retirement.js";
import { isLogEvent } from "../obs/events.js";
import { Bucket } from "../testing/__fixtures__/awslite-bucket.js";
import {
  ACCOUNT,
  BUCKET,
  DAY,
  iso,
  keeperId,
  Ledger,
  newKey,
  type Placed,
  SETUP_CODE,
} from "../testing/authority-ledger.js";
import { Clock, capture, envelopeOf, notaryConfig } from "./__fixtures__/notary.js";
import { doorAddress, doorBytes, doorKey, doorRecordOf, readDoorFile } from "./door-address.js";
import { configFromEnvironment, createNotary } from "./handler.js";
import { genesisOpening, proveSeal, readOpeningFile, sealText } from "./opening.js";
import { awsStore, GENESIS_COMMITMENT_TAG } from "./store.js";

// The notary stores the address an invite was typed with, write-once, under the landed record's body hash in the
// release bucket's door/ prefix, and nowhere else; it never logs or answers it.

const RELEASE = `wardensec-release-${ACCOUNT}-wdexampl`;
const K1 = keeperId(1);
const CREDS = { accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40), sessionToken: "t".repeat(24) };
const ADA = "ada@example.com";

function setup(o: { door?: boolean; genesis?: Record<string, Json>; tag?: string; empty?: boolean } = {}) {
  const L = new Ledger();
  const a = newKey(K1);
  const genesis = L.genesis([a], undefined, o.genesis ?? {});
  const clock = new Clock(L.t);
  const authority = new Bucket(BUCKET);
  const release = new Bucket(RELEASE);
  authority.clock = clock.now;
  release.clock = clock.now;
  for (const v of o.empty === true ? [] : L.hub) {
    clock.t = v.lm;
    authority.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  const transport: Transport = (req: HttpRequest) =>
    req.host.startsWith(`${RELEASE}.`) ? release.transport(req) : authority.transport(req);
  const opts = { region: "eu-west-1", credentials: () => CREDS, transport, now: () => new Date(clock.t) };
  const s3 = s3Client(opts);
  const iam = {
    listRoleTags: () =>
      Promise.resolve({
        items: [{ key: GENESIS_COMMITMENT_TAG, value: o.tag ?? setupCommitment(SETUP_CODE) ?? "" }],
        next: null,
      }),
  };
  const config = notaryConfig(o.door === false ? {} : { door_bucket: RELEASE });
  const out = capture(clock);
  const notary = createNotary({
    config,
    store: awsStore(s3, iam, config, undefined, retirementS3(opts)),
    now: clock.now,
    log: out.log,
    metric: out.metric,
  });
  const head = L.head as Placed;
  const invite = (): Placed =>
    L.put(
      "keeper.invite",
      K1,
      { person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" }, expires: iso(L.t + 6 * DAY) },
      { key: a, link: { prev: head } },
    );
  const submit = (p: Placed, extra: Record<string, unknown>) => {
    clock.t = p.lm;
    return notary({ op: "submit", record: envelopeOf(p), ...extra });
  };
  return { L, a, release, authority, submit, invite, out, head, genesis };
}

describe("the door file", () => {
  it("reads the standalone address at door/<sha256>.json", () => {
    const h = "c".repeat(64);
    expect(doorKey(h)).toBe(`door/${h}.json`);
    expect(doorRecordOf(`door/${h}.json`)).toBe(h);
    expect(doorRecordOf(`door/${h}.json.bak`)).toBeNull();
    expect(() => doorKey("../x")).toThrow();
    expect(readDoorFile(doorBytes(ADA))).toBe(ADA);
    const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
    expect(readDoorFile(enc({ v: 1, address: ADA, more: 1 }))).toBeNull();
    expect(readDoorFile(enc({ v: 2, address: ADA }))).toBeNull();
    expect(readDoorFile(enc({ v: 1, address: "Ada@Example.com" }))).toBeNull();
    expect(readDoorFile(null)).toBeNull();
  });

  it("takes only a lower-case address with no space or control character", () => {
    expect(doorAddress(ADA)).toBe(ADA);
    for (const bad of [
      "",
      "ada",
      "Ada@example.com",
      "ada@example.com\n",
      "a da@example.com",
      `${"a".repeat(250)}@b.cd`,
      7,
    ]) {
      expect(doorAddress(bad)).toBeNull();
    }
  });
});

describe("the notary stores a door address", () => {
  it("writes it once, after the record lands, under the record's body hash, with If-None-Match", async () => {
    const t = setup();
    const p = t.invite();
    const answer = await t.submit(p, { door: ADA });
    expect(answer).toMatchObject({ outcome: "landed", seq: 1 });
    // The answer carries no address.
    expect(JSON.stringify(answer)).not.toContain("@");
    const key = doorKey(p.body_sha256);
    const put = t.release.requests.filter((r) => r.method === "PUT");
    expect(put.map((r) => r.path)).toEqual([`/${key}`]);
    expect(put[0]?.headers["if-none-match"]).toBe("*");
    expect(readDoorFile(new Uint8Array(t.release.latest(key)?.body ?? Buffer.alloc(0)))).toBe(ADA);
    // Nothing of it in the authority bucket, and no line names it.
    expect(t.authority.requests.some((r) => r.path.includes("door/"))).toBe(false);
    for (const line of t.out.lines) {
      expect(line).not.toContain("@");
      expect(isLogEvent((JSON.parse(line) as { msg: string }).msg)).toBe(true);
    }
    expect(t.out.lines.map((l) => JSON.parse(l) as unknown)).toContainEqual(
      expect.objectContaining({ msg: "authority.door.stored", kind: "keeper.invite", outcome: "written" }),
    );
  });

  it("never overwrites one: a second address for the same record is taken and the first stays", async () => {
    const t = setup();
    const p = t.invite();
    const key = doorKey(p.body_sha256);
    t.release.put(key, Buffer.from(doorBytes("first@example.com")).toString("utf8"));
    expect(await t.submit(p, { door: ADA })).toMatchObject({ outcome: "landed" });
    expect(readDoorFile(new Uint8Array(t.release.latest(key)?.body ?? Buffer.alloc(0)))).toBe("first@example.com");
    expect(t.out.lines.map((l) => JSON.parse(l) as unknown)).toContainEqual(
      expect.objectContaining({ msg: "authority.door.stored", outcome: "taken" }),
    );
  });

  it("refuses the whole submission for a bad address or a kind that names no person, and writes nothing", async () => {
    const t = setup();
    const p = t.invite();
    for (const door of ["Ada@Example.com", "ada@example.com\r\n", 42, ""]) {
      expect(await t.submit(p, { door })).toMatchObject({ outcome: "refused", reason: "bad_request" });
    }
    const q = t.L.put("quorum.set", K1, { quorums: {} }, { key: t.a, link: { prev: t.head } });
    expect(await t.submit(q, { door: ADA })).toMatchObject({ outcome: "refused" });
    expect(t.release.requests).toEqual([]);
    expect(t.authority.requests.filter((r) => r.method === "PUT")).toEqual([]);
    // An unknown field beside it is no submission at all.
    expect(await t.submit(p, { door: ADA, extra: 1 })).toMatchObject({ outcome: "refused", reason: "bad_request" });
  });

  it("stores nothing for a record that did not land", async () => {
    const t = setup();
    const p = t.invite();
    await t.submit(p, {});
    // The same exact-link record again: re-sign, nothing written anywhere.
    expect(await t.submit(p, { door: ADA })).toMatchObject({ outcome: "refused" });
    expect(t.release.requests).toEqual([]);
  });

  it("lands the record but stores no address when it was given no door bucket, and says so", async () => {
    const t = setup({ door: false });
    expect(await t.submit(t.invite(), { door: ADA })).toMatchObject({ outcome: "landed" });
    expect(t.release.requests).toEqual([]);
    expect(t.out.lines.map((l) => JSON.parse(l) as unknown)).toContainEqual(
      expect.objectContaining({ msg: "authority.door.stored", outcome: "unavailable" }),
    );
  });

  it("reads its door bucket from WARDEN_DOOR_BUCKET, in its own account only", () => {
    const env = {
      WARDEN_AUTHORITY_BUCKET: `wardensec-authority-${ACCOUNT}-a2b3c4d5-g01`,
      WARDEN_INSTALL_ID: "a2b3c4d5",
    };
    expect(configFromEnvironment(env, ACCOUNT).door_bucket).toBeUndefined();
    expect(configFromEnvironment({ ...env, WARDEN_DOOR_BUCKET: RELEASE }, ACCOUNT).door_bucket).toBe(RELEASE);
    expect(() =>
      configFromEnvironment({ ...env, WARDEN_DOOR_BUCKET: "wardensec-release-999999999999-x" }, ACCOUNT),
    ).toThrow();
    expect(() => configFromEnvironment({ ...env, WARDEN_DOOR_BUCKET: "elsewhere" }, ACCOUNT)).toThrow();
  });
});

// An opening comes with the witness.channels or secret.stage record it proves, and is stored like a door.
describe("the notary stores a channel opening", () => {
  const CHANNELS: Json = [
    { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
    { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K1 },
  ];
  const NONCE = "ab".repeat(16);
  const ID = "C-0000000c";
  const added = (address: string): Json => ({
    channel_id: ID,
    role: "alarm",
    kind: "email",
    fp: channelFingerprint(ID, NONCE, address),
  });

  function channelsRecord(t: ReturnType<typeof setup>, address: string): Placed {
    return t.L.put(
      "witness.channels",
      K1,
      { channels: [...(CHANNELS as Json[]), added(address)] },
      { key: t.a, link: { prev: t.head } },
    );
  }

  it("writes an opening that proves the record's own fingerprint, write-once, under the record's body hash", async () => {
    const t = setup({ genesis: { channels: CHANNELS } });
    const p = channelsRecord(t, ADA);
    const seal = sealText({ v: 1, openings: [{ channel_id: ID, nonce: NONCE, address: ADA }] });
    expect(await t.submit(p, { door: seal })).toMatchObject({ outcome: "landed" });
    const key = doorKey(p.body_sha256);
    const put = t.release.requests.filter((r) => r.method === "PUT");
    expect(put.map((r) => r.path)).toEqual([`/${key}`]);
    expect(put[0]?.headers["if-none-match"]).toBe("*");
    expect(readOpeningFile(new Uint8Array(t.release.latest(key)?.body ?? Buffer.alloc(0)))).toEqual({
      v: 1,
      openings: [{ channel_id: ID, nonce: NONCE, address: ADA }],
    });
    for (const line of t.out.lines) expect(line).not.toContain("@");
  });

  it("refuses the whole submission for an opening that does not prove the record, and writes nothing", async () => {
    const t = setup({ genesis: { channels: CHANNELS } });
    const p = channelsRecord(t, ADA);
    for (const door of [
      sealText({ v: 1, openings: [{ channel_id: ID, nonce: NONCE, address: "eve@example.com" }] }),
      sealText({ v: 1, openings: [{ channel_id: "C-0000000a", nonce: NONCE, address: ADA }] }),
      sealText({ v: 1, value: ADA }),
      ADA,
    ]) {
      expect(await t.submit(p, { door })).toMatchObject({ outcome: "refused", reason: "bad_request" });
    }
    expect(t.release.requests).toEqual([]);
  });

  it("proves a staged value by its sha256 and nothing else", () => {
    const body = JSON.stringify({
      kind: "secret.stage",
      fingerprint: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    });
    expect(proveSeal("secret.stage", body, sealText({ v: 1, value: "" }))).toEqual({ v: 1, value: "" });
    expect(proveSeal("secret.stage", body, sealText({ v: 1, value: "x" }))).toBeNull();
    expect(proveSeal("keeper.invite", body, sealText({ v: 1, value: "" }))).toBeNull();
    expect(readOpeningFile(new TextEncoder().encode(JSON.stringify({ v: 1, value: "x", more: 1 })))).toBeNull();
  });
});

// position 0 comes with its owner channel's opening (the console's genesis decide derives it from the setup code in
// the body and the address the launcher bound); the notary proves it against the fingerprint genesis seals and stores
// it like a witness.channels opening, so the gate can subscribe the first keeper's confirmation address.
describe("the notary stores genesis's owner channel opening", () => {
  const OWNER_FP = ownerFingerprint(SETUP_CODE, ADA) as string;
  const owner = () =>
    setup({
      genesis: { setup: { code: SETUP_CODE, owner_fp: OWNER_FP } },
      tag: ownerCommitment(SETUP_CODE, OWNER_FP) as string,
      empty: true,
    });

  it("lands position 0 and writes the opening under its body hash; the gate's channel proves from it", async () => {
    const t = owner();
    const door = genesisOpening(t.genesis.body_c14n, ADA);
    const ch = ownerChannel(SETUP_CODE);
    expect(door).toBe(
      sealText({ v: 1, openings: [{ channel_id: ch?.channel_id ?? "", nonce: ch?.nonce ?? "", address: ADA }] }),
    );
    expect(await t.submit(t.genesis, { door })).toMatchObject({ outcome: "landed", seq: 0 });
    const key = doorKey(t.genesis.body_sha256);
    expect(t.release.requests.filter((r) => r.method === "PUT").map((r) => r.path)).toEqual([`/${key}`]);
    const stored = readOpeningFile(new Uint8Array(t.release.latest(key)?.body ?? Buffer.alloc(0)));
    const o = stored !== null && "openings" in stored ? stored.openings[0] : undefined;
    expect(channelFingerprint(o?.channel_id ?? "", o?.nonce ?? "", o?.address ?? "")).toBe(OWNER_FP);
    for (const line of t.out.lines) expect(line).not.toContain("@");
  });

  it("requires both parts of a founding invite at one immutable key", async () => {
    const t = setup({
      genesis: {
        setup: { code: SETUP_CODE, owner_fp: OWNER_FP },
        invite: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" },
      },
      tag: ownerCommitment(SETUP_CODE, OWNER_FP) as string,
      empty: true,
    });
    const address = "cd@example.com";
    const openings = [{ ...ownerChannel(SETUP_CODE), address: ADA }];
    const combined = { v: 1, address, openings };
    expect(genesisOpening(t.genesis.body_c14n, ADA)).toBeNull();
    expect(genesisOpening(t.genesis.body_c14n, "other@example.com", { address })).toBeNull();
    expect(genesisOpening(owner().genesis.body_c14n, ADA, { address })).toBeNull();
    expect(await t.submit(t.genesis, {})).toMatchObject({ outcome: "refused", reason: "bad_request" });
    for (const bad of [
      { ...combined, address: null },
      { ...combined, address: "Bad" },
      { ...combined, openings: [] },
      { ...combined, openings: [null] },
      { ...combined, openings: [...openings, ...openings] },
      { ...combined, extra: true },
      { ...combined, openings: [{ ...openings[0], nonce: 3 }] },
    ]) {
      const door = JSON.stringify(bad);
      expect(readOpeningFile(Buffer.from(door))).toBeNull();
      expect(readDoorFile(Buffer.from(door))).toBeNull();
      expect(await t.submit(t.genesis, { door })).toMatchObject({ outcome: "refused", reason: "bad_request" });
    }
    expect(t.release.requests).toHaveLength(0);
    expect(t.authority.requests).toHaveLength(0);
    const door = genesisOpening(t.genesis.body_c14n, ADA, { address });
    expect(await t.submit(t.genesis, { door })).toMatchObject({ outcome: "landed", seq: 0 });
    const key = doorKey(t.genesis.body_sha256);
    expect(t.release.requests.filter((r) => r.method === "PUT").map((r) => r.path)).toEqual([`/${key}`]);
    const bytes = t.release.latest(key)?.body ?? null;
    expect(readDoorFile(bytes)).toBe(address);
    expect(readOpeningFile(bytes)).toEqual(combined);
    for (const line of t.out.lines) expect(line).not.toContain("@");
  });

  it("opens nothing for another address, and refuses a forged opening whole", async () => {
    const t = owner();
    expect(genesisOpening(t.genesis.body_c14n, "eve@example.com")).toBeNull();
    // A genesis that binds no owner address has no owner channel to open.
    expect(genesisOpening(setup().genesis.body_c14n, ADA)).toBeNull();
    const ch = ownerChannel(SETUP_CODE);
    const forged = sealText({
      v: 1,
      openings: [{ channel_id: ch?.channel_id ?? "", nonce: "00".repeat(16), address: ADA }],
    });
    expect(await t.submit(t.genesis, { door: forged })).toMatchObject({ outcome: "refused", reason: "bad_request" });
    expect(t.release.requests).toEqual([]);
  });
});
