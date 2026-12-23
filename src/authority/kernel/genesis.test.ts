import { createHash, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  BUCKET,
  b64u,
  DAY,
  hex,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  SETUP_CODE,
  WITNESS_ACCOUNT,
} from "../../testing/authority-ledger.js";
import { canon } from "./canon.js";
import { type FoldInput, fold } from "./fold.js";
import {
  CHANNEL_DOMAIN,
  channelFingerprint,
  GENESIS_DOMAIN,
  type GenesisFacts,
  MAX_GENESIS_CLUSTERS,
  MAX_SHOWN,
  normaliseAddress,
  OWNER_DOMAIN,
  ownerChannel,
  ownerCommitment,
  ownerFingerprint,
  readClusterEnrol,
  readGenesis,
  setupCommitment,
  verifyGenesis,
} from "./genesis.js";
import { sha256, utf8 } from "./intrinsics.js";
import type { Json } from "./strictjson.js";

// Genesis: the body is exactly GenesisBody with no `notify` and with `install.params[]`, `install.accepted_gaps[]` and
// `install.release.seq`; the setup code matches the hub tag; the hub account is the STS account; the bucket and
// generation are the ones read; position 0 has one version. A genesis that does not verify degrades the fold.

const K1 = keeperId(1);

function founded(over: Record<string, Json> = {}) {
  const L = new Ledger();
  const a = newKey(K1);
  const g = L.genesis([a], undefined, over);
  return { L, a, g };
}

const hexOf = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fold1 = (L: Ledger, over: Partial<FoldInput> = {}) => fold(L.input(over), L.now());
const install = (g: { body: Record<string, Json> }, over: Record<string, Json>) => ({
  install: { ...(g.body.install as Record<string, Json>), ...over },
});

const sha = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");

describe("reading a genesis body", () => {
  it("reads every field the install signs, the parameter snapshot and accepted gaps included", () => {
    const { g } = founded({
      signing: { notice_hold: true },
      recovery: { lock_days: 14 },
    });
    const r = readGenesis(g.body_c14n);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.facts).toMatchObject({
      authority_bucket: BUCKET,
      release: { seq: 1 },
      params: [],
      accepted_gaps: [],
      notice_hold: true,
      recovery_lock_days: 14,
      license: null,
    });
    expect(r.facts.commitment).toBe(hexOf(sha256(utf8(`${GENESIS_DOMAIN}${SETUP_CODE}`))));
  });

  it("reads the signed recovery commitment, null when genesis signs none", () => {
    expect(readGenesis(founded().g.body_c14n)).toMatchObject({ facts: { recovery_commitment: null } });
    const signed = founded({ recovery: { lock_days: 7, commitment: "c".repeat(64) } });
    expect(readGenesis(signed.g.body_c14n)).toMatchObject({ facts: { recovery_commitment: "c".repeat(64) } });
  });

  it("refuses a notify field, a missing snapshot, a bad code, origin, lock or baseline", () => {
    const { g } = founded();
    const body = g.body;
    const variants: Record<string, Json>[] = [
      { ...body, notify: { targets: [] } },
      { ...body, ...install(g, { params: null }) },
      { ...body, ...install(g, { accepted_gaps: ["lower-case"] }) },
      { ...body, ...install(g, { signing_origin: "https://elsewhere.example.test" }) },
      {
        ...body,
        ...install(g, {
          params: [
            { stack: "hub", name: "AlertEmail", value_sha256: "a".repeat(64), shown: "a@x" },
            { stack: "hub", name: "AlertEmail", value_sha256: "b".repeat(64), shown: "b@x" },
          ],
        }),
      },
      { ...body, setup: { code: "abc" } },
      { ...body, recovery: { lock_days: 6 } },
      { ...body, recovery: { lock_days: 7, commitment: "A".repeat(64) } },
      { ...body, recovery: { lock_days: 7, commitment: 1 } },
      { ...body, recovery: { lock_days: 7, commitment: null, extra: true } },
      { ...body, baseline: "defaults-v2" },
      { ...body, epoch: 2 },
    ];
    for (const v of variants) expect(readGenesis(canon(v))).toEqual({ ok: false, reason: "bad_genesis" });
    expect(readGenesis(canon({ ...body, kind: "keeper.invite" }))).toEqual({ ok: false, reason: "not_genesis" });
  });

  it("accepts a keeper-parameter snapshot with NoticeEmail beside AlertEmail", () => {
    const { g } = founded();
    const params = [
      { stack: "hub", name: "AlertEmail", value_sha256: sha("alerts@example.test"), shown: "alerts@example.test" },
      { stack: "hub", name: "NoticeEmail", value_sha256: sha("notices@example.test"), shown: "notices@example.test" },
    ];
    const r = readGenesis(canon({ ...g.body, ...install(g, { params, accepted_gaps: ["NO_ORG_TRAIL"] }) }));
    expect(r.ok && r.facts.params.map((p) => p.name)).toEqual(["AlertEmail", "NoticeEmail"]);
    expect(r.ok && r.facts.accepted_gaps).toEqual(["NO_ORG_TRAIL"]);
  });

  it("refuses a clear value that is not the value the setting signs, and takes the same text where it is", () => {
    const { g } = founded();
    const entry = (shown: string, value: string) => [
      { stack: "hub", name: "AlertEmail", value_sha256: sha(value), shown },
    ];
    // The warrant would show alarms@corp while the signature covers attacker@x.
    const lie = readGenesis(canon({ ...g.body, ...install(g, { params: entry("alarms@corp", "attacker@x") }) }));
    expect(lie).toEqual({ ok: false, reason: "bad_genesis" });
    const honest = readGenesis(canon({ ...g.body, ...install(g, { params: entry("alarms@corp", "alarms@corp") }) }));
    expect(honest.ok).toBe(true);
    // A value the snapshot does not show carries "", whatever it hashes to.
    const hidden = readGenesis(canon({ ...g.body, ...install(g, { params: entry("", "attacker@x") }) }));
    expect(hidden.ok).toBe(true);
  });

  it("takes every stack's parameters, derived ones and empty values among them, up to CloudFormation's length", () => {
    const { g } = founded();
    const subnets = Array.from({ length: 40 }, (_, i) => `subnet-${String(i).padStart(17, "0")}`).join(",");
    const params = [
      { stack: "gate", name: "AuthorityBucket", value_sha256: sha(""), shown: "" },
      { stack: "hub", name: "EndpointSubnetIds", value_sha256: sha(subnets), shown: subnets },
    ];
    const r = readGenesis(canon({ ...g.body, ...install(g, { params }) }));
    expect(r.ok && r.facts.params.map((p) => [p.name, p.shown.length])).toEqual([
      ["AuthorityBucket", 0],
      ["EndpointSubnetIds", subnets.length],
    ]);
    const long = [
      {
        stack: "hub",
        name: "AgentModelArns",
        value_sha256: sha("x".repeat(MAX_SHOWN + 1)),
        shown: "x".repeat(MAX_SHOWN + 1),
      },
    ];
    expect(readGenesis(canon({ ...g.body, ...install(g, { params: long }) }))).toEqual({
      ok: false,
      reason: "bad_genesis",
    });
  });

  it("refuses a snapshot whose sealed GenesisCommitment is not the genesis's own commitment", () => {
    const { g } = founded();
    const own = setupCommitment(SETUP_CODE) as string;
    const stale = "934a72e7".padEnd(64, "0");
    const seal = (value: string) => [
      { stack: "hub", name: "GenesisCommitment", value_sha256: sha(value), shown: value },
    ];
    expect(readGenesis(canon({ ...g.body, ...install(g, { params: seal(own) }) })).ok).toBe(true);
    const body = canon({ ...g.body, ...install(g, { params: seal(stale) }) });
    expect(readGenesis(body)).toEqual({ ok: false, reason: "seal_commitment_mismatch" });
    const verified = verifyGenesis({
      body_c14n: body,
      commitments: { genesis: own, recovery: null },
      bucket: { name: BUCKET, generation: 1 },
      sts_account_id: null,
      tampered: false,
    });
    expect(verified).toEqual({ ok: false, reason: "seal_commitment_mismatch" });
    // The same name on another stack is not the seal.
    const other = [{ stack: "gate", name: "GenesisCommitment", value_sha256: sha(stale), shown: stale }];
    expect(readGenesis(canon({ ...g.body, ...install(g, { params: other }) })).ok).toBe(true);
  });

  it("degrades the fold and refuses position 0 when the sealed commitment is stale, so no notary admits it", () => {
    const stale = "934a72e7".padEnd(64, "0");
    const signed = founded().g.body.install as Record<string, Json>;
    const params = [{ stack: "hub", name: "GenesisCommitment", value_sha256: sha(stale), shown: stale }];
    const { L } = founded({ install: { ...signed, params } });
    const s = fold1(L);
    expect(s.degraded).toBe("genesis_mismatch");
    expect(s.degraded_cause).toBe("seal_commitment_mismatch");
    expect(s.refused.find((r) => r.seq === 0)?.reason).toBe("seal_commitment_mismatch");
  });
});

describe("verifying genesis against what the reader saw", () => {
  const check = (over: Partial<Parameters<typeof verifyGenesis>[0]>) => {
    const { g } = founded();
    return verifyGenesis({
      body_c14n: g.body_c14n,
      commitments: { genesis: setupCommitment(SETUP_CODE), recovery: null },
      bucket: { name: BUCKET, generation: 1 },
      sts_account_id: "111122223333",
      tampered: false,
      ...over,
    });
  };

  it("passes when everything agrees, and names each disagreement", () => {
    expect(check({}).ok).toBe(true);
    const reason = (r: ReturnType<typeof verifyGenesis>) => (r.ok ? "ok" : r.reason);
    expect(reason(check({ commitments: { genesis: "f".repeat(64), recovery: null } }))).toBe("commitment_mismatch");
    expect(reason(check({ commitments: { genesis: null, recovery: null } }))).toBe("commitment_mismatch");
    expect(reason(check({ commitments: { genesis: "unread", recovery: null } }))).toBe("commitment_unread");
    expect(reason(check({ sts_account_id: "999999999999" }))).toBe("foreign_sts_account");
    expect(reason(check({ bucket: { name: "another-bucket-g01", generation: 1 } }))).toBe("foreign_bucket");
    expect(reason(check({ bucket: { name: BUCKET, generation: 2 } }))).toBe("wrong_generation");
    expect(reason(check({ tampered: true }))).toBe("genesis_tampered");
  });

  it("degrades the fold on a genesis that does not verify, and on an unread commitment", () => {
    const { L } = founded();
    expect(fold1(L).degraded).toBeNull();
    const mismatch = fold1(L, { commitments: { genesis: "f".repeat(64), recovery: null } });
    expect(mismatch.degraded).toBe("genesis_mismatch");
    expect(mismatch.install).toBeNull();
    expect(mismatch.alarms.map((a) => a.code)).toContain("AUTHORITY_GENESIS_MISMATCH");
    const unread = fold1(L, { commitments: { genesis: "unread", recovery: null } });
    expect(unread.degraded).toBe("unread");
    expect(unread.alarms.map((a) => a.code)).toContain("AUTHORITY_UNREAD");
    expect(fold1(L, { sts_account_id: "999999999999" }).degraded).toBe("genesis_mismatch");
  });

  it("degrades the fold when position 0 has a second version or a delete marker", () => {
    const { L } = founded();
    const g0 = L.hub[0];
    if (g0 === undefined) throw new Error("no genesis");
    L.hub.push({ ...g0, version_id: "dm", lm: g0.lm + 1000, delete_marker: true, bytes: null });
    expect(fold1(L).degraded).toBe("genesis_mismatch");
  });

  // Genesis proposes no quorum table, so the configured quorums it carries are the ones of
  // a census of one.
  it("carries quorums, the recovery lock and the notice hold into the state", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)], { quiet: 1, access: 1, root: 1, defend: 1 }, { recovery: { lock_days: 10 } });
    const s = fold1(L);
    expect(s.quorums).toEqual({ quiet: 1, access: 1, root: 1, defend: 1 });
    expect(s.recovery_lock_days).toBe(10);
    expect(s.notice_hold).toBe(false);
    expect(s.genesis?.release.seq).toBe(1);
  });

  it("refuses a genesis whose license does not verify", () => {
    const { L } = founded({ license: "WDL1.not-a-license" });
    expect(fold1(L).degraded).toBe("genesis_mismatch");
  });
});

// Genesis I: one to three credentials; no proposed quorum table; the `witness` field binds a Witness in the hub account
// at position 0 with no `witness.bind`; the `clusters` field; without a carried Witness, what genesis carries waits for
// a bound Witness's checkpoint naming this genesis; `witness_required` is gone; `AUTHORITY_BELOW_QUORUM` only on a fall
// below the signed posture.

const K2 = keeperId(2);
const codes = (s: ReturnType<typeof fold1>) => s.alarms.map((a) => a.code);

function witnessField(L: Ledger, over: Record<string, Json> = {}): Record<string, Json> {
  return {
    account_id: ACCOUNT,
    region: "eu-west-1",
    checkpoint_spki: L.witnessSpki(),
    notice_policy_sha256: "d".repeat(64),
    ...over,
  };
}

function p256Spki(): string {
  const k = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return b64u(k.publicKey.export({ type: "spki", format: "der" }));
}

function cluster(over: Record<string, Json> = {}): Record<string, Json> {
  const account = (over.account as string | undefined) ?? ACCOUNT;
  const region = (over.region as string | undefined) ?? "eu-west-1";
  const name = (over.name as string | undefined) ?? "prod-main";
  return {
    account,
    region,
    name,
    arn: `arn:aws:eks:${region}:${account}:cluster/${name}`,
    uid: "0b6f1c2e-3d4a-4b5c-8d6e-7f8091a2b3c4",
    role_arn: `arn:aws:iam::${account}:role/wardensec-reader`,
    sign_key_arn: `arn:aws:kms:${region}:${account}:key/11111111-2222-4333-8444-555555555555`,
    spki: p256Spki(),
    mac_key_arn: `arn:aws:kms:${region}:${account}:key/66666666-7777-4888-9999-aaaaaaaaaaaa`,
    max_age_minutes: 1440,
    field_policy_accept: ["e".repeat(64)],
    ...over,
  };
}

describe("genesis credentials", () => {
  it("founds with one credential and refuses none or four", () => {
    const one = founded();
    expect(fold1(one.L).degraded).toBeNull();
    expect(fold1(one.L).roster.keepers[0]?.credentials).toHaveLength(1);
    const three = new Ledger();
    three.genesis([newKey(K1), newKey(K1), newKey(K1)]);
    expect(fold1(three).roster.keepers[0]?.credentials).toHaveLength(3);
    for (const n of [0, 4]) {
      const L = new Ledger();
      const keys: Key[] = Array.from({ length: n }, () => newKey(K1));
      L.genesis(keys);
      const s = fold1(L);
      expect(s.degraded, `${n} credentials`).toBe("genesis_mismatch");
      expect(codes(s)).toContain("AUTHORITY_GENESIS_MISMATCH");
    }
  });
});

describe("no proposed quorum", () => {
  it("accepts the table of a census of one and refuses any value above it", () => {
    const { g } = founded();
    expect(readGenesis(g.body_c14n)).toMatchObject({ facts: { quorums: { quiet: 1, access: 1, root: 1, defend: 1 } } });
    for (const cls of ["quiet", "access", "root", "defend"]) {
      const quorum = { quiet: 1, access: 1, root: 1, defend: 1, [cls]: 2 };
      expect(readGenesis(canon({ ...g.body, quorum })), cls).toEqual({ ok: false, reason: "bad_genesis" });
    }
  });
});

describe("the witness field", () => {
  it("binds a Witness in the hub account at position 0, with no witness.bind", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)], undefined, { witness: witnessField(L) });
    const s = fold1(L);
    expect(s.degraded).toBeNull();
    expect(s.genesis?.witness).toMatchObject({ account_id: ACCOUNT, region: "eu-west-1" });
    expect(s.witness?.account_id).toBe(ACCOUNT);
    expect(s.genesis_witness).toBe("carried");
    expect(s.decisions.some((d) => d.kind === "witness.bind")).toBe(false);
    // The bound key verifies the Witness's checkpoints from the first run: silent with none, quiet with a fresh one.
    expect(codes(s)).toContain("WITNESS_SILENT");
    L.signCheckpoint({ account_id: ACCOUNT });
    expect(codes(fold1(L))).not.toContain("WITNESS_SILENT");
  });

  it("reads null when genesis carries no Witness", () => {
    expect(readGenesis(founded().g.body_c14n)).toMatchObject({ facts: { witness: null, clusters: [] } });
  });

  it("refuses a carried Witness in another account: a separate Witness holder binds with witness.bind", () => {
    const L = new Ledger();
    const { g } = founded();
    const variants: Record<string, Json>[] = [
      { ...g.body, witness: witnessField(L, { account_id: WITNESS_ACCOUNT }) },
      { ...g.body, witness: witnessField(L, { region: "Mars" }) },
      { ...g.body, witness: witnessField(L, { checkpoint_spki: b64u("not a key") }) },
      { ...g.body, witness: { ...witnessField(L), extra: 1 } },
      { ...g.body, witness: null },
    ];
    for (const v of variants) expect(readGenesis(canon(v))).toEqual({ ok: false, reason: "bad_genesis" });
  });
});

describe("the separate-Witness wait", () => {
  it("waits for a bound Witness's checkpoint naming this genesis", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    expect(fold1(L).genesis_witness).toBe("waiting");
    L.put(
      "witness.bind",
      K1,
      {
        account_id: WITNESS_ACCOUNT,
        region: "eu-west-1",
        checkpoint_spki: L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
        // witness.bind carries the resilience extension.
        ...L.witnessKeys(),
      },
      { key: a },
    );
    L.wait(3 * DAY + 10 * MIN);
    let s = fold1(L);
    expect(s.witness?.account_id).toBe(WITNESS_ACCOUNT);
    expect(s.genesis_witness).toBe("waiting");
    // A checkpoint naming another genesis is a disagreement, never the readback.
    L.signCheckpoint({ genesis_hash: "f".repeat(64) });
    s = fold1(L);
    expect(s.genesis_witness).toBe("waiting");
    expect(codes(s)).toContain("WITNESS_DISAGREES");
    // One signed by another key is no checkpoint.
    const other = new Ledger();
    L.checkpoint = { ...L.signCheckpoint(), signature: other.signCheckpoint().signature };
    expect(fold1(L).genesis_witness).toBe("waiting");
    L.signCheckpoint();
    expect(fold1(L).genesis_witness).toBe("checkpoint");
  });

  it("is waiting before genesis and in a degraded fold", () => {
    const { L } = founded({ witness: witnessField(new Ledger()) });
    expect(fold1(L, { commitments: { genesis: "f".repeat(64), recovery: null } }).genesis_witness).toBe("waiting");
    expect(fold(new Ledger().input(), new Ledger().now()).genesis_witness).toBe("waiting");
  });
});

describe("the clusters field (cluster.enrol)", () => {
  it("reads readers whose keys exist before genesis", () => {
    const { L } = founded({
      clusters: [cluster(), cluster({ name: "prod-two", uid: "1b6f1c2e-3d4a-4b5c-8d6e-7f8091a2b3c4" })],
    });
    const s = fold1(L);
    expect(s.degraded).toBeNull();
    expect(s.genesis?.clusters.map((c) => c.name)).toEqual(["prod-main", "prod-two"]);
    expect(s.genesis?.clusters[0]).toMatchObject({ account: ACCOUNT, max_age_minutes: 1440 });
  });

  it("refuses a cluster whose fields disagree or do not parse, a duplicate, and too many", () => {
    expect(readClusterEnrol(cluster())).not.toBeNull();
    const bad: Record<string, Json>[] = [
      cluster({ arn: `arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/other` }),
      cluster({ role_arn: `arn:aws:iam::${WITNESS_ACCOUNT}:role/wardensec-reader` }),
      cluster({ sign_key_arn: "arn:aws:kms:eu-west-1:111122223333:alias/reader" }),
      cluster({ mac_key_arn: `arn:aws:kms:us-east-1:${ACCOUNT}:key/66666666-7777-4888-9999-aaaaaaaaaaaa` }),
      cluster({ spki: b64u("not a key") }),
      cluster({ uid: "NOT-A-UID" }),
      cluster({ max_age_minutes: 59 }),
      cluster({ max_age_minutes: 2881 }),
      cluster({ field_policy_accept: ["E".repeat(64)] }),
      cluster({ name: "has space" }),
      { ...cluster(), extra: true },
    ];
    for (const b of bad) expect(readClusterEnrol(b)).toBeNull();
    const { g } = founded();
    const twice = [cluster(), cluster({ name: "prod-two" })];
    const many = Array.from({ length: MAX_GENESIS_CLUSTERS + 1 }, (_, i) =>
      cluster({ name: `c${i}`, uid: `${String(i).padStart(8, "0")}-3d4a-4b5c-8d6e-7f8091a2b3c4` }),
    );
    for (const clusters of [twice, many, [cluster({ max_age_minutes: 59 })], "x"]) {
      expect(readGenesis(canon({ ...g.body, clusters: clusters as Json }))).toEqual({
        ok: false,
        reason: "bad_genesis",
      });
    }
  });
});

describe("witness_required is rejected", () => {
  it("is not a genesis field and not a signing field", () => {
    const { g } = founded();
    expect(readGenesis(canon({ ...g.body, witness_required: true }))).toEqual({ ok: false, reason: "bad_genesis" });
    const signing = { notice_hold: false, witness_required: true };
    expect(readGenesis(canon({ ...g.body, signing }))).toEqual({ ok: false, reason: "bad_genesis" });
    const r = readGenesis(g.body_c14n);
    expect(r.ok && Object.keys(r.facts as GenesisFacts)).not.toContain("witness_required");
  });
});

describe("AUTHORITY_BELOW_QUORUM", () => {
  const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });
  const fp = (k: Key) => hex(Buffer.from(k.spki, "base64url"));

  function twoKeepers() {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const inv = L.put("keeper.invite", K1, { person: person(K2), expires }, { key: a });
    L.wait(DAY + 10 * MIN);
    const b = newKey(K2);
    const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
    L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [fp(b)] }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    return { L, a, b };
  }

  const revokeOwn = (L: Ledger, b: Key) =>
    L.put(
      "credential.revoke",
      K2,
      { credential_id: b.credential_id, spki_sha256: fp(b), reason: "Lost on a train." },
      { key: b, link: "anchor" },
    );

  it("never fires because one keeper is all there is", () => {
    const { L } = founded();
    expect(codes(fold1(L))).not.toContain("AUTHORITY_BELOW_QUORUM");
    L.wait(30 * DAY);
    expect(codes(fold1(L))).not.toContain("AUTHORITY_BELOW_QUORUM");
  });

  it("does not fire when a census falls to one under a posture of one", () => {
    const { L, b } = twoKeepers();
    expect(fold1(L).roster.keepers).toHaveLength(2);
    revokeOwn(L, b);
    const s = fold1(L);
    expect(s.roster.keepers[1]?.credentials[0]?.state).toBe("revoked");
    expect(codes(s)).not.toContain("AUTHORITY_BELOW_QUORUM");
  });

  it("fires, high, when the census falls below the signed configured quorum", () => {
    const { L, a, b } = twoKeepers();
    const q = L.put("quorum.set", K1, { quorum: { quiet: 1, access: 2, root: 1, defend: 1 } }, { key: a });
    L.put("approve", K2, Ledger.ref(q), { key: b });
    L.wait(3 * DAY + 10 * MIN);
    let s = fold1(L);
    expect(s.quorums.access).toBe(2);
    expect(codes(s)).not.toContain("AUTHORITY_BELOW_QUORUM");
    revokeOwn(L, b);
    s = fold1(L);
    expect(s.alarms.filter((x) => x.code === "AUTHORITY_BELOW_QUORUM").map((x) => x.severity)).toEqual(["high"]);
  });
});

// The launcher binds the owner address's fingerprint into the commitment beside the setup code; a genesis whose first
// keeper's confirmation channel names another address is refused by name.
describe("the owner address", () => {
  const OWNER = "Owner@Example.test";
  const ownerFp = ownerFingerprint(SETUP_CODE, OWNER) as string;
  const K1 = keeperId(1);
  const channelsFor = (fp: string): Json => [
    { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
    { channel_id: "C-0000000b", role: "notice", kind: "email", fp, keeper_id: K1 },
  ];
  const founded = (over: Record<string, Json>) => {
    const L = new Ledger();
    L.genesis([newKey(K1)], undefined, over);
    return L;
  };
  const withOwner = (L: Ledger, commitment: string | null = ownerCommitment(SETUP_CODE, ownerFp)) =>
    fold(L.input({ commitments: { genesis: commitment, recovery: null } }), L.now());

  it("is fingerprinted as a channel whose id and nonce the setup code derives", () => {
    const ch = ownerChannel(SETUP_CODE);
    expect(ch?.channel_id).toMatch(/^C-[0-9a-f]{8}$/);
    expect(ch?.nonce).toMatch(/^[0-9a-f]{32}$/);
    const expected = hex(utf8(`${CHANNEL_DOMAIN}${ch?.channel_id}\u0000${ch?.nonce}\u0000owner@example.test`));
    expect(ownerFp).toBe(expected);
    expect(channelFingerprint(ch?.channel_id as string, ch?.nonce as string, "owner@example.test")).toBe(expected);
    expect(ownerFingerprint(SETUP_CODE, "  owner@EXAMPLE.test ")).toBe(ownerFp);
    expect(ownerCommitment(SETUP_CODE, ownerFp)).toBe(hex(utf8(`${OWNER_DOMAIN}${SETUP_CODE}\u0000${ownerFp}`)));
  });

  it("is one plain address, or nothing", () => {
    expect(normaliseAddress(" A@B.example ")).toBe("a@b.example");
    for (const bad of ["a@b", "a b@c.example", "a@b.example,c@d.example", "a@b.example\nBcc: x@y.example", "", 1]) {
      expect(normaliseAddress(bad), String(bad)).toBeNull();
    }
    expect(ownerFingerprint("not a code", OWNER)).toBeNull();
    expect(ownerCommitment(SETUP_CODE, "x")).toBeNull();
  });

  it("founds when the first keeper's confirmation channel is the owner address", () => {
    const L = founded({ setup: { code: SETUP_CODE, owner_fp: ownerFp }, channels: channelsFor(ownerFp) });
    const s = withOwner(L);
    expect(s.degraded).toBeNull();
    expect(s.genesis?.owner_fp).toBe(ownerFp);
  });

  it("refuses genesis_confirm_mismatch when the page names another address for the first keeper", () => {
    const other = ownerFingerprint(SETUP_CODE, "attacker@example.test") as string;
    const L = founded({ setup: { code: SETUP_CODE, owner_fp: ownerFp }, channels: channelsFor(other) });
    const s = withOwner(L);
    expect(s.degraded).toBe("genesis_mismatch");
    expect(s.refused.find((r) => r.seq === 0)?.reason).toBe("genesis_confirm_mismatch");
  });

  it("refuses a page that drops or swaps the owner fingerprint: the commitment no longer matches", () => {
    const dropped = founded({ channels: channelsFor(ownerFp) });
    expect(withOwner(dropped).degraded).toBe("genesis_mismatch");
    const other = ownerFingerprint(SETUP_CODE, "attacker@example.test") as string;
    const swapped = founded({ setup: { code: SETUP_CODE, owner_fp: other }, channels: channelsFor(other) });
    expect(withOwner(swapped).degraded).toBe("genesis_mismatch");
    expect(withOwner(swapped).refused.find((r) => r.seq === 0)).toBeUndefined();
  });

  it("still founds a genesis whose commitment binds the code alone", () => {
    const L = founded({});
    const s = fold(L.input(), L.now());
    expect(s.degraded).toBeNull();
    expect(s.genesis?.owner_fp).toBeNull();
    expect(withOwner(L, setupCommitment(SETUP_CODE)).degraded).toBeNull();
  });
});
