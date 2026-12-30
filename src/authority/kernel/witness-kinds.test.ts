import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  b64u,
  DAY,
  HOUR,
  hex,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
  WITNESS_ACCOUNT,
} from "../../testing/authority-ledger.js";
import { KIND_CLASSES } from "./body.js";
import { FOLD_REFUSALS, type FoldState, fold } from "./fold.js";
import { lockRowFor } from "./kinds/index.js";
import { confirmationAddress, judgeChannels, readChannelList } from "./kinds/witness-channels.js";
import type { Json } from "./strictjson.js";
import { ownTrust, trustDelta } from "./trust.js";
import { readWitnessBind, readWitnessBinding } from "./witness.js";

// The resilience kinds in the kernel's closed table: `witness.bind` extended, `witness.change`, `witness.channels`,
// `witness.ack`, `ember.drill`, `ember.except`, the cluster kinds, `chain.acknowledge`, and the trust data's `duties`.
// Records are built and signed the way a key and the notary build them, and folded from the listing.

const K1 = keeperId(1);
const K2 = keeperId(2);
const GENESIS_RELEASE = "a".repeat(64);
const UID1 = "0b0c0d0e-1111-4222-8333-444455556661";
const UID2 = "0b0c0d0e-1111-4222-8333-444455556662";
const UID3 = "0b0c0d0e-1111-4222-8333-444455556663";
const RUN_A = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
const keyArn = (uid: string): string => `arn:aws:kms:eu-west-1:111122223333:key/${uid}`;

function run(L: Ledger, now = L.now()): FoldState {
  const s = fold(L.input(), now);
  for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
  return s;
}
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const p256 = (): string =>
  b64u(generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "der" }));
const RSA3072 = b64u(
  generateKeyPairSync("rsa", { modulusLength: 3072 }).publicKey.export({ type: "spki", format: "der" }),
);

type Chan = Record<string, Json>;
const alarm = (id: string, fp: string): Chan => ({ channel_id: id, role: "alarm", kind: "email", fp: fp.repeat(64) });
const report = (id: string, fp: string): Chan => ({
  channel_id: id,
  role: "report",
  kind: "webhook",
  fp: fp.repeat(64),
  format: "json",
  events: ["run"],
});
const notice = (id: string, fp: string, keeper: string, confirm = false): Chan => ({
  channel_id: id,
  role: "notice",
  kind: "email",
  fp: fp.repeat(64),
  keeper_id: keeper,
  ...(confirm ? { confirm: true } : {}),
});
const GENESIS_CHANNELS: Chan[] = [alarm("C-0000000a", "1"), notice("C-0000000b", "2", K1, true)];

function solo(over: Record<string, Json> = { channels: GENESIS_CHANNELS }) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, over);
  return { L, a };
}

function fingerprint(k: Key): string {
  return hex(Buffer.from(k.spki, "base64url"));
}

/** Genesis with `K1` and its channels, then `K2` invited, accepted and confirmed, each past its lock. */
function twoKeepers() {
  const { L, a } = solo();
  const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
  const person = { keeper_id: K2, email_hmac: "b".repeat(64), display: "CD" };
  const inv = L.put("keeper.invite", K1, { person, expires }, { key: a });
  L.wait(DAY + 10 * MIN);
  const b = newKey(K2);
  const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
  L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [fingerprint(b)] }, { key: a });
  L.wait(3 * DAY + 10 * MIN);
  return { L, a, b };
}

function enrolFields(uid: string, over: Record<string, Json> = {}): Record<string, Json> {
  return {
    account: "111122223333",
    region: "eu-west-1",
    name: `c-${uid.slice(-1)}`,
    arn: `arn:aws:eks:eu-west-1:111122223333:cluster/c-${uid.slice(-1)}`,
    uid,
    role_arn: "arn:aws:iam::111122223333:role/WardensecClusterReader",
    sign_key_arn: keyArn(uid),
    spki: p256(),
    mac_key_arn: keyArn(uid),
    max_age_minutes: 1440,
    field_policy_accept: ["f".repeat(64)],
    ...over,
  };
}

describe("the kind table", () => {
  it("holds every resilience kind with the design's classes and locks", () => {
    expect(KIND_CLASSES["witness.change"]).toEqual(["root"]);
    expect(lockRowFor("witness.change", "root")).toBe("root.long");
    expect(KIND_CLASSES["witness.channels"]).toEqual(["loud", "root"]);
    expect(lockRowFor("witness.channels", "loud")).toBe("none");
    expect(lockRowFor("witness.channels", "root")).toBe("root.long");
    expect(KIND_CLASSES["witness.ack"]).toEqual(["loud"]);
    expect(KIND_CLASSES["ember.drill"]).toEqual(["quiet"]);
    expect(KIND_CLASSES["ember.except"]).toEqual(["quiet"]);
    expect(KIND_CLASSES["cluster.enrol"]).toEqual(["root"]);
    expect(lockRowFor("cluster.enrol", "root")).toBe("root");
    expect(KIND_CLASSES["cluster.rekey"]).toEqual(["root"]);
    expect(KIND_CLASSES["cluster.unenrol"]).toEqual(["standdown"]);
    expect(lockRowFor("cluster.unenrol", "standdown")).toBe("none");
    expect(KIND_CLASSES["chain.acknowledge"]).toEqual(["quiet"]);
  });
});

describe("witness.bind, extended (C12)", () => {
  const fields = (L: Ledger, over: Record<string, Json> = {}): Record<string, Json> => ({
    account_id: WITNESS_ACCOUNT,
    region: "eu-west-1",
    checkpoint_spki: L.witnessSpki(),
    notice_policy_sha256: "d".repeat(64),
    courier_spki: p256(),
    address_spki: RSA3072,
    seed_sha256: "e".repeat(64),
    keeper_role_arn: `arn:aws:iam::${WITNESS_ACCOUNT}:role/WardensecWitnessKeeper`,
    ...over,
  });

  it("needs the courier key, an RSA 3,072 address key, the seed and a keepers' role in the Witness account", () => {
    const L = new Ledger();
    expect(readWitnessBind(fields(L))).toMatchObject({ seed_sha256: "e".repeat(64) });
    const { courier_spki: _c, address_spki: _a, seed_sha256: _s, keeper_role_arn: _r, ...four } = fields(L);
    expect(readWitnessBind(four)).toBeNull();
    const rsa2048 = b64u(
      generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "der" }),
    );
    expect(readWitnessBind(fields(L, { address_spki: rsa2048 }))).toBeNull();
    expect(readWitnessBind(fields(L, { address_spki: p256() }))).toBeNull();
    expect(readWitnessBind(fields(L, { courier_spki: RSA3072 }))).toBeNull();
    expect(readWitnessBind(fields(L, { courier_spki: L.witnessSpki() }))).toBeNull();
    expect(readWitnessBind(fields(L, { keeper_role_arn: "arn:aws:iam::999999999999:role/X" }))).toBeNull();
    expect(readWitnessBind(fields(L, { seed_sha256: "E".repeat(64) }))).toBeNull();
  });

  it("is satisfied by genesis for a colocated Witness, with the four fields or all eight, and no witness.bind", () => {
    const L = new Ledger();
    const { courier_spki: _c, address_spki: _a, seed_sha256: _s, keeper_role_arn: _r, ...four } = fields(L);
    expect(readWitnessBinding(four)).not.toBeNull();
    expect(readWitnessBinding(fields(L))).not.toBeNull();
    expect(readWitnessBinding({ ...four, seed_sha256: "e".repeat(64) })).toBeNull();
    const hub = { account_id: ACCOUNT, keeper_role_arn: `arn:aws:iam::${ACCOUNT}:role/WardensecWitnessKeeper` };
    const { L: G } = solo({ witness: fields(L, hub) });
    const s = run(G);
    expect(s.witness?.courier_spki).toBeDefined();
    expect(s.genesis_witness).toBe("carried");
    expect(s.decisions.some((d) => d.kind === "witness.bind")).toBe(false);
  });

  it("stays root with the 24-hour solo lock", () => {
    const { L, a } = solo();
    const bind = L.put("witness.bind", K1, fields(L), { key: a });
    expect(decisionOf(run(L), bind)).toMatchObject({ cls: "root", lock_s: 86_400, status: "locked" });
  });
});

describe("witness.change", () => {
  const change = (over: Record<string, Json> = {}): Record<string, Json> => ({
    release_sha256: GENESIS_RELEASE,
    zip_sha256: "1".repeat(64),
    template_sha256: "2".repeat(64),
    duty_sha256: "3".repeat(64),
    runtime_version_arn: `arn:aws:lambda:eu-west-1::runtime:${"4".repeat(64)}`,
    runtime_until: "2027-04-30T00:00:00Z",
    ...over,
  });

  it("is root with the 24-hour solo lock, and takes effect after it", () => {
    const { L, a } = solo();
    const c = L.put("witness.change", K1, change(), { key: a });
    let s = run(L);
    expect(decisionOf(s, c)).toMatchObject({ cls: "root", lock_s: 86_400, status: "locked" });
    expect(s.witness_records.change).toBeNull();
    L.wait(3 * DAY + 10 * MIN);
    s = run(L);
    expect(s.witness_records.change?.zip_sha256).toBe("1".repeat(64));
  });

  it.each(["withdrawn", "vetoed", "lapsed"])("allows a replacement once an unapproved change is %s", (end) => {
    const { L, a, b } = twoKeepers();
    const first = L.put("witness.change", K1, change(), { key: a });
    if (end === "withdrawn") L.put("withdraw", K1, Ledger.ref(first), { key: a, mailbox: true });
    else if (end === "vetoed") L.put("veto", K2, { ...Ledger.ref(first), reason: "Wait." }, { key: b, mailbox: true });
    else L.wait(7 * DAY);
    const next = L.put("witness.change", K1, change({ zip_sha256: "6".repeat(64) }), { key: a });
    const s = run(L);
    expect(decisionOf(s, first)?.status).toBe(end);
    expect(decisionOf(s, next)?.status).toBe("pending");
  });

  it("names an adopted release, and is refused while another witness.change waits", () => {
    const { L, a } = solo();
    const stranger = L.put("witness.change", K1, change({ release_sha256: "9".repeat(64) }), {
      key: a,
      refused: true,
    });
    expect(reasonOf(run(L), stranger)).toBe("release_not_adopted");
    L.put("witness.change", K1, change(), { key: a });
    const second = L.put("witness.change", K1, change({ zip_sha256: "5".repeat(64) }), { key: a, refused: true });
    expect(reasonOf(run(L), second)).toBe("witness_change_pending");
    L.wait(3 * DAY + 10 * MIN);
    const third = L.put("witness.change", K1, change({ zip_sha256: "6".repeat(64) }), { key: a });
    expect(decisionOf(run(L), third)?.status).toBe("locked");
  });

  it("refuses a malformed body", () => {
    const { L, a } = solo();
    const bad = L.put("witness.change", K1, change({ runtime_version_arn: "arn:aws:lambda:x" }), {
      key: a,
      refused: true,
    });
    expect(reasonOf(run(L), bad)).toBe("bad_body");
  });
});

it("refuses alert tests with a supplied message or destination", () => {
  const { L, a } = solo();
  const invalid: Record<string, Json>[] = [
    { route: "pager", message: "custom" },
    { route: "notice", address: "a@b.example" },
    { route: "other" },
  ];
  for (const fields of invalid) {
    const record = L.put("witness.test", K1, fields, { key: a, refused: true });
    expect(reasonOf(run(L), record)).toBe("bad_body");
  }
});

describe("witness.channels", () => {
  it.each(["solo", "pair"])("takes the same widening lock to add and remove a staged webhook (%s)", (mode) => {
    const { L, a, b } = mode === "pair" ? twoKeepers() : { ...solo(), b: null };
    const approve = (p: Placed) => {
      if (b) L.put("approve", K2, Ledger.ref(p), { key: b });
    };
    const before = b ? [...GENESIS_CHANNELS, notice("C-0000000c", "3", K2)] : GENESIS_CHANNELS;
    if (b) {
      approve(L.put("witness.channels", K1, { channels: before }, { key: a }));
      L.wait(DAY + MIN);
    }
    const stage = L.put(
      "secret.stage",
      K1,
      { secret: "notify_address", value_id: "v_report", fingerprint: "4".repeat(64) },
      { key: a },
    );
    approve(stage);
    L.wait(DAY + MIN);
    expect(decisionOf(run(L), stage)?.status).toBe("applied");
    const after = [...before, report("C-0000000d", "4")];
    for (const channels of [after, before]) {
      const p = L.put("witness.channels", K1, { channels }, { key: a });
      if (b) expect(decisionOf(run(L), p)?.status).toBe("pending");
      approve(p);
      const lock = b ? HOUR : DAY;
      const decision = decisionOf(run(L), p);
      expect(decision).toMatchObject({ cls: "root", status: "locked", lock_s: lock / 1000 });
      expect(lockRowFor("witness.channels", "root")).toBe("root.long");
      const effective = decision?.effective_at;
      if (!effective) throw new Error("Missing lock time");
      expect(decision?.apply_at).toBe(effective + 5 * MIN);
      L.wait(effective + 5 * MIN - L.t - 1000);
      expect(decisionOf(run(L), p)?.status).toBe("locked");
      L.wait(1000);
      expect(decisionOf(run(L), p)?.status).toBe("applied");
    }
  });

  it.each(["new channel", "reused id"])(
    "requires the exact address stage to have settled before the channel record (%s)",
    (mode) => {
      const { L, a } = solo();
      const stage = L.put(
        "secret.stage",
        K1,
        {
          secret: "notify_address",
          value_id: "v_hook",
          fingerprint: "4".repeat(64),
        },
        { key: a },
      );
      const hook = { ...report(mode === "new channel" ? "C-0000000d" : "C-0000000a", "4"), role: "alarm" };
      const before = mode === "new channel" ? GENESIS_CHANNELS : GENESIS_CHANNELS.slice(1);
      const channels = [...before, hook];
      const at = decisionOf(run(L), stage)?.apply_at;
      if (!at) throw new Error("Missing stage settlement");
      const early = L.put("witness.channels", K1, { channels }, { key: a, lm: at - 1000, refused: true });
      const ready = L.put("witness.channels", K1, { channels }, { key: a, lm: at });
      L.wait(2 * DAY);
      const s = run(L);
      expect(reasonOf(s, early)).toBe("bad_body");
      expect(decisionOf(s, ready)).toMatchObject({ cls: "root", status: "applied" });
    },
  );

  it("adds a Pager email immediately with one signature", () => {
    const { L, a } = solo();
    const next = [...GENESIS_CHANNELS, alarm("C-0000000c", "3")];
    const p = L.put("witness.channels", K1, { channels: next }, { key: a });
    const s = run(L);
    expect(decisionOf(s, p)).toMatchObject({ cls: "loud", lock_s: 0, status: "applied" });
    expect(s.witness_records.channels?.map((c) => c.channel_id)).toEqual(["C-0000000a", "C-0000000b", "C-0000000c"]);
  });

  it("is root with the 24-hour solo lock to add a notice channel, change a confirmation address, or remove a channel", () => {
    const sets: Chan[][] = [
      [...GENESIS_CHANNELS, notice("C-0000000c", "3", K1)],
      [...GENESIS_CHANNELS, { ...alarm("C-0000000c", "3"), role: "report" }],
      [...GENESIS_CHANNELS, report("C-0000000d", "4")],
      [...GENESIS_CHANNELS, { ...report("C-0000000d", "4"), role: "alarm", format: "chat" }],
      [alarm("C-0000000a", "1"), notice("C-0000000b", "9", K1, true)],
      [alarm("C-0000000a", "1"), notice("C-0000000b", "2", K1)],
      [alarm("C-0000000c", "3"), notice("C-0000000b", "2", K1, true)],
    ];
    for (const channels of sets) {
      const { L, a } = solo();
      if (channels.some((c) => c.kind === "webhook")) {
        L.put(
          "secret.stage",
          K1,
          { secret: "notify_address", value_id: "v_hook", fingerprint: "4".repeat(64) },
          { key: a },
        );
        L.wait(DAY + MIN);
      }
      const p = L.put("witness.channels", K1, { channels }, { key: a });
      const s = run(L);
      expect(decisionOf(s, p), JSON.stringify(channels)).toMatchObject({
        cls: "root",
        lock_s: 86_400,
        status: "locked",
      });
      expect(s.witness_records.channels?.map((c) => c.fp)).toEqual(["1".repeat(64), "2".repeat(64)]);
    }
  });

  it("starts root when genesis sealed no channels, since the set adds a notice channel", () => {
    const { L, a } = solo({});
    const p = L.put("witness.channels", K1, { channels: GENESIS_CHANNELS }, { key: a });
    expect(decisionOf(run(L), p)).toMatchObject({ cls: "root", lock_s: 86_400 });
  });

  it("refuses a set with no alarm channel; one is enough", () => {
    const { L, a } = solo();
    const none = L.put(
      "witness.channels",
      K1,
      { channels: [notice("C-0000000b", "2", K1, true)] },
      {
        key: a,
        refused: true,
      },
    );
    expect(reasonOf(run(L), none)).toBe("channels_no_alarm");
  });

  it("refuses a set that leaves a confirmed keeper without a notice channel", () => {
    const { L, a } = twoKeepers();
    const p = L.put(
      "witness.channels",
      K1,
      { channels: [...GENESIS_CHANNELS, alarm("C-0000000c", "3")] },
      {
        key: a,
        refused: true,
      },
    );
    expect(reasonOf(run(L), p)).toBe("channels_notice_missing");
    const withK2 = L.put(
      "witness.channels",
      K1,
      { channels: [...GENESIS_CHANNELS, notice("C-0000000c", "3", K2, true)] },
      { key: a },
    );
    expect(decisionOf(run(L), withK2)).toMatchObject({ cls: "root", status: "pending" });
  });

  it("refuses a new notice channel for someone who is not a keeper, and malformed sets", () => {
    const { L, a } = solo();
    const stranger = L.put(
      "witness.channels",
      K1,
      { channels: [...GENESIS_CHANNELS, notice("C-0000000c", "3", K2)] },
      {
        key: a,
        refused: true,
      },
    );
    expect(reasonOf(run(L), stranger)).toBe("channels_unknown_keeper");
    for (const channels of [
      [...GENESIS_CHANNELS, { ...alarm("C-0000000c", "3"), address: "x@example.test" }],
      [...GENESIS_CHANNELS, alarm("C-0000000c", "1")],
      [...GENESIS_CHANNELS, notice("C-0000000c", "3", K1, true)],
      [...GENESIS_CHANNELS, { ...alarm("C-0000000c", "3"), confirm: true }],
      [...GENESIS_CHANNELS, { ...notice("C-0000000c", "3", K1), kind: "webhook" }],
    ] as Json[]) {
      const p = L.put("witness.channels", K1, { channels }, { key: a, refused: true });
      expect(reasonOf(run(L), p), JSON.stringify(channels)).toBe("bad_body");
    }
  });

  it("names each keeper's confirmation address: the one marked, else their first notice channel", () => {
    const list = readChannelList([
      alarm("C-0000000a", "1"),
      notice("C-0000000b", "2", K1),
      notice("C-0000000c", "3", K1, true),
      notice("C-0000000d", "4", K2),
    ] as Json);
    expect(list).not.toBeNull();
    expect(confirmationAddress(list ?? [], K1)?.channel_id).toBe("C-0000000c");
    expect(confirmationAddress(list ?? [], K2)?.channel_id).toBe("C-0000000d");
    expect(judgeChannels(list ?? [], list ?? [], [K1, K2])).toEqual({ ok: true, cls: "loud" });
  });

  // With no channel marked `confirm`, order picks a keeper's confirmation address. Reordering
  // their notice channels moves it, so it takes the root lock even when every channel is byte-equal and only an alarm
  // channel is added.
  it("classes a reorder of a keeper's notice channels root, with or without an added alarm channel", () => {
    const a = alarm("C-0000000a", "1");
    const n1 = notice("C-0000000b", "2", K1);
    const n2 = notice("C-0000000c", "3", K1);
    const before = readChannelList([a, n1, n2] as Json) ?? [];
    const swapped = readChannelList([a, n2, n1] as Json) ?? [];
    const louder = readChannelList([a, n2, n1, alarm("C-0000000d", "4")] as Json) ?? [];
    expect(confirmationAddress(before, K1)?.channel_id).toBe("C-0000000b");
    expect(confirmationAddress(swapped, K1)?.channel_id).toBe("C-0000000c");
    expect(judgeChannels(before, swapped, [K1])).toEqual({ ok: true, cls: "root" });
    expect(judgeChannels(before, louder, [K1])).toEqual({ ok: true, cls: "root" });
    // Moving a notice channel past other roles keeps the keeper's own order: still loud.
    const moved = readChannelList([n1, n2, a, alarm("C-0000000d", "4")] as Json) ?? [];
    expect(judgeChannels(before, moved, [K1])).toEqual({ ok: true, cls: "loud" });
  });
});

describe("witness.ack", () => {
  it("is loud: six seal words for one letter date", () => {
    const { L, a } = solo();
    const p = L.put(
      "witness.ack",
      K1,
      { letter_date: "2026-10-04", seal: "abacus abbey acorn acre adage adder" },
      {
        key: a,
      },
    );
    expect(decisionOf(run(L), p)).toMatchObject({ cls: "loud", status: "applied" });
    for (const body of [
      { letter_date: "2026-02-30", seal: "abacus abbey acorn acre adage adder" },
      { letter_date: "2026-10-04", seal: "abacus abbey acorn acre adage" },
      { letter_date: "2026-10-04", seal: "abacus abbey acorn acre adage zzzzz" },
    ]) {
      const bad = L.put("witness.ack", K1, body, { key: a, refused: true });
      expect(reasonOf(run(L), bad)).toBe("bad_body");
    }
  });
});

describe("ember.drill and ember.except", () => {
  const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const drill = (L: Ledger, h: string[], startIn = 13 * HOUR, minutes = 30): Record<string, Json> => ({
    h,
    principal_arn_sha256: "c".repeat(64),
    not_before: iso(Math.floor((L.t + startIn) / 1000) * 1000),
    not_after: iso(Math.floor((L.t + startIn) / 1000) * 1000 + minutes * MIN),
  });

  it("a drill is quiet, bound to one principal and at most 30 minutes", () => {
    const { L, a } = solo();
    const p = L.put("ember.drill", K1, drill(L, ["1".repeat(64)]), { key: a });
    expect(decisionOf(run(L), p)).toMatchObject({ cls: "quiet", status: "locked" });
    const long = L.put("ember.drill", K1, drill(L, ["2".repeat(64)], 13 * HOUR, 31), { key: a, refused: true });
    expect(reasonOf(run(L), long)).toBe("bad_body");
    L.wait(12 * HOUR + 10 * MIN);
    expect(run(L).witness_records.drills).toHaveLength(1);
  });

  it("does not charge a pending drill against the rate after it is withdrawn", () => {
    const { L, a } = twoKeepers();
    const h = ["3".repeat(64)];
    const first = L.put("ember.drill", K1, drill(L, h), { key: a });
    L.put("withdraw", K1, Ledger.ref(first), { key: a, mailbox: true });
    const next = L.put("ember.drill", K1, drill(L, h), { key: a });
    const s = run(L);
    expect(decisionOf(s, first)?.status).toBe("withdrawn");
    expect(decisionOf(s, next)?.status).toBe("pending");
  });

  it("at most one drill per Ember per 7 days", () => {
    const { L, a } = solo();
    L.put("ember.drill", K1, drill(L, ["1".repeat(64), "2".repeat(64)]), { key: a });
    const again = L.put("ember.drill", K1, drill(L, ["2".repeat(64)], 2 * DAY), { key: a, refused: true });
    expect(reasonOf(run(L), again)).toBe("drill_rate");
    const other = L.put("ember.drill", K1, drill(L, ["3".repeat(64)], 2 * DAY), { key: a });
    expect(decisionOf(run(L), other)?.cls).toBe("quiet");
    // Seven days after the first drill's start, the Ember may be drilled again.
    L.wait(DAY);
    const later = L.put("ember.drill", K1, drill(L, ["1".repeat(64)], 6 * DAY + 13 * HOUR), { key: a });
    expect(decisionOf(run(L), later)?.cls).toBe("quiet");
  });

  it("an exception is quiet, for some Embers or all, for at most 90 days", () => {
    const { L, a } = solo();
    const p = L.put(
      "ember.except",
      K1,
      { principal_arn_sha256: "c".repeat(64), h: "all", expires: iso(L.t + 30 * DAY) },
      {
        key: a,
      },
    );
    expect(decisionOf(run(L), p)).toMatchObject({ cls: "quiet" });
    const long = L.put(
      "ember.except",
      K1,
      { principal_arn_sha256: "c".repeat(64), h: ["1".repeat(64)], expires: iso(L.t + 91 * DAY) },
      { key: a, refused: true },
    );
    expect(reasonOf(run(L), long)).toBe("bad_body");
    const some = L.put(
      "ember.except",
      K1,
      { principal_arn_sha256: "c".repeat(64), h: ["1".repeat(64)], expires: iso(L.t + 90 * DAY) },
      { key: a },
    );
    expect(decisionOf(run(L), some)?.cls).toBe("quiet");
  });
});

describe("chain.acknowledge", () => {
  it("is quiet and names one fork", () => {
    const { L, a } = solo();
    const fork = { profile: "full", run_ids: [RUN_A, "01J9Q0AAAAAAAAAAAAAAAAAAAA"] };
    const p = L.put("chain.acknowledge", K1, { fork, reason: "Two scanners during a move" }, { key: a });
    expect(decisionOf(run(L), p)).toMatchObject({ cls: "quiet", status: "locked" });
    L.wait(12 * HOUR + 10 * MIN);
    expect(run(L).witness_records.acknowledged_forks).toEqual([fork]);
    const same = L.put(
      "chain.acknowledge",
      K1,
      { fork: { profile: "full", run_ids: [RUN_A, RUN_A] }, reason: "x" },
      { key: a, refused: true },
    );
    expect(reasonOf(run(L), same)).toBe("bad_body");
  });
});

describe("an ended quiet kind leaves witness_records", () => {
  const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const bodies = (L: Ledger): [string, Record<string, Json>, keyof FoldState["witness_records"]][] => {
    const start = Math.floor((L.t + 13 * HOUR) / 1000) * 1000;
    return [
      ["ember.except", { principal_arn_sha256: "c".repeat(64), h: "all", expires: iso(L.t + 30 * DAY) }, "exceptions"],
      [
        "ember.drill",
        {
          h: ["1".repeat(64)],
          principal_arn_sha256: "c".repeat(64),
          not_before: iso(start),
          not_after: iso(start + 30 * MIN),
        },
        "drills",
      ],
      [
        "chain.acknowledge",
        { fork: { profile: "full", run_ids: [RUN_A, "01J9Q0AAAAAAAAAAAAAAAAAAAA"] }, reason: "Two scanners" },
        "acknowledged_forks",
      ],
    ];
  };

  it("a revoke of an applied ember.except, ember.drill or chain.acknowledge removes its effect", () => {
    for (const i of [0, 1, 2]) {
      const { L, a } = solo();
      const [kind, body, field] = bodies(L)[i] as [string, Record<string, Json>, keyof FoldState["witness_records"]];
      const p = L.put(kind, K1, body, { key: a });
      L.wait(12 * HOUR + 10 * MIN);
      const before = run(L);
      expect(decisionOf(before, p)?.status).toBe("applied");
      expect(before.witness_records[field]).toHaveLength(1);
      const end = L.put("revoke", K1, Ledger.ref(p), { key: a, link: "anchor" });
      const after = run(L);
      expect(reasonOf(after, end)).toBeUndefined();
      expect(decisionOf(after, p)?.status).toBe("ended");
      expect(after.witness_records[field]).toEqual([]);
    }
  });

  it("removing a keeper as compromised removes the quiet effects they authored", () => {
    const { L, a, b } = twoKeepers();
    const placed = bodies(L).map(([kind, body]) => L.put(kind, K2, body, { key: b }));
    for (const p of placed) L.put("approve", K1, Ledger.ref(p), { key: a });
    L.wait(12 * HOUR + 10 * MIN);
    const before = run(L);
    for (const p of placed) expect(decisionOf(before, p)?.status).toBe("applied");
    expect(before.witness_records.exceptions).toHaveLength(1);
    L.put("keeper.remove", K1, { keeper_id: K2, reason: "compromised" }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    const after = run(L);
    for (const p of placed) expect(decisionOf(after, p)?.status).toBe("ended");
    expect(after.witness_records.exceptions).toEqual([]);
    expect(after.witness_records.drills).toEqual([]);
    expect(after.witness_records.acknowledged_forks).toEqual([]);
  });
});

describe("the cluster kinds", () => {
  function enrolled(uids: readonly string[]) {
    const t = twoKeepers();
    for (const uid of uids) {
      const p = t.L.put("cluster.enrol", K1, enrolFields(uid), { key: t.a });
      t.L.put("approve", K2, Ledger.ref(p), { key: t.b });
    }
    t.L.wait(DAY + 10 * MIN);
    return t;
  }

  it("keeps the signed genesis readers in order and applies duplicate, rekey and unenrol rules to them", () => {
    const clusters = [
      enrolFields(UID1, { mac_key_arn: keyArn(UID3) }),
      enrolFields(UID2, { mac_key_arn: keyArn(UID3) }),
    ];
    const { L, a } = solo({ clusters });
    expect(run(L).witness_records.clusters).toEqual(clusters);
    const duplicate = L.put("cluster.enrol", K1, enrolFields(UID1), { key: a, refused: true });
    const spki = p256();
    L.put("cluster.rekey", K1, { uid: UID1, sign_key_arn: keyArn(UID2), spki }, { key: a });
    L.wait(2 * DAY);
    const retired = L.put("cluster.unenrol", K1, { uid: [UID2], reason: "retired" }, { key: a, link: "anchor" });
    const s = run(L);
    expect(reasonOf(s, duplicate)).toBe("cluster_enrolled");
    expect(decisionOf(s, retired)?.status).toBe("applied");
    expect(s.witness_records.clusters).toEqual([{ ...clusters[0], sign_key_arn: keyArn(UID2), spki }]);
  });

  it("enrol and rekey are root; an enrolled cluster cannot be enrolled twice, an unknown one not rekeyed", () => {
    const { L, a, b } = enrolled([UID1]);
    let s = run(L);
    expect(s.witness_records.clusters.map((c) => c.uid)).toEqual([UID1]);
    const twice = L.put("cluster.enrol", K1, enrolFields(UID1), { key: a, refused: true });
    expect(reasonOf(run(L), twice)).toBe("cluster_enrolled");
    const unknown = L.put(
      "cluster.rekey",
      K1,
      { uid: UID2, sign_key_arn: keyArn(UID2), spki: p256() },
      {
        key: a,
        refused: true,
      },
    );
    expect(reasonOf(run(L), unknown)).toBe("cluster_unknown");
    const spki = p256();
    const rekey = L.put(
      "cluster.rekey",
      K1,
      { uid: UID1, sign_key_arn: keyArn(UID1), spki },
      {
        key: a,
      },
    );
    L.put("approve", K2, Ledger.ref(rekey), { key: b });
    expect(decisionOf(run(L), rekey)).toMatchObject({ cls: "root", lock_s: 0, status: "applied" });
    L.wait(DAY + 10 * MIN);
    s = run(L);
    expect(s.witness_records.clusters[0]?.spki).toBe(spki);
  });

  it("refuses an enrolment whose ARN does not name its account, region and cluster", () => {
    const { L, a } = twoKeepers();
    const bad = L.put(
      "cluster.enrol",
      K1,
      enrolFields(UID1, { arn: "arn:aws:eks:eu-west-1:999999999999:cluster/c-1" }),
      { key: a, refused: true },
    );
    expect(reasonOf(run(L), bad)).toBe("bad_body");
    const age = L.put("cluster.enrol", K1, enrolFields(UID1, { max_age_minutes: 59 }), { key: a, refused: true });
    expect(reasonOf(run(L), age)).toBe("bad_body");
  });

  it("unenrol is a stand-down: one keeper, at once, at most two clusters per keeper per 24 hours unless cosigned", () => {
    const { L, a, b } = enrolled([UID1, UID2, UID3]);
    const one = L.put(
      "cluster.unenrol",
      K1,
      { uid: [UID1, UID2], reason: "decommissioned" },
      { key: a, link: "anchor" },
    );
    let s = run(L);
    expect(decisionOf(s, one)).toMatchObject({ cls: "standdown", status: "applied" });
    expect(s.witness_records.clusters.map((c) => c.uid)).toEqual([UID3]);
    const third = L.put(
      "cluster.unenrol",
      K1,
      { uid: [UID3], reason: "decommissioned" },
      {
        key: a,
        link: "anchor",
        refused: true,
      },
    );
    expect(reasonOf(run(L), third)).toBe("unenrol_cap");
    const three = L.put(
      "cluster.unenrol",
      K1,
      { uid: [UID1, UID2, UID3], reason: "x" },
      {
        key: a,
        link: "anchor",
        refused: true,
      },
    );
    expect(reasonOf(run(L), three)).toBe("bad_body");
    const cosigned = L.put(
      "cluster.unenrol",
      K1,
      { uid: [UID3], reason: "decommissioned" },
      {
        key: a,
        cosig: b,
        link: "anchor",
      },
    );
    s = run(L);
    expect(decisionOf(s, cosigned)?.status).toBe("applied");
    expect(s.witness_records.clusters).toEqual([]);
    expect(s.standdowns.find((x) => x.body_sha256 === cosigned.body_sha256)?.countermandable).toBe(false);
  });

  it("the cap counts per keeper and lapses after 24 hours", () => {
    const { L, a, b } = enrolled([UID1, UID2, UID3]);
    L.put("cluster.unenrol", K1, { uid: [UID1, UID2], reason: "x" }, { key: a, link: "anchor" });
    const other = L.put("cluster.unenrol", K2, { uid: [UID3], reason: "x" }, { key: b, link: "anchor" });
    expect(decisionOf(run(L), other)?.status).toBe("applied");
  });

  it("another keeper's countermand within 24 hours restores the enrolment at once; the author's own does not", () => {
    const { L, a, b } = enrolled([UID1, UID2]);
    const sd = L.put("cluster.unenrol", K1, { uid: [UID1], reason: "suspect" }, { key: a, link: "anchor" });
    expect(run(L).witness_records.clusters.map((c) => c.uid)).toEqual([UID2]);
    const own = L.put("countermand", K1, Ledger.ref(sd), { key: a, link: "anchor", refused: true });
    expect(reasonOf(run(L), own)).toBe("own_standdown");
    L.put("countermand", K2, Ledger.ref(sd), { key: b, link: "anchor" });
    const s = run(L);
    expect(s.witness_records.clusters.map((c) => c.uid).sort()).toEqual([UID1, UID2].sort());
    const twice = L.put("countermand", K2, Ledger.ref(sd), { key: b, link: "anchor", refused: true });
    expect(reasonOf(run(L), twice)).toBe("already_countermanded");
  });
});

describe("trust data gains duties (C21)", () => {
  const withDuties = (duties: Json): ReturnType<typeof ownTrust> => ({ ...ownTrust(), duties: { v: 1, duties } });
  const RUN = { id: "D-RUN-OVERDUE", scenario: "silence/scanner-suspended", codes: ["RUN_OVERDUE"] };
  const K = { adopted: "a".repeat(64), next: "a".repeat(64) };

  it("removing a duty widens, so adoption waits the root.long lock", () => {
    const d = trustDelta(withDuties([RUN]), withDuties([]), K);
    expect(d.widens).toBe(true);
    expect(d.items).toEqual([{ file: "duties", change: "duty_removed", subject: "D-RUN-OVERDUE" }]);
  });

  it("dropping a code or moving a duty to another scenario widens; adding one narrows", () => {
    const fewer = trustDelta(withDuties([{ ...RUN, codes: ["RUN_OVERDUE", "RUN_SILENT"] }]), withDuties([RUN]), K);
    expect(fewer.items.map((i) => i.change)).toEqual(["duty_weakened"]);
    expect(fewer.widens).toBe(true);
    const moved = trustDelta(withDuties([RUN]), withDuties([{ ...RUN, scenario: "silence/other" }]), K);
    expect(moved.widens).toBe(true);
    const added = trustDelta(withDuties([]), withDuties([RUN]), K);
    expect(added).toEqual({
      widens: false,
      items: [{ file: "duties", change: "duty_added", subject: "D-RUN-OVERDUE" }],
    });
    const more = trustDelta(withDuties([RUN]), withDuties([{ ...RUN, codes: ["RUN_OVERDUE", "RUN_SILENT"] }]), K);
    expect(more).toEqual({
      widens: false,
      items: [{ file: "duties", change: "duty_strengthened", subject: "D-RUN-OVERDUE" }],
    });
  });

  it("a malformed duty manifest cannot be compared, and widens", () => {
    for (const duties of [[{ ...RUN, codes: [] }], [{ ...RUN, id: "run" }], [RUN, RUN], [{ ...RUN, extra: 1 }]]) {
      expect(trustDelta(ownTrust(), withDuties(duties as Json), K).widens, JSON.stringify(duties)).toBe(true);
    }
  });
});

describe("secret.stage folds", () => {
  const stage = (secret: string, fp: string): Record<string, Json> => ({
    secret,
    value_id: `v_${fp}`,
    fingerprint: fp.repeat(64),
  });

  it("is access with the 24-hour lock, and only an applied stage reaches secret_records, by fingerprint", () => {
    const { L, a } = solo();
    const p = L.put("secret.stage", K1, stage("notify_address", "5"), { key: a });
    const early = run(L);
    expect(decisionOf(early, p)?.cls).toBe("access");
    expect(early.secret_records.stages).toEqual([]);
    L.wait(DAY + 10 * MIN);
    const s = run(L);
    expect(decisionOf(s, p)?.status).toBe("applied");
    expect(s.secret_records.stages).toEqual([
      {
        secret: "notify_address",
        value_id: "v_5",
        fingerprint: "5".repeat(64),
        target: { pod: "scanner", secret: "wardensec-push-staged", key: "notify_address" },
        by: p.body_sha256,
      },
    ]);
    // Staging a value adds no channel.
    expect(s.witness_records.channels?.map((c) => c.channel_id)).toEqual(["C-0000000a", "C-0000000b"]);
  });

  it("refuses a stage of anything but its three secrets", () => {
    const { L, a } = solo();
    const p = L.put("secret.stage", K1, stage("slack_token", "6"), { key: a });
    expect(reasonOf(run(L), p)).toBe("bad_body");
  });
});
