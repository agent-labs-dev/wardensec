import { describe, expect, it } from "vitest";
import { etagOf } from "../../testing/__fixtures__/awslite-bucket.js";
import {
  ACCOUNT,
  BE,
  b64u,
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
  UP,
  UV,
  WITNESS_ACCOUNT,
} from "../../testing/authority-ledger.js";
import { defendView } from "../project.js";
import { FOLD_REFUSALS, type FoldInput, type FoldState, fold, stateText } from "./fold.js";
import { GENESIS_CLAIM_KEY } from "./genesis-claim.js";
import { exceptionHashes } from "./kinds/exceptions.js";
import { valueSha256 } from "./policykeys.js";
import { recoveryCommitment } from "./regenesis.js";
import type { Json } from "./strictjson.js";
import { type HubVersion, MAX_MAILBOX_OBJECTS, walkObjects } from "./walk.js";

// The fold core: classification of what the reader listed, the accepted chain, strays, tampering, the mailbox merge,
// quorum, locks, stand-downs, freezes and the key-class assertion rules. Records are built and signed the way a key and
// the notary build them (src/testing/authority-ledger.ts) and folded from the listing.

const K1 = keeperId(1);
const K2 = keeperId(2);
const K3 = keeperId(3);

function run(L: Ledger, now = L.now(), over: Partial<FoldInput> = {}): FoldState {
  const s = fold(L.input(over), now);
  for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
  return s;
}

it.each(["hub", "mailbox"] as const)("does not skip an invalid %s row during direct replay", (source) => {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const input = L.input();
  const first = L.hub[0];
  if (!first) throw new Error("missing genesis fixture");
  expect(fold(input, L.now()).degraded).toBeNull();
  const row = { ...first, lm: -1 };
  const partial = source === "hub" ? { ...input, hub: [...L.hub, row] } : { ...input, mailbox: [row] };
  expect(fold(partial, L.now())).toMatchObject({ degraded: "unread", head: null });
});

const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });

function fingerprint(k: Key): string {
  return hex(Buffer.from(k.spki, "base64url"));
}

function invite(L: Ledger, by: Key, who: string, o: Parameters<Ledger["put"]>[3] = {}): Placed {
  const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
  return L.put("keeper.invite", by.keeper, { person: person(who), expires }, { key: by, ...o });
}

/** Genesis with `K1`, then `K2` invited, accepted and confirmed, each past its lock. */
function twoKeepers(k2Keys = 1, notice_hold = false) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, { signing: { notice_hold } });
  const inv = invite(L, a, K2);
  L.wait(DAY + 10 * MIN);
  const bs = Array.from({ length: k2Keys }, () => newKey(K2));
  const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), bs);
  L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: bs.map(fingerprint) }, { key: a });
  L.wait(3 * DAY + 10 * MIN);
  return { L, a, b: bs[0] as Key, bs };
}

describe("classification: what the reader listed", () => {
  it("lists strays by fixed reason, never walks them, and keeps walking past them", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const base = L.hub[0] as HubVersion;
    const junk = (key: string, over: Partial<HubVersion> = {}): HubVersion => ({
      ...base,
      key,
      version_id: `j-${key}`,
      lm: L.t + 30 * S,
      ...over,
    });
    L.hub.push(
      junk("notes.txt"),
      junk("r/000000000050.json", { etag: '"abc-2"' }),
      junk("r/000000000051.json", { storage_class: "GLACIER" }),
      junk("r/000000000052.json", { size: 300 * 1024 }),
      junk("r/000000000053.json", { bytes: new TextEncoder().encode("{}") }),
    );
    const inv = invite(L, a, K2);
    const s = run(L);
    expect(s.strays.map((x) => x.reason).sort()).toEqual(
      ["bad_key", "multipart", "storage_class", "too_large", "wrong_version"].sort(),
    );
    expect(s.alarms.filter((x) => x.code === "AUTHORITY_STRAY")).toHaveLength(5);
    expect(s.degraded).toBeNull();
    expect(s.head?.seq).toBe(inv.seq);
    expect(decisionOf(s, inv)?.status).toBe("locked");
  });

  it("recognizes only the two immutable claim listings and reports mutations", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const base = L.hub[0] as HubVersion;
    const claim = { ...base, key: GENESIS_CLAIM_KEY, bytes: null, size: 9, etag: etagOf(Buffer.from('"stopped"')) };
    L.hub.splice(0, 1, claim);
    expect(run(L).strays).toEqual([]);
    L.hub.unshift(base);
    expect(run(L).strays).toMatchObject([{ reason: "invalid_claim" }]);
    const founded = { ...claim, etag: etagOf(Buffer.from('"genesis"')) };
    for (const [over, reason] of [
      [{ key: `${GENESIS_CLAIM_KEY}.bak` }, "bad_key"],
      [{ size: 10 }, "invalid_claim"],
      [{ version_id: "null" }, "invalid_claim"],
      [{ etag: etagOf(Buffer.from('"unknown"')) }, "invalid_claim"],
      [{ storage_class: "GLACIER" }, "storage_class"],
      [{ etag: '"abc-2"' }, "multipart"],
    ] as const) {
      L.hub[1] = { ...founded, ...over };
      expect(run(L).strays).toMatchObject([{ reason }]);
    }
    L.hub[1] = { ...claim, delete_marker: true };
    expect(run(L).tampered).toMatchObject([{ reason: "delete_marker" }]);
  });

  it("names extra versions and delete markers as tampering, reads the oldest version, and extends a lock", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const inv = invite(L, a, K2);
    const untouched = run(L, L.now(2 * DAY));
    expect(decisionOf(untouched, inv)?.status).toBe("applied");
    const g = L.hub[0] as HubVersion;
    // A second version of the invite and a delete marker on it, both inside its 1-hour lock. (Tampering with
    // position 0 itself fails the genesis check: genesis.test.ts.)
    L.hub.push({ ...g, key: "r/000000000001.json", version_id: "later", lm: inv.lm + 10 * MIN, bytes: null });
    L.hub.push({ ...g, key: "r/000000000001.json", version_id: "dm", lm: inv.lm + 20 * MIN, delete_marker: true });
    const s = run(L, L.now(DAY));
    expect(s.tampered.map((t) => t.reason).sort()).toEqual(["delete_marker", "extra_version"]);
    expect(s.alarms.filter((x) => x.code === "AUTHORITY_TAMPERED").map((x) => x.seq)).toEqual([1, 1]);
    expect(s.install).not.toBeNull();
    const d = decisionOf(s, inv);
    expect(d?.status).toBe("locked");
    expect(d?.effective_at).toBe(inv.lm + 20 * MIN + DAY);
  });

  it("degrades on an unread list, a flood and an unfetchable record", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    expect(run(L, L.now(), { hub: null }).degraded).toBe("unread");
    expect(run(L, L.now(), { mailbox: null }).alarms.map((x) => x.code)).toContain("AUTHORITY_UNREAD");
    const many = Array.from({ length: MAX_MAILBOX_OBJECTS + 1 }, (_, i) => ({
      ...(L.hub[0] as HubVersion),
      key: `m${i}`,
    }));
    const flooded = run(L, L.now(), { mailbox: many });
    expect(flooded.degraded).toBe("flood");
    expect(flooded.alarms.map((x) => x.code)).toContain("AUTHORITY_FLOOD");
  });

  it("holds every lock in a degraded fold, while restraint still applies", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const inv = invite(L, a, K2);
    const freeze = L.put(
      "credential.freeze",
      K1,
      { credential_id: a.credential_id, reason: "lost" },
      { key: a, link: "anchor" },
    );
    L.put("keeper.invite", K1, {}, { key: a, refused: true });
    (L.hub[3] as { bytes: Uint8Array | null }).bytes = null;
    const s = run(L, L.now(3 * DAY));
    expect(s.degraded).toBe("unfetchable");
    expect(s.alarms.find((x) => x.code === "AUTHORITY_UNFETCHABLE")?.seq).toBe(3);
    expect(decisionOf(s, inv)?.status).toBe("locked");
    expect(decisionOf(s, freeze)?.status).toBe("applied");
    expect(s.head?.seq).toBe(2);
  });

  it("awaits genesis on an empty bucket and refuses a position 0 that is not a genesis", () => {
    const empty = new Ledger();
    const s = run(empty);
    expect(s.status).toBe("awaiting_genesis");
    expect(s.alarms.map((x) => x.code)).toEqual(["AUTHORITY_AWAITING_GENESIS"]);
    const L = new Ledger();
    L.genesisHash = "e".repeat(64);
    invite(L, newKey(K1), K2, { link: "none" });
    const m = run(L);
    expect(m.degraded).toBe("genesis_mismatch");
    expect(m.alarms.map((x) => x.code)).toContain("AUTHORITY_GENESIS_MISMATCH");
  });

  it("walkObjects returns unread for junk listings", () => {
    const w = walkObjects(
      [{ key: 5, version_id: null, lm: -1 } as unknown as HubVersion, null as unknown as HubVersion],
      [],
    );
    expect(w.hub).toEqual([]);
    expect(w.degraded).toBe("unread");
  });
});

describe("the accepted chain", () => {
  it("founds the roster from genesis and accepts a record linked to the head", () => {
    const L = new Ledger();
    const a = newKey(K1);
    // Genesis proposes no quorum table; its configured quorums are those of a census of one.
    const g = L.genesis([a]);
    const inv = invite(L, a, K2);
    const s = run(L);
    expect(s.status).toBe("folded");
    expect(s.install?.genesis_hash).toBe(g.hash);
    expect(s.epoch_root).toBe(g.hash);
    expect(s.quorums.access).toBe(1);
    expect(s.roster.keepers.map((k) => k.keeper_id)).toEqual([K1]);
    expect(s.head).toEqual({ seq: inv.seq, hash: inv.hash });
    const d = decisionOf(s, inv);
    expect(d).toMatchObject({ cls: "root", need: 1, solo: true, lock_s: 3_600, status: "locked" });
  });

  it("a regenesis claim its hub gate refuses keeps its place: records linked after it still link", () => {
    const code = "QRSTUVWXYZ234567ABCDEFGH";
    const signed = recoveryCommitment(code) as string;
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], { quiet: 1, access: 1, root: 1, defend: 1 }, { recovery: { lock_days: 7, commitment: signed } });
    L.recovery = signed;
    const claim = L.regenesis(code, [newKey(keeperId(9))]);
    const inv = invite(L, a, K2);
    const after = run(L);
    expect(after.head).toEqual({ seq: inv.seq, hash: inv.hash });
    const readings: ReadonlyArray<string | null | "unread"> = [null, "f".repeat(64), "unread"];
    for (const recovery of readings) {
      const s = run(L, L.now(), { commitments: { ...L.input().commitments, recovery } });
      expect(s.head).toEqual(after.head);
      expect(s.refused.map((r) => [r.body_sha256, r.kind])).toEqual([[claim.body_sha256, "regenesis"]]);
      expect(decisionOf(s, inv)?.status).toBe("locked");
      expect(s.roster).toEqual(after.roster);
    }
  });

  it("refuses a stale link, keeps it out of the chain, and keeps walking", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const g = L.genesis([a]);
    const one = invite(L, a, K2);
    const stale = invite(L, a, K3, { link: { prev: g }, refused: true });
    const next = L.put(
      "credential.freeze",
      K1,
      { credential_id: a.credential_id, reason: "lost" },
      { key: a, link: "anchor" },
    );
    const s = run(L);
    expect(reasonOf(s, stale)).toBe("bad_prev");
    expect(s.head?.seq).toBe(next.seq);
    expect(decisionOf(s, one)?.status).toBe("locked");
    expect(decisionOf(s, next)?.status).toBe("applied");
  });

  it("refuses a replay and a body refused before, by body hash", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const once = invite(L, a, K2);
    // The same envelope stored again at the next key.
    const raw = once.raw.toString("utf8").replace(`"seq":${once.seq}`, `"seq":${(once.seq ?? 0) + 1}`);
    const again = { ...(L.hub[1] as HubVersion), key: "r/000000000002.json", lm: L.t + MIN, bytes: Buffer.from(raw) };
    L.hub.push(again);
    const s = run(L);
    expect(s.refused.map((r) => r.reason)).toEqual(["replay"]);
    const L2 = new Ledger();
    const a2 = newKey(K1);
    L2.genesis([a2]);
    const bad = L2.put(
      "credential.freeze",
      K1,
      { credential_id: a2.credential_id, reason: "nope" },
      {
        key: a2,
        link: "anchor",
        refused: true,
      },
    );
    const raw2 = bad.raw.toString("utf8").replace('"seq":1', '"seq":2');
    L2.hub.push({ ...(L2.hub[1] as HubVersion), key: "r/000000000002.json", lm: L2.t + MIN, bytes: Buffer.from(raw2) });
    expect(run(L2).refused.map((r) => r.reason)).toEqual(["bad_body", "refused_before"]);
  });

  it("refuses a foreign instance, a wrong epoch root, a record outside its window and a kind not in this kernel", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const foreign = invite(L, a, K2, { header: { instance_id: "other" }, refused: true });
    const epoch = invite(L, a, K2, { header: { epoch_root: "f".repeat(64) }, refused: true });
    const late = invite(L, a, K2, { created: L.t - HOUR, refused: true });
    // The kernel holds people.set and secret.stage; a defend.order with no subtype is outside it (only night watch is
    // in).
    const people = L.put(
      "defend.order",
      K1,
      { name: "slack_bot_token", fingerprint: "c".repeat(64) },
      {
        key: a,
        refused: true,
      },
    );
    const s = run(L);
    expect([foreign, epoch, late, people].map((p) => reasonOf(s, p))).toEqual([
      "foreign_instance",
      "wrong_epoch",
      "outside_window",
      "kind_not_in_kernel",
    ]);
  });
});

describe("the mailbox merge", () => {
  it("applies a floating record from the mailbox, refuses an exact one there, and skips its drained copy", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const b = newKey(K1);
    L.genesis([a, b]);
    const exact = invite(L, a, K2, { mailbox: true, link: "prev" });
    const drop = L.put(
      "credential.freeze",
      K1,
      { credential_id: b.credential_id, reason: "lost" },
      { key: a, mailbox: true },
    );
    let s = run(L);
    expect(reasonOf(s, exact)).toBe("link_kind_mismatch");
    expect(s.freezes).toMatchObject([{ credential_id: b.credential_id, by: K1, in_force: true }]);
    expect(s.mailbox_seen).toBe(2);
    expect(s.head?.seq).toBe(0);
    const drained = L.drain(drop);
    s = run(L);
    expect(s.head?.seq).toBe(drained.seq);
    expect(s.freezes).toHaveLength(1);
    expect(s.refused.map((r) => r.reason)).toEqual(["link_kind_mismatch"]);
  });

  it("refuses a drained copy whose signature differs from the mailbox record's", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const b = newKey(K1);
    L.genesis([a, b]);
    const drop = L.put(
      "credential.freeze",
      K1,
      { credential_id: b.credential_id, reason: "lost" },
      { key: a, mailbox: true },
    );
    const env = JSON.parse(drop.raw.toString("utf8")) as Record<string, Json>;
    const forged = Buffer.from(
      JSON.stringify({
        ...env,
        seq: 1,
        sig: { ...(env.sig as Record<string, Json>), signature: b64u("x".repeat(70)) },
      }),
    );
    L.hub.push({
      ...(L.hub[0] as HubVersion),
      key: "r/000000000001.json",
      lm: L.t + MIN,
      bytes: forged,
      size: forged.length,
    });
    const s = run(L);
    expect(s.refused.map((r) => r.reason)).toEqual(["replay"]);
    expect(s.head?.seq).toBe(0);
  });

  it("folds the same state whatever order the reader listed the objects in", () => {
    const { L, a, b } = twoKeepers();
    const inv = invite(L, a, K3);
    L.put("veto", K2, { ...Ledger.ref(inv), reason: "Not now." }, { key: b, mailbox: true });
    const one = stateText(run(L));
    const shuffled = run(L, L.now(), { hub: [...L.hub].reverse(), mailbox: [...L.mailbox].reverse() });
    expect(stateText(shuffled)).toBe(one);
  });
});

describe("quorum, approvals and locks", () => {
  it("brings a second keeper in: a solo invite waits 1 hour, a confirm that raises the census takes effect at once", () => {
    const { L, b } = twoKeepers();
    const s = run(L);
    expect(s.roster.keepers.map((k) => [k.keeper_id, k.state])).toEqual([
      [K1, "confirmed"],
      [K2, "confirmed"],
    ]);
    const confirm = s.decisions.find((d) => d.kind === "keeper.confirm");
    expect(confirm).toMatchObject({ lock_s: 0, status: "applied", subject: K2 });
    expect(s.roster.keepers[1]?.credentials[0]?.credential_id).toBe(b.credential_id);
  });

  it("needs a second keeper for root, counts an approval, and refuses self-approval", () => {
    const { L, a, b } = twoKeepers();
    const inv = invite(L, a, K3);
    const self = L.put("approve", K1, Ledger.ref(inv), { key: a, refused: true });
    let s = run(L);
    expect(decisionOf(s, inv)).toMatchObject({ need: 2, solo: false, status: "pending", counted: [K1] });
    expect(reasonOf(s, self)).toBe("self_approval");
    const ok = L.put("approve", K2, Ledger.ref(inv), { key: b });
    s = run(L);
    expect(decisionOf(s, inv)).toMatchObject({ status: "applied", counted: [K1, K2], active_ms: ok.lm, lock_s: 0 });
    L.wait(MIN);
    expect(decisionOf(run(L), inv)?.status).toBe("applied");
  });

  it("frees all five pending slots after withdrawals, including a blanket withdrawal", () => {
    const { L, a } = twoKeepers();
    const batch = Array.from({ length: 5 }, (_, i) => invite(L, a, keeperId(i + 3)));
    const full = invite(L, a, keeperId(8), { refused: true });
    expect(reasonOf(run(L), full)).toBe("pending_cap");
    L.put("withdraw", K1, { all_waiting: true }, { key: a, mailbox: true });
    const next = invite(L, a, keeperId(8));
    const s = run(L);
    for (const inv of batch) expect(decisionOf(s, inv)?.status).toBe("withdrawn");
    expect(decisionOf(s, next)?.status).toBe("pending");
  });

  it("rechecks the remaining keeper when two removals mature in the same fold", () => {
    const { L, a, b } = twoKeepers();
    const first = L.put("keeper.remove", K1, { keeper_id: K2, reason: "left" }, { key: a });
    const second = L.put("keeper.remove", K2, { keeper_id: K1, reason: "left" }, { key: b });
    const pending = run(L);
    for (const x of [first, second]) expect(decisionOf(pending, x)?.status).toBe("locked");
    L.wait(4 * DAY);
    const after = run(L);
    expect(decisionOf(after, first)?.status).toBe("applied");
    expect(decisionOf(after, second)).toMatchObject({ status: "failed", failed: "last_credential" });
    expect(after.roster.keepers.filter((k) => k.state === "confirmed").map((k) => k.keeper_id)).toEqual([K1]);
    expect(after.roster.tombstoned_ids).not.toContain(a.credential_id);
  });

  it("lets the author withdraw a pending record, and nobody else", () => {
    const { L, a, b } = twoKeepers();
    const inv = invite(L, a, K3);
    const other = L.put("withdraw", K2, Ledger.ref(inv), { key: b, link: "anchor", refused: true });
    L.put("withdraw", K1, Ledger.ref(inv), { key: a, link: "anchor" });
    const s = run(L);
    expect(reasonOf(s, other)).toBe("not_author");
    expect(decisionOf(s, inv)?.status).toBe("withdrawn");
  });

  it("lets a pending record lapse after seven days without its quorum", () => {
    const { L, a, b } = twoKeepers();
    const inv = invite(L, a, K3);
    L.wait(7 * DAY + MIN);
    const late = L.put("approve", K2, Ledger.ref(inv), { key: b, refused: true });
    const s = run(L);
    expect(decisionOf(s, inv)?.status).toBe("lapsed");
    expect(reasonOf(s, late)).toBe("target_not_pending");
  });
});

describe("the veto window under a signed notice hold", () => {
  function held() {
    const { L, a, b } = twoKeepers(1, true);
    const binding = L.put(
      "witness.bind",
      K1,
      {
        account_id: WITNESS_ACCOUNT,
        region: "eu-west-1",
        checkpoint_spki: L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
        ...L.witnessKeys(),
      },
      { key: a },
    );
    L.put("approve", K2, Ledger.ref(binding), { key: b });
    L.wait(2 * HOUR);
    const target = L.put(
      "people.set",
      K1,
      { email_hmac: "d".repeat(64), display: "Reader", role: "viewer" },
      { key: a },
    );
    L.put("approve", K2, Ledger.ref(target), { key: b });
    L.wait(HOUR);
    expect(decisionOf(run(L), target)).toMatchObject({
      status: "locked",
      solo: false,
      notice_held: true,
      notice_sent: false,
      lock_s: 900,
    });
    return { L, a, b, target };
  }

  it.each(["withdraw", "all", "veto"])(
    "counts a late %s before delivery, including on replay after delivery",
    (kind) => {
      const { L, a, b, target } = held();
      const cancel =
        kind === "veto"
          ? L.put("veto", K2, { ...Ledger.ref(target), reason: "Wait." }, { key: b, mailbox: true })
          : L.put("withdraw", K1, kind === "all" ? { all_waiting: true } : Ledger.ref(target), {
              key: a,
              link: "anchor",
            });
      const expected = kind === "veto" ? "vetoed" : "withdrawn";
      expect(reasonOf(run(L), cancel)).toBeUndefined();
      expect(decisionOf(run(L), target)?.status).toBe(expected);
      L.wait(MIN);
      L.signCheckpoint({ notices: [{ record_hash: target.hash, sent_at: iso(L.t) }] });
      L.wait(HOUR);
      expect(decisionOf(run(L), target)?.status).toBe(expected);
    },
  );

  it("counts a veto until the lock measured from delivery and applies only after settlement", () => {
    const { L, b, target } = held();
    const sent = L.t;
    L.signCheckpoint({ notices: [{ record_hash: target.hash, sent_at: iso(sent) }] });
    expect(decisionOf(run(L), target)).toMatchObject({ status: "locked", effective_at: sent + 15 * MIN });
    expect(decisionOf(run(L, L.now(20 * MIN - S)), target)?.status).toBe("locked");
    expect(decisionOf(run(L, L.now(20 * MIN)), target)?.status).toBe("applied");
    L.put("veto", K2, { ...Ledger.ref(target), reason: "Wait." }, { key: b, mailbox: true, lm: sent + 15 * MIN - S });
    L.wait(HOUR);
    expect(decisionOf(run(L), target)?.status).toBe("vetoed");
  });
});

describe("stand-downs, countermand and freeze", () => {
  it.each([59, 60])("checks a solo pause withdrawal at minute %i against its signing census", (minutes) => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const pause = L.put("defend.pause", K1, { reason: "Hold." }, { key: a, link: "anchor" });
    expect(defendView(run(L), L.now()).paused).toBe(true);
    const cancel = L.put("withdraw", K1, Ledger.ref(pause), { key: a, mailbox: true, lm: pause.lm + minutes * MIN });
    L.wait(2 * HOUR);
    const s = run(L);
    const accepted = minutes < 60;
    expect(reasonOf(s, cancel)).toBe(accepted ? undefined : "target_not_pending");
    expect(decisionOf(s, pause)?.status).toBe(accepted ? "withdrawn" : "applied");
    expect(s.standdowns[0]?.withdrawals).toEqual(accepted ? [cancel.lm] : []);
    expect(defendView(s, L.now()).paused).toBe(!accepted);
  });

  it("lets a single uncosigned pause lapse at the hour in a two-keeper estate", () => {
    const { L, a } = twoKeepers();
    const pause = L.put("defend.pause", K1, { reason: "Hold." }, { key: a, link: "anchor" });
    const cancel = L.put("withdraw", K1, Ledger.ref(pause), { key: a, mailbox: true });
    expect(reasonOf(run(L), cancel)).toBe("target_not_pending");
    expect(defendView(run(L), L.now()).paused).toBe(true);
    L.wait(HOUR - MIN);
    expect(defendView(run(L), L.now()).paused).toBe(false);
  });

  it("a veto stands a locked record down; another keeper's countermand restarts its lock an hour later", () => {
    const { L, a, b } = twoKeepers();
    // A pair witness.bind waits the pair's 1-hour lock, so the veto still lands while it is locked.
    const bind = L.put(
      "witness.bind",
      K1,
      {
        account_id: WITNESS_ACCOUNT,
        region: "eu-west-1",
        checkpoint_spki: L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
        ...L.witnessKeys(),
      },
      { key: a },
    );
    L.put("approve", K2, Ledger.ref(bind), { key: b });
    const veto = L.put("veto", K2, { ...Ledger.ref(bind), reason: "Not now." }, { key: b, mailbox: true });
    let s = run(L);
    expect(decisionOf(s, bind)).toMatchObject({ status: "vetoed", restorable_until_ms: veto.lm + DAY });
    expect(s.standdowns).toMatchObject([{ kind: "veto", author: K2, countermandable: true }]);
    const own = L.put("countermand", K2, Ledger.ref(veto), { key: b, link: "anchor", refused: true });
    L.wait(DAY - HOUR);
    const cm = L.put("countermand", K1, Ledger.ref(veto), { key: a, link: "anchor" });
    s = run(L);
    expect(reasonOf(s, own)).toBe("own_standdown");
    const d = decisionOf(s, bind);
    expect(d?.status).toBe("locked");
    expect(d?.restorable_until_ms).toBeUndefined();
    expect(d?.effective_at).toBe(cm.lm + HOUR);
    const again = L.put("countermand", K1, Ledger.ref(veto), { key: a, link: "anchor", refused: true });
    L.wait(HOUR + 10 * MIN);
    s = run(L);
    expect(decisionOf(s, bind)?.status).toBe("applied");
    expect(reasonOf(s, again)).toBe("already_countermanded");
    expect(s.standdowns[0]?.countermanded_at).toBe(cm.lm);
  });

  it("a countermand after 24 hours is too late", () => {
    const { L, a, b } = twoKeepers();
    const inv = invite(L, a, K3);
    const veto = L.put("veto", K2, { ...Ledger.ref(inv), reason: "No." }, { key: b, link: "anchor" });
    L.wait(DAY + MIN);
    const cm = L.put("countermand", K1, Ledger.ref(veto), { key: a, link: "anchor", refused: true });
    const s = run(L);
    expect(reasonOf(s, cm)).toBe("window_closed");
    expect(decisionOf(s, inv)?.status).toBe("vetoed");
    // The deadline is a fact of the record. Who reads it asks its own clock whether that time has passed.
    expect(decisionOf(s, inv)?.restorable_until_ms).toBe(veto.lm + DAY);
  });

  it("I4: the keeper of a frozen key cannot countermand its freeze with a second key; it lapses after 72 hours", () => {
    const { L, a, bs } = twoKeepers(2);
    const [b1, b2] = bs as [Key, Key];
    const freeze = L.put(
      "credential.freeze",
      K1,
      { credential_id: b1.credential_id, reason: "suspect" },
      {
        key: a,
        link: "anchor",
      },
    );
    let s = run(L);
    expect(decisionOf(s, freeze)?.cls).toBe("standdown");
    expect(s.freezes).toMatchObject([{ credential_id: b1.credential_id, owner: K2, by: K1, in_force: true }]);
    const mine = L.put("countermand", K2, Ledger.ref(freeze), { key: b2, link: "anchor", refused: true });
    const author = L.put("countermand", K1, Ledger.ref(freeze), { key: a, link: "anchor", refused: true });
    const frozenSigns = invite(L, b1, K3, { refused: true });
    const repeat = L.put(
      "credential.freeze",
      K1,
      { credential_id: b1.credential_id, reason: "suspect" },
      {
        key: a,
        link: "anchor",
        refused: true,
      },
    );
    s = run(L);
    expect(reasonOf(s, mine)).toBe("keeper_of_frozen");
    expect(reasonOf(s, author)).toBe("own_standdown");
    expect(reasonOf(s, frozenSigns)).toBe("credential_frozen");
    expect(reasonOf(s, repeat)).toBe("freeze_repeat");
    L.wait(3 * DAY);
    s = run(L);
    expect(s.freezes[0]?.in_force).toBe(false);
  });

  it("a freeze of one's own key is restraint and is not countermandable", () => {
    const { L, a, b } = twoKeepers();
    const own = L.put(
      "credential.freeze",
      K2,
      { credential_id: b.credential_id, reason: "lost" },
      {
        key: b,
        link: "anchor",
      },
    );
    const cm = L.put("countermand", K1, Ledger.ref(own), { key: a, link: "anchor", refused: true });
    const s = run(L);
    expect(decisionOf(s, own)?.cls).toBe("restraint");
    expect(reasonOf(s, cm)).toBe("unknown_target");
    expect(s.freezes[0]?.in_force).toBe(true);
  });

  it("a cosigned stand-down cannot be countermanded", () => {
    const { L, a, b } = twoKeepers();
    const pause = L.put("defend.pause", K1, { reason: "Hold." }, { key: a, cosig: b, link: "anchor" });
    const cm = L.put("countermand", K2, Ledger.ref(pause), { key: b, link: "anchor", refused: true });
    const s = run(L);
    expect(s.standdowns).toMatchObject([{ kind: "defend.pause", cosigned: true, countermandable: false }]);
    expect(reasonOf(s, cm)).toBe("cosigned");
  });
});

describe("key classes in the fold", () => {
  it("records BS turning on, and a synced copy, against the stored class", () => {
    const L = new Ledger();
    const s1 = newKey(K1, true, false);
    L.genesis([s1]);
    s1.bs = true;
    s1.counter = 5;
    const first = invite(L, s1, K2);
    L.put("credential.freeze", K1, { credential_id: s1.credential_id, reason: "lost" }, { key: s1, link: "anchor" });
    const s = run(L);
    const c = s.roster.keepers[0]?.credentials[0];
    expect(c).toMatchObject({
      key_class: "synced",
      backed_up: true,
      backed_up_since: first.lm,
      synced_copy_seen: true,
    });
    expect(c?.mark.last_counter).toBe(5);
  });

  it("refuses a changed class and a cloned counter, distrusts the cloned key permanently, and enforces counter_floors", () => {
    const L = new Ledger();
    const d = newKey(K1);
    L.genesis([d]);
    const changed = invite(L, d, K2, { flags: UP | UV | BE, refused: true });
    d.counter = 5;
    invite(L, d, K2);
    const cloned = invite(L, d, K3, { counter: 3, refused: true });
    // Even a subsequent record with a higher counter (or another low counter) is refused as credential_distrusted,
    // and never emits a duplicate KEEPER_KEY_CLONED alarm.
    const afterHigh = invite(L, d, keeperId(4), { counter: 10, refused: true });
    const afterLow = invite(L, d, keeperId(5), { counter: 2, refused: true });
    const s = run(L);
    expect(reasonOf(s, changed)).toBe("key_class_changed");
    expect(reasonOf(s, cloned)).toBe("key_cloned");
    expect(reasonOf(s, afterHigh)).toBe("credential_distrusted");
    expect(reasonOf(s, afterLow)).toBe("credential_distrusted");
    expect(s.roster.keepers[0]?.credentials[0]?.state).toBe("distrusted");
    expect(s.alarms.filter((x) => x.credential_id === d.credential_id).map((x) => [x.code, x.severity])).toEqual([
      ["KEEPER_KEY_CLASS_CHANGED", "high"],
      ["KEEPER_KEY_CLONED", "critical"],
    ]);

    // Cross-ledger counter_floors: a Defend floor recorded at last_counter_at catches a later authority rollback
    // without invalidating historical records written before last_counter_at.
    const L2 = new Ledger();
    const k = newKey(K1);
    L2.genesis([k]);
    k.counter = 5;
    const beforeFloor = invite(L2, k, K2);
    const floorAt = beforeFloor.lm + 30 * S;
    L2.wait(60 * S);
    const rolledBack = invite(L2, k, K3, { counter: 8, refused: true });
    const s2 = run(L2, L2.now(), {
      counter_floors: new Map([[k.credential_id, { last_counter: 10, last_counter_at: floorAt }]]),
    });
    expect(reasonOf(s2, beforeFloor)).toBeUndefined();
    expect(reasonOf(s2, rolledBack)).toBe("key_cloned");
    expect(s2.roster.keepers[0]?.credentials[0]?.state).toBe("distrusted");
    expect(s2.alarms.filter((x) => x.credential_id === k.credential_id).map((a) => a.code)).toEqual([
      "KEEPER_KEY_CLONED",
    ]);

    // Malformed counter_floors fail closed with RangeError.
    expect(() =>
      fold(
        L2.input({ counter_floors: new Map([[k.credential_id, { last_counter: -1, last_counter_at: floorAt }]]) }),
        L2.now(),
      ),
    ).toThrow(RangeError);
  });
});

describe("policy.change in the fold", () => {
  it("judges the class against the value at its position, checks the signed effect, then the license", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const change = { key: "rules.packs", op: "add", value: "cognito" };
    const effect = (after: Json) => ({
      class: "loud",
      before_sha256: valueSha256(["core"]),
      after_sha256: valueSha256(after),
    });
    const wrong = L.put(
      "policy.change",
      K1,
      { change, effect: effect(["core"]), reason: "More." },
      { key: a, refused: true },
    );
    const unlicensed = L.put(
      "policy.change",
      K1,
      { change, effect: effect(["core", "cognito"]), reason: "More." },
      {
        key: a,
        refused: true,
      },
    );
    const s = run(L);
    expect(reasonOf(s, wrong)).toBe("wrong_effect");
    expect(reasonOf(s, unlicensed)).toBe("unlicensed");
    expect(s.license.state).toBe("unlicensed");
  });
});

describe("policy.change on a scope row in the fold", () => {
  const scopeEffect = (value: Json) => ({
    class: "quiet",
    before_sha256: valueSha256({ mode: "all", accounts: [] }),
    after_sha256: valueSha256(value),
    basis: { run_id: "run-2026-10-20", report_hash: "e".repeat(64) },
  });
  it("checks the licence for narrowing before Defend and protects the hub", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const created = Math.floor((L.t + MIN - 10 * S) / S) * S;
    const put = (value: Json) =>
      L.put(
        "policy.change",
        K1,
        {
          change: { key: "scope.accounts", op: "set", value },
          effect: scopeEffect(value),
          reason: "Narrower.",
          expires: iso(created + 30 * DAY),
        },
        { key: a, refused: true },
      );
    const self = put({ mode: "except", accounts: [ACCOUNT] });
    const other = put({ mode: "except", accounts: ["444455556666"] });
    const s = run(L);
    expect(reasonOf(s, self)).toBe("scope_self_excluded");
    expect(reasonOf(s, other)).toBe("unlicensed");
  });

  // (WIRING-AUDIT): Warden's own cluster comes from genesis's `install.hub`, so a cluster narrowing that keeps it
  // in reaches the holds check instead of failing as self-exclusion.
  it("knows Warden's own cluster from genesis's hub", () => {
    const INSTALL_ID = "abcdefgh";
    const own = `arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/home`;
    const L = new Ledger(ACCOUNT, INSTALL_ID);
    const a = newKey(K1);
    L.genesis([a], undefined, {
      install: {
        signing_rp_id: "sign.wd.example.test",
        signing_origin: "https://sign.wd.example.test",
        console_origin: "https://console.wd.example.test",
        authority_bucket: L.bucket,
        release: { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), seq: 1 },
        params: [],
        accepted_gaps: [],
        hub: { account_id: ACCOUNT, home_region: "eu-west-1", cluster_arn: own, install_id: INSTALL_ID },
      },
    });
    const created = Math.floor((L.t + MIN - 10 * S) / S) * S;
    const put = (value: Json) =>
      L.put(
        "policy.change",
        K1,
        {
          change: { key: "scope.clusters", op: "set", value },
          effect: { ...scopeEffect(value), before_sha256: valueSha256({ mode: "all", clusters: [] }) },
          reason: "Narrower.",
          expires: iso(created + 30 * DAY),
        },
        { key: a, refused: true },
      );
    const self = put({ mode: "except", clusters: [own] });
    const other = put({ mode: "except", clusters: ["arn:aws:eks:eu-west-1:444455556666:cluster/other"] });
    const s = run(L);
    expect(s.degraded).toBeNull();
    expect(reasonOf(s, self)).toBe("scope_self_excluded");
    expect(reasonOf(s, other)).toBe("unlicensed");
  });
});

describe("policy.change on an observe row in the fold", () => {
  const sloChange = { key: "observe.slo", op: "set", subject: "freshness", value: 900 };
  const quietEffect = {
    class: "quiet",
    before_sha256: valueSha256({}),
    after_sha256: valueSha256({ freshness: 900 }),
    basis: { run_id: "run-2026-10-03", report_hash: "e".repeat(64) },
  };
  it("admits narrowing unlicensed and refuses an expiry past the row's bound", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const lm = L.t + MIN;
    const created = Math.floor((lm - 10 * S) / S) * S;
    const tooLong = L.put(
      "policy.change",
      K1,
      { change: sloChange, effect: quietEffect, reason: "Noisy.", expires: iso(created + 181 * DAY) },
      { key: a, lm, created, refused: true },
    );
    const ok = L.put(
      "policy.change",
      K1,
      { change: sloChange, effect: quietEffect, reason: "Noisy.", expires: iso(created + 30 * DAY) },
      { key: a },
    );
    const s = run(L);
    expect(s.license.state).toBe("unlicensed");
    expect(reasonOf(s, tooLong)).toBe("expires_too_long");
    expect(reasonOf(s, ok)).toBeUndefined();
  });

  it("records the position of each applied change, so a quiet decision is named by its record", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const created = Math.floor((L.t + MIN - 10 * S) / S) * S;
    const ok = L.put(
      "policy.change",
      K1,
      { change: sloChange, effect: quietEffect, reason: "Noisy.", expires: iso(created + 30 * DAY) },
      { key: a },
    );
    // A quiet change waits out its lock before it applies.
    L.wait(DAY);
    const s = run(L);
    expect(decisionOf(s, ok)?.status).toBe("applied");
    const seq = decisionOf(s, ok)?.seq;
    expect(seq).toBeGreaterThan(0);
    expect(s.policy_changes["observe.slo"]).toEqual([expect.objectContaining({ seq, class: "quiet" })]);
    // observe.slo carries no ceiling, so no quiet basis rides with it.
    expect(s.policy_changes["observe.slo"]?.[0]?.quiet).toBeUndefined();
  });

  it("still needs a license to widen", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const wide = L.put(
      "policy.change",
      K1,
      {
        change: { key: "observe.emf", op: "set", value: "summary" },
        effect: { class: "access", before_sha256: valueSha256("off"), after_sha256: valueSha256("summary") },
        reason: "Dashboards.",
      },
      { key: a, refused: true },
    );
    expect(reasonOf(run(L), wide)).toBe("unlicensed");
  });
});

describe("the refusal list", () => {
  it("is closed and has no duplicates", () => {
    expect(new Set(FOLD_REFUSALS).size).toBe(FOLD_REFUSALS.length);
    for (const w of ["keeper_of_frozen", "replay", "refused_before", "kind_not_in_kernel", "bad_prev"]) {
      expect(FOLD_REFUSALS).toContain(w);
    }
  });
});

describe("run facts in the fold input", () => {
  const H = (c: string) => c.repeat(64);
  const RUN = "01JA0000000000000000000000";

  it("change nothing but a solo quiet's lock: a narrow suppression folds the same with or without them", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const target = {
      rule_id: "V-014",
      fingerprint: H("1"),
      ahash: H("2"),
      max_severity: "high",
      finding_id: "7Hx2abcdEF",
    };
    const created = Math.floor((L.t + MIN - 10 * S) / S) * S;
    const p = L.put(
      "suppress",
      K1,
      {
        target,
        reason: "Known batch job",
        expires: iso(created + 30 * DAY),
        effect: {
          class: "quiet.narrow",
          ...exceptionHashes(target as never),
          basis: { run_id: RUN, report_hash: H("e") },
          quiets: ["7Hx2abcdEF"],
          quiets_total: 1,
          ceiling: 1,
        },
      },
      { key: a },
    );
    const facts = { first_complete_ms: p.lm - DAY, runs: [{ run_id: RUN, at_ms: p.lm - HOUR, critical: false }] };
    const without = fold(L.input(), L.now());
    const withFacts = fold(L.input({ run_facts: facts }), L.now());
    expect(without.decisions.find((d) => d.body_sha256 === p.body_sha256)?.cls).toBe("quiet.narrow");
    expect(stateText(withFacts)).toBe(stateText(without));
    expect(withFacts.baseline?.open).toBe(true);
    L.put("credential.freeze", K1, { credential_id: a.credential_id, reason: "lost" }, { key: a, link: "anchor" });
    const revoke = L.put("revoke", K1, Ledger.ref(p), { key: a, link: "anchor" });
    const revoked = run(L);
    expect(reasonOf(revoked, revoke)).toBeUndefined();
    expect(decisionOf(revoked, revoke)?.cls).toBe("restraint");
    expect(without.baseline).toBeUndefined();
  });

  it("are read from the input alone: the same input folds to the same state", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const input = L.input({ run_facts: { first_complete_ms: L.t, runs: [] } });
    expect(stateText(fold(input, L.now()))).toBe(stateText(fold(input, L.now())));
    expect(fold(input, L.now()).baseline?.until_ms).toBe(L.t + 7 * DAY);
  });
});
