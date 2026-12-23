import { describe, expect, it } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { recordKey } from "../authority/kernel/record.js";
import { ACCOUNT, DAY, iso, keeperId, Ledger, MIN, newKey, type Placed } from "../testing/authority-ledger.js";
import { Clock, notaryDeps } from "./__fixtures__/notary.js";
import { pendingDrops } from "./drain.js";
import { createNotary, NOTARY_REFUSED, NOTARY_WRITTEN } from "./handler.js";

// The mailbox drain (step 6): every valid floating record in the mailbox that is not yet in the hub ledger is appended
// through the same placement and admission; a second drain writes nothing.

const K1 = keeperId(1);

function setup() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const inv = L.put(
    "keeper.invite",
    K1,
    {
      person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" },
      expires: iso(L.t + 6 * DAY),
    },
    { key: a },
  );
  const clock = new Clock(L.t);
  const t = notaryDeps(L, clock);
  const notary = createNotary(t.deps);
  const counted = (name: string) => t.metrics.filter((m) => name in (JSON.parse(m) as object)).length;
  const readerFold = () => fold(L.input({ sts_account_id: ACCOUNT }), L.now(0));
  return { L, a, inv, clock, notary, counted, readerFold, ...t };
}

describe("the mailbox drain", () => {
  it("appends a floating record from the mailbox once, and a second drain writes nothing", async () => {
    const t = setup();
    const drop: Placed = t.L.put("withdraw", K1, Ledger.ref(t.inv), { key: t.a, mailbox: true });
    t.L.wait(5 * MIN);
    t.clock.t = t.L.t;
    expect(await t.notary({ op: "drain" })).toEqual({ status: 200, outcome: "drained", landed: 1, refused: 0 });
    expect(t.store.writes.map((w) => w.key)).toEqual([recordKey(2)]);
    // The hub copy is the mailbox envelope at its position, and a reader's fold accepts it there.
    const first = t.store.writes[0];
    if (first === undefined) throw new Error("nothing was written");
    const written = JSON.parse(first.bytes.toString("utf8")) as Record<string, unknown>;
    expect(written.seq).toBe(2);
    expect(written.body_c14n).toBe(drop.body_c14n);
    const s = t.readerFold();
    expect(s.refused).toEqual([]);
    expect(s.head?.seq).toBe(2);
    expect(t.counted(NOTARY_WRITTEN)).toBe(1);

    t.L.wait(5 * MIN);
    t.clock.t = t.L.t;
    expect(await t.notary({ op: "drain" })).toEqual({ status: 200, outcome: "drained", landed: 0, refused: 0 });
    expect(t.store.writes).toHaveLength(1);
    expect(t.counted(NOTARY_WRITTEN)).toBe(1);
    expect(t.counted(NOTARY_REFUSED)).toBe(0);
  });

  it("drains each body once, even when it was dropped twice", async () => {
    const t = setup();
    const drop = t.L.put("withdraw", K1, Ledger.ref(t.inv), { key: t.a, mailbox: true });
    t.L.mailbox.push({ ...(t.L.mailbox[0] as (typeof t.L.mailbox)[number]), key: "drop/again.json", lm: drop.lm + 1 });
    t.clock.t = t.L.t + MIN;
    const read = await t.store.read();
    expect(pendingDrops(read, fold(t.L.input({ sts_account_id: ACCOUNT }), t.L.now()))).toHaveLength(1);
    expect(await t.notary({ op: "drain" })).toMatchObject({ landed: 1, refused: 0 });
    expect(await t.notary({ op: "drain" })).toMatchObject({ landed: 0, refused: 0 });
  });

  it("leaves what is not a valid floating record: an exact link, a refused drop, a body the hub holds", async () => {
    const t = setup();
    // An exact-link record dropped in the mailbox: the fold refuses it there, and the drain does not move it.
    t.L.put(
      "keeper.invite",
      K1,
      {
        person: { keeper_id: keeperId(3), email_hmac: "c".repeat(64), display: "EF" },
        expires: iso(t.L.t + 6 * DAY),
      },
      { key: t.a, mailbox: true, link: "prev" },
    );
    // A floating record signed by nobody the roster knows.
    const stranger = newKey(keeperId(9));
    t.L.put("withdraw", keeperId(9), Ledger.ref(t.inv), { key: stranger, mailbox: true });
    // A floating record that is already in the hub.
    const inHub = t.L.put("withdraw", K1, Ledger.ref(t.inv), { key: t.a, link: "anchor" });
    t.L.mailbox.push({
      key: "drop/copy.json",
      version_id: "m-copy",
      lm: inHub.lm,
      size: inHub.raw.length,
      etag: '"copy"',
      storage_class: "STANDARD",
      bytes: new Uint8Array(Buffer.from(JSON.stringify({ ...JSON.parse(inHub.raw.toString("utf8")), seq: undefined }))),
    });
    t.clock.t = t.L.t + MIN;
    expect(await t.notary({ op: "drain" })).toEqual({ status: 200, outcome: "drained", landed: 0, refused: 0 });
    expect(t.store.writes).toEqual([]);
  });

  it("answers unavailable and writes nothing when the ledger cannot be read", async () => {
    const t = setup();
    t.L.put("withdraw", K1, Ledger.ref(t.inv), { key: t.a, mailbox: true });
    t.store.fail = "read";
    expect(await t.notary({ op: "drain" })).toEqual({ status: 503, outcome: "refused", reason: "unavailable" });
    expect(t.store.writes).toEqual([]);
    expect(t.counted(NOTARY_REFUSED)).toBe(0);
  });
});
