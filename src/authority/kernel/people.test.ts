import { describe, expect, it } from "vitest";
import {
  DAY,
  HOUR,
  iso,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
  WITNESS_ACCOUNT,
} from "../../testing/authority-ledger.js";
import { FLOORS } from "./classes.js";
import { FOLD_REFUSALS, type FoldState, fold } from "./fold.js";
import { valueSha256 } from "./policykeys.js";
import { recoveryCommitment } from "./regenesis.js";
import type { Json } from "./strictjson.js";

// Readers of the console are the ledger's `people`. Genesis may name some; a `people.set` adds one (`viewer`, class
// access) or takes one away (`none`, class restraint, at once). Nothing here makes anyone a signer.

const K1 = keeperId(1);
const K9 = keeperId(9);
const CAM = "c".repeat(64);
const DEE = "d".repeat(64);
const CODE = "QRSTUVWXYZ234567ABCDEFGH";

function run(L: Ledger, now = L.now()): FoldState {
  const s = fold(L.input(), now);
  for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
  return s;
}
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;

function founded(people: { email_hmac: string; display: string; role: string }[] = []) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, {
    people,
    recovery: { lock_days: 7, commitment: recoveryCommitment(CODE) as string },
  });
  L.recovery = recoveryCommitment(CODE);
  return { L, a };
}

// A sole approver's install with a Witness bound, three days on.
function witnessed(people: { email_hmac: string; display: string; role: string }[] = []) {
  const { L, a } = founded(people);
  const bind = { account_id: WITNESS_ACCOUNT, region: "eu-west-1", checkpoint_spki: L.witnessSpki() };
  L.put("witness.bind", K1, { ...bind, notice_policy_sha256: "d".repeat(64), ...L.witnessKeys() }, { key: a });
  L.wait(3 * DAY + 10 * MIN);
  L.signCheckpoint();
  return { L, a };
}

describe("people.set", () => {
  it("starts from the people genesis names", () => {
    const { L } = founded([{ email_hmac: CAM, display: "Cam", role: "viewer" }]);
    expect(run(L).people).toEqual([{ email_hmac: CAM, display: "Cam", role: "viewer" }]);
  });

  it("adds a viewer as an access change and removes one as restraint, at once", () => {
    const { L, a } = founded();
    const add = L.put("people.set", K1, { email_hmac: CAM, display: "Cam", role: "viewer" }, { key: a });
    let s = run(L);
    expect(decisionOf(s, add)).toMatchObject({ kind: "people.set", cls: "access" });
    L.wait(DAY + 10 * MIN);
    s = run(L);
    expect(decisionOf(s, add)?.status).toBe("applied");
    expect(s.people.map((p) => [p.email_hmac, p.display, p.role])).toEqual([[CAM, "Cam", "viewer"]]);

    const rename = L.put("people.set", K1, { email_hmac: CAM, display: "Cam R", role: "viewer" }, { key: a });
    L.wait(DAY + 10 * MIN);
    s = run(L);
    expect(decisionOf(s, rename)?.status).toBe("applied");
    expect(s.people.map((p) => p.display)).toEqual(["Cam R"]);

    const drop = L.put(
      "people.set",
      K1,
      { email_hmac: CAM, display: "Cam R", role: "none" },
      { key: a, link: "anchor" },
    );
    s = run(L, L.now(2 * MIN));
    expect(decisionOf(s, drop)).toMatchObject({ cls: "restraint", status: "applied" });
    expect(s.people).toEqual([]);
  });

  it("lets a viewer in after a Defend act's short hold, counted from the Witness's notice", () => {
    const { L, a } = witnessed();
    const add = L.put("people.set", K1, { email_hmac: CAM, display: "Cam", role: "viewer" }, { key: a });
    L.signCheckpoint({ notices: [{ record_hash: add.hash, sent_at: iso(add.lm) }] });
    let s = run(L);
    const view = decisionOf(s, add);
    expect(FLOORS.locks["access.viewer"].solo_lock_s).toBe(FLOORS.holds["defend.act.solo_keeper"].hold_s);
    expect(FLOORS.locks["access.viewer"].min_s).toBe(FLOORS.holds["defend.act.solo_keeper"].hold_s);
    expect(view).toMatchObject({ cls: "access", status: "locked" });
    expect(view?.lock_s).toBe(FLOORS.holds["defend.act.solo_keeper"].hold_s);
    // Waiting, the record names who it lets in, and they read nothing yet.
    expect(view?.reader).toEqual({ email_hmac: CAM, display: "Cam", role: "viewer" });
    expect(s.people).toEqual([]);
    L.wait(20 * MIN + 10_000);
    L.signCheckpoint({ notices: [{ record_hash: add.hash, sent_at: iso(add.lm) }] });
    s = run(L);
    expect(decisionOf(s, add)?.status).toBe("applied");
    expect(s.people.map((p) => p.email_hmac)).toEqual([CAM]);
  });

  it("names the viewer, so the gate mails them, only once the Witness has told the owner", () => {
    const { L, a } = witnessed();
    const add = L.put("people.set", K1, { email_hmac: CAM, display: "Cam", role: "viewer" }, { key: a });
    expect(decisionOf(run(L), add)).toMatchObject({ status: "locked" });
    expect(decisionOf(run(L), add)?.reader).toBeUndefined();
    L.signCheckpoint({ notices: [{ record_hash: add.hash, sent_at: iso(add.lm) }] });
    expect(decisionOf(run(L), add)?.reader).toEqual({ email_hmac: CAM, display: "Cam", role: "viewer" });
  });

  it("gives a sole approver's viewer the short row with no Witness: the gate holds their door for its notice", () => {
    const { L, a } = founded();
    const add = L.put("people.set", K1, { email_hmac: CAM, display: "Cam", role: "viewer" }, { key: a });
    expect(decisionOf(run(L), add)).toMatchObject({ status: "locked", lock_s: 900, solo: true });
  });

  it("keeps a longer signed access lock for a viewer", () => {
    const { L, a } = witnessed();
    const lock = L.put(
      "policy.change",
      K1,
      {
        change: { key: "assurance.solo_locks", op: "set", subject: "access", value: 7_200 },
        effect: { class: "restraint", before_sha256: valueSha256({}), after_sha256: valueSha256({ access: 7_200 }) },
        reason: "Harden against a stolen passkey.",
      },
      { key: a, link: "anchor" },
    );
    L.wait(MIN);
    expect(decisionOf(run(L), lock)?.status).toBe("applied");
    const add = L.put("people.set", K1, { email_hmac: CAM, display: "Cam", role: "viewer" }, { key: a });
    expect(decisionOf(run(L), add)?.lock_s).toBe(7_200);
  });

  it("renames a viewer after the viewer hold, changing nobody's reach", () => {
    const cam = { email_hmac: CAM, display: "Cam", role: "viewer" };
    const { L, a } = witnessed([cam]);
    const rename = L.put("people.set", K1, { ...cam, display: "Cam R" }, { key: a });
    L.signCheckpoint({ notices: [{ record_hash: rename.hash, sent_at: iso(rename.lm) }] });
    expect(decisionOf(run(L), rename)).toMatchObject({ cls: "access", lock_s: 900 });
  });

  it("makes a viewer an approver only after the hour", () => {
    const { L, a } = founded([{ email_hmac: DEE, display: "DE", role: "viewer" }]);
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const inv = L.put(
      "keeper.invite",
      K1,
      { person: { keeper_id: K9, email_hmac: DEE, display: "DE" }, expires },
      { key: a },
    );
    const s = run(L);
    expect(decisionOf(s, inv)).toMatchObject({ cls: "root", status: "locked", lock_s: HOUR / 1000 });
    L.wait(20 * MIN + 10_000);
    expect(decisionOf(run(L), inv)?.status).toBe("locked");
  });

  it("keeps the hour for an approver invite, which changes who decides", () => {
    const { L, a } = founded();
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const person = { keeper_id: K9, email_hmac: DEE, display: "DE" };
    const inv = L.put("keeper.invite", K1, { person, expires }, { key: a });
    const s = run(L);
    expect(decisionOf(s, inv)).toMatchObject({ cls: "root", status: "locked", lock_s: HOUR / 1000 });
    expect(decisionOf(s, inv)?.reader).toBeUndefined();
    L.wait(20 * MIN + 10_000);
    expect(decisionOf(run(L), inv)?.status).toBe("locked");
  });

  it("removing a viewer waits no hold and names no reader", () => {
    const { L, a } = founded([{ email_hmac: CAM, display: "Cam", role: "viewer" }]);
    const drop = L.put("people.set", K1, { email_hmac: CAM, display: "Cam", role: "none" }, { key: a, link: "anchor" });
    const s = run(L, L.now(2 * MIN));
    expect(decisionOf(s, drop)).toMatchObject({ cls: "restraint", status: "applied", lock_s: 0 });
    expect(decisionOf(s, drop)?.reader).toBeUndefined();
  });

  it("refuses a body that is not exactly {email_hmac, display, role}", () => {
    const { L, a } = founded();
    const bodies: Record<string, Json>[] = [
      { email_hmac: "not a hash", display: "Cam", role: "viewer" },
      { email_hmac: CAM, display: "", role: "viewer" },
      { email_hmac: CAM, display: "Cam", role: "keeper" },
      { email_hmac: CAM, display: "Cam", role: "viewer", admin: true },
      { email_hmac: CAM, display: "x".repeat(65), role: "viewer" },
    ];
    const bad = bodies.map((f) => L.put("people.set", K1, f, { key: a, refused: true }));
    const s = run(L);
    expect(bad.map((p) => reasonOf(s, p))).toEqual(bad.map(() => "bad_body"));
    expect(s.people).toEqual([]);
  });

  it("is emptied by a regenesis: a recovery starts with one keeper and no readers", () => {
    const { L, a } = founded([{ email_hmac: CAM, display: "Cam", role: "viewer" }]);
    L.put("people.set", K1, { email_hmac: DEE, display: "Dee", role: "viewer" }, { key: a });
    L.wait(DAY + 10 * MIN);
    expect(run(L).people.map((p) => p.email_hmac)).toEqual([CAM, DEE]);
    L.regenesis(CODE, [newKey(K9)]);
    L.wait(7 * DAY + 10 * MIN);
    const s = run(L);
    expect(s.epoch).toBe(2);
    expect(s.people).toEqual([]);
  });
});
