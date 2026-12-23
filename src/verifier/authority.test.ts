import { describe, expect, it, vi } from "vitest";
import type { Now } from "../authority/kernel/clock.js";
import type { DecisionView, FoldState } from "../authority/kernel/fold.js";
import { fold } from "../authority/kernel/fold.js";
import type { LicenseStatus } from "../authority/kernel/licstate.js";
import { ACCOUNT, DAY, HOUR, iso, Ledger, MIN, newKey } from "../testing/authority-ledger.js";
import {
  ADOPTED_KERNEL,
  actKey,
  body,
  estate,
  foldNow,
  judgeCtx,
  K1,
  K2,
  PROTECTED,
  SIGNED_LIMITS,
} from "../testing/defend-authority.js";
import { type AuthorityAnchor, admitsDefendDecision, defendAuthority, defendCensus, pauseStands } from "./authority.js";
import { judgeAct } from "./judge/checks.js";
import { DEFAULT_LIMITS } from "./judge/limits.js";
import { removalInForce } from "./removal.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// The verifier refolds before every act and sees a pause written one second earlier; it refuses new
// acts under an unadopted kernel and serves undo; a degraded fold means no new acts and live containment untouched.
// Records are signed and folded by the real kernel (src/testing/authority-ledger.ts).

const LICENSED = (): LicenseStatus => ({ state: "valid", features: ["defend"] });

/** The adapter over a fold of `L`, judged at `L.now()` unless told otherwise. */
function view(
  L: Ledger,
  f: FoldState,
  o: { lkg?: FoldState | null; anchor?: AuthorityAnchor | null; kernel?: string; now?: Now } = {},
) {
  return defendAuthority({
    fold: f,
    lkg: o.lkg ?? null,
    anchor: o.anchor ?? null,
    kernel_sha256: o.kernel ?? ADOPTED_KERNEL,
    defend_marks: new Map(),
    now: o.now ?? L.now(),
  });
}

/** Judges a new standard act and a standard renewal by keeper a, created at `at`, under the adapter's view. */
function judgeBoth(e: ReturnType<typeof estate>, v: ReturnType<typeof defendAuthority>, at: number) {
  const pieces = (live: boolean) => ({
    roster: v.roster,
    enablement: v.enablement,
    license: LICENSED,
    fold: { state: v.health, tampered: false },
    confirmations: [],
    live_act: live ? { cls: "standard" as const, started_ms: at - 3_600_000, last_bridge_ms: null } : null,
  });
  const k = v.roster.keepers.length === 0 ? null : actKey(e.a, v.roster);
  if (k === null) return { apply: null, renew: null };
  return {
    apply: judgeAct(judgeCtx(body(at), [k], at, pieces(false))),
    renew: judgeAct(judgeCtx(body(at, { intent: "renew" }), [k], at, pieces(true))),
  };
}

describe("refold before act", () => {
  it("sees a pause written one second earlier: the new act is refused, a renewal still passes", () => {
    const e = estate();
    const before = foldNow(e.L);
    const at = e.L.t + 2 * MIN;
    const v0 = defendAuthority({
      fold: before,
      lkg: null,
      anchor: null,
      kernel_sha256: ADOPTED_KERNEL,
      defend_marks: new Map(),
      now: e.L.now(),
    });
    expect(v0).toMatchObject({ health: "healthy", enablement: { state: "enabled", paused: false } });
    // Before the pause the new act clears every check it can alone, and waits for its second keeper (at launch no open
    // incident suggests a target).
    expect(judgeBoth(e, v0, at).apply?.outcome).toBe("pending_quorum");

    // The pause lands 1 s before the act is judged (the act is judged at created + 60 s).
    const pause = e.L.put("defend.pause", K2, { reason: "Hold." }, { key: e.b, link: "anchor", lm: at + 59_000 });
    const now = { early: pause.lm + 1000, late: pause.lm + 1000 };
    const v = defendAuthority({
      fold: fold(e.L.input(), now),
      lkg: null,
      anchor: v0.anchor,
      kernel_sha256: ADOPTED_KERNEL,
      defend_marks: new Map(),
      now,
    });
    expect(v.enablement.paused).toBe(true);
    expect(v.alarms).toContain("DEFEND_PAUSED");
    const r = judgeBoth(e, v, at);
    expect(r.apply).toMatchObject({ outcome: "refused", check: 2, why: "paused" });
    expect(r.renew?.outcome).toBe("passed");
  });

  it("records the head it acted on, and maps the roster, the signing party and the census", () => {
    const e = estate();
    const f = foldNow(e.L);
    const v = view(e.L, f);
    expect(v.anchor).toEqual({ head_seq: f.head?.seq, head_hash: f.head?.hash, mailbox_seen: f.mailbox_seen });
    expect(v.roster.keepers.map((k) => k.keeper_id)).toEqual([K1, K2]);
    expect(v.roster.party).toEqual({ rp_id: f.install?.signing_rp_id, origin: f.install?.signing_origin });
    expect(v.roster.keepers[0]?.credentials[0]).toMatchObject({
      credential_id: e.a.credential_id,
      type: "webauthn",
      state: "live",
      key: e.a.spki,
    });
    expect(defendCensus(f)).toBe(2);
    expect(v.limits).toEqual({ ...DEFAULT_LIMITS, ...SIGNED_LIMITS });
    expect(v.protected_ids).toEqual(PROTECTED);
    expect(v.action_classes).toEqual(["identity", "contain"]);
  });

  it("a key frozen by another keeper counts for a renewal only (requirement 3)", () => {
    const e = estate();
    const b = e.b as NonNullable<typeof e.b>;
    e.L.put(
      "credential.freeze",
      K2,
      { credential_id: e.a.credential_id, reason: "suspect" },
      { key: b, link: "anchor" },
    );
    const at = e.L.t + 2 * MIN;
    const v = defendAuthority({
      fold: fold(e.L.input(), e.L.now(3 * MIN)),
      lkg: null,
      anchor: null,
      kernel_sha256: ADOPTED_KERNEL,
      defend_marks: new Map(),
      now: e.L.now(3 * MIN),
    });
    expect(v.roster.keepers[0]?.credentials[0]?.state).toBe("frozen");
    const r = judgeBoth(e, v, at);
    expect(r.apply).toMatchObject({ outcome: "refused", check: 7, why: "frozen" });
    expect(r.renew?.outcome).toBe("passed");
  });

  it("judges counters against the Defend ledger's mark when it is higher (C5)", () => {
    const e = estate();
    const at = e.L.t + 2 * MIN;
    const f = foldNow(e.L, 3 * MIN);
    const marks = new Map([[e.a.credential_id, { last_counter: 1_000_000, last_counter_at: at - 1000 }]]);
    const v = defendAuthority({
      fold: f,
      lkg: null,
      anchor: null,
      kernel_sha256: ADOPTED_KERNEL,
      defend_marks: marks,
      now: e.L.now(3 * MIN),
    });
    expect(judgeBoth(e, v, at).apply).toMatchObject({ outcome: "refused", check: 7, why: "counter_regression" });
  });
});

describe("requirement 2: a single-keeper pause lapses after an hour while two keepers exist", () => {
  function paused(solo: boolean, o: { cosig?: boolean; countermand?: boolean; after: number }) {
    const e = estate(solo);
    const pause = e.L.put(
      "defend.pause",
      K1,
      { reason: "Hold." },
      { key: e.a, link: "anchor", ...(o.cosig && e.b !== null ? { cosig: e.b } : {}) },
    );
    if (o.countermand && e.b !== null) e.L.put("countermand", K2, Ledger.ref(pause), { key: e.b, link: "anchor" });
    const now = { early: pause.lm + o.after, late: pause.lm + o.after };
    return pauseStands(fold(e.L.input(), now), now);
  }

  it("stands for the hour, then lapses", () => {
    expect(paused(false, { after: 59 * MIN })).toBe(true);
    expect(paused(false, { after: 61 * MIN })).toBe(false);
  });

  it("lasts when a second keeper cosigned it", () => {
    expect(paused(false, { cosig: true, after: 5 * 60 * MIN })).toBe(true);
  });

  it("ends at once when another keeper countermands it", () => {
    expect(paused(false, { countermand: true, after: 5 * MIN })).toBe(false);
  });

  it("with one keeper does not lapse: it becomes durable after the solo lock", () => {
    expect(paused(true, { after: 5 * MIN })).toBe(true);
    expect(paused(true, { after: 5 * 60 * MIN })).toBe(true);
  });

  it("one keeper's third consecutive pause in 24 hours does not stop Defend", () => {
    const e = estate();
    const p1 = e.L.put("defend.pause", K1, { reason: "Hold." }, { key: e.a, link: "anchor" });
    e.L.wait(70 * MIN);
    e.L.put("defend.pause", K1, { reason: "Hold." }, { key: e.a, link: "anchor" });
    e.L.wait(70 * MIN);
    const p3 = e.L.put("defend.pause", K1, { reason: "Hold." }, { key: e.a, link: "anchor" });
    expect(p3.lm - p1.lm).toBeLessThan(24 * 60 * MIN);
    const now = { early: p3.lm + 5 * MIN, late: p3.lm + 5 * MIN };
    const f = fold(e.L.input(), now);
    expect(pauseStands(f, now)).toBe(false);
    // The adapter holds the rule itself, whatever the kernel admitted: three in a row, as a fold might carry them.
    const sd = (lm: number, author = K1) => ({
      kind: "defend.pause" as const,
      solo: false,
      withdrawals: [],
      author,
      lm,
      body_sha256: String(lm).padStart(64, "0"),
      cosigned: false,
      countermanded_at: null,
      countermandable: true,
    });
    const three = { ...f, standdowns: [sd(p1.lm), sd(p1.lm + 70 * MIN), sd(p3.lm)] };
    expect(pauseStands(three, now)).toBe(false);
    const broken = { ...f, standdowns: [sd(p1.lm), sd(p1.lm + 70 * MIN, K2), sd(p3.lm)] };
    expect(pauseStands(broken, now)).toBe(true);
  });
});

describe("faults: no new acts, live containment untouched (C8)", () => {
  it("refuses new acts under an unadopted kernel and serves renewals", () => {
    const e = estate();
    const v = view(e.L, foldNow(e.L, 3 * MIN), { kernel: "c".repeat(64) });
    expect(v).toMatchObject({ health: "ledger_broken", fault: "kernel_not_adopted", anchor: null });
    expect(v.alarms).toEqual(["RELEASE_NOT_ADOPTED"]);
    const r = judgeBoth(e, v, e.L.t + 2 * MIN);
    expect(r.apply).toMatchObject({ outcome: "refused", check: 6, why: "ledger_broken" });
    expect(r.renew?.outcome).toBe("passed");
  });

  it("on a degraded fold keeps the last known good: roster, enablement, limits, protections and license", () => {
    const e = estate();
    const lkg = foldNow(e.L);
    const clean = view(e.L, lkg);
    for (const input of [
      { ...e.L.input(), hub: null },
      { ...e.L.input(), mailbox: null },
      { ...e.L.input(), capped: true },
    ]) {
      const v = view(e.L, fold(input, e.L.now(3 * MIN)), { lkg });
      expect(v).toMatchObject({ health: "ledger_broken", fault: "degraded", anchor: null });
      expect(v.alarms).toEqual(["DEFEND_LEDGER_BROKEN"]);
      expect(v.roster.keepers).toEqual(clean.roster.keepers);
      expect(v.enablement).toEqual(clean.enablement);
      expect(v.limits).toEqual(clean.limits);
      expect(v.protected_ids).toEqual(clean.protected_ids);
      expect(v.license).toEqual(clean.license);
      const r = judgeBoth(e, v, e.L.t + 2 * MIN);
      expect(r.apply).toMatchObject({ outcome: "refused", check: 6, why: "ledger_broken" });
      expect(r.renew?.outcome).toBe("passed");
    }
  });

  it("with no last known good at all, nothing can act", () => {
    const e = estate();
    const v = view(e.L, fold({ ...e.L.input(), hub: null }, e.L.now()));
    expect(v).toMatchObject({ health: "ledger_broken", roster: { keepers: [] } });
    expect(v.enablement.state).not.toBe("enabled");
  });

  it("a head that does not extend the recorded anchor is a rollback", () => {
    const e = estate();
    const healthy = view(e.L, foldNow(e.L));
    const anchor = healthy.anchor as AuthorityAnchor;
    // A record that joins the chain past the anchor.
    const expires = new Date(e.L.t + 5 * 24 * 60 * MIN).toISOString().replace(/\.\d{3}Z$/, "Z");
    const person = { keeper_id: "k_01HZX3J8K9M2N4P6Q8R0S1T2V3", email_hmac: "c".repeat(64), display: "EF" };
    e.L.put("keeper.invite", K1, { person, expires }, { key: e.a });
    expect(foldNow(e.L).head?.seq).toBe(anchor.head_seq + 1);
    // The listing rolled back past the anchor, or the anchored position holds another record.
    const short = { ...e.L.input(), hub: e.L.input().hub?.slice(0, -2) ?? null };
    const lkg = foldNow(e.L);
    const back = view(e.L, fold(short, e.L.now()), { anchor, lkg });
    expect(back).toMatchObject({ health: "anchor_rollback", fault: "rollback", anchor: null });
    expect(back.alarms).toEqual(["DEFEND_ANCHOR_ROLLBACK"]);
    expect(
      view(e.L, fold({ ...e.L.input(), hub: e.L.input().hub?.slice(0, -1) ?? null }, e.L.now()), {
        anchor: { ...anchor, head_hash: "e".repeat(64) },
      }).health,
    ).toBe("anchor_rollback");
    expect(view(e.L, foldNow(e.L), { anchor }).health).toBe("healthy");
  });

  it("a fork longer than the anchor that does not pass through it is a rollback (review fix)", () => {
    const e = estate();
    const anchor = view(e.L, foldNow(e.L)).anchor as AuthorityAnchor;
    const expires = new Date(e.L.t + 5 * 24 * 60 * MIN).toISOString().replace(/\.\d{3}Z$/, "Z");
    const person = { keeper_id: "k_01HZX3J8K9M2N4P6Q8R0S1T2V3", email_hmac: "c".repeat(64), display: "EF" };
    e.L.put("keeper.invite", K1, { person, expires }, { key: e.a });
    const f = foldNow(e.L);
    expect(f.head?.seq).toBe(anchor.head_seq + 1);
    // The served chain is past the anchored seq, but holds another record there: someone rewrote it from before.
    const forked = view(e.L, f, { anchor: { ...anchor, head_hash: "e".repeat(64) }, lkg: f });
    expect(forked).toMatchObject({ health: "anchor_rollback", fault: "rollback", anchor: null });
    expect(forked.alarms).toEqual(["DEFEND_ANCHOR_ROLLBACK"]);
    // Nor does an anchor at a seq the walked chain never accepted pass.
    expect(
      view(e.L, f, { anchor: { ...anchor, head_seq: anchor.head_seq + 1, head_hash: "e".repeat(64) } }).health,
    ).toBe("anchor_rollback");
  });
});

describe("requirement 1: Defend decisions count only at class defend", () => {
  const d = (o: Partial<DecisionView>): DecisionView =>
    ({ kind: "defend.settings", cls: "defend", status: "applied", ...o }) as DecisionView;
  it("admits an applied class-defend settings change, and nothing of a lower class or not applied", () => {
    expect(admitsDefendDecision(d({}))).toBe(true);
    for (const cls of ["restraint", "quiet", "access", "standdown"] as const)
      expect(admitsDefendDecision(d({ cls }))).toBe(false);
    for (const status of ["pending", "locked", "vetoed", "withdrawn"] as const) {
      expect(admitsDefendDecision(d({ status }))).toBe(false);
    }
    expect(admitsDefendDecision(d({ kind: "defend.pause", cls: "standdown" }))).toBe(false);
  });

  it("a settings record signed by one keeper changes nothing", () => {
    const e = estate();
    const before = view(e.L, foldNow(e.L));
    e.L.put("defend.settings", K1, { limits: { live_acts: 1 }, protected_add: ["AROAEXAMPLEOTHER0001"] }, { key: e.a });
    e.L.wait(2 * 60 * MIN);
    const after = view(e.L, foldNow(e.L));
    expect(after.limits).toEqual(before.limits);
    expect(after.protected_ids).toEqual(before.protected_ids);
    expect(after.admitted).toEqual([]);
  });
});

describe("a fresh key", () => {
  it("of no keeper is not in the roster", () => {
    const e = estate();
    const stranger = newKey("k_stranger");
    expect(() => actKey(stranger, view(e.L, foldNow(e.L)).roster)).toThrow();
  });
});

// The uninstall card asks for one signature, the decommission, and no defend.disable: once the signed removal is in
// force for the running release, Defend takes no new action and no standing order fires until its stacks are deleted;
// undo and the renewal of what it already holds go on (the removal starts only once it holds nothing).
describe("a signed removal in force pauses Defend's new acts", () => {
  /** One keeper, Defend on; an install.decommission for `release` (the running one unless named) signed now. */
  function removal(release?: string) {
    const e = estate(true);
    const running = foldNow(e.L).trust?.adopted?.release_sha256;
    if (running === undefined) throw new Error("no adopted release");
    const nb = e.L.t;
    const p = e.L.put(
      "install.decommission",
      K1,
      { release_sha256: release ?? running, reason: "retire", not_before: iso(nb), expires: iso(nb + 10 * DAY) },
      { key: e.a },
    );
    // The Witness mails the solo-locked record; it matures only once a checkpoint names it.
    e.L.signCheckpoint({ account_id: ACCOUNT, notices: [{ record_hash: p.hash, sent_at: iso(p.lm + MIN) }] });
    return { e, p };
  }
  const at = (e: ReturnType<typeof estate>, offset: number) => {
    const now = e.L.now(offset);
    const f = fold(e.L.input(), now);
    const v = view(e.L, f, { now });
    return { f, v, judged: judgeBoth(e, v, now.late) };
  };

  it("acts as before while it waits its lock, and refuses a new act once it is in force; renewals still pass", () => {
    const { e, p } = removal();
    const waiting = at(e, HOUR);
    expect(waiting.f.install_records.decommissions.find((d) => d.body_sha256 === p.body_sha256)?.status).toBe(
      "waiting",
    );
    expect(removalInForce(waiting.f)).toBeUndefined();
    expect(waiting.v.enablement).toMatchObject({ state: "enabled", paused: false });
    expect(waiting.judged.apply?.outcome).toBe("pending_quorum");

    const inForce = at(e, 3 * DAY + HOUR);
    expect(inForce.f.install_records.decommissions.find((d) => d.body_sha256 === p.body_sha256)?.status).toBe(
      "in_force",
    );
    expect(removalInForce(inForce.f)?.body_sha256).toBe(p.body_sha256);
    expect(inForce.v.enablement).toMatchObject({ state: "enabled", paused: true });
    expect(inForce.judged.apply).toMatchObject({ outcome: "refused", check: 2, why: "paused" });
    expect(inForce.judged.renew?.outcome).toBe("passed");
    // Expected, signed and noticed on every channel: not alarmed as a pause.
    expect(inForce.v.alarms).not.toContain("DEFEND_PAUSED");
    // No standing order fires: the verifier's night scope and follow clause read the same pause (main.ts).
    expect(inForce.v.enablement.paused).toBe(true);

    // Delete authority expires while the irreversible protection hold persists.
    const ended = at(e, 6 * DAY + 2 * HOUR);
    expect(removalInForce(ended.f)).toBeUndefined();
    expect(ended.judged.apply).toMatchObject({ outcome: "refused", why: "paused" });
  });

  it("a decommission for another release pauses nothing", () => {
    const { e } = removal("c".repeat(64));
    const inForce = at(e, 3 * DAY + HOUR);
    expect(removalInForce(inForce.f)).toBeUndefined();
    expect(inForce.v.enablement.paused).toBe(false);
    expect(inForce.judged.apply?.outcome).toBe("pending_quorum");
  });
});
