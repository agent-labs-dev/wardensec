import { describe, expect, it, vi } from "vitest";
import { bindingDeploymentSequence } from "../applier/release.js";
import type { DecisionView, FoldState } from "../authority/kernel/fold.js";
import { fold } from "../authority/kernel/fold.js";
import { TRUST_PATH_FILES } from "../authority/kernel/kinds/release-adopt.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../authority/kernel/trust.js";
import { isWaiting, vetoTooLate } from "../console/pages/pending.js";
import { sha256Hex } from "../model/primitives.js";
import type { VerifiedRelease } from "../release/verify.js";
import {
  DAY,
  HOUR,
  iso,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type PutOpts,
  secondApprover,
  setAway,
} from "../testing/authority-ledger.js";
import { decideConsent, releaseFacts } from "./apply/consent.js";
import { bindingAdoption } from "./apply/rollback.js";
import {
  adoptionWait,
  effectiveAdoptions,
  forwardUnread,
  returnHold,
  returnsByLedger,
  settingsUnreadableAt,
  settingsUnreadableByLedger,
  signingOrderHold,
  WAIT_WORDS,
} from "./release-return.js";

// Policy writes need a licence the test ledger cannot mint; the fold's licence gate is licstate.test.ts's subject.
vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return {
    ...real,
    licenseAdmits: (need: Parameters<typeof real.licenseAdmits>[0], st: Parameters<typeof real.licenseAdmits>[1]) =>
      need === "license" ? { ok: true } : real.licenseAdmits(need, st),
  };
});

const K1 = keeperId(1);
const OLD = { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
const NEW = { version: "1.0.1", release_sha256: "d".repeat(64), kernel_sha256: "c".repeat(64) };
const LATER = { version: "1.0.2", release_sha256: "e".repeat(64), kernel_sha256: "c".repeat(64) };
const LATEST = { version: "1.0.3", release_sha256: "f".repeat(64), kernel_sha256: "c".repeat(64) };
const SEQ = new Map([
  [OLD.release_sha256, 1],
  [NEW.release_sha256, 2],
  [LATER.release_sha256, 3],
  [LATEST.release_sha256, 4],
]);
const seqOf = (sha: string) => SEQ.get(sha) ?? Number.POSITIVE_INFINITY;

/** The hash of a release's install service package, as its stack names the installed one. */
const gateOf = (sha: string) => sha256Hex(`install service of ${sha}`);

const release = (sha: string): VerifiedRelease => {
  const row = [OLD, NEW, LATER, LATEST].find((r) => r.release_sha256 === sha);
  const store = { reads_min: 1, writes: 1 };
  const schema = { authority: store, config: store, ledger: store, state: store };
  const files = [{ name: "wardensec-gate.zip", sha256: gateOf(sha), bytes: 1 }];
  const text = { release: row?.version, seq: seqOf(sha), rollback_floor: 1, files, schema };
  return { release_sha256: sha, text } as unknown as VerifiedRelease;
};
const facts = (sha: string) => releaseFacts(release(sha));

/** Two approvers, both needed for a release. */
function pair(L = new Ledger()) {
  const a = newKey(K1);
  L.genesis([a]);
  const b = secondApprover(L, a);
  const manifests = new Map<string, Uint8Array>();
  const state = (at = L, now = at.now()): FoldState =>
    fold(at.input({ trust: { models: [], release: NEW, manifests } }), now);
  const trust = { ...state().trust.own } as Json;
  const adopt = (r: typeof OLD) => L.put("release.adopt", K1, { ...r, trust }, { key: a });
  const approve = (target: ReturnType<typeof adopt>) => {
    L.put("approve", b.keeper, Ledger.ref(target), { key: b });
    L.wait(2 * DAY);
  };
  /** The form with the release's own facts: two approvers wait for nothing when it widens nothing. */
  const comparable = (r: typeof OLD, from: typeof OLD, by = a) => {
    const declared = {
      capabilities_sha256: "1".repeat(64),
      capabilities_defend_sha256: "2".repeat(64),
      detection_sha256: "3".repeat(64),
    };
    const schema_writes = { authority: 1, config: 1, ledger: 1, state: 1 };
    const facts = { capabilities: [], detection: [], schema_writes, declared, declared_agrees: true };
    const derived = Buffer.from(JSON.stringify({ v: 1, release_sha256: r.release_sha256, ...facts }));
    const derived_sha256 = sha256Hex(derived);
    manifests.set(derived_sha256, new Uint8Array(derived));
    const body: Record<string, Json> = {
      ...r,
      guards: { verifier: "4".repeat(64), fence_writer: "5".repeat(64), enclave: "6".repeat(64) },
      trust: trustHashes(ownTrust([])) as Json,
      seq: seqOf(r.release_sha256),
      root_serial: 1,
      counted_kids: ["wdr-0123456789abcdef"],
      ...declared,
      params_sha256: "7".repeat(64),
      derived_sha256,
      trust_paths: Object.fromEntries(TRUST_PATH_FILES.map((file) => [file, "8".repeat(64)])),
      capability_delta: [],
      detection_delta: [],
      source_delta_sha256: "9".repeat(64),
      from: { version: from.version, seq: seqOf(from.release_sha256), release_sha256: from.release_sha256 },
      rollback: seqOf(r.release_sha256) < seqOf(from.release_sha256),
      below_floor: false,
    };
    return L.put("release.adopt", by.keeper, body, { key: by });
  };
  return { L, a, b, state, adopt, approve, comparable };
}

describe("adoptions that take effect out of ledger order", () => {
  it("orders them as they took effect, and judges a setting by the release then in force", () => {
    const w = pair();
    const up = w.adopt(NEW);
    w.approve(w.adopt(OLD));
    w.approve(up);
    // The newer release was signed first and took effect last.
    const before = w.state();
    expect(before.trust.adopted?.release_sha256).toBe(NEW.release_sha256);
    expect(before.decisions.filter((d) => d.kind === "release.adopt").at(-1)?.status).toBe("applied");
    expect(before.install_records.adoptions.at(-1)?.body_sha256).toBe(up.body_sha256);
    expect(effectiveAdoptions(before).map((a) => a.release_sha256)).toEqual([
      OLD.release_sha256,
      OLD.release_sha256,
      NEW.release_sha256,
    ]);
    expect(settingsUnreadableAt(before, 1, seqOf)).toBe(false);

    const change = {
      stack: "hub",
      name: "PagerEndpoint",
      before_sha256: sha256Hex("a@example.com"),
      after_sha256: sha256Hex("b@example.com"),
      shown: null,
      effect: "quiets",
    };
    w.L.put(
      "install.params",
      K1,
      { release_sha256: NEW.release_sha256, changes: [change], expires: null },
      { key: w.a, refused: true },
    );
    w.L.wait(HOUR);
    const after = w.state();
    expect([...after.decisions, ...after.refused].some((d) => d.kind === "install.params")).toBe(true);
    expect(settingsUnreadableAt(after, 1, seqOf)).toBe(true);
    expect(settingsUnreadableByLedger(after, OLD)).toBe(true);
    expect(settingsUnreadableAt(after, 2, seqOf)).toBe(false);
  });

  it("names the release in force to every reader, whatever the order and spacing of five approvals", {
    timeout: 120_000,
  }, async () => {
    const w = pair();
    w.approve(w.comparable(NEW, OLD));
    expect(w.state().trust.adopted?.release_sha256).toBe(NEW.release_sha256);
    // Two wait an hour once approved and three take effect at once.
    // One approver may have only a few waiting, so the second signs two of them first.
    const waiting = [
      { target: w.adopt(OLD), by: w.b },
      { target: w.comparable(NEW, NEW), by: w.b },
      { target: w.adopt(NEW), by: w.b },
      { target: w.comparable(OLD, NEW, w.b), by: w.a },
      { target: w.comparable(LATER, NEW, w.b), by: w.a },
    ];
    const orders = (rows: readonly number[]): number[][] =>
      rows.length === 0
        ? [[]]
        : rows.flatMap((row) => orders(rows.filter((x) => x !== row)).map((rest) => [row, ...rest]));

    let cases = 0;
    let retimed = 0;
    const disagreed: string[] = [];
    for (const order of orders([0, 1, 2, 3, 4]))
      for (const gap of [15, 31, 60, 61, 65]) {
        const L: Ledger = Object.assign(Object.create(Ledger.prototype), w.L, { hub: [...w.L.hub] });
        for (const { target, by } of order.flatMap((at) => waiting[at] ?? []))
          L.put("approve", by.keeper, Ledger.ref(target), { key: by, lm: L.t + gap * MIN });
        L.wait(DAY);
        const state = w.state(L);
        const { adoptions } = state.install_records;
        const adopted = state.trust.adopted?.release_sha256 ?? "";
        expect(state.refused).toEqual([]);
        expect(adoptions.filter((a) => a.lane === "effective")).toHaveLength(7);

        const walk = bindingAdoption(adoptions, () => true, facts);
        const consent = decideConsent({
          mode: "signed",
          plan: { kind: "stack", stack: "hub" },
          target: facts(adopted),
          adopted: facts(adopted),
          running: [],
          facts,
          adoptions,
          vouched: () => true,
          index_minimum: 1,
          derived: null,
          param_new: [],
          defend_enabled: false,
          defend_licensed: false,
        });
        const applier = await bindingDeploymentSequence(
          { get: () => Promise.reject(new Error("nothing is read here")) },
          new Uint8Array(),
          adoptions,
          adopted,
          false,
          (sha) => Promise.resolve({ ok: true, release: release(sha) } as never),
        );
        const agree =
          walk.ok &&
          walk.binding?.adoption.release_sha256 === adopted &&
          effectiveAdoptions(state).at(-1)?.release_sha256 === adopted &&
          consent.ok &&
          consent.lane === "adopted" &&
          applier === seqOf(adopted);
        if (!agree) disagreed.push(`${order.join("")} every ${gap} minutes`);
        const byTime = [...adoptions].sort((a, b) => (a.effective_at ?? -1) - (b.effective_at ?? -1));
        if (byTime.at(-1)?.release_sha256 !== adopted) retimed += 1;
        cases += 1;
      }
    expect(cases).toBe(600);
    expect(disagreed).toEqual([]);
    // The effective times alone name another release in some of these, so the agreement above is not a given.
    expect(retimed).toBeGreaterThan(0);
  });
});

describe("the order the older release reads adoptions in", () => {
  type World = ReturnType<typeof pair>;
  const holdOf = (w: World, plan: string | null = null) => {
    const state = w.state();
    const inForce = effectiveAdoptions(state).at(-1);
    if (inForce === undefined) throw new Error("no adoption in force");
    return signingOrderHold(state, inForce, plan, facts, w.L.now().early);
  };
  const waits = (wait: keyof typeof WAIT_WORDS) => ({
    code: "GATE_NEEDS_ADOPTION",
    detail: expect.stringContaining(WAIT_WORDS[wait]),
  });
  /**
   * The release v0.1.0 binds: it lists genesis, then each applied adoption where it was signed, and the last one that
   * passes the floors binds. Every release here passes them.
   */
  const boundByOlder = (state: FoldState) => {
    const applied = state.decisions.filter((d) => d.kind === "release.adopt" && d.status === "applied");
    const { adoptions } = state.install_records;
    return adoptions.find((a) => a.body_sha256 === (applied.at(-1)?.body_sha256 ?? null))?.release_sha256;
  };

  it("holds a return overtaken by a repair signed after it, until the return is approved again", () => {
    const w = pair();
    w.approve(w.comparable(NEW, OLD));
    const back = w.adopt(OLD);
    const repair = w.comparable(NEW, NEW);
    const { lm } = w.L.put("approve", w.b.keeper, Ledger.ref(back), { key: w.b });
    // The return's hour ends, and the repair is approved a minute later, before the fold has applied the return.
    w.L.put("approve", w.b.keeper, Ledger.ref(repair), { key: w.b, lm: lm + 61 * MIN });
    w.L.wait(DAY);
    const state = w.state();
    expect(state.trust.adopted?.release_sha256).toBe(OLD.release_sha256);
    expect(boundByOlder(state)).toBe(NEW.release_sha256);
    expect(holdOf(w)).toMatchObject({
      code: "GATE_NEEDS_ADOPTION",
      detail: expect.stringContaining("in the order they were signed"),
    });

    w.approve(w.adopt(OLD));
    const again = w.state();
    expect(again.trust.adopted?.release_sha256).toBe(OLD.release_sha256);
    expect(boundByOlder(again)).toBe(OLD.release_sha256);
    expect(holdOf(w)).toBeNull();
  });

  it.each(["before", "after"] as const)("holds a return while a repair signed %s it is in its wait", (when) => {
    const w = pair();
    w.approve(w.comparable(NEW, OLD));
    const early = when === "before" ? w.adopt(NEW) : null;
    const back = w.adopt(OLD);
    const repair = early ?? w.adopt(NEW);
    const { lm } = w.L.put("approve", w.b.keeper, Ledger.ref(back), { key: w.b });
    w.L.put("approve", w.b.keeper, Ledger.ref(repair), { key: w.b, lm: lm + 30 * MIN });
    w.L.wait(40 * MIN);
    const state = w.state();
    expect(state.trust.adopted?.release_sha256).toBe(OLD.release_sha256);
    expect(state.install_records.adoptions.at(-1)).toMatchObject({ body_sha256: repair.body_sha256, lane: "active" });
    expect(boundByOlder(state)).toBe(OLD.release_sha256);
    expect(holdOf(w)).toMatchObject(waits("locked"));
    // Once the repair takes effect, the older release agrees only when it was signed last.
    w.L.wait(DAY);
    const later = w.state();
    expect(later.trust.adopted?.release_sha256).toBe(NEW.release_sha256);
    expect(boundByOlder(later)).toBe(when === "after" ? NEW.release_sha256 : OLD.release_sha256);
  });

  it("holds a return while two adoptions signed after it wait, because they could take effect in another order", () => {
    const waiting = () => {
      const w = pair();
      w.approve(w.comparable(NEW, OLD));
      const back = w.adopt(OLD);
      const repair = w.adopt(NEW);
      const again = w.adopt(OLD);
      w.approve(back);
      const { lm } = w.L.put("approve", w.b.keeper, Ledger.ref(again), { key: w.b });
      w.L.put("approve", w.b.keeper, Ledger.ref(repair), { key: w.b, lm: lm + 15 * MIN });
      w.L.wait(5 * MIN);
      const state = w.state();
      expect(effectiveAdoptions(state).at(-1)?.body_sha256).toBe(back.body_sha256);
      for (const { body_sha256 } of [again, repair])
        expect(state.decisions.find((d) => d.body_sha256 === body_sha256)?.status).toBe("locked");
      // Neither reader is wrong yet: both bind the first return.
      expect(boundByOlder(state)).toBe(OLD.release_sha256);
      expect(holdOf(w, back.body_sha256)).toMatchObject(waits("locked"));
      return { ...w, repair, again };
    };

    // Left to take effect, the two part the readers: the repair is applied last, and the second return was signed last.
    const parted = waiting();
    parted.L.wait(DAY);
    const state = parted.state();
    expect(state.trust.adopted?.release_sha256).toBe(NEW.release_sha256);
    expect(boundByOlder(state)).toBe(OLD.release_sha256);

    // With the repair cancelled, the second return settles, and the older release goes on from its plan.
    const cancelled = waiting();
    cancelled.L.put("withdraw", K1, Ledger.ref(cancelled.repair), { key: cancelled.a, link: "anchor" });
    expect(holdOf(cancelled)).toMatchObject(waits("locked"));
    cancelled.L.wait(DAY);
    const settled = cancelled.state();
    expect(settled.trust.adopted?.release_sha256).toBe(OLD.release_sha256);
    expect(boundByOlder(settled)).toBe(OLD.release_sha256);
    expect(holdOf(cancelled, cancelled.again.body_sha256)).toBeNull();
  });

  describe.each(["console", "distribution"] as const)("a %s repair that was vetoed", (form) => {
    /** The repair is signed first, the return takes effect, and then the second approver vetoes the repair. */
    const vetoed = (o: PutOpts | ((w: World) => PutOpts) = {}) => {
      const w = pair();
      w.approve(w.comparable(NEW, OLD));
      const repair = form === "console" ? w.adopt(NEW) : w.comparable(NEW, NEW);
      w.approve(w.adopt(OLD));
      const fields = { ...Ledger.ref(repair), reason: "Not now." };
      const veto = w.L.put("veto", w.b.keeper, fields, {
        key: w.b,
        link: "anchor",
        ...(typeof o === "function" ? o(w) : o),
      });
      const decision = () => {
        const d = w.state().decisions.find((x) => x.body_sha256 === repair.body_sha256);
        if (d === undefined) throw new Error("no repair");
        return d;
      };
      return { ...w, repair, veto, decision };
    };

    it("holds the return until the veto can no longer be reversed", () => {
      const w = vetoed();
      const until = w.veto.lm + DAY;
      expect(w.decision()).toMatchObject({ status: "vetoed", restorable_until_ms: until });
      expect(holdOf(w)).toMatchObject(waits("vetoed"));
      w.L.wait(until - 1 - w.L.now().early);
      expect(w.decision().restorable_until_ms).toBe(until);
      expect(holdOf(w)).toMatchObject(waits("vetoed"));
      w.L.wait(1);
      expect(w.decision()).toMatchObject({ status: "vetoed", restorable_until_ms: until });
      expect(holdOf(w)).toBeNull();
    });

    it("holds the return for a clock that runs ahead, while the veto can still be reversed", () => {
      const w = vetoed();
      const until = w.veto.lm + DAY;
      w.L.wait(until - 15_000 - w.L.now().early);
      // The install service folds on one local clock. Its earliest true time is what the veto is judged on.
      const at = w.L.now().early;
      const ahead = w.state(w.L, { early: at + 30_000, late: at + 30_000 });
      expect(ahead.decisions.find((d) => d.body_sha256 === w.repair.body_sha256)?.status).toBe("vetoed");
      expect(adoptionWait(ahead, at)).toBe("vetoed");
      expect(adoptionWait(ahead, until - 1)).toBe("vetoed");
      expect(adoptionWait(ahead, until)).toBeNull();
      // It is reversed in time, and the repair waits for its approver again.
      w.L.put("countermand", K1, Ledger.ref(w.veto), { key: w.a, link: "anchor", lm: until - 5_000 });
      w.L.wait(HOUR);
      expect(w.decision().status).toBe("pending");
    });

    it("comes back when the veto is reversed, and then parts the two readers", () => {
      const w = vetoed();
      w.L.wait(DAY - HOUR);
      w.L.put("countermand", K1, Ledger.ref(w.veto), { key: w.a, link: "anchor" });
      expect(w.decision().status).toBe("pending");
      expect(w.decision().restorable_until_ms).toBeUndefined();
      expect(holdOf(w)).toMatchObject(waits("pending"));
      w.approve(w.repair);
      const state = w.state();
      expect(state.trust.adopted?.release_sha256).toBe(NEW.release_sha256);
      expect(boundByOlder(state)).toBe(OLD.release_sha256);
    });

    it("holds nothing when two approvers signed the veto, which nobody can reverse", () => {
      const w = vetoed((world) => ({ cosig: world.a }));
      expect(w.state().standdowns).toMatchObject([{ kind: "veto", cosigned: true }]);
      expect(w.decision().status).toBe("vetoed");
      expect(w.decision().restorable_until_ms).toBeUndefined();
      expect(holdOf(w)).toBeNull();
    });
  });

  it("holds a return approved a second time, because the older release takes its plan from the later approval", () => {
    const w = pair();
    w.approve(w.comparable(NEW, OLD));
    const planned = w.adopt(OLD);
    w.approve(planned);
    expect(holdOf(w, planned.body_sha256)).toBeNull();
    const again = w.adopt(OLD);
    w.approve(again);
    expect(boundByOlder(w.state())).toBe(OLD.release_sha256);
    expect(holdOf(w, planned.body_sha256)).toMatchObject({
      code: "GATE_NEEDS_ADOPTION",
      detail: expect.stringContaining("this plan was approved in another one"),
    });
    expect(holdOf(w, again.body_sha256)).toBeNull();
  });

  it.each(["console", "distribution"] as const)(
    "holds a return while a %s repair signed before it waits for its second approver, until that one resolves",
    (form) => {
      const waiting = () => {
        const w = pair();
        w.approve(w.comparable(NEW, OLD));
        const repair = form === "console" ? w.adopt(NEW) : w.comparable(NEW, NEW);
        const back = w.adopt(OLD);
        w.approve(back);
        const state = w.state();
        expect(state.trust.adopted?.release_sha256).toBe(OLD.release_sha256);
        expect(state.decisions.find((d) => d.body_sha256 === repair.body_sha256)?.status).toBe("pending");
        expect(boundByOlder(state)).toBe(OLD.release_sha256);
        expect(holdOf(w)).toMatchObject(waits("pending"));
        return { ...w, repair };
      };

      // Approved late, the repair is in force here, and the older release would still bind the return.
      const approved = waiting();
      approved.approve(approved.repair);
      const late = approved.state();
      expect(late.trust.adopted?.release_sha256).toBe(NEW.release_sha256);
      expect(effectiveAdoptions(late).at(-1)?.body_sha256).toBe(approved.repair.body_sha256);
      expect(boundByOlder(late)).toBe(OLD.release_sha256);

      const cancelled = waiting();
      cancelled.L.put("withdraw", K1, Ledger.ref(cancelled.repair), { key: cancelled.a, link: "anchor" });
      cancelled.L.wait(HOUR);
      const lapsed = waiting();
      lapsed.L.wait(6 * DAY);
      for (const [w, status] of [
        [cancelled, "withdrawn"],
        [lapsed, "lapsed"],
      ] as const) {
        const state = w.state();
        expect(state.decisions.find((d) => d.body_sha256 === w.repair.body_sha256)?.status).toBe(status);
        expect(state.trust.adopted?.release_sha256).toBe(OLD.release_sha256);
        expect(holdOf(w)).toBeNull();
      }
    },
  );

  it.each(["console", "distribution"] as const)(
    "holds a return until the earliest true time reaches the end of a pending %s repair, on a clock that runs ahead",
    (form) => {
      const w = pair();
      w.approve(w.comparable(NEW, OLD));
      const repair = form === "console" ? w.adopt(NEW) : w.comparable(NEW, NEW);
      const back = w.adopt(OLD);
      w.approve(back);
      const ends = repair.lm + 7 * DAY;
      w.L.wait(ends - 15_000 - w.L.now().early);
      const at = w.L.now().early;
      const holdAt = (early: number, now: { early: number; late: number }) => {
        const state = w.state(w.L, now);
        const inForce = effectiveAdoptions(state).at(-1);
        if (inForce === undefined) throw new Error("no adoption in force");
        // Both folds end the pending repair on the late reading, 15 seconds before its time.
        expect(state.decisions.find((d) => d.body_sha256 === repair.body_sha256)?.status).toBe("lapsed");
        return signingOrderHold(state, inForce, back.body_sha256, facts, early);
      };
      // The install service has one local clock, and the applier a bound on either side of the true time.
      for (const now of [
        { early: at + 30_000, late: at + 30_000 },
        { early: at, late: at + 30_000 },
      ])
        expect(holdAt(at, now)).toMatchObject(waits("pending"));
      const over = { early: ends, late: ends };
      expect(holdAt(ends - 1, over)).toMatchObject(waits("pending"));
      expect(holdAt(ends, over)).toBeNull();

      // Approved five seconds before its end it counts, and the older release would bind the return.
      w.L.put("approve", w.b.keeper, Ledger.ref(repair), { key: w.b, lm: ends - 5_000 });
      w.L.wait(DAY);
      const late = w.state();
      expect(late.trust.adopted?.release_sha256).toBe(NEW.release_sha256);
      expect(boundByOlder(late)).toBe(OLD.release_sha256);
    },
  );

  it.each(["pending", "locked"] as const)(
    "holds a return while an earlier approval of the same one is %s",
    (status) => {
      const w = pair();
      w.approve(w.comparable(NEW, OLD));
      const first = w.adopt(OLD);
      const second = w.adopt(OLD);
      const { lm } = w.L.put("approve", w.b.keeper, Ledger.ref(second), { key: w.b });
      if (status === "locked") w.L.put("approve", w.b.keeper, Ledger.ref(first), { key: w.b, lm: lm + 50 * MIN });
      w.L.wait(status === "locked" ? 30 * MIN : DAY);
      const state = w.state();
      expect(effectiveAdoptions(state).at(-1)?.body_sha256).toBe(second.body_sha256);
      expect(state.decisions.find((d) => d.body_sha256 === first.body_sha256)?.status).toBe(status);
      expect(holdOf(w)).toMatchObject(waits(status));
    },
  );

  it("leaves a return below the floor to the refusal this release records", () => {
    const w = pair();
    w.approve(w.adopt(NEW));
    w.approve(w.adopt(OLD));
    const state = w.state();
    const inForce = effectiveAdoptions(state).at(-1);
    if (inForce === undefined) throw new Error("no adoption in force");
    const floored = (sha: string) => ({ ...facts(sha), rollback_floor: seqOf(sha) });
    expect(bindingAdoption(state.install_records.adoptions, () => true, floored)).toMatchObject({
      binding: { adoption: { release_sha256: NEW.release_sha256 } },
      void: [{ adoption: { body_sha256: inForce.body_sha256 }, issues: [{ code: "ROLLBACK_BELOW_FLOOR" }] }],
    });
    expect(signingOrderHold(state, inForce, null, floored, w.L.now().early)).toBeNull();
  });

  it("holds while a release in the history is unread", () => {
    const w = pair();
    w.approve(w.adopt(NEW));
    w.approve(w.adopt(OLD));
    const state = w.state();
    const [first] = effectiveAdoptions(state);
    if (first === undefined) throw new Error("no adoption");
    expect(holdOf(w)).toBeNull();
    const missing = (sha: string) => (sha === NEW.release_sha256 ? null : facts(sha));
    const unread = signingOrderHold(state, first, null, missing, w.L.now().early);
    expect(unread).toMatchObject({ code: "GATE_ADOPT_HEALTH_UNPROVEN" });
  });
});

describe("what an adoption still waits for", () => {
  it("tells one that can be cancelled from one that only settles, as Pending offers the cancel", () => {
    const w = pair();
    w.approve(w.comparable(NEW, OLD));
    const repair = w.adopt(NEW);
    const at = (): { wait: ReturnType<typeof adoptionWait>; repair: DecisionView } => {
      const state = w.state();
      const found = state.decisions.find((d) => d.body_sha256 === repair.body_sha256);
      if (found === undefined) throw new Error("no repair");
      const now = w.L.now().early;
      const wait = adoptionWait(state, now);
      // Pending shows its cancel button on this condition.
      const cancels = isWaiting(found) && !vetoTooLate(found, now, true);
      expect(cancels, String(wait)).toBe(wait === "pending" || wait === "locked");
      return { wait, repair: found };
    };
    expect(at().wait).toBe("pending");
    const { lm } = w.L.put("approve", w.b.keeper, Ledger.ref(repair), { key: w.b });
    expect(at()).toMatchObject({ wait: "locked", repair: { status: "locked", effective_at: lm + HOUR } });
    const to = (ms: number) => w.L.wait(ms - w.L.now().early);
    const closes = Math.floor((lm + HOUR) / MIN) * MIN;
    to(closes - 1);
    expect(at().wait).toBe("locked");
    to(closes);
    expect(at().wait).toBe("settling");
    to(lm + 61 * MIN);
    expect(at()).toMatchObject({ wait: "settling", repair: { status: "locked" } });
    to(lm + 66 * MIN);
    expect(at()).toMatchObject({ wait: null, repair: { status: "applied" } });
  });

  it("names the wait an approver can act on first", () => {
    const row = (status: string, more: object = {}) => ({ kind: "release.adopt", status, ...more });
    const wait = (...decisions: object[]) => adoptionWait({ decisions } as unknown as FoldState, 10 * MIN);
    const settling = row("locked", { effective_at: 9 * MIN });
    // An approval that came too late left it active: no later one changes that.
    expect(wait(row("lapsed", { active_ms: 8 * DAY, lm: 0 }))).toBeNull();
    expect(wait(row("lapsed", { active_ms: null, lm: 0 }))).toBe("pending");
    const vetoed = row("vetoed", { restorable_until_ms: DAY });
    expect(wait(row("vetoed", { restorable_until_ms: 10 * MIN }))).toBeNull();
    expect(wait(vetoed)).toBe("vetoed");
    expect(wait(vetoed, settling)).toBe("settling");
    expect(wait(settling, row("pending"))).toBe("pending");
    expect(wait(row("pending"), row("locked", { effective_at: 11 * MIN }))).toBe("locked");
    // The kernel keeps a cancel open while the notice of the decision was not sent, or is not witnessed.
    expect(wait(row("locked", { effective_at: 9 * MIN, notice_held: true }))).toBe("locked");
    expect(wait(row("locked", { effective_at: 9 * MIN, notice_sent: false }))).toBe("locked");
    for (const status of ["applied", "failed", "lapsed", "withdrawn", "vetoed"]) expect(wait(row(status))).toBeNull();
    expect(wait({ ...row("pending"), kind: "install.params" })).toBeNull();
  });
});

describe("the judgment the install service and the applier share", () => {
  const read = (status: string | null | undefined, w: ReturnType<typeof pair>, installed: string | null = null) => ({
    facts: (sha: string) => Promise.resolve(facts(sha)),
    console: () => Promise.resolve(status),
    installed: () => Promise.resolve(installed === null ? null : gateOf(installed)),
    early: () => w.L.now().early,
  });

  it("holds a return for its ledger before its console stack, and a newer release for neither", async () => {
    const w = pair();
    w.approve(w.comparable(NEW, OLD));
    const pending = w.adopt(OLD);
    expect(await returnHold(w.state(), null, read(null, w))).toBeNull();
    w.approve(pending);
    const plan = pending.body_sha256;
    expect(await returnHold(w.state(), plan, read("UPDATE_COMPLETE", w))).toBeNull();
    expect(await returnHold(w.state(), plan, read(undefined, w))).toBeNull();
    expect(await returnHold(w.state(), plan, read(null, w))).toMatchObject({ code: "GATE_PARAM_NOT_READ" });
    expect(await returnHold(w.state(), plan, read("UPDATE_ROLLBACK_COMPLETE", w))).toMatchObject({
      code: "GATE_STACK_STUCK",
    });
    w.adopt(OLD);
    expect(await returnHold(w.state(), plan, read(null, w))).toMatchObject({ code: "GATE_NEEDS_ADOPTION" });
  });

  describe.each(["console", "distribution"] as const)("a %s return that another one overtook", (form) => {
    /** `up` runs. Two returns are signed, and `first` is approved and settles before the other is. */
    const overtaken = (up: typeof OLD, signed: readonly [typeof OLD, typeof OLD], first: typeof OLD) => {
      const w = pair();
      w.approve(w.comparable(NEW, OLD));
      w.approve(w.comparable(up, NEW));
      const placed = signed.map((r) => ({ r, at: form === "console" ? w.adopt(r) : w.comparable(r, up) }));
      const inOrder = [...placed].sort((a, b) => Number(b.r === first) - Number(a.r === first));
      for (const { at } of inOrder) w.approve(at);
      const plan = inOrder.at(-1)?.at.body_sha256 ?? null;
      expect(w.state().trust.adopted?.release_sha256).toBe(inOrder.at(-1)?.r.release_sha256);
      return { ...w, plan };
    };

    it.each([
      ["the release after it", LATER],
      ["the second one after it", LATEST],
    ])("is held with %s installed, though it goes forward from the one before", async (_, up) => {
      const w = overtaken(up, [NEW, OLD], OLD);
      const state = w.state();
      // The older release would bind the one that was signed last.
      const applied = state.decisions.filter((d) => d.kind === "release.adopt" && d.status === "applied");
      expect(applied.at(-1)?.body_sha256).not.toBe(w.plan);
      const needs = { code: "GATE_NEEDS_ADOPTION", detail: expect.stringContaining("in the order they were signed") };
      expect(await returnHold(state, w.plan, read("UPDATE_COMPLETE", w, up.release_sha256))).toMatchObject(needs);
      // Unknown code, or a stack that was not read, says nothing about the direction.
      for (const installed of [null, "0".repeat(64)])
        expect(await returnHold(state, w.plan, read("UPDATE_COMPLETE", w, installed))).toMatchObject(needs);
      // Where the older one was really delivered, this is an upgrade.
      expect(await returnHold(state, w.plan, read(null, w, OLD.release_sha256))).toBeNull();
      expect(await returnHold(state, w.plan, read(null, w, NEW.release_sha256))).toBeNull();
    });

    it("goes on when it was also signed last, and still waits for the console stack", async () => {
      const w = overtaken(LATER, [OLD, NEW], OLD);
      const at = (status: string) => returnHold(w.state(), w.plan, read(status, w, LATER.release_sha256));
      expect(await at("UPDATE_COMPLETE")).toBeNull();
      expect(await at("UPDATE_ROLLBACK_COMPLETE")).toMatchObject({ code: "GATE_STACK_STUCK" });
    });

    it("is held by the floor and the schemas of the release that is installed", async () => {
      const w = overtaken(LATER, [OLD, NEW], OLD);
      const over = (more: (sha: string) => object) => ({
        ...read("UPDATE_COMPLETE", w, LATER.release_sha256),
        facts: (sha: string) => Promise.resolve({ ...facts(sha), ...more(sha) }),
      });
      const schema = (writes: number) => ({ authority: writes, config: 1, ledger: 1, state: 1 });
      // The oldest one reads the newer schema, and the one adopted after it does not.
      const unreadable = over((sha) => ({ schema: schema(sha === NEW.release_sha256 ? 1 : 2) }));
      expect(await returnHold(w.state(), w.plan, unreadable)).toMatchObject({
        code: "ROLLBACK_SCHEMA",
        detail: expect.stringContaining("authority written by 1.0.2 is schema 2"),
      });
      // An approval below the floor counts for its own release alone.
      const state = w.state();
      const below = (release_sha256: string): FoldState => ({
        ...state,
        install_records: {
          ...state.install_records,
          adoptions: state.install_records.adoptions.map((a) =>
            a.release_sha256 === release_sha256 ? { ...a, below_floor: true } : a,
          ),
        },
      });
      const floored = over((sha) => ({ rollback_floor: sha === LATER.release_sha256 ? 3 : 1 }));
      expect(await returnHold(below(OLD.release_sha256), w.plan, floored)).toMatchObject({
        code: "ROLLBACK_BELOW_FLOOR",
        detail: expect.stringContaining("below floor 3 raised by 1.0.2"),
      });
      const both = below(OLD.release_sha256);
      const adoptions = both.install_records.adoptions.map((a) => ({ ...a, below_floor: true }));
      const allowed = { ...both, install_records: { ...both.install_records, adoptions } };
      expect(await returnHold(allowed, w.plan, floored)).toBeNull();
    });

    it("is not taken for an upgrade while the files of a release are unread", async () => {
      const w = overtaken(LATER, [NEW, OLD], OLD);
      const missing = (...unread: string[]) => ({
        ...read("UPDATE_COMPLETE", w),
        facts: (sha: string) => Promise.resolve(unread.includes(sha) ? null : facts(sha)),
      });
      const held = { code: "GATE_ADOPT_HEALTH_UNPROVEN" };
      expect(await returnHold(w.state(), w.plan, missing(NEW.release_sha256))).toMatchObject(held);
      expect(await returnHold(w.state(), w.plan, missing(LATER.release_sha256))).toMatchObject(held);
    });
  });

  it("asks for the installed code only when the release is not the newest one adopted", async () => {
    const w = pair();
    w.approve(w.comparable(NEW, OLD));
    const installed = vi.fn(() => Promise.resolve(null));
    expect(await returnHold(w.state(), null, { ...read(null, w), installed })).toBeNull();
    expect(installed).not.toHaveBeenCalled();
    w.approve(w.adopt(OLD));
    await returnHold(w.state(), null, { ...read("UPDATE_COMPLETE", w), installed });
    expect(installed).toHaveBeenCalledTimes(1);
  });
});

describe("which releases judge a setting", () => {
  const { release_sha256: older } = OLD;
  const { release_sha256: newer } = NEW;
  const change = {
    stack: "hub",
    name: "PagerEndpoint",
    before_sha256: sha256Hex("a@example.com"),
    after_sha256: sha256Hex("b@example.com"),
    shown: null,
    effect: "quiets",
  };

  it.each([
    [older, older, false],
    [newer, newer, true],
    [newer, older, true],
    [older, newer, true],
    [null, older, true],
    [older, null, true],
    ["f".repeat(64), older, true],
  ])("judges one that names %s while %s is in force", (named, in_force, blocked) => {
    const state = { install_records: { settings: [{ named, in_force }] } } as unknown as FoldState;
    expect(settingsUnreadableAt(state, 1, seqOf)).toBe(blocked);
  });

  it("blocks a return after a setting that named the newer release, signed once the older one was back", () => {
    const L = new Ledger();
    const key = newKey(K1);
    L.genesis([key]);
    const state = () => fold(L.input({ trust: { models: [], release: OLD } }), L.now());
    const trust = { ...state().trust.own } as Json;
    const adopt = (r: typeof OLD) => {
      L.put("release.adopt", K1, { ...r, trust }, { key });
      L.wait(4 * DAY);
    };
    adopt(NEW);
    adopt(OLD);
    expect(settingsUnreadableAt(state(), 1, seqOf)).toBe(false);
    L.put("install.params", K1, { release_sha256: newer, changes: [change], expires: null }, { key, refused: true });
    L.wait(HOUR);
    expect(state().refused.map((r) => r.reason)).toEqual(["params_unknown"]);
    for (const next of [NEW, OLD, NEW]) {
      expect(state().install_records.settings).toEqual([{ named: newer, in_force: older }]);
      expect(settingsUnreadableAt(state(), 1, seqOf)).toBe(true);
      expect(settingsUnreadableByLedger(state(), OLD)).toBe(true);
      expect(settingsUnreadableAt(state(), 2, seqOf)).toBe(false);
      adopt(next);
    }
  });

  it("counts no refused setting left in the mailbox, where a record needs no signature to be written", () => {
    const L = new Ledger();
    const key = newKey(K1);
    L.genesis([key]);
    const fields = { release_sha256: newer, changes: [change], expires: null };
    const left = L.put("install.params", K1, fields, { key: null, mailbox: true, refused: true });
    L.wait(HOUR);
    const state = fold(L.input({ trust: { models: [], release: OLD } }), L.now());
    expect(state.refused).toMatchObject([{ source: "mailbox", body_sha256: left.body_sha256 }]);
    expect(state.install_records.settings).toEqual([]);
  });

  // Away mode holds a sole approver's return past its own wait, and ending it early applies the return at once.
  it.each(["before", "after"] as const)(
    "blocks a return applied when away mode ended early, for a setting signed %s that end was signed",
    (when) => {
      const L = new Ledger();
      const key = newKey(K1);
      L.genesis([key]);
      const state = () => fold(L.input({ trust: { models: [], release: NEW } }), L.now());
      const trust = { ...state().trust.own } as Json;
      const put = (kind: string, fields: Record<string, Json>, o: PutOpts = {}) =>
        L.put(kind, K1, fields, { key, ...o });
      put("release.adopt", { ...NEW, trust });
      L.wait(4 * DAY);
      expect(state().trust.adopted?.release_sha256).toBe(NEW.release_sha256);

      const until = iso(L.t + 20 * DAY);
      setAway(L, key, until, null);
      const back = put("release.adopt", { ...OLD, trust });
      L.wait(6 * DAY);
      const sign = () => {
        const fields = { release_sha256: NEW.release_sha256, changes: [change], expires: null };
        return put("install.params", fields, { refused: true });
      };
      const early = when === "before" ? sign() : null;
      const end = setAway(L, key, null, until);
      L.wait(HOUR);
      const setting = early ?? sign();
      // The newer release is in force while the setting is signed, and the return still waits.
      expect(state().trust.adopted?.release_sha256).toBe(NEW.release_sha256);
      expect(state().install_records.adoptions.at(-1)).toMatchObject({ body_sha256: back.body_sha256, lane: "active" });

      L.wait(13 * HOUR);
      const s = state();
      expect(s.decisions.find((d) => d.body_sha256 === end.body_sha256)?.status).toBe("applied");
      expect(s.trust.adopted?.release_sha256).toBe(OLD.release_sha256);
      const applied = effectiveAdoptions(s).at(-1);
      expect(applied?.body_sha256).toBe(back.body_sha256);
      // Its recorded time is days before the setting, which was signed on the newer release all the same.
      expect(applied?.effective_at).toBeLessThan(setting.lm - DAY);
      expect(s.install_records.settings).toEqual([{ named: newer, in_force: newer }]);
      expect(s.refused.map((r) => r.body_sha256)).toEqual([setting.body_sha256]);
      expect(settingsUnreadableAt(s, 1, seqOf)).toBe(true);
      expect(settingsUnreadableByLedger(s, OLD)).toBe(true);
      expect(settingsUnreadableAt(s, 2, seqOf)).toBe(false);
    },
  );
});

describe("which way a release goes by its version", () => {
  const ASCENDING = [
    "0.9.0",
    "1.0.0-alpha.1",
    "1.0.0-alpha.2",
    "1.0.0-alpha.10",
    "1.0.0-alpha.beta",
    "1.0.0-rc.1",
    "1.0.0",
    "1.0.1-alpha.1",
    "1.0.1",
  ];
  const named = (version: string) => ({ version, release_sha256: sha256Hex(version) });
  const on = (version: string, before: readonly string[] = []) =>
    ({
      trust: { adopted: named(version) },
      install_records: {
        adoptions: [...before, version].map((v, i) => ({ ...named(v), seq: i, effective_at: i, lane: "effective" })),
      },
    }) as unknown as FoldState;

  it("orders prereleases before their release, for a release never adopted before", () => {
    for (const [i, from] of ASCENDING.entries())
      for (const [j, to] of ASCENDING.entries()) {
        expect(returnsByLedger(on(from), named(to)), `${from} to ${to}`).toBe(j < i);
        expect(forwardUnread([], named(from), named(`v${to}`)), `${from} to v${to}`).toBe(j > i);
      }
  });

  it("goes forward to a prerelease adopted before, and back to an older one", () => {
    const state = on("0.1.0-alpha.4", ["0.1.0-alpha.4", "0.1.1-alpha.1"]);
    expect(returnsByLedger(state, named("0.1.1-alpha.1"))).toBe(false);
    expect(returnsByLedger(state, named("0.1.0-alpha.3"))).toBe(true);
  });

  it("takes only a newer version never adopted before as forward while the release files are unread", () => {
    const to = named("1.0.1");
    expect(forwardUnread([], named("1.0.0"), to)).toBe(true);
    expect(forwardUnread(effectiveAdoptions(on("1.0.0", ["1.0.1"])), named("1.0.0"), to)).toBe(false);
    // One that is newer than the last adoption can still be older than what is installed.
    expect(forwardUnread(effectiveAdoptions(on("1.0.0", ["1.0.2"])), named("1.0.0"), to)).toBe(false);
    for (const version of ["1.0.0", "", "next", "1.0", "1.0.1-"])
      expect(forwardUnread([], named("1.0.0"), { ...to, version }), version).toBe(false);
  });
});
