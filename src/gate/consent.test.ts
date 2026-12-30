import { describe, expect, it } from "vitest";
import type { AdoptionView, FoldState } from "../authority/kernel/fold.js";
import { defendOn } from "../console/routes/defend.js";
import { TRUST_PATH_FILES } from "../release/files.js";
import { DEFEND_LICENSE_WORDS, parseGateRequest, STACKS } from "./api.js";
import { type ConsentInput, decideConsent, defendEnabled, defendLicensed, type ReleaseFacts } from "./apply/consent.js";
import { bindingAdoption } from "./apply/rollback.js";

// Consent. After genesis a plan runs without new adoption only for the newest effectively adopted release, or a
// rollback to one effectively adopted earlier at or above the adopted floor and the index minimum. Otherwise it needs
// `adoption.effective` (GATE_NEEDS_ADOPTION) when the derived delta widens, the manifests disagree, any
// TRUST_PATH_FILES file changed, a parameter is new, or a schema `writes` rises; else `adoption.active`, in which only
// a stack plan whose template equals the adopted one, or the Kubernetes plan that moves only the scanner Job, executes.
// An adoption counts only when the gate's own verifyRelease and index vouch for its release (else
// GATE_ADOPTION_UNSIGNED), and only in distribution's form (or genesis's). A Defend stack plan needs an effective
// defend.enable (GATE_NEEDS_DEFEND), before genesis too.

const A = "a".repeat(64);
const B = "b".repeat(64);
const C = "c".repeat(64);
const h = (c: string) => c.repeat(64);

function release(sha: string, seq: number, over: Partial<ReleaseFacts> = {}): ReleaseFacts {
  const files = new Map<string, string>([
    ...TRUST_PATH_FILES.map((f) => [f, h("1")] as [string, string]),
    ["wardensec-hub.yaml", h("2")],
    ["wardensec-defend.yaml", h("3")],
  ]);
  return {
    release_sha256: sha,
    version: `1.${seq}.0`,
    seq,
    rollback_floor: 1,
    files,
    schema: { authority: 1, config: 1, ledger: 1, state: 1 },
    reads_min: { authority: 1, config: 1, ledger: 1, state: 1 },
    ...over,
  };
}

function adoption(
  sha: string,
  seq: number,
  lane: "active" | "effective",
  over: Partial<AdoptionView> = {},
): AdoptionView {
  return {
    body_sha256: seq === 0 ? null : h(String(seq % 10)),
    seq,
    version: "1.0.0",
    release_sha256: sha,
    release_seq: seq === 0 ? null : seq,
    rollback: false,
    below_floor: false,
    lane,
    active_ms: 0,
    effective_at: lane === "effective" ? 0 : null,
    ...over,
  };
}

const ADOPTED = release(A, 5);
const SAME = (sha: string, seq: number) => release(sha, seq);

function input(over: Partial<ConsentInput> = {}): ConsentInput {
  // The releases the gate loaded: the test's own target and adopted first, then the defaults by hash.
  const loaded = [over.target, over.adopted, ADOPTED, release(C, 4), SAME(B, 6)];
  return {
    facts: (sha) => loaded.find((r) => r?.release_sha256 === sha) ?? null,
    mode: "signed",
    plan: { kind: "stack", stack: "hub" },
    target: SAME(B, 6),
    adopted: ADOPTED,
    // What runs is the adopted release unless a test says otherwise.
    running: over.adopted === null ? [] : [over.adopted ?? ADOPTED],
    adoptions: [adoption(A, 0, "effective")],
    vouched: () => true,
    index_minimum: 1,
    derived: { widens: false, declared_agrees: true },
    param_new: [],
    defend_enabled: false,
    defend_licensed: false,
    ...over,
  };
}

it.each([
  ["alpha.3", 11],
  ["train four", 15],
])("refuses the %s store at release admission", (_, written) => {
  const older = release(A, 1, { schema: { authority: 4, config: 2, ledger: 2, state: Number(written) } });
  const target = release(B, 2, { reads_min: { authority: 1, config: 1, ledger: 1, state: 17 } });
  expect(decideConsent(input({ adopted: older, target }))).toMatchObject({
    ok: false,
    refusals: [{ code: "GATE_UPGRADE_SCHEMA", detail: expect.stringContaining("warden uninstall") }],
  });
});

describe("D-G4 consent", () => {
  it("needs nothing for the newest effectively adopted release", () => {
    const r = decideConsent(input({ target: ADOPTED }));
    expect(r).toMatchObject({ ok: true, needs: [], executable: true, lane: "adopted" });
  });

  it("needs nothing to roll back to a release adopted earlier at or above the adopted floor", () => {
    const older = release(C, 4);
    const adoptions = [adoption(C, 0, "effective"), adoption(A, 3, "effective")];
    expect(decideConsent(input({ target: older, adoptions }))).toMatchObject({
      ok: true,
      needs: [],
      executable: true,
      lane: "rollback",
    });
    // Below the adopted floor: a rollback needs an effective adoption.
    const floored = { ...ADOPTED, rollback_floor: 5 };
    expect(decideConsent(input({ target: older, adoptions, adopted: floored }))).toMatchObject({
      needs: ["adoption.effective"],
      executable: false,
    });
    // Below the index minimum it is refused: no keeper record moves the minimum, only a root reset line (this assertion
    // said `needs: adoption.effective`, before the rollback rules landed).
    expect(decideConsent(input({ target: older, adoptions, index_minimum: 5 }))).toMatchObject({
      ok: false,
      refusals: [{ code: "ROLLBACK_BELOW_FLOOR" }],
    });
  });

  it("a Defend rollback still waits for a rollback: true adoption", () => {
    const older = release(C, 4);
    const base = { target: older, defend_enabled: true, plan: { kind: "stack", stack: "defend" } as const };
    const r = decideConsent(input({ ...base, adoptions: [adoption(C, 0, "effective"), adoption(A, 3, "effective")] }));
    expect(r).toMatchObject({ needs: ["adoption.effective"], executable: false });
    const ok = decideConsent(
      input({
        ...base,
        adoptions: [
          adoption(C, 0, "effective"),
          adoption(A, 3, "effective"),
          adoption(C, 4, "active", { rollback: true }),
        ],
      }),
    );
    expect(ok).toMatchObject({ executable: false });
    const done = decideConsent(
      input({
        ...base,
        adopted: older,
        adoptions: [adoption(A, 3, "effective"), adoption(C, 4, "effective", { rollback: true })],
      }),
    );
    expect(done).toMatchObject({ executable: true });
  });

  it("same powers: needs adoption.active; executes in that live-event reader only for an unchanged template", () => {
    const pending = decideConsent(input());
    expect(pending).toMatchObject({ ok: true, needs: ["adoption.active"], executable: false });
    expect(pending.ok && pending.blockers.map((b) => b.code)).toEqual(["GATE_NEEDS_ADOPTION"]);
    const active = [adoption(A, 0, "effective"), adoption(B, 1, "active")];
    expect(decideConsent(input({ adoptions: active }))).toMatchObject({ needs: ["adoption.active"], executable: true });
    // A stack plan whose template differs from the adopted release's waits for effective adoption.
    const changed = release(B, 6, { files: new Map([...SAME(B, 6).files, ["wardensec-hub.yaml", h("9")]]) });
    expect(decideConsent(input({ adoptions: active, target: changed }))).toMatchObject({
      needs: ["adoption.effective"],
      executable: false,
    });
    // Only the scanner move executes in the active lane among Kubernetes plans.
    expect(
      decideConsent(input({ adoptions: active, target: changed, plan: { kind: "kube", scanner_only: true } })),
    ).toMatchObject({ executable: true });
    expect(decideConsent(input({ adoptions: active, plan: { kind: "kube", scanner_only: false } }))).toMatchObject({
      needs: ["adoption.effective"],
      executable: false,
    });
  });

  it("needs adoption.effective for every widening reason, and names it", () => {
    const cases: [Partial<ConsentInput>, string][] = [
      [{ derived: { widens: true, declared_agrees: true } }, "the derived delta widens or removes detection"],
      [
        { derived: { widens: false, declared_agrees: false } },
        "the release's manifests disagree with the install service's derivation",
      ],
      [{ derived: null }, "the install service has not derived the delta"],
      [{ param_new: ["NewKnob"] }, "a parameter is new: NewKnob"],
    ];
    for (const [over, reason] of cases) {
      const r = decideConsent(input(over));
      expect(r).toMatchObject({ ok: true, needs: ["adoption.effective"], executable: false });
      expect(r.ok && r.reasons).toContain(reason);
    }
  });

  it("C37: a change to any TRUST_PATH_FILES file always needs effective adoption", () => {
    for (const f of TRUST_PATH_FILES) {
      const t = release(B, 6, { files: new Map([...SAME(B, 6).files, [f, h("8")]]) });
      const r = decideConsent(input({ target: t, plan: { kind: "kube", scanner_only: true } }));
      expect(r).toMatchObject({ needs: ["adoption.effective"] });
      expect(r.ok && r.reasons).toContain(`trust path changed: ${f}`);
    }
    // A trust-path file dropped from the target counts too.
    const dropped = new Map(SAME(B, 6).files);
    dropped.delete("authority-kernel.js");
    expect(decideConsent(input({ target: release(B, 6, { files: dropped }) }))).toMatchObject({
      needs: ["adoption.effective"],
    });
  });

  it("a schema writes rise is a one-way door: effective adoption, with the warrant's sentence", () => {
    const t = release(B, 6, { schema: { authority: 1, config: 1, ledger: 1, state: 5 } });
    const r = decideConsent(input({ target: t }));
    expect(r).toMatchObject({ needs: ["adoption.effective"] });
    expect(r.ok && r.warrant).toEqual(["this release writes state schema 5; 1.5.0 and older cannot read it"]);
  });

  it("an effective adoption makes a widening plan executable", () => {
    const r = decideConsent(
      input({ param_new: ["NewKnob"], adoptions: [adoption(A, 0, "effective"), adoption(B, 1, "effective")] }),
    );
    // The adopted facts the gate loaded must be the newest effective one.
    expect(r).toMatchObject({ ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED" }] });
    const ok = decideConsent(
      input({
        target: SAME(B, 6),
        adopted: SAME(B, 6),
        param_new: ["NewKnob"],
        adoptions: [adoption(A, 0, "effective"), adoption(B, 1, "effective")],
      }),
    );
    expect(ok).toMatchObject({ ok: true, executable: true, lane: "adopted" });
  });

  it("an adoption of bytes the install service cannot verify is void: GATE_ADOPTION_UNSIGNED", () => {
    const r = decideConsent(
      input({
        param_new: ["NewKnob"],
        adoptions: [adoption(A, 0, "effective"), adoption(B, 1, "active")],
        vouched: (sha) => sha !== B,
      }),
    );
    expect(r).toMatchObject({ ok: true, executable: false });
    expect(r.ok && r.blockers.map((b) => b.code)).toEqual(["GATE_ADOPTION_UNSIGNED", "GATE_NEEDS_ADOPTION"]);
  });

  // the authority form (Install › Version's) counts once effective, after the kernel's widening-row hold, as the
  // ledger's adopted release does; while it is only active it is no consent.
  it("an authority-form adoption is consent for the install service only once effective", () => {
    const authorityForm = adoption(B, 1, "effective", { release_seq: null });
    const bound = (...rows: AdoptionView[]) => {
      const walk = bindingAdoption(rows, () => true, input().facts);
      return walk.ok ? walk.binding?.adoption.release_sha256 : walk;
    };
    expect(bound(adoption(A, 0, "effective"), authorityForm)).toBe(B);
    const held = adoption(B, 1, "active", { release_seq: null });
    expect(bound(adoption(A, 0, "effective"), held)).toBe(A);
    const r = decideConsent(
      input({ adoptions: [adoption(A, 0, "effective"), adoption(B, 1, "active", { release_seq: null })] }),
    );
    expect(r).toMatchObject({ executable: false });
  });

  it("refuses after the first signature when no adoption the install service can verify is effective", () => {
    expect(decideConsent(input({ vouched: () => false }))).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED" }],
    });
    expect(decideConsent(input({ adopted: null }))).toMatchObject({ ok: false });
  });

  it("before the first signature every plan is executable on the installer's authority, but Defend still is not", () => {
    const pre = input({ mode: "pre_genesis", adopted: null, adoptions: [], param_new: ["X"], derived: null });
    expect(decideConsent(pre)).toMatchObject({ ok: true, needs: [], executable: true, lane: "pre_genesis" });
    // with a Defend licence the missing record is the defend.enable; without one, the licence (below).
    expect(decideConsent({ ...pre, defend_licensed: true, plan: { kind: "stack", stack: "defend" } })).toMatchObject({
      ok: true,
      needs: ["defend.enable"],
      executable: false,
      blockers: [{ code: "GATE_NEEDS_DEFEND" }],
    });
  });
});

describe("D-G4 GATE_NEEDS_DEFEND", () => {
  it("the install service names the Defend stack again now that it checks defend.enable", () => {
    expect(Object.keys(STACKS)).toContain("wardensec-defend");
    const plan = { op: "plan", release_sha256: A, index_chain: [], stack: "wardensec-defend", keeper_params: {} };
    expect(parseGateRequest(plan).ok).toBe(true);
  });

  it("refuses a Defend plan without an effective defend.enable, and plans it with one", () => {
    const off = decideConsent(
      input({ target: ADOPTED, plan: { kind: "stack", stack: "defend" }, defend_licensed: true }),
    );
    expect(off).toMatchObject({ ok: true, needs: ["defend.enable"], executable: false });
    expect(off.ok && off.blockers.map((b) => b.code)).toEqual(["GATE_NEEDS_DEFEND"]);
    const on = decideConsent(
      input({ target: ADOPTED, plan: { kind: "stack", stack: "defend" }, defend_enabled: true }),
    );
    expect(on).toMatchObject({ ok: true, needs: [], executable: true });
    // Every other stack ignores the Defend state.
    expect(decideConsent(input({ target: ADOPTED, defend_enabled: false }))).toMatchObject({ executable: true });
  });

  // the gate plan path. With no Defend licence the Defend stack is refused in plain words, before genesis and after;
  // once Defend is on (which the kernel admits only under a Defend licence) a lapsed licence blocks nothing.
  it("refuses a Defend plan without a Defend licence in plain words, and never blocks one Defend is on for", () => {
    for (const mode of ["pre_genesis", "signed"] as const) {
      const r = decideConsent(input({ mode, target: ADOPTED, plan: { kind: "stack", stack: "defend" } }));
      expect(r).toMatchObject({ ok: true, needs: ["defend.enable"], executable: false });
      expect(r.ok && r.blockers).toEqual([{ code: "GATE_NEEDS_DEFEND_LICENSE", detail: DEFEND_LICENSE_WORDS }]);
    }
    expect(DEFEND_LICENSE_WORDS).toMatch(/^Defend is off: it turns on only with a Defend licence/);
    const on = decideConsent(
      input({
        target: ADOPTED,
        plan: { kind: "stack", stack: "defend" },
        defend_enabled: true,
        defend_licensed: false,
      }),
    );
    expect(on).toMatchObject({ ok: true, needs: [], executable: true });
  });

  it("reads the Defend licence from the install service's own fold, and Defend on only from the kernel's one reading", () => {
    const status = (features: string[]) => ({ state: "valid" as const, features });
    expect(defendLicensed({ license: status(["watch", "defend"]) })).toBe(true);
    expect(defendLicensed({ license: status(["watch"]) })).toBe(false);
    expect(defendLicensed({ license: { state: "expired", features: ["defend"] } })).toBe(false);
    expect(defendLicensed({ license: { state: "unlicensed" } })).toBe(false);
  });

  // This test's subject changed: Defend on or off is the fold's one reading (kernel/kinds/defend.ts), which the gate
  // takes as it is; the kernel's tests (kernel/defend-on.test.ts) prove the paths, the forged readback, the wait, the
  // cancel, the scope and the ruling that a later defend.enable turns Defend on again after a disable.
  it("plans Defend exactly when the fold's one reading says Defend is on, as the judge decides", () => {
    const status = (on: boolean, off_by: string | null = null) =>
      ({ defend: { on: on ? { source: "record", classes: [] } : null, off_by, pending: [] } }) as unknown as FoldState;
    for (const folds of [status(false), status(true), status(false, h("d"))]) {
      expect(defendEnabled(folds)).toBe(defendOn(folds));
    }
    expect(defendEnabled(status(true))).toBe(true);
    expect(defendEnabled(status(false, h("d")))).toBe(false);
  });
});
