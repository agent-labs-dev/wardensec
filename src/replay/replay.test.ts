import { beforeAll, describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { resetCounters } from "../rules/__fixtures__/estate.js";
import { selfCodeSpec } from "../rules/selfcodes.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/authority-run.js";
import { type AuthorityReplayResult, type AuthorityScenario, replayAuthority } from "./authority.js";
import { REPLAY_COVERAGE } from "./coverage.js";
import {
  DEFEND_FORGED,
  DEFEND_SCENARIOS,
  DEFEND_SOLO_CANCELLED,
  DEFEND_SOLO_CRITICAL,
  DEFEND_TWO_KEEPERS,
  DEFEND_UNCONFIRMED,
  type DefendReplayResult,
  replayDefend,
} from "./defend.js";
import { HAND_SCAN } from "./hand-scan.js";
import { type ReplayScenario, replay } from "./scenario.js";
import { AUTHORITY_COMMITMENT_SWAP } from "./scenarios/authority-commitment-swap.js";
import { AUTHORITY_DELETE_MARKER } from "./scenarios/authority-delete-marker.js";
import { AUTHORITY_QUIET_BLAST } from "./scenarios/authority-quiet-blast.js";
import { AUTHORITY_ROGUE_FREEZE } from "./scenarios/authority-rogue-freeze.js";
import { AUTHORITY_STALE_REPLAY } from "./scenarios/authority-stale-replay.js";
import { AUTHORITY_TAKEOVER } from "./scenarios/authority-takeover.js";
import { STOLEN_KEY } from "./stolen-key.js";

// The authority scenarios install licences: policy writes need one the shipped keys would verify, so a test key
// stands in for the shipped list and for the release's own trust file (as src/cli/license.test.ts does). The kernel
// still verifies a real signature. The detection scenarios above never read a licence.
vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

// The replayed attack is a build gate: every step with a rule behind it is detected, every declared gap stays a
// gap until a rule closes it, the engine ran clean over the estate, and the number the board shows is the number
// this commit proved.
function holds(scenario: ReplayScenario): void {
  resetCounters();
  const result = replay(scenario);

  it("runs the whole registry over the estate without a rule error", () => {
    expect(result.errors).toEqual([]);
  });

  it.each(scenario.steps.map((s) => [s.id, s] as const))("%s", (id, step) => {
    const r = result.steps.find((s) => s.id === id);
    if (r === undefined) throw new Error(id);
    if ("gap" in step.expect) {
      expect(
        r.held,
        `${id}: ${step.expect.rule} "${step.expect.title}" now fires — move the step to an expectation and update the coverage`,
      ).toBe(true);
    } else if ("silent" in step.expect) {
      expect(r.held, `${id}: ${step.expect.rule} fired on ${step.expect.silent}, which must stay silent`).toBe(true);
    } else {
      expect(r.detected, `${id}: expected ${step.expect.rule} "${step.expect.title}"`).toBe(true);
    }
  });
}

describe("replay: hand-scan parity", () => {
  holds(HAND_SCAN);
});

describe("replay: the stolen-key intrusion", () => {
  holds(STOLEN_KEY);
  resetCounters();
  const result = replay(STOLEN_KEY);

  it("the board's number is the number this build proved", () => {
    expect({ scenario: result.scenario, detected: result.detected, total: result.total, gaps: result.gaps }).toEqual({
      scenario: REPLAY_COVERAGE.scenario,
      detected: REPLAY_COVERAGE.detected,
      total: REPLAY_COVERAGE.total,
      gaps: [...REPLAY_COVERAGE.gaps],
    });
    expect(result.detected).toBe(result.expected);
  });

  it("a gap is held to its closing rule and title: the day they fire, the harness says so", () => {
    resetCounters();
    const closed = replay({
      ...STOLEN_KEY,
      steps: [
        {
          id: "would-close",
          attck: ["T1136.003"],
          what: "A gap whose closing title the registry already produces",
          expect: { gap: "pretend", rule: "V-003", title: "IAM role created" },
        },
      ],
    });
    expect(closed.steps[0]).toMatchObject({ detected: true, held: false });
    expect(closed.detected).toBe(0);
    expect(closed.gaps).toEqual(["would-close"]);
  });

  it("every step cites at least one technique and says what happened in plain words", () => {
    for (const s of STOLEN_KEY.steps) {
      expect(s.attck.length, s.id).toBeGreaterThan(0);
      expect(s.what.length, s.id).toBeGreaterThan(30);
      for (const t of s.attck) expect(t, s.id).toMatch(/^T[0-9]{4}(\.[0-9]{3})?$/);
    }
  });
});

// the base authority scenarios (authority design 6, "Replay scenarios"): each attack on the ledger raises its self
// codes, never the codes of the outcome it wanted, and leaves the findings set as the honest ledger has it.
const AUTHORITY_SCENARIOS: readonly AuthorityScenario[] = [
  AUTHORITY_STALE_REPLAY,
  AUTHORITY_DELETE_MARKER,
  AUTHORITY_COMMITMENT_SWAP,
  AUTHORITY_QUIET_BLAST,
  AUTHORITY_TAKEOVER,
  AUTHORITY_ROGUE_FREEZE,
];

// What each scenario's fold must also show: the attack refused for its own reason, or held where it would have bitten.
const HOLDS: Record<string, (r: AuthorityReplayResult) => void> = {
  "authority-stale-replay": (r) => {
    expect(r.attacked.state.refused.map((x) => [x.kind, x.reason])).toEqual([["policy.change", "replay"]]);
    expect(r.attacked.policy.values["allowlists.known_external_accounts"]).toEqual([]);
  },
  "authority-delete-marker": (r) => {
    // The version beneath the marker is read: the vendor stays off the list, and nothing is degraded.
    expect(r.attacked.state.degraded).toBeNull();
    expect(r.attacked.state.tampered).toHaveLength(1);
    expect(r.attacked.policy.values["allowlists.known_external_accounts"]).toEqual([]);
  },
  "authority-commitment-swap": (r) => {
    expect(r.attacked.state.refused.map((x) => [x.kind, x.reason])).toEqual([
      ["regenesis", "recovery_signed_mismatch"],
    ]);
    expect(r.attacked.state.epoch).toBe(1);
    expect(r.attacked.state.roster.keepers.map((k) => k.state)).toEqual(["confirmed", "confirmed"]);
  },
  "authority-quiet-blast": (r) => {
    // The decision stands in the ledger; it is the run that holds it, so its findings stay as loud as no quiet at all.
    expect(r.attacked.policy.values["allowlists.known_external_accounts"]).toHaveLength(1);
    expect(r.findings.filter((f) => f.startsWith("V-009 ")).length).toBe(2);
  },
  "authority-takeover": (r) => {
    expect(r.attacked.state.refused.map((x) => [x.kind, x.reason])).toEqual([["policy.change", "outside_window"]]);
    const lone = r.attacked.state.decisions.find((d) => d.kind === "policy.change");
    expect(lone).toMatchObject({
      status: "pending",
      need: 2,
      counted: [r.attacked.state.roster.keepers[0]?.keeper_id],
    });
    expect(r.attacked.policy.values["rules.status"]).toBeUndefined();
  },
  "authority-rogue-freeze": (r) => {
    const s = r.attacked.state;
    expect(s.freezes.filter((f) => f.in_force)).toHaveLength(2);
    expect(s.decisions.find((d) => d.kind === "policy.change")).toMatchObject({ status: "pending", need: 2 });
  },
};

describe("replay: the base authority scenarios", () => {
  const results = new Map<string, AuthorityReplayResult>();
  beforeAll(async () => {
    for (const s of AUTHORITY_SCENARIOS) results.set(s.id, await replayAuthority(s));
  }, 120_000);
  const resultOf = (id: string): AuthorityReplayResult => {
    const r = results.get(id);
    if (r === undefined) throw new Error(id);
    return r;
  };

  it("are the six this build names, each told in plain words", () => {
    expect(AUTHORITY_SCENARIOS.map((s) => s.id)).toEqual([
      "authority-stale-replay",
      "authority-delete-marker",
      "authority-commitment-swap",
      "authority-quiet-blast",
      "authority-takeover",
      "authority-rogue-freeze",
    ]);
    for (const s of AUTHORITY_SCENARIOS) {
      expect(s.what.length, s.id).toBeGreaterThan(30);
      for (const code of [...s.codes, ...(s.never ?? [])]) expect(() => selfCodeSpec(code), code).not.toThrow();
    }
  });

  describe.each(AUTHORITY_SCENARIOS.map((s) => [s.id, s] as const))("%s", (id, s) => {
    it("the honest ledger folds clean and licensed, raising none of the attack's codes", () => {
      const r = resultOf(id);
      expect(r.honest.state.degraded).toBeNull();
      expect(r.honest.held.license.state).toBe("valid");
      const honest = new Set(r.honest.signals.map((x) => x.code));
      for (const code of s.codes) expect(honest.has(code), code).toBe(false);
    });

    it("raises its self codes, and none of the outcome the attack wanted", () => {
      const r = resultOf(id);
      for (const code of s.codes) expect(r.codes, code).toContain(code);
      for (const code of s.never ?? []) expect(r.codes, code).not.toContain(code);
    });

    it("leaves the findings set unchanged", () => {
      const r = resultOf(id);
      expect(r.errors).toEqual([]);
      expect(r.findings.length).toBeGreaterThan(0);
      expect(r.findings).toEqual(r.reference);
    });

    it("holds the attack where it would have bitten", () => {
      HOLDS[id]?.(resultOf(id));
      expect(HOLDS[id], `${id} has no fold check`).toBeDefined();
    });
  });

  it("authority-rogue-freeze: the freezes lapse after 72 hours and cannot be repeated within seven days", () => {
    const w = AUTHORITY_ROGUE_FREEZE.honest();
    AUTHORITY_ROGUE_FREEZE.attack(w);
    const [rogue, b] = w.keys;
    if (rogue === undefined || b === undefined) throw new Error("keys");
    w.L.wait(72 * 3_600_000);
    const again = w.L.put(
      "credential.freeze",
      rogue.keeper,
      { credential_id: b.credential_id, reason: "suspect" },
      { key: rogue, link: "anchor", refused: true },
    );
    const s = fold(w.L.input({ sts_account_id: w.L.account }), w.L.now());
    expect(s.freezes.filter((f) => f.in_force)).toEqual([]);
    expect(s.refused.find((x) => x.body_sha256 === again.body_sha256)?.reason).toBe("freeze_repeat");
  });
});

// (defend 12; 4.3, 6.2): the Defend scenarios. A console-signed act runs through the verifier's own judge,
// confirmation, cancel, hold, ledger, hands and revert over a fake account, and the scanner's own audit reads what the
// account recorded. The verifier's own writes never raise anything; every lie the cloud tells about Defend is named.
describe("replay: the Defend scenarios (DF-S57)", () => {
  const results = new Map<string, DefendReplayResult>();
  beforeAll(async () => {
    for (const s of DEFEND_SCENARIOS) results.set(s.id, await replayDefend(s));
  });
  const of = (id: string): DefendReplayResult => {
    const r = results.get(id);
    if (r === undefined) throw new Error(id);
    return r;
  };
  const LEDGER_RUN = [
    "accepted",
    "intent:attach_role_policy",
    "applied:attach_role_policy",
    "read_back_ok:attach_role_policy",
    "revert_intent:detach_role_policy",
    "applied:detach_role_policy",
    "reverted:detach_role_policy",
  ];
  const DENY_ALL = "arn:aws:iam::444455556666:policy/wardensec/Wardensec-Defend-DenyAll";

  it("are the five this build names, each told in plain words", () => {
    expect(DEFEND_SCENARIOS.map((s) => s.id)).toEqual([
      "defend-solo-critical",
      "defend-solo-cancelled",
      "defend-two-keepers",
      "defend-unconfirmed",
      "defend-forged",
    ]);
    for (const s of DEFEND_SCENARIOS) expect(s.what).toMatch(/^[A-Z][^\n]{20,200}[.:]$/);
  });

  it("one keeper: confirmation by mail, the hold announced, the settle minute, then the act runs and is undone", () => {
    const r = of(DEFEND_SOLO_CRITICAL.id);
    expect(r.sweeps).toEqual(["pending_quorum", "held", "held", "passed:wait", "passed:execute"]);
    expect(r.mails).toEqual(["SIGN", "CONFIRM", "HOLD", "APPROVED", "ACTED", "REVERTED"]);
    expect(r.mail_texts.filter((text) => /^(APPROVED|ACTED)\n/.test(text)).map((text) => text.split("\n")[1])).toEqual([
      "This action was approved. Warden is applying it.",
      "Warden changed your environment. Warden checked the result for one item.",
    ]);
    expect(r.ledger).toEqual(LEDGER_RUN);
    expect(r.attached_live).toEqual([DENY_ALL]);
    expect(r.attached).toEqual([]);
    // The tick counts the held act while it waits, and stops once it is decided.
    expect(r.holds_pending).toEqual([0, 1, 1, 1, 0]);
  });

  it("one keeper cancels during the hold: refused `cancelled`, nothing changed, no ACTED", () => {
    const r = of(DEFEND_SOLO_CANCELLED.id);
    expect(r.sweeps).toEqual(["pending_quorum", "held", "refused:cancelled", "decided"]);
    expect(r.ledger).toEqual(["refused"]);
    expect(r.mails).toEqual(["SIGN", "CONFIRM", "HOLD"]);
    expect(r.attached_live).toEqual([]);
    expect(r.attached).toEqual([]);
    expect(r.holds_pending).toEqual([0, 1, 0, 0]);
  });

  it("two keepers: the second keeper's confirmation, no hold, the act runs at once", () => {
    const r = of(DEFEND_TWO_KEEPERS.id);
    expect(r.sweeps).toEqual(["pending_quorum", "passed"]);
    expect(r.mails).toEqual(["SIGN", "CONFIRM", "APPROVED", "ACTED", "REVERTED"]);
    expect(r.mail_texts.filter((text) => /^(APPROVED|ACTED)\n/.test(text)).map((text) => text.split("\n")[1])).toEqual([
      "This action was approved. Warden is applying it.",
      "Warden changed your environment. Warden checked the result for one item.",
    ]);
    expect(r.ledger).toEqual(LEDGER_RUN);
    expect(r.holds_pending).toEqual([0, 0]);
  });

  it("an unconfirmed act on a target no incident suggests runs out unrun", () => {
    const r = of(DEFEND_UNCONFIRMED.id);
    expect(r.sweeps).toEqual(["pending_quorum", "pending_quorum", "refused:second_keeper_missing"]);
    expect(r.ledger).toEqual(["refused"]);
    expect(r.attached).toEqual([]);
  });

  it("the verifier's own writes are recognized: C10 and C11 pass and raise nothing", () => {
    for (const id of [DEFEND_SOLO_CRITICAL.id, DEFEND_TWO_KEEPERS.id]) {
      const a = of(id).audit;
      expect(a.signals).toEqual([]);
      expect(a.gaps).toEqual([]);
      expect(a.c10).toMatchObject({ status: "PASS", writes: 2, matched: 2, unledgered: 0, missing: 0 });
      expect(a.c11.status).toBe("PASS");
    }
    for (const id of [DEFEND_SOLO_CANCELLED.id, DEFEND_UNCONFIRMED.id]) {
      expect(of(id).audit.c10).toMatchObject({ status: "PASS", writes: 0 });
    }
  });

  it("every lie the cloud tells about Defend is named, and the real act still reads as its own", () => {
    const r = of(DEFEND_FORGED.id);
    expect(r.ledger).toEqual(LEDGER_RUN);
    expect(r.audit.signals.map((s) => s.code).sort()).toEqual([
      "DEFEND_IDENTITY_SPOOFED",
      "DEFEND_UNLEDGERED_WRITE",
      "DEFEND_VERIFIER_SILENT",
    ]);
    expect(r.audit.c10).toMatchObject({ status: "FAIL", writes: 3, matched: 2, unledgered: 1 });
    expect(r.audit.c11.status).toBe("FAIL");
    // The forged write is still on the role: the scanner names it; nothing here undoes what the ledger never did.
    expect(r.attached).toEqual([DENY_ALL]);
  });

  it("gives the run record its numbers from the same ledger", async () => {
    expect(of(DEFEND_SOLO_CRITICAL.id).integrity).toEqual({
      seq: 7,
      live: 0,
      applied_24h: 1,
      reverted_24h: 1,
      // refusals in the same 24 hours.
      refused_24h: 0,
      paused: false,
      tick_age_s: 60,
    });
    expect(of(DEFEND_SOLO_CANCELLED.id).integrity).toMatchObject({ seq: 1, applied_24h: 0, reverted_24h: 0 });
    expect(of(DEFEND_FORGED.id).integrity.tick_age_s).toBe(1800);
    // Before the box's end the act is live.
    const live = await replayDefend({ ...DEFEND_TWO_KEEPERS, revert: false });
    expect(live.integrity).toMatchObject({ seq: 4, live: 1, applied_24h: 1, reverted_24h: 0 });
  });

  it("is deterministic: the same scenario replays to the same result", async () => {
    const again = await replayDefend(DEFEND_SOLO_CRITICAL);
    const first = of(DEFEND_SOLO_CRITICAL.id);
    expect({ ...again, audit: again.audit.c10 }).toEqual({ ...first, audit: first.audit.c10 });
  });
});
