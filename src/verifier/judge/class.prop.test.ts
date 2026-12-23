import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { DEFEND_ACTIONS, type DefendAction } from "../actions/table.js";
import { readEvidence, readTarget } from "../parse.js";
import { actBody } from "../testing/judge.js";
import { type CitedInventory, type ClassInput, frozenClass } from "./class.js";
import { DEFEND_HARD_LIMITS } from "./limits.js";

// The class is a function only of the action table, signed authority facts and the cited inventory. Live reads are not
// an input, so mutating any of them never raises it; every raising fact only raises; a standard act whose target is not
// among the finding's subjects is critical; a keeper statement is always critical. Properties over seeded random
// inputs.

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const R = rng(0x5_05);
const pick = <T>(xs: readonly T[]): T => xs[Math.floor(R() * xs.length)] as T;
const bit = (): boolean => R() < 0.5;

type O = Record<string, Json>;
const body = actBody();
const TARGET = readTarget(((body.plan as O).items as O[])[0]?.target);
const FINDING = readEvidence(body.evidence);
const STATEMENT = readEvidence({ kind: "keeper_statement", statement: "I saw it happen." });
const MAX_LIVE = DEFEND_HARD_LIMITS.caps.live_acts.default;

function inventory(): CitedInventory {
  return {
    cluster_node: bit(),
    node_may_be_reclaimed: bit(),
    console_signin: bit(),
    keys_used_24h: Math.floor(R() * 3),
    workload_consumer: bit(),
  };
}

function input(): ClassInput {
  const action = pick(DEFEND_ACTIONS) as DefendAction;
  return {
    action,
    target: TARGET,
    evidence: bit() ? FINDING : STATEMENT,
    signed: {
      crown_jewel_accounts: bit() ? ["444455556666"] : ["999988887777"],
      raise_class: bit() ? [action.id] : [],
    },
    inventory: R() < 0.1 ? null : inventory(),
    live_after: Math.floor(R() * (MAX_LIVE + 1)),
    max_live: MAX_LIVE,
  };
}

const RUNS = 400;

describe("frozenClass", () => {
  it("is deterministic and ignores every live read passed beside its inputs", () => {
    for (let i = 0; i < RUNS; i += 1) {
      const x = input();
      const a = frozenClass(x);
      const live = {
        ...x,
        login_profile: bit(),
        keys_active: Math.floor(R() * 5),
        blast: { sessions_24h: Math.floor(R() * 100) },
        target: { ...x.target, tags: { team: "x" } },
      } as unknown as ClassInput;
      expect(frozenClass(live)).toEqual(a);
      expect(frozenClass(x)).toEqual(a);
    }
  });

  it("only raises: turning any raising fact on never lowers the class, and its digest names the change", () => {
    const facts = ["cluster_node", "node_may_be_reclaimed", "console_signin", "workload_consumer"] as const;
    for (let i = 0; i < RUNS; i += 1) {
      const x = input();
      const base = frozenClass(x);
      const inv = x.inventory;
      // An absent inventory already raises every inventory fact; replacing it with a real one may lower, by design.
      const variants: ClassInput[] = [
        ...(inv === null
          ? []
          : [
              ...facts.map((f) => ({ ...x, inventory: { ...inv, [f]: true } })),
              { ...x, inventory: { ...inv, keys_used_24h: 2 } },
            ]),
        { ...x, inventory: null },
        { ...x, signed: { ...x.signed, crown_jewel_accounts: ["444455556666"] } },
        { ...x, signed: { ...x.signed, raise_class: [x.action.id] } },
        { ...x, evidence: STATEMENT },
        { ...x, live_after: MAX_LIVE },
      ];
      for (const v of variants) {
        const c = frozenClass(v);
        if (base.cls === "critical") expect(c.cls).toBe("critical");
        if (
          c.cls === base.cls &&
          c.raises.join() === base.raises.join() &&
          c.raised_by_settings === base.raised_by_settings
        )
          continue;
        expect(c.class_inputs_sha256).not.toBe(base.class_inputs_sha256);
      }
    }
  });

  it("raises a fact only for the actions whose row lists it", () => {
    for (let i = 0; i < RUNS; i += 1) {
      const x = input();
      const c = frozenClass(x);
      for (const r of c.raises) expect(x.action.class.raises).toContain(r);
      expect(c.cls).toBe(c.raises.length > 0 || c.raised_by_settings ? "critical" : "standard");
    }
  });

  it("makes a standard act on a target outside the finding's subjects critical, and every keeper statement", () => {
    const quiet: Omit<ClassInput, "action" | "evidence"> = {
      target: TARGET,
      signed: { crown_jewel_accounts: [], raise_class: [] },
      inventory: {
        cluster_node: false,
        node_may_be_reclaimed: false,
        console_signin: false,
        keys_used_24h: 0,
        workload_consumer: false,
      },
      live_after: 1,
      max_live: MAX_LIVE,
    };
    const role = DEFEND_ACTIONS[0] as DefendAction;
    expect(frozenClass({ ...quiet, action: role, evidence: FINDING })).toMatchObject({ cls: "standard", raises: [] });
    const elsewhere = readEvidence({ ...(body.evidence as O), subjects: ["arn:aws:iam::444455556666:role/other"] });
    expect(frozenClass({ ...quiet, action: role, evidence: elsewhere })).toMatchObject({
      cls: "critical",
      raises: ["not_a_subject"],
    });
    expect(frozenClass({ ...quiet, action: role, evidence: STATEMENT })).toMatchObject({ cls: "critical" });
    expect(frozenClass({ ...quiet, action: role, evidence: STATEMENT }).raises).toContain("keeper_statement");
    // A class raised by signed settings, and an absent inventory that raises every inventory fact the row admits.
    expect(
      frozenClass({
        ...quiet,
        action: role,
        evidence: FINDING,
        signed: { crown_jewel_accounts: [], raise_class: [role.id] },
      }),
    ).toMatchObject({ cls: "critical", raises: [], raised_by_settings: true });
    const userRow = DEFEND_ACTIONS.find((a) => a.id === "aws.iam.user.quarantine") as DefendAction;
    expect(frozenClass({ ...quiet, action: userRow, evidence: FINDING, inventory: null }).raises).toEqual([
      "console_signin",
      "multi_key_24h",
      "workload_consumer",
    ]);
    expect(frozenClass({ ...quiet, action: userRow, evidence: FINDING }).cls).toBe("standard");
    // A crown-jewel account raises, read from the target's own account.
    expect(
      frozenClass({
        ...quiet,
        action: role,
        evidence: FINDING,
        signed: { crown_jewel_accounts: ["444455556666"], raise_class: [] },
      }).raises,
    ).toEqual(["crown_jewel_account"]);
    // Live acts above max_live − 2 once this one is accepted.
    expect(frozenClass({ ...quiet, action: role, evidence: FINDING, live_after: MAX_LIVE - 2 }).cls).toBe("standard");
    expect(frozenClass({ ...quiet, action: role, evidence: FINDING, live_after: MAX_LIVE - 1 }).raises).toEqual([
      "live_cap",
    ]);
  });
});
