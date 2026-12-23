import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, evaluateConditions, normalise, parseTemplate } from "../../../tools/cfn.js";
import { CLASSES } from "../../../tools/param-class.js";
import { ORG_TEMPLATE_MAP } from "../../../tools/policy-docs.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { foldWith, type Signed } from "../__fixtures__/fold.js";
import { effectiveState, everInEffect } from "../effective.js";
import {
  type AccountTargets,
  everIncluded,
  MEMBER_TARGETS,
  memberTargetParams,
  namedAccounts,
  namedAccountsRead,
  targetsOf,
  unionTargets,
} from "./accounts.js";
import { DERIVERS, GATE_DRIFT_PARAMS } from "./index.js";

// ("Narrowing never deletes"): the member StackSet's targets are every account scope.accounts has ever included; they
// only grow, and narrowing is read at use. The organisation stack renders them per case.

const HUB = "111122223333";
const A = "234567890123";
const B = "345678901234";
const C = "456789012345";
const NOW = Date.parse("2027-04-04T00:00:00Z");
const R1 = "c".repeat(64);
const R2 = "d".repeat(64);
const R3 = "e".repeat(64);

const all = { mode: "all", accounts: [] };
const only = (...accounts: string[]) => ({ mode: "only", accounts });
const except = (...accounts: string[]) => ({ mode: "except", accounts });

/** The org stack's two derived parameters for this history of signed scope values, at NOW. */
function derived(signed: readonly Signed[], over: object = {}): Record<string, string> {
  const eff = effectiveState(foldWith(signed, over as never), NOW, {}, [MEMBER_TARGETS]);
  expect(eff.refused).toEqual([]);
  return Object.fromEntries(eff.params.filter((p) => p.stack === "org").map((p) => [p.name, p.value]));
}

describe("the union of scope values", () => {
  const t = (v: Json) => targetsOf(v) as AccountTargets;

  it("is closed: all absorbs, only lists join, only takes from an except list, except lists meet", () => {
    expect(unionTargets(t(all), t(only(A)))).toEqual({ mode: "all" });
    expect(unionTargets(t(only(B)), t(only(A, B)))).toEqual({ mode: "only", accounts: [A, B] });
    expect(unionTargets(t(only(A)), t(except(A, B)))).toEqual({ mode: "except", accounts: [B] });
    expect(unionTargets(t(except(B)), t(only(B)))).toEqual({ mode: "all" });
    expect(unionTargets(t(except(A, B)), t(except(B, C)))).toEqual({ mode: "except", accounts: [B] });
    expect(unionTargets(t(except(A)), t(except(B)))).toEqual({ mode: "all" });
  });

  it("reads an empty except list as all, and refuses a value the row would not admit", () => {
    expect(targetsOf(except())).toEqual({ mode: "all" });
    for (const bad of [null, "all", [A], { mode: "some", accounts: [A] }, only("12"), { mode: "only" }])
      expect(targetsOf(bad as Json), JSON.stringify(bad)).toBeNull();
    expect(everIncluded([only(A), { mode: "only", accounts: ["x"] }])).toBeNull();
  });
});

describe("the member targets (grow only)", () => {
  it("are every account of the target OUs but the hub while scope is the release's default", () => {
    expect(derived([])).toEqual({ MemberAccountFilter: "DIFFERENCE", MemberAccounts: "" });
  });

  it("are the listed accounts, never the hub, for a scope genesis carried as only", () => {
    expect(derived([{ key: "scope.accounts", value: only(HUB, B, A), by: null }])).toEqual({
      MemberAccountFilter: "INTERSECTION",
      MemberAccounts: `${A},${B}`,
    });
  });

  it("are none at all when the only scope genesis carried is the hub", () => {
    expect(derived([{ key: "scope.accounts", value: only(HUB), by: null }])).toEqual({
      MemberAccountFilter: "NONE",
      MemberAccounts: "",
    });
  });

  it("do not shrink when scope narrows: the narrowed account keeps its role", () => {
    const history: Signed[] = [
      { key: "scope.accounts", value: only(A, B), by: null },
      { key: "scope.accounts", value: only(A), by: R1 },
    ];
    expect(derived(history)).toEqual({ MemberAccountFilter: "INTERSECTION", MemberAccounts: `${A},${B}` });
  });

  it("grow when scope widens, and keep what a lapsed widening reached", () => {
    const widened: Signed[] = [
      { key: "scope.accounts", value: only(A), by: null },
      { key: "scope.accounts", value: only(A, C), by: R1 },
    ];
    expect(derived(widened)).toEqual({ MemberAccountFilter: "INTERSECTION", MemberAccounts: `${A},${C}` });
    // A narrowing that lapsed: the default (all) may have stood again, so every account stays a target.
    const lapsed: Signed[] = [
      { key: "scope.accounts", value: only(A, C), by: null },
      { key: "scope.accounts", value: only(A), by: R2, expires_ms: NOW - 1 },
    ];
    expect(derived(lapsed, { policy: { "scope.accounts": only(A, C) } })).toEqual({
      MemberAccountFilter: "DIFFERENCE",
      MemberAccounts: "",
    });
  });

  it("keep every account an except scope ever let in", () => {
    const history: Signed[] = [
      { key: "scope.accounts", value: except(A, B), by: null },
      { key: "scope.accounts", value: except(B, C), by: R1 },
      { key: "scope.accounts", value: only(A), by: R3 },
    ];
    // Ever excluded by every value: B only. A was let in by the last two, C by the first.
    expect(derived(history)).toEqual({ MemberAccountFilter: "DIFFERENCE", MemberAccounts: B });
  });

  it("count the default as included when the first scope was signed after genesis", () => {
    expect(derived([{ key: "scope.accounts", value: only(A), by: R1 }])).toEqual({
      MemberAccountFilter: "DIFFERENCE",
      MemberAccounts: "",
    });
  });

  it("refuse, naming nothing, without the hub account", () => {
    const eff = effectiveState(foldWith([], { install: null } as never), NOW, {}, [MEMBER_TARGETS]);
    expect(eff.params).toEqual([]);
    expect(eff.refused).toEqual([
      { rows: ["scope.accounts"], code: "GATE_PARAM_NOT_READ", detail: "not read: the hub account" },
    ]);
  });

  it("are run by the gate and named on the closed drift list", () => {
    expect(DERIVERS).toContain(MEMBER_TARGETS);
    expect(GATE_DRIFT_PARAMS).toEqual(expect.arrayContaining(["org.MemberAccountFilter", "org.MemberAccounts"]));
    expect(memberTargetParams({ mode: "except", accounts: [HUB, A] }, HUB)).toEqual({
      filter: "DIFFERENCE",
      accounts: [A],
    });
  });
});

// The accounts whose S3 Control hosts the egress list carries: the hub, and every account an only scope has listed.
describe("the accounts the install names", () => {
  const named = (signed: readonly Signed[], over: object = {}) =>
    namedAccounts(everInEffect(foldWith(signed, over as never), "scope.accounts", NOW), HUB);

  it("is the hub alone while scope is the release's default, or an except scope: no member is named", () => {
    expect(named([])).toEqual([HUB]);
    expect(named([{ key: "scope.accounts", value: except(A), by: null }])).toEqual([HUB]);
  });

  it("is the hub and every account an only scope listed, sorted, the hub once", () => {
    expect(named([{ key: "scope.accounts", value: only(HUB, B, A), by: null }])).toEqual([HUB, A, B]);
  });

  it("keeps an account a narrowing dropped, as the member targets do", () => {
    const history: Signed[] = [
      { key: "scope.accounts", value: only(A, B), by: null },
      { key: "scope.accounts", value: only(A), by: R1 },
    ];
    expect(named(history)).toEqual([HUB, A, B]);
    expect(derived(history).MemberAccounts).toBe(`${A},${B}`);
  });

  it("names every account an only scope listed even where the default stood first, and is unread on a value it cannot read", () => {
    // Founded on the default (all), then signed down to only A: A is named, though the union of scopes is all.
    expect(named([{ key: "scope.accounts", value: only(A), by: R1 }])).toEqual([HUB, A]);
    const widened: Signed[] = [
      { key: "scope.accounts", value: only(A), by: null },
      { key: "scope.accounts", value: all, by: R1 },
    ];
    expect(named(widened)).toEqual([HUB, A]);
    expect(namedAccounts([only(A), { mode: "some" }], HUB)).toBeNull();
  });

  it("is the gate's read: the hub alone before genesis, the named accounts after, unread on a value it cannot read", () => {
    expect(namedAccountsRead(null, HUB, NOW)).toEqual({ ok: true, value: [HUB] });
    const fold = foldWith([{ key: "scope.accounts", value: only(B, A), by: null }]);
    expect(namedAccountsRead(fold, HUB, NOW)).toEqual({ ok: true, value: [HUB, A, B] });
    const bad = foldWith([{ key: "scope.accounts", value: { mode: "some" }, by: R1 }]);
    expect(namedAccountsRead(bad, HUB, NOW)).toMatchObject({
      ok: false,
      notRead: expect.stringContaining("scope.accounts"),
    });
  });
});

describe("the organization stack, rendered with the derived targets", () => {
  const template = parseTemplate(
    readFileSync(new URL("../../../infra/cloudformation/wardensec-org.yaml", import.meta.url), "utf8"),
  );
  const params = template.Parameters as Record<string, { AllowedValues?: string[]; Default?: string; Type: string }>;
  const set = (
    (template.Resources as Record<string, { Properties: CfnObject }>).MemberStackSet as {
      Properties: CfnObject;
    }
  ).Properties;

  /** The StackInstancesGroup a stack launched with these parameter values would hold. */
  function rendered(p: Record<string, string>): CfnValue {
    const accounts = p.MemberAccounts === "" ? [] : (p.MemberAccounts ?? "").split(",");
    const map = {
      ...ORG_TEMPLATE_MAP,
      refs: {
        ...ORG_TEMPLATE_MAP.refs,
        HubAccountId: HUB,
        MemberAccountFilter: p.MemberAccountFilter ?? "",
        // A CommaDelimitedList reads as its items; the empty default as one empty item, as CloudFormation does.
        MemberAccounts: accounts.length === 0 ? [""] : accounts,
      },
    };
    const conditions = { ...evaluateConditions(template, map), OneRegion: true };
    return normalise({ g: set.StackInstancesGroup as CfnValue }, { ...map, conditions });
  }
  const group = (filter: string, accounts: string[]) => ({
    g: [
      {
        DeploymentTargets: {
          OrganizationalUnitIds: ["<TARGET_OU_IDS>"],
          Accounts: accounts,
          AccountFilterType: filter,
        },
        Regions: ["<GLOBAL_REGION>"],
      },
    ],
  });

  it("declares both as derived parameters whose defaults are the release's all", () => {
    expect(params.MemberAccountFilter).toMatchObject({
      Type: "String",
      Default: "DIFFERENCE",
      AllowedValues: ["DIFFERENCE", "INTERSECTION", "NONE"],
    });
    expect(params.MemberAccounts).toMatchObject({ Type: "CommaDelimitedList", Default: "" });
    expect(CLASSES.MemberAccountFilter?.effect).toBe("widens");
    expect(CLASSES.MemberAccounts?.effect).toBe("widens");
  });

  it("all: every account of the target OUs but the hub", () => {
    expect(rendered(derived([]))).toEqual(group("DIFFERENCE", [HUB]));
  });

  it("only: the listed accounts within the target OUs, never the hub", () => {
    expect(rendered(derived([{ key: "scope.accounts", value: only(HUB, A, B), by: null }]))).toEqual(
      group("INTERSECTION", [A, B]),
    );
  });

  it("except: the target OUs without the hub and every account no value ever let in", () => {
    expect(rendered(derived([{ key: "scope.accounts", value: except(A, B), by: null }]))).toEqual(
      group("DIFFERENCE", [HUB, A, B]),
    );
  });

  it("only the hub: no instance group, so the StackSet reaches no account", () => {
    expect(rendered(derived([{ key: "scope.accounts", value: only(HUB), by: null }]))).toEqual({});
  });

  it("narrowed: the same group as before the narrowing", () => {
    const before = rendered(derived([{ key: "scope.accounts", value: only(A, B), by: null }]));
    const after = rendered(
      derived([
        { key: "scope.accounts", value: only(A, B), by: null },
        { key: "scope.accounts", value: only(B), by: R1 },
      ]),
    );
    expect(after).toEqual(before);
  });

  it("takes every value the gate derives", () => {
    for (const v of [all, only(A), only(HUB), except(A)]) {
      const p = derived([{ key: "scope.accounts", value: v, by: null }]);
      expect(params.MemberAccountFilter?.AllowedValues).toContain(p.MemberAccountFilter);
      for (const a of (p.MemberAccounts ?? "").split(",").filter((x) => x !== "")) expect(a).toMatch(/^\d{12}$/);
    }
  });
});
