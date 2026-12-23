import { describe, expect, it } from "vitest";
import { POLICY_DEFAULTS } from "../authority/kernel/policykeys.js";
import { ADOPTION_SHA, foldWith, GENESIS_SHA } from "./__fixtures__/fold.js";
import { type Deriver, effectiveState, GATE_ROWS, paramSha256 } from "./effective.js";

// (item 3): the effective state is the signed value, or the adopted release's default counted as signed by that
// adoption; a lapsed quieting is back at its default; derived parameters name their rows.

const NOW = Date.parse("2027-04-04T00:00:00Z");
const C1 = "c".repeat(64);
const ONLY = { mode: "only", regions: ["eu-west-1"] };

describe("the effective state", () => {
  it("covers exactly the rows that apply through the gate", () => {
    expect([...GATE_ROWS].sort()).toEqual([
      "agents.model_target",
      "intel.advisories.fetch",
      "intel.advisories.sbom_admin_account",
      "intel.advisories.sbom_export",
      "scope.accounts",
      "scope.clusters",
      "scope.regions",
      "sensors.flowlogs",
    ]);
  });

  it("takes a signed value with the record that set it", () => {
    const eff = effectiveState(foldWith([{ key: "scope.regions", value: ONLY, by: C1 }]), NOW);
    expect(eff.rows.find((r) => r.key === "scope.regions")).toEqual({
      key: "scope.regions",
      value: ONLY,
      source: "signed",
      record_sha256: C1,
    });
  });

  it("names genesis as the record of a value genesis carried", () => {
    const eff = effectiveState(foldWith([{ key: "scope.regions", value: ONLY, by: null }]), NOW);
    expect(eff.rows.find((r) => r.key === "scope.regions")?.record_sha256).toBe(GENESIS_SHA);
  });

  it("counts a default as signed by the newest effective adoption", () => {
    const eff = effectiveState(foldWith(), NOW);
    for (const r of eff.rows) {
      expect(r).toEqual({ key: r.key, value: POLICY_DEFAULTS[r.key], source: "default", record_sha256: ADOPTION_SHA });
    }
  });

  it("puts a quieting that lapsed back at its default, signed by the adoption", () => {
    const lapsed = foldWith([{ key: "sensors.flowlogs", value: { on: false }, by: C1, expires_ms: NOW }]);
    const row = effectiveState(lapsed, NOW).rows.find((r) => r.key === "sensors.flowlogs");
    expect(row).toMatchObject({ source: "default", record_sha256: ADOPTION_SHA });
  });

  it("derives parameters from the rows, refuses two derivers of one parameter, and lists the rows none reads", () => {
    const regions: Deriver = {
      rows: ["scope.regions"],
      derive: (rows, ctx) => [
        {
          stack: "hub",
          name: "ProxiedRegions",
          value: `${ctx.home_region},${JSON.stringify(rows.get("scope.regions")?.value)}`,
          rows: ["scope.regions"],
        },
      ],
    };
    const eff = effectiveState(foldWith(), NOW, { home_region: "eu-west-1" }, [regions]);
    expect(eff.params).toEqual([
      { stack: "hub", name: "ProxiedRegions", value: 'eu-west-1,{"mode":"all","regions":[]}', rows: ["scope.regions"] },
    ]);
    expect(eff.underived).toEqual(GATE_ROWS.filter((key) => key !== "scope.regions"));
    expect(() => effectiveState(foldWith(), NOW, {}, [regions, regions])).toThrow(/two derivers/);
    expect(paramSha256("")).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });
});

// (-8): the effective state carries what Defend's signed on/off record deploys, from the kernel's one Defend reading;
// nothing while no Defend record is in effect (derived/defend.test.ts holds the values).
describe("the effective state's Defend deploy", () => {
  const ENABLE = "e".repeat(64);
  const BREAK_GLASS = {
    arn: "arn:aws:iam::111122223333:role/BreakGlass",
    unique_id: "AROAEXAMPLEEXAMPLE01",
  };
  const config = {
    source: "record",
    by: ENABLE,
    since_ms: NOW,
    classes: ["identity"],
    scope: { accounts: ["111122223333"], clusters: [] },
    signed_scope: { accounts: ["111122223333"], clusters: [] },
    hold: [],
    release_keyset_sha256: "f".repeat(64),
    breakglass: [BREAK_GLASS],
    protected: [],
    settings: {},
    settings_by: [],
  };
  const withDefend = (defend: object) => foldWith([], { defend } as never);

  // This test's subject changed: genesis's own choice, once in effect by the A17 readback, is the bell's to deploy
  // under the genesis hash, so it is not null; with no genesis hash in the fold it is refused unread.
  it("is null with Defend never on or a defend.enable still waiting", () => {
    expect(effectiveState(foldWith(), NOW, { home_region: "eu-central-1" }).defend_deploy).toBeNull();
    const waiting = { on: null, off_by: null, pending: [{ path: "enable", body_sha256: ENABLE }] };
    expect(effectiveState(withDefend(waiting), NOW, { home_region: "eu-central-1" }).defend_deploy).toBeNull();
  });

  it("derives genesis's own choice in effect under the genesis hash, and refuses it while that hash is unread", () => {
    const genesis = { on: { ...config, source: "genesis", by: null }, off_by: null, pending: [] };
    expect(effectiveState(withDefend(genesis), NOW, { home_region: "eu-central-1" }).defend_deploy).toMatchObject({
      refusal: "GATE_PARAM_NOT_READ",
    });
  });

  it("names the defend.enable in effect and its stacks", () => {
    const eff = effectiveState(withDefend({ on: config, off_by: null, pending: [] }), NOW, {
      home_region: "eu-central-1",
      principal_arns: new Map([[BREAK_GLASS.unique_id, BREAK_GLASS.arn]]),
    });
    expect(eff.defend_deploy).toMatchObject({
      enabled: "yes",
      record_sha256: ENABLE,
      stacks: [
        { kind: "defend" },
        { kind: "member-defend", params: { ProtectedPrincipals: BREAK_GLASS.arn } },
        { kind: "cluster" },
      ],
    });
  });

  it("refuses, rather than guess, when the gate read no home region", () => {
    const eff = effectiveState(withDefend({ on: config, off_by: null, pending: [] }), NOW);
    expect(eff.defend_deploy).toMatchObject({ refusal: "GATE_PARAM_NOT_READ" });
  });
});
