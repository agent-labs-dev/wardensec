import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplateStrict } from "../release/canon.js";
import {
  type DefendScope,
  defendScopeOf,
  MEMBER_DEFEND_PARAMS,
  MEMBER_DEFEND_STACK,
  MEMBER_PARAMS,
  MEMBER_STACK,
  type MemberEstate,
  type MemberPlan,
  planMembers,
  stackTags,
} from "./stackset.js";

// and 10,: the member side is two StackSets with an organisation, plain stacks per region without; the global region
// goes first; DefendEnabled is derived per account from the signed defend.enable record and submitted explicitly on
// every instance, never carried forward.

const HUB = "111111111111";
const A = "222222222222";
const B = "333333333333";

const WATCH = {
  InstallId: "abcdefgh",
  HubAccountId: HUB,
  HubRegion: "eu-central-1",
  HubClusterName: "prod",
  TrailLogGroupName: "aws-cloudtrail-logs",
  StateBucketName: `wardensec-state-${HUB}-abcdefgh`,
  VpceIds: ["vpce-0123456789abcdef0", "vpce-0123456789abcdef1"],
  NatEgressCidrs: ["198.51.100.1/32"],
  GlobalRegion: "us-east-1",
};
const DEFEND = {
  GlobalRegion: "us-east-1",
  HubAccountId: HUB,
  HubRegion: "eu-central-1",
  DefendEip: "203.0.113.7",
  DefendStsVpce: "vpce-0123456789abcdef2",
  DefendS3Vpce: "vpce-00000000000000003",
  ReleaseBucket: "wardensec-releases-abcdefgh",
  Release: "v1.0.0",
  FenceWriterCodeSha256: `${"A".repeat(43)}=`,
  SigningProfileVersionArn: "arn:aws:signer:eu-central-1:111111111111:/signing-profiles/wardensec_profile_0/AbCdEf0123",
  SignedCodeBucket: "wardensec-signed-111111111111-abcdefgh",
  FenceWriterSignedKey: `member-code/${"ab".repeat(32)}`,
  FenceWriterSignedVersion: "writer-version",
  EstateEgressCidrs: ["198.51.100.1/32"],
};

const org = (over: Partial<MemberEstate> = {}): MemberEstate => ({
  hubAccountId: HUB,
  globalRegion: "us-east-1",
  regions: ["eu-central-1", "us-east-1", "eu-west-1"],
  accounts: [HUB, A, B],
  organisation: true,
  watchParameters: WATCH,
  defendParameters: DEFEND,
  defendAccountsDeployed: [],
  ...over,
});

const on = (accounts: string[]): DefendScope => ({ effective: true, accounts });

function plan(estate: MemberEstate, scope: DefendScope | null): MemberPlan {
  const r = planMembers(estate, scope);
  if (!r.ok) throw new Error(r.why);
  return r.plan;
}

const paramsOf = (file: string): Record<string, { Default?: unknown }> =>
  (
    parseTemplateStrict(readFileSync(new URL(`../../infra/cloudformation/${file}`, import.meta.url))) as {
      Parameters: Record<string, { Default?: unknown }>;
    }
  ).Parameters;

describe("planMembers", () => {
  it("names exactly the parameters the two templates declare", () => {
    expect([...MEMBER_PARAMS].sort()).toEqual(Object.keys(paramsOf("wardensec-member.yaml")).sort());
    expect([...MEMBER_DEFEND_PARAMS, "DefendEnabled"].sort()).toEqual(
      Object.keys(paramsOf("wardensec-member-defend.yaml")).sort(),
    );
  });

  it("with an organization, is two StackSets over every account and region, global region first, one at a time", () => {
    const p = plan(org(), on([A]));
    if (p.kind !== "stacksets") throw new Error("expected StackSets");
    expect(p.watch.name).toBe(MEMBER_STACK);
    expect(p.watch.templateFile).toBe("wardensec-member.yaml");
    expect(p.watch.instances.map((i) => i.account)).toEqual([HUB, A, B]);
    for (const i of p.watch.instances) expect(i.regions).toEqual(["us-east-1", "eu-central-1", "eu-west-1"]);
    expect(p.watch.operationPreferences).toEqual({
      RegionOrder: ["us-east-1", "eu-central-1", "eu-west-1"],
      RegionConcurrencyType: "SEQUENTIAL",
      FailureToleranceCount: 0,
      MaxConcurrentCount: 1,
    });
    expect(p.watch.parameters).toContainEqual({
      ParameterKey: "VpceIds",
      ParameterValue: "vpce-0123456789abcdef0,vpce-0123456789abcdef1",
    });
    expect(p.defend?.name).toBe(MEMBER_DEFEND_STACK);
    expect(p.defend?.templateFile).toBe("wardensec-member-defend.yaml");
    // Self-managed, so each member runs them as AWSCloudFormationStackSetExecutionRole, the one StackSet role the
    // Defend hold lets detach Defend's policies (tools/defend-scp.test.ts); never a service-managed stacksets-exec-*.
    expect([p.watch.permissionModel, p.defend?.permissionModel]).toEqual(["SELF_MANAGED", "SELF_MANAGED"]);
  });

  it("puts the Defend StackSet only in the accounts the effective record names, each with DefendEnabled=yes", () => {
    const p = plan(org(), on([A]));
    if (p.kind !== "stacksets" || p.defend === null) throw new Error("expected a Defend StackSet");
    expect(p.defend.instances).toEqual([
      {
        account: A,
        regions: ["us-east-1", "eu-central-1", "eu-west-1"],
        overrides: [{ ParameterKey: "DefendEnabled", ParameterValue: "yes" }],
      },
    ]);
    // The set-level value is the safe one; every instance overrides it explicitly.
    expect(p.defend.parameters).toContainEqual({ ParameterKey: "DefendEnabled", ParameterValue: "no" });
  });

  it("turns Defend off, explicitly, in an account the record no longer names, and everywhere when none is in effect", () => {
    const dropped = plan(org({ defendAccountsDeployed: [A, B] }), on([A]));
    if (dropped.kind !== "stacksets" || dropped.defend === null) throw new Error("expected a Defend StackSet");
    expect(dropped.defend.instances.map((i) => [i.account, i.overrides])).toEqual([
      [A, [{ ParameterKey: "DefendEnabled", ParameterValue: "yes" }]],
      [B, [{ ParameterKey: "DefendEnabled", ParameterValue: "no" }]],
    ]);
    for (const scope of [null, { effective: false, accounts: [A] }]) {
      const off = plan(org({ defendAccountsDeployed: [A] }), scope);
      if (off.kind !== "stacksets" || off.defend === null) throw new Error("expected a Defend StackSet");
      expect(off.defend.instances.map((i) => [i.account, i.overrides])).toEqual([
        [A, [{ ParameterKey: "DefendEnabled", ParameterValue: "no" }]],
      ]);
    }
    // Nothing deployed and nothing in effect: no Defend StackSet at all.
    const none = plan(org(), null);
    expect(none.kind === "stacksets" && none.defend).toBe(null);
  });

  it("never carries a value forward: every parameter is a value, never UsePreviousValue", () => {
    const p = plan(org({ defendAccountsDeployed: [B] }), on([A]));
    const json = JSON.stringify(p);
    expect(json).not.toContain("UsePreviousValue");
    if (p.kind !== "stacksets" || p.defend === null) throw new Error("expected StackSets");
    for (const i of p.defend.instances)
      expect(i.overrides.filter((o) => o.ParameterKey === "DefendEnabled")).toHaveLength(1);
  });

  it("refuses a DefendEnabled the caller tries to set, and a record naming an account that is not watched", () => {
    const forced = planMembers(org({ defendParameters: { ...DEFEND, DefendEnabled: "yes" } }), on([A]));
    expect(forced).toEqual({ ok: false, why: expect.stringMatching(/DefendEnabled is derived from the signed/) });
    const stranger = planMembers(org(), on(["444444444444"]));
    expect(stranger).toEqual({ ok: false, why: expect.stringMatching(/444444444444 .*not watched/) });
  });

  it("refuses a missing or unknown parameter by name", () => {
    const { InstallId: _gone, ...noInstall } = WATCH;
    expect(planMembers(org({ watchParameters: noInstall }), null)).toEqual({
      ok: false,
      why: expect.stringMatching(/wardensec-member\.yaml needs InstallId/),
    });
    expect(planMembers(org({ watchParameters: { ...WATCH, Extra: "x" } }), null)).toEqual({
      ok: false,
      why: expect.stringMatching(/wardensec-member\.yaml has no parameter Extra/),
    });
  });

  it("refuses a region list without the global region, and a global region that is not the estate's", () => {
    expect(planMembers(org({ regions: ["eu-central-1"] }), null)).toEqual({
      ok: false,
      why: expect.stringMatching(/global region us-east-1/),
    });
    expect(planMembers(org({ watchParameters: { ...WATCH, GlobalRegion: "eu-central-1" } }), null)).toEqual({
      ok: false,
      why: expect.stringMatching(/GlobalRegion/),
    });
  });

  it("refuses Defend when the hub's region, where each account's fence writer runs, is not a stack region", () => {
    const narrow = org({ regions: ["us-east-1", "eu-west-1"] });
    expect(planMembers(narrow, on([A]))).toEqual({
      ok: false,
      why: expect.stringMatching(/hub's region eu-central-1/),
    });
    expect(planMembers(narrow, null).ok).toBe(true);
  });

  it("without an organization, is plain stacks per region in the one account, global region first", () => {
    const p = plan(org({ organisation: false, accounts: [HUB] }), on([HUB]));
    if (p.kind !== "stacks") throw new Error("expected plain stacks");
    expect(p.watch.map((s) => [s.stackName, s.region])).toEqual([
      [MEMBER_STACK, "us-east-1"],
      [MEMBER_STACK, "eu-central-1"],
      [MEMBER_STACK, "eu-west-1"],
    ]);
    expect(p.defend.map((s) => s.region)).toEqual(["us-east-1", "eu-central-1", "eu-west-1"]);
    for (const s of p.defend)
      expect(s.parameters).toContainEqual({ ParameterKey: "DefendEnabled", ParameterValue: "yes" });
    expect(plan(org({ organisation: false, accounts: [HUB] }), null)).toMatchObject({ kind: "stacks", defend: [] });
    expect(planMembers(org({ organisation: false }), null)).toEqual({
      ok: false,
      why: expect.stringMatching(/without an organization .* one account/),
    });
  });

  // Defend's writes page through the member stack's forwarder, the one hub-bound path, so wherever a Defend stack is
  // the member stack is too: the same account, every one of the same Regions.
  it("puts the member stack in every account and Region a Defend stack is in", () => {
    const pairs = (instances: readonly { account: string; regions: readonly string[] }[]) =>
      instances.flatMap((i) => i.regions.map((r) => `${i.account} ${r}`));
    for (const scope of [on([A]), on([HUB, A, B])]) {
      const p = plan(org({ defendAccountsDeployed: [B] }), scope);
      if (p.kind !== "stacksets" || p.defend === null) throw new Error("expected StackSets");
      const watched = new Set(pairs(p.watch.instances));
      const defended = pairs(p.defend.instances);
      expect(defended.length).toBeGreaterThan(0);
      for (const pair of defended) expect(watched.has(pair), pair).toBe(true);
    }
    const plain = plan(org({ organisation: false, accounts: [HUB] }), on([HUB]));
    if (plain.kind !== "stacks") throw new Error("expected plain stacks");
    const watched = new Set(plain.watch.map((s) => `${s.account} ${s.region}`));
    for (const s of plain.defend) expect(watched.has(`${s.account} ${s.region}`)).toBe(true);
  });
});

describe("defendScopeOf", () => {
  // This test's subject changed: the scope comes from the fold's one Defend reading (kernel/defend-on.ts), the
  // effective scope while Defend is on, genesis's carried accounts while it is not.
  const on = { on: { scope: { accounts: [A], clusters: [] } }, off_by: null, pending: [] };
  const off = { on: null, off_by: null, pending: [] };
  const state = (over: Record<string, unknown>) =>
    ({
      genesis: { defend: { scope: { accounts: [A, B], clusters: [] } } },
      defend: on,
      ...over,
    }) as never;

  it("reads the effective scope while Defend is on, and the carried scope as not in effect otherwise", () => {
    expect(defendScopeOf(state({}))).toEqual({ effective: true, accounts: [A] });
    expect(defendScopeOf(state({ genesis: null }))).toEqual({ effective: true, accounts: [A] });
    expect(defendScopeOf(state({ defend: off }))).toEqual({ effective: false, accounts: [A, B] });
    expect(defendScopeOf(state({ defend: off, genesis: { defend: null } }))).toBe(null);
    expect(defendScopeOf(state({ defend: off, genesis: null }))).toBe(null);
  });
});

describe("stack tags", () => {
  // No awsApplication tag: AppRegistry is closed to accounts that never used it, so the install's own two tags are the
  // grouping.
  it("tags every member stack with the install and its part, and nothing else", () => {
    const p = plan(org(), on([A]));
    if (p.kind !== "stacksets" || p.defend === null) throw new Error("expected StackSets");
    expect(p.watch.tags).toEqual([
      { Key: "wardensec:install-id", Value: "abcdefgh" },
      { Key: "wardensec:part", Value: "member" },
    ]);
    expect(p.defend.tags).toContainEqual({ Key: "wardensec:part", Value: "member-defend" });
    const plain = plan(org({ organisation: false, accounts: [HUB] }), on([HUB]));
    if (plain.kind !== "stacks") throw new Error("expected plain stacks");
    expect(plain.defend[0]?.tags).toEqual([
      { Key: "wardensec:install-id", Value: "abcdefgh" },
      { Key: "wardensec:part", Value: "member-defend" },
    ]);
    expect(stackTags("abcdefgh", "hub").map((t) => t.Key)).toEqual(["wardensec:install-id", "wardensec:part"]);
  });
});
