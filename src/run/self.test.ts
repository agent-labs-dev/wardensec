import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, normalise, parseTemplate } from "../../tools/cfn.js";
import { conditionStates } from "../../tools/plan.js";
import { LANES } from "../authority/kernel/policykeys/model-target.js";
import { modelLaneParam, modelLaneRoleName } from "../model/scanner-route.js";
import { installAlarmPath, installHostingOf, installPrincipals, keyedOwnRoles, SETUP_ROLES } from "./self.js";

// Workload names come from the templates, the chosen spoke name and the active signed revisions.
describe("installPrincipals", () => {
  const names = {
    partition: "aws",
    hub_account: "111111111111",
    accounts: ["111111111111", "222222222222"],
    state_bucket: "wardensec-state-111111111111-abcdefgh",
    spoke_role_name: "Wardensec-Spoke-ReadOnly",
    deployRoleGeneration: "1",
  } as const;
  const own = installPrincipals(names);

  it("names every role the templates create for Warden's own work, in the hub or in every account in scope", () => {
    expect(own.roles).toContain("arn:aws:iam::111111111111:role/wardensec/IAM");
    expect(own.roles).not.toContain("arn:aws:iam::111111111111:role/IAM");
    expect(own.boundary).toBe("arn:aws:iam::111111111111:policy/Wardensec-Boundary");
    expect(own.roles).toContain("arn:aws:iam::222222222222:role/Wardensec-Defend-Act");
    // Setup's roles stand apart: a person signs in to them.
    expect(own.setup).toEqual([
      "arn:aws:iam::111111111111:role/Wardensec-Deploy",
      "arn:aws:iam::111111111111:role/Wardensec-Installer",
    ]);
    expect(
      installPrincipals({
        partition: "aws",
        hub_account: "111111111111",
        accounts: [],
        state_bucket: "wardensec-state-111111111111-abcdefgh",
        spoke_role_name: "Wardensec-Spoke-ReadOnly",
        deployRoleGeneration: "2",
      }).setup,
    ).toEqual([
      "arn:aws:iam::111111111111:role/Wardensec-DeployV2",
      "arn:aws:iam::111111111111:role/Wardensec-Installer",
    ]);
    expect(own.roles.some((arn) => arn.includes("Wardensec-Model-"))).toBe(false);
  });

  it.each(["1", "2"] as const)(
    "locks every role and its account-local boundary to the templates (deploy %s)",
    (generation) => {
      const modelRoutes = LANES.map((lane) => ({ roleName: modelLaneRoleName(lane, "a".repeat(64)) }));
      const actual = installPrincipals({ ...names, deployRoleGeneration: generation, modelRoutes });
      const legacy = templateRoles(generation, "");
      const enrolled = templateRoles(generation, "Wardensec-MemberExec");
      expect(Object.keys(legacy).sort()).toEqual(Object.keys(enrolled).sort());
      const expected = Object.fromEntries(
        Object.entries(legacy).map(([arn, policy]) => [arn, [...new Set([policy, enrolled[arn]])]]),
      );
      expect(actual.roleBoundaries).toEqual(expected);
      expect(
        Object.keys(expected)
          .filter((arn) => expected[arn]?.length === 2)
          .sort(),
      ).toEqual([
        "arn:aws:iam::222222222222:role/Wardensec-Defend-Act",
        "arn:aws:iam::222222222222:role/Wardensec-Defend-K8s",
      ]);
      const setup = new Set(SETUP_ROLES.map((name) => `arn:aws:iam::${names.hub_account}:role/${name}`));
      expect(actual.roles).toEqual(
        Object.keys(expected)
          .filter((arn) => !setup.has(arn))
          .sort(),
      );
      expect(actual.setup).toEqual(
        Object.keys(expected)
          .filter((arn) => setup.has(arn))
          .sort(),
      );
    },
  );

  it.each(["eks", "ecs"] as const)(
    "names only the roles the %s templates create, once the hosting is known",
    (hosting) => {
      const other = templateHostingRoles(hosting === "eks" ? "ecs" : "eks");
      expect(other.size).toBeGreaterThan(0);
      const actual = installPrincipals({ ...names, hosting });
      expect(actual.roles).toEqual(own.roles.filter((arn) => !other.has(arn.slice(arn.indexOf(":role/") + 6))));
      expect(Object.keys(actual.roleBoundaries).sort()).toEqual([...actual.roles, ...actual.setup].sort());
      expect(actual.setup).toEqual(own.setup);
    },
  );

  it("names the secret reader on EKS and on an unknown hosting, never on ECS", () => {
    const keyed = (v: string) => `k(${v})` as never;
    const reader = "k(arn:aws:iam::111111111111:role/wardensec-secrets-reader)";
    for (const hosting of ["eks", undefined] as const)
      expect(keyedOwnRoles({ ...names, hosting }, keyed).self_secret_reader_h).toBe(reader);
    const ecs = keyedOwnRoles({ ...names, hosting: "ecs" }, keyed);
    expect(ecs.self_secret_reader_h).toBeUndefined();
    expect(ecs.self_principals_h).not.toContain(reader);
  });

  it("reads the hosting from what the process proved, and guesses none", () => {
    expect(installHostingOf({ hosting: "ecs", installedScanner: true })).toBe("ecs");
    expect(installHostingOf({ installedScanner: true })).toBe("eks");
    expect(installHostingOf({})).toBeUndefined();
  });

  it("names no person's role and no role a template does not create", () => {
    for (const name of [...PERSON_ROLES, "wardensec-install", "wardensec-address", "wardensec-cluster"]) {
      expect(
        own.roles.some((r) => r.endsWith(`:role/${name}`)),
        name,
      ).toBe(false);
    }
  });

  it("does not move with the install's id: the state bucket names nothing it derives", () => {
    const one = installPrincipals({
      partition: "aws",
      hub_account: "111111111111",
      accounts: [],
      state_bucket: "wardensec-state-111111111111-abcdefgh",
      spoke_role_name: "Wardensec-Spoke-ReadOnly",
      deployRoleGeneration: "1",
    });
    const other = installPrincipals({
      partition: "aws",
      hub_account: "111111111111",
      accounts: [],
      state_bucket: "wardensec-state-111111111111-stuvwxyz",
      spoke_role_name: "Wardensec-Spoke-ReadOnly",
      deployRoleGeneration: "1",
    });
    expect(other).toEqual(one);
    expect(one.roles).toContain("arn:aws:iam::111111111111:role/Wardensec-Hub-ReadOnly");
  });
});

// the alarm path V-024 SELF_ALARM_PATH_CUT guards is every alarm, topic, EventBridge rule and log group the templates
// create, by the name the template gives it. A template that grows one without a line in run/self.ts fails here, naming
// it.
const CFN_DIR = fileURLToPath(new URL("../../infra/cloudformation/", import.meta.url));
// Roles a person or an outside workflow signs in to; the install never acts as them.
const PERSON_ROLES = [
  "wardensec-iac-deploy",
  "wardensec-analyst",
  "wardensec-auditor",
  "wardensec-operator",
  "wardensec-policy-check",
];
const EVERY_ACCOUNT = new Set([
  "wardensec-member.yaml",
  "wardensec-member-defend.yaml",
  "wardensec-member-fence-admin.yaml",
  "wardensec-spoke.yaml",
]);

/** Render the role's own boundary expression, including paths and Ref to a managed policy in the same stack. */
function templateRoles(generation: "1" | "2", executionRole: string): Record<string, string> {
  const out: Record<string, string> = {};
  const hub = "111111111111";
  for (const file of readdirSync(CFN_DIR).filter((f) => f.endsWith(".yaml"))) {
    const t = parseTemplate(readFileSync(join(CFN_DIR, file), "utf8"));
    const resources = (t.Resources ?? {}) as Record<string, { Type: string; Properties: CfnObject }>;
    if (!Object.values(resources).some((r) => r.Type === "AWS::IAM::Role")) continue;
    for (const account of EVERY_ACCOUNT.has(file) ? [hub, "222222222222"] : [hub]) {
      const iam = `arn:aws:iam::${account}`;
      const refs: Record<string, string> = {
        SpokeRoleName: "Wardensec-Spoke-ReadOnly",
        DeployJournalVersion: generation === "2" ? "version" : "",
        // conditionStates uses <ACCOUNT> for the account running the stack.
        HubAccountId: account === hub ? "<ACCOUNT>" : hub,
        MemberExecutionRoleName: account === hub ? "" : executionRole,
        ...Object.fromEntries(
          LANES.map((lane) => [modelLaneParam(lane, "Role"), modelLaneRoleName(lane, "a".repeat(64))]),
        ),
      };
      const map = {
        refs,
        getAtts: {},
        conditions: conditionStates(t, refs),
        pseudo: { "AWS::AccountId": account, "AWS::Partition": "aws" },
      };
      for (const [id, { Type, Properties: props }] of Object.entries(resources)) {
        if (Type === "AWS::IAM::ManagedPolicy" && typeof props.ManagedPolicyName === "string")
          refs[id] = `${iam}:policy${props.Path ?? "/"}${props.ManagedPolicyName}`;
      }
      for (const { Type, Properties: props } of Object.values(resources)) {
        if (Type !== "AWS::IAM::Role") continue;
        const name = normalise(props.RoleName ?? null, map);
        if (typeof name !== "string") throw new Error(`Unresolved role in ${file}`);
        if (PERSON_ROLES.includes(name) && props.PermissionsBoundary === undefined) continue;
        const arn = `${iam}:role${props.Path ?? "/"}${name}`;
        const policy = normalise(props.PermissionsBoundary ?? null, map);
        if (typeof policy !== "string") throw new Error(`Unresolved boundary for ${arn} in ${file}`);
        if (Object.hasOwn(out, arn)) expect(policy, file).toBe(out[arn]);
        out[arn] = policy;
      }
    }
  }
  return out;
}

// Stacks only one hosting has: neither template takes a Hosting parameter.
const HOSTING_STACKS: Readonly<Record<string, "eks" | "ecs">> = {
  "wardensec-cluster.yaml": "eks",
  "wardensec-ecs.yaml": "ecs",
};

/** The role names the templates create on `hosting` and never on the other one. */
function templateHostingRoles(hosting: "eks" | "ecs"): Set<string> {
  const out = new Set<string>();
  for (const file of readdirSync(CFN_DIR).filter((f) => f.endsWith(".yaml"))) {
    const t = parseTemplate(readFileSync(join(CFN_DIR, file), "utf8"));
    const resources = (t.Resources ?? {}) as Record<
      string,
      { Type: string; Condition?: string; Properties: CfnObject }
    >;
    // Everything Defend's K8s role asks for beside the hosting.
    const states = (h: string) =>
      conditionStates(t, { Hosting: h, DefendEnabled: "yes", GlobalRegion: "us-east-1" }, "us-east-1");
    const here = states(hosting);
    const there = states(hosting === "eks" ? "ecs" : "eks");
    for (const { Type, Condition, Properties: props } of Object.values(resources)) {
      if (Type !== "AWS::IAM::Role" || typeof props.RoleName !== "string") continue;
      const only =
        HOSTING_STACKS[file] === undefined
          ? Condition !== undefined && here[Condition] === true && there[Condition] === false
          : HOSTING_STACKS[file] === hosting;
      if (only) out.add(props.RoleName);
    }
  }
  return out;
}

const NAME_PROPERTY: Readonly<Record<string, keyof ReturnType<typeof installAlarmPath>>> = {
  "AWS::CloudWatch::Alarm": "alarms",
  "AWS::SNS::Topic": "topics",
  "AWS::Events::Rule": "rules",
  "AWS::Logs::LogGroup": "log_groups",
};
const PROPERTY_OF: Readonly<Record<string, string>> = {
  "AWS::CloudWatch::Alarm": "AlarmName",
  "AWS::SNS::Topic": "TopicName",
  "AWS::Events::Rule": "Name",
  "AWS::Logs::LogGroup": "LogGroupName",
};

function literalName(v: CfnValue | undefined): string | undefined {
  if (typeof v === "string") return v;
  if (v !== null && typeof v === "object" && !Array.isArray(v) && typeof v["Fn::Sub"] === "string") {
    return (v["Fn::Sub"] as string).replace(/\$\{InstallId\}/, "abcdefgh");
  }
  return undefined;
}

function templateNames(): Record<string, Set<string>> {
  const out: Record<string, Set<string>> = {
    alarms: new Set(),
    topics: new Set(),
    rules: new Set(),
    log_groups: new Set(),
  };
  for (const file of readdirSync(CFN_DIR).filter((f) => f.endsWith(".yaml"))) {
    const t = parseTemplate(readFileSync(join(CFN_DIR, file), "utf8"));
    const resources = (t.Resources ?? {}) as Record<string, { Type?: string; Properties?: Record<string, CfnValue> }>;
    for (const r of Object.values(resources)) {
      const bucket = r.Type === undefined ? undefined : NAME_PROPERTY[r.Type];
      if (bucket === undefined || r.Type === undefined) continue;
      const name = literalName(r.Properties?.[PROPERTY_OF[r.Type] as string]);
      if (name !== undefined) out[bucket]?.add(name);
    }
  }
  return out;
}

describe("installAlarmPath", () => {
  const own = installAlarmPath({ state_bucket: "wardensec-state-111111111111-abcdefgh" });

  it("names every alarm, topic, EventBridge rule and log group the templates create", () => {
    const want = templateNames();
    for (const k of ["alarms", "topics", "rules", "log_groups"] as const) {
      const missing = [...(want[k] ?? [])].filter((n) => !own[k].includes(n)).sort();
      expect(missing, k).toEqual([]);
      expect(want[k]?.size ?? 0, k).toBeGreaterThan(0);
    }
  });

  it("carries the install id only in the ledger group, and drops it when the bucket names none", () => {
    expect(own.log_groups).toContain("/wardensec/ledger/abcdefgh");
    const bare = installAlarmPath({ state_bucket: "not-a-state-bucket" });
    expect(bare.log_groups.some((g) => g.startsWith("/wardensec/ledger/"))).toBe(false);
    expect(bare.alarms).toEqual(own.alarms);
  });
});
