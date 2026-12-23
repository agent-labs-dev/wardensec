import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, evaluateConditions, normalise, parseTemplate } from "./cfn.js";

// The gate stack on both hostings. Hosting=eks is the guard against EKS regressions: the template
// as a stack deploys it (its resources and outputs, every condition and Fn::If resolved for a set of parameter values)
// must match the pinned rendering for each set below. A change to the digests is a change to every EKS install. Hosting=ecs makes no
// Kubernetes or VPC resource at all.

const TEXT = readFileSync(new URL("../infra/cloudformation/wardensec-gate.yaml", import.meta.url), "utf8");
const T = parseTemplate(TEXT);
const HEX = "a".repeat(64);
const ROLE = (n: string) => `arn:aws:iam::111122223333:role/${n}`;

/** Every `!GetAtt X.Y` and `${X.Y}` the template reads, as a placeholder. */
function getAtts(v: CfnValue, out: Record<string, string> = {}): Record<string, string> {
  if (Array.isArray(v)) for (const x of v) getAtts(x, out);
  else if (v !== null && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      if (k === "Fn::GetAtt") {
        const key = Array.isArray(x) ? x.map(String).join(".") : String(x);
        out[key] = `<${key}>`;
      } else if (k === "Fn::Sub") {
        const body = Array.isArray(x) ? x[0] : x;
        if (typeof body === "string")
          for (const [, name] of body.matchAll(/\$\{(?!!)([^}]+)\}/g))
            if (name?.includes(".") && !name.includes("::")) out[name] = `<${name}>`;
      }
      getAtts(x, out);
    }
  }
  return out;
}

/** The stack the template makes for these parameter values: its resources and outputs, conditions resolved. */
function renderGate(template: CfnObject, given: Readonly<Record<string, string>>): CfnObject {
  const params = template.Parameters as Record<string, { Type: string; Default?: string }>;
  const refs: Record<string, string | readonly string[]> = {};
  for (const [name, p] of Object.entries(params)) {
    const value = given[name] ?? p.Default;
    if (value === undefined) throw new Error(`no value for ${name}`);
    refs[name] = p.Type === "CommaDelimitedList" ? value.split(",") : value;
  }
  for (const k of Object.keys(given)) if (!(k in params)) throw new Error(`${k} is not a parameter`);
  const resources = template.Resources as Record<string, CfnObject>;
  for (const id of Object.keys(resources)) refs[id] = `<${id}>`;
  const base = { refs, getAtts: getAtts(template) };
  const conditions = evaluateConditions(template, base);
  const map = { ...base, conditions };
  const kept = (r: CfnObject) => r.Condition === undefined || conditions[String(r.Condition)] === true;
  const out = (section: Record<string, CfnObject>) =>
    Object.fromEntries(
      Object.entries(section)
        .filter(([, r]) => kept(r))
        .map(([id, r]) => {
          const { Condition: _c, ...rest } = r;
          return [id, normalise(rest, map)];
        }),
    );
  return {
    Resources: out(resources),
    Outputs: out((template.Outputs ?? {}) as Record<string, CfnObject>),
  } as CfnObject;
}

const sha = (v: unknown) => createHash("sha256").update(JSON.stringify(v)).digest("hex");

const EKS_COMMON = {
  SbomKeyArn: "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-4000-8000-000000000003",
  LogsKeyArn: "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-4000-8000-000000000004",
  EdgeWebAclArn:
    "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/wardensec-edge/00000000-0000-4000-8000-000000000002",
  EdgeUserPoolId: "us-east-1_Example123",
  EdgeUserPoolArn: "arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_Example123",
  EdgeClientId: "abc123456def",
  EdgeDomain: "wardensec-edge-abcdefgh",
  InstallId: "abcdefgh",
  ClusterName: "prod-1",
  AdministratorAlbSecurityGroupId: "sg-0123456789abcdef4",
  AdministratorConsoleSecurityGroupId: "sg-0123456789abcdef5",
  AdministratorChecksSecurityGroupId: "sg-0123456789abcdef6",
  AdministratorHandsSecurityGroupId: "sg-0123456789abcdef2",
  AdministratorNodeSecurityGroupId: "sg-0123456789abcdef3",
  ClusterSecurityGroupId: "sg-0123456789abcdef0",
  VpcId: "vpc-0123456789abcdef0",
  PrivateSubnetIds: "subnet-0123456789abcdef0,subnet-0123456789abcdef1",
  S3PrefixListId: "pl-63a5400a",
  GateZipVersion: "v1",
  GateZipSha256: HEX,
  ReleaseBucket: "wardensec-release-111122223333-abcdefgh",
};

// Each condition of the template both ways across the three sets.
const EKS_CASES: Record<string, Record<string, string>> = {
  "the first create": { ...EKS_COMMON, GateBootstrap: "yes", GateZipKey: "stock" },
  "after genesis, with a node role and three break-glass roles": {
    ...EKS_COMMON,
    GateBootstrap: "no",
    GateZipKey: `gate/${"0123456789abcdef"}/wardensec-gate.zip`,
    GenesisHash: "b".repeat(64),
    AuthorityBucket: "wardensec-authority-111122223333-abcdefgh-g1",
    OwnerEmail: "owner@example.com",
    NodeRoleArn: ROLE("nodes"),
    BreakglassPrincipals: [ROLE("bg1"), ROLE("bg2"), ROLE("bg3")].join(","),
  },
  "in the bootstrap window with one break-glass role": {
    ...EKS_COMMON,
    GateBootstrap: "yes",
    GateZipKey: "stock",
    BreakglassPrincipals: ROLE("bg1"),
  },
};

// Each rendering includes the approved exact Cognito and SBOM resources and the administrator stack read.
// Gate and reader effective authority are independently compared with the reviewed adjustment list.
// Re-pinned for the gate boundary's grouped statements. The boundary parity test checks their authorization.
// Re-pinned for the retire role's read and write of the one uninstall preview object.
// Includes the journal object in the two writer policies and the deploy-window protocol output.
// Re-pinned after the gate gained the three regional audit rule reads.
// Re-pinned for the alert budget: every gate alarm's all-clear and plainer alarm words; no grant moved.
// Re-pinned for the deploy-window fuse: GateRole and RetireRole read the fuse and invoke wardensec-applier-fuse, with zero PolicyVersion writes.
// RetireRole includes Defend cluster stacks in its install-tagged regional removal statement.
// Re-pinned for InstallId dimensions on five gate alarms; no grant moved.
const EKS_RENDERS: Record<string, string> = {
  "the first create": "62581c86d119d2fb5ec1f563e0c40d760a60546fd9c31d98ec9778ad7ba6c940",
  "after genesis, with a node role and three break-glass roles":
    "f2a96271f332bfc8a33bb824e11457c693abc4ce4d2bcb80b51362ceb0d4a891",
  "in the bootstrap window with one break-glass role":
    "5b6e849e18d67d5820755d8086c08c9379b4df8cbb50e537cc3861717fb21d68",
};

const ECS = {
  ...EKS_CASES["the first create"],
  Hosting: "ecs",
  ClusterName: "",
  ClusterSecurityGroupId: "",
  VpcId: "",
  PrivateSubnetIds: "",
};

/** The Kubernetes half: what exists on EKS and never on ECS. */
const KUBE_HALF = [
  "HandsAccessEntry",
  "HandsAlias",
  "HandsFunction",
  "HandsInvokedByHead",
  "HandsRole",
  "HandsVersion",
  "InstallerAccessEntry",
  "RetireKubeAccessEntry",
  "RetireKubeAlias",
  "RetireKubeFunction",
  "RetireKubeInvokedByRetire",
  "RetireKubeRole",
  "RetireKubeVersion",
];

type Res = Record<string, { Type: string; Properties: Record<string, CfnValue> }>;
const resourcesOf = (r: CfnObject) => r.Resources as unknown as Res;
const propsOf = (r: CfnObject, id: string) => {
  const res = resourcesOf(r)[id];
  if (res === undefined) throw new Error(`${id} is not in the rendered stack`);
  return res.Properties;
};
const variables = (r: CfnObject, id: string) =>
  (propsOf(r, id).Environment as { Variables: Record<string, string> }).Variables;

describe("the gate stack on EKS", () => {
  for (const [name, p] of Object.entries(EKS_CASES)) {
    it(`renders the pinned EKS stack: ${name}`, () => {
      expect(sha(renderGate(T, p))).toBe(EKS_RENDERS[name]);
      expect(sha(renderGate(T, { ...p, Hosting: "eks" }))).toBe(EKS_RENDERS[name]);
    });
  }

  it("is the default, so an EKS stack created before Hosting existed keeps its value on update", () => {
    const hosting = (T.Parameters as Record<string, { Default?: string; AllowedValues?: string[] }>).Hosting;
    expect(hosting?.Default).toBe("eks");
    expect(hosting?.AllowedValues).toEqual(["eks", "ecs"]);
  });
});

describe("the gate stack on ECS", () => {
  const ecs = renderGate(T, ECS);
  const eks = renderGate(T, EKS_CASES["the first create"] as Record<string, string>);

  it("is the EKS stack without its Kubernetes half, and nothing else differs in what exists", () => {
    const missing = Object.keys(resourcesOf(eks)).filter((id) => !(id in resourcesOf(ecs)));
    expect(missing.sort()).toEqual(KUBE_HALF);
    expect(Object.keys(resourcesOf(ecs)).filter((id) => !(id in resourcesOf(eks)))).toEqual([]);
    expect(Object.keys(ecs.Outputs as CfnObject)).not.toContain("HandsRoleArn");
  });

  it("makes no Kubernetes, network or VPC resource, and no function in a VPC", () => {
    for (const [id, r] of Object.entries(resourcesOf(ecs))) {
      expect(r.Type, id).not.toMatch(/^AWS::(EKS|EC2)::/);
      expect(r.Properties.VpcConfig, id).toBeUndefined();
    }
    const functions = Object.values(resourcesOf(ecs)).filter((r) => r.Type === "AWS::Lambda::Function");
    expect(functions.map((f) => f.Properties.FunctionName).sort()).toEqual(["wardensec-gate", "wardensec-gate-retire"]);
  });

  it("gives the head no cluster and the retire no Kubernetes half, and lets neither invoke one", () => {
    expect(variables(ecs, "GateFunction").CLUSTER_ARN).toBe("");
    expect(variables(ecs, "RetireFunction").HOSTING).toBe("ecs");
    expect(variables(eks, "RetireFunction")).not.toHaveProperty("HOSTING");
    const text = JSON.stringify(ecs);
    expect(text).not.toContain("wardensec-gate-kube");
    expect(text).not.toContain("wardensec-gate-retire-kube");
    expect(text).not.toContain(":eks:");
  });

  it("keeps closing the bootstrap window a change AWS makes, on the head role", () => {
    const tag = (r: CfnObject) =>
      (propsOf(r, "GateRole").Tags as { Key: string; Value: string }[]).find(
        (t) => t.Key === "wardensec:gate-bootstrap",
      )?.Value;
    const closed = renderGate(T, { ...ECS, GateBootstrap: "no" });
    expect(tag(ecs)).toBe("yes");
    expect(tag(closed)).toBe("no");
    expect(sha(resourcesOf(closed).GateRole)).not.toBe(sha(resourcesOf(ecs).GateRole));
    const changed = Object.keys(resourcesOf(ecs)).filter(
      (id) => sha(resourcesOf(ecs)[id]) !== sha(resourcesOf(closed)[id]),
    );
    // Only roles and their boundary: what closeBootstrap accepts (a Modify, never a Remove or a replacement).
    expect(changed.sort()).toEqual(["GateRole"]);
    // EKS closes the same way: the hands' access entry carries no access policy, so the close does not touch it.
    const eksClosed = renderGate(T, {
      ...(EKS_CASES["the first create"] as Record<string, string>),
      GateBootstrap: "no",
    });
    expect(tag(eks)).toBe("yes");
    expect(tag(eksClosed)).toBe("no");
    expect(
      Object.keys(resourcesOf(eks))
        .filter((id) => sha(resourcesOf(eks)[id]) !== sha(resourcesOf(eksClosed)[id]))
        .sort(),
    ).toEqual(["GateRole"]);
    expect(propsOf(eks, "HandsAccessEntry").AccessPolicies).toBeUndefined();
  });
});

// The template's Rules, evaluated as CloudFormation does for the four functions they use.
function rulesRefuse(given: Readonly<Record<string, string>>): string[] {
  const params = T.Parameters as Record<string, { Type: string; Default?: string }>;
  const value = (name: string): string | string[] => {
    const v = given[name] ?? params[name]?.Default ?? "";
    return params[name]?.Type === "CommaDelimitedList" ? v.split(",") : v;
  };
  const ev = (e: CfnValue): unknown => {
    if (typeof e === "string") return e;
    if (Array.isArray(e)) return e.map(ev);
    const [k, a] = Object.entries(e as CfnObject)[0] as [string, CfnValue];
    const args = Array.isArray(a) ? a : [a];
    switch (k) {
      case "Ref":
        return String(a) === "AWS::Partition" ? "aws" : value(String(a));
      case "Fn::Equals":
        return JSON.stringify(ev(args[0] as CfnValue)) === JSON.stringify(ev(args[1] as CfnValue));
      case "Fn::Not":
        return !ev(args[0] as CfnValue);
      case "Fn::And":
        return args.every((x) => ev(x) === true);
      case "Fn::Contains":
        return (ev(args[0] as CfnValue) as unknown[]).includes(ev(args[1] as CfnValue));
      case "Fn::EachMemberEquals":
        return (ev(args[0] as CfnValue) as unknown[]).every((x) => x === ev(args[1] as CfnValue));
      default:
        throw new Error(`rule function ${k}`);
    }
  };
  const out: string[] = [];
  for (const [name, rule] of Object.entries(T.Rules as Record<string, CfnObject>)) {
    if (rule.RuleCondition !== undefined && ev(rule.RuleCondition) !== true) continue;
    for (const a of rule.Assertions as { Assert: CfnValue }[]) if (ev(a.Assert) !== true) out.push(name);
  }
  return out;
}

describe("the cluster values", () => {
  const eks = EKS_CASES["the first create"] as Record<string, string>;

  it("are required on EKS, each of them", () => {
    expect(rulesRefuse(eks)).toEqual([]);
    for (const k of ["ClusterName", "ClusterSecurityGroupId", "VpcId", "PrivateSubnetIds"])
      expect(rulesRefuse({ ...eks, [k]: "" }), k).toEqual(["ClusterOnEks"]);
    expect(rulesRefuse({ ...eks, PrivateSubnetIds: "subnet-0123456789abcdef0," })).toEqual(["ClusterOnEks"]);
  });

  it("are empty on ECS, each of them", () => {
    expect(rulesRefuse(ECS)).toEqual([]);
    for (const k of ["ClusterName", "ClusterSecurityGroupId", "VpcId", "PrivateSubnetIds"])
      expect(rulesRefuse({ ...ECS, [k]: eks[k] as string }), k).toEqual(["NoClusterOnEcs"]);
  });

  it("admit on EKS exactly the values they admitted before, and on ECS only the empty one besides", () => {
    const before: Record<string, RegExp> = {
      ClusterName: /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/,
      ClusterSecurityGroupId: /^sg-[0-9a-f]{8,17}$/,
      VpcId: /^vpc-[0-9a-f]{8,17}$/,
    };
    const params = T.Parameters as Record<string, { AllowedPattern: string }>;
    const samples = ["", "prod-1", "-x", "sg-0123456789abcdef0", "sg-01", "vpc-0123456789abcdef0", "vpc-XYZ", " "];
    for (const [k, old] of Object.entries(before)) {
      const now = new RegExp(params[k]?.AllowedPattern as string);
      for (const v of samples) expect(now.test(v), `${k} ${JSON.stringify(v)}`).toBe(v === "" || old.test(v));
    }
  });
});
