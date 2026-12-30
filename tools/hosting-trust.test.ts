import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ECS_EXEC_ROLE, ECS_EXEC_SCANNER_ROLE, ECS_TASK_TRUST_STATEMENTS } from "../src/runtime/ecs-workload-render.js";
import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  iamSize,
  type NormaliseMap,
  normalise,
  parseTemplate,
} from "./cfn.js";
import { type Policy as IamPolicy, evaluate as iamEvaluate } from "./defend-iam.js";
import { CAPS, ROOT } from "./policy-docs.js";
import { legacyDeployArns, renderDigest, renderStack } from "./stack-render.js";

// Pin the EKS render of the hub and enrollment stacks with each set of conditions.
// The hub renders its DNS query logging resources and dashboard alarms only on Fargate.

const read = (file: string): CfnObject => parseTemplate(readFileSync(`${ROOT}/${file}`, "utf8"));

const ACCOUNT = "111111111111";
const OTHER = "222222222222";
const REGION = "eu-central-1";
const INSTALL = "abcdefgh";
const CLUSTER = "prod-1";
const pseudo = (account = ACCOUNT, region = REGION) => ({
  "AWS::Partition": "aws",
  "AWS::AccountId": account,
  "AWS::Region": region,
  "AWS::StackName": "x",
  "AWS::URLSuffix": "amazonaws.com",
});

type Values = Record<string, string | string[]>;

const HUB_BASE: Values = {
  ManagementAccount: "false",
  InstallId: INSTALL,
  ClusterName: CLUSTER,
  ClusterAuditLogGroup: `/aws/eks/${CLUSTER}/cluster`,
  DeployRoleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
  InstallerRoleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Installer`,
  OrgId: "o-abcdefghij",
  OidcProviderArn: `arn:aws:iam::${ACCOUNT}:oidc-provider/oidc.eks.${REGION}.amazonaws.com/id/ABC`,
  OidcIssuerHost: `oidc.eks.${REGION}.amazonaws.com/id/ABC`,
  VpcId: "vpc-0abcdef012345678a",
  EndpointSubnetIds: ["subnet-0abcdef012345678a", "subnet-0abcdef012345678b"],
  RouteTableIds: ["rtb-0abcdef012345678a"],
  EndpointIngressCidr: "10.0.0.0/16,100.64.0.0/16",
  NatEgressCidrs: ["198.51.100.1/32"],
  StateRetentionDays: "365",
  DnsAlarmsPage: "true",
};

// Each set flips a group of the hub's conditions: the console and everything that rides on it, the optional functions
// and roles, endpoint reuse, no organisation and no audit log.
const HUB_EKS_SETS: Readonly<Record<string, Values>> = {
  plain: HUB_BASE,
  everything: {
    ...HUB_BASE,
    ConsoleEnabled: "true",
    DefendEnabled: "yes",
    WitnessAccountId: OTHER,
    AnalystRoleName: "wardensec-analyst",
    OperatorRoleName: "wardensec-operator",
    ReleaseBucket: `wardensec-release-${ACCOUNT}-${INSTALL}`,
    Release: "v1.0.0",
    NotaryCodeVersion: "v1",
    ChecksCodeVersion: "v1",
    AdvisoriesCodeVersion: "v1",
    SbomExport: "yes",
    SbomAdminAccount: OTHER,
    AgentModelArns: [`arn:aws:bedrock:${REGION}::foundation-model/m`],
    AgentRoutedModelArns: [`arn:aws:bedrock:${REGION}::foundation-model/r`],
    FlowLogBucket: "flow-logs",
    FlowLogsSensor: "on",
    ReleaseSha256: "a".repeat(64),
    KernelSha256: "b".repeat(64),
    GenesisCommitment: "c".repeat(64),
    A17Readback: "x",
    AccessLogBucket: "access-logs",
    PagerEndpoint: "ops@example.com",
    NoticeEmail: "ops@example.com",
    OwnerEmail: "owner@example.com",
    AlertTopicSubscriptions: "a@example.com,b@example.com",
    NoticeTopicSubscriptions: "c@example.com",
    LogProfile: "true",
    CreateUnusedAccessAnalyzer: "true",
    ReconEnabled: "yes",
    TrailLogGroupInAccount: "true",
  },
  reuse: {
    ...HUB_BASE,
    ConsoleEnabled: "true",
    OrgId: "",
    ClusterAuditLogGroup: "",
    ReuseEndpointIds: ["vpce-0abcdef012345678a", "vpce-0abcdef012345678b"],
    ReuseS3EndpointId: "vpce-0abcdef012345678c",
    RouteTableIds: [],
  },
};

const MEMBER_BASE: Values = {
  InstallId: INSTALL,
  HubAccountId: ACCOUNT,
  HubRegion: REGION,
  HubClusterName: CLUSTER,
  TrailLogGroupName: "trail",
  StateBucketName: `wardensec-state-${ACCOUNT}-${INSTALL}`,
  VpceIds: ["vpce-0abcdef012345678a"],
  NatEgressCidrs: ["198.51.100.1/32"],
  GlobalRegion: "us-east-1",
};

// A member stack outside the hub account in the IAM region, one in the hub account's other region, and one with the
// optional readers on.
const MEMBER_EKS_SETS: Readonly<Record<string, { values: Values; account: string; region: string }>> = {
  member: { values: MEMBER_BASE, account: OTHER, region: "us-east-1" },
  hubAccount: { values: MEMBER_BASE, account: ACCOUNT, region: "us-east-1" },
  options: {
    values: { ...MEMBER_BASE, ReconEnabled: "yes", SbomExportAccount: OTHER },
    account: OTHER,
    region: "us-east-1",
  },
};

const ORG_SETS: Readonly<Record<string, Values>> = {
  plain: {
    InstallId: INSTALL,
    HubAccountId: ACCOUNT,
    HubRegion: REGION,
    GlobalRegion: "us-east-1",
    ClusterName: CLUSTER,
    MemberAccountFilter: "NONE",
    MemberAccounts: [],
    FlowLogBucket: "",
    MemberRegions: ["none"],
    ExistingResourcePolicy: "no",
    HubGuards: "attached",
  },
  listed: {
    InstallId: INSTALL,
    HubAccountId: ACCOUNT,
    HubRegion: "us-east-1",
    GlobalRegion: "us-east-1",
    ClusterName: CLUSTER,
    MemberAccountFilter: "INTERSECTION",
    MemberAccounts: [OTHER],
    FlowLogBucket: "flow-logs",
    MemberRegions: ["eu-west-1"],
    ExistingResourcePolicy: "yes",
    HubGuards: "attached",
  },
};

// The hub pins include the generated alarms, creator-history storage protections and empty optional secret settings.
// They include the SBOM report-state object grants, retire-only progress and preview mutations,
// scoped applier ledger reads and the console's exact reads for signed deployment reviews. The hub makes no Pod
// Identity association, and on EKS its roles trust only the administrator's pod roles (wardensec-base-sign-in.yaml).
// The read roles list API Gateway custom domains and their mappings (Deny-DataPlane B4b) in the hub and member renders.
// Re-pinned for the alert budget: watcher patterns that leave out Warden's own stack work, alarm and page words; no
// grant moved. The lane and scanner alarm descriptions now render by hosting. The ledger rule accepts both ARN forms.
// Signed lanes change the hub's IAM and state policies, the member ceiling's role family, and the organization guard.
// The console's conditional install-check slots and the state bucket's dashboard and install-check lifecycle rules
// change the hub's state policies; the bucket policy's conditional-write denies are one statement with the same effect.
// The fixed watcher headings and the alert-history lifecycle rule change the three hub renders.
// Lane and inventory pages include selected event fields. Their IAM documents are unchanged.
// The lease and lane window lifecycle rules and the failed-create words change the three hub renders. No grant moved.
// Ledger protection retains on rollback. Only exporting hubs import the export key.
// Scanner TLS inventory changes every read policy. Hub self-check and stack reads also change the hub and guard.
// Decoy management events add a hub rule and its queue policy entry. The ECS-only registry deny does not render on EKS.
// The member and spoke boundaries drop nine unused read patterns. Neither grants finding exports.
// The admission alarm covers writes to every admission policy and binding, status updates left out, and the audit alarms
// name the log group as the first read. The namespace alarms describe requests, refused ones included. These change the
// two hub renders with a cluster audit log group.
// The watchers that mail straight from the bus leave out refused calls, each notice subscription clears its filter
// policy, and the shared trail bus is watched. The two trail metric filters change too. These move all three hub renders.
// So do the ledger watcher, which pages only on the answers it names, and the endpoint watchers, which cover both
// request shapes and a deletion. The hub digests are in base64: a run of twelve digits in a hex digest reads as an
// account number.
const BEFORE: Readonly<Record<string, string>> = {
  // Both readers can check the undo ledger before the hub finishes activation.
  "hub.plain": "LYHp4SMLVEvwGUK5/OsaOVr7OtOrqDrSOb/xaD5fYEQ=",
  // Only the Defend-enabled Console adds the install-scoped request prefix.
  "hub.everything": "C9TsrgT36ikrLSiGUnFJUKwgbuEOT8hhgh4ZK53KudU=",
  "hub.reuse": "Q/EgyGQ9UEfplYABK7goQtylmWY8tccXeg8in+0bngY=",
  "member.member": "62a992fe81b4e148458a3a26bb90bf6aff96ffc56fafd1486b1e4842936a815c",
  "member.hubAccount": "23e26119229a4dea7b80d275533ed3b3dba8bf99317a27d739988fd35922904f",
  "member.options": "95e025302694249571e3092289a853b9342199d644b70541b634ddca2321d0f3",
  "spoke.member": "da33ee050604d099467bd27de7bf5c10918adee86f5103d87212226f9aaab828",
  "spoke.hubAccount": "ffef3c39a16b56b608a2f46568c0caefa0da39496197b00e98a7e1530faec3f1",
  "spoke.options": "da33ee050604d099467bd27de7bf5c10918adee86f5103d87212226f9aaab828",
  // The install guard admits the Defend action role's EKS suspension username on updates.
  "org.plain": "3a6d1d0434f5f03f802db5269a53c84e5bd5287c64b9f1fa4903a5defe202980",
  "org.listed": "81059a48bed6b1dcbd89e49b9c2845a64cc2532415a5094d2acf2347d376e53e",
};

describe("pinned EKS renders, including administrator-owned boundaries", () => {
  const hub = legacyDeployArns(read("infra/cloudformation/wardensec-hub.yaml"));
  for (const [name, values] of Object.entries(HUB_EKS_SETS)) {
    for (const hosting of [undefined, "eks"]) {
      it(`hub, ${name}, Hosting ${hosting ?? "left at its default"}`, () => {
        const given = hosting === undefined ? values : { ...values, Hosting: hosting };
        const optedIn = renderStack(hub, { ...given, CreateUnusedAccessAnalyzer: "true" }, pseudo());
        expect(Buffer.from(renderDigest(optedIn), "hex").toString("base64")).toBe(BEFORE[`hub.${name}`]);
        expect(
          Object.keys(optedIn.resources).filter((id) => id.startsWith("ModelLane") || id === "SignedModelEndpoint"),
        ).toEqual([]);
        const actual = renderStack(hub, given, pseudo());
        if (given.CreateUnusedAccessAnalyzer === "true") {
          expect(actual).toEqual(optedIn);
        } else {
          const { UnusedAccessAnalyzer, ...resources } = optedIn.resources;
          expect(UnusedAccessAnalyzer).toBeDefined();
          expect(actual).toEqual({ ...optedIn, resources });
        }
      });
    }
  }
  for (const file of ["member", "spoke"] as const) {
    const template = read(`infra/cloudformation/wardensec-${file}.yaml`);
    for (const [name, set] of Object.entries(MEMBER_EKS_SETS)) {
      it(`${file}, ${name}`, () => {
        expect(renderDigest(renderStack(template, set.values, pseudo(set.account, set.region)))).toBe(
          BEFORE[`${file}.${name}`],
        );
      });
    }
  }
  // The organisation template carries the member template as its StackSet's body, a string that changes with the
  // member file: the body is held to the member file by tools/org-template.test.ts, and the member's own renders above.
  const orgBefore = legacyDeployArns(read("infra/cloudformation/wardensec-org.yaml"));
  const set = (orgBefore.Resources as Record<string, CfnObject>).MemberStackSet?.Properties as CfnObject;
  set.TemplateBody = "<the member template>";
  for (const [name, values] of Object.entries(ORG_SETS)) {
    it(`org, ${name}`, () => {
      expect(renderDigest(renderStack(orgBefore, values, pseudo(OTHER, "us-east-1")))).toBe(BEFORE[`org.${name}`]);
    });
  }
});

// ---- the ECS branches --------------------------------------------------------------------------

const hub = read("infra/cloudformation/wardensec-hub.yaml");
const member = read("infra/cloudformation/wardensec-member.yaml");
const spoke = read("infra/cloudformation/wardensec-spoke.yaml");
const org = read("infra/cloudformation/wardensec-org.yaml");

const ECS_HUB: Values = {
  ...HUB_BASE,
  Hosting: "ecs",
  ClusterName: "",
  ClusterAuditLogGroup: "",
  OidcProviderArn: "",
  OidcIssuerHost: "",
};
const ECS_HUB_FULL: Values = { ...HUB_EKS_SETS.everything, ...ECS_HUB, ConsoleEnabled: "true" };
const ECS_MEMBER: Values = { ...MEMBER_BASE, HubClusterName: "" };

const role = (name: string, account = ACCOUNT) => `arn:aws:iam::${account}:role/${name}`;
const HUB_ROLE = role("Wardensec-Hub-ReadOnly");
const EXEC_SCANNER = role(ECS_EXEC_SCANNER_ROLE);
const RELEASE = `wardensec-release-${ACCOUNT}-${INSTALL}`;

/** One resource's properties with every intrinsic resolved, as a stack of these values would send them. */
function resolved(template: CfnObject, values: Values, id: string, account = ACCOUNT, region = REGION): CfnObject {
  const own = template.Resources as Record<string, CfnObject>;
  const defaults = Object.fromEntries(
    Object.entries((template.Parameters ?? {}) as Record<string, CfnObject>)
      .filter(([, p]) => p.Default !== undefined)
      .map(([n, p]) => [
        n,
        p.Type === "CommaDelimitedList"
          ? String(p.Default)
              .split(",")
              .filter((s) => s !== "")
          : String(p.Default),
      ]),
  );
  const base: Omit<NormaliseMap, "conditions"> = {
    pseudo: pseudo(account, region),
    refs: {
      SecretsKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000004`,
      LedgerKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000001`,
      ...Object.fromEntries(Object.keys(own).map((k) => [k, k])),
      TrailLogGroupName: "trail",
      ...defaults,
      ...values,
      HubRole: "Wardensec-Hub-ReadOnly",
      StateBucket: `wardensec-state-${ACCOUNT}-${INSTALL}`,
    },
    getAtts: {
      ...Object.fromEntries(Object.keys(own).map((k) => [`${k}.Arn`, `arn:aws:x:${k}`])),
      "HubRole.Arn": HUB_ROLE,
      "ConsoleRole.Arn": role("Wardensec-Console"),
      "SecretsReaderRole.Arn": role("wardensec-secrets-reader"),
    },
  };
  const map = { ...base, conditions: evaluateConditions(template, base) };
  // The resource's own Condition is not read: the hub account's spoke role is compared with the member template's
  // role rendered for the hub account, which only the hub stack makes there.
  return normalise((own[id] as CfnObject).Properties as CfnValue, map) as CfnObject;
}

const policyOf = (v: CfnValue | undefined): IamPolicy =>
  (typeof v === "string" ? JSON.parse(v) : v) as unknown as IamPolicy;
const statements = (p: IamPolicy) => (Array.isArray(p.Statement) ? p.Statement : [p.Statement]);

/** ECS_TASK_TRUST_STATEMENTS as a stack in ACCOUNT and REGION renders them. */
const provenTrust = JSON.parse(
  JSON.stringify(ECS_TASK_TRUST_STATEMENTS).replace(/\$\{AWS::(Partition|Region|AccountId)\}/g, (_, name: string) =>
    name === "Partition" ? "aws" : name === "Region" ? REGION : ACCOUNT,
  ),
);

const POD_IDENTITY_WORDS = [
  "pods.eks.amazonaws.com",
  "eks-cluster-arn",
  "kubernetes-namespace",
  "kubernetes-service-account",
  "AWS::EKS::PodIdentityAssociation",
  "Federated",
];

describe("the hub on ECS", () => {
  const render = renderStack(hub, ECS_HUB_FULL, pseudo());

  it("uses only the ECS stack's exported subnet for checks and endpoint group for the signed runtime", () => {
    const runtime = read("infra/cloudformation/wardensec-ecs.yaml");
    const outputs = runtime.Outputs as Record<string, CfnObject>;
    expect(outputs.ProxySubnetId).toMatchObject({ Value: { Ref: "ProxySubnet" } });
    expect(outputs.EndpointSecurityGroupId).toMatchObject({ Value: { Ref: "EndpointsGroup" } });
    const signed = { ModelLaneLeadRevision: "a".repeat(64), ReuseEndpointIds: ["vpce-0123456789abcdef0"] };
    const ecs = renderStack(hub, { ...ECS_HUB_FULL, ...signed }, pseudo());
    expect(ecs.resources.ChecksFunction).toMatchObject({
      Properties: {
        VpcConfig: { SubnetIds: [{ Ref: "EcsChecksSubnetId" }], SecurityGroupIds: [{ Ref: "ChecksSecurityGroup" }] },
      },
    });
    const checks = (ecs.resources.ChecksSecurityGroup as CfnObject).Properties as CfnObject;
    expect(checks.SecurityGroupEgress).toHaveLength(5);
    for (const CidrIp of ["1.1.1.1/32", "8.8.8.8/32"])
      for (const IpProtocol of ["tcp", "udp"])
        expect(checks.SecurityGroupEgress).toContainEqual(
          expect.objectContaining({ CidrIp, IpProtocol, FromPort: 53, ToPort: 53 }),
        );
    expect(ecs.resources.SignedModelEndpoint).toMatchObject({
      Properties: { PrivateDnsEnabled: false, SecurityGroupIds: [{ Ref: "EcsEndpointSecurityGroupId" }] },
    });
    expect(ecs.resources.EndpointSecurityGroup).toBeUndefined();
    const eks = renderStack(hub, { ...HUB_EKS_SETS.everything, ...signed }, pseudo());
    expect(eks.resources.ChecksFunction).toMatchObject({
      Properties: { VpcConfig: { SubnetIds: { Ref: "EndpointSubnetIds" } } },
    });
    expect(eks.resources.SignedModelEndpoint).toMatchObject({
      Properties: { PrivateDnsEnabled: false, SecurityGroupIds: [{ Ref: "EndpointSecurityGroup" }] },
    });
    expect(eks.resources.EndpointSecurityGroup).toBeDefined();
  });

  it("pins the private runtime only when signed models are on, with created or reused endpoints", () => {
    for (const ReuseEndpointIds of [[""], ["vpce-0123456789abcdef0"]]) {
      for (const enabled of [false, true]) {
        const values = { ...HUB_BASE, ReuseEndpointIds, ModelLaneLeadRevision: enabled ? "a".repeat(64) : "" };
        const result = renderStack(hub, values, pseudo());
        expect(JSON.stringify(result.outputs.VpceIds).includes('"Ref":"SignedModelEndpoint"')).toBe(enabled);
      }
    }
  });

  it("opens query egress only with a configured flow-log bucket and an active sensor", () => {
    for (const FlowLogBucket of ["", "flow-logs"]) {
      for (const FlowLogsSensor of ["off", "on"]) {
        const result = renderStack(hub, { ...HUB_BASE, FlowLogBucket, FlowLogsSensor }, pseudo());
        expect(result.outputs.FlowLogsEnabled).toMatchObject({ Value: FlowLogBucket ? FlowLogsSensor : "off" });
      }
    }
  });

  it("makes no Pod Identity association, Pod Identity watcher, cluster audit detector or IRSA reader", () => {
    for (const id of [
      "PodIdentityAssociation",
      "ConsolePodIdentityAssociation",
      "PodIdentityWatcherRule",
      "SecretsReaderRole",
    ])
      expect(render.resources[id], id).toBeUndefined();
    const audit = Object.entries(hub.Resources as Record<string, CfnObject>)
      .filter(([, r]) => r.Condition === "AuditLogs")
      .map(([id]) => id);
    expect(audit.length).toBeGreaterThanOrEqual(8);
    for (const id of audit) expect(render.resources[id], id).toBeUndefined();
    // On EKS, with the same audit log named, every one of them is made.
    const eks = renderStack(hub, HUB_EKS_SETS.everything as Values, pseudo());
    for (const id of [...audit, "PodIdentityWatcherRule"]) expect(eks.resources[id], id).toBeDefined();
    // The associations are the administrator's, in the sign-in stack, on either hosting.
    for (const id of ["PodIdentityAssociation", "ConsolePodIdentityAssociation"])
      expect(eks.resources[id], id).toBeUndefined();
  });

  it("watches the ECS control plane in place of the cluster's audit detectors, and only on ECS", () => {
    const ECS_WATCHERS = [
      "EcsChangeWatcherRule",
      "EcsRoleUseWatcherRule",
      "EcsScheduleWatcherRule",
      "EcsOverrideWatcherRule",
    ];
    for (const id of ECS_WATCHERS) expect(render.resources[id], id).toBeDefined();
    const eks = renderStack(hub, HUB_EKS_SETS.everything as Values, pseudo());
    for (const id of ECS_WATCHERS) expect(eks.resources[id], id).toBeUndefined();
  });

  it("names no Pod Identity principal, EKS session tag or OIDC provider in any document", () => {
    const text = JSON.stringify(render);
    for (const word of POD_IDENTITY_WORDS) expect(text, word).not.toContain(word);
    expect(render.outputs.SecretsReaderRoleArn).toBeUndefined();
  });

  it("gives the hub role and the console role exactly the two statements the sandbox proved", () => {
    for (const id of ["HubRole", "ConsoleRole"]) {
      const trust = policyOf(resolved(hub, ECS_HUB_FULL, id).AssumeRolePolicyDocument);
      expect(statements(trust), id).toEqual(provenTrust);
    }
  });

  it("lets a task of the cluster wardensec and RunTask's own check take the hub role, and nothing else", () => {
    const trust = policyOf(resolved(hub, ECS_HUB_FULL, "HubRole").AssumeRolePolicyDocument);
    const assume = (principal: string, context: Record<string, string>) =>
      iamEvaluate(
        { identity: [], resource: trust },
        { principal, action: "sts:AssumeRole", resource: HUB_ROLE, context },
      ).verdict;
    const task = (arn: string, session = "0123456789abcdef") => ({
      "aws:SourceAccount": ACCOUNT,
      "aws:SourceArn": arn,
      "sts:RoleSessionName": session,
    });
    const ecs = "ecs-tasks.amazonaws.com";
    expect(assume(ecs, task(`arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec/0123`))).toBe("allow");
    expect(assume(ecs, task(`arn:aws:ecs:${REGION}:${ACCOUNT}:task/abcd`, "ECSIAMRoleChecker-1234"))).toBe("allow");
    // A task in any other cluster, region or account gets no credentials of this role.
    expect(assume(ecs, task(`arn:aws:ecs:${REGION}:${ACCOUNT}:task/other/0123`))).not.toBe("allow");
    expect(assume(ecs, task(`arn:aws:ecs:${REGION}:${ACCOUNT}:task/abcd`))).not.toBe("allow");
    expect(assume(ecs, task(`arn:aws:ecs:us-west-2:${ACCOUNT}:task/wardensec/0123`))).not.toBe("allow");
    expect(
      assume(ecs, { ...task(`arn:aws:ecs:${REGION}:${OTHER}:task/wardensec/0123`), "aws:SourceAccount": OTHER }),
    ).not.toBe("allow");
    // A pod, with every Pod Identity tag the EKS trust wants, is refused on ECS.
    expect(
      assume("pods.eks.amazonaws.com", {
        "aws:PrincipalTag/eks-cluster-arn": `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/${CLUSTER}`,
        "aws:PrincipalTag/kubernetes-namespace": "wardensec",
        "aws:PrincipalTag/kubernetes-service-account": "wardensec",
      }),
    ).not.toBe("allow");
  });

  it("lets the hub role's sessions, by session name and source identity, take the validate, spoke and model roles", () => {
    const run = {
      "aws:PrincipalArn": HUB_ROLE,
      "sts:RoleSessionName": "wardensec-01J",
      "sts:SourceIdentity": "wardensec-run-01J",
    };
    for (const id of ["ValidateRole", "HubSpoke", "AgentInvokeRole"]) {
      const trust = policyOf(resolved(hub, ECS_HUB_FULL, id).AssumeRolePolicyDocument);
      const ask = (principal: string, action: string, context: Record<string, string> = run) =>
        iamEvaluate({ identity: [], resource: trust }, { principal, action, resource: role("x"), context }).verdict;
      expect(ask(HUB_ROLE, "sts:AssumeRole"), id).toBe("allow");
      expect(ask(HUB_ROLE, "sts:SetSourceIdentity"), id).toBe("allow");
      // No session tags exist on ECS, so none may be set.
      expect(ask(HUB_ROLE, "sts:TagSession"), id).not.toBe("allow");
      expect(ask(role("Wardensec-Console"), "sts:AssumeRole"), id).not.toBe("allow");
      expect(ask(role("Admin"), "sts:AssumeRole"), id).not.toBe("allow");
      if (id === "AgentInvokeRole") continue;
      expect(ask(HUB_ROLE, "sts:AssumeRole", { ...run, "sts:RoleSessionName": "other" }), id).not.toBe("allow");
      expect(ask(HUB_ROLE, "sts:SetSourceIdentity", { ...run, "sts:SourceIdentity": "admin" }), id).not.toBe("allow");
    }
  });

  it("trusts the hub account's spoke role exactly as the member template trusts the hub on ECS", () => {
    const own = resolved(hub, ECS_HUB_FULL, "HubSpoke").AssumeRolePolicyDocument;
    const theirs = resolved(member, ECS_MEMBER, "SpokeRole", ACCOUNT, REGION).AssumeRolePolicyDocument;
    expect(own).toEqual(theirs);
  });

  it("keeps every trust it renders on ECS under IAM's trust policy size", () => {
    for (const id of ["HubRole", "ConsoleRole", "ValidateRole", "HubSpoke", "AgentInvokeRole"]) {
      const trust = resolved(hub, ECS_HUB_FULL, id).AssumeRolePolicyDocument;
      expect(iamSize(policyOf(trust)), id).toBeLessThanOrEqual(CAPS.trustPolicy);
    }
  });

  it("lets the scanner's and the console's tasks read the config prefix of the release bucket, and no other of it", () => {
    const orgPolicy = policyOf(
      resolved(org, { ...ORG_SETS.plain, TargetOus: [] }, "NoDataPolicy", OTHER, "us-east-1").Content,
    );
    const full: IamPolicy = {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }],
    };
    const read = (principal: string, identity: IamPolicy[], key: string, action = "s3:GetObjectVersion") =>
      iamEvaluate(
        { identity, rcps: [[full, orgPolicy]] },
        {
          principal,
          action,
          resource: `arn:aws:s3:::${RELEASE}/${key}`,
          context: { "aws:PrincipalArn": principal, "aws:SecureTransport": "true" },
        },
      ).verdict;
    const hubPolicies = (values: Values, boot: boolean) => [
      ...(boot ? [policyOf(resolved(hub, values, "EcsBootRead").PolicyDocument)] : []),
      policyOf(resolved(hub, values, "DenyDataPlane").PolicyDocument),
    ];
    const ecs = hubPolicies(ECS_HUB_FULL, true);
    for (const action of ["s3:GetObject", "s3:GetObjectVersion"]) {
      const throughOrg = (path: string) =>
        iamEvaluate(
          {
            identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: action, Resource: "*" }] }],
            rcps: [[full, orgPolicy]],
          },
          { principal: HUB_ROLE, action, resource: `arn:aws:s3:::${path}`, context: { "aws:PrincipalArn": HUB_ROLE } },
        ).verdict;
      expect(throughOrg(`${RELEASE}/gate/runtime/abc`)).toBe("allow");
      for (const foreign of [
        `${RELEASE}/gate/runtimex/abc`,
        `${RELEASE}/gate/reconcile/x`,
        `${RELEASE}-other/gate/runtime/abc`,
      ])
        expect(throughOrg(foreign), foreign).toBe("explicit deny");
    }
    expect(read(HUB_ROLE, ecs, "gate/runtime/abc")).toBe("allow");
    expect(read(HUB_ROLE, ecs, "gate/runtime/abc", "s3:GetObject")).toBe("allow");
    for (const other of ["gate/reconcile/x", "sha256/abc", "stock/x", "door/x", "gate/runtimex"])
      expect(read(HUB_ROLE, ecs, other), other).not.toBe("allow");
    // Only the hub role and the console role attach it; the hub account's spoke role does not.
    const attached = (id: string, values: Values) =>
      JSON.stringify(resolved(hub, values, id).ManagedPolicyArns ?? []).includes('"EcsBootRead"');
    expect(attached("HubRole", ECS_HUB_FULL)).toBe(true);
    expect(attached("ConsoleRole", ECS_HUB_FULL)).toBe(true);
    expect(attached("HubSpoke", ECS_HUB_FULL)).toBe(false);
    expect(attached("ValidateRole", ECS_HUB_FULL)).toBe(false);
    expect(attached("HubRole", HUB_EKS_SETS.everything as Values)).toBe(false);
    expect(render.resources.EcsBootRead).toBeDefined();
    expect(renderStack(hub, HUB_EKS_SETS.everything as Values, pseudo()).resources.EcsBootRead).toBeUndefined();
    // B1 lets that prefix through on ECS, and no other of the bucket; on EKS it stays behind B1, as before.
    const allowAll: IamPolicy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
    const b1 = (values: Values) => hubPolicies(values, false)[0] as IamPolicy;
    expect(read(HUB_ROLE, [allowAll, b1(ECS_HUB_FULL)], "gate/runtime/abc")).toBe("allow");
    expect(read(HUB_ROLE, [allowAll, b1(ECS_HUB_FULL)], "stock/x")).toBe("explicit deny");
    expect(read(HUB_ROLE, [allowAll, b1(HUB_EKS_SETS.everything as Values)], "gate/runtime/abc")).toBe("explicit deny");
  });

  it("isolates the decoy registry and staged push values from ECS workers", () => {
    const get = (policyId: string, values: Values, principal: string, action = "secretsmanager:GetSecretValue") =>
      iamEvaluate(
        { identity: [], resource: policyOf(resolved(hub, values, policyId).ResourcePolicy) },
        {
          principal,
          action,
          resource: "*",
          context: { "aws:PrincipalArn": principal },
        },
      ).verdict;
    expect(get("ScannerSecretPolicy", ECS_HUB_FULL, EXEC_SCANNER)).not.toBe("explicit deny");
    expect(get("ScannerSecretPolicy", ECS_HUB_FULL, role(ECS_EXEC_ROLE))).toBe("explicit deny");
    expect(get("ScannerSecretPolicy", ECS_HUB_FULL, HUB_ROLE)).toBe("explicit deny");
    expect(get("ScannerSecretPolicy", HUB_EKS_SETS.everything as Values, EXEC_SCANNER)).toBe("explicit deny");
    const eksReader = role("wardensec-secrets-reader");
    const eks = HUB_EKS_SETS.everything as Values;
    // The resource policy grants nothing; the execution role's own scoped policy supplies the Get.
    const policy = policyOf(resolved(hub, ECS_HUB_FULL, "EmbersSecretPolicy").ResourcePolicy);
    expect(statements(policy).map(({ Effect }) => Effect)).not.toContain("Allow");
    expect(get("EmbersSecretPolicy", ECS_HUB_FULL, EXEC_SCANNER)).toBe("implicit deny");
    const worker = role("Wardensec-Ecs-Exec-Worker");
    expect(get("ScannerSecretPolicy", ECS_HUB_FULL, worker)).not.toBe("explicit deny");
    expect(get("PushStagedSecretPolicy", ECS_HUB_FULL, EXEC_SCANNER)).toBe("implicit deny");
    expect(get("PushStagedSecretPolicy", eks, EXEC_SCANNER)).toBe("explicit deny");
    for (const principal of [
      worker,
      HUB_ROLE,
      role(ECS_EXEC_ROLE),
      role("Wardensec-Console"),
      role("Wardensec-Ecs-Preview"),
      role("Wardensec-Ecs-Egress"),
      eksReader,
    ]) {
      expect(get("PushStagedSecretPolicy", ECS_HUB_FULL, principal), principal).toBe("explicit deny");
      expect(get("EmbersSecretPolicy", ECS_HUB_FULL, principal), principal).toBe("explicit deny");
      expect(get("EmbersSecretPolicy", ECS_HUB_FULL, principal, "secretsmanager:BatchGetSecretValue"), principal).toBe(
        "explicit deny",
      );
    }
    expect(get("EmbersSecretPolicy", ECS_HUB_FULL, EXEC_SCANNER, "secretsmanager:BatchGetSecretValue")).toBe(
      "explicit deny",
    );
    expect(get("EmbersSecretPolicy", eks, EXEC_SCANNER)).toBe("explicit deny");
    expect(get("EmbersSecretPolicy", eks, eksReader)).toBe("implicit deny");
    expect(get("PushStagedSecretPolicy", eks, eksReader)).not.toBe("explicit deny");
    const key = policyOf(
      resolved(
        read("infra/cloudformation/wardensec-base.yaml"),
        {
          ...ECS_HUB_FULL,
          InstallerTrust: "role",
          OperatorRoles: "existing",
          OperatorPermissionSets: "",
          Hosting: "ecs",
          InstallId: "abcdefgh",
          SbomSourceAccount: ACCOUNT,
        },
        "SecretsKey",
      ).KeyPolicy,
    );
    const readers = statements(key).find((s) => s.Sid === "ReadersViaSecretsManager");
    expect(readers?.Principal).toEqual({ AWS: `arn:aws:iam::${ACCOUNT}:root` });
    expect(readers?.Condition).toMatchObject({
      ArnEquals: { "aws:PrincipalArn": [EXEC_SCANNER, worker] },
      StringEquals: { "kms:ViaService": `secretsmanager.${REGION}.amazonaws.com` },
    });
  });

  it("requires a cluster and existing endpoints on EKS and no cluster on ECS", () => {
    const rules = hub.Rules as Record<string, CfnObject>;
    expect(rules.EksNamesItsCluster).toEqual({
      RuleCondition: { "Fn::Equals": [{ Ref: "Hosting" }, "eks"] },
      Assertions: [
        expect.objectContaining({ Assert: { "Fn::Not": [{ "Fn::Equals": [{ Ref: "ClusterName" }, ""] }] } }),
        expect.objectContaining({ Assert: { "Fn::Not": [{ "Fn::Contains": [{ Ref: "ReuseEndpointIds" }, ""] }] } }),
      ],
    });
    expect(rules.EcsNamesNoCluster).toEqual({
      RuleCondition: { "Fn::Equals": [{ Ref: "Hosting" }, "ecs"] },
      Assertions: [
        expect.objectContaining({
          Assert: {
            "Fn::And": [
              { "Fn::Equals": [{ Ref: "ClusterName" }, ""] },
              { "Fn::Equals": [{ Ref: "ClusterAuditLogGroup" }, ""] },
            ],
          },
        }),
      ],
    });
    const params = hub.Parameters as Record<string, CfnObject>;
    expect(params.Hosting).toMatchObject({ Default: "eks", AllowedValues: ["eks", "ecs"] });
    const cluster = new RegExp(String(params.ClusterName?.AllowedPattern));
    for (const ok of ["", CLUSTER, "a", "A_b-1"]) expect(cluster.test(ok), ok).toBe(true);
    for (const bad of ["-a", "a b", "a/b", "x".repeat(101)]) expect(cluster.test(bad), bad).toBe(false);
  });
});

describe("the member and spoke read roles when the hub runs on ECS", () => {
  for (const [name, template] of [
    ["member", member],
    ["spoke", spoke],
  ] as const) {
    it(`${name}: an empty hub cluster name takes the ECS trust, and only then`, () => {
      const ecs = renderStack(template, ECS_MEMBER, pseudo(OTHER, "us-east-1"));
      const text = JSON.stringify(ecs);
      for (const word of POD_IDENTITY_WORDS) expect(text, word).not.toContain(word);
      const trust = policyOf(resolved(template, ECS_MEMBER, "SpokeRole", OTHER, "us-east-1").AssumeRolePolicyDocument);
      const ask = (action: string, context: Record<string, string>) =>
        iamEvaluate(
          { identity: [], resource: trust },
          { principal: HUB_ROLE, action, resource: role("x", OTHER), context },
        ).verdict;
      const run = {
        "aws:PrincipalArn": HUB_ROLE,
        "sts:RoleSessionName": "wardensec-01J",
        "sts:SourceIdentity": "wardensec-run-01J",
      };
      expect(ask("sts:AssumeRole", run)).toBe("allow");
      expect(ask("sts:SetSourceIdentity", run)).toBe("allow");
      expect(ask("sts:TagSession", run)).not.toBe("allow");
      expect(ask("sts:AssumeRole", { ...run, "sts:RoleSessionName": "other" })).not.toBe("allow");
      expect(iamSize(trust)).toBeLessThanOrEqual(CAPS.trustPolicy);
      // With the hub's cluster named, the same untagged session is refused: the EKS trust still wants its tags.
      const eks = policyOf(resolved(template, MEMBER_BASE, "SpokeRole", OTHER, "us-east-1").AssumeRolePolicyDocument);
      expect(
        iamEvaluate(
          { identity: [], resource: eks },
          { principal: HUB_ROLE, action: "sts:AssumeRole", resource: role("x", OTHER), context: run },
        ).verdict,
      ).not.toBe("allow");
      const pattern = new RegExp(
        String((template.Parameters as Record<string, CfnObject>).HubClusterName?.AllowedPattern),
      );
      expect(pattern.test("")).toBe(true);
      expect(pattern.test(CLUSTER)).toBe(true);
      expect(pattern.test("a b")).toBe(false);
    });
  }

  it("the organisation template passes an empty cluster name through to its member StackSet", () => {
    const param = (org.Parameters as Record<string, CfnObject>).ClusterName;
    expect(new RegExp(String(param?.AllowedPattern)).test("")).toBe(true);
    const body = parseTemplate(
      String(
        (((org.Resources as Record<string, CfnObject>).MemberStackSet as CfnObject).Properties as CfnObject)
          .TemplateBody,
      ),
    );
    expect((body.Conditions as CfnObject).HubOnEcs).toEqual({ "Fn::Equals": [{ Ref: "HubClusterName" }, ""] });
  });
});
