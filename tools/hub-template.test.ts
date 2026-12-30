import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { secretsManagerPath } from "../src/embers/registry.js";
import { whySentence } from "../src/footprint/why.js";
import { GATE_RESOURCE_TYPES } from "../src/gate/apply/shape.js";
import type { ReadOnlyAws } from "../src/install/checks/types.js";
import { INITIAL_EMBERS_DESCRIPTION } from "../src/install/embers.js";
import { ACCEPTED_PARTITIONS } from "../src/model/config.js";
import { RELEASE_FILES_V2 } from "../src/release/files.js";
import { installAlarmPath } from "../src/run/self.js";
import { DEADMAN_APIS } from "../src/selfcheck/deadman.js";
import { OBSERVE_APIS } from "../src/selfcheck/observe.js";
import { Answers, noticeEmailOf, ownerEmailOf } from "../src/setup/answers.js";
import { resolveSources } from "../src/setup/resolve.js";
import { A06 } from "./acts/a06.js";
import { HUB_PARAMETERS } from "./acts/hub.js";
import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  type NormaliseMap,
  normalise,
  parseTemplate,
} from "./cfn.js";
import { classify, paramsJson } from "./param-class.js";
import { RESOURCE_ACTIONS } from "./plan.js";
import {
  awsOwnedStatement,
  GATE_PARTITIONS,
  guardCopy,
  INSTALL_VALUES,
  judgeS3EndpointPolicy,
  loadTemplate,
  ROOT,
  s3EndpointPolicy,
  scpDeniedBy,
  sizedTemplateDocs,
  TEMPLATES,
  type Template,
} from "./policy-docs.js";
import { evaluate, glob, type Policy, type Request } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";
import { type AttributeFilter, snsDelivers } from "./sns-filter.js";

// The hub's parameters, its names and the state bucket's policy. The deploy role is the base stack's
// Wardensec-Deploy, passed in by ARN; there is no per-tenant ExternalId and no operator-made role beside it; the
// analyst and operator roles are optional; and the hub carries its own spoke role, with the
// spoke template's trust, because the spoke StackSet excludes the hub. Every case reads the template itself, rendered
// the way a stack would render it, and asks tools/policy-eval.ts what AWS would answer.

const FILE = "infra/cloudformation/wardensec-hub.yaml";
const HUB = TEMPLATES.find((t) => t.name === "hub") as Template;
const SPOKE = TEMPLATES.find((t) => t.name === "member") as Template;
const template = loadTemplate(HUB);
const spokeTemplate = loadTemplate(SPOKE);
const ceilings = loadTemplate(TEMPLATES.find((t) => t.name === "boundaries") as Template);
const ceilingResources = ceilings.Resources as Record<string, CfnObject>;
const resources = template.Resources as Record<string, CfnObject>;
const parameters = template.Parameters as Record<string, CfnObject>;

const P = "aws";
const ACCOUNT = "111111111111";
const REGION = "eu-central-1";
const INSTALL = "abcdefgh";
const CLUSTER = "prod-1";
const BUCKET = `wardensec-state-${ACCOUNT}-${INSTALL}`;
const role = (name: string, account = ACCOUNT) => `arn:${P}:iam::${account}:role/${name}`;
const DEPLOY = role("Wardensec-Deploy");
const INSTALLER = role("Wardensec-Installer");
const HUB_ROLE = role("Wardensec-Hub-ReadOnly");
const ADMIN = role("Admin");
const OLD_DEPLOY = role("wardensec-iac-deploy");
const OLD_POLICY_CHECK = role("wardensec-policy-check");

type Params = Record<string, string | string[]>;
const PARAMS: Params = {
  InstallId: INSTALL,
  ClusterName: CLUSTER,
  ClusterAuditLogGroup: `/aws/eks/${CLUSTER}/cluster`,
  DeployRoleArn: DEPLOY,
  InstallerRoleArn: INSTALLER,
  AnalystRoleName: "",
  OperatorRoleName: "",
  SpokeRoleName: "Wardensec-Spoke-ReadOnly",
  WitnessAccountId: "",
  ConsoleEnabled: "false",
  OrgId: "o-abcdefghij",
  ManagedBy: "cloudformation",
  // RouteTableIds has no default: setup always names the Wardensec-only tables, or none.
  RouteTableIds: ["rtb-0abcdef012345678a"],
  // No default either: setup names every CIDR of the VPC, and each ingress slot's condition reads it.
  EndpointIngressCidr: "10.0.0.0/16,100.64.0.0/16",
};

// The parameters a condition reads, at their defaults, so evaluateConditions can decide every one of them.
function defaults(): Params {
  const out: Params = {};
  for (const [name, p] of Object.entries(parameters)) {
    if (p.Default === undefined) continue;
    out[name] =
      p.Type === "CommaDelimitedList"
        ? String(p.Default)
            .split(",")
            .filter((s) => s !== "")
        : String(p.Default);
  }
  return out;
}

function hubMap(over: Params = {}): NormaliseMap {
  // Every other resource renders as its logical id: these cases read who a statement names, not what it is on.
  const own = Object.fromEntries(Object.keys(resources).map((id) => [id, id]));
  const refs = {
    ...own,
    LedgerKeyArn: `arn:${P}:kms:${REGION}:${ACCOUNT}:key/10000000-0000-4000-8000-000000000001`,
    SecretsKeyArn: `arn:${P}:kms:${REGION}:${ACCOUNT}:key/10000000-0000-4000-8000-000000000002`,
    TrailLogGroupName: "trail",
    ...defaults(),
    ...PARAMS,
    ManagementAccount: "false",
    ...over,
    StateBucket: BUCKET,
    HubRole: "Wardensec-Hub-ReadOnly",
    Boundary: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary`,
    ReadExtras: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-ReadExtras`,
    DenySecrets: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Deny-Secrets`,
    DenyDataPlane: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Deny-DataPlane`,
  };
  const base: Omit<NormaliseMap, "conditions"> = {
    pseudo: { "AWS::Partition": P, "AWS::AccountId": ACCOUNT, "AWS::Region": REGION },
    refs,
    getAtts: {
      ...Object.fromEntries(Object.keys(resources).map((id) => [`${id}.Arn`, `arn:${P}:x:${id}`])),
      "HubRole.Arn": HUB_ROLE,
      "ConsoleRole.Arn": role("Wardensec-Console"),
      "SecretsReaderRole.Arn": role("wardensec-secrets-reader"),
    },
  };
  return { ...base, conditions: evaluateConditions(template, base) };
}

function readerBoundary(over: Params = {}): Policy {
  const map = hubMap(over);
  const props = ceilingResources.Boundary?.Properties as CfnObject;
  return normalise(props.PolicyDocument as CfnValue, map) as unknown as Policy;
}

const renderHub = (id: string, over: Params = {}): CfnObject => {
  const r = resources[id] as CfnObject;
  const map = hubMap(over);
  if (typeof r.Condition === "string" && map.conditions[r.Condition] === false) return {};
  return normalise(r.Properties as CfnValue, map) as CfnObject;
};

function renderSpoke(id: string): CfnObject {
  const refs = {
    InstallId: INSTALL,
    HubAccountId: ACCOUNT,
    HubRegion: REGION,
    HubClusterName: CLUSTER,
    SpokeRoleName: "Wardensec-Spoke-ReadOnly",
    TrailLogGroupName: "trail",
    StateBucketName: BUCKET,
    VpceIds: ["vpce-0"],
    NatEgressCidrs: ["198.51.100.1/32"],
    ManagedBy: "cloudformation",
    GlobalRegion: REGION,
    ReconEnabled: "no",
    TrailForwardBoundary: "x",
    Boundary: "x",
    ReadExtras: "x",
    DenySecrets: "x",
    DenyDataPlane: "x",
  };
  const base: Omit<NormaliseMap, "conditions"> = {
    pseudo: { "AWS::Partition": P, "AWS::AccountId": ACCOUNT, "AWS::Region": REGION },
    refs,
    getAtts: {},
  };
  const map = { ...base, conditions: evaluateConditions(spokeTemplate, base) };
  return normalise(
    (spokeTemplate.Resources as Record<string, CfnObject>)[id]?.Properties as CfnValue,
    map,
  ) as CfnObject;
}

const pattern = (name: string) => new RegExp(String(parameters[name]?.AllowedPattern));

describe("parameters (3.11.3)", () => {
  it("has none of the removed parameters, and nothing anywhere still names one", () => {
    const text = readFileSync(`${ROOT}/${FILE}`, "utf8");
    for (const gone of [
      "ExternalId",
      "IacDeployRoleName",
      "PolicyCheckRoleName",
      "InstanceId",
      "Environment",
      "SuffixNames",
    ]) {
      expect(parameters[gone], gone).toBeUndefined();
      expect(text.match(new RegExp(`(\\$\\{|Ref:? |!Ref )${gone}\\b`)), gone).toBeNull();
    }
    expect(text).not.toContain("<IAC_DEPLOY_ROLE>");
    expect(text).not.toContain("external_id");
  });

  it("fixes the administrator-created deploy and installer roles to this account", () => {
    const literals = JSON.stringify(resources);
    expect(parameters.DeployRoleSuffix).toMatchObject({ Default: "", AllowedValues: ["", "V2"] });
    for (const [parameter, name] of [
      ["DeployRoleArn", "Wardensec-Deploy"],
      ["InstallerRoleArn", "Wardensec-Installer"],
    ] as const) {
      expect(parameters[parameter]).toBeUndefined();
      expect(literals).not.toContain(`"${parameter}"`);
      const selector = name === "Wardensec-Deploy" ? `\${DeployRoleSuffix}` : "";
      expect(literals).toContain(`arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/${name}${selector}"`);
    }
  });

  it("takes the cluster's audit log group, empty only as an answer somebody gave", () => {
    const p = parameters.ClusterAuditLogGroup as CfnObject;
    expect(p.Type).toBe("String");
    expect(p.Default, "a gap is answered, never defaulted").toBeUndefined();
    const ok = pattern("ClusterAuditLogGroup");
    expect(ok.test("")).toBe(true);
    expect(ok.test(`/aws/eks/${CLUSTER}/cluster`)).toBe(true);
    for (const wrong of ["/aws/lambda/x", "/aws/eks/a b/cluster", "/aws/eks//cluster", "/aws/eks/x/cluster/y", "*"]) {
      expect(ok.test(wrong), wrong).toBe(false);
    }
  });

  it("makes the analyst and operator roles optional, empty by default", () => {
    for (const name of ["AnalystRoleName", "OperatorRoleName"]) {
      const p = parameters[name] as CfnObject;
      expect(p.Default, name).toBe("");
      const ok = pattern(name);
      expect(ok.test("")).toBe(true);
      expect(ok.test("wardensec-analyst")).toBe(true);
      expect(ok.test("a/b")).toBe(false);
      expect(ok.test("x".repeat(65))).toBe(false);
    }
    const conditions = template.Conditions as CfnObject;
    expect(conditions.HasAnalyst).toEqual({ "Fn::Not": [{ "Fn::Equals": [{ Ref: "AnalystRoleName" }, ""] }] });
    expect(conditions.HasOperator).toEqual({ "Fn::Not": [{ "Fn::Equals": [{ Ref: "OperatorRoleName" }, ""] }] });
  });

  it("keeps the install, release and genesis parameters", () => {
    for (const name of ["InstallId", "Release", "ReleaseSha256", "GenesisCommitment"]) {
      expect(parameters[name], name).toBeDefined();
    }
  });

  it("carries the observability parameters with the documented defaults and bounds", () => {
    expect(parameters.NoticeEmail).toMatchObject({ Type: "String", Default: "" });
    const email = pattern("NoticeEmail");
    expect(email.test("")).toBe(true);
    expect(email.test("ops@example.com")).toBe(true);
    expect(email.test("a b@example.com")).toBe(false);
    expect(parameters.CoverageEvaluationPeriods).toMatchObject({
      Type: "Number",
      Default: 25,
      MinValue: 1,
      MaxValue: 168,
    });
    expect(parameters.CreateDashboard).toMatchObject({
      Type: "String",
      Default: "true",
      AllowedValues: ["true", "false"],
    });
    expect(parameters.SpoolTailDays).toMatchObject({ Type: "Number", Default: 30, MinValue: 7, MaxValue: 90 });
    expect(parameters.SpoolOutboxDays).toMatchObject({ Type: "Number", Default: 14, MinValue: 3, MaxValue: 30 });
    expect(parameters.SpoolExportDays).toMatchObject({ Type: "Number", Default: 90, MinValue: 7, MaxValue: 400 });
  });

  it("classes every parameter, and the new ones by who chooses them", () => {
    const bytes = readFileSync(`${ROOT}/${FILE}`);
    const body = JSON.parse(paramsJson([{ name: "wardensec-hub.yaml", bytes }]).toString("utf8"));
    expect(Object.keys(body.templates["wardensec-hub.yaml"]).sort()).toEqual(Object.keys(parameters).sort());
    expect(classify("DeployRoleArn")).toBeNull();
    expect(classify("InstallerRoleArn")).toBeNull();
    const audit = classify("ClusterAuditLogGroup");
    expect(audit).toMatchObject({ class: "keeper", effect: "widens" });
    expect(audit?.ahead, "the template carries it now").toBeUndefined();
    for (const name of ["AnalystRoleName", "OperatorRoleName"]) {
      expect(classify(name), name).toMatchObject({ class: "keeper", effect: "widens" });
    }
  });
});

describe("names (3.11.3)", () => {
  const nameOf = (r: CfnObject): CfnValue | undefined => {
    const p = (r.Properties ?? {}) as CfnObject;
    for (const key of [
      "RoleName",
      "BucketName",
      "AliasName",
      "LogGroupName",
      "TopicName",
      "AlarmName",
      "FunctionName",
      "ManagedPolicyName",
      "DashboardName",
      "GroupName",
      "Name",
    ]) {
      if (p[key] !== undefined) return p[key];
    }
    return undefined;
  };
  // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub variable, not JavaScript
  const carriesInstallId = (v: CfnValue | undefined) => JSON.stringify(v ?? "").includes("${InstallId}");

  it("gives the fixed base names", () => {
    const fixed: Record<string, string> = {
      HubRole: "Wardensec-Hub-ReadOnly",
      DeadmanAlarm: "wardensec-deadman",
    };
    for (const [id, name] of Object.entries(fixed)) expect(nameOf(resources[id] as CfnObject), id).toBe(name);
    expect(((resources.HubSpoke as CfnObject).Properties as CfnObject).RoleName).toEqual({ Ref: "SpokeRoleName" });
    expect(parameters.SpokeRoleName?.Default).toBe("Wardensec-Spoke-ReadOnly");
  });

  it("puts InstallId only on the survivors, and every survivor is kept on delete", () => {
    const named = Object.entries(resources).filter(([, r]) => carriesInstallId(nameOf(r)));
    expect(named.map(([id]) => id).sort()).toEqual(
      [
        // the advisories bucket, kept on delete like the other buckets.
        "AdvisoriesBucket",
        "AuthorityBucket",
        // review: the embers secret `warden embers create` writes and the scanner mounts.
        "EmbersSecret",
        "FirstNoticeBucket",
        "LedgerLogGroup",
        "PeopleKeySecret",
        // the push step's staged values, written by the gate, mounted by the scanner.
        "PushStagedSecret",
        "ScannerSecret",
        "SpoolBucket",
        // the signed-code bucket.
        "SignedCodeBucket",
        "StateBucket",
      ].sort(),
    );
    for (const [id, r] of named) {
      const type = String(r.Type);
      // Aliases and secrets are not kept; they sit in a deletion window (a secret's recovery window, an alias that
      // names a key kept on delete), which is why they carry the id.
      if (type === "AWS::KMS::Alias" || type === "AWS::SecretsManager::Secret") continue;
      expect(r.DeletionPolicy, id).toBe(id === "LedgerLogGroup" ? "Retain" : "RetainExceptOnCreate");
    }
    const kept = Object.entries(resources).filter(([, r]) => r.DeletionPolicy !== undefined);
    expect(kept.filter(([, r]) => r.DeletionPolicy !== "RetainExceptOnCreate").map(([id]) => id)).toEqual([
      "LedgerLogGroup",
    ]);
    const rendered = renderHub("StateBucket");
    expect(rendered.BucketName).toBe(BUCKET);
    expect(renderHub("LedgerLogGroup").LogGroupName).toBe(`/wardensec/ledger/${INSTALL}`);
  });
});

describe("state bucket policy names DeployRoleArn (3.11.3)", () => {
  const policy = (over: Params = {}) => renderHub("StateBucketPolicy", over).PolicyDocument as unknown as Policy;
  const ANY: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
  const req = (principal: string, action: string, key?: string): Request => ({
    principal,
    action,
    resource: key === undefined ? `arn:${P}:s3:::${BUCKET}` : `arn:${P}:s3:::${BUCKET}/${key}`,
    context: { "aws:SecureTransport": "true" },
  });
  const verdict = (r: Request, over: Params = {}) => evaluate(policy(over), ANY, r, ACCOUNT).verdict;

  it("lets only the deploy role change the bucket's lock, versioning or policy", () => {
    for (const action of [
      "s3:PutBucketPolicy",
      "s3:PutBucketObjectLockConfiguration",
      "s3:PutBucketVersioning",
      "s3:DeleteBucket",
    ]) {
      expect(verdict(req(DEPLOY, action)), `${action} by the deploy role`).toBe("allow");
      for (const other of [ADMIN, INSTALLER, HUB_ROLE, OLD_DEPLOY]) {
        expect(verdict(req(other, action)), `${action} by ${other}`).toBe("deny");
      }
    }
  });

  it("admits the deploy role past the catch-all deny, and not the installer or the old operator-made roles", () => {
    expect(verdict(req(DEPLOY, "s3:GetObject", "wardensec/x"))).toBe("allow");
    for (const other of [INSTALLER, ADMIN, OLD_DEPLOY, OLD_POLICY_CHECK]) {
      expect(verdict(req(other, "s3:GetObject", "wardensec/x")), other).toBe("deny");
    }
    const text = JSON.stringify(policy());
    expect(text).not.toContain("policy-check");
    expect(text).not.toContain("iac-deploy");
  });

  it("without an analyst names no analyst; with one, the analyst reads the state prefix", () => {
    const none = policy();
    expect(none.Statement.map((s) => s.Sid)).not.toContain("AnalystRO");
    expect(JSON.stringify(none)).not.toMatch(/:role\/"/);
    const analyst = role("wardensec-analyst");
    expect(verdict(req(analyst, "s3:GetObject", "wardensec/x"))).toBe("deny");
    const named = { AnalystRoleName: "wardensec-analyst" };
    expect(policy(named).Statement.map((s) => s.Sid)).toContain("AnalystRO");
    expect(verdict(req(analyst, "s3:GetObject", "wardensec/x"), named)).toBe("allow");
    expect(verdict(req(analyst, "s3:PutBucketPolicy"), named)).toBe("deny");
  });

  it("grants the configured analyst version listings for Defend receipts inside the install prefix", () => {
    const analyst = role("wardensec-analyst");
    const named = { AnalystRoleName: "wardensec-analyst" };
    const list = (prefix: string) => ({
      ...req(analyst, "s3:ListBucketVersions"),
      context: { "aws:SecureTransport": "true", "s3:prefix": prefix },
    });
    const root = `wardensec/${INSTALL}/defend/`;
    const allow = policy(named).Statement.find((s) => s.Sid === "AnalystDefendVersions");
    expect(allow?.Condition).toMatchObject({
      StringLike: { "s3:prefix": [`${root}head.json`, `${root}ledger/*`] },
    });
    const onlyGrant: Policy = { Version: "2012-10-17", Statement: allow === undefined ? [] : [allow] };
    for (const prefix of [`${root}head.json`, `${root}ledger/`, `${root}ledger/000000000000.json`]) {
      expect(evaluate(onlyGrant, { Version: "2012-10-17", Statement: [] }, list(prefix), ACCOUNT).verdict).toBe(
        "allow",
      );
    }
    for (const prefix of ["", "wardensec/other/defend/ledger/", `${root}requests/`]) {
      expect(evaluate(onlyGrant, { Version: "2012-10-17", Statement: [] }, list(prefix), ACCOUNT).verdict).toBe(
        "implicit deny",
      );
    }
    expect(JSON.stringify(policy())).not.toContain("AnalystDefendVersions");
  });

  it("renders no empty role ARN anywhere when neither optional role is named", () => {
    const map = hubMap();
    for (const [id, r] of Object.entries(resources)) {
      if (typeof r.Condition === "string" && map.conditions[r.Condition] === false) continue;
      const text = JSON.stringify(r.Properties ?? {});
      if (!text.includes("AnalystRoleName") && !text.includes("OperatorRoleName")) continue;
      const rendered = JSON.stringify(renderHub(id));
      expect(rendered, id).not.toMatch(/:role\/("|$)/);
    }
  });
});

describe("HubSpoke (3.11.3, 3.11.6)", () => {
  it("is the hub's own spoke role, trusted exactly as the spoke template trusts the hub", () => {
    const hubSpoke = renderHub("HubSpoke");
    const spoke = renderSpoke("SpokeRole");
    expect(resources.HubSpoke?.Type).toBe("AWS::IAM::Role");
    expect(hubSpoke.AssumeRolePolicyDocument).toEqual(spoke.AssumeRolePolicyDocument);
    expect(hubSpoke.RoleName).toBe(spoke.RoleName);
    expect(hubSpoke.MaxSessionDuration).toBe(spoke.MaxSessionDuration);
  });

  it("carries the same ceiling as a spoke in the hub account", () => {
    const hubSpoke = renderHub("HubSpoke");
    const spoke = renderSpoke("SpokeRole");
    expect(hubSpoke.PermissionsBoundary).toBe(spoke.PermissionsBoundary);
    expect(hubSpoke.ManagedPolicyArns).toEqual(spoke.ManagedPolicyArns);
    expect(hubSpoke.Policies).toBeUndefined();
  });

  it("trusts no ExternalId, here or in the spoke template", () => {
    for (const doc of [renderHub("HubSpoke"), renderSpoke("SpokeRole"), renderHub("ValidateRole")]) {
      expect(JSON.stringify(doc.AssumeRolePolicyDocument)).not.toContain("sts:ExternalId");
    }
    expect((spokeTemplate.Parameters as CfnObject).ExternalId).toBeUndefined();
  });

  it("is a role the hub role may chain to", () => {
    const extras = renderHub("ReadExtras").PolicyDocument as unknown as Policy;
    const chain = extras.Statement.find((s) => s.Sid === "Chain");
    // The chain reaches the spoke role in any account and revision-specific model roles in the hub.
    expect(chain?.Resource).toEqual([
      `arn:${P}:iam::*:role/${renderHub("HubSpoke").RoleName}`,
      `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Model-*`,
    ]);
  });
});

describe("release tag (3.11.3)", () => {
  it("stamps the release's hash on the hub role beside the reviewed capabilities", () => {
    const sha = "c".repeat(64);
    const tags = renderHub("HubRole", { ReleaseSha256: sha, KernelSha256: "d".repeat(64) }).Tags as CfnObject[];
    expect(tags).toContainEqual({ Key: "wardensec:release-sha256", Value: sha });
    expect(tags.map((t) => t.Key)).toContain("reviewed-capabilities");
    const none = renderHub("HubRole").Tags as CfnObject[];
    expect(none.map((t) => t.Key)).not.toContain("wardensec:release-sha256");
  });
});

describe("the embers secret", () => {
  const SECRET = `arn:${P}:secretsmanager:${REGION}:${ACCOUNT}:secret:wardensec/${INSTALL}/embers-AbC123`;
  const READER = role("wardensec-secrets-reader");
  const resourcePolicy = () => renderHub("EmbersSecretPolicy").ResourcePolicy as unknown as Policy;
  const readerPolicy = () =>
    (
      renderHub("SecretsReaderRole", { OidcProviderArn: "oidc", OidcIssuerHost: "oidc" }).Policies as unknown as {
        PolicyDocument: Policy;
      }[]
    )[0]?.PolicyDocument as Policy;
  const ANY: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };

  it("starts with no registered decoys at the path the embers tree writes and the chart's ExternalSecret reads", () => {
    const s = renderHub("EmbersSecret");
    expect(s.Name).toBe(secretsManagerPath(INSTALL));
    expect(s.Description).toBe(INITIAL_EMBERS_DESCRIPTION);
    // Pinned: CloudFormation writes a changed SecretString over the recorded set on a hub update.
    expect(JSON.parse(s.SecretString as string)).toEqual({ v: 1, embers: [] });
    expect(s).not.toHaveProperty("GenerateSecretString");
    const chart = readFileSync(`${ROOT}/charts/wardensec/templates/externalsecret.yaml`, "utf8");
    expect(chart).toContain('key: "wardensec/{{ .Values.aws.installId }}/embers"');
  });

  it("is read by the ESO reader through its own grant on that one secret, and by nobody else", () => {
    const read = (principal: string, identity: Policy) =>
      evaluate(
        resourcePolicy(),
        identity,
        { principal, action: "secretsmanager:GetSecretValue", resource: SECRET },
        ACCOUNT,
      ).verdict;
    expect(read(READER, readerPolicy())).toBe("allow");
    for (const other of [ADMIN, DEPLOY, role("Wardensec-Console"), HUB_ROLE]) expect(read(other, ANY)).toBe("deny");
    const elsewhere = SECRET.replace("/embers-", "/people-key-");
    expect(
      evaluate(
        { Version: "2012-10-17", Statement: [] },
        readerPolicy(),
        { principal: READER, action: "secretsmanager:GetSecretValue", resource: elsewhere },
        ACCOUNT,
      ).verdict,
    ).not.toBe("allow");
  });

  it("admits only the scanner execution role to the registry on ECS", () => {
    const policy = renderHub("EmbersSecretPolicy", { Hosting: "ecs" }).ResourcePolicy as unknown as Policy;
    const read = (principal: string, action = "secretsmanager:GetSecretValue") =>
      evaluate(policy, ANY, { principal, action, resource: SECRET }, ACCOUNT).verdict;
    expect(read(role("Wardensec-Ecs-Exec-Scanner"))).toBe("allow");
    for (const principal of [ADMIN, READER, HUB_ROLE, role("Wardensec-Ecs-Exec"), role("Wardensec-Console")]) {
      expect(read(principal)).toBe("deny");
      expect(read(principal, "secretsmanager:BatchGetSecretValue")).toBe("deny");
    }
  });

  it("ships the embers tree's least-privilege policy in the release", () => {
    expect(RELEASE_FILES_V2).toContain("admin-embers.json");
  });
});

// Every address on the notice topic gets every notice: an alarm from CloudWatch, a notice of the run (both without a
// message attribute) and the readback after the first signature, which names the owner as its reader.
describe("the addresses of the notice and pager topics", () => {
  const on = (topic: (arn: string) => boolean) =>
    Object.entries(resources).filter(
      ([, r]) =>
        r.Type === "AWS::SNS::Subscription" && topic(JSON.stringify((r.Properties as CfnObject).TopicArn ?? "")),
    );
  const onNotice = on((arn) => arn === JSON.stringify({ Ref: "NoticeTopic" }));
  const onPager = on((arn) => arn.includes(":wardensec-pager"));
  const without = (subscriptions: typeof onNotice, attributes: Readonly<Record<string, string>>) =>
    subscriptions
      .filter(([, r]) => !snsDelivers((r.Properties as CfnObject).FilterPolicy as AttributeFilter, attributes))
      .map(([id]) => id);

  it.each([
    ["an alarm from CloudWatch", {}],
    ["an attack notice of the run", {}],
    ["the readback after the first signature", { audience: "owner" }],
  ])("all get %s", (_mail, attributes) => {
    expect(onNotice).toHaveLength(10);
    expect(onPager).toHaveLength(5);
    expect(without([...onNotice, ...onPager], attributes)).toEqual([]);
  });

  it("takes the filter of an earlier release off the nine addresses that had one", () => {
    // CloudFormation deletes a filter when FilterPolicy is left out and FilterPolicyScope stays as it was:
    // https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-subscription.html
    const slots = onNotice.filter(([id]) => id !== "OwnerSubscription");
    expect(slots).toHaveLength(9);
    for (const [id, r] of slots) {
      expect(r.Properties, id).not.toHaveProperty("FilterPolicy");
      expect((r.Properties as CfnObject).FilterPolicyScope, id).toBe("MessageAttributes");
    }
  });
});

// One address on two subscriptions of one SNS topic is one subscription, and two resources would fight over it. In a
// default install no two hub subscriptions share an endpoint.
describe("hub subscriptions in a default install", () => {
  const OWNER = "you@example.com";
  const base = Answers.parse({
    v: 2,
    region: REGION,
    zone: "wardensec.example.com",
    cluster: CLUSTER,
    whereDnsLives: "elsewhere",
    firstOperatorEmail: OWNER,
    stateRetentionDays: "30",
    watchScope: "this-account",
  });
  const from = (name: string) => HUB_PARAMETERS.find((p) => p.name === name)?.from;
  const defaultValue = (answers: Answers, source: string | undefined): string => {
    if (source === "firstOperatorEmail") return ownerEmailOf(answers);
    if (source === "noticeEmail") return noticeEmailOf(answers);
    throw new Error(`no default-install value for ${source}`);
  };

  const endpoints = (answers: Answers) => {
    const over: Params = {
      OwnerEmail: defaultValue(answers, from("OwnerEmail")),
      NoticeEmail: defaultValue(answers, from("NoticeEmail")),
    };
    const out: { id: string; topic: string; endpoint: string }[] = [];
    for (const [id, r] of Object.entries(resources)) {
      if (r.Type !== "AWS::SNS::Subscription") continue;
      const p = renderHub(id, over);
      if (p.Endpoint === undefined || p.Endpoint === "") continue;
      out.push({ id, topic: JSON.stringify(p.TopicArn), endpoint: String(p.Endpoint).toLowerCase() });
    }
    return out;
  };

  for (const [label, answers] of [
    ["left to its default", base],
    ["chosen as the owner address", Answers.parse({ ...base, noticeEmail: "You@Example.com" })],
  ] as const) {
    it(`gives the owner address one subscription when the notice address is ${label}`, () => {
      const subs = endpoints(answers);
      expect(subs.map((s) => s.id)).toContain("OwnerSubscription");
      expect(subs.map((s) => s.id)).not.toContain("NoticeSubscription");
      const keys = subs.map((s) => `${s.topic} ${s.endpoint}`);
      expect(new Set(keys).size).toBe(keys.length);
    });
  }

  it("keeps a notice address of its own on its own subscription", () => {
    const subs = endpoints(Answers.parse({ ...base, noticeEmail: "notices@example.com" }));
    expect(subs.find((s) => s.id === "NoticeSubscription")?.endpoint).toBe("notices@example.com");
    expect(subs.find((s) => s.id === "OwnerSubscription")?.endpoint).toBe(OWNER);
  });
});

// The S3 gateway endpoint the hub creates carries AWS's data-perimeter exception from the one shared list, in
// both the organisation and the no-organisation forms, and is created only on the route tables setup proved are
// Warden's alone.
describe("the S3 gateway endpoint", () => {
  // The spoke role name the hub template defaults to, which the endpoint policy excludes beside the fixed names.
  const SPOKE = "Wardensec-Spoke-ReadOnly";
  const TABLES = { RouteTableIds: ["rtb-0abcdef012345678a"] };
  function renderIn(
    region: string,
    over: Params,
  ): { s3: CfnObject; conditions: Record<string, boolean>; map: NormaliseMap } {
    const m = hubMap({ VpcId: "vpc-0123456789abcdef0", ...over });
    const base = { ...m, pseudo: { ...m.pseudo, "AWS::Region": region } };
    const map = { ...base, conditions: evaluateConditions(template, base) };
    const r = resources.S3Endpoint as CfnObject;
    const s3 = map.conditions.CreateS3Endpoint ? (normalise(r.Properties as CfnValue, map) as CfnObject) : {};
    return { s3, conditions: map.conditions, map };
  }

  for (const region of ["eu-central-1", "us-east-1", "ap-southeast-2"]) {
    it(`carries the AWS-owned exception for ${region}, with the organization pin`, () => {
      const { s3 } = renderIn(region, TABLES);
      const doc = s3.PolicyDocument as { Statement: unknown[] };
      expect(doc.Statement).toContainEqual(awsOwnedStatement(P, region));
      expect(doc).toEqual(s3EndpointPolicy({ orgId: "o-abcdefghij" }, P, region, SPOKE));
      expect(judgeS3EndpointPolicy(JSON.stringify(doc), { orgId: "o-abcdefghij" }, P, region, SPOKE)).toEqual({
        pinned: true,
      });
    });

    it(`carries the same exception for ${region} with no organization`, () => {
      const { s3 } = renderIn(region, { ...TABLES, OrgId: "", WitnessAccountId: "222222222222" });
      const doc = s3.PolicyDocument as { Statement: unknown[] };
      const pin = { accounts: [ACCOUNT, "222222222222"] };
      expect(doc).toEqual(s3EndpointPolicy(pin, P, region, SPOKE));
      expect(judgeS3EndpointPolicy(JSON.stringify(doc), pin, P, region, SPOKE)).toEqual({ pinned: true });
    });
  }

  it("is created only on the route tables named, and not at all when none are", () => {
    expect(renderIn(REGION, TABLES).s3.RouteTableIds).toEqual(["rtb-0abcdef012345678a"]);
    expect(renderIn(REGION, { RouteTableIds: [""] }).conditions.CreateS3Endpoint).toBe(false);
    expect(
      renderIn(REGION, { ...TABLES, ReuseS3EndpointId: "vpce-0123456789abcdef0" }).conditions.CreateS3Endpoint,
    ).toBe(false);
  });

  it("pins no empty endpoint id when the hub neither creates nor reuses one", () => {
    const { map } = renderIn(REGION, { RouteTableIds: [""], ReuseS3EndpointId: "", ReuseEndpointIds: [""] });
    const out = normalise((template.Outputs as Record<string, CfnObject>).VpceIds?.Value as CfnValue, map);
    expect(String(out).split(",")).not.toContain("");
    expect(String(out).split(",")).not.toContain("S3Endpoint");
  });

  it("watches only the endpoint it created, so a customer's repair of a reused endpoint does not page", () => {
    const m = renderIn(REGION, {
      RouteTableIds: [""],
      ReuseS3EndpointId: "vpce-0123456789abcdef9",
      ReuseEndpointIds: [""],
    });
    const rule = normalise((resources.EndpointWatcherRule as CfnObject).Properties as CfnValue, m.map) as CfnObject;
    expect(JSON.stringify(rule.EventPattern)).not.toContain("vpce-0123456789abcdef9");
    const created = renderIn(REGION, { ...TABLES, ReuseEndpointIds: [""] });
    const own = normalise(
      (resources.EndpointWatcherRule as CfnObject).Properties as CfnValue,
      created.map,
    ) as CfnObject;
    expect(JSON.stringify(own.EventPattern)).toContain("S3Endpoint");
  });

  it("says in RouteTableIds' description what is wired, and only what setup measured", () => {
    const d = String(parameters.RouteTableIds?.Description);
    expect(d).toContain("no network interface but Warden's own nodes, functions and endpoints");
    expect(d).toContain("Setup reads interfaces, not pods");
    expect(d).toContain("governs all S3 traffic of the route tables it is attached to");
    expect(d).toContain("leaves every other caller the estate signs for as no endpoint would");
    for (const name of ["RouteTableIds", "ReuseS3EndpointId", "ReuseEndpointIds"]) {
      expect(String(parameters[name]?.Description), name).not.toMatch(/V-025|VPCE_POLICY_UNPINNED/);
    }
  });

  it("says the path is checked again every run, and names what no read of interfaces can show", () => {
    const tables = String(parameters.RouteTableIds?.Description);
    expect(tables).toContain("checked again every run");
    expect(tables).toContain("a pod that tolerates the node group's taint shares the node's interface");
    expect(tables).not.toContain("only when a hub act runs again");
    const reused = String(parameters.ReuseS3EndpointId?.Description);
    expect(reused).toContain("checked again every run");
    expect(reused).not.toMatch(/nothing re-judges/);
    // A reused endpoint's route tables are its owner's: only its policy is Warden's to judge.
    expect(reused).toContain("its route tables are its owner's");
    const reuse = String(parameters.ReuseEndpointIds?.Description);
    expect(reuse).not.toMatch(/S3 gateway endpoint\)/);
    expect(reuse).toContain("ReuseS3EndpointId");
    const note = (A06.cardNotes ?? []).join(" ");
    expect(note).toContain("uses the existing endpoint policies, private DNS and S3 routes");
    expect(whySentence("hub/S3Endpoint")).toContain("checked again every run");
    for (const text of [tables, reused, reuse, note, whySentence("hub/S3Endpoint")])
      expect(text).not.toMatch(/V-\d{3}|VPCE_[A-Z_]+/);
  });

  it("announces a change to the reused endpoint as a notice, and has no such rule when it reuses none", () => {
    const reused = renderIn(REGION, { RouteTableIds: [""], ReuseS3EndpointId: "vpce-0123456789abcdef9" });
    expect(reused.conditions.ReuseS3Endpoint).toBe(true);
    const r = resources.ReusedS3EndpointNoticeRule as CfnObject;
    expect(r.Condition).toBe("ReuseS3Endpoint");
    const rule = normalise(r.Properties as CfnValue, reused.map) as CfnObject;
    expect(JSON.stringify(rule.EventPattern)).toContain("vpce-0123456789abcdef9");
    expect(JSON.stringify(rule.EventPattern)).toContain("ModifyVpcEndpoint");
    const target = (rule.Targets as CfnObject[])[0] as CfnObject;
    expect(JSON.stringify(target.InputTransformer)).toContain("Notice:");
    expect(renderIn(REGION, TABLES).conditions.ReuseS3Endpoint).toBe(false);
  });
});

// The footprint reads the ECS stack's outputs. The S3 path check reads the hub's parameters and outputs, the
// route tables, the interfaces and instances behind them and the endpoint's policy, as the scanner. Each read must be
// one the scanner may make, allowed by its grants, inside its boundary and past its denies, on Warden's own stacks
// and on no other stack.
describe("signed finding delivery grants", () => {
  const grants = (params: Params) =>
    (renderHub("HubRole", params).Policies as CfnObject[])
      .filter((policy) => String(policy.PolicyName).startsWith("Export"))
      .flatMap((policy) => (policy.PolicyDocument as CfnObject).Statement);
  it("requires a separate opt-in for each exact destination", () => {
    expect(grants({})).toEqual([]);
    expect(grants({ ExportSecurityHub: "yes" })).toEqual([
      {
        Effect: "Allow",
        Action: "securityhub:BatchImportFindings",
        Resource: `arn:${P}:securityhub:${REGION}:${ACCOUNT}:product/${ACCOUNT}/default`,
      },
    ]);
    expect(grants({ ExportEventBridge: "yes" })).toEqual([
      {
        Effect: "Allow",
        Action: "events:PutEvents",
        Resource: `arn:${P}:events:${REGION}:${ACCOUNT}:event-bus/default`,
        Condition: { StringEquals: { "events:source": "wardensec.watch", "events:detail-type": "Warden Finding" } },
      },
    ]);
  });
});

describe("the scanner's installation reads, by the policy evaluator", () => {
  const NONE: Policy = { Version: "2012-10-17", Statement: [] };
  // The NAT egress the off-estate deny names; this describe asks nothing of the network path.
  const doc = (id: string): Policy =>
    renderHub(id, { NatEgressCidrs: ["198.51.100.1/32"] }).PolicyDocument as unknown as Policy;
  // AWS's SecurityAudit (attached to the role by ARN, not in the repository) grants these two families; its document
  // is AWS's, so only the statement lines these reads rest on stand in for it.
  const securityAudit: Policy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: ["cloudformation:DescribeStack*", "ec2:Describe*"], Resource: "*" }],
  };
  const identity: Policy = {
    Version: "2012-10-17",
    Statement: [securityAudit, doc("ReadExtras"), doc("DenySecrets"), doc("DenyDataPlane")].flatMap((p) => [
      ...p.Statement,
    ]),
  };
  const boundary = readerBoundary();
  const stack = (name: string, account = ACCOUNT) =>
    `arn:${P}:cloudformation:${REGION}:${account}:stack/${name}/3f9a1c2e-1111-4222-8333-444455556666`;
  // Every call arrives through an estate endpoint here: the network path is the off-estate deny's question, asked
  // where that deny is tested.
  const ask = (action: string, resource: string) => {
    const r: Request = {
      principal: HUB_ROLE,
      action,
      resource,
      context: { "aws:SourceVpce": "Ec2Endpoint", "aws:ViaAWSService": "false" },
    };
    const granted = evaluate(NONE, identity, r, ACCOUNT).verdict;
    const capped = evaluate(NONE, boundary, r, ACCOUNT).verdict;
    if (granted === "deny" || capped === "deny") return "deny";
    return granted === "allow" && capped === "allow" ? "allow" : "implicit deny";
  };

  it("may read the route tables, the interfaces, the instances and the endpoints, which name no resource", () => {
    for (const a of [
      "ec2:DescribeRouteTables",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeInstances",
      "ec2:DescribeVpcEndpoints",
    ])
      expect(ask(a, "*"), a).toBe("allow");
  });

  it("allows self-check metadata for every install log group without exposing log contents", () => {
    for (const action of new Set([...Object.values(OBSERVE_APIS), ...Object.values(DEADMAN_APIS)]))
      expect(ask(action, "*"), action).toBe("allow");
    for (const group of installAlarmPath({ state_bucket: BUCKET }).log_groups) {
      const arn = `arn:${P}:logs:${REGION}:${ACCOUNT}:log-group:${group}:*`;
      expect(ask("logs:DescribeMetricFilters", arn), group).toBe("allow");
      if (group === "/wardensec/ledger-defend" || group === `/wardensec/ledger/${INSTALL}`) continue;
      for (const action of ["logs:FilterLogEvents", "logs:GetLogEvents"])
        expect(ask(action, arn), `${group} ${action}`).toBe("deny");
    }
  });

  it("may describe the hub and ECS stacks through the attached audit policy, and list gate and hub resources", () => {
    expect(renderHub("HubRole", { Hosting: "ecs" }).ManagedPolicyArns).toContain(
      `arn:${P}:iam::aws:policy/SecurityAudit`,
    );
    expect(ask("cloudformation:DescribeStacks", stack("wardensec-ecs"))).toBe("allow");
    expect(ask("cloudformation:DescribeStacks", stack("wardensec-hub"))).toBe("allow");
    expect(ask("cloudformation:DescribeStackResources", stack("wardensec-hub"))).toBe("allow");
    expect(ask("cloudformation:DescribeStackResources", stack("wardensec-gate"))).toBe("allow");
  });

  it("describes no other stack: a customer's parameters and outputs stay denied", () => {
    expect(ask("cloudformation:DescribeStacks", stack("orders"))).toBe("deny");
    expect(ask("cloudformation:DescribeStacks", stack("wardensec-hub-orders"))).toBe("deny");
    expect(ask("cloudformation:DescribeStacks", stack("wardensec-ecs-orders"))).toBe("deny");
    expect(ask("cloudformation:DescribeStacks", stack("wardensec-ecs", "222222222222"))).toBe("deny");
    expect(ask("cloudformation:DescribeStacks", stack("wardensec-ecs").replace(REGION, "us-west-2"))).toBe("deny");
    expect(ask("cloudformation:DescribeStacks", "*")).toBe("deny");
    expect(ask("cloudformation:DescribeStacks", stack("wardensec-gate"))).toBe("deny");
    expect(ask("cloudformation:DescribeStackResources", stack("orders"))).not.toBe("allow");
    expect(ask("cloudformation:DescribeStackResources", "*")).not.toBe("allow");
    // The same names in another account are not Warden's stacks.
    expect(ask("cloudformation:DescribeStackResources", stack("wardensec-hub", "222222222222"))).not.toBe("allow");
  });

  it("can describe both installation stacks through each organization guard copy", () => {
    const values = { ...INSTALL_VALUES, IAC_DEPLOY_ROLE: "Wardensec-Deploy" };
    const hub = String(INSTALL_VALUES.HUB_ACCT);
    const scanner = `arn:${P}:iam::${hub}:role/Wardensec-Hub-ReadOnly`;
    const context = {
      "aws:SourceVpce": String((INSTALL_VALUES.VPCE_IDS as string[])[0]),
      "aws:ViaAWSService": "false",
    };
    for (const copy of ["hub", "member"] as const) {
      const guard = renderJson(guardCopy(copy), values, { strict: true });
      const denied = (action: string, resource: string) =>
        scpDeniedBy(guard, { principal: scanner, action, resource, context });
      for (const name of ["wardensec-hub", "wardensec-ecs"]) {
        expect(denied("cloudformation:DescribeStacks", stack(name, hub)), copy).toEqual([]);
        expect(denied("cloudformation:DescribeStacks", stack(name, "444455556666")), copy).toContain(
          "ConfineS3AndChain",
        );
      }
      for (const name of ["wardensec-hub", "wardensec-gate"])
        expect(denied("cloudformation:DescribeStackResources", stack(name, hub)), `${copy} ${name}`).toEqual([]);
      for (const a of ["ec2:DescribeRouteTables", "ec2:DescribeNetworkInterfaces", "ec2:DescribeInstances"])
        expect(denied(a, "*"), `${copy} ${a}`).toEqual([]);
      expect(denied("cloudformation:DescribeStacks", stack("orders", hub)), copy).toContain("ConfineS3AndChain");
      expect(denied("cloudformation:DescribeStacks", stack("wardensec-gate", hub)), copy).toContain(
        "ConfineS3AndChain",
      );
      expect(denied("cloudformation:DescribeStacks", stack("wardensec-ecs-orders", hub)), copy).toContain(
        "ConfineS3AndChain",
      );
      // The guard's secret-value deny still names both reads.
      for (const a of ["secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue"])
        expect(denied(a, "*"), `${copy} ${a}`).toContain("ConfinePrincipals");
    }
  });

  it("gains no other stack read on Warden's own stacks", () => {
    for (const a of [
      "cloudformation:DescribeStackEvents",
      "cloudformation:DescribeStackResource",
      "cloudformation:DescribeStackResourceDrifts",
      "cloudformation:GetTemplate",
    ])
      expect(ask(a, stack("wardensec-hub")), a).not.toBe("allow");
  });
});

// AppRegistry is closed to accounts that never used it, so a hub that declares an application fails its first CREATE;
// and the installer must read authority position 0 once the hub exists, or every later stack act is refused. Both are
// asked of the templates themselves.
describe("no AWS application (AppRegistry is closed to new accounts)", () => {
  const dir = `${ROOT}/infra/cloudformation`;
  it("no template declares an AppRegistry resource, tags an awsApplication or outputs ApplicationTag", () => {
    const files = readdirSync(dir).filter((f) => f.endsWith(".yaml"));
    expect(files.length).toBeGreaterThan(10);
    for (const f of files) {
      const text = readFileSync(`${dir}/${f}`, "utf8");
      expect(/ServiceCatalogAppRegistry|awsApplication|servicecatalog:/.test(text), f).toBe(false);
    }
    expect(Object.keys(template.Outputs as CfnObject)).not.toContain("ApplicationTag");
  });

  it("the gate would not apply one, and no deploy grant is derived for one", () => {
    for (const t of [
      "AWS::ServiceCatalogAppRegistry::Application",
      "AWS::ServiceCatalogAppRegistry::ResourceAssociation",
    ]) {
      expect(GATE_RESOURCE_TYPES).not.toContain(t);
      expect(RESOURCE_ACTIONS[t]).toBeUndefined();
    }
  });
});

describe("the installer reads authority position 0 and the ledger by version, and nothing else there", () => {
  const BASE = TEMPLATES.find((t) => t.name === "base") as Template;
  const baseTemplate = loadTemplate(BASE);
  const baseResources = baseTemplate.Resources as Record<string, CfnObject>;
  const baseMap: Omit<NormaliseMap, "conditions"> = {
    pseudo: { "AWS::Partition": P, "AWS::AccountId": ACCOUNT, "AWS::Region": REGION },
    refs: {
      ...BASE.map.refs,
      DeployJournalVersion: "",
      Hosting: "eks",
      InstallId: INSTALL,
      InstallerTrust: "role",
      InstallerClusterName: "",
      InstallerPrincipals: [ADMIN],
      PermissionSetName: "",
      BootstrapPrincipalArn: "",
      GateZipSha256: "a".repeat(64),
      GateTemplateSha256: "c".repeat(64),
      WitnessAccountId: "",
      OrgId: "o-abcdefghij",
      NodeRoleArn: "",
      OperatorRoles: "existing",
      OperatorPermissionSets: "",
      PolicyCheckSubjects: [],
      GitHubOidcProviderArn: "",
      ReleaseBucket: `wardensec-release-${ACCOUNT}-${INSTALL}`,
      InstallerBoundary: `arn:${P}:iam::${ACCOUNT}:policy/X`,
      DeployBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Y`,
      WitnessReadBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Z`,
    },
    getAtts: BASE.map.getAtts,
  };
  const map = { ...baseMap, conditions: evaluateConditions(baseTemplate, baseMap) };
  const baseProps = (id: string) =>
    normalise((baseResources[id] as CfnObject).Properties as CfnValue, map) as CfnObject;
  const boundary = baseProps("InstallerBoundary").PolicyDocument as unknown as Policy;
  // The role's grant is its boundary's own document, attached; its inline policy only denies.
  const identity: Policy = {
    Version: "2012-10-17",
    Statement: [
      ...boundary.Statement,
      ...(
        (baseProps("InstallerRole").Policies as unknown as { PolicyDocument: Policy }[])[0] as {
          PolicyDocument: Policy;
        }
      ).PolicyDocument.Statement,
    ],
  };
  const NONE: Policy = { Version: "2012-10-17", Statement: [] };
  const AUTHORITY = `wardensec-authority-${ACCOUNT}-${INSTALL}-g01`;
  const bucketPolicy = () => renderHub("AuthorityBucketPolicy", {}).PolicyDocument as unknown as Policy;
  // The hub renders every resource as its logical id; the authority bucket's real name is what IAM compares.
  const authorityPolicy = (): Policy =>
    JSON.parse(JSON.stringify(bucketPolicy()).replaceAll(":::AuthorityBucket", `:::${AUTHORITY}`)) as Policy;
  const req = (action: string, key?: string): Request => ({
    principal: INSTALLER,
    action,
    resource: key === undefined ? `arn:${P}:s3:::${AUTHORITY}` : `arn:${P}:s3:::${AUTHORITY}/${key}`,
    context: { "aws:SecureTransport": "true" },
  });
  // AWS allows a call only if the bucket policy and the identity policy allow it and the boundary does too.
  const verdict = (r: Request) => {
    const both = evaluate(authorityPolicy(), identity, r, ACCOUNT).verdict;
    const capped = evaluate(NONE, boundary, r, ACCOUNT).verdict;
    return both === "allow" && capped === "allow" ? "allow" : both === "deny" ? "deny" : "implicit deny";
  };

  it("may GetObject r/000000000000.json and ListBucket, so an absent genesis reads 404 rather than 403", () => {
    expect(verdict(req("s3:GetObject", "r/000000000000.json"))).toBe("allow");
    expect(verdict(req("s3:ListBucket"))).toBe("allow");
    // A later generation's bucket is the same read.
    const g02 = `wardensec-authority-${ACCOUNT}-${INSTALL}-g02`;
    expect(
      evaluate(
        NONE,
        identity,
        { principal: INSTALLER, action: "s3:GetObject", resource: `arn:${P}:s3:::${g02}/r/000000000000.json` },
        ACCOUNT,
      ).verdict,
    ).toBe("allow");
  });

  it("folds the ledger by version, as A17 does before any Defend write path exists", () => {
    expect(verdict(req("s3:ListBucketVersions"))).toBe("allow");
    expect(verdict(req("s3:GetObjectVersion", "r/000000000000.json"))).toBe("allow");
    expect(verdict(req("s3:GetObjectVersion", "r/000000000007.json"))).toBe("allow");
  });

  it("reads no other record unversioned, writes nothing, and reconfigures nothing", () => {
    expect(verdict(req("s3:GetObject", "r/000000000001.json"))).not.toBe("allow");
    for (const a of ["s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectRetention"])
      expect(verdict(req(a, "r/000000000000.json")), a).toBe("deny");
    for (const a of ["s3:GetObjectAttributes", "s3:GetObjectRetention"])
      expect(verdict(req(a, "r/000000000000.json")), a).toBe("deny");
    for (const a of ["s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:PutBucketVersioning"])
      expect(verdict(req(a)), a).toBe("deny");
    // Another install's authority bucket is not this install's genesis.
    const other = `arn:${P}:s3:::wardensec-authority-${ACCOUNT}-stuvwxyz-g01/r/000000000000.json`;
    expect(
      evaluate(NONE, identity, { principal: INSTALLER, action: "s3:GetObject", resource: other }, ACCOUNT).verdict,
    ).not.toBe("allow");
  });

  it.each(["eks", "ecs"])(
    "admits the exact applier to retained ledger records on %s and refuses other actions",
    (Hosting) => {
      const ledger = renderHub("AuthorityBucketPolicy", { Hosting }).PolicyDocument as unknown as Policy;
      const bucket = JSON.parse(JSON.stringify(ledger).replaceAll(":::AuthorityBucket", `:::${AUTHORITY}`)) as Policy;
      const applier = sizedTemplateDocs({ ...INSTALL_VALUES, HUB_ACCT: ACCOUNT, INSTALL_ID: INSTALL }).find(
        ({ logicalId }) => logicalId === "ApplierBoundary",
      )?.doc as Policy;
      const broad: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
      const asks = (action: string, key?: string, who = role("Wardensec-Applier")) => ({
        ...req(action, key),
        principal: who,
      });
      for (const request of [
        asks("s3:ListBucketVersions"),
        asks("s3:GetObjectVersion", "r/000000000000.json"),
        asks("s3:GetObjectRetention", "r/000000000000.json"),
      ])
        expect(evaluate(bucket, applier, request, ACCOUNT).verdict).toBe("allow");
      for (const request of [
        asks("s3:GetObject", "r/000000000000.json"),
        asks("s3:GetObjectVersion", "uninstall/manifests/record"),
        asks("s3:GetObjectRetention", "uninstall/manifests/record"),
        asks("s3:PutObject", "r/000000000000.json"),
        asks("s3:DeleteObjectVersion", "r/000000000000.json"),
        asks("s3:PutBucketPolicy"),
        asks("s3:ListBucketVersions", undefined, role("Wardensec-Applier", "222222222222")),
      ])
        expect(evaluate(bucket, broad, request, ACCOUNT).verdict).toBe("deny");
    },
  );

  it("leaves everyone else outside the catch-all deny, as before", () => {
    const ANY: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
    const r = { ...req("s3:GetObject", "r/000000000000.json"), principal: ADMIN };
    expect(evaluate(authorityPolicy(), ANY, r, ACCOUNT).verdict).toBe("deny");
  });
});

// CloudTrail logs these as read-only (https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html),
// and a rule on a bus they were forwarded to matches them only in the state below, as the forwarding rule must
// (https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html). The offline matchers do
// not model rule state, so the templates are held to it here.
const READ_ONLY_EVENTS = ["AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"] as const;
const ALL_MANAGEMENT_EVENTS = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS";

describe("trail-bus rules that name a read-only event can match one", () => {
  const eventNames = (pattern: unknown, out = new Set<string>()): Set<string> => {
    if (Array.isArray(pattern)) for (const v of pattern) eventNames(v, out);
    else if (typeof pattern === "object" && pattern !== null) {
      for (const [k, v] of Object.entries(pattern)) {
        if (k !== "eventName") eventNames(v, out);
        else for (const n of v as unknown[]) if (typeof n === "string") out.add(n);
      }
    }
    return out;
  };
  const onTrailBus = (props: CfnObject): boolean => {
    const bus = props.EventBusName as CfnValue | undefined;
    return (
      bus === "wardensec-trail" || (typeof bus === "object" && bus !== null && (bus as CfnObject).Ref !== undefined)
    );
  };
  const trailRules = TEMPLATES.flatMap((t) =>
    Object.entries(loadTemplate(t).Resources as Record<string, CfnObject>)
      .filter(([, r]) => r.Type === "AWS::Events::Rule" && onTrailBus(r.Properties as CfnObject))
      .map(([id, r]) => ({ at: `${t.name} ${id}`, props: r.Properties as CfnObject })),
  );

  it("holds wardensec-watch-stackset-admin-role in that state", () => {
    const r = trailRules.find((x) => x.props.Name === "wardensec-watch-stackset-admin-role");
    expect(r?.props.State).toBe(ALL_MANAGEMENT_EVENTS);
  });

  it("holds every trail-bus rule whose pattern names one in that state", () => {
    const naming = trailRules.filter((r) => READ_ONLY_EVENTS.some((n) => eventNames(r.props.EventPattern).has(n)));
    expect(naming.length).toBeGreaterThan(1);
    for (const r of naming) expect(r.props.State, r.at).toBe(ALL_MANAGEMENT_EVENTS);
  });
});

it("leaves no model-invocation grant on the checks role or its boundary", () => {
  for (const id of ["ChecksRole", "ChecksBoundary"]) {
    const resource = id === "ChecksBoundary" ? ceilingResources[id] : resources[id];
    expect(resource).toBeDefined();
    expect(JSON.stringify(resource)).not.toContain("bedrock:InvokeModel");
  }
});

// The agents' invoke grant is two lists from one signed choice: AgentModelArns (the inference profiles and the
// on-demand models) allowed as they are, and AgentRoutedModelArns (the foundation models only a chosen profile
// reaches) allowed only through one of those profiles. The same two statements are in every document that grants the
// call, and the conditioned one is absent while the routed list is empty.
describe("the agents' invoke grant: routed models only through their profiles", () => {
  const PROFILE = `arn:${P}:bedrock:${REGION}:${ACCOUNT}:inference-profile/eu.anthropic.claude-sonnet-4-6`;
  const ON_DEMAND = `arn:${P}:bedrock:${REGION}::foundation-model/openai.gpt-oss-120b-1:0`;
  const ROUTED = ["eu-central-1", "eu-west-1", "eu-west-3"].map(
    (r) => `arn:${P}:bedrock:${r}::foundation-model/anthropic.claude-sonnet-4-6`,
  );
  // The model endpoint's network, which only the endpoint's own properties read.
  const NETWORK: Params = { VpcId: "vpc-0", EndpointSubnetIds: ["subnet-0"] };
  const GRANTS: readonly [string, string][] = [
    ["AgentInvokeBoundary", "PolicyDocument"],
    ["AgentInvokeRole", "Policies"],
    ["BedrockRuntimeEndpoint", "PolicyDocument"],
  ];
  const statementsOf = (id: string, path: string, over: Params): CfnObject[] => {
    const props =
      id === "AgentInvokeBoundary"
        ? (normalise(ceilingResources.AgentInvokeBoundary?.Properties as CfnValue, hubMap(over)) as CfnObject)
        : renderHub(id, over);
    const doc = (path === "Policies" ? (props.Policies as CfnObject[])[0]?.PolicyDocument : props[path]) as CfnObject;
    return doc.Statement as CfnObject[];
  };

  // Empty by default, as AgentModelArns is: the hub's launch page leaves no box blank, and an empty routed list grants
  // nothing (AgentsRouted is false). The install service clears both lists.
  it("takes the routed list as a list that is empty by default, so an underived list grants nothing", () => {
    const p = parameters.AgentRoutedModelArns as CfnObject;
    expect(p.Type).toBe("CommaDelimitedList");
    expect(p.Default).toBe("");
    expect(
      hubMap({ AgentModelArns: [`arn:${P}:bedrock:${REGION}:${ACCOUNT}:inference-profile/x`] }).conditions.AgentsRouted,
    ).toBe(false);
    expect(String(p.Description)).toContain(
      "The legacy shared list of profile destinations, kept empty together with AgentModelArns.",
    );
  });

  it("allows the routed models only with bedrock:InferenceProfileArn naming a chosen profile, in all three grants", () => {
    const over = { ...NETWORK, AgentModelArns: [PROFILE, ON_DEMAND], AgentRoutedModelArns: ROUTED };
    expect(hubMap(over).conditions.AgentsRouted).toBe(true);
    for (const [id, path] of GRANTS) {
      const [pinned, routed, ...rest] = statementsOf(id, path, over);
      expect(rest, id).toEqual([]);
      expect(pinned, id).toMatchObject({
        Sid: "PinnedModelsOnly",
        Effect: "Allow",
        Action: "bedrock:InvokeModel",
        Resource: [PROFILE, ON_DEMAND],
      });
      expect(pinned?.Condition, id).toBeUndefined();
      expect(routed, id).toMatchObject({
        Sid: "RoutedModelsThroughProfiles",
        Effect: "Allow",
        Action: "bedrock:InvokeModel",
        Resource: ROUTED,
        Condition: { ArnEquals: { "bedrock:InferenceProfileArn": [PROFILE, ON_DEMAND] } },
      });
      // The endpoint's statements admit the invoke role alone; the identity documents name no principal.
      if (id === "BedrockRuntimeEndpoint") {
        for (const s of [pinned, routed]) expect(s?.Principal, id).toEqual({ AWS: "arn:aws:x:AgentInvokeRole" });
      } else for (const s of [pinned, routed]) expect(s?.Principal, id).toBeUndefined();
    }
  });

  it("writes no conditioned statement while the routed list is empty, and no resource that could be empty", () => {
    const over = { ...NETWORK, AgentModelArns: [ON_DEMAND], AgentRoutedModelArns: [] };
    const map = hubMap(over);
    expect(map.conditions.AgentsOn).toBe(true);
    expect(map.conditions.AgentsRouted).toBe(false);
    for (const [id, path] of GRANTS) {
      const statements = statementsOf(id, path, over);
      expect(
        statements.map((s) => s.Sid),
        id,
      ).toEqual(["PinnedModelsOnly"]);
      expect(JSON.stringify(statements), id).not.toContain('""');
    }
    // With no models chosen there is no grant at all.
    expect(hubMap({ AgentModelArns: [], AgentRoutedModelArns: [] }).conditions.AgentsRouted).toBe(false);
  });
});

// A stack in a partition the product does not install into would hold policies the size gate never measured there:
// every template that creates a managed policy refuses, before any resource, a partition outside config.yaml's set.
describe("the partitions a stack may be created in", () => {
  const RULE = "PartitionSupported";
  const KNOWN_PARTITIONS = [
    "aws",
    "aws-cn",
    "aws-us-gov",
    "aws-iso",
    "aws-iso-b",
    "aws-iso-e",
    "aws-iso-f",
    "aws-eusc",
  ];
  const createsManagedPolicy = (t: CfnObject) =>
    Object.values(t.Resources as Record<string, CfnObject>).some((r) => r.Type === "AWS::IAM::ManagedPolicy");
  const ruleOf = (t: CfnObject) => (t.Rules as Record<string, CfnObject> | undefined)?.[RULE];
  // The assertion as CloudFormation evaluates it for a stack in `partition`.
  const admits = (rule: CfnObject, partition: string): boolean => {
    const [assertion] = rule.Assertions as [CfnObject];
    const [list, value] = (assertion.Assert as CfnObject)["Fn::Contains"] as [string[], CfnObject];
    expect(value).toEqual({ Ref: "AWS::Partition" });
    return list.includes(partition);
  };

  it("lists exactly the config schema's partitions, in every template that creates a managed policy", () => {
    const carrying = TEMPLATES.filter((t) => createsManagedPolicy(loadTemplate(t))).map((t) => t.name);
    expect(carrying).toEqual(
      expect.arrayContaining(["hub", "member", "base", "gate", "base-sign-in", "boundaries", "member-defend"]),
    );
    for (const t of TEMPLATES) {
      const template = loadTemplate(t);
      const rule = ruleOf(template);
      if (!createsManagedPolicy(template)) continue;
      expect(rule, `${t.name}: Rules.${RULE}`).toEqual({
        Assertions: [
          {
            Assert: { "Fn::Contains": [[...ACCEPTED_PARTITIONS].sort(), { Ref: "AWS::Partition" }] },
            AssertDescription: expect.stringMatching(/partition/),
          },
        ],
      });
      for (const p of KNOWN_PARTITIONS)
        expect(admits(rule as CfnObject, p), `${t.name} ${p}`).toBe(GATE_PARTITIONS.includes(p));
    }
  });

  it("carries the rule into the member StackSet the organization template deploys", () => {
    const org = parseTemplate(readFileSync(`${ROOT}/infra/cloudformation/wardensec-org.yaml`, "utf8"));
    const stackSet = (org.Resources as Record<string, CfnObject>).MemberStackSet as CfnObject;
    const body = parseTemplate((stackSet.Properties as CfnObject).TemplateBody as string);
    expect(ruleOf(body)).toEqual(ruleOf(spokeTemplate));
    expect(ruleOf(body)).toBeDefined();
  });
});

// The uninstall empties the four buckets whose policies deny every delete only after the stack that holds the policy is
// gone, so the bucket policy must go with the stack. A policy retained on delete would keep the deny in place for a
// bucket nobody could then empty (src/setup/uninstall/stopped.ts, src/install/retained.ts).
describe("no bucket policy is retained on delete", () => {
  const edgeResources = loadTemplate(TEMPLATES.find((t) => t.name === "edge") as Template).Resources as Record<
    string,
    CfnObject
  >;
  const cases: [string, Record<string, CfnObject>, string][] = [
    ["hub", resources, "SpoolBucketPolicy"],
    ["hub", resources, "AdvisoriesBucketPolicy"],
    ["hub", resources, "SignedCodeBucketPolicy"],
    ["edge", edgeResources, "EdgeLogBucketPolicy"],
  ];
  it.each(cases)("%s %s has no DeletionPolicy", (_template, rs, id) => {
    const policy = rs[id];
    expect(policy?.Type).toBe("AWS::S3::BucketPolicy");
    expect(policy).not.toHaveProperty("DeletionPolicy");
    expect(policy).not.toHaveProperty("UpdateReplacePolicy");
  });
});

describe("Lambda invokes under Wardensec-Boundary", () => {
  const res = template.Resources as Record<string, CfnObject>;
  const props = (id: string) => (res[id] as CfnObject).Properties as CfnObject;
  const doc = (id: string) => props(id).PolicyDocument as { Statement: CfnObject[] };
  const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : [v]);
  const glob = (p: string, s: string) =>
    new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`, "i").test(s);
  const invokes = (s: CfnObject) =>
    list(s.Action).some((a) => typeof a === "string" && glob(a, "lambda:InvokeFunction"));

  it("the console Allow names each live alias and, behind its condition, this stack's version by Ref", () => {
    const statements = (props("ConsoleRole").Policies as CfnObject[])[0]?.PolicyDocument as { Statement: CfnObject[] };
    for (const [sid, fn, cond] of [
      ["NotaryInvoke", "Notary", "HasNotary"],
      ["ChecksInvoke", "Checks", "HasChecks"],
      ["AdvisoriesInvoke", "Advisories", "HasAdvisories"],
    ] as const) {
      const s = statements.Statement.find((x) => x.Sid === sid);
      expect(s?.Resource, sid).toContainEqual({ "Fn::If": [cond, { Ref: `${fn}Version` }, { Ref: "AWS::NoValue" }] });
      expect(res[`${fn}Version`]?.Type, sid).toBe("AWS::Lambda::Version");
    }
  });

  it("the console reads only the named settings and local Defend stacks", () => {
    const statements = (props("ConsoleRole").Policies as CfnObject[])[0]?.PolicyDocument as { Statement: CfnObject[] };
    const grant = statements.Statement.find((entry) => entry.Sid === "ParameterStackRead");
    expect(grant?.Action).toBe("cloudformation:DescribeStacks");
    expect(grant?.Resource).toEqual(
      ["hub", "edge", "gate", "member-defend", "cluster"].map((name) => ({
        "Fn::Sub": `arn:\${AWS::Partition}:cloudformation:\${AWS::Region}:\${AWS::AccountId}:stack/wardensec-${name}/*`,
      })),
    );
  });

  // The boundary admits function:<name>:*, which matches $LATEST, so each role under it must deny $LATEST itself.
  it("every role under it that may invoke a function also denies $LATEST explicitly", () => {
    const byName = new Map(
      Object.entries(res)
        .filter(([, r]) => r.Type === "AWS::IAM::ManagedPolicy")
        .map(([id, r]) => [(r.Properties as CfnObject).ManagedPolicyName as string, id]),
    );
    const managed = (v: unknown): string[] =>
      list(v).flatMap((a) => {
        const o = a as CfnObject;
        if (typeof o?.Ref === "string") return res[o.Ref] ? [o.Ref] : [];
        if (Array.isArray(o?.["Fn::If"])) return managed((o["Fn::If"] as unknown[]).slice(1));
        const name =
          typeof o?.["Fn::Sub"] === "string" ? /policy\/(Wardensec-[\w-]+)$/.exec(o["Fn::Sub"])?.[1] : undefined;
        return name && byName.has(name) ? [byName.get(name) as string] : [];
      });
    const under = Object.entries(res).filter(([, r]) => {
      const b = JSON.stringify((r.Properties as CfnObject | undefined)?.PermissionsBoundary ?? null);
      return (
        r.Type === "AWS::IAM::Role" &&
        (b === '{"Ref":"Boundary"}' ||
          b.endsWith('policy/Wardensec-Boundary"}') ||
          b.endsWith('policy/Wardensec-Boundary-Console"}'))
      );
    });
    expect(under.map(([id]) => id).sort()).toEqual(["ConsoleRole", "HubRole", "HubSpoke", "ValidateRole"]);
    for (const [id, r] of under) {
      const p = r.Properties as CfnObject;
      const statements = [
        ...list(p.Policies ?? [])
          .flatMap((x) => {
            const branch = (x as CfnObject)["Fn::If"];
            return Array.isArray(branch) ? branch.slice(1) : [x];
          })
          .flatMap(
            (x) => ((x as CfnObject).PolicyDocument as { Statement?: CfnObject[] } | undefined)?.Statement ?? [],
          ),
        ...managed(p.ManagedPolicyArns ?? []).flatMap((m) => doc(m).Statement),
      ];
      if (!statements.some((s) => s.Effect === "Allow" && invokes(s))) continue;
      const denied = statements.some(
        (s) =>
          s.Effect === "Deny" &&
          !s.Condition &&
          invokes(s) &&
          list(s.Resource).some((x) => x === "*" || JSON.stringify(x).includes(":$LATEST")),
      );
      expect(denied, id).toBe(true);
    }
  });
});

describe("trail reads on the hub", () => {
  for (const Hosting of ["eks", "ecs"]) {
    it.each([false, true])(
      `renders all three trail statements and all four resources on ${Hosting}, local delivery %s`,
      async (local) => {
        const group = "/aws/cloudtrail/org";
        const answers = Answers.parse({
          v: 2,
          region: REGION,
          zone: "example.test",
          cluster: CLUSTER,
          whereDnsLives: "elsewhere",
          firstOperatorEmail: "ops@example.test",
          stateRetentionDays: "30",
          watchScope: "this-account",
        });
        const aws = {
          call: async () => ({
            trailList: local
              ? [{ Name: "org", CloudWatchLogsLogGroupArn: `arn:aws:logs:${REGION}:${ACCOUNT}:log-group:${group}:*` }]
              : [],
          }),
        } as unknown as ReadOnlyAws;
        const resolution = await resolveSources(
          { aws, answers, region: REGION, account: ACCOUNT, partition: P, hosting: Hosting as "ecs" | "eks" },
          new Set(["trailLogGroupName", "trailLogGroupInAccount"]),
        );
        const values = Object.fromEntries(
          [...resolution.values].map(([k, v]) => [k.charAt(0).toUpperCase() + k.slice(1), v]),
        );
        expect(values).toEqual({
          TrailLogGroupName: local ? group : "aws/wardensec-no-trail",
          TrailLogGroupInAccount: String(local),
        });
        const over = {
          Hosting,
          NatEgressCidrs: ["198.51.100.1/32"],
          WardensecSourceAddressPrefix: "10.42.",
          ...values,
        };
        for (const [id, sid, field] of [
          ["ReadExtras", "AuditLogReads", "Resource"],
          ["Boundary", "DenyLogReads", "NotResource"],
          ["DenySecrets", "CDenyLogReadsOutsideAuditGroups", "NotResource"],
        ] as const) {
          const policy =
            id === "Boundary" ? readerBoundary(over) : (renderHub(id, over).PolicyDocument as unknown as Policy);
          const base = "arn:aws:logs:";
          const scope = id === "Boundary" ? "*:*" : `${REGION}:${ACCOUNT}`;
          expect(
            policy.Statement.find((s) =>
              id === "Boundary"
                ? s.Sid === undefined && Array.isArray(s.Action) && s.Action.includes("logs:FilterLogEvents")
                : s.Sid === sid,
            )?.[field],
          ).toEqual([
            `${base}*:*:log-group:/aws/eks/*/cluster:*`,
            `${base}*:*:log-group:${local ? group : "aws/wardensec-no-trail"}:*`,
            `${base}${scope}:log-group:LedgerLogGroup:*`,
            `${base}${scope}:log-group:/wardensec/ledger-defend:*`,
          ]);
        }
        for (const id of [
          "TrailUnexpectedWriteFilter",
          "TrailUnexpectedWriteAlarm",
          "TrailErrorBurstFilter",
          "TrailErrorBurstAlarm",
        ])
          expect(Object.keys(renderHub(id, over)).length > 0).toBe(local);
      },
    );
  }
});

describe("the runtime roles and the administrator's Pod Identity associations", () => {
  it("gives no hub role, console on, a write to an association or a pass of a role to one", () => {
    const association = `arn:${P}:eks:${REGION}:${ACCOUNT}:podidentityassociation/${CLUSTER}/a-0123456789abcdef0`;
    const cluster = `arn:${P}:eks:${REGION}:${ACCOUNT}:cluster/${CLUSTER}`;
    const over = {
      ConsoleEnabled: "true",
      OidcIssuerHost: "x",
      NatEgressCidrs: "x",
      OidcProviderArn: `arn:${P}:iam::${ACCOUNT}:oidc-provider/oidc.eks.${REGION}.amazonaws.com/id/X`,
    };
    const docs = (id: string): Policy[] => {
      const p = renderHub(id, over);
      const inline = ((p.Policies as CfnObject[] | undefined) ?? []).map((x) => x.PolicyDocument as unknown as Policy);
      const managed = ((p.ManagedPolicyArns as string[] | undefined) ?? [])
        .filter((ref) => resources[ref]?.Type === "AWS::IAM::ManagedPolicy")
        .map((ref) => renderHub(ref, over).PolicyDocument as unknown as Policy);
      return [...inline, ...managed];
    };
    const roles = Object.keys(resources).filter((id) => resources[id]?.Type === "AWS::IAM::Role");
    expect(roles).toContain("HubRole");
    expect(roles).toContain("ConsoleRole");
    const asked: string[] = [];
    for (const id of roles) {
      const policy: Policy = { Version: "2012-10-17", Statement: docs(id).flatMap((d) => d.Statement ?? []) };
      // Conditions left out: an Allow that names neither the action nor the resource cannot grant it in any context.
      const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : v === undefined ? [] : [String(v)]);
      const allows = (action: string, resource: string, _context: Record<string, unknown> = {}) =>
        policy.Statement.some(
          (x) =>
            x.Effect === "Allow" &&
            list(x.Action).some((a) => glob(a, action, true)) &&
            list(x.Resource).some((r) => glob(r, resource, false)),
        );
      for (const action of [
        "eks:TagResource",
        "eks:UntagResource",
        "eks:UpdatePodIdentityAssociation",
        "eks:DeletePodIdentityAssociation",
      ])
        if (
          allows(action, association, {
            "aws:RequestTag/wardensec:install": INSTALL,
            "aws:TagKeys": ["wardensec:install"],
          })
        )
          asked.push(`${id} ${action}`);
      if (allows("eks:CreatePodIdentityAssociation", cluster)) asked.push(`${id} create`);
      for (const name of [
        "Wardensec-Hub-ReadOnly",
        "Wardensec-Console",
        "wardensec-pod-scanner",
        "wardensec-pod-console",
      ])
        if (allows("iam:PassRole", role(name), { "iam:PassedToService": "pods.eks.amazonaws.com" }))
          asked.push(`${id} pass ${name}`);
      for (const pod of ["wardensec-pod-scanner", "wardensec-pod-console"])
        for (const action of [
          "iam:UpdateAssumeRolePolicy",
          "iam:PutRolePolicy",
          "iam:DeleteRolePolicy",
          "iam:AttachRolePolicy",
          "iam:DetachRolePolicy",
          "iam:PutRolePermissionsBoundary",
          "iam:DeleteRolePermissionsBoundary",
          "iam:TagRole",
          "iam:UntagRole",
          "iam:UpdateRole",
          "iam:DeleteRole",
          "iam:CreateRole",
        ])
          if (allows(action, role(pod))) asked.push(`${id} ${action} ${pod}`);
      for (const boundary of ["wardensec-pod-boundary-scanner", "wardensec-pod-boundary-console"])
        for (const action of [
          "iam:CreatePolicyVersion",
          "iam:SetDefaultPolicyVersion",
          "iam:DeletePolicyVersion",
          "iam:DeletePolicy",
          "iam:TagPolicy",
          "iam:UntagPolicy",
        ])
          if (allows(action, `arn:${P}:iam::${ACCOUNT}:policy/${boundary}`)) asked.push(`${id} ${action} ${boundary}`);
    }
    expect(asked).toEqual([]);
  });
});
