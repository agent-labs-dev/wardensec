import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { WindowWorld } from "../src/install/__fixtures__/deploy-window.js";
import { journalSdk } from "../src/install/__fixtures__/window-journal-sdk.js";
import { parsePolicyDocument } from "../src/install/aws.js";
import { humanTrustGuard } from "../src/install/checks/r04-roles.js";
import { OPERATOR_ROLE_DEFAULTS } from "../src/install/context.js";
import { callerWindowJournal } from "../src/install/window-journal-caller.js";
import { deliveryOf, RELEASE_FILES_V2 } from "../src/release/files.js";
import { INLINE_TEMPLATE_MAX } from "../src/release/manifest.js";
import { recordingAws } from "../src/setup/__fixtures__/verified.js";
import { A03 } from "./acts/a03.js";
import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  iamSize,
  type NormaliseMap,
  normalise,
  parseTemplate,
} from "./cfn.js";
import { evaluate as evaluateIam, type Policy as IamPolicy } from "./defend-iam.js";
import { DEFAULT_STACK_ID, templateNames } from "./estate-names.js";
import { classify, paramsJson } from "./param-class.js";
import { loadTemplate, ROOT, TEMPLATES, type Template } from "./policy-docs.js";
import { evaluate, glob, type Policy, type Request, type Statement } from "./policy-eval.js";
import { templateShape } from "./release/assemble.js";
import { shippedTemplate } from "./release/shipped.js";

// The base template, the first stack of an install. It holds the release store and the two roles every later
// step stands on, and it is where InstallId lives: drawn once by the bootstrap tree, passed in as a parameter, and read
// back by the gate from this stack's outputs. Every case reads the template itself, rendered the way a stack would
// render it, and asks tools/policy-eval.ts what AWS would answer.

const FILE = "infra/cloudformation/wardensec-base.yaml";
const DEPLOY_FILE = "infra/cloudformation/wardensec-base-deploy.yaml";
// What each inline template keeps free under CloudFormation's TemplateBody limit, so a release that grows one is
// refused here rather than at an install's first create.
const INLINE_HEADROOM = 8_192;
const OPERATOR_ROLES = new Set(["IacDeployRole", "AnalystRole", "OperatorRole", "PolicyCheckRole"]);
const BASE = TEMPLATES.find((t) => t.name === "base") as Template;
const baseTemplate = loadTemplate(BASE);
// The release store is its own stack, created right after the base with the base's values: the cases below
// that read the store read it there, rendered with the same values, as one estate.
const STORE = TEMPLATES.find((t) => t.name === "release") as Template;
const storeTemplate = loadTemplate(STORE);
const applierTemplate = loadTemplate(TEMPLATES.find((t) => t.name === "applier") as Template);
const section = (t: CfnObject, k: string) => (t[k] ?? {}) as CfnObject;
const template: CfnObject = {
  ...baseTemplate,
  Conditions: {
    ...section(baseTemplate, "Conditions"),
    ...section(storeTemplate, "Conditions"),
    ...section(applierTemplate, "Conditions"),
  },
  Resources: {
    ...section(baseTemplate, "Resources"),
    ...section(storeTemplate, "Resources"),
    ...section(applierTemplate, "Resources"),
  },
};
const resources = template.Resources as Record<string, CfnObject>;

const P = "aws";
const ACCOUNT = "111111111111";
const STRANGER = "333333333333";
const REGION = "eu-central-1";
const INSTALL = "abcdefgh";
const GATE_ZIP = "a".repeat(64);
const GATE_TEMPLATE = "c".repeat(64);
const BUCKET = `wardensec-release-${ACCOUNT}-${INSTALL}`;
const DEPLOYMENT_BUCKET = `wardensec-templates-${ACCOUNT}-${REGION}-${INSTALL}`;
const role = (name: string, account = ACCOUNT) => `arn:${P}:iam::${account}:role/${name}`;
const INSTALLER = role("Wardensec-Installer");
const DEPLOY = role("Wardensec-Deploy");
const GATE = role("Wardensec-Gate");
const RETIRE = role("Wardensec-Gate-Retire");
const ADMIN = role("Admin");
const BOOTSTRAP = role("BootstrapAdmin");
const NODE = role("Wardensec-Node");
const HEX = "b".repeat(64);
// IAM's policy variable for the caller's user name, written apart so it reads as IAM's and not a template literal's.
const USERNAME_VARIABLE = ["$", "{aws:username}"].join("");

type Params = Record<string, string | string[]>;
const PARAMS: Params = {
  Hosting: "eks",
  InstallId: INSTALL,
  DeployJournalVersion: "",
  DeployRoleSuffix: "",
  DeploymentCustodianArn: ADMIN,
  ApplierZipSha256: HEX,
  ApplierZipVersion: "applier-version",
  ApplierReserveConcurrency: "no",
  ConsoleHostname: "console.wardensec.example.com",
  SigningHostname: "sign.wardensec.example.com",
  DefendProduct: "watch",
  SbomSourceAccount: ACCOUNT,
  PublicZoneName: "",
  ExistingPublicZoneId: "",
  InstallerTrust: "role",
  InstallerClusterName: "prod-1",
  InstallerMfaWindow: "900",
  InstallerPrincipals: [role("PersonA")],
  PermissionSetName: "",
  BootstrapPrincipalArn: "",
  GateZipSha256: GATE_ZIP,
  GateTemplateSha256: GATE_TEMPLATE,
  OrgId: "o-abcdefghij",
  NodeRoleArn: NODE,
  Retiring: "no",
  OperatorRoles: "existing",
  OperatorPermissionSets: "",
  PolicyCheckSubjects: [],
  GitHubOidcProviderArn: "",
};

// The template as a stack would render it for these parameter values.
function mapFor(over: Params): NormaliseMap {
  const refs = {
    ...PARAMS,
    ...over,
    UserPool: `${REGION}_Example123`,
    UserPoolClient: "clientabcdefgh",
    UserPoolDomain: `wardensec-edge-${INSTALL}`,
    SecretsKey: "00000000-0000-4000-8000-000000000002",
    LedgerKey: "00000000-0000-4000-8000-000000000001",
    OwnVpc: "vpc-0123456789abcdef0",
    ReleaseBucket: BUCKET,
    DeploymentArtifacts: DEPLOYMENT_BUCKET,
    ApplierJournal: `wardensec-apply-${ACCOUNT}-${REGION}-${INSTALL}`,
    ApplierReadBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-Applier-Read`,
    ApplierBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-Applier`,
    FuseClockBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-Applier-Fuse`,
    ApplierGrants: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Applier-Grants`,
    ApplierReadGrants: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Applier-ReadGrants`,
    ApplierArtifactPins: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Applier-ArtifactPins`,
    BootstrapDeploymentBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-BootstrapDeployment`,
    GateMeasurementBoundary: `arn:${P}:iam::${ACCOUNT}:policy/wardensec/InventoryBoundary`,
    MemberAdminBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-MemberAdmin`,
    GateMeasurementPolicy: `arn:${P}:iam::${ACCOUNT}:policy/wardensec/InventoryRead`,
    InstallerBoundary: `arn:${P}:iam::${ACCOUNT}:policy/X`,
    DeployBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Y`,
    GitHubOidcProvider: `arn:${P}:iam::${ACCOUNT}:oidc-provider/token.actions.githubusercontent.com`,
  };
  const base: Omit<NormaliseMap, "conditions"> = {
    pseudo: {
      "AWS::Partition": P,
      "AWS::AccountId": ACCOUNT,
      "AWS::Region": REGION,
      "AWS::URLSuffix": "amazonaws.com",
    },
    refs,
    getAtts: {
      "DeploymentArtifacts.Arn": `arn:${P}:s3:::${DEPLOYMENT_BUCKET}`,
      "ApplierJournal.Arn": `arn:${P}:s3:::wardensec-apply-${ACCOUNT}-${REGION}-${INSTALL}`,
      "ApplierRole.Arn": role("Wardensec-Applier"),
      "FuseClockRole.Arn": role("Wardensec-Applier-Fuse"),
      "UserPool.Arn": `arn:${P}:cognito-idp:${REGION}:${ACCOUNT}:userpool/${refs.UserPool}`,
      "SecretsKey.Arn": `arn:${P}:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000002`,
      "SbomKey.Arn": `arn:${P}:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000003`,
      "LedgerKey.Arn": `arn:${P}:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000001`,
      "InstallerRole.Arn": INSTALLER,
      "DeployRole.Arn": DEPLOY,
      "IacDeployRole.Arn": role("wardensec-iac-deploy"),
      "AnalystRole.Arn": role("wardensec-analyst"),
      "OperatorRole.Arn": role("wardensec-operator"),
      "PolicyCheckRole.Arn": role("wardensec-policy-check"),
      "ImageRepository.RepositoryUri": "uri",
      "ChartRepository.RepositoryUri": "uri",
    },
  };
  return { ...base, conditions: evaluateConditions(template, base) };
}

function render(over: Params = {}): CfnObject {
  return normalise(resources as unknown as CfnValue, mapFor(over)) as CfnObject;
}

// What the stack makes: the resources whose Condition holds for these parameter values.
function made(over: Params = {}): CfnObject {
  const { conditions } = mapFor(over);
  const all = render(over);
  return Object.fromEntries(
    Object.entries(all).filter(([id]) => {
      const c = (resources[id] as CfnObject).Condition;
      return typeof c !== "string" || conditions[c] === true;
    }),
  );
}

const props = (r: CfnObject, id: string) => (r[id] as CfnObject).Properties as CfnObject;
const bucketPolicy = (over: Params = {}) =>
  props(render(over), "ReleaseBucketPolicy").PolicyDocument as unknown as Policy;
const repoPolicy = (id: string, over: Params = {}) => props(render(over), id).RepositoryPolicyText as unknown as Policy;
const sids = (p: Policy) => p.Statement.map((s) => s.Sid);
const NONE: Policy = { Version: "2012-10-17", Statement: [] };
const ANY: Policy = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
};

const obj = (key: string) => `arn:${P}:s3:::${BUCKET}/${key}`;
const put = (principal: string, key: string, context: Record<string, string> = {}): Request => ({
  principal,
  action: "s3:PutObject",
  resource: obj(key),
  context: { "aws:SecureTransport": "true", "s3:if-none-match": "*", ...context },
});
const ask = (req: Request, over: Params = {}, identity: Policy = ANY) =>
  evaluate(bucketPolicy(over), identity, req, ACCOUNT);

describe("deployment artifact custody", () => {
  const bucket = `arn:${P}:s3:::${DEPLOYMENT_BUCKET}`;
  const artifact = `${bucket}/templates/wardensec-gate/${HEX}`;
  const readOnly = [
    GATE,
    RETIRE,
    DEPLOY,
    INSTALLER,
    role("Wardensec-Applier"),
    role("Wardensec-Gate-Kube"),
    role("Wardensec-Defend-Verifier"),
    role("Wardensec-Defend-FenceWriter"),
    role("wardensec-iac-deploy"),
    role("SomeOtherRole"),
  ];
  const check = (principal: string, action: string, resource: string, conditional = false, custodian = ADMIN) =>
    evaluate(
      props(render({ DeploymentCustodianArn: custodian }), "DeploymentArtifactCustody")
        .PolicyDocument as unknown as Policy,
      ANY,
      { principal, action, resource, ...(conditional ? { context: { "s3:if-none-match": "*" } } : {}) },
      ACCOUNT,
    ).verdict;

  it("creates a versioned bucket and retains both the bucket and its custody policy", () => {
    const all = render();
    expect(props(all, "DeploymentArtifacts")).toMatchObject({
      BucketName: DEPLOYMENT_BUCKET,
      VersioningConfiguration: { Status: "Enabled" },
      OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] },
    });
    for (const id of ["DeploymentArtifacts", "DeploymentArtifactCustody"]) {
      expect(all[id]).toMatchObject({ DeletionPolicy: "Retain", UpdateReplacePolicy: "Retain" });
    }
  });

  it.each(readOnly)("denies artifact and bucket mutations to %s even with a broad identity allow", (principal) => {
    for (const action of ["PutObject", "DeleteObject", "DeleteObjectVersion", "PutObjectAcl", "PutObjectTagging"]) {
      expect(check(principal, `s3:${action}`, artifact, true)).toBe("deny");
    }
    for (const action of [
      "PutBucketPolicy",
      "DeleteBucketPolicy",
      "PutBucketVersioning",
      "PutBucketOwnershipControls",
      "PutLifecycleConfiguration",
      "PutReplicationConfiguration",
    ]) {
      expect(check(principal, `s3:${action}`, bucket)).toBe("deny");
    }
    expect(check(principal, "s3:GetObjectVersion", artifact)).toBe("allow");
  });

  it("requires a conditional create by the administrator and refuses a standing role as custodian", () => {
    expect(check(ADMIN, "s3:PutObject", artifact)).toBe("deny");
    expect(check(ADMIN, "s3:PutObject", artifact, true)).toBe("allow");
    expect(check(GATE, "s3:PutObject", artifact, true, GATE)).toBe("deny");
  });

  it("provides only versioned fence archive reads to the install's member executor", () => {
    const policy = props(render(), "DeploymentArtifactCustody").PolicyDocument as unknown as Policy;
    const principal = `arn:aws:iam::999988887777:role/Wardensec-MemberExec`;
    const input = {
      principal,
      action: "s3:GetObjectVersion",
      resource: `${bucket}/member-code/${HEX}`,
      context: {
        "aws:PrincipalArn": principal,
        "aws:PrincipalOrgID": "o-abcdefghij",
        "aws:PrincipalTag/wardensec:install": INSTALL,
      },
    };
    expect(evaluate(policy, ANY, input, ACCOUNT).verdict).toBe("allow");
    expect(evaluate(policy, ANY, { ...input, resource: artifact }, ACCOUNT).verdict).toBe("implicit deny");
    expect(evaluate(policy, ANY, { ...input, action: "s3:GetObject" }, ACCOUNT).verdict).toBe("implicit deny");
    expect(evaluate(policy, ANY, { ...input, action: "s3:PutObject" }, ACCOUNT).verdict).toBe("deny");
  });

  it("R2-H1: confines FuseClockRole and custodian to conditional S3 CAS writes on the hosting's exact fuse-lock object", () => {
    for (const Hosting of ["eks", "ecs"] as const) {
      const policy = props(render({ DeploymentCustodianArn: ADMIN, Hosting }), "DeploymentArtifactCustody")
        .PolicyDocument as unknown as Policy;
      const fuseClock = role("Wardensec-Applier-Fuse");
      const ownLock = `${bucket}/fuse-lock/${Hosting}.json`;
      const otherLock = `${bucket}/fuse-lock/${Hosting === "ecs" ? "eks" : "ecs"}.json`;
      const askCustody = (principal: string, action: string, resource: string, ctx: Record<string, string> = {}) =>
        evaluate(policy, ANY, { principal, action, resource, context: ctx }, ACCOUNT).verdict;

      // FuseClockRole: conditional PutObject (if-none-match or if-match) and GetObject allowed ONLY on ownLock.
      expect(askCustody(fuseClock, "s3:GetObject", ownLock)).toBe("allow");
      expect(askCustody(fuseClock, "s3:PutObject", ownLock, { "s3:if-none-match": "*" })).toBe("allow");
      expect(askCustody(fuseClock, "s3:PutObject", ownLock, { "s3:if-match": '"etag-1"' })).toBe("allow");
      // Unconditional PutObject, DeleteObject, wrong hosting lock, and artifact writes are explicitly denied.
      expect(askCustody(fuseClock, "s3:PutObject", ownLock)).toBe("deny");
      expect(askCustody(fuseClock, "s3:DeleteObject", ownLock)).toBe("deny");
      expect(askCustody(fuseClock, "s3:PutObject", otherLock, { "s3:if-none-match": "*" })).toBe("deny");
      expect(askCustody(fuseClock, "s3:PutObject", artifact, { "s3:if-none-match": "*" })).toBe("deny");
      expect(askCustody(fuseClock, "s3:PutBucketPolicy", bucket)).toBe("deny");

      // Standing roles (Gate, Applier, Deploy) are denied PutObject on the lock object even conditionally.
      for (const standing of [GATE, role("Wardensec-Applier"), DEPLOY]) {
        expect(askCustody(standing, "s3:PutObject", ownLock, { "s3:if-none-match": "*" }), standing).toBe("deny");
        expect(askCustody(standing, "s3:PutObject", ownLock, { "s3:if-match": '"etag-1"' }), standing).toBe("deny");
      }

      // Custodian: conditional PutObject allowed on lock object; unconditional PutObject denied.
      expect(askCustody(ADMIN, "s3:PutObject", ownLock, { "s3:if-none-match": "*" })).toBe("allow");
      expect(askCustody(ADMIN, "s3:PutObject", ownLock, { "s3:if-match": '"etag-1"' })).toBe("allow");
      expect(askCustody(ADMIN, "s3:PutObject", ownLock)).toBe("deny");
    }
  });
});

describe("the administrator applier", () => {
  const principal = role("Wardensec-Applier");
  const changeSet = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-gate/id`;
  const location = `https://${DEPLOYMENT_BUCKET}.s3.${REGION}.amazonaws.com/templates/wardensec-gate/${HEX}.yaml?versionId=v1`;
  const context = {
    "cloudformation:TemplateUrl": location,
    "cloudformation:RoleArn": DEPLOY,
    "cloudformation:ChangeSetName": "wd-applier-approved",
  };

  it("requires both archive pins in its separate administrator stack", () => {
    expect(props(render(), "ApplierFunction")).toMatchObject({
      Timeout: 900,
      Role: principal,
      Code: { S3Bucket: DEPLOYMENT_BUCKET, S3Key: `code/${HEX}`, S3ObjectVersion: "applier-version" },
    });
    expect(section(baseTemplate, "Resources")).not.toHaveProperty("ApplierFunction");
    expect(section(applierTemplate, "Parameters").ApplierZipSha256).not.toHaveProperty("Default");
    expect(section(applierTemplate, "Parameters").ApplierZipVersion).toHaveProperty("Default", "");
    const staged = made({ ApplierZipVersion: "" });
    expect(staged).toHaveProperty("DeploymentArtifacts");
    expect(staged).toHaveProperty("BootstrapDeployment");
    expect(staged).not.toHaveProperty("ApplierFunction");
    expect(made()).toHaveProperty("ApplierFunction");
    expect(props(render(), "ApplierFunction")).not.toHaveProperty("ReservedConcurrentExecutions");
    expect(props(render({ ApplierReserveConcurrency: "yes" }), "ApplierFunction")).toHaveProperty(
      "ReservedConcurrentExecutions",
      1,
    );
  });

  it("encrypts journal objects and requires TLS for the journal and every object", () => {
    const estate = render();
    expect(props(estate, "ApplierJournal").BucketEncryption).toEqual({
      ServerSideEncryptionConfiguration: [{ ServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" } }],
    });
    const policy = props(estate, "ApplierJournalCustody").PolicyDocument as unknown as Policy;
    const journal = `arn:${P}:s3:::wardensec-apply-${ACCOUNT}-${REGION}-${INSTALL}`;
    expect(policy.Statement).toContainEqual({
      Sid: "DenyInsecureTransport",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:*",
      Resource: [journal, journal + "/*"],
      Condition: { Bool: { "aws:SecureTransport": "false" } },
    });
    for (const [action, resource] of [
      ["s3:ListBucket", journal],
      ["s3:GetObject", journal + "/claims/applied/outcome/a"],
    ] as const) {
      expect(
        evaluate(
          policy,
          ANY,
          { principal, action, resource, context: { "aws:PrincipalArn": principal, "aws:SecureTransport": "false" } },
          ACCOUNT,
        ).deniedBy,
      ).toContain("DenyInsecureTransport");
    }
  });

  it("accepts append-only deployment evidence only from the applier's exact role", () => {
    const policy = props(render(), "ApplierJournalCustody").PolicyDocument as unknown as Policy;
    const journal = `arn:${P}:s3:::wardensec-apply-${ACCOUNT}-${REGION}-${INSTALL}`;
    for (const prefix of ["outcome", "outcome-attempt"]) {
      const resource = `${journal}/claims/applied/${prefix}/approval/intent.json`;
      const check = (caller: string, action: string, append = true) =>
        evaluate(
          policy,
          ANY,
          {
            principal: caller,
            action,
            resource,
            context: { "aws:PrincipalArn": caller, ...(append ? { "s3:if-none-match": "*" } : {}) },
          },
          ACCOUNT,
        ).verdict;
      expect(check(principal, "s3:PutObject")).toBe("allow");
      expect(check(principal, "s3:PutObject", false)).toBe("deny");
      expect(check(ADMIN, "s3:PutObject")).toBe("deny");
      expect(check(role("Wardensec-Gate"), "s3:PutObject")).toBe("deny");
      expect(check(role("Wardensec-Gate"), "s3:GetObject")).toBe("deny");
    }
  });

  it("gives Console only evidence reads at the applier journal and the named and tagged install stacks", () => {
    const estate = render();
    const boundaries = loadTemplate(TEMPLATES.find((t) => t.name === "boundaries") as Template);
    const map = mapFor({});
    const boundary = normalise(props(boundaries.Resources as CfnObject, "ConsoleBoundary").PolicyDocument as CfnValue, {
      ...map,
      refs: {
        ...map.refs,
        SpokeRoleName: "Wardensec-Spoke",
        StateBucket: "wardensec-state-fixture",
        TrailLogGroupName: "/trail/fixture",
        LedgerLogGroup: "/wardensec/ledger",
      },
      conditions: { ...map.conditions, HasFlowLogBucket: false, IncludesDefend: true },
    }) as unknown as IamPolicy;
    const custody = props(estate, "ApplierJournalCustody").PolicyDocument as unknown as Policy;
    const consoleRole = role("Wardensec-Console");
    const bucket = `arn:${P}:s3:::wardensec-apply-${ACCOUNT}-${REGION}-${INSTALL}`;
    const outcome = `${bucket}/claims/applied/outcome/approval/intent.json`;
    const check = (action: string, resource: string, tag?: string) =>
      evaluateIam(
        { identity: [ANY], boundary },
        {
          principal: consoleRole,
          action,
          resource,
          context: {
            "aws:PrincipalArn": consoleRole,
            ...(tag === undefined ? {} : { "aws:ResourceTag/wardensec:install": tag }),
          },
        },
      ).verdict;
    expect(check("s3:GetObject", outcome)).toBe("allow");
    expect(check("s3:ListBucket", bucket)).toBe("allow");
    expect(check("s3:ListBucket", bucket.replace(INSTALL, "bcdefghi"))).not.toBe("allow");
    for (const prefix of [
      "claims/applied/outcome/a/index.json",
      "claims/applied/",
      "claims/applied/outcome-attempt/a",
      "",
    ]) {
      const request = {
        principal: consoleRole,
        action: "s3:ListBucket",
        resource: bucket,
        context: { "aws:PrincipalArn": consoleRole, "aws:SecureTransport": "true", "s3:prefix": prefix },
      };
      expect(evaluate(custody, ANY, request, ACCOUNT).verdict, prefix).toBe(
        prefix.startsWith("claims/applied/outcome/") ? "allow" : "deny",
      );
    }
    expect(check("s3:GetObject", outcome.replace("/outcome/", "/outcome-attempt/"))).not.toBe("allow");
    expect(check("s3:GetObject", outcome.replace(INSTALL, "bcdefghi"))).not.toBe("allow");
    for (const action of ["s3:ListBucket", "s3:PutObject", "s3:DeleteObject", "s3:GetObjectVersion"]) {
      expect(
        evaluate(
          custody,
          ANY,
          {
            principal: consoleRole,
            action,
            resource: action === "s3:ListBucket" ? bucket : outcome,
            context: { "aws:PrincipalArn": consoleRole, "s3:if-none-match": "*" },
          },
          ACCOUNT,
        ).verdict,
      ).toBe("deny");
    }
    const stackArn = (name: string) => `arn:${P}:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/fixture`;
    for (const name of [
      "wardensec-hub",
      "wardensec-defend",
      "wardensec-member-defend",
      "wardensec-cluster",
      "wardensec-gate",
      "wardensec-ecs",
      "wardensec-edge",
      "wardensec-address",
    ])
      expect(check("cloudformation:DescribeStackEvents", stackArn(name), INSTALL)).toBe("allow");
    expect(check("cloudformation:DescribeStackEvents", stackArn("wardensec-defend"), "bcdefghi")).not.toBe("allow");
    expect(check("cloudformation:DescribeStackEvents", stackArn("wardensec-other"), INSTALL)).not.toBe("allow");
    for (const suffix of ["", ":live", ":outcome"])
      expect(
        check("lambda:InvokeFunction", `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-applier${suffix}`),
      ).not.toBe("allow");
  });

  it.each(["eks", "ecs"] as const)(
    "admits exactly the six %s deploy policies and its fuse through the applier role and boundary",
    (Hosting) => {
      const built = render({ Hosting });
      const boundary = props(built, "ApplierBoundary").PolicyDocument as unknown as IamPolicy;
      const identity = ["ApplierGrants", "ApplierReadGrants", "ApplierArtifactPins"].map(
        (id) => props(built, id).PolicyDocument as unknown as IamPolicy,
      );
      const attached = props(built, "ApplierRole").ManagedPolicyArns as string[];
      expect(attached).toEqual([
        mapFor({ Hosting }).refs.ApplierGrants,
        mapFor({ Hosting }).refs.ApplierReadGrants,
        mapFor({ Hosting }).refs.ApplierArtifactPins,
      ]);
      expect(props(built, "ApplierRole").PermissionsBoundary).toBe(mapFor({ Hosting }).refs.ApplierBoundary);
      for (const action of ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]) {
        for (const set of ["eks", "ecs"]) {
          for (const suffix of ["0", "1", "2", "3", "4", "5", "6", "7", "x", "12", "Fuse"]) {
            const policy = `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${set === "ecs" ? "Ecs-" : ""}${suffix}`;
            const request = { principal, action, resource: DEPLOY, context: { "iam:PolicyARN": policy } };
            const wanted = set === Hosting && /^(?:[1-6]|Fuse)$/.test(suffix);
            expect(evaluateIam({ identity, boundary }, request).verdict, policy).toBe(
              wanted ? "allow" : "implicit deny",
            );
          }
        }
      }
    },
  );

  it.each(["eks", "ecs"] as const)(
    "grants the applier read-only fuse verification and fuse-clock invocation, and confines version writes solely to FuseClockRole (%s)",
    (Hosting) => {
      const built = render({ Hosting });
      const boundary = props(built, "ApplierBoundary").PolicyDocument as unknown as IamPolicy;
      const identity = ["ApplierGrants", "ApplierReadGrants", "ApplierArtifactPins"].map(
        (id) => props(built, id).PolicyDocument as unknown as IamPolicy,
      );
      const fuse = `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${Hosting === "ecs" ? "Ecs-" : ""}Fuse`;
      const other = `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${Hosting === "ecs" ? "" : "Ecs-"}Fuse`;
      const fuseClockFn = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-applier-fuse`;
      const ask = (action: string, resource: string) =>
        evaluateIam({ identity, boundary }, { principal, action, resource, context: {} }).verdict;
      for (const action of ["iam:GetPolicy", "iam:GetPolicyVersion"]) expect(ask(action, fuse), action).toBe("allow");
      expect(ask("lambda:InvokeFunction", fuseClockFn)).toBe("allow");
      for (const action of [
        "iam:CreatePolicyVersion",
        "iam:DeletePolicyVersion",
        "iam:ListPolicyVersions",
        "iam:SetDefaultPolicyVersion",
        "iam:CreatePolicy",
        "iam:DeletePolicy",
        "iam:TagPolicy",
      ])
        expect(ask(action, fuse), `applier ${action}`).not.toBe("allow");
      expect(ask("lambda:InvokeFunction", `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-applier`)).not.toBe(
        "allow",
      );
      for (const action of ["iam:GetPolicy", "iam:GetPolicyVersion"])
        for (const resource of [other, `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-1`, DEPLOY, "*"])
          expect(ask(action, resource), `${action} ${resource}`).not.toBe("allow");

      // FuseClockRole + FuseClockBoundary hold ONLY the 5 IAM actions on the hosting's exact fuse ARN,
      // s3:GetObject/PutObject on the hosting's exact fuse-lock object, and kms:Decrypt via lambda.<region>.
      const clockBoundary = props(built, "FuseClockBoundary").PolicyDocument as unknown as IamPolicy;
      const clockRole = props(built, "FuseClockRole");
      expect(clockRole.PermissionsBoundary).toBe(mapFor({ Hosting }).refs.FuseClockBoundary);
      expect(clockRole.ManagedPolicyArns).toEqual([mapFor({ Hosting }).refs.FuseClockBoundary]);
      const clockPrincipal = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Applier-Fuse`;
      const ownLock = `arn:${P}:s3:::wardensec-templates-${ACCOUNT}-${REGION}-${INSTALL}/fuse-lock/${Hosting}.json`;
      const otherLock = `arn:${P}:s3:::wardensec-templates-${ACCOUNT}-${REGION}-${INSTALL}/fuse-lock/${Hosting === "ecs" ? "eks" : "ecs"}.json`;
      const askClock = (action: string, resource: string, ctx: Record<string, string> = {}) =>
        evaluateIam(
          { identity: [clockBoundary], boundary: clockBoundary },
          {
            principal: clockPrincipal,
            action,
            resource,
            context: { "lambda:SourceFunctionArn": fuseClockFn, ...ctx },
          },
        ).verdict;
      const five = [
        "iam:CreatePolicyVersion",
        "iam:DeletePolicyVersion",
        "iam:ListPolicyVersions",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
      ];
      for (const action of five) expect(askClock(action, fuse), `clock ${action}`).toBe("allow");
      for (const action of five)
        for (const resource of [other, `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-1`, DEPLOY, "*"])
          expect(askClock(action, resource), `clock ${action} ${resource}`).not.toBe("allow");
      for (const action of ["s3:GetObject", "s3:PutObject"]) {
        expect(askClock(action, ownLock), `clock ${action} ownLock`).toBe("allow");
        expect(askClock(action, otherLock), `clock ${action} otherLock`).not.toBe("allow");
        expect(
          askClock(action, `arn:${P}:s3:::wardensec-templates-${ACCOUNT}-${REGION}-${INSTALL}/code/${HEX}`),
          `clock ${action} code`,
        ).not.toBe("allow");
      }
      expect(askClock("s3:DeleteObject", ownLock)).not.toBe("allow");
      // R3-L1: FuseClockFunction uses the default AWS-managed Lambda key (no KmsKeyArn), so FuseClockBoundary
      // carries no kms:Decrypt grant at all.
      expect(
        askClock("kms:Decrypt", `arn:${P}:kms:${REGION}:${ACCOUNT}:key/1234`, {
          "kms:ViaService": `lambda.${REGION}.amazonaws.com`,
        }),
      ).not.toBe("allow");
      expect(askClock("kms:Decrypt", `arn:${P}:kms:${REGION}:${ACCOUNT}:key/1234`)).not.toBe("allow");
      for (const action of [
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:SetDefaultPolicyVersion",
        "iam:CreatePolicy",
        "iam:DeletePolicy",
        "cloudformation:CreateChangeSet",
        "s3:GetObject",
      ])
        expect(askClock(action, fuse), `clock forbidden ${action}`).not.toBe("allow");
      expect(
        askClock("iam:CreatePolicyVersion", fuse, {
          "lambda:SourceFunctionArn": `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-applier`,
        }),
      ).toBe("explicit deny");

      // DeployBoundary denies iam:* and lambda:* on FuseClockRole, FuseClockBoundary, and FuseClockFunction.
      const baseBuilt = normalise(
        section(parseTemplate(readFileSync(`${ROOT}/infra/cloudformation/wardensec-base.yaml`, "utf8")), "Resources"),
        mapFor({ Hosting }),
      ) as CfnObject;
      const deployBoundary = props(baseBuilt, "DeployBoundary").PolicyDocument as unknown as IamPolicy;
      const askDeploy = (action: string, resource: string) =>
        evaluateIam({ identity: [ANY], boundary: deployBoundary }, { principal: DEPLOY, action, resource }).verdict;
      for (const [action, resource] of [
        ["iam:AttachRolePolicy", `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Applier-Fuse`],
        ["iam:CreatePolicyVersion", `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-Applier-Fuse`],
        ["lambda:UpdateFunctionCode", fuseClockFn],
        ["lambda:UpdateFunctionConfiguration", `${fuseClockFn}:1`],
        ["iam:AttachRolePolicy", `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Applier`],
        ["lambda:UpdateFunctionCode", `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-applier`],
      ] as const) {
        expect(askDeploy(action, resource), `DeployBoundary ${action} ${resource}`).toBe("explicit deny");
      }
    },
  );

  it.each([
    ["eks", "index.handlerEks", "index.fuseHandlerEks"],
    ["ecs", "index.handlerEcs", "index.fuseHandlerEcs"],
  ] as const)("configures the applier and fuse clock with rendered %s Hosting", (Hosting, handler, fuseHandler) => {
    const rendered = render({ Hosting });
    const configured = props(rendered, "ApplierFunction");
    expect(configured.Handler).toBe(handler);
    expect(configured.MemorySize).toBe(1024);
    expect(configured.Environment).toBeUndefined();
    expect(configured.ReservedConcurrentExecutions).toBeUndefined();
    const fuseFn = props(rendered, "FuseClockFunction");
    expect(fuseFn.FunctionName).toBe("wardensec-applier-fuse");
    expect(fuseFn.Handler).toBe(fuseHandler);
    expect(fuseFn.Timeout).toBe(25);
    expect(fuseFn.MemorySize).toBe(256);
    expect(fuseFn.Environment).toEqual({
      Variables: {
        FUSE_LOCK_BUCKET: DEPLOYMENT_BUCKET,
        FUSE_LOCK_KEY: `fuse-lock/${Hosting}.json`,
      },
    });
    expect(fuseFn.ReservedConcurrentExecutions).toBeUndefined();

    // ReserveApplier=yes reserves 1 concurrent slot on BOTH ApplierFunction and FuseClockFunction (2 total).
    const reserved = render({ Hosting, ApplierReserveConcurrency: "yes" });
    expect(props(reserved, "ApplierFunction").ReservedConcurrentExecutions).toBe(1);
    expect(props(reserved, "FuseClockFunction").ReservedConcurrentExecutions).toBe(1);
  });

  const eventsAction = "cloudformation:DescribeEvents";
  const proposalPattern = "arn:aws:cloudformation:*:111111111111:changeSet/wd-applier-*/*";
  const stackPatterns = [
    "arn:aws:cloudformation:*:111111111111:stack/wardensec-defend-cluster-*/*",
    "arn:aws:cloudformation:*:111111111111:stack/wardensec-member-audit-${aws:RequestedRegion}/*",
    "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-address/*",
    "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-base/*",
    "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-cluster/*",
    "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-defend/*",
    "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-ecs/*",
    "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-edge/*",
    "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-gate/*",
    "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-hub/*",
    "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-member-defend/*",
    "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-org/*",
    "arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-hub-global/*",
  ];
  const eventsPatterns = [...stackPatterns, proposalPattern];
  const applierBoundary = (built = render()) => props(built, "ApplierBoundary").PolicyDocument as unknown as IamPolicy;
  const statements = (policy: IamPolicy) => [policy.Statement].flat();
  const actionsOf = (policy: IamPolicy) => statements(policy).flatMap(({ Action }) => Action ?? []);
  const resourcesOf = (policy: IamPolicy) => statements(policy).flatMap(({ Resource }) => Resource ?? []);
  const proposalStatements = (policy: IamPolicy) =>
    statements(policy).filter(({ Resource }) => [Resource].flat().some((arn) => arn?.includes(":changeSet/")));

  // AWS Service Authorization Reference resource types and access levels, checked December 5, 2026.
  const readTypes: Record<string, readonly string[]> = {
    "cloudformation:DescribeChangeSet": ["Read", "stack"],
    "cloudformation:DescribeEvents": ["Read", "stack", "changeSet"],
    "cloudformation:DescribeStackEvents": ["Read", "stack"],
    "cloudformation:DescribeStackInstance": ["Read", "stackset"],
    "cloudformation:DescribeStackSet": ["Read", "stackset"],
    "cloudformation:DescribeStackSetOperation": ["Read", "stackset"],
    "cloudformation:DescribeStacks": ["List", "stack"],
    "cloudformation:GetTemplate": ["Read", "stack"],
    "cloudformation:ListStackSetOperationResults": ["List", "stackset"],
    "iam:ListAttachedRolePolicies": ["List", "role"],
    "iam:ListRolePolicies": ["List", "role"],
    "iam:ListRoleTags": ["List", "role"],
    "lambda:GetAlias": ["Read", "function"],
    "lambda:ListVersionsByFunction": ["List", "function"],
    "s3:GetObjectRetention": ["Read", "object"],
    "s3:GetObjectVersion": ["Read", "object"],
    "s3:ListBucketVersions": ["List", "bucket"],
    "signer:DescribeSigningJob": ["Read", "signing-job"],
    "sns:ListSubscriptionsByTopic": ["List", "topic"],
  };

  function appliesToResource(action: string, arn: string): boolean {
    if (arn === "*" || action === "*") return true;
    const [, , service, , , ...resourceParts] = arn.split(":");
    if (action === "sts:AssumeRole") return service === "iam" && resourceParts[0]?.startsWith("role/") === true;
    if (!action.startsWith(`${service}:`)) return false;
    const resource = resourceParts.join(":");
    if (service === "s3") {
      const type = resource.includes("/") ? "object" : "bucket";
      return type === (action.startsWith("s3:ListBucket") ? "bucket" : "object");
    }
    if (service !== "cloudformation") return true;
    const type = resource.split("/")[0] ?? "";
    const documented = readTypes[action];
    return documented
      ? documented.slice(1).includes(type)
      : type === (action === "cloudformation:UpdateStackInstances" ? "stackset" : "stack");
  }

  // The applier's whole held authority: its two grant policies and artifact pins as identity, the boundary as cap.
  type Held = { identity: readonly IamPolicy[]; boundary: IamPolicy };
  const applierHeld = (built: CfnObject): Held => {
    const [inline] = props(built, "ApplierRole").Policies as unknown as readonly { PolicyDocument: IamPolicy }[];
    if (!inline) throw new Error("the applier inline policy is missing");
    return {
      identity: [
        ...["ApplierGrants", "ApplierReadGrants", "ApplierArtifactPins"].map(
          (id) => props(built, id).PolicyDocument as unknown as IamPolicy,
        ),
        inline.PolicyDocument,
      ],
      boundary: applierBoundary(built),
    };
  };
  const effective = (
    held: Held,
    action: string,
    resource: string,
    heldContext: Record<string, string | string[]> = {},
  ) =>
    appliesToResource(action, resource)
      ? evaluateIam(
          { identity: [...held.identity], boundary: held.boundary },
          { principal, action, resource, context: { "aws:RequestedRegion": REGION, ...heldContext } },
        ).verdict
      : "implicit deny";

  it("grants the applier operation events on the literal stack and proposal scopes", () => {
    const built = render();
    const role = props(built, "ApplierRole");
    const boundary = applierBoundary(built);
    const scopedResources = (verb: string) =>
      statements(boundary)
        .filter((statement) => statement.Effect === "Allow" && [statement.Action].flat().includes(verb))
        .flatMap((statement) => statement.Resource ?? [])
        .filter((arn) => appliesToResource(verb, arn))
        .sort();
    expect(scopedResources(eventsAction)).toEqual([...eventsPatterns].sort());
    expect(scopedResources("cloudformation:DescribeStackEvents")).toEqual(stackPatterns);
    expect(role.PermissionsBoundary).toBe(mapFor({}).refs.ApplierBoundary);
    expect(role.ManagedPolicyArns).toEqual([
      mapFor({}).refs.ApplierGrants,
      mapFor({}).refs.ApplierReadGrants,
      mapFor({}).refs.ApplierArtifactPins,
    ]);

    const held = applierHeld(built);
    const proposal = proposalPattern.replace(":*:", `:${REGION}:`).replace("*/*", "proposal/id");
    expect(effective(held, eventsAction, proposal.replace(REGION, "us-west-2"))).toBe("allow");
    expect(effective(held, eventsAction, proposal)).toBe("allow");
    for (const denied of [
      proposal.replace("wd-applier-", "other-"),
      proposal.replace(ACCOUNT, "444455556666"),
      `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/unrelated/id`,
    ])
      expect(effective(held, eventsAction, denied)).toBe("implicit deny");
    for (const action of new Set(actionsOf(boundary))) {
      if (action !== eventsAction && action !== "*")
        expect(effective(held, action, proposal), action).toBe("implicit deny");
    }
  });

  it("pins every action sharing the change-set statement", () => {
    expect(proposalStatements(applierBoundary()).map(({ Action }) => Action)).toEqual([
      [
        "cloudformation:DescribeChangeSet",
        "cloudformation:DescribeEvents",
        "cloudformation:DescribeStackEvents",
        "cloudformation:DescribeStackInstance",
        "cloudformation:DescribeStackSet",
        "cloudformation:DescribeStackSetOperation",
        "cloudformation:DescribeStacks",
        "cloudformation:GetTemplate",
        "cloudformation:ListStackSetOperationResults",
        "iam:ListAttachedRolePolicies",
        "iam:ListRolePolicies",
        "iam:ListRoleTags",
        "lambda:GetAlias",
        "lambda:ListVersionsByFunction",
        "s3:GetObjectRetention",
        "s3:GetObjectVersion",
        "s3:ListBucketVersions",
      ],
    ]);
  });

  it("uses only documented read or list actions in the change-set statement", () => {
    const actions = proposalStatements(applierBoundary()).flatMap(({ Action }) => Action ?? []);
    for (const action of actions) {
      const [level, ...types] = readTypes[action] ?? [];
      expect(["Read", "List"], action).toContain(level);
      expect(types.includes("changeSet"), action).toBe(action === eventsAction);
    }
  });

  // The boundary as origin/main held it before the identity split (exact excerpt of the shipped template).
  const onMainBoundary = (over: Params = {}) => {
    const fixture = readFileSync(`${ROOT}/tools/__fixtures__/applier-boundary-on-main.yaml`, "utf8");
    const parsed = section(parseTemplate(fixture), "Resources");
    return applierBoundary(normalise(parsed, mapFor(over)) as CfnObject);
  };
  const FUSE_READ_ACTIONS = ["iam:GetPolicy", "iam:GetPolicyVersion"];
  const FUSE_CLOCK_ACTIONS = ["iam:GetPolicy", "iam:GetPolicyVersion", "lambda:InvokeFunction"];
  type Stmt = ReturnType<typeof statements>[number];
  const isFuseGrant = (s: Stmt) =>
    [s.Action].flat().some((action) => action !== undefined && FUSE_CLOCK_ACTIONS.includes(action));
  const withoutFuse = (s: Stmt): Stmt => {
    const clone = JSON.parse(JSON.stringify(s)) as { Condition?: Record<string, Record<string, unknown>> };
    const suffixes = clone.Condition?.StringLike?.["iam:PolicyARN"];
    if (Array.isArray(suffixes) && clone.Condition?.StringLike)
      clone.Condition.StringLike["iam:PolicyARN"] = suffixes.filter((suffix) => suffix !== "*Fuse");
    const patterns = clone.Condition?.ArnLike?.["iam:PolicyARN"];
    if (Array.isArray(patterns) && clone.Condition?.ArnLike) {
      const grantsOnly = patterns.filter((pattern) => typeof pattern !== "string" || !pattern.endsWith("-Fuse"));
      clone.Condition.ArnLike["iam:PolicyARN"] = grantsOnly.length === 1 ? grantsOnly[0] : grantsOnly;
    }
    return clone as unknown as Stmt;
  };

  const pinned = section(
    parseTemplate(readFileSync(`${ROOT}/tools/__fixtures__/applier-before-reader.yaml`, "utf8")),
    "Resources",
  );
  const prior = (params: Params) => normalise(pinned, mapFor(params)) as CfnObject;
  // Regional applier proposals use the same owned change-set prefix in every target Region.
  const regionalPrior = (params: Params) => {
    const old = prior(params);
    const local = proposalPattern.replace(":*:", `:${REGION}:`);
    for (const id of ["ApplierBoundary", "ApplierReadGrants"]) {
      const policy = props(old, id).PolicyDocument as unknown as IamPolicy;
      const entries = proposalStatements(policy);
      expect(entries).toHaveLength(1);
      const arns = entries[0]?.Resource as string[];
      expect(arns).toContain(local);
      arns[arns.indexOf(local)] = proposalPattern;
    }
    return old;
  };
  const reader = (built: CfnObject) => props(built, "ApplierReadBoundary").PolicyDocument as unknown as IamPolicy;
  const handoff = role("Wardensec-Applier-Read");
  const fnArn = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-applier`;
  const logArn = `arn:aws:logs:${REGION}:${ACCOUNT}:log-group:/aws/lambda/wardensec-applier:*`;
  const modes = ["eks", "ecs"].flatMap((Hosting) =>
    ["", "V2"].map((DeployRoleSuffix) => ({ Hosting, DeployRoleSuffix })),
  );

  it.each(modes)("keeps 500 characters free in every long Region ($Hosting $DeployRoleSuffix)", (params) => {
    for (const region of ["ap-southeast-2", "ap-southeast-7", "eu-central-1", "us-east-1"]) {
      const map = mapFor(params);
      const built = normalise(resources as unknown as CfnValue, {
        ...map,
        pseudo: { ...map.pseudo, "AWS::Region": region },
      }) as CfnObject;
      expect(iamSize(applierBoundary(built)), region).toBeLessThanOrEqual(5_644);
    }
  });

  // Even the invalid union of all unconditional resource lists (every string once, all
  // cross-products free) misses the target. Distinct conditions and both denies must remain.
  it("rules out a single packed legacy boundary without widening a selector", () => {
    const map = mapFor({ Hosting: "ecs" });
    const before = applierBoundary(
      normalise(pinned, { ...map, pseudo: { ...map.pseudo, "AWS::Region": "ap-southeast-2" } }) as CfnObject,
    );
    const fixed = (s: Stmt) => s.Effect === "Deny" || s.Condition !== undefined || s.Resource === "*";
    const free = statements(before).filter((s) => !fixed(s));
    expect(
      iamSize({
        ...before,
        Statement: [
          ...statements(before).filter(fixed),
          {
            Effect: "Allow",
            Action: [...new Set(free.flatMap((s) => s.Action))],
            Resource: [...new Set(free.flatMap((s) => s.Resource))],
          },
        ],
      }),
    ).toBe(5650);
  });

  // Compare each layer independently. The old serial ceiling grouped six object selectors
  // in two globs. Expand only these exact old patterns to the identity's six actual grants.
  it.each(modes)(
    "preserves other authorization tuples alongside the regional proposal reads ($Hosting $DeployRoleSuffix)",
    (params) => {
      const built = render(params);
      const old = regionalPrior(params);
      // Account for the explicit missing-key operators and the existing stack's ownership
      // on a regional repair before comparing all remaining authorization tuples.
      const priorRole = props(old, "ApplierRole");
      const audit = (priorRole.Policies as CfnObject[])[0]?.PolicyDocument as CfnObject;
      const pins = props(old, "ApplierArtifactPins");
      for (const doc of [audit, pins.PolicyDocument as CfnObject]) {
        for (const row of doc.Statement as CfnObject[]) {
          const operator =
            row.Sid === "OnlyDeploy"
              ? "ArnNotEquals"
              : row.Sid === "RegionalAuditRequestTag" || row.Sid === "RegionalAuditResourceTag"
                ? "StringNotEquals"
                : null;
          if (!operator) continue;
          const condition = row.Condition as CfnObject;
          expect(Object.keys(condition)).toEqual([operator]);
          const keys = condition[operator] as CfnObject;
          if (row.Sid === "RegionalAuditRequestTag") keys["aws:ResourceTag/wardensec:install"] = INSTALL;
          row.Condition = { [operator + "IfExists"]: keys };
        }
      }
      const rows = audit.Statement as CfnObject[];
      const requestTag = rows.find((row) => row.Sid === "RegionalAuditRequestTag");
      if (!requestTag) throw new Error("Missing regional request condition");
      rows.splice(rows.indexOf(requestTag) + 1, 0, {
        ...requestTag,
        Sid: "RegionalAuditTagMismatch",
        Condition: {
          Null: { "aws:RequestTag/wardensec:install": "false" },
          StringNotEqualsIfExists: { "aws:RequestTag/wardensec:install": INSTALL },
        },
      });
      const a = applierHeld(old);
      const b = applierHeld(built);
      const read = reader(built);
      const roleProperties = props(built, "ApplierReadRole");
      expect(props(built, "ApplierRole")).toEqual(priorRole);
      // The template URL checks shed their redundant statement labels to fit the managed policy quota.
      const policy = pins.PolicyDocument as unknown as IamPolicy;
      expect(props(built, "ApplierArtifactPins")).toEqual({
        ...pins,
        PolicyDocument: {
          ...policy,
          Statement: statements(policy).map(({ Sid, ...row }) =>
            Sid?.endsWith("Template") || !Sid ? row : { Sid, ...row },
          ),
        },
      });
      const ref = mapFor(params).refs.ApplierReadBoundary;
      expect(roleProperties).toMatchObject({
        RoleName: "Wardensec-Applier-Read",
        ManagedPolicyArns: [ref],
        PermissionsBoundary: ref,
      });
      expect(roleProperties.Policies).toBeUndefined();
      expect(roleProperties.AssumeRolePolicyDocument).toEqual({
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Action: "sts:AssumeRole",
            Principal: { AWS: `arn:aws:iam::${ACCOUNT}:root` },
            Condition: {
              ArnEquals: { "aws:PrincipalArn": principal },
              StringEquals: { "sts:RoleSessionName": "wardensec-applier-read" },
            },
          },
        ],
      });
      const tuples = (docs: readonly IamPolicy[], expand = false) => {
        const pairs = new Set<string>();
        for (const stmt of docs.flatMap(statements)) {
          expect(
            Object.keys(stmt).filter((k) => !["Action", "Resource", "Effect", "Condition", "Sid"].includes(k)),
          ).toEqual([]);
          for (const action of [stmt.Action].flat())
            for (const resource of [stmt.Resource].flat()) {
              if (!action || !resource) throw new Error("missing authorization selector");
              if (!appliesToResource(action, resource)) continue;
              const release = `arn:aws:s3:::${BUCKET}/releases/*/wardensec-*.zip`;
              const signed = `arn:aws:s3:::wardensec-signed-${ACCOUNT}-${INSTALL}/signed/wardensec-*/*`;
              const arns =
                expand && (resource === release || resource === signed)
                  ? ["signer", "verifier", "fence-writer"].map((name) =>
                      resource.replace("wardensec-*", "wardensec-" + name),
                    )
                  : [resource];
              for (const arn of arns) pairs.add(JSON.stringify([stmt.Effect, action, arn, stmt.Condition ?? null]));
            }
        }
        return [...pairs].sort();
      };
      const additions = (identity: boolean): IamPolicy => ({
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Action: "sts:AssumeRole",
            Resource: handoff,
            ...(identity ? { Condition: { ArnEquals: { "lambda:SourceFunctionArn": fnArn } } } : {}),
          },
          { Effect: "Allow", Action: ["logs:CreateLogStream", "logs:PutLogEvents"], Resource: logArn },
        ],
      });
      expect(tuples([...b.identity, read])).toEqual(tuples([...a.identity, additions(true)]));
      expect(tuples([b.boundary, read])).toEqual(tuples([a.boundary, additions(false)], true));
      expect(actionsOf(read).sort()).toEqual([
        "s3:GetObjectVersion",
        "s3:ListBucketVersions",
        "signer:DescribeSigningJob",
        "sns:ListSubscriptionsByTopic",
      ]);
      expect(effective(b, "sts:AssumeRole", handoff, { "lambda:SourceFunctionArn": fnArn })).toBe("allow");
      expect(effective(b, "sts:AssumeRole", handoff)).not.toBe("allow");
    },
  );

  it.each(["eks", "ecs"] as const)("holds the main boundary's statements verbatim across the split (%s)", (Hosting) => {
    const built = prior({ Hosting });
    const before = onMainBoundary({ Hosting });
    const grants = ["ApplierGrants", "ApplierReadGrants"].flatMap((id) =>
      statements(props(built, id).PolicyDocument as unknown as IamPolicy),
    );
    const canon = (list: readonly unknown[]) => list.map((s) => JSON.stringify(s)).sort();
    const allows = (policy: IamPolicy) => statements(policy).filter(({ Effect }) => Effect === "Allow");
    // Beyond the old document word for word, the grants add the one exact regional rule read the regional repair
    // added, the fuse statement, and the fuse's one attach suffix and pattern.
    const ruleRead = grants.filter(
      ({ Effect, Action }) => Effect === "Allow" && [Action].flat().includes("events:DescribeRule"),
    );
    expect(ruleRead).toEqual([
      {
        Effect: "Allow",
        Action: "events:DescribeRule",
        Resource: `arn:aws:events:*:${ACCOUNT}:rule/wardensec-trail*`,
      },
    ]);
    const ruleReadSet = new Set<unknown>(ruleRead);
    const fuseStatements = grants.filter(isFuseGrant);
    const fuseResource = `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${Hosting === "ecs" ? "Ecs-" : ""}Fuse`;
    const fuseClockResource = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-applier-fuse`;
    expect(fuseStatements).toEqual([
      {
        Effect: "Allow",
        Action: FUSE_READ_ACTIONS,
        Resource: fuseResource,
      },
      {
        Effect: "Allow",
        Action: "lambda:InvokeFunction",
        Resource: fuseClockResource,
      },
    ]);
    const managed = Hosting === "ecs" ? ["Ecs-Defend-1"] : ["Defend-1", "Defend-2"];
    const expectedPolicies = managed.map((suffix) => `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${suffix}`);
    const newGrants = grants.filter(
      (g) =>
        g.Action === "organizations:DescribeOrganization" ||
        (g.Condition as Record<string, Record<string, unknown>> | undefined)?.ArnEquals?.["iam:PolicyARN"] !==
          undefined,
    );
    expect(newGrants).toEqual([
      { Effect: "Allow", Action: "organizations:DescribeOrganization", Resource: "*" },
      {
        Effect: "Allow",
        Action: "iam:AttachRolePolicy",
        Resource: role("Wardensec-Deploy"),
        Condition: {
          StringEquals: { "aws:ResourceTag/wardensec:defend": "defend" },
          ArnEquals: { "iam:PolicyARN": expectedPolicies },
        },
      },
      {
        Effect: "Allow",
        Action: "iam:DetachRolePolicy",
        Resource: role("Wardensec-Deploy"),
        Condition: { ArnEquals: { "iam:PolicyARN": expectedPolicies } },
      },
    ]);
    const additions = new Set(newGrants);
    expect(
      canon(
        grants
          .filter((s) => s.Effect === "Allow" && !ruleReadSet.has(s) && !isFuseGrant(s) && !additions.has(s))
          .map(withoutFuse),
      ),
    ).toEqual(canon(allows(before)));
    // The one statement the grants add is the boundary's own-function deny, held in the identity as well.
    expect(canon(grants.filter(({ Effect }) => Effect === "Deny"))).toEqual(
      canon(statements(before).filter(({ Sid }) => Sid === "OnlyOwnFunction")),
    );
    // The deny statements retain their authorization conditions even when the statement label is omitted.
    const denies = (policy: IamPolicy) =>
      statements(policy)
        .filter(({ Effect }) => Effect === "Deny")
        .map(({ Sid: _sid, ...statement }) => statement);
    expect(canon(denies(applierBoundary(built)))).toEqual(canon(denies(before)));
    // Every old allow is in the boundary verbatim, conditions included, after removing only: the regional rule read,
    // the fuse read-only + fuse-clock invoke actions/resources, the fuse attach suffix/pattern, and expanding claims/*.
    const ruleArn = `arn:aws:events:*:${ACCOUNT}:rule/wardensec-trail*`;
    const deploymentPolicy = `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${Hosting === "ecs" ? "Ecs-" : ""}`;
    const gate = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate`;
    const boundaryAllows = allows(applierBoundary(built))
      .filter((stmt) => stmt.Action !== "organizations:DescribeOrganization")
      .map(withoutFuse)
      .map((stmt) => {
        const condition = stmt.Condition as Record<string, Record<string, unknown>> | undefined;
        if (condition?.ArnLike?.["iam:PolicyARN"] === `${deploymentPolicy}*`)
          condition.ArnLike["iam:PolicyARN"] = `${deploymentPolicy}?`;
        const resources = [stmt.Resource].flat();
        const expanded = resources.flatMap((resource) =>
          resource === `${gate}*` ? [gate, `${gate}-retire`] : [resource],
        );
        if ([stmt.Action].flat().includes("events:DescribeRule"))
          return {
            ...stmt,
            Action: [stmt.Action]
              .flat()
              .filter((action) => action !== "events:DescribeRule" && !FUSE_CLOCK_ACTIONS.includes(action ?? "")),
            Resource: expanded.filter(
              (resource) => resource !== ruleArn && resource !== fuseResource && resource !== fuseClockResource,
            ),
          };
        return expanded.length === resources.length ? stmt : { ...stmt, Resource: expanded };
      })
      .map((stmt) => {
        const claims = [stmt.Resource].flat();
        return stmt.Action === "s3:GetObject" &&
          claims.length === 1 &&
          typeof claims[0] === "string" &&
          claims[0].endsWith("/claims/*")
          ? {
              ...stmt,
              Resource: ["applied", "attempts", "configurations", "member-pending"].map((prefix) =>
                (claims[0] as string).replace("/claims/*", `/claims/${prefix}/*`),
              ),
            }
          : stmt;
      });
    expect(canon(boundaryAllows)).toEqual(canon(allows(before)));
    const flatAllows = allows(applierBoundary(built));
    const pair = (action: string, resource: string) =>
      flatAllows.some(
        (s) =>
          [s.Action].flat().includes(action) &&
          [s.Resource].flat().includes(resource) &&
          appliesToResource(action, resource),
      );
    expect(
      pair(
        "cloudformation:UpdateStackInstances",
        "arn:aws:cloudformation:eu-central-1:111111111111:stackset/wardensec-member-defend:*",
      ),
    ).toBe(true);
    expect(pair("s3:PutObject", "arn:aws:s3:::wardensec-apply-111111111111-eu-central-1-abcdefgh/claims/*")).toBe(true);
    expect(pair("s3:ListBucketVersions", "arn:aws:s3:::wardensec-signed-111111111111-abcdefgh")).toBe(true);
    expect(pair("iam:TagRole", "arn:aws:iam::111111111111:role/Wardensec-Deploy")).toBe(true);
    expect(pair("events:DescribeRule", `arn:aws:events:*:${ACCOUNT}:rule/wardensec-trail*`)).toBe(true);
  });

  // Every condition entry the boundary carried before the identity split is carried by the boundary now, on
  // the same action and resource. The entries are walked from the pre-split fixture, not listed by hand, so a
  // condition traded away for size again fails here by name.
  it.each(["eks", "ecs"] as const)(
    "carries every pre-split boundary condition in the boundary itself (%s)",
    (Hosting) => {
      const built = prior({ Hosting });
      const before = onMainBoundary({ Hosting });
      const entries = (policy: IamPolicy): string[] =>
        statements(policy).flatMap((s) =>
          Object.entries(s.Condition ?? {}).flatMap(([operator, keys]) =>
            Object.entries(keys as Record<string, unknown>).flatMap(([key, value]) =>
              [s.Action]
                .flat()
                .flatMap((action) =>
                  [s.Resource]
                    .flat()
                    .map((resource) => `${action} on ${resource}: ${operator} ${key}=${JSON.stringify(value)}`),
                ),
            ),
          ),
        );
      // The fuse's own statement and its attach suffix and pattern are additions, not trades, so they leave first.
      const boundary = applierBoundary(built);
      const held = new Set(entries({ ...boundary, Statement: statements(boundary).map(withoutFuse) }));
      const wanted = entries(before);
      expect(wanted.length).toBeGreaterThan(0);
      const policy = `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${Hosting === "ecs" ? "Ecs-" : ""}`;
      const attachScope = ["iam:AttachRolePolicy", "iam:DetachRolePolicy"].map(
        (action) => `${action} on ${role("Wardensec-Deploy")}: ArnLike iam:PolicyARN=`,
      );
      expect(wanted.filter((entry) => !held.has(entry))).toEqual(
        attachScope.map((scope) => scope + JSON.stringify(`${policy}?`)),
      );
      for (const scope of attachScope) expect(held.has(scope + JSON.stringify(`${policy}*`))).toBe(true);
    },
  );

  it.each(modes)(
    "preserves the boundary's other effective permissions pair for pair ($Hosting $DeployRoleSuffix)",
    (params) => {
      const { Hosting } = params;
      const built = render(params);
      const beforeHeld = applierHeld(regionalPrior(params));
      const before = beforeHeld.boundary;
      const direct = applierHeld(built);
      const read = reader(built);
      const held: Held = {
        identity: [...direct.identity, read],
        boundary: { ...direct.boundary, Statement: [...statements(direct.boundary), ...statements(read)] },
      };
      const [inline] = props(built, "ApplierRole").Policies as unknown as readonly { PolicyDocument: IamPolicy }[];
      if (!inline) throw new Error("missing inline policy");
      const pins = props(built, "ApplierArtifactPins").PolicyDocument as unknown as IamPolicy;
      const admitted: Record<string, string | string[]> = {
        ...context,
        "aws:ResourceTag/wardensec:member-executor": INSTALL,
        "aws:ResourceTag/wardensec:install": INSTALL,
        "aws:RequestTag/wardensec:install": INSTALL,
        "cloudformation:TargetRegion": [REGION],
        "iam:PassedToService": "cloudformation.amazonaws.com",
        "iam:PolicyARN": `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${Hosting === "ecs" ? "Ecs-" : ""}1`,
        "aws:TagKeys": ["wardensec:window:open"],
        "s3:prefix": "signed/wardensec-signer/",
        "s3:if-none-match": "*",
        "lambda:SourceFunctionArn": `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-applier`,
      };
      const contexts: Record<string, string | string[]>[] = [
        admitted,
        {},
        { ...admitted, "iam:PolicyARN": `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-7` },
        {
          ...admitted,
          "iam:PolicyARN": `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${Hosting === "ecs" ? "" : "Ecs-"}1`,
        },
        { ...admitted, "aws:TagKeys": ["other"] },
        { ...admitted, "cloudformation:TargetRegion": ["eu-west-1"] },
        { ...admitted, "aws:ResourceTag/wardensec:member-executor": "other" },
        { ...admitted, "aws:ResourceTag/wardensec:install": "other" },
        { ...admitted, "s3:prefix": "signed/other/" },
        { ...admitted, "s3:if-none-match": "etag" },
        { ...admitted, "iam:PassedToService": "ec2.amazonaws.com" },
        { ...admitted, "lambda:SourceFunctionArn": `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-other` },
        { ...admitted, "cloudformation:TemplateUrl": "https://example.test/template" },
        { ...admitted, "cloudformation:ChangeSetName": "other-change" },
        { ...admitted, "cloudformation:RoleArn": role("Other") },
      ];
      const grantPolicies = ["ApplierGrants", "ApplierReadGrants"].map(
        (id) => props(built, id).PolicyDocument as unknown as IamPolicy,
      );
      const actions = new Set<string>([
        ...actionsOf(before),
        ...beforeHeld.identity.flatMap(actionsOf),
        ...actionsOf(read),
        ...grantPolicies.flatMap(actionsOf),
        ...actionsOf(applierBoundary(built)),
        ...actionsOf(pins),
        "s3:DeleteObject",
        "s3:PutBucketPolicy",
        "iam:CreateRole",
        "cloudformation:DeleteStack",
        "cloudformation:UpdateStack",
        "lambda:InvokeFunction",
        "sts:AssumeRole",
      ]);
      const concretize = (pattern: string) =>
        pattern.replaceAll("${aws:RequestedRegion}", REGION).replaceAll("*", "fixture").replaceAll("?", "1");
      const patterns = new Set([
        ...resourcesOf(before),
        ...beforeHeld.identity.flatMap(resourcesOf),
        ...resourcesOf(read),
        ...resourcesOf(applierBoundary(built)),
        ...grantPolicies.flatMap(resourcesOf),
      ]);
      const probes = new Set<string>([
        `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/unrelated/id`,
        `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-applier/id`,
        `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-addressx/id`,
        `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/other-proposal/id`,
        `arn:aws:s3:::foreign-bucket/object`,
        `arn:aws:iam::${ACCOUNT}:role/Wardensec-Other`,
        `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-other`,
        `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-notice`,
      ]);
      for (const pattern of patterns) {
        const arn = concretize(pattern);
        probes.add(arn);
        if (arn.includes(ACCOUNT)) probes.add(arn.replace(ACCOUNT, STRANGER));
        if (arn.includes(`:${REGION}:`)) probes.add(arn.replace(`:${REGION}:`, ":us-west-2:"));
      }
      // Actions no conditioned statement names can only change verdict under the source-function deny, so they are
      // compared under three contexts; conditioned actions under every broken-key context.
      const conditionedActions = new Set(
        [before, applierBoundary(built), pins, inline.PolicyDocument, ...grantPolicies]
          .flatMap(statements)
          .filter(({ Condition }) => Condition !== undefined)
          .flatMap(({ Action }) => Action ?? []),
      );
      const mismatches: string[] = [];
      let allowed = 0;
      for (const action of actions) {
        if (action === "*" || action.startsWith("logs:") || action === "sts:AssumeRole") continue;
        const heldContexts = contexts
          .map((heldContext, index) => ({ heldContext, index }))
          .filter(({ index }) => conditionedActions.has(action) || index <= 1 || index === 11);
        for (const resource of probes) {
          for (const { heldContext, index } of heldContexts) {
            const previous = effective(beforeHeld, action, resource, heldContext);
            const current = effective(held, action, resource, heldContext);
            if (previous === "allow") allowed++;
            if (current !== previous)
              mismatches.push(`${action} on ${resource} ctx${index}: main=${previous} now=${current}`);
          }
        }
      }
      expect(allowed).toBeGreaterThan(100);
      expect(mismatches).toEqual([]);
    },
    // Evaluate both policies for every action, resource and context under the original test budget.
    45_000,
  );

  it("distinguishes a missing receipt only in this install's exact applier journal", () => {
    const boundary = props(render(), "ApplierBoundary").PolicyDocument as unknown as IamPolicy;
    const bucket = `arn:${P}:s3:::wardensec-apply-${ACCOUNT}-${REGION}-${INSTALL}`;
    const allowed = (action: string, resource: string) =>
      evaluateIam({ identity: [ANY], boundary }, { principal, action, resource }).verdict;
    expect(allowed("s3:ListBucket", bucket)).toBe("allow");
    for (const other of [
      bucket.replace(ACCOUNT, "444455556666"),
      bucket.replace(INSTALL, "bcdefghi"),
      bucket.replace(REGION, "us-west-2"),
    ])
      expect(allowed("s3:ListBucket", other)).toBe("implicit deny");
    for (const action of ["s3:GetObject", "s3:GetObjectVersion", "s3:DeleteObject"])
      expect(allowed(action, `${bucket}/arbitrary-object`)).toBe("implicit deny");
    expect(allowed("s3:ListBucketVersions", bucket)).toBe("implicit deny");
  });

  it("keeps the fresh applier's version reads and immutable write scope exact after boundary compaction", () => {
    const built = render({ DeployJournalVersion: "initial", DeployRoleSuffix: "V2" });
    const boundary = props(built, "ApplierBoundary").PolicyDocument as unknown as IamPolicy;
    const identity = ["ApplierReadGrants", "ApplierGrants", "ApplierArtifactPins"].map(
      (name) => props(built, name).PolicyDocument as unknown as IamPolicy,
    );
    const check = (action: string, resource: string) =>
      evaluateIam(
        {
          identity: [...identity, reader(built)],
          boundary: { ...boundary, Statement: [...statements(boundary), ...statements(reader(built))] },
        },
        { principal, action, resource },
      ).verdict;
    const release = `arn:${P}:s3:::${BUCKET}`;
    expect(check("s3:GetObjectVersion", `${release}/releases/version/wardensec-verifier.zip`)).toBe("allow");
    expect(check("s3:GetObjectVersion", `${release}/releases/version/wardensec-advisories.zip`)).toBe("implicit deny");
    expect(check("s3:GetObjectVersion", `${release}/deploy-window.json`)).toBe("allow");
    expect(check("s3:PutObject", `${release}/gate/window-receipts/${"a".repeat(64)}`)).toBe("allow");
    expect(check("s3:PutObject", `${release}/gate/other/${"a".repeat(64)}`)).toBe("implicit deny");
    expect(check("s3:DeleteObjectVersion", `${release}/gate/window-receipts/${"a".repeat(64)}`)).toBe("implicit deny");
  });

  it("reads only the Gate and retirement aliases before an ECS runtime write", () => {
    const boundary = props(render(), "ApplierBoundary").PolicyDocument as unknown as IamPolicy;
    const prefix = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:`;
    for (const action of ["lambda:GetAlias", "lambda:ListVersionsByFunction"]) {
      for (const name of ["wardensec-gate", "wardensec-gate-retire"])
        expect(evaluateIam({ identity: [ANY], boundary }, { principal, action, resource: prefix + name }).verdict).toBe(
          "allow",
        );
      expect(
        evaluateIam({ identity: [ANY], boundary }, { principal, action, resource: prefix + "wardensec-other" }).verdict,
      ).toBe("implicit deny");
    }
  });

  it("allows the applier to read subscriptions on the install's Pager topic alone", () => {
    const boundary = reader(render());
    const pager = `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`;
    const check = (action: string, resource: string) =>
      evaluateIam({ identity: [ANY], boundary }, { principal, action, resource }).verdict;
    expect(check("sns:ListSubscriptionsByTopic", pager)).toBe("allow");
    expect(check("sns:ListSubscriptionsByTopic", pager.replace(":wardensec-pager", ":wardensec-notice"))).toBe(
      "implicit deny",
    );
    expect(check("sns:ListSubscriptionsByTopic", pager.replace(ACCOUNT, "444455556666"))).toBe("implicit deny");
    expect(check("sns:ListSubscriptionsByTopic", pager.replace(REGION, "ap-southeast-4"))).toBe("implicit deny");
    for (const action of [
      "sns:Publish",
      "sns:Subscribe",
      "sns:Unsubscribe",
      "sns:GetSubscriptionAttributes",
      "sns:SetTopicAttributes",
    ])
      expect(check(action, pager)).toBe("implicit deny");
  });

  it("updates only a member StackSet admitted to this install in its home Region", () => {
    const heldSet = applierHeld(render());
    const resource = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stackset/wardensec-member-defend:id`;
    const held = { "aws:ResourceTag/wardensec:member-executor": INSTALL, "cloudformation:TargetRegion": [REGION] };
    const check = (context: typeof held, action = "cloudformation:UpdateStackInstances") =>
      evaluateIam(
        { identity: [...heldSet.identity], boundary: heldSet.boundary },
        { principal, action, resource, context },
      ).verdict;
    expect(check(held)).toBe("allow");
    expect(check({ ...held, "aws:ResourceTag/wardensec:member-executor": "other" })).toBe("implicit deny");
    expect(check({ ...held, "cloudformation:TargetRegion": ["eu-west-1"] })).toBe("implicit deny");
    expect(check(held, "cloudformation:UpdateStackSet")).toBe("implicit deny");
  });

  it("requires the regional audit install tag on proposal and execution", () => {
    const built = render();
    const boundary = props(built, "ApplierBoundary").PolicyDocument as unknown as IamPolicy;
    const pins = props(built, "ApplierArtifactPins").PolicyDocument as unknown as IamPolicy;
    const [inline] = props(built, "ApplierRole").Policies as unknown as readonly { PolicyDocument: IamPolicy }[];
    if (!inline) throw new Error("the regional audit ownership policy is missing");
    const region = "us-west-2";
    const resource = `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/wardensec-member-audit-${region}/id`;
    const fixed = {
      ...context,
      "cloudformation:TemplateUrl": location.replace("/wardensec-gate/", "/wardensec-member/"),
      "aws:RequestedRegion": region,
    };
    for (const [verb, tag] of [
      ["CreateChangeSet", "aws:RequestTag/wardensec:install"],
      ["ExecuteChangeSet", "aws:ResourceTag/wardensec:install"],
      ["DeleteChangeSet", "aws:ResourceTag/wardensec:install"],
      ["ContinueUpdateRollback", "aws:ResourceTag/wardensec:install"],
      ["SetStackPolicy", "aws:ResourceTag/wardensec:install"],
    ] as const) {
      const check = (extra: Record<string, string>) =>
        evaluateIam(
          { identity: [ANY, pins, inline.PolicyDocument], boundary },
          { principal, action: `cloudformation:${verb}`, resource, context: { ...fixed, ...extra } },
        ).verdict;
      expect(check({ [tag]: INSTALL }), verb).toBe("allow");
      expect(check({ [tag]: "other" }), verb).toBe("explicit deny");
      expect(check({}), verb).toBe("explicit deny");
    }
  });

  it("denies unpinned changes even with an independent broad identity allow", () => {
    const boundary = props(render(), "ApplierBoundary").PolicyDocument as unknown as IamPolicy;
    const pins = props(render(), "ApplierArtifactPins").PolicyDocument as unknown as IamPolicy;
    const check = (held: Record<string, string>, resource = changeSet) =>
      evaluateIam(
        { identity: [ANY, pins], boundary },
        { principal, action: "cloudformation:CreateChangeSet", resource, context: held },
      ).verdict;
    expect(check(context)).toBe("allow");
    expect(check({ ...context, "cloudformation:TemplateUrl": "https://example.test/template" })).toBe("explicit deny");
    expect(check({ ...context, "cloudformation:RoleArn": role("Other") })).toBe("explicit deny");
    expect(check({ ...context, "cloudformation:ChangeSetName": "wd-gate-old" })).toBe("explicit deny");
    expect(check({ ...context, "cloudformation:ImportResourceTypes": "AWS::IAM::Role" })).toBe("explicit deny");
    const { "cloudformation:RoleArn": _role, ...noRole } = context;
    expect(check(noRole)).toBe("explicit deny");
    const { "cloudformation:TemplateUrl": _, ...inline } = context;
    expect(check(inline)).toBe("explicit deny");
    const hub = changeSet.replace("wardensec-gate", "wardensec-hub");
    expect(check(context, hub)).toBe("explicit deny");
    const hubContext = {
      ...context,
      "cloudformation:TemplateUrl": location.replace("/wardensec-gate/", "/wardensec-hub/"),
    };
    expect(check(hubContext, hub)).toBe("allow");
    expect(check(hubContext)).toBe("explicit deny");
    for (const stack of [
      "wardensec-cluster",
      "wardensec-ecs",
      "wardensec-edge",
      "wardensec-defend",
      "wardensec-address",
      "wardensec-org",
    ]) {
      const target = changeSet.replace("wardensec-gate", stack);
      const match = { ...context, "cloudformation:TemplateUrl": location.replace("/wardensec-gate/", `/${stack}/`) };
      expect(check(match, target)).toBe("allow");
      expect(check(context, target)).toBe("explicit deny");
    }
    for (const [region, stack, file] of [
      ["us-east-1", "wardensec-hub-global", "wardensec-hub-global"],
      ["us-west-2", "wardensec-defend-cluster-resident", "wardensec-defend-cluster"],
      ["us-west-2", "wardensec-member-audit-us-west-2", "wardensec-member"],
    ] as const) {
      const target = changeSet.replace(REGION, region).replace("wardensec-gate", stack);
      const match = {
        ...context,
        "aws:RequestedRegion": region,
        "cloudformation:TemplateUrl": location.replace("/wardensec-gate/", `/${file}/`),
      };
      expect(check(match, target)).toBe("allow");
      expect(check({ ...match, "cloudformation:TemplateUrl": location }, target)).toBe("explicit deny");
    }
  });

  it("protects the applier function, execution role and boundary from Deploy", () => {
    const boundary = props(render(), "DeployBoundary").PolicyDocument as unknown as IamPolicy;
    for (const [action, resource] of [
      ["lambda:UpdateFunctionCode", `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-applier`],
      ["iam:UpdateAssumeRolePolicy", principal],
      ["iam:CreatePolicyVersion", `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Boundary-Applier`],
      ["cloudformation:DeleteStack", `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-applier/id`],
      ["cloudformation:UpdateStack", `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-applier/id`],
    ] as const) {
      expect(evaluateIam({ identity: [ANY], boundary }, { principal: DEPLOY, action, resource }).verdict).toBe(
        "explicit deny",
      );
    }
    const applier = props(render(), "ApplierBoundary").PolicyDocument as unknown as IamPolicy;
    expect(
      evaluateIam(
        { identity: [ANY], boundary: applier },
        {
          principal,
          action: "cloudformation:DeleteStack",
          resource: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-applier/id`,
        },
      ).verdict,
    ).toBe("explicit deny");
  });
});

describe("parameters and outputs", () => {
  const baseParameters = baseTemplate.Parameters as Record<string, CfnObject>;
  const storeParameters = storeTemplate.Parameters as Record<string, CfnObject>;
  // The two stacks' parameters: a name means the same thing in both (the store takes the base's values).
  const parameters = { ...storeParameters, ...baseParameters };

  it("takes exactly the parameters of 3.11.1, the bootstrap's in the release store, each with a class in params.json", () => {
    expect(Object.keys(baseParameters).sort()).toEqual(
      [
        "ApprovedEksAuditLogGroupArn",
        "ApprovedEksNetwork",
        "ApprovedTrailLogGroupArn",
        "ConsoleHostname",
        "DefendProduct",
        "DeployJournalVersion",
        "ExistingPublicZoneId",
        "PublicZoneName",
        "SbomSourceAccount",
        "SigningHostname",
        "GitHubOidcProviderArn",
        "Hosting",
        "InstallId",
        "InstallerClusterName",
        "InstallerMfaWindow",
        "InstallerPrincipals",
        "InstallerTrust",
        "NodeRoleArn",
        "OperatorPermissionSets",
        "OperatorRoles",
        "OrgId",
        "PermissionSetName",
        "PolicyCheckSubjects",
      ].sort(),
    );
    expect(Object.keys(storeParameters).sort()).toEqual(
      [
        "BootstrapPrincipalArn",
        "DeployRoleSuffix",
        "GateTemplateSha256",
        "GateZipSha256",
        "InstallId",
        "NodeRoleArn",
        "Retiring",
      ].sort(),
    );
    for (const k of ["InstallId", "NodeRoleArn"]) {
      expect(storeParameters[k]?.AllowedPattern, k).toEqual(baseParameters[k]?.AllowedPattern);
      expect(storeParameters[k]?.Default, k).toEqual(baseParameters[k]?.Default);
    }
    for (const [name, t] of [
      ["wardensec-base.yaml", baseParameters],
      ["wardensec-release.yaml", storeParameters],
    ] as const) {
      const bytes = readFileSync(`${ROOT}/infra/cloudformation/${name}`);
      const body = JSON.parse(paramsJson([{ name, bytes }]).toString("utf8"));
      expect(Object.keys(body.templates[name]).sort(), name).toEqual(Object.keys(t).sort());
    }
  });

  it("classes each parameter by who chooses it: the gate's reads, or a person's signed choice", () => {
    const want: Record<string, [string, string]> = {
      InstallId: ["derived", "neutral"],
      OrgId: ["derived", "neutral"],
      GateZipSha256: ["derived", "widens"],
      GateTemplateSha256: ["derived", "widens"],
      InstallerTrust: ["keeper", "widens"],
      InstallerClusterName: ["derived", "widens"],
      InstallerMfaWindow: ["derived", "widens"],
      InstallerPrincipals: ["keeper", "widens"],
      PermissionSetName: ["keeper", "widens"],
      BootstrapPrincipalArn: ["keeper", "widens"],
      NodeRoleArn: ["keeper", "widens"],
      Retiring: ["derived", "widens"],
      OperatorRoles: ["keeper", "widens"],
      OperatorPermissionSets: ["keeper", "widens"],
      PolicyCheckSubjects: ["keeper", "widens"],
      GitHubOidcProviderArn: ["keeper", "widens"],
    };
    for (const [name, [cls, effect]] of Object.entries(want)) {
      const c = classify(name);
      expect([c?.class, c?.effect], name).toEqual([cls, effect]);
      expect(c?.ahead, `${name} is carried now, not declared ahead`).toBeUndefined();
    }
  });

  it("holds InstallId to the install-id alphabet and length, with no default", () => {
    expect(parameters.InstallId?.AllowedPattern).toBe("^[a-z2-7]{8}$");
    expect(parameters.InstallId?.Default).toBeUndefined();
    const re = new RegExp(String(parameters.InstallId?.AllowedPattern));
    for (const ok of ["abcdefgh", "a2b3c4d7"]) expect(re.test(ok), ok).toBe(true);
    for (const bad of ["abcdefg", "abcdefghi", "ABCDEFGH", "abcdefg1", "abcdefg8"])
      expect(re.test(bad), bad).toBe(false);
  });

  it("lets OrgId be empty, so a single account is a complete install", () => {
    for (const name of ["OrgId", "NodeRoleArn", "BootstrapPrincipalArn", "PermissionSetName"]) {
      expect(parameters[name]?.Default, name).toBe("");
      expect(new RegExp(String(parameters[name]?.AllowedPattern)).test(""), name).toBe(true);
    }
    const org = new RegExp(String(parameters.OrgId?.AllowedPattern));
    expect(org.test("o-abcdefghij")).toBe(true);
    expect(org.test("r-abcd")).toBe(false);
  });

  it("offers the three installer trust shapes and no default among them", () => {
    expect(parameters.InstallerTrust?.AllowedValues).toEqual(["iam-user-mfa", "identity-center", "role"]);
    expect(parameters.InstallerTrust?.Default).toBeUndefined();
    expect(parameters.GateZipSha256?.AllowedPattern).toBe("^[0-9a-f]{64}$");
    expect(parameters.GateTemplateSha256?.AllowedPattern).toBe("^[0-9a-f]{64}$");
    expect(parameters.GateTemplateSha256?.Default).toBeUndefined();
  });

  it("outputs InstallId as given, beside the release store's names and the two roles", () => {
    const outputs = baseTemplate.Outputs as Record<string, CfnObject>;
    expect(Object.keys(outputs).sort()).toEqual(
      [
        "ApprovedEksAuditLogGroupArn",
        "ApprovedPublicZoneId",
        "ApprovedTrailLogGroupArn",
        "CreatedPublicZoneId",
        "DefendProduct",
        "EdgeClientId",
        "EdgeDomain",
        "EdgeUserPoolArn",
        "EdgeUserPoolId",
        "ExistingPublicZoneId",
        "LedgerKeyArn",
        "OwnVpcId",
        "PublicZoneName",
        "PublicZoneNameServers",
        "SbomKeyArn",
        "SbomSourceAccount",
        "SecretsKeyArn",
        "ChartRepositoryUri",
        "DeployRoleArn",
        "ImageRepositoryUri",
        "InstallId",
        "DeployWindowProtocol",
        "InstallerRoleArn",
        "IacDeployRoleArn",
        "AnalystRoleArn",
        "OperatorRoleArn",
        "PolicyCheckRoleArn",
        "ReleaseBucketName",
      ].sort(),
    );
    expect(outputs.InstallId?.Value).toEqual({ Ref: "InstallId" });
    expect(
      Object.fromEntries(
        Object.entries(outputs)
          .filter(([, o]) => o.Export)
          .map(([k, o]) => [k, o.Export]),
      ),
    ).toEqual({
      SbomKeyArn: { Name: "wardensec-base-sbom-key" },
      CreatedPublicZoneId: { Name: "wardensec-base-public-zone-id" },
      PublicZoneNameServers: { Name: "wardensec-base-public-zone-servers" },
    });
    // The release store's names, fixed by InstallId, said here as the store itself says them.
    // A CloudFormation ${...} reference, written apart so it reads as CloudFormation's and not a template literal's.
    const ref = (name: string) => ["$", `{${name}}`].join("");
    expect(outputs.ReleaseBucketName?.Value).toEqual({
      "Fn::Sub": `wardensec-release-${ref("AWS::AccountId")}-${ref("InstallId")}`,
    });
    const store = storeTemplate.Outputs as Record<string, CfnObject>;
    expect(Object.keys(store).sort()).toEqual([
      "ChartRepositoryUri",
      "DeployWindowProtocol",
      "ImageRepositoryUri",
      "ReleaseBucketName",
    ]);
    const names = new Map(
      templateNames(STORE, { installId: INSTALL, account: ACCOUNT, region: REGION, stackId: DEFAULT_STACK_ID }).map(
        (n) => [n.logicalId, n.name],
      ),
    );
    const sub = (k: string) =>
      String(((outputs[k] as CfnObject).Value as { "Fn::Sub": string })["Fn::Sub"])
        .replace(ref("AWS::AccountId"), ACCOUNT)
        .replace(ref("AWS::Region"), REGION)
        .replace(ref("AWS::URLSuffix"), "amazonaws.com")
        .replace(ref("InstallId"), INSTALL);
    expect(sub("ReleaseBucketName")).toBe(names.get("ReleaseBucket"));
    expect(sub("ImageRepositoryUri")).toBe(
      `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/${names.get("ImageRepository")}`,
    );
    expect(sub("ChartRepositoryUri")).toBe(
      `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/${names.get("ChartRepository")}`,
    );
  });
});

describe("names", () => {
  const names = (installId: string) =>
    new Map(
      [BASE, STORE]
        .flatMap((t) => templateNames(t, { installId, account: ACCOUNT, region: REGION, stackId: DEFAULT_STACK_ID }))
        .map((n) => [n.logicalId, n]),
    );
  const first = names(INSTALL);
  const second = names("stuvwxyz");

  it("names the release store with InstallId, and every survivor moves with the install", () => {
    expect(first.get("ReleaseBucket")?.name).toBe(BUCKET);
    expect(first.get("ImageRepository")?.name).toBe(`wardensec/${INSTALL}/wardensec`);
    expect(first.get("ChartRepository")?.name).toBe(`wardensec/${INSTALL}/charts/wardensec`);
    for (const id of ["ReleaseBucket", "ImageRepository", "ChartRepository"]) {
      expect(first.get(id)?.survives, id).toBe(true);
      expect(second.get(id)?.name, id).not.toBe(first.get(id)?.name);
    }
  });

  it.each(["ecs", "eks"])("creates the export key, read grant and export together only on opt-in (%s)", (Hosting) => {
    const declarations = section(baseTemplate, "Parameters");
    expect(declarations.SbomSourceAccount).toMatchObject({ Default: "" });
    for (const source of ["", ACCOUNT, STRANGER]) {
      const params = { Hosting, SbomSourceAccount: source };
      const created = made(params);
      for (const name of ["SbomKey", "SbomReadPolicy"]) expect(name in created, name).toBe(!!source);
      const outputs = section(baseTemplate, "Outputs");
      for (const name of ["SbomKeyArn", "SbomSourceAccount"])
        expect(outputs[name]).toMatchObject({ Condition: "HasExport" });
      expect(mapFor(params).conditions.HasExport).toBe(!!source);
      if (source)
        expect(JSON.stringify(props(created, "SbomKey").KeyPolicy)).toContain(`"aws:SourceAccount":"${source}"`);
    }
  });

  it("gives every IAM name the Wardensec- prefix and keeps it fixed", () => {
    expect(first.get("InstallerRole")?.name).toBe("Wardensec-Installer");
    expect(first.get("DeployRole")?.name).toBe("Wardensec-Deploy");
    expect(first.get("InstallerBoundary")?.name).toBe("Wardensec-Boundary-Installer");
    for (const n of first.values()) {
      if (!n.type.startsWith("AWS::IAM::")) continue;
      const readerNames: Record<string, string> = {
        GateMeasurementRole: "IAM",
        GateMeasurementPolicy: "InventoryRead",
        GateMeasurementBoundary: "InventoryBoundary",
      };
      if (Object.hasOwn(readerNames, n.logicalId)) {
        expect(n.name).toBe(readerNames[n.logicalId]);
        const r = resources[n.logicalId];
        if (!r) throw new Error(n.logicalId);
        expect(
          n.logicalId === "GateMeasurementRole"
            ? (r.Properties as CfnObject).Description
            : (r.Metadata as CfnObject).Name,
        ).toMatch(/^Warden ?[Ii]nventory/);
        expect((resources[n.logicalId]?.Properties as CfnObject | undefined)?.Path).toBe("/wardensec/");
        expect(second.get(n.logicalId)?.name).toBe(n.name);
        continue;
      }
      if (OPERATOR_ROLES.has(n.logicalId)) {
        expect(n.name.startsWith("wardensec-"), n.logicalId).toBe(true);
        expect(n.name.startsWith("Wardensec-"), n.logicalId).toBe(false);
        expect(Object.values(OPERATOR_ROLE_DEFAULTS), n.logicalId).toContain(n.name);
        continue;
      }
      if (n.logicalId === "FenceDenyPolicy") {
        expect(n.name).toBe(`Wardensec-Defend-Fence-${INSTALL}`);
        expect(second.get(n.logicalId)?.name).toBe("Wardensec-Defend-Fence-stuvwxyz");
        continue;
      }
      expect(n.name.startsWith("Wardensec-"), n.logicalId).toBe(true);
      expect(second.get(n.logicalId)?.name, n.logicalId).toBe(n.name);
    }
  });

  it("fits each name in AWS's length", () => {
    for (const n of first.values()) expect(n.name.length, n.logicalId).toBeLessThanOrEqual(n.limit);
  });
});

describe("the release store", () => {
  // CloudFormation empties the repositories on the stack's delete only once Retiring is yes: an update as
  // Wardensec-Deploy, which only warden uninstall of an install that never reached genesis makes (it has no
  // decommission, so no retire function may empty them).
  it("is deleted with the stack, never retained, and CloudFormation empties it only once it is retiring", () => {
    for (const id of ["ReleaseBucket", "ImageRepository", "ChartRepository"]) {
      expect(resources[id]?.DeletionPolicy, id).toBe("Delete");
      expect(resources[id]?.UpdateReplacePolicy, id).toBe("Delete");
    }
    const t = storeTemplate as unknown as {
      Parameters: Record<string, CfnObject>;
      Conditions: Record<string, unknown>;
    };
    expect(t.Parameters.Retiring).toMatchObject({ Default: "no", AllowedValues: ["no", "yes"] });
    expect(t.Conditions.IsRetiring).toEqual({ "Fn::Equals": [{ Ref: "Retiring" }, "yes"] });
    for (const id of ["ImageRepository", "ChartRepository"]) {
      const p = resources[id]?.Properties as CfnObject;
      expect(p.EmptyOnDelete, id).toEqual({ "Fn::If": ["IsRetiring", true, false] });
      expect(p.ImageTagMutability, id).toBe("IMMUTABLE");
      expect(p.EncryptionConfiguration, id).toEqual({ EncryptionType: "AES256" });
    }
  });

  it("is versioned, private, owner-enforced and encrypted with S3's own keys", () => {
    const p = resources.ReleaseBucket?.Properties as CfnObject;
    expect(p.VersioningConfiguration).toEqual({ Status: "Enabled" });
    expect(p.PublicAccessBlockConfiguration).toEqual({
      BlockPublicAcls: true,
      BlockPublicPolicy: true,
      IgnorePublicAcls: true,
      RestrictPublicBuckets: true,
    });
    expect(p.OwnershipControls).toEqual({ Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] });
    expect(p.BucketEncryption).toEqual({
      ServerSideEncryptionConfiguration: [{ ServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" } }],
    });
  });

  it("is delivered inline: canonical, within the inline limit with its headroom, and free of refused constructs", () => {
    // A01 sends the released bytes, which ship without whole-line comments (tools/release/shipped.ts).
    const bytes = shippedTemplate(readFileSync(`${ROOT}/${FILE}`));
    expect(bytes.length, `${INLINE_TEMPLATE_MAX - bytes.length} bytes of headroom`).toBeLessThanOrEqual(
      INLINE_TEMPLATE_MAX - INLINE_HEADROOM,
    );
    expect(templateShape(bytes)).toEqual([]);
    expect(deliveryOf("wardensec-base.yaml")).toEqual(["inline"]);
  });
});

describe("the release bucket policy, asked as AWS would answer", () => {
  it("names the release bucket writers and their prefixes on the load card", () => {
    const policy = bucketPolicy();
    const puts = policy.Statement.filter((s) => s.Action === "s3:PutObject");
    const prefixes = puts.find((s) => s.Sid === "SixPrefixesOnly")?.NotResource;
    expect(Array.isArray(prefixes)).toBe(true);
    const principals = puts.flatMap((s) => s.Condition?.ArnNotEquals?.["aws:PrincipalArn"] ?? []);
    const writers = [...new Set(principals)].map((arn) => {
      const writable = (prefixes as readonly string[])
        .map((resource) => resource.slice(obj("").length, -1))
        .filter((prefix) => ask(put(arn, prefix + HEX)).verdict === "allow");
      return `${arn.split("/").pop()} writes ${writable.join(", ")}.`;
    });
    expect(A03.cardNotes).toContain(`Release bucket writers: ${writers.join(" ")}`);
    const bootstrap = bucketPolicy({ BootstrapPrincipalArn: BOOTSTRAP }).Statement.find(
      (s) => s.Condition?.ArnEquals?.["aws:PrincipalArn"] === BOOTSTRAP && s.Action === "s3:PutObject",
    );
    expect(bootstrap?.NotResource).toEqual([
      obj("deploy-window.json"),
      obj(`sha256/${GATE_ZIP}`),
      obj(`sha256/${GATE_TEMPLATE}`),
    ]);
    expect(A03.cardNotes).toContain(
      "When configured, the bootstrap principal can write only the install service's zip and template under sha256/, each at its configured hash.",
    );
  });

  it("lets the installer stock sha256/ and nobody else, and only without overwriting", () => {
    expect(ask(put(INSTALLER, `sha256/${HEX}`)).verdict).toBe("allow");
    expect(ask(put(ADMIN, `sha256/${HEX}`)).deniedBy).toContain("StockByInstaller");
    expect(ask(put(GATE, `sha256/${HEX}`)).deniedBy).toContain("StockByInstaller");
    const overwrite = put(INSTALLER, `sha256/${HEX}`);
    delete (overwrite.context as Record<string, string>)["s3:if-none-match"];
    expect(ask(overwrite).deniedBy).toContain("NeverOverwrite");
  });

  // the stock manifest lives at stock/<release_sha256>.txt, where the gate, the hands and the hub read it.
  it("lets the installer put the stock manifest under stock/ and nobody else, write-once", () => {
    const key = `stock/${HEX}.txt`;
    expect(ask(put(INSTALLER, key)).verdict).toBe("allow");
    expect(ask(put(ADMIN, key)).deniedBy).toContain("StockByInstaller");
    expect(ask(put(GATE, key)).deniedBy).toContain("StockByInstaller");
    const overwrite = put(INSTALLER, key);
    delete (overwrite.context as Record<string, string>)["s3:if-none-match"];
    expect(ask(overwrite).deniedBy).toContain("NeverOverwrite");
  });

  // the zips the hub loads by object version live at releases/<release>/<zip>, the installer's to put once.
  it("lets the installer put a release's zips under releases/ and nobody else, write-once", () => {
    const key = "releases/v1.0.0/wardensec-advisories.zip";
    expect(ask(put(INSTALLER, key)).verdict).toBe("allow");
    expect(ask(put(ADMIN, key)).deniedBy).toContain("StockByInstaller");
    expect(ask(put(GATE, key)).deniedBy).toContain("StockByInstaller");
    const overwrite = put(INSTALLER, key);
    delete (overwrite.context as Record<string, string>)["s3:if-none-match"];
    expect(ask(overwrite).deniedBy).toContain("NeverOverwrite");
  });

  // adds door/, the notary's; adds stock/, the stock manifest the gate's loadRelease reads; adds releases/ (this test's
  // subject changed from five prefixes to six with it).
  it("writes only under the six prefixes, and index/ only by the gate", () => {
    expect(ask(put(INSTALLER, "other/x")).deniedBy).toContain("SixPrefixesOnly");
    expect(ask(put(INSTALLER, "index/release")).deniedBy).toContain("IndexByGate");
    expect(ask(put(GATE, "index/release")).verdict).toBe("allow");
    expect(ask(put(ADMIN, "index/release")).deniedBy).toContain("IndexByGate");
  });

  it("lets only the gate write under gate/, whose derivations and own zip copy the gate trusts", () => {
    expect(ask(put(GATE, "gate/derived/x.json")).verdict).toBe("allow");
    for (const who of [INSTALLER, ADMIN])
      expect(ask(put(who, "gate/derived/x.json")).deniedBy).toContain("GatePrefixByGate");
    const on = { BootstrapPrincipalArn: BOOTSTRAP };
    expect(ask(put(BOOTSTRAP, "gate/0123456789abcdef/wardensec-gate.zip"), on).deniedBy).toContain("GatePrefixByGate");
  });

  it("protects original CREATE receipts as gate-only, write-once versions", () => {
    const key = `gate/create-receipts/${HEX}/execute.json`;
    const retire = role("Wardensec-Gate-Retire");
    expect(ask(put(GATE, key)).verdict).toBe("allow");
    for (const principal of [ADMIN, INSTALLER, retire])
      expect(ask(put(principal, key)).deniedBy).toContain("OnlyGateRecordsOriginalCreates");
    expect(ask(put(GATE, key, { "s3:if-none-match": "wrong" })).deniedBy).toContain("OriginalCreatesAreWriteOnce");
    for (const action of ["s3:DeleteObject", "s3:DeleteObjectVersion"]) {
      for (const principal of [ADMIN, INSTALLER, GATE, DEPLOY])
        expect(ask({ ...put(principal, key), action }).deniedBy).toContain("ProtectOriginalCreateVersions");
      expect(ask({ ...put(retire, key), action }).verdict).toBe("allow");
    }
  });

  // no gate/ prefix outside the gate's own and no version only a role ECS never made
  // may delete. The parked network review's prefix is the gate's like any other gate/ key, and the uninstall's retire
  // empties it.
  it("keeps no ECS review prefix: only the gate writes there, and retire may empty it", () => {
    for (const key of [`gate/ecs-review/plans/${HEX}.json`, "gate/ecs-review/0123456789abcdef/ecs-network-v1.yaml"]) {
      expect(ask(put(GATE, key)).verdict).toBe("allow");
      for (const writer of [ADMIN, INSTALLER, role("Wardensec-EcsBootstrap")])
        expect(ask(put(writer, key)).deniedBy).toContain("GatePrefixByGate");
      expect(ask({ ...put(role("Wardensec-Gate-Retire"), key), action: "s3:DeleteObjectVersion" }).verdict).toBe(
        "allow",
      );
    }
  });

  // The gate replaces gate/cluster.json with If-Match when EKS reports another endpoint or CA; were that replace
  // refused, the hands would keep dialling the stale cluster.
  it("lets the gate replace gate/cluster.json only conditionally and keeps other gate records write-once", () => {
    const ifMatch = (who: string, key: string) => {
      const r = put(who, key, { "s3:if-match": '"etag"' });
      delete (r.context as Record<string, string>)["s3:if-none-match"];
      return r;
    };
    expect(ask(put(GATE, "gate/cluster.json")).verdict).toBe("allow");
    expect(ask(ifMatch(GATE, "gate/cluster.json"))).toEqual({ verdict: "allow", deniedBy: [] });
    const bare = put(GATE, "gate/cluster.json");
    delete (bare.context as Record<string, string>)["s3:if-none-match"];
    expect(ask(bare).deniedBy).toEqual(["ClusterRecordConditional"]);
    for (const who of [INSTALLER, ADMIN])
      expect(ask(ifMatch(who, "gate/cluster.json")).deniedBy).toContain("GatePrefixByGate");
    for (const key of ["gate/derived/x.json", "gate/cluster.json.bak", "index/release", `sha256/${HEX}`])
      expect(ask(ifMatch(GATE, key)).deniedBy, key).toContain("NeverOverwrite");
  });

  it("allows the gate's page claims and outcomes under the active write-once release bucket policies", async () => {
    const foundation = loadTemplate(TEMPLATES.find((t) => t.name === "release-foundation") as Template);
    const foundationDoc = props(section(foundation, "Resources"), "ReleaseBucketPolicy").PolicyDocument as CfnValue;
    const policies = {
      release: bucketPolicy(),
      ...Object.fromEntries(
        ["sealed", "stocked"].map((stage) => {
          const map = mapFor({ ReleaseCustodyStage: stage, SetupCustodianArn: BOOTSTRAP });
          const rendered = normalise(foundationDoc, { ...map, conditions: evaluateConditions(foundation, map) });
          return [stage, rendered as unknown as Policy];
        }),
      ),
    };
    for (const [name, policy] of Object.entries(policies)) {
      for (const key of [
        "gate/derived/regional-audit-last-attempt/us-east-1.json",
        "gate/derived/observations/bootstrap-close.json",
      ]) {
        const first = put(GATE, key);
        const context = { "aws:SecureTransport": "true", "aws:PrincipalAccount": ACCOUNT };
        const update = { ...first, context: { ...context, "s3:if-match": '"prior"' } };
        expect(evaluate(policy, ANY, first, ACCOUNT).verdict, name).toBe("allow");
        expect(evaluate(policy, ANY, update, ACCOUNT).verdict, name).toBe("allow");
        expect(evaluate(policy, ANY, { ...first, context }, ACCOUNT).deniedBy, name).toContain(
          "ClusterRecordConditional",
        );
        expect(
          evaluate(policy, ANY, { ...update, resource: obj(key.replace("gate/derived/", "gate/other/")) }, ACCOUNT)
            .deniedBy,
          name,
        ).toContain("NeverOverwrite");
      }
    }
    const world = new WindowWorld(ACCOUNT);
    const sdk = journalSdk(world, REGION, INSTALL);
    const aws = recordingAws({
      ...sdk,
      "s3:PutObject": (input) => {
        const key = String(input.Key);
        const context: Record<string, string> = { "aws:SecureTransport": "true", "aws:PrincipalAccount": ACCOUNT };
        if (typeof input.IfNoneMatch === "string") context["s3:if-none-match"] = input.IfNoneMatch;
        if (typeof input.IfMatch === "string") context["s3:if-match"] = input.IfMatch;
        for (const [name, policy] of Object.entries(policies)) {
          const request = { ...put(GATE, key), context };
          expect(evaluate(policy, ANY, request, ACCOUNT), `${name} ${key}`).toEqual({
            verdict: "allow",
            deniedBy: [],
          });
          const overwrite = {
            ...request,
            context: { "aws:SecureTransport": "true", "aws:PrincipalAccount": ACCOUNT, "s3:if-match": '"prior"' },
          };
          expect(evaluate(policy, ANY, overwrite, ACCOUNT).deniedBy, `${name} ${key}`).toContain("NeverOverwrite");
        }
        expect(input.IfNoneMatch).toBe("*");
        expect(input.IfMatch).toBeUndefined();
        return sdk["s3:PutObject"](input);
      },
    });
    const journal = callerWindowJournal(aws, ACCOUNT, INSTALL, REGION);
    const receipt = "0123456789abcdef";
    const now = () => world.nowMs;
    const first = await journal.reserveSweepPage(receipt, now);
    if (typeof first !== "function") throw new Error("expected the first page attempt");
    await first(false);
    const retry = await journal.reserveSweepPage(receipt, now);
    if (typeof retry !== "function") throw new Error("expected a retry after the failed page");
    await retry(true);
    expect(await journal.reserveSweepPage(receipt, now)).toBe("sent");
    const prefix = `gate/deploy-window-pages/${receipt}/`;
    expect(aws.calls.filter((c) => c.action === "PutObject").map((c) => c.input.Key)).toEqual(
      ["attempt-1", "failed-1", "attempt-2", "sent"].map((key) => prefix + key),
    );
  });

  it("allows conditional writes on the exact deployment journal and keeps adjacent objects closed", () => {
    const key = "deploy-window.json";
    for (const who of [ADMIN, GATE, role("Wardensec-Gate-Retire"), role("Wardensec-Applier")]) {
      expect(ask(put(who, key)).verdict).toBe("allow");
      const match = put(who, key, { "s3:if-match": '"prior"' });
      delete (match.context as Record<string, string>)["s3:if-none-match"];
      expect(ask(match).verdict).toBe("allow");
      delete (match.context as Record<string, string>)["s3:if-match"];
      expect(ask(match).deniedBy).toContain("ClusterRecordConditional");
      expect(ask(put(who, key + ".bak")).deniedBy).toContain("SixPrefixesOnly");
    }
  });

  // the address behind a door is the notary's to write once and the gate's alone to read.
  it("lets only the notary write door/ and only the gate read it", () => {
    const NOTARY = role("Wardensec-Authority-Notary");
    const key = `door/${HEX}.json`;
    expect(ask(put(NOTARY, key)).verdict).toBe("allow");
    for (const who of [INSTALLER, ADMIN, GATE]) expect(ask(put(who, key)).deniedBy).toContain("DoorByNotary");
    const get = (principal: string): Request => ({
      principal,
      action: "s3:GetObject",
      resource: obj(key),
      context: { "aws:SecureTransport": "true", "aws:PrincipalAccount": ACCOUNT },
    });
    expect(ask(get(GATE)).verdict).toBe("allow");
    for (const who of [NOTARY, INSTALLER, ADMIN, role("Wardensec-Console")]) {
      expect(ask(get(who)).deniedBy).toContain("DoorReadByGate");
    }
  });

  it("lets the bootstrap admin put the gate zip and the gate template and nothing else, only while it is set", () => {
    const on = { BootstrapPrincipalArn: BOOTSTRAP };
    expect(sids(bucketPolicy(on))).toContain("BootstrapPutsTheGateFilesOnly");
    expect(ask(put(BOOTSTRAP, `sha256/${GATE_ZIP}`), on).verdict).toBe("allow");
    expect(ask(put(BOOTSTRAP, `sha256/${GATE_TEMPLATE}`), on).verdict).toBe("allow");
    expect(ask(put(BOOTSTRAP, `sha256/${HEX}`), on).deniedBy).toContain("BootstrapPutsTheGateFilesOnly");
    expect(ask(put(BOOTSTRAP, "index/release"), on).deniedBy).toContain("IndexByGate");
    // Cleared: the statements that name it disappear and the gate's files are the installer's to stock like any object.
    expect(sids(bucketPolicy())).not.toContain("BootstrapPutsTheGateFilesOnly");
    expect(ask(put(BOOTSTRAP, `sha256/${GATE_ZIP}`)).deniedBy).toContain("StockByInstaller");
    expect(ask(put(BOOTSTRAP, `sha256/${GATE_TEMPLATE}`)).deniedBy).toContain("StockByInstaller");
    expect(JSON.stringify(bucketPolicy())).not.toContain("BootstrapAdmin");
  });

  // CloudFormation reads a TemplateURL as the CreateChangeSet caller, not as the stack's service role: the template
  // must be in "an S3 bucket that you have read permissions to" (AWSCloudFormation/latest/UserGuide/
  // cfn-console-create-stack.html). A GET with a versionId needs s3:GetObjectVersion alone, and only SSE-KMS adds a
  // KMS grant (AmazonS3/latest/API/API_GetObject.html); the release bucket is SSE-S3.
  it("lets the bootstrap admin's own session read the gate template by version, as CloudFormation does for it", () => {
    const read = (principal: string, action: string): Request => ({
      principal,
      action,
      resource: obj(`sha256/${GATE_TEMPLATE}`),
      context: { "aws:SecureTransport": "true", "aws:PrincipalAccount": ACCOUNT },
    });
    const on = { BootstrapPrincipalArn: BOOTSTRAP };
    const own: Policy = {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "s3:GetObjectVersion", Resource: obj(`sha256/${GATE_TEMPLATE}`) }],
    };
    expect(ask(read(BOOTSTRAP, "s3:GetObjectVersion"), on, own)).toEqual({ verdict: "allow", deniedBy: [] });
    // Sealed, the same read still answers: a re-run's change set reads the template the same way.
    expect(ask(read(BOOTSTRAP, "s3:GetObjectVersion"), {}, own)).toEqual({ verdict: "allow", deniedBy: [] });
    // Another account's session is refused the read whatever it holds.
    const other = role("Admin", "999988887777");
    const away = {
      ...read(other, "s3:GetObjectVersion"),
      context: { "aws:SecureTransport": "true", "aws:PrincipalAccount": "999988887777" },
    };
    expect(ask(away, on).deniedBy).toContain("ReadersInAccount");
    expect(props(render(on), "ReleaseBucket").BucketEncryption).toEqual({
      ServerSideEncryptionConfiguration: [{ ServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" } }],
    });
  });

  it("refuses every request that is not over TLS", () => {
    const req = put(INSTALLER, `sha256/${HEX}`, { "aws:SecureTransport": "false" });
    expect(ask(req).deniedBy).toContain("DenyInsecureTransport");
  });

  it("lets only the deploy role change the bucket's own configuration", () => {
    const req = (principal: string): Request => ({
      principal,
      action: "s3:PutBucketPolicy",
      resource: `arn:${P}:s3:::${BUCKET}`,
      context: { "aws:SecureTransport": "true" },
    });
    expect(ask(req(ADMIN)).deniedBy).toContain("OnlyDeployManages");
    expect(ask(req(INSTALLER)).deniedBy).toContain("OnlyDeployManages");
    expect(ask(req(DEPLOY)).verdict).toBe("allow");
  });

  it("is read only from this account", () => {
    const read = (principal: string): Request => ({
      principal,
      action: "s3:GetObject",
      resource: obj(`sha256/${HEX}`),
      context: { "aws:SecureTransport": "true", "aws:PrincipalAccount": principal.split(":")[4] as string },
    });
    expect(ask(read(INSTALLER)).verdict).toBe("allow");
    expect(ask(read(role("Anything", STRANGER))).deniedBy).toContain("ReadersInAccount");
    expect(JSON.stringify(bucketPolicy())).not.toContain('""');
  });

  // A member account's fence writer runs the copy this install's signing profile signed, so the fence writer's zip is
  // not shared with the organisation. It is as closed as every other object.
  it("keeps the fence writer's zip as closed as every other object, organization or not", () => {
    const MEMBER = "444444444444";
    const ORG = "o-abcdefghij";
    const read = (principal: string, key: string, orgId?: string): Request => ({
      principal,
      action: "s3:GetObject",
      resource: obj(key),
      context: {
        "aws:SecureTransport": "true",
        "aws:PrincipalAccount": principal.split(":")[4] as string,
        ...(orgId === undefined ? {} : { "aws:PrincipalOrgID": orgId }),
      },
    });
    const zip = "releases/v1.2.3/wardensec-fence-writer.zip";
    const stackset = role("AWSCloudFormationStackSetExecutionRole", MEMBER);
    expect(ask(read(stackset, zip, ORG)).deniedBy).toContain("ReadersInAccount");
    expect(ask(read(stackset, "releases/v1.2.3/wardensec-verifier.zip", ORG)).deniedBy).toContain("ReadersInAccount");
    expect(ask(read(stackset, `sha256/${HEX}`, ORG)).deniedBy).toContain("ReadersInAccount");
    expect(ask(read(role("Anything", STRANGER), zip, "o-zzzzzzzzzz")).deniedBy).toContain("ReadersInAccount");
    expect(ask(read(INSTALLER, zip)).verdict).toBe("allow");
    expect(sids(bucketPolicy({ OrgId: ORG }))).not.toContain("FenceWriterZipOrgRead");
    expect(sids(bucketPolicy({ OrgId: ORG }))).not.toContain("FenceWriterZipInOrg");
  });

  it("puts every Deny on every principal", () => {
    for (const s of bucketPolicy({ BootstrapPrincipalArn: BOOTSTRAP }).Statement) {
      if (s.Effect === "Deny") expect(s.Principal, s.Sid).toBe("*");
    }
  });
});

describe("the repository policies", () => {
  const statement = (p: Policy, sid: string) => p.Statement.find((s) => s.Sid === sid) as Statement;
  const arns = (s: Statement) => {
    const v = (s.Condition?.ArnNotEquals?.["aws:PrincipalArn"] ?? []) as string | string[];
    return typeof v === "string" ? [v] : [...v];
  };

  it.each(["ImageRepository", "ChartRepository"])("%s: pushes by the installer, management by deploy", (id) => {
    const p = repoPolicy(id);
    expect(arns(statement(p, "PushByInstallerOnly"))).toEqual([INSTALLER]);
    expect(statement(p, "PushByInstallerOnly").Action).toEqual([
      "ecr:PutImage",
      "ecr:InitiateLayerUpload",
      "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload",
    ]);
    expect(arns(statement(p, "OnlyDeployManages"))).toEqual([DEPLOY]);
    expect(arns(statement(p, "OnlyRetireOrDeployDeletesImages")).sort()).toEqual([DEPLOY, RETIRE].sort());
    for (const s of p.Statement) if (s.Effect === "Deny") expect(s.Principal, s.Sid).toBe("*");
  });

  it.each(["ImageRepository", "ChartRepository"])("%s: nodes pull, and nothing else is granted", (id) => {
    const p = repoPolicy(id);
    expect(statement(p, "NodesPull").Principal).toEqual({ AWS: NODE });
    expect(statement(p, "NodesPull").Action).toEqual(["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]);
    // Without a node role, the grant does not exist.
    expect(sids(repoPolicy(id, { NodeRoleArn: "" }))).toEqual([
      "PushByInstallerOnly",
      "OnlyDeployManages",
      "OnlyRetireOrDeployDeletesImages",
    ]);
    // The only Allow is the pull; it grants no write.
    for (const s of p.Statement.filter((x) => x.Effect === "Allow")) {
      for (const a of [s.Action ?? []].flat()) expect(/^ecr:(BatchGet|GetDownload|Describe)/.test(a), a).toBe(true);
    }
  });
});

// ECS hosting: Fargate pulls Warden's image as the stack's execution roles, which hold the pull on
// this repository in their own policies (wardensec-ecs.yaml). Within one account that grant is enough and the repository
// policy need not name them (the spike pulled from a repository with no policy at all); a statement naming them here
// would also be refused, since they do not exist when A02 creates the store. So the guard is that nothing here denies it.
describe("the image repository and ECS's pull", () => {
  const pull = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"];
  const repository = `arn:${P}:ecr:${REGION}:${ACCOUNT}:repository/wardensec/${INSTALL}/wardensec`;
  const execRoles = ["Wardensec-Ecs-Exec", "Wardensec-Ecs-Exec-Scanner"].map((name) => role(name));
  const own: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: pull, Resource: repository }] };
  const onRepo = (over: Params): Policy => {
    const p = repoPolicy("ImageRepository", over);
    return { ...p, Statement: p.Statement.map((st) => ({ Resource: "*", ...st })) };
  };

  it("admits the ECS execution roles' pull on their own grant, with or without a node role, and nothing more", () => {
    for (const over of [{ NodeRoleArn: "" }, {}] as Params[])
      for (const principal of execRoles) {
        for (const action of pull)
          expect(evaluate(onRepo(over), own, { principal, action, resource: repository }, ACCOUNT).verdict).toBe(
            "allow",
          );
        for (const action of ["ecr:PutImage", "ecr:BatchDeleteImage", "ecr:SetRepositoryPolicy"])
          expect(evaluate(onRepo(over), ANY, { principal, action, resource: repository }, ACCOUNT).verdict).not.toBe(
            "allow",
          );
      }
    // No statement names a role that A02 has not made: an ECS install's repository policy is the EKS one with no node.
    expect(JSON.stringify(repoPolicy("ImageRepository", { NodeRoleArn: "" }))).not.toContain("Ecs");
  });
});

describe("the installer role", () => {
  const zoneId = "Z0123456789ABCDEFGHIJ";
  const zoneArn = `arn:${P}:route53:::hostedzone/${zoneId}`;
  const poolArn = `arn:${P}:cognito-idp:${REGION}:${ACCOUNT}:userpool/${REGION}_Example123`;
  const installer = (over: Params = {}) => props(render(over), "InstallerRole");
  const trust = (over: Params) =>
    (installer(over).AssumeRolePolicyDocument as unknown as Policy).Statement as unknown as CfnObject[];
  const inline = installer().Policies as unknown as { PolicyDocument: Policy }[];
  const own = (inline[0] as { PolicyDocument: Policy }).PolicyDocument;
  // The role's grant is the managed policy it attaches, its boundary's own document; its inline policy only denies.
  const door = props(render({ ExistingPublicZoneId: zoneId }), "InstallerBoundary").PolicyDocument as unknown as Policy;
  const attached = (installer().ManagedPolicyArns as unknown as string[] | undefined) ?? [];
  const policy: Policy = {
    Version: "2012-10-17",
    Statement: [...(attached.includes(`arn:${P}:iam::${ACCOUNT}:policy/X`) ? door.Statement : []), ...own.Statement],
  };
  const allows = policy.Statement.filter((s) => s.Effect === "Allow");
  const denies = policy.Statement.filter((s) => s.Effect === "Deny");
  const allowed = (action: string, resource: string, context?: Request["context"]) =>
    evaluate(NONE, policy, { principal: INSTALLER, action, resource, ...(context ? { context } : {}) }, ACCOUNT)
      .verdict === "allow";

  it("limits installer workload readback to exact versions in this install's runtime prefix", () => {
    const prefix = `arn:${P}:s3:::wardensec-release-${ACCOUNT}-${INSTALL}`;
    const object = `${prefix}/gate/runtime/${"a".repeat(64)}`;
    expect(allowed("s3:GetObjectVersion", object)).toBe(true);
    for (const action of ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]) expect(allowed(action, object)).toBe(false);
    expect(allowed("s3:GetObjectVersion", `${prefix}/gate/runtimex/x`)).toBe(false);
    expect(allowed("s3:GetObjectVersion", `arn:${P}:s3:::wardensec-release-${ACCOUNT}-bbbbbbbb/gate/runtime/x`)).toBe(
      false,
    );
  });

  // The door of 3.10.1: the stocking and gate pairs, and A10's and A17's signing jobs
  // (the A17 readback is the install service's, none of them a stack write), and the reads. s3:HeadObject is authorised as s3:GetObject;
  // sts:GetCallerIdentity needs no grant and is listed because the door lists it. tools/installer-door.test.ts holds
  // each call site of the installer tree to this list.
  const MUTATING = [
    "s3:PutObject",
    "ecr:InitiateLayerUpload",
    "ecr:UploadLayerPart",
    "ecr:CompleteLayerUpload",
    "ecr:PutImage",
    "lambda:InvokeFunction",
    "signer:StartSigningJob",
  ];
  const READS = [
    "logs:DescribeLogGroups",
    "logs:DescribeResourcePolicies",
    "iam:ListGroups",
    "iam:ListPolicies",
    "elasticloadbalancing:DescribeLoadBalancerAttributes",
    "elasticloadbalancing:DescribeLoadBalancers",
    "cloudformation:DescribeStacks",
    "cloudformation:DescribeStackResources",
    "cloudformation:DescribeChangeSet",
    "cloudformation:DescribeStackEvents",
    "s3:GetObject",
    "ecr:BatchCheckLayerAvailability",
    "ecr:BatchGetImage",
    "sts:GetCallerIdentity",
    "eks:ListClusters",
    "eks:DescribeCluster",
    "eks:DescribeClusterVersions",
    "eks:DescribeAddon",
    "eks:ListPodIdentityAssociations",
    "eks:DescribePodIdentityAssociation",
    "ec2:DescribeSubnets",
    "ec2:DescribeRouteTables",
    "ec2:DescribeNatGateways",
    "ec2:DescribeVpcEndpoints",
    // The reads setup makes as this role after A02.
    "ec2:DescribeVpcs",
    "iam:ListAttachedRolePolicies",
    "iam:ListRolePolicies",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeNetworkInterfaces",
    "ec2:DescribeInstances",
    "ec2:GetEbsDefaultKmsKeyId",
    "ec2:DescribeRegions",
    "iam:GetOpenIDConnectProvider",
    "s3:ListBucket",
    "iam:GetRole",
    "lambda:GetAccountSettings",
    "lambda:GetAlias",
    "lambda:ListVersionsByFunction",
    "organizations:DescribeOrganization",
    "organizations:ListRoots",
    "organizations:ListAccounts",
    "organizations:ListAWSServiceAccessForOrganization",
    "organizations:ListDelegatedAdministrators",
    "route53:ListHostedZonesByName",
    "cloudtrail:DescribeTrails",
    // The reads the installer tree makes after the seal (the preflight, the checklist rows, A08 to A17), derived from
    // its call sites.
    "s3:GetObjectVersion",
    "s3:ListBucketVersions",
    // The bucket checks Signer makes with the caller's access before it reads the zip, on the release and
    // signed buckets alone; no call site names them.
    "s3:GetBucketVersioning",
    "s3:GetBucketLocation",
    "signer:DescribeSigningJob",
    "iam:SimulatePrincipalPolicy",
    "iam:ListRoleTags",
    "iam:ListRoles",
    "iam:ListUsers",
    "cloudformation:GetTemplate",
    "cloudformation:GetTemplateSummary",
    "cloudformation:DescribeStackSet",
    "cloudformation:ListStackInstances",
    "eks:ListAddons",
    "eks:ListNodegroups",
    "eks:DescribeNodegroup",
    "ec2:DescribeAccountAttributes",
    "ec2:DescribeAddresses",
    "ec2:DescribeInternetGateways",
    "ec2:DescribeManagedPrefixLists",
    "organizations:ListPoliciesForTarget",
    "organizations:DescribePolicy",
    "route53:ListHostedZones",
    "route53:GetHostedZone",
    "route53:ListResourceRecordSets",
    "cloudtrail:LookupEvents",
    "cloudwatch:GetMetricData",
    "acm:DescribeCertificate",
    "cognito-idp:DescribeUserPool",
    "cognito-idp:AdminGetUser",
    "elasticloadbalancing:DescribeListeners",
    "elasticloadbalancing:DescribeRules",
    "elasticloadbalancing:DescribeTargetHealth",
    "sns:ListSubscriptionsByTopic",
    "sns:ListTopics",
    "wafv2:GetWebACLForResource",
    "wafv2:GetWebACL",
    "cognito-idp:GetWebACLForResource",
    "elasticloadbalancing:GetLoadBalancerWebACL",
    // ECS hosting: R9, R11 and R13 read Warden's own cluster, services and tasks.
    "ecs:DescribeClusters",
    "ecs:DescribeServices",
    "ecs:ListTasks",
    "ecs:DescribeTasks",
  ];

  it("confines controller source reads to the embedded cluster", () => {
    for (const [action, suffix] of [
      ["eks:ListPodIdentityAssociations", "cluster/prod-1"],
      ["eks:DescribePodIdentityAssociation", "podidentityassociation/prod-1/a-1234"],
    ] as const) {
      const tags = installer().Tags as { Key: string; Value: string }[];
      expect(tags).toContainEqual({ Key: "wd:eks", Value: "prod-1" });
      const context = Object.fromEntries(tags.map(({ Key, Value }) => [`aws:PrincipalTag/${Key}`, Value]));
      const arn = `arn:${P}:eks:${REGION}:${ACCOUNT}:${suffix}`;
      expect(allowed(action, arn, context)).toBe(true);
      expect(allowed(action, arn.replace("prod-1", "prod-10"), context)).toBe(false);
      expect(allowed(action, arn.replace(ACCOUNT, "123456789012"), context)).toBe(false);
      expect(allowed(action, arn.replace(REGION, "us-west-1"), context)).toBe(false);
      const ecs = props(render({ InstallerClusterName: "" }), "InstallerBoundary").PolicyDocument as unknown as Policy;
      expect(evaluate(NONE, ecs, { principal: INSTALLER, action, resource: arn }, ACCOUNT).verdict).not.toBe("allow");
    }
  });

  it("allows exactly the door, and its boundary is the same door", () => {
    const actions = allows.flatMap((s) => [s.Action ?? []].flat());
    expect([...new Set(actions)].sort()).toEqual([...MUTATING, ...READS].sort());
    for (const a of actions) expect(a.includes("*"), a).toBe(false);
    // One document is both: the boundary, and the one managed policy the role attaches as its grant.
    expect(own.Statement.filter((st) => st.Effect !== "Deny")).toEqual([]);
    expect(attached).toEqual([`arn:${P}:iam::${ACCOUNT}:policy/X`]);
    expect(resources.InstallerRole?.Properties).toMatchObject({ ManagedPolicyArns: [{ Ref: "InstallerBoundary" }] });
    expect(installer().PermissionsBoundary).toBe(`arn:${P}:iam::${ACCOUNT}:policy/X`);
    expect(resources.InstallerRole?.Properties).toMatchObject({ PermissionsBoundary: { Ref: "InstallerBoundary" } });
  });

  it("scopes its writes to this install's release store and the two gate aliases", () => {
    expect(allowed("s3:PutObject", obj(`sha256/${HEX}`))).toBe(true);
    expect(allowed("s3:PutObject", obj("index/x"))).toBe(false);
    expect(allowed("s3:PutObject", `arn:${P}:s3:::wardensec-release-${ACCOUNT}-stuvwxyz/sha256/${HEX}`)).toBe(false);
    const repo = (name: string) => `arn:${P}:ecr:${REGION}:${ACCOUNT}:repository/${name}`;
    expect(allowed("ecr:PutImage", repo(`wardensec/${INSTALL}/wardensec`))).toBe(true);
    expect(allowed("ecr:PutImage", repo(`wardensec/${INSTALL}/charts/wardensec`))).toBe(true);
    expect(allowed("ecr:PutImage", repo("someone/else"))).toBe(false);
    const fn = (q: string) => `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:${q}`;
    expect(allowed("lambda:InvokeFunction", fn("wardensec-gate:live"))).toBe(true);
    const uninstall = fn("wardensec-gate-retire:uninstall");
    expect(allowed("lambda:InvokeFunction", uninstall, { "aws:userid": "role-id:wardensec-install-uninstall-1" })).toBe(
      true,
    );
    expect(allowed("lambda:InvokeFunction", uninstall, { "aws:userid": "role-id:wardensec-install-1" })).toBe(false);
    expect(allowed("lambda:InvokeFunction", uninstall)).toBe(false);
    expect(allowed("lambda:InvokeFunction", fn("wardensec-gate-retire:live"))).toBe(false);
    expect(allowed("lambda:InvokeFunction", fn("wardensec-gate"))).toBe(false);
    expect(allowed("lambda:InvokeFunction", fn("wardensec-gate:$LATEST"))).toBe(false);
  });

  it("denies outright every write the design names, whatever is attached later", () => {
    const denied = (action: string, resource = "*") =>
      evaluate(NONE, policy, { principal: INSTALLER, action, resource }, ACCOUNT).verdict === "deny";
    for (const a of [
      "iam:CreateRole",
      "iam:AttachRolePolicy",
      "iam:PutRolePolicy",
      "iam:UpdateAssumeRolePolicy",
      "iam:PassRole",
      "iam:CreateAccessKey",
      "cloudformation:CreateChangeSet",
      "cloudformation:ExecuteChangeSet",
      "cloudformation:UpdateStack",
      "cloudformation:DeleteStack",
      "cloudformation:SetStackPolicy",
      "sts:AssumeRole",
      "sts:AssumeRoleWithWebIdentity",
      "organizations:AttachPolicy",
      "organizations:DetachPolicy",
      "organizations:UpdatePolicy",
      "eks:CreateAccessEntry",
      "eks:AssociateAccessPolicy",
      "eks:UpdateClusterConfig",
      "lambda:UpdateFunctionCode",
      "lambda:AddPermission",
      "lambda:PublishVersion",
      "lambda:UpdateAlias",
    ])
      expect(denied(a), a).toBe(true);
    for (const b of [`wardensec-state-${ACCOUNT}-${INSTALL}`, `wardensec-authority-${ACCOUNT}-${INSTALL}-g01`]) {
      for (const a of ["s3:PutObject", "s3:PutObjectRetention", "s3:DeleteObject", "s3:DeleteObjectVersion"])
        expect(denied(a, `arn:${P}:s3:::${b}/wardensec/x`), `${a} ${b}`).toBe(true);
    }
    // The denies never touch the door: every door call on its own resource is still allowed.
    const repo = `arn:${P}:ecr:${REGION}:${ACCOUNT}:repository/wardensec/${INSTALL}/wardensec`;
    const scoped: Record<string, string> = {
      "s3:PutObject": obj(`sha256/${HEX}`),
      "s3:GetObject": obj(`sha256/${HEX}`),
      "s3:ListBucket": `arn:${P}:s3:::wardensec-authority-${ACCOUNT}-${INSTALL}-g01`,
      "iam:GetOpenIDConnectProvider": `arn:${P}:iam::${ACCOUNT}:oidc-provider/oidc.eks.${REGION}.amazonaws.com/id/X`,
      "lambda:GetAlias": `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-kube`,
      "lambda:ListVersionsByFunction": `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-kube`,
      "lambda:InvokeFunction": `arn:${P}:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate:live`,
      "s3:GetObjectVersion": `arn:${P}:s3:::wardensec-authority-${ACCOUNT}-${INSTALL}-g01/r/000000000001.json`,
      "s3:ListBucketVersions": `arn:${P}:s3:::wardensec-authority-${ACCOUNT}-${INSTALL}-g01`,
      "signer:StartSigningJob": `arn:${P}:signer:${REGION}:${ACCOUNT}:/signing-profiles/Profile1`,
      "s3:GetBucketVersioning": `arn:${P}:s3:::wardensec-release-${ACCOUNT}-${INSTALL}`,
      "s3:GetBucketLocation": `arn:${P}:s3:::wardensec-signed-${ACCOUNT}-${INSTALL}`,
      "signer:DescribeSigningJob": `arn:${P}:signer:${REGION}:${ACCOUNT}:/signing-jobs/job-1`,
      "iam:ListRoleTags": role("Wardensec-Hub-ReadOnly"),
      "iam:ListRolePolicies": role("eks/worker"),
      "iam:ListAttachedRolePolicies": role("eks/worker"),
      "iam:SimulatePrincipalPolicy": role("Admin"),
      "cognito-idp:GetWebACLForResource": poolArn,
      "cognito-idp:DescribeUserPool": poolArn,
      "cognito-idp:AdminGetUser": poolArn,
      "route53:GetHostedZone": zoneArn,
      "route53:ListResourceRecordSets": zoneArn,
      "wafv2:GetWebACL": `arn:${P}:wafv2:${REGION}:${ACCOUNT}:regional/webacl/wardensec-edge/6bc3d0a4-1b7e-4c2f-9d5a-0e8f1a2b3c4d`,
      "elasticloadbalancing:GetLoadBalancerWebACL": `arn:${P}:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/wardensec-${INSTALL}-e1/50dc6c495c0c9188`,
    };
    scoped["eks:ListPodIdentityAssociations"] = `arn:${P}:eks:${REGION}:${ACCOUNT}:cluster/prod-1`;
    scoped["eks:DescribePodIdentityAssociation"] =
      `arn:${P}:eks:${REGION}:${ACCOUNT}:podidentityassociation/prod-1/a-1234`;
    // the profile carries this install's id.
    const contexts: Record<string, Request["context"]> = {
      "eks:ListPodIdentityAssociations": { "aws:PrincipalTag/wd:eks": "prod-1" },
      "eks:DescribePodIdentityAssociation": { "aws:PrincipalTag/wd:eks": "prod-1" },
      "signer:StartSigningJob": { "aws:ResourceTag/wardensec:install": INSTALL },
    };
    for (const a of [...MUTATING, ...READS]) {
      const resource = scoped[a] ?? (a.startsWith("ecr:") ? repo : "*");
      expect(allowed(a, resource, contexts[a]), a).toBe(true);
    }
    expect(denies.every((s) => s.Resource !== undefined && s.NotAction === undefined)).toBe(true);
  });

  it("lets R1's firewall read pass the protected resources' own check, on this install's front door only", () => {
    const pool = poolArn;
    const alb = (name: string) =>
      `arn:${P}:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/${name}/50dc6c495c0c9188`;
    expect(allowed("wafv2:GetWebACLForResource", "*")).toBe(true);
    // wafv2:GetWebACLForResource also needs wafv2:GetWebACL on the web ACL it returns, on this install's own
    // regional ACLs only (never another account's, a global ACL, or one not named wardensec-).
    const acl = (name: string, account = ACCOUNT, scope = "regional") =>
      `arn:${P}:wafv2:${REGION}:${account}:${scope}/webacl/${name}/6bc3d0a4-1b7e-4c2f-9d5a-0e8f1a2b3c4d`;
    expect(allowed("wafv2:GetWebACL", acl("wardensec-edge"))).toBe(true);
    expect(allowed("wafv2:GetWebACL", acl("payments"))).toBe(false);
    expect(allowed("wafv2:GetWebACL", acl("wardensec-edge", "999999999999"))).toBe(false);
    expect(allowed("wafv2:GetWebACL", acl("wardensec-edge", ACCOUNT, "global"))).toBe(false);
    expect(allowed("wafv2:UpdateWebACL", acl("wardensec-edge"))).toBe(false);
    expect(allowed("wafv2:AssociateWebACL", acl("wardensec-edge"))).toBe(false);
    expect(allowed("cognito-idp:GetWebACLForResource", pool)).toBe(true);
    expect(allowed("elasticloadbalancing:GetLoadBalancerWebACL", alb(`wardensec-${INSTALL}-e1`))).toBe(true);
    expect(allowed("elasticloadbalancing:GetLoadBalancerWebACL", alb("payments"))).toBe(false);
    expect(allowed("cognito-idp:GetWebACLForResource", pool.replace(ACCOUNT, "999999999999"))).toBe(false);
    expect(allowed("cognito-idp:AssociateWebACL", pool)).toBe(false);
    expect(allowed("elasticloadbalancing:SetWebACL", alb(`wardensec-${INSTALL}-e1`))).toBe(false);
  });

  // STS authorises the source identity of an AssumeRole call as a request of its own, which carries no session name:
  // each shape grants sts:AssumeRole under every condition and sts:SetSourceIdentity under all but the session name.
  it("requires a named source identity and a wardensec-install session in every trust shape", () => {
    for (const shape of ["iam-user-mfa", "identity-center", "role"]) {
      const over: Params =
        shape === "identity-center"
          ? { InstallerTrust: shape, PermissionSetName: "Admins" }
          : { InstallerTrust: shape };
      const statements = trust(over);
      expect(statements, shape).toHaveLength(2);
      const [a, n] = statements as [CfnObject, CfnObject];
      for (const s of statements) expect(s.Principal).toEqual({ AWS: `arn:${P}:iam::${ACCOUNT}:root` });
      expect(a.Action).toBe("sts:AssumeRole");
      expect(n.Action).toBe("sts:SetSourceIdentity");
      const c = a.Condition as Record<string, Record<string, CfnValue>>;
      expect(c.StringLike?.["sts:RoleSessionName"], shape).toBe("wardensec-install-*");
      const named = c.Null?.["sts:SourceIdentity"] === "false" || c.StringEquals?.["sts:SourceIdentity"] !== undefined;
      expect(named, shape).toBe(true);
      // The source-identity grant is the assume grant's conditions less the session name, and nothing more.
      const { StringLike: _name, ...rest } = c;
      expect(n.Condition, shape).toEqual(rest);
      expect(JSON.stringify(n)).not.toContain("RoleSessionName");
    }
    expect(installer().MaxSessionDuration).toBe(3600);
  });

  // Each request against the trust alone, from the context STS gives it. A role's trust must admit the call even in its
  // own account, so it is asked as a resource policy owned elsewhere, behind an identity policy that allows sts:*. The
  // IAM-user shape's MFA age is a numeric condition the evaluator does not model; the test above holds its statements.
  it("admits the assume and its source identity from the context each request carries, and no other session", () => {
    const shapes: [Params, string, string][] = [
      [
        { InstallerTrust: "identity-center", PermissionSetName: "Admins" },
        `arn:${P}:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admins_0123456789abcdef`,
        "alice",
      ],
      [{ InstallerTrust: "role", InstallerPrincipals: [role("A")] }, role("A"), "ci"],
    ];
    const caller: IamPolicy = {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "sts:*", Resource: "*" }],
    };
    for (const [over, principal, who] of shapes) {
      const doc = installer(over).AssumeRolePolicyDocument as unknown as IamPolicy;
      const ask = (action: string, context: Record<string, string>, as = principal) =>
        evaluateIam(
          { identity: [caller], resource: doc },
          { principal: as, action, resource: INSTALLER, resourceAccount: "999999999999", context },
        ).verdict;
      const id = { "sts:SourceIdentity": who };
      const name = { "sts:RoleSessionName": "wardensec-install-1700000000" };
      const label = String(over.InstallerTrust);
      expect(ask("sts:AssumeRole", { ...id, ...name }), label).toBe("allow");
      expect(ask("sts:SetSourceIdentity", id), label).toBe("allow");
      expect(ask("sts:AssumeRole", { ...id, "sts:RoleSessionName": "other" }), label).not.toBe("allow");
      expect(ask("sts:AssumeRole", id), label).not.toBe("allow");
      expect(ask("sts:AssumeRole", name), label).not.toBe("allow");
      expect(ask("sts:SetSourceIdentity", {}), label).not.toBe("allow");
      const stranger = role("Stranger");
      expect(ask("sts:AssumeRole", { ...id, ...name }, stranger), label).not.toBe("allow");
      expect(ask("sts:SetSourceIdentity", id, stranger), label).not.toBe("allow");
    }
  });

  it("restricts both installer actions to the two preapproved users under the same MFA conditions", async () => {
    const { installerTrustOf } = await import("../src/setup/a02.js");
    const users = ["owner", "team/second"].map((name) => `arn:aws:iam::${ACCOUNT}:user/${name}`);
    const picked = installerTrustOf(users[0] ?? "", null, users[1]);
    if (!picked.ok) throw new Error(picked.unread);
    const statements = trust({
      InstallerTrust: picked.base.InstallerTrust ?? "",
      InstallerPrincipals: picked.base.InstallerPrincipals?.split(",") ?? [],
      InstallerMfaWindow: "900",
    });
    expect(statements.map((s) => s.Action)).toEqual(["sts:AssumeRole", "sts:SetSourceIdentity"]);
    for (const statement of statements) {
      const c = statement.Condition as Record<string, Record<string, CfnValue>>;
      expect(c.ArnEquals?.["aws:PrincipalArn"]).toEqual(users);
      expect(c.Bool?.["aws:MultiFactorAuthPresent"]).toBe("true");
      expect(c.NumericLessThan?.["aws:MultiFactorAuthAge"]).toBe("900");
      expect(c.StringEquals?.["sts:SourceIdentity"]).toBe(USERNAME_VARIABLE);
    }
  });

  it("keeps the installer issuer ceiling at one hour", () => {
    expect(installer().MaxSessionDuration).toBe(3600);
  });

  it("binds IAM trust and source identity to MFA within the approved plan window", () => {
    const window = (baseTemplate.Parameters as CfnObject).InstallerMfaWindow as CfnObject;
    expect(window).toMatchObject({ Type: "String", Default: "900" });
    const accepted = new RegExp(String(window.AllowedPattern));
    for (let seconds = 0; seconds <= 10000; seconds++) {
      expect(accepted.test(String(seconds))).toBe(seconds >= 900 && seconds <= 3600);
    }
    const user = `arn:${P}:iam::${ACCOUNT}:user/owner`;
    for (const s of trust({
      InstallerTrust: "iam-user-mfa",
      InstallerPrincipals: [user],
      InstallerMfaWindow: "2760",
    })) {
      const c = s.Condition as Record<string, Record<string, CfnValue>>;
      expect(c.Bool?.["aws:MultiFactorAuthPresent"]).toBe("true");
      expect(c.NumericLessThan?.["aws:MultiFactorAuthAge"]).toBe("2760");
      expect(c.StringEquals?.["sts:SourceIdentity"]).toBe(USERNAME_VARIABLE);
      expect(c.ArnEquals?.["aws:PrincipalArn"]).toEqual([user]);
    }
  });

  it("admits a permission set's sessions by its reserved role path, and named roles by ARN", () => {
    const ic = trust({ InstallerTrust: "identity-center", PermissionSetName: "Admins" })[0] as CfnObject;
    // Both shapes AWS documents for a permission set's role: with the Identity Center Region in the path, and
    // without it when that Region is us-east-1 (the audit found only the first was admitted).
    const like = (ic.Condition as Record<string, Record<string, CfnValue>>).ArnLike?.["aws:PrincipalArn"] as string[];
    const sso = `arn:${P}:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com`;
    for (const arn of [
      `${sso}/AWSReservedSSO_Admins_0123456789abcdef`,
      `${sso}/eu-west-1/AWSReservedSSO_Admins_0f1e23456789abcd`,
    ]) {
      expect(
        like.some((p) => glob(p, arn, false)),
        arn,
      ).toBe(true);
    }
    for (const arn of [
      `${sso}/AWSReservedSSO_Admins_0f1e`,
      `${sso}/AWSReservedSSO_Admins_Other_0123456789abcdef`,
      `${sso}/AWSReservedSSO_Other_0123456789abcdef`,
      `arn:${P}:iam::${ACCOUNT}:role/AWSReservedSSO_Admins_0f1e`,
    ]) {
      expect(
        like.some((p) => glob(p, arn, false)),
        arn,
      ).toBe(false);
    }
    const r = trust({ InstallerTrust: "role", InstallerPrincipals: [role("A"), role("B")] })[0] as CfnObject;
    expect((r.Condition as Record<string, Record<string, CfnValue>>).ArnEquals?.["aws:PrincipalArn"]).toEqual([
      role("A"),
      role("B"),
    ]);
    // No MFA claim where the key is never present (role sessions): the card says it is the identity provider's job.
    expect(JSON.stringify(r)).not.toContain("MultiFactor");
    expect(JSON.stringify(ic)).not.toContain("MultiFactor");
  });
});

describe("the deploy role", () => {
  it("holds no identity policy at rest, keeps its boundary, and nothing in the base attaches one to it", () => {
    const role = resources.DeployRole?.Properties as CfnObject;
    expect(Object.keys(role).sort()).toEqual(["AssumeRolePolicyDocument", "PermissionsBoundary", "RoleName", "Tags"]);
    expect(role.PermissionsBoundary).toEqual({ Ref: "DeployBoundary" });
    for (const [id, res] of Object.entries(resources)) {
      const p = res.Properties as CfnObject | undefined;
      for (const key of ["Roles", "Users", "Groups"]) {
        expect(JSON.stringify(p?.[key] ?? null), `${id}.${key}`).not.toMatch(/DeployRole|Wardensec-Deploy/);
      }
    }
  });

  // The diff against what main held (tools/__fixtures__/base-deploy.origin-main.yaml): the deploy role's trust stays in
  // the base unchanged, its boundary adds denies that keep the role off its own role, the base's other
  // roles, its own documents and the base's boundaries, and the generated documents move to wardensec-base-deploy.yaml off the role and changed
  // in nothing else. What the documents grant is the generator's (check:iam holds the block to tools/deploy-policy.ts's
  // output), so their text is not part of this diff.
  it("differs from main in the deploy resources only by the generated documents' move, dropped Roles and self-denies", () => {
    const FIXTURE = `${ROOT}/tools/__fixtures__/base-deploy.origin-main.yaml`;
    const before = readFileSync(FIXTURE, "utf8");
    const after = readFileSync(`${ROOT}/${FILE}`, "utf8");
    // A resource's definition as written: its key line through the line before the next blank one.
    const definition = (text: string, id: string): string => {
      const lines = text.split("\n");
      const start = lines.indexOf(`  ${id}:`);
      expect(start, id).toBeGreaterThanOrEqual(0);
      const end = lines.findIndex((l, i) => i > start && l.trim() === "");
      return lines.slice(start, end).join("\n");
    };
    const legacyRole = (parseTemplate(before).Resources as CfnObject).DeployRole as CfnObject;
    const afterRole = props(render(), "DeployRole");
    const { Tags, ...unchangedRole } = afterRole;
    expect(Tags).toEqual([
      { Key: "wardensec:hosting", Value: "eks" },
      { Key: "wardensec:defend", Value: "watch" },
      { Key: "wardensec:install", Value: INSTALL },
    ]);
    expect(unchangedRole).toEqual(normalise(legacyRole.Properties ?? null, mapFor({})));
    const boundary = definition(after, "DeployBoundary");
    expect(boundary).toMatch(/- Sid: NoWriteToItself\n/);
    expect(boundary).toMatch(/- Sid: NoWriteToBasePolicies\n/);
    expect(boundary).toMatch(/- Sid: NoDeployPolicyReuse\n/);
    // No window may make a stack operator the installer.
    expect(boundary).toMatch(/- Sid: NoWriteToBaseRoles\n/);
    const deployBoundary = props(render(), "DeployBoundary").PolicyDocument as unknown as Policy;
    const group = `arn:${P}:ec2:${REGION}:${ACCOUNT}:security-group/sg-0123456789abcdef0`;
    for (const action of ["ec2:AuthorizeSecurityGroupIngress", "ec2:DeleteSecurityGroup", "ec2:DeleteTags"]) {
      expect(
        evaluate(
          NONE,
          deployBoundary,
          {
            principal: DEPLOY,
            action,
            resource: group,
            context: { "ec2:ResourceTag/wardensec:network-owner": "administrator" },
          },
          ACCOUNT,
        ).verdict,
      ).toBe("deny");
    }
    expect(
      evaluate(
        NONE,
        deployBoundary,
        {
          principal: DEPLOY,
          action: "ec2:CreateSecurityGroup",
          resource: group,
          context: { "aws:RequestTag/wardensec:network-owner": "administrator" },
        },
        ACCOUNT,
      ).verdict,
    ).toBe("deny");
    expect(boundary).toContain("Sid: AdministratorFencePolicy");
    const readerPass =
      '          - {Effect: Deny, Action: iam:PassRole, Resource: !Sub "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/wardensec/IAM"}';
    expect(boundary).toContain(readerPass);
    // The historical document stays frozen. A commercial partition ARN renders the same way in both templates.
    const rowsOf = (source: string) => {
      const ceiling = (parseTemplate(source).Resources as Record<string, CfnObject>).DeployBoundary;
      const properties = ceiling?.Properties as CfnObject;
      return (properties.PolicyDocument as CfnObject).Statement as CfnObject[];
    };
    const canonical = (row: CfnObject) => JSON.stringify(row).replaceAll("arn:${AWS::Partition}:", "arn:aws:");
    const oldRows = rowsOf(before);
    const newRows = rowsOf(after).map((row) => {
      if (row.Sid === "WardensecRolesCarryABoundary") {
        const account = ["$", "{AWS::AccountId}"].join("");
        const boundary = (name: string) => ({ "Fn::Sub": `arn:aws:iam::${account}:policy/Wardensec-${name}` });
        const noValue = { Ref: "AWS::NoValue" };
        const forHosting = (name: string, eks: boolean) => ({
          "Fn::If": ["IsEks", eks ? boundary(name) : noValue, eks ? noValue : boundary(name)],
        });
        const historicalNames = [
          ...[
            "Boundary",
            "Boundary-Advisories",
            "Boundary-AgentInvoke",
            "Boundary-Checks",
            "Boundary-Defend-Act",
            "Boundary-Defend-FenceWriter",
            "Boundary-Defend-K8s",
            "Boundary-Defend-Verifier",
          ].map(boundary),
          forHosting("Boundary-Ecs", false),
          ...["Boundary-Forwarder", "Boundary-Gate", "Boundary-Gate-Retire"].map(boundary),
          forHosting("Boundary-Node", true),
          ...["Boundary-Notary", "Boundary-Sbom"].map(boundary),
          forHosting("Boundary-SecretsReader", true),
          boundary("Boundary-Signer"),
        ];
        const actualNames = ((row.Condition as CfnObject).ArnNotEqualsIfExists as CfnObject)["iam:PermissionsBoundary"];
        const approved = [
          ...historicalNames,
          forHosting("Boundary-EcsPreview", false),
          ...["Boundary-Console", "Boundary-ModelLane"].map(boundary),
        ];
        for (const Hosting of ["eks", "ecs"]) {
          const map = mapFor({ Hosting });
          expect((normalise(actualNames as CfnValue, map) as string[]).sort()).toEqual(
            (normalise(approved, map) as string[]).sort(),
          );
        }
        return { ...row, Condition: { ArnNotEquals: { "iam:PermissionsBoundary": historicalNames } } };
      }
      // These labels are diagnostic. Keep comparing the underlying denials against the old authorization.
      const unlabeled = [
        ["KeepAdministratorNetwork", "ec2:AuthorizeSecurityGroupIngress"],
        ["OnlyAdministratorCreatesNetwork", "ec2:CreateSecurityGroup"],
        ["NoStateOrAuthorityWrites", "s3:PutObject*"],
      ] as const;
      for (const [Sid, firstAction] of unlabeled)
        if (row.Sid === undefined && Array.isArray(row.Action) && row.Action[0] === firstAction) return { Sid, ...row };
      if (row.Sid === undefined && row.Effect === "Allow" && row.Action === "*") return { Sid: "Deploy", ...row };
      if ((row.Sid === "NoWriteToItself" || row.Sid === "NoWriteToBaseRoles") && Array.isArray(row.Action)) {
        expect(row.Action).toContain("iam:UpdateRole*");
        const legacyDeploy = { "Fn::Sub": `arn:aws:iam::\${AWS::AccountId}:role/Wardensec-Deploy` };
        if (row.Sid === "NoWriteToItself")
          expect(row.Resource).toEqual({
            "Fn::If": [
              "SerialDeployRole",
              { "Fn::Sub": `arn:aws:iam::\${AWS::AccountId}:role/Wardensec-DeployV2` },
              legacyDeploy,
            ],
          });
        return {
          ...row,
          ...(row.Sid === "NoWriteToItself" ? { Resource: legacyDeploy } : {}),
          Action: row.Action.flatMap((a) =>
            a === "iam:UpdateRole*" ? ["iam:UpdateRole", "iam:UpdateRoleDescription"] : [a],
          ),
        };
      }
      if (
        (row.Condition as CfnObject | undefined)?.ArnEquals &&
        JSON.stringify(row.Condition).includes("GateMeasurementBoundary")
      ) {
        expect(row.Sid).toBeUndefined();
        return { Sid: "NoInventoryPolicyAsWorkloadBoundary", ...row };
      }
      // Restore the two labels omitted for size before comparing with the reviewed authorization.
      if (JSON.stringify(row.Action) === '["acm:RemoveTagsFromCertificate","servicediscovery:UntagResource"]') {
        expect(row.Sid).toBeUndefined();
        return { Sid: "KeepOwnershipTags", ...row };
      }
      if (JSON.stringify(row.Action) === '["acm:AddTagsToCertificate","servicediscovery:TagResource"]') {
        expect(row.Sid).toBeUndefined();
        return { Sid: "KeepOwnershipTagValues", ...row };
      }
      return row;
    });
    const difference = (left: CfnObject[], right: CfnObject[]) =>
      left.filter((row) => !right.some((other) => canonical(row) === canonical(other)));
    expect(
      difference(oldRows, newRows)
        .map((s) => s.Sid)
        .sort(),
    ).toEqual(["NoBoundaryRemoved", "OnlyDeployHoldsItsBoundary", "WardensecRolesCarryABoundary"]);
    const newer = difference(newRows, oldRows);
    expect(newer).toHaveLength(16);
    expect(newer.every((row) => row.Effect === "Deny")).toBe(true);
    // Pins the reviewed denials, including the independent applier, fuse clock, and bootstrap deployment resources.
    expect(
      createHash("sha256")
        .update(JSON.stringify(newer.map(canonical).sort()))
        .digest("hex"),
    ).toBe("c3db0361555459d6421609d75aa93aedfafbc58b368f54cedf5e88be95b0b1e3");
    const deployCap = `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-Deploy`;
    for (const action of ["iam:CreateRole", "iam:PutRolePermissionsBoundary"]) {
      expect(
        evaluate(
          NONE,
          deployBoundary,
          {
            principal: DEPLOY,
            action,
            resource: role("Wardensec-Other"),
            context: { "iam:PermissionsBoundary": deployCap },
          },
          ACCOUNT,
        ).verdict,
      ).toBe("deny");
    }

    const generated = (res: Record<string, CfnObject>) =>
      Object.keys(res).filter((id) => {
        const name = (res[id]?.Properties as CfnObject | undefined)?.ManagedPolicyName;
        return (
          res[id]?.Type === "AWS::IAM::ManagedPolicy" && typeof name === "string" && /^Wardensec-Deploy-\d+$/.test(name)
        );
      });
    const was = parseTemplate(before).Resources as Record<string, CfnObject>;
    const moved = parseTemplate(readFileSync(`${ROOT}/${DEPLOY_FILE}`, "utf8")).Resources as Record<string, CfnObject>;
    expect(generated(resources)).toEqual([]);
    // The documents main held and the deploy-policy template holds; one the generator adds or drops is the
    // generator's, and tools/deploy-policy.test.ts holds every one of them to no Roles.
    const kept = generated(was)
      .filter((id) => generated(moved).includes(id))
      .sort();
    expect(kept.length).toBeGreaterThan(0);
    const diff: string[] = [];
    for (const id of kept) {
      const a = was[id] as CfnObject;
      const b = moved[id] as CfnObject;
      for (const key of [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => k !== "Properties"))
        if (JSON.stringify(a[key]) !== JSON.stringify(b[key])) diff.push(`~ ${id}.${key}`);
      const pa = a.Properties as CfnObject;
      const pb = b.Properties as CfnObject;
      for (const key of [...new Set([...Object.keys(pa), ...Object.keys(pb)])].filter((k) => k !== "PolicyDocument")) {
        if (!(key in pb)) diff.push(`- ${id}.${key} ${JSON.stringify(pa[key])}`);
        else if (!(key in pa)) diff.push(`+ ${id}.${key} ${JSON.stringify(pb[key])}`);
        else if (JSON.stringify(pa[key]) !== JSON.stringify(pb[key])) diff.push(`~ ${id}.${key}`);
      }
    }
    for (const id of kept) {
      expect(was[id]?.Metadata).toBeUndefined();
      expect(moved[id]?.Metadata).toEqual({ ApprovedNetworkCapacity: expect.any(Number) });
    }
    expect(diff).toEqual(kept.flatMap((id) => [`~ ${id}.Metadata`, `- ${id}.Roles [{"Ref":"DeployRole"}]`]));
  });

  it("is assumed by CloudFormation for this account's wardensec- stacks only", () => {
    const doc = props(render(), "DeployRole").AssumeRolePolicyDocument as unknown as Policy;
    expect(doc.Statement).toEqual([
      {
        Effect: "Allow",
        Principal: { Service: "cloudformation.amazonaws.com" },
        Action: "sts:AssumeRole",
        Condition: {
          StringEquals: { "aws:SourceAccount": ACCOUNT },
          ArnLike: { "aws:SourceArn": `arn:${P}:cloudformation:*:${ACCOUNT}:stack/wardensec-*/*` },
        },
      },
    ]);
  });
});

describe("the base and the release store name no other account", () => {
  it("names this account alone, whatever the parameters", () => {
    const text = JSON.stringify(template.Resources);
    const accounts = new Set([...text.matchAll(/iam::\$\{([A-Za-z:]+)\}/g)].map((m) => m[1]));
    expect([...accounts].sort()).toEqual(["AWS::AccountId"]);
    expect(JSON.stringify(template)).not.toMatch(/Witness/);
  });
});

// The release store is its own stack, created, sealed, rolled back and deleted as Wardensec-Deploy: its
// management locks admit that role alone, before the seal and after, so ECR's lockout check and S3's rollback never
// refuse the role, and the bootstrap administrator never manages the store, only puts the gate's two files until the
// seal.
describe("the release store's management locks, before and after the seal", () => {
  const BOOT = { BootstrapPrincipalArn: BOOTSTRAP };
  const SEALED = { BootstrapPrincipalArn: "" };
  const bucketAsk = (principal: string, action: string, over: Params) =>
    evaluate(bucketPolicy(over), ANY, { principal, action, resource: `arn:${P}:s3:::${BUCKET}` }, ACCOUNT);

  it("lets only Wardensec-Deploy put or delete the release bucket's policy, the bootstrap never", () => {
    for (const action of ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy"]) {
      for (const over of [BOOT, SEALED]) {
        expect(bucketAsk(BOOTSTRAP, action, over).deniedBy, action).toContain("OnlyDeployManages");
        expect(bucketAsk(ADMIN, action, over).deniedBy, action).toContain("OnlyDeployManages");
        expect(bucketAsk(DEPLOY, action, over).deniedBy, action).not.toContain("OnlyDeployManages");
      }
    }
  });

  it("lets only Wardensec-Deploy set a repository policy or delete a repository, the bootstrap never", () => {
    for (const id of ["ImageRepository", "ChartRepository"]) {
      // A repository policy names no Resource: each statement is about the repository it is attached to.
      const onRepo = (over: Params): Policy => {
        const p = repoPolicy(id, over);
        return { ...p, Statement: p.Statement.map((st) => ({ Resource: "*", ...st })) };
      };
      for (const action of ["ecr:DeleteRepository", "ecr:SetRepositoryPolicy"]) {
        const repoAsk = (principal: string, over: Params) =>
          evaluate(
            onRepo(over),
            ANY,
            { principal, action, resource: `arn:${P}:ecr:${REGION}:${ACCOUNT}:repository/x` },
            ACCOUNT,
          );
        for (const over of [BOOT, SEALED]) {
          expect(repoAsk(BOOTSTRAP, over).deniedBy, `${id} ${action}`).toContain("OnlyDeployManages");
          expect(repoAsk(DEPLOY, over).deniedBy, `${id} ${action}`).not.toContain("OnlyDeployManages");
        }
      }
      // Nothing of a repository reads the bootstrap: the seal leaves both as they are.
      expect(repoPolicy(id, BOOT)).toEqual(repoPolicy(id, SEALED));
    }
  });
});

describe("the installer's narrow reads", () => {
  const installer = props(render(), "InstallerRole");
  const boundary = props(render(), "InstallerBoundary").PolicyDocument as unknown as Policy;
  // Its grant is the boundary's own document, attached; its inline policy only denies.
  const policy: Policy = {
    Version: "2012-10-17",
    Statement: [
      ...boundary.Statement,
      ...((installer.Policies as unknown as { PolicyDocument: Policy }[])[0] as { PolicyDocument: Policy })
        .PolicyDocument.Statement,
    ],
  };
  const both = (action: string, resource: string) =>
    [policy, boundary].every(
      (p) => evaluate(NONE, p, { principal: INSTALLER, action, resource }, ACCOUNT).verdict === "allow",
    );
  const authority = (g: string) => `arn:${P}:s3:::wardensec-authority-${ACCOUNT}-${INSTALL}-${g}`;

  it("reads authority position 0 of this install, in any generation, and no other record or bucket", () => {
    expect(both("s3:GetObject", `${authority("g01")}/r/000000000000.json`)).toBe(true);
    expect(both("s3:GetObject", `${authority("g02")}/r/000000000000.json`)).toBe(true);
    expect(both("s3:ListBucket", authority("g01"))).toBe(true);
    expect(both("s3:GetObject", `${authority("g01")}/r/000000000001.json`)).toBe(false);
    expect(both("s3:GetObject", `arn:${P}:s3:::wardensec-authority-${ACCOUNT}-stuvwxyz-g01/r/000000000000.json`)).toBe(
      false,
    );
    expect(both("s3:ListBucket", `arn:${P}:s3:::wardensec-state-${ACCOUNT}-${INSTALL}`)).toBe(false);
  });

  it("reads OIDC providers of this account only", () => {
    expect(both("iam:GetOpenIDConnectProvider", `arn:${P}:iam::${ACCOUNT}:oidc-provider/oidc.eks.x/id/Y`)).toBe(true);
    expect(both("iam:GetOpenIDConnectProvider", `arn:${P}:iam::${STRANGER}:oidc-provider/oidc.eks.x/id/Y`)).toBe(false);
    expect(both("iam:GetSAMLProvider", `arn:${P}:iam::${ACCOUNT}:saml-provider/x`)).toBe(false);
  });
});

// The deploy role's generated managed policies live in their own inline template, created after the base and before
// the gate, so the base keeps its headroom whatever the generator grows to.
describe("the deploy role's generated policies", () => {
  const deploy = parseTemplate(readFileSync(`${ROOT}/${DEPLOY_FILE}`, "utf8"));
  const own = deploy.Resources as Record<string, CfnObject>;

  it("live in wardensec-base-deploy.yaml: Wardensec-Deploy-1..n and the fuse, each attached to no identity", () => {
    const ids = Object.keys(own);
    expect(ids.length).toBeGreaterThan(1);
    expect(ids.at(-1)).toBe("DeployFusePolicy");
    ids.slice(0, -1).forEach((id, i) => {
      const r = own[id] as CfnObject;
      expect(r.Type, id).toBe("AWS::IAM::ManagedPolicy");
      const p = r.Properties as CfnObject;
      expect(p.ManagedPolicyName, id).toBe(i < 6 ? `Wardensec-Deploy-${i + 1}` : `Wardensec-Deploy-Defend-${i - 5}`);
      expect(Object.keys(p).sort(), id).toEqual(["ManagedPolicyName", "PolicyDocument"]);
    });
    const fuse = own.DeployFusePolicy as CfnObject;
    expect(fuse.Type).toBe("AWS::IAM::ManagedPolicy");
    const fuseProps = fuse.Properties as CfnObject;
    expect(fuseProps.ManagedPolicyName).toBe("Wardensec-Deploy-Fuse");
    expect(Object.keys(fuseProps).sort()).toEqual(["ManagedPolicyName", "PolicyDocument"]);
  });

  it("leaves the base the role and its boundary, and no Wardensec-Deploy-<n> of its own", () => {
    const policies = Object.values(resources)
      .filter((r) => r.Type === "AWS::IAM::ManagedPolicy")
      .map((r) => (r.Properties as CfnObject).ManagedPolicyName);
    expect(policies.filter((n) => /^Wardensec-Deploy-\d+$/.test(String(n)))).toEqual([]);
    const role = props(render(), "DeployRole");
    expect(role.RoleName).toBe("Wardensec-Deploy");
    expect(role.PermissionsBoundary).toBe(`arn:${P}:iam::${ACCOUNT}:policy/Y`);
    expect(props(render(), "DeployBoundary").ManagedPolicyName).toBe("Wardensec-Boundary-Deploy");
  });

  it("takes the base's install, node role and cluster parameters as the base declares them", () => {
    const params = deploy.Parameters as Record<string, CfnObject>;
    const baseParams = template.Parameters as Record<string, CfnObject>;
    expect(Object.keys(params).sort()).toEqual(
      [
        "ApprovedEksAuditLogGroupArn",
        ...Array.from({ length: 6 }, (_, i) => `ApprovedEksNetwork${i + 1}`),
        "ApprovedEksSecurityGroupId",
        "ApprovedEksVpcId",
        "ApprovedPublicZoneId",
        "ApprovedTrailLogGroupArn",
        "EdgeUserPoolArn",
        "EdgeWebAclArn",
        "Hosting",
        "InstallId",
        "InstallerClusterName",
        "NodeRoleArn",
        "OwnVpcId",
      ].sort(),
    );
    expect(params.Hosting).toMatchObject({ Default: "eks", AllowedValues: ["eks"] });
    for (const k of ["InstallId", "InstallerClusterName", "NodeRoleArn"]) {
      const { Description: _deployDescription, ...declared } = params[k] as CfnObject;
      const { Description: _baseDescription, ...baseDeclaration } = baseParams[k] as CfnObject;
      expect(declared, k).toEqual(baseDeclaration);
    }
    const nonempty = (v: CfnValue) => ({ "Fn::Not": [{ "Fn::Equals": [v, ""] }] });
    expect(deploy.Conditions).toEqual({
      InstallerClusterNamed: (template.Conditions as CfnObject).InstallerClusterNamed,
      HasNodeRole: (template.Conditions as CfnObject).HasNodeRole,
      HasTrailGroup: nonempty({ Ref: "ApprovedTrailLogGroupArn" }),
      HasAuditGroup: nonempty({ Ref: "ApprovedEksAuditLogGroupArn" }),
      HasPublicZone: nonempty({ Ref: "ApprovedPublicZoneId" }),
      ...Object.fromEntries(
        Array.from({ length: 6 }, (_, i) => [
          `Net${i + 1}`,
          nonempty({ "Fn::Join": [",", { Ref: `ApprovedEksNetwork${i + 1}` }] }),
        ]),
      ),
    });
    expect(deploy.Outputs).toBeUndefined();
  });

  it("is a release file delivered inline: canonical, within the inline limit with its headroom", () => {
    expect(RELEASE_FILES_V2).toContain("wardensec-base-deploy.yaml");
    expect(deliveryOf("wardensec-base-deploy.yaml")).toEqual(["inline"]);
    const bytes = shippedTemplate(readFileSync(`${ROOT}/${DEPLOY_FILE}`));
    expect(bytes.length, `${INLINE_TEMPLATE_MAX - bytes.length} bytes of headroom`).toBeLessThanOrEqual(
      INLINE_TEMPLATE_MAX - INLINE_HEADROOM,
    );
    expect(templateShape(bytes)).toEqual([]);
  });
});

describe("the operator roles", () => {
  const SUBJECT = "repo:example-org/warden:ref:refs/heads/main";
  const created = (over: Params = {}) => made({ OperatorRoles: "create", OperatorPermissionSets: "*", ...over });
  const trust = (r: CfnObject, id: string) =>
    (props(r, id).AssumeRolePolicyDocument as unknown as { Statement: Statement[] }).Statement;

  const principalArns = (r: CfnObject, id: string): string[] => {
    const like = trust(r, id)[0]?.Condition?.ArnLike as unknown as Record<string, string[]> | undefined;
    return like?.["aws:PrincipalArn"] ?? [];
  };

  it("makes none when the account already holds them", () => {
    for (const id of [...OPERATOR_ROLES, "GitHubOidcProvider"]) expect(made()[id], id).toBeUndefined();
  });

  it("makes the three human roles under the names the checklist reads, each admitting this account's Identity Center only", () => {
    const r = created();
    const names = ["IacDeployRole", "AnalystRole", "OperatorRole"].map((id) => props(r, id).RoleName);
    expect(names).toEqual([
      OPERATOR_ROLE_DEFAULTS.IacDeployRoleName,
      OPERATOR_ROLE_DEFAULTS.AnalystRoleName,
      OPERATOR_ROLE_DEFAULTS.OperatorRoleName,
    ]);
    for (const id of ["IacDeployRole", "AnalystRole", "OperatorRole"]) {
      const doc = JSON.stringify({ Statement: trust(r, id) });
      const parsed = parsePolicyDocument(encodeURIComponent(doc), "url") ?? [];
      expect(humanTrustGuard(parsed, role("wardensec-analyst")), id).toBe("identity-center");
      expect(JSON.stringify(trust(r, id)), id).not.toContain("MultiFactorAuthPresent");
      expect(trust(r, id)[0]?.Condition?.ArnLike, id).toEqual({
        "aws:PrincipalArn": `arn:${P}:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/*`,
      });
      if (id === "AnalystRole" || id === "OperatorRole")
        expect(props(r, id).Policies).toEqual([
          {
            PolicyName: "ReadReaderConfiguration",
            PolicyDocument: {
              Version: "2012-10-17",
              Statement: [
                {
                  Sid: "ReaderConfiguration",
                  Effect: "Allow",
                  Action: "cloudformation:DescribeStacks",
                  Resource: ["wardensec-base", "wardensec-hub"].map(
                    (name) => `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/*`,
                  ),
                },
              ],
            },
          },
        ]);
      else expect(props(r, id).Policies, id).toBeUndefined();
      expect(props(r, id).ManagedPolicyArns, id).toBeUndefined();
    }
    expect(r.PolicyCheckRole).toBeUndefined();
  });

  it("narrows the human roles to the named permission sets, in the path with and without an Identity Center Region", () => {
    const r = created({ OperatorPermissionSets: "Admins,Auditors" });
    const sso = `arn:${P}:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com`;
    for (const id of ["IacDeployRole", "AnalystRole", "OperatorRole"]) {
      const patterns = principalArns(r, id);
      expect([...new Set(patterns)].sort(), id).toEqual(
        ["Admins", "Auditors"]
          .flatMap((n) => [
            `${sso}/AWSReservedSSO_${n}_????????????????`,
            `${sso}/*/AWSReservedSSO_${n}_????????????????`,
          ])
          .sort(),
      );
    }
    const four = created({ OperatorPermissionSets: "A,B,C,D" });
    expect(new Set(principalArns(four, "OperatorRole")).size).toBe(8);
  });

  it("admits the one named IAM user with MFA present, and nobody when none is named (E3)", () => {
    const user = `arn:${P}:iam::${ACCOUNT}:user/installer`;
    const r = created({ InstallerTrust: "iam-user-mfa", InstallerPrincipals: [user], OperatorPermissionSets: "" });
    for (const id of ["IacDeployRole", "AnalystRole", "OperatorRole"]) {
      const statements = trust(r, id);
      expect(statements, id).toHaveLength(1);
      const named = statements[0];
      expect(named?.Principal, id).toMatchObject({ AWS: [user] });
      expect(named?.Condition, id).toMatchObject({ Bool: { "aws:MultiFactorAuthPresent": "true" } });
      expect(JSON.stringify(named), id).not.toContain("*");
    }
    for (const id of ["IacDeployRole", "AnalystRole", "OperatorRole"]) {
      expect(trust(created(), id), id).toHaveLength(1);
    }
  });

  it("makes the policy-check role only when a repository and branch are named, trusting exactly those", () => {
    const r = created({ PolicyCheckSubjects: [SUBJECT] });
    const [statement] = trust(r, "PolicyCheckRole");
    expect(statement?.Condition).toMatchObject({
      StringEquals: { "token.actions.githubusercontent.com:sub": [SUBJECT] },
    });
    expect(props(r, "GitHubOidcProvider").Url).toBe("https://token.actions.githubusercontent.com");
    const have = `arn:${P}:iam::${ACCOUNT}:oidc-provider/token.actions.githubusercontent.com`;
    expect(created({ PolicyCheckSubjects: [SUBJECT], GitHubOidcProviderArn: have }).GitHubOidcProvider).toBeUndefined();
  });

  // The roles sit outside Wardensec-*, which is all the deploy role's writes name, and the installer denies every
  // role write and every assume: neither can reach these roles, whoever made them.
  it("gives neither the installer nor the deploy role any way to assume or edit them", () => {
    const names = Object.values(OPERATOR_ROLE_DEFAULTS).map((n) => role(n));
    const writes = [
      "sts:AssumeRole",
      "sts:SetSourceIdentity",
      "iam:UpdateAssumeRolePolicy",
      "iam:PutRolePolicy",
      "iam:AttachRolePolicy",
      "iam:PutRolePermissionsBoundary",
      "iam:DeleteRole",
      "iam:TagRole",
      "iam:UpdateRole",
    ];
    const reaches = (policy: Policy, principal: string) =>
      names.flatMap((resource) =>
        writes.filter((action) => evaluate(NONE, policy, { principal, action, resource }, ACCOUNT).verdict === "allow"),
      );

    const rendered = render({ OperatorRoles: "create" });
    const boundary = props(rendered, "InstallerBoundary").PolicyDocument as unknown as Policy;
    const inline = (
      (props(rendered, "InstallerRole").Policies as unknown as { PolicyDocument: Policy }[])[0] as {
        PolicyDocument: Policy;
      }
    ).PolicyDocument;
    expect(
      reaches({ Version: "2012-10-17", Statement: [...boundary.Statement, ...inline.Statement] }, INSTALLER),
    ).toEqual([]);

    const deploy = parseTemplate(readFileSync(`${ROOT}/${DEPLOY_FILE}`, "utf8"));
    const refs = {
      Hosting: "eks",
      InstallId: INSTALL,
      InstallerClusterName: "prod-1",
      NodeRoleArn: NODE,
      OwnVpcId: "",
      ApprovedPublicZoneId: "",
      ApprovedTrailLogGroupArn: "",
      ApprovedEksAuditLogGroupArn: "",
      ApprovedEksVpcId: "vpc-0123456789abcdef0",
      ApprovedEksSecurityGroupId: "sg-0123456789abcdef0",
      EdgeWebAclArn: `arn:aws:wafv2:${REGION}:${ACCOUNT}:regional/webacl/wardensec-edge/example`,
      EdgeUserPoolArn: `arn:aws:cognito-idp:${REGION}:${ACCOUNT}:userpool/${REGION}_Example123`,
      ...Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`ApprovedEksNetwork${i + 1}`, []])),
    };
    const pieces: Omit<NormaliseMap, "conditions"> = {
      pseudo: { "AWS::Partition": P, "AWS::AccountId": ACCOUNT, "AWS::Region": REGION },
      refs,
      getAtts: {},
    };
    const policies = normalise(deploy.Resources as unknown as CfnValue, {
      ...pieces,
      conditions: evaluateConditions(deploy, pieces),
    }) as CfnObject;
    // The generated grants only: the fuse policy beside them is a timed Deny, never one of Deploy's grants.
    const statements = Object.entries(policies)
      .filter(([id]) => /^DeployPolicy\d+$/.test(id))
      .flatMap(([, r]) => (((r as CfnObject).Properties as CfnObject).PolicyDocument as unknown as Policy).Statement);
    expect(statements.length).toBeGreaterThan(0);
    expect(reaches({ Version: "2012-10-17", Statement: statements }, DEPLOY)).toEqual([]);
    // The control: the same statements do let it edit a role it owns, so the empty answer above is not an empty reader.
    const own = { principal: DEPLOY, action: "iam:UpdateAssumeRolePolicy", resource: role("Wardensec-Gate") };
    expect(evaluate(NONE, { Version: "2012-10-17", Statement: statements }, own, ACCOUNT).verdict).toBe("allow");
  });

  it("leaves the installer's boundary and its denies as they were", () => {
    const installer = props(render({ OperatorRoles: "create" }), "InstallerRole");
    const text = JSON.stringify(installer.Policies);
    for (const deny of ["iam:Create*", "iam:Attach*", "iam:PassRole", "sts:AssumeRole*"]) expect(text).toContain(deny);
    const boundary = JSON.stringify(props(render({ OperatorRoles: "create" }), "InstallerBoundary"));
    expect(boundary).not.toMatch(/wardensec-(iac-deploy|analyst|operator|policy-check)/);
  });

  const ledgerKeyArn = `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000001`;
  function renderedAuditor() {
    const signIn = parseTemplate(readFileSync(`${ROOT}/infra/cloudformation/wardensec-base-sign-in.yaml`, "utf8"));
    const map = mapFor({ LedgerKeyArn: ledgerKeyArn, OperatorPermissionSets: "Audit", OperatorRoles: "create" });
    const r = normalise(
      { AuditorRole: (signIn.Resources as CfnObject).AuditorRole as CfnObject },
      {
        ...map,
        conditions: { ...map.conditions, OperatorSetsNamed: true, HasOperatorSets: true, UseAuditorIamUser: false },
      },
    ) as CfnObject;
    return props(r, "AuditorRole");
  }

  it("admits only the selected audit permission set", () => {
    const auditor = renderedAuditor();
    const trust = (auditor.AssumeRolePolicyDocument as unknown as Policy).Statement[0];
    const patterns = trust?.Condition?.ArnLike?.["aws:PrincipalArn"] as string[];
    for (const path of ["", "eu-west-1/"]) {
      const prefix = `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/${path}AWSReservedSSO_`;
      for (const [name, allowed] of [
        ["Audit_0123456789abcdef", true],
        ["Audit_ReadOnly_0123456789abcdef", false],
        ["Audit_0123456789abcdef0", false],
      ] as const)
        expect(patterns.some((pattern) => glob(pattern, prefix + name, false))).toBe(allowed);
    }
  });

  it("admits both named auditor IAM users only with MFA", () => {
    const signIn = parseTemplate(readFileSync(`${ROOT}/infra/cloudformation/wardensec-base-sign-in.yaml`, "utf8"));
    const users = ["release-auditor", "ops/auditor"].map((name) => `arn:aws:iam::${ACCOUNT}:user/${name}`);
    const map = mapFor({ LedgerKeyArn: ledgerKeyArn, OperatorRoles: "create" });
    const raw = (signIn.Parameters as CfnObject).AuditorIamUser as CfnObject;
    expect(new RegExp(String(raw.AllowedPattern)).test(users.join(","))).toBe(true);
    const auditor = normalise((signIn.Resources as CfnObject).AuditorRole as CfnObject, {
      ...map,
      refs: { ...map.refs, AuditorIamUser: users.join(",") },
      conditions: { ...map.conditions, HasOperatorSets: false, UseAuditorIamUser: true },
    }) as CfnObject;
    const trust = (auditor.Properties as CfnObject).AssumeRolePolicyDocument as unknown as Policy;
    const resource = `arn:aws:iam::${ACCOUNT}:role/wardensec-auditor`;
    expect(trust.Statement).toHaveLength(1);
    expect(trust.Statement[0]?.Principal).toEqual({ AWS: `arn:aws:iam::${ACCOUNT}:root` });
    const scoped = { ...trust, Statement: trust.Statement.map((statement) => ({ ...statement, Resource: resource })) };
    for (const user of [...users, `arn:aws:iam::${ACCOUNT}:user/unlisted`]) {
      for (const mfa of [undefined, "false", "true"] as const) {
        const context = {
          "aws:PrincipalArn": user,
          ...(mfa === undefined ? {} : { "aws:MultiFactorAuthPresent": mfa }),
        };
        expect(
          evaluate(NONE, scoped, { principal: user, action: "sts:AssumeRole", resource, context }, ACCOUNT).verdict,
        ).toBe(users.includes(user) && mfa === "true" ? "allow" : "implicit deny");
      }
    }
  });

  it("reads the encrypted run streams only under their own encryption context", () => {
    const doc = (renderedAuditor().Policies as unknown as [{ PolicyDocument: Policy }])[0].PolicyDocument;
    const group = `arn:aws:logs:${REGION}:${ACCOUNT}:log-group:/wardensec/ledger/${INSTALL}`;
    const keyPolicy = props(render({}), "LedgerKey").KeyPolicy as unknown as Policy;
    expect(keyPolicy.Statement).toContainEqual({
      Sid: "AccountAdministration",
      Effect: "Allow",
      Principal: { AWS: `arn:aws:iam::${ACCOUNT}:root` },
      Action: "kms:*",
      Resource: "*",
    });
    expect(doc.Statement.find((s) => s.Sid === "ReadEncryptedLedger")).toMatchObject({
      Resource: ledgerKeyArn,
      Condition: {
        StringEquals: { "kms:ViaService": `logs.${REGION}.amazonaws.com`, "kms:EncryptionContext:aws:logs:arn": group },
      },
    });
    const verify = (action: string, resource: string, contextGroup: string) =>
      evaluate(
        NONE,
        doc,
        {
          principal: role("wardensec-auditor"),
          action,
          resource,
          context: {
            "kms:ViaService": `logs.${REGION}.amazonaws.com`,
            "kms:EncryptionContext:aws:logs:arn": contextGroup,
          },
        },
        ACCOUNT,
      ).verdict;
    for (const action of ["logs:GetLogEvents", "logs:DescribeLogStreams"])
      expect(verify(action, `${group}:log-stream:run`, group)).toBe("allow");
    expect(verify("kms:Decrypt", ledgerKeyArn, group)).toBe("allow");
    expect(verify("kms:Decrypt", ledgerKeyArn, `${group}-other`)).toBe("implicit deny");
    expect(verify("kms:Decrypt", `${ledgerKeyArn}2`, group)).toBe("implicit deny");
  });

  it("scopes auditor reads to the install records and hub role", () => {
    const auditor = renderedAuditor();
    const doc = (auditor.Policies as unknown as [{ PolicyDocument: Policy }])[0].PolicyDocument;
    const bucket = `arn:aws:s3:::wardensec-state-${ACCOUNT}-${INSTALL}`;
    expect(doc.Statement.find((s) => s.Sid === "RunRecords")?.Resource).toEqual([
      bucket,
      `${bucket}/wardensec/${INSTALL}/*`,
    ]);
    for (const [name, verdict] of [
      ["Wardensec-Hub-ReadOnly", "allow"],
      ["Wardensec-Deploy", "implicit deny"],
    ] as const)
      expect(
        evaluate(
          NONE,
          doc,
          { principal: role("wardensec-auditor"), action: "iam:ListRoleTags", resource: role(name), context: {} },
          ACCOUNT,
        ).verdict,
      ).toBe(verdict);
  });

  it("defines the dedicated operational logs KMS key and the scoped read-only auditor role in base-sign-in", () => {
    const signIn = parseTemplate(readFileSync(`${ROOT}/infra/cloudformation/wardensec-base-sign-in.yaml`, "utf8"));
    const signInRes = signIn.Resources as Record<string, CfnObject>;
    const logsKey = signInRes.LogsKey?.Properties as CfnObject;
    expect(logsKey.EnableKeyRotation).toBe(true);
    expect(JSON.stringify(logsKey.KeyPolicy)).toContain("/wardensec/gate");
    expect(JSON.stringify(logsKey.KeyPolicy)).toContain("/wardensec/dns-queries");
    expect((signIn.Outputs as Record<string, CfnObject>).LogsKeyArn).toBeDefined();

    const gate = parseTemplate(readFileSync(`${ROOT}/infra/cloudformation/wardensec-gate.yaml`, "utf8"));
    const boundaries = parseTemplate(readFileSync(`${ROOT}/infra/cloudformation/wardensec-boundaries.yaml`, "utf8"));
    const gateLog = (gate.Resources as Record<string, CfnObject>).GateLogGroup?.Properties as CfnObject | undefined;
    const dnsLog = (boundaries.Resources as Record<string, CfnObject>).DnsQueryLogGroup?.Properties as
      | CfnObject
      | undefined;
    expect(gateLog?.KmsKeyId).toEqual({ Ref: "LogsKeyArn" });
    expect(dnsLog?.KmsKeyId).toEqual({ Ref: "LogsKeyArn" });

    const auditor = signInRes.AuditorRole?.Properties as CfnObject;
    expect(auditor.RoleName).toBe("wardensec-auditor");
    expect(auditor.MaxSessionDuration).toBe(3600);
    const auditorPolicy = JSON.stringify(auditor.Policies);
    expect(auditorPolicy).toContain("s3:GetObjectVersion");
    expect(auditorPolicy).toContain("logs:GetLogEvents");
    expect(auditorPolicy).toContain("cloudformation:DescribeStacks");
    expect(auditorPolicy).not.toMatch(/PutObject|DeleteObject|PutRolePolicy/);
  });
});
