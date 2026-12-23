import {
  type CfnObject,
  type CfnValue,
  evaluateConditions,
  type NormaliseMap,
  normalise,
  parseTemplate,
} from "./cfn.js";
import { loadTemplate, readTemplateText, TEMPLATES, type Template } from "./policy-docs.js";
import { evaluate, type Policy, type Request } from "./policy-eval.js";
import { shippedTemplate } from "./release/shipped.js";

export const P = "aws";
export const ACCOUNT = "111122223333";
export const REGION = "eu-central-1";
export const INSTALL = "abcdefgh";
export const role = (name: string, account = ACCOUNT) => `arn:${P}:iam::${account}:role/${name}`;
const INSTALLER = role("Wardensec-Installer");
const ARTIFACTS = `wardensec-templates-${ACCOUNT}-${REGION}-${INSTALL}`;
export const RELEASE = `wardensec-release-${ACCOUNT}-${INSTALL}`;
export const AUTHORITY = `wardensec-authority-${ACCOUNT}-${INSTALL}-g01`;
export const SIGNED = `wardensec-signed-${ACCOUNT}-${INSTALL}`;
export const STATE = `wardensec-state-${ACCOUNT}-${INSTALL}`;
export const s3 = (bucket: string, key?: string) => `arn:${P}:s3:::${bucket}${key === undefined ? "" : `/${key}`}`;

export type Ask = { action: string; resource: string; context?: Request["context"] };
const NONE: Policy = { Version: "2012-10-17", Statement: [] };
const BASE = TEMPLATES.find((t) => t.name === "base") as Template;
const HUB = TEMPLATES.find((t) => t.name === "hub") as Template;

// The base, and the release store beside it, rendered with the same values into one map of resources.
function renderBase(): Record<string, CfnObject> {
  const out: Record<string, CfnObject> = {};
  for (const t of [BASE, TEMPLATES.find((x) => x.name === "release") as Template]) Object.assign(out, renderOne(t));
  return out;
}

function renderOne(t: Template, operatorRoles = "existing"): Record<string, CfnObject> {
  const template =
    t === BASE ? parseTemplate(shippedTemplate(Buffer.from(readTemplateText(t))).toString("utf8")) : loadTemplate(t);
  const map: Omit<NormaliseMap, "conditions"> = {
    pseudo: {
      "AWS::Partition": P,
      "AWS::AccountId": ACCOUNT,
      "AWS::Region": REGION,
      "AWS::URLSuffix": "amazonaws.com",
    },
    refs: {
      SbomSourceAccount: ACCOUNT,
      ConsoleHostname: "console.wardensec.example.com",
      SigningHostname: "sign.wardensec.example.com",
      DefendProduct: "watch",
      UserPool: `${REGION}_Example123`,
      UserPoolClient: "clientabcdefgh",
      UserPoolDomain: `wardensec-edge-${INSTALL}`,
      SecretsKey: "00000000-0000-4000-8000-000000000002",
      PublicZoneName: "",
      ExistingPublicZoneId: "Z0123456789ABCDEFGHIJ",
      LedgerKey: "00000000-0000-4000-8000-000000000001",
      OwnVpc: "vpc-0123456789abcdef0",
      InstallId: INSTALL,
      DeployJournalVersion: "",
      DeployRoleSuffix: "",
      Hosting: "eks",
      InstallerTrust: "role",
      InstallerClusterName: "prod-1",
      InstallerPrincipals: [role("Admin")],
      PermissionSetName: "",
      BootstrapPrincipalArn: "",
      GateZipSha256: "a".repeat(64),
      GateTemplateSha256: "c".repeat(64),
      OrgId: "o-abcdefghij",
      NodeRoleArn: "",
      OperatorRoles: operatorRoles,
      OperatorPermissionSets: "",
      PolicyCheckSubjects: [],
      GitHubOidcProviderArn: "",
      Retiring: "no",
      ReleaseBucket: RELEASE,
      DeploymentArtifacts: ARTIFACTS,
      DeploymentCustodianArn: role("Admin"),
      BootstrapDeploymentBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-BootstrapDeployment`,
      InstallerBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-Installer`,
      GateMeasurementPolicy: `arn:${P}:iam::${ACCOUNT}:policy/wardensec/InventoryRead`,
      GateMeasurementBoundary: `arn:${P}:iam::${ACCOUNT}:policy/wardensec/InventoryBoundary`,
      MemberAdminBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-MemberAdmin`,
      DeployBoundary: `arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-Deploy`,
      DeployRole: "Wardensec-Deploy",
    },
    getAtts: {
      "DeploymentArtifacts.Arn": s3(ARTIFACTS),
      "SecretsKey.Arn": `arn:${P}:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000002`,
      "SbomKey.Arn": `arn:${P}:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000003`,
      "UserPool.Arn": `arn:${P}:cognito-idp:${REGION}:${ACCOUNT}:userpool/${REGION}_Example123`,
      "LedgerKey.Arn": `arn:${P}:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000001`,
      "InstallerRole.Arn": INSTALLER,
      "DeployRole.Arn": role("Wardensec-Deploy"),
    },
  };
  const full = { ...map, conditions: evaluateConditions(template, map) };
  const out: Record<string, CfnObject> = {};
  for (const [id, r] of Object.entries(template.Resources as Record<string, CfnObject>)) {
    if (typeof r.Condition === "string" && !full.conditions[r.Condition]) continue;
    out[id] = normalise(r.Properties as CfnValue, full) as CfnObject;
  }
  return out;
}

export function renderLedgerKey(): Policy {
  const key = renderBase().LedgerKey?.KeyPolicy;
  if (!key) throw new Error("The administrator ledger key is missing its policy");
  return key as unknown as Policy;
}

export function renderHub(
  id: string,
  name: string,
  real: string,
  analyst = "",
  options: { auditor?: string; document?: string; hosting?: "eks" | "ecs" } = {},
): Policy {
  const template = loadTemplate(HUB);
  const resources = template.Resources as Record<string, CfnObject>;
  const parameters = template.Parameters as Record<string, CfnObject>;
  const defaults = Object.fromEntries(
    Object.entries(parameters)
      .filter(([, p]) => p.Default !== undefined)
      .map(([k, p]) => [
        k,
        p.Type === "CommaDelimitedList"
          ? String(p.Default)
              .split(",")
              .filter((s) => s !== "")
          : String(p.Default),
      ]),
  );
  const map: Omit<NormaliseMap, "conditions"> = {
    pseudo: { "AWS::Partition": P, "AWS::AccountId": ACCOUNT, "AWS::Region": REGION },
    refs: {
      ...Object.fromEntries(Object.keys(resources).map((k) => [k, k])),
      ...defaults,
      InstallId: INSTALL,
      Hosting: "eks",
      ClusterName: "prod-1",
      NatEgressCidrs: ["198.51.100.1/32"],
      ClusterAuditLogGroup: "/aws/eks/prod-1/cluster",
      TrailLogGroupName: "trail",
      AnalystRoleName: analyst,
      AuditorRoleName: options.auditor ?? "",
      OperatorRoleName: "",
      SpokeRoleName: "Wardensec-Spoke-ReadOnly",
      WitnessAccountId: "",
      ConsoleEnabled: options.hosting ? "true" : "false",
      ...(options.hosting ? { Hosting: options.hosting, DefendEnabled: "yes", NotaryCodeVersion: "v1" } : {}),
      ManagedBy: "cloudformation",
      RouteTableIds: ["rtb-0abcdef012345678a"],
      EndpointIngressCidr: "10.0.0.0/16",
      DeployRoleArn: role("Wardensec-Deploy"),
      InstallerRoleArn: INSTALLER,
      OrgId: "o-abcdefghij",
      ManagementAccount: "false",
      HubRole: "Wardensec-Hub-ReadOnly",
      StateBucket: STATE,
    },
    getAtts: Object.fromEntries(Object.keys(resources).map((k) => [`${k}.Arn`, `arn:${P}:x:${k}`])),
  };
  const full = { ...map, conditions: evaluateConditions(template, map) };
  const doc = normalise(resources[id]?.Properties as CfnValue, full) as CfnObject;
  return JSON.parse(
    JSON.stringify(doc[options.document ?? "PolicyDocument"]).replaceAll(`:::${name}`, `:::${real}`),
  ) as Policy;
}

export function installedAnalyst() {
  const role = renderOne(BASE, "create").AnalystRole;
  if (!role) throw new Error("base did not create the analyst role");
  const policies = (role.Policies ?? []) as unknown as { PolicyDocument: Policy }[];
  return { role, identity: { ...NONE, Statement: policies.flatMap((p) => p.PolicyDocument.Statement) } };
}

const base = renderBase();
const installerRole = base.InstallerRole as CfnObject;
const boundary = (base.InstallerBoundary as CfnObject).PolicyDocument as unknown as Policy;
export const inline = (installerRole.Policies as unknown as { PolicyDocument: Policy }[]).map((p) => p.PolicyDocument);
// The role's identity policies: what it attaches by ARN (its boundary's own document, the one grant) and its inline
// policy.
export const attached = (installerRole.ManagedPolicyArns as unknown as string[] | undefined) ?? [];
export const identity: Policy = {
  Version: "2012-10-17",
  Statement: [
    ...(attached.includes(`arn:${P}:iam::${ACCOUNT}:policy/Wardensec-Boundary-Installer`) ? boundary.Statement : []),
    ...inline.flatMap((p) => p.Statement),
  ],
};
const releasePolicy = (base.ReleaseBucketPolicy as CfnObject).PolicyDocument as unknown as Policy;
const authorityPolicy = renderHub("AuthorityBucketPolicy", "AuthorityBucket", AUTHORITY);
const signedPolicy = renderHub("SignedCodeBucketPolicy", "SignedCodeBucket", SIGNED);

const statePolicy = renderHub("StateBucketPolicy", "StateBucket", STATE);

export function bucketPolicyOf(resource: string): Policy {
  if (resource === s3(STATE) || resource.startsWith(`${s3(STATE)}/`)) return statePolicy;
  if (resource.startsWith(s3(RELEASE))) return releasePolicy;
  if (resource.startsWith(s3(AUTHORITY))) return authorityPolicy;
  if (resource.startsWith(s3(SIGNED))) return signedPolicy;
  return NONE;
}

export function verdict(ask: Ask): string {
  const req: Request = {
    principal: INSTALLER,
    action: ask.action,
    resource: ask.resource,
    context: {
      "aws:SecureTransport": "true",
      "aws:PrincipalAccount": ACCOUNT,
      ...Object.fromEntries(
        ((installerRole.Tags ?? []) as { Key: string; Value: string }[]).map(({ Key, Value }) => [
          `aws:PrincipalTag/${Key}`,
          Value,
        ]),
      ),
      ...(ask.context ?? {}),
    },
  };
  const granted = evaluate(bucketPolicyOf(ask.resource), identity, req, ACCOUNT);
  if (granted.verdict !== "allow") return `${granted.verdict} ${granted.deniedBy.join(",")}`.trim();
  const capped = evaluate(NONE, boundary, req, ACCOUNT).verdict;
  return capped === "allow" ? "allow" : `boundary: ${capped}`;
}

// Model the resource a preflight request names. Account and discovery reads have no resource ARN.
export function preflightVerdict(action: string, input: Readonly<Record<string, unknown>>): string {
  const zone =
    action === "route53:GetHostedZone"
      ? input.Id
      : action === "route53:ListResourceRecordSets"
        ? input.HostedZoneId
        : undefined;
  const resource =
    typeof zone === "string"
      ? `arn:${P}:route53:::hostedzone/${zone.replace(/^\/hostedzone\//, "")}`
      : typeof input.RoleName === "string"
        ? role(input.RoleName)
        : String(input.PolicySourceArn ?? "*");
  return verdict({ action, resource });
}
