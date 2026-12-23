import { createHash } from "node:crypto";
import { networkInputs } from "../install/approved-network.js";
import { RELEASE_STACK, SIGN_IN_STACK, STACK_NAMES } from "../install/contract.js";
import type { JsonValue } from "../model/primitives.js";
import { canonicalHash } from "../normalise/canonical.js";
import { a02Plan, approvedBoundaryOptions, operatorRoleValues } from "./a02.js";
import type { ReleaseDirPort } from "./a03.js";
import { a03Plan } from "./a03.js";
import type { Answers } from "./answers.js";
import { alertEmailOf, ownerEmailOf } from "./answers.js";
import { CLOSE, ECS_CLOSE } from "./go.js";

const INSTALLER_MFA_WINDOW = "wardensec-base InstallerMfaWindow";

type Commits = Record<string, string>;
const obj = (v: JsonValue | undefined): Record<string, JsonValue> =>
  v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, JsonValue>) : {};
const text = (v: JsonValue | undefined): string => (typeof v === "string" ? v : "");
const sha = (s: string): string => createHash("sha256").update(s).digest("hex");

export const A02_GATE_OUTPUTS = [
  { name: "EdgeWebAclArn", stack: SIGN_IN_STACK, output: "EdgeWebAclArn" },
  { name: "LogsKeyArn", stack: SIGN_IN_STACK, output: "LogsKeyArn" },
  ...["SbomKeyArn", "EdgeUserPoolArn", "EdgeUserPoolId", "EdgeClientId", "EdgeDomain", "InstallId"].map((name) => ({
    name,
    stack: STACK_NAMES.base,
    output: name,
  })),
  { name: "ReleaseBucket", stack: RELEASE_STACK, output: "ReleaseBucketName" },
] as const;

// On a fresh install, CloudFormation assigns the physical IDs after approval. The signed plan names
// their source instead of inventing IDs. Bootstrap checks the stack, account and Region before
// passing each output to the next stack. A value already known at approval supersedes its source rule.
export const A02_DERIVED = [
  { name: "wardensec-base Hosting", rule: "the hosting approved for the install service" },
  {
    name: "wardensec-base DeployJournalVersion",
    rule: "the original conditional journal version for a fresh estate, or empty for the legacy role",
  },
  ...["wardensec-boundaries", "wardensec-release", "wardensec-gate"].map((stack) => ({
    name: `${stack} DeployRoleSuffix`,
    rule: "the role generation verified from the base stack",
  })),
  { name: "wardensec-base-deploy Hosting", rule: "the base stack's Hosting" },
  { name: "wardensec-base InstallId", rule: "eight characters drawn once when A02 runs, never redrawn" },
  {
    name: "wardensec-base InstallerTrust",
    rule: "the shape of the session that runs A02: IAM user, permission set or role",
  },
  { name: "wardensec-base InstallerPrincipals", rule: "your session's principal, for the shapes that name one" },
  {
    name: "wardensec-base PermissionSetName",
    rule: "the permission set of the session running A02, empty for an IAM user or role",
  },
  ...["wardensec-base-deploy", "wardensec-release"].flatMap((stack) =>
    ["InstallId", "NodeRoleArn"].map((name) => ({ name: `${stack} ${name}`, rule: `the base stack's ${name}` })),
  ),
  ...[
    "ApprovedTrailLogGroupArn",
    "ApprovedEksAuditLogGroupArn",
    "ApprovedPublicZoneId",
    "OwnVpcId",
    "EdgeUserPoolArn",
    "EdgeWebAclArn",
  ].map((key) => ({
    name: `wardensec-base-deploy ${key}`,
    rule: "the verified administrator stack value for this install",
  })),
  ...[
    "ConsoleHostname",
    "InstallId",
    "EdgeClientId",
    "EdgeDomain",
    "EdgeUserPoolId",
    "LedgerKeyArn",
    "AuditorIamUser",
    "OperatorRoles",
    "OperatorPermissionSets",
  ].map((key) => ({
    name: `wardensec-base-sign-in ${key}`,
    rule: "the verified base stack value for this install",
  })),
  ...[
    "EdgeWebAclArn",
    "LogsKeyArn",
    "SbomKeyArn",
    "EdgeUserPoolArn",
    "EdgeUserPoolId",
    "EdgeClientId",
    "EdgeDomain",
  ].map((key) => ({
    name: `wardensec-gate ${key}`,
    rule: "the verified sign-in or base stack output for this install",
  })),
  ...[
    "DefendProduct",
    "SbomKeyArn",
    "LogsKeyArn",
    "EdgeWebAclArn",
    "EdgeUserPoolId",
    "EdgeUserPoolArn",
    "EdgeClientId",
    "EdgeDomain",
    "ConsoleHostname",
    "SigningHostname",
    "OrgId",
    "InstallId",
    "Hosting",
    "OwnVpcId",
    "LedgerKeyArn",
  ].map((key) => ({
    name: `wardensec-boundaries ${key}`,
    rule: "the verified administrator stack value for this install",
  })),
  ...Object.entries({
    ReleaseBucket: "wardensec-release-<account>-<InstallId>",
    StateBucket: "wardensec-state-<account>-<InstallId>",
    AuthorityBucket: "wardensec-authority-<account>-<InstallId>-g<approved generation, initially 01>",
    LedgerLogGroup: "/wardensec/ledger/<InstallId>",
    TrailLogGroupName: "the name from the approved trail group ARN, or aws/wardensec-no-trail",
    SpokeRoleName: "the template default Wardensec-Spoke-ReadOnly unless supplied in the approved values",
    WitnessAccountId: "empty unless supplied in the approved values",
    FlowLogBucket: "empty unless supplied in the approved values",
    FlowLogsSensor: "on unless supplied in the approved values",
    AgentModelArns: "empty unless supplied in the approved values",
    AgentRoutedModelArns: "empty unless supplied in the approved values",
  }).map(([key, rule]) => ({ name: `wardensec-boundaries ${key}`, rule })),
  { name: "wardensec-gate InstallId", rule: "the base stack's InstallId" },
  { name: "wardensec-gate GateZipVersion", rule: "the S3 object version of the verified gate zip" },
  { name: "wardensec-gate ReleaseBucket", rule: "the release stack's ReleaseBucketName output" },
  ...["GenesisHash", "AuthorityBucket", "BreakglassPrincipals"].map((name) => ({
    name: `wardensec-gate ${name}`,
    rule: "empty on creation; keep the installed value when resuming",
  })),
  { name: "wardensec-release BootstrapPrincipalArn", rule: "your session's role, emptied again by the seal" },
  { name: "wardensec-gate VpcId", rule: "the cluster's VPC, read from EKS when A02 runs" },
  { name: "wardensec-gate ClusterSecurityGroupId", rule: "the cluster security group, read from EKS when A02 runs" },
  { name: "wardensec-gate PrivateSubnetIds", rule: "private subnets of the cluster, read when A02 runs" },
  { name: "wardensec-gate S3PrefixListId", rule: "the region's AWS-owned S3 prefix list" },
] as const;

export function a02Commits(changes: JsonValue): Commits {
  const c = obj(changes);
  const base = obj(c.base);
  const gate = obj(c.gate);
  const deploy = obj(c.base_deploy);
  const storeParameters = obj(obj(c.release_store).parameters);
  const baseParameters = obj(base.parameters);
  const gateParameters = obj(gate.parameters);
  return {
    ...Object.fromEntries(
      [
        "ApprovedEksNetwork",
        "DefendProduct",
        "ConsoleHostname",
        "SigningHostname",
        "SbomSourceAccount",
        "PublicZoneName",
        "ExistingPublicZoneId",
        "ApprovedTrailLogGroupArn",
        "ApprovedEksAuditLogGroupArn",
      ].map((key) => [`wardensec-base ${key}`, text(baseParameters[key])]),
    ),
    "wardensec-base.yaml sha256": text(base.template_sha256),
    [`${text(deploy.template_file) || "wardensec-base-deploy.yaml"} sha256`]: text(deploy.template_sha256),
    ...Object.fromEntries(
      Object.entries(obj(obj(c.boundaries).parameters)).map(([key, value]) => [
        key === "AuthorityGeneration" ? "signed records bucket generation" : `wardensec-boundaries ${key}`,
        text(value),
      ]),
    ),
    ...Object.fromEntries(
      Object.entries(obj(obj(c.sign_in).parameters)).map(([key, value]) => [
        `wardensec-base-sign-in ${key}`,
        text(value),
      ]),
    ),
    "wardensec-base-sign-in.yaml sha256": text(obj(c.sign_in).template_sha256),
    "wardensec-boundaries.yaml sha256": text(obj(c.boundaries).template_sha256),
    "wardensec-release.yaml sha256": text(obj(c.release_store).template_sha256),
    ...(c.release_foundation === undefined
      ? {}
      : {
          "wardensec-release-foundation.yaml sha256": text(obj(c.release_foundation).template_sha256),
          "wardensec-release-foundation SetupCustodianArn": text(obj(c.release_foundation).administrator),
        }),
    "wardensec-gate.yaml sha256": text(gate.template_sha256),
    "wardensec-gate.zip sha256": text(obj(c.zip).sha256),
    ...(c.applier === undefined
      ? {}
      : {
          "wardensec-applier.yaml sha256": text(obj(c.applier).template_sha256),
          "wardensec-applier.zip sha256": text(obj(c.applier).zip_sha256),
          "wardensec-applier ApplierReserveConcurrency": text(obj(c.applier).reserve_concurrency),
          "wardensec-base Hosting": text(gateParameters.Hosting) || "eks",
          "wardensec-base InstallerTrust": text(baseParameters.InstallerTrust),
          "wardensec-base InstallerPrincipals": text(baseParameters.InstallerPrincipals),
          "wardensec-base PermissionSetName": text(baseParameters.PermissionSetName),
          "wardensec-release BootstrapPrincipalArn": text(storeParameters.BootstrapPrincipalArn),
          "wardensec-gate GenesisHash": "",
          "wardensec-gate BreakglassPrincipals": "",
        }),
    ...(baseParameters.InstallerMfaWindow === undefined
      ? {}
      : { [INSTALLER_MFA_WINDOW]: text(baseParameters.InstallerMfaWindow) }),
    ...(gateParameters.S3PrefixListId ? { "wardensec-gate S3PrefixListId": text(gateParameters.S3PrefixListId) } : {}),
    "wardensec-base InstallerClusterName": text(baseParameters.InstallerClusterName ?? ""),
    "wardensec-base OperatorRoles": text(baseParameters.OperatorRoles),
    "wardensec-base OperatorPermissionSets": text(baseParameters.OperatorPermissionSets),
    "wardensec-base PolicyCheckSubjects": text(baseParameters.PolicyCheckSubjects),
    "wardensec-base GitHubOidcProviderArn": text(baseParameters.GitHubOidcProviderArn),
    "wardensec-base OrgId": text(baseParameters.OrgId),
    "wardensec-base NodeRoleArn": text(baseParameters.NodeRoleArn),
    "wardensec-release GateZipSha256": text(storeParameters.GateZipSha256),
    "wardensec-release GateTemplateSha256": text(storeParameters.GateTemplateSha256),
    "wardensec-release Retiring": "no",
    "wardensec-gate GateZipSha256": text(gateParameters.GateZipSha256),
    "wardensec-gate AdministratorAlbSecurityGroupId": text(gateParameters.AdministratorAlbSecurityGroupId),
    "wardensec-gate AdministratorConsoleSecurityGroupId": text(gateParameters.AdministratorConsoleSecurityGroupId),
    "wardensec-gate AdministratorChecksSecurityGroupId": text(gateParameters.AdministratorChecksSecurityGroupId),
    "wardensec-gate AdministratorHandsSecurityGroupId": text(gateParameters.AdministratorHandsSecurityGroupId),
    "wardensec-gate AdministratorNodeSecurityGroupId": text(gateParameters.AdministratorNodeSecurityGroupId),
    "wardensec-gate BootstrapObjectUIDs": text(gateParameters.BootstrapObjectUIDs ?? ""),
    ...(gateParameters.BootstrapObjectUIDs === undefined
      ? {}
      : { "bootstrap access identity digest": sha(text(gateParameters.BootstrapObjectUIDs)) }),
    "wardensec-gate Hosting": gateParameters.Hosting === undefined ? "eks" : text(gateParameters.Hosting),
    "wardensec-gate ClusterName": text(gateParameters.ClusterName),
    "wardensec-gate OwnerEmail": text(gateParameters.OwnerEmail),
    "wardensec-gate PagerEmail": text(gateParameters.PagerEmail),
    "wardensec-gate NodeRoleArn": text(gateParameters.NodeRoleArn),
    "wardensec-gate GateBootstrap": text(gateParameters.GateBootstrap),
    "wardensec-gate VpcId": text(gateParameters.VpcId),
    "wardensec-gate ClusterSecurityGroupId": text(gateParameters.ClusterSecurityGroupId),
    "wardensec-gate PrivateSubnetIds": text(gateParameters.PrivateSubnetIds),
    "wardensec-gate GateZipKey": text(gateParameters.GateZipKey),
    ...(c.resources === undefined ? {} : { "bootstrap resource digest": canonicalHash(c.resources) }),
  };
}

export function ecsA02Commits(changes: JsonValue): Commits {
  const gate = obj(obj(obj(changes).gate).parameters);
  return {
    ...a02Commits(changes),
    "wardensec-gate ApprovedEksReadersSha256": text(gate.ApprovedEksReadersSha256),
    "wardensec-gate VpcId": text(gate.VpcId),
    "wardensec-gate PrivateSubnetIds": text(gate.PrivateSubnetIds),
    "wardensec-gate ClusterSecurityGroupId": text(gate.ClusterSecurityGroupId),
  };
}

export function a03Commits(changes: JsonValue): Commits {
  const index = text(obj(obj(changes).image).index);
  const objects = Array.isArray(obj(changes).objects) ? (obj(changes).objects as JsonValue[]) : [];
  const keys = objects.map((o) => text(obj(o).key)).sort();
  return {
    "objects it puts": `${keys.length} objects, digest ${sha(keys.join("\n"))}`,
    ...(index === "" ? {} : { "image index to import": index }),
  };
}

const A06C_STACKS = "wardensec-base, wardensec-gate";
const A06C_VALUES = "AuthorityBucket, NodeRoleArn";

export function a06cCommits(changes: JsonValue): Commits {
  const stacks = (Array.isArray(obj(changes).stacks) ? (obj(changes).stacks as JsonValue[]) : []).map(obj);
  const names = [...new Set(stacks.map((s) => text(s.stack)))].sort();
  const keys = [...new Set(stacks.flatMap((s) => Object.keys(obj(s.set))))].sort();
  const allowed = (got: string[], ok: string) => got.every((g) => ok.split(", ").includes(g));
  return {
    "stacks it may change": allowed(names, A06C_STACKS) ? A06C_STACKS : names.join(", "),
    "values it may set": allowed(keys, A06C_VALUES) ? A06C_VALUES : keys.join(", "),
  };
}

export function a11Commits(changes: JsonValue): Commits {
  const kube = obj(obj(changes).kube_plan);
  return { "chart of release": text(kube.release_sha256), "delivered by": text(kube.delivery) };
}

// The resources whose shipped template properties depend on GateBootstrap.
function closeResources() {
  return {
    GateRole: "AWS::IAM::Role",
  };
}

function closeIntent(): Commits {
  return {
    stack: "wardensec-gate",
    GateBootstrap: "no",
    "other parameter changes": "none",
    "resources it may modify": Object.entries(closeResources())
      .map(([id, type]) => `${id} (${type})`)
      .join(", "),
    "resource replacements": "none",
  };
}

function closeCommits(changes: JsonValue): Commits {
  const close = obj(obj(changes).bootstrap_close);
  const params = obj(close.changed);
  const allowed: Record<string, string | undefined> = closeResources();
  const rows = Array.isArray(close.rows) ? close.rows.map(obj) : [];
  const extra = rows.filter((r) => r.action !== "Modify" || allowed[text(r.logical_id)] !== r.resource_type);
  const replacements = rows.filter((r) => r.replacement !== "False");
  const other = Object.keys(params).filter((k) => k !== "GateBootstrap");
  return {
    ...closeIntent(),
    stack: text(close.stack),
    GateBootstrap: params.GateBootstrap === sha("no") ? "no" : "unproved",
    ...(other.length && { "other parameter changes": other.sort().join(", ") }),
    ...(extra.length && {
      "resources it may modify": extra
        .map((r) => `${text(r.action)} ${text(r.logical_id)} (${text(r.resource_type)})`)
        .join(", "),
    }),
    ...(replacements.length && {
      "resource replacements": replacements.map((r) => `${text(r.logical_id)} ${text(r.replacement)}`).join(", "),
    }),
  };
}

export const LIVE_COMMITS: Readonly<Record<string, (changes: JsonValue) => Commits>> = {
  A02: a02Commits,
  A03: a03Commits,
  A06c: a06cCommits,
  A11: a11Commits,
  [CLOSE]: closeCommits,
  [ECS_CLOSE]: closeCommits,
};

export interface PerformedPlanInput {
  readonly foundation?: Readonly<
    Record<
      | "ConsoleHostname"
      | "SigningHostname"
      | "PublicZoneName"
      | "ExistingPublicZoneId"
      | "ApprovedTrailLogGroupArn"
      | "ApprovedEksAuditLogGroupArn",
      string
    >
  >;
  readonly defendLicensed?: boolean;
  readonly sbomSourceAccount?: string;
  readonly approvedNetwork?: string;
  readonly applierReservation?: "yes" | "no";
  readonly typed?: Readonly<Record<string, string>>;
  readonly release: ReleaseDirPort;
  readonly hosting?: "eks" | "ecs";
  readonly answers: Answers;
  readonly organizationId: string;
  readonly releaseSha256: string;
  readonly installerMfaWindow?: number;
  readonly regionalS3PrefixListId?: string;
  readonly trust?: {
    readonly principalArn: string;
    readonly InstallerTrust: string;
    readonly InstallerPrincipals: string;
    readonly PermissionSetName: string;
  };
  readonly callerArn?: string;
  /** The operator roles choice read from the account. */
  readonly operatorRoles: { readonly roles: "create" | "existing"; readonly permissionSets?: string };
  readonly bootstrap?: {
    parameters: Readonly<Record<string, string>>;
    region: string;
    account: string;
    partition: string;
  };
}

const SSO_SESSION_SET = /:assumed-role\/AWSReservedSSO_([A-Za-z0-9+=,.@-]{1,32})_[0-9a-f]{16}\//;
const callerPermissionSet = (arn: string | undefined): string => (arn ? (SSO_SESSION_SET.exec(arn)?.[1] ?? "") : "");

export function performedCommits(input: PerformedPlanInput): {
  committed: Record<string, Commits>;
  derived: Record<string, readonly { name: string; rule: string }[]>;
  inventory: Record<string, readonly string[]>;
  resourceIds: Record<string, readonly string[]>;
  foundationDefaultBusRules?: number;
} {
  const verified = input.release.release.verified;
  const owner = ownerEmailOf(input.answers);
  const nodeRole = input.answers.nodeRoleArn ?? "";
  const a02 = a02Plan(
    verified,
    {
      ok: true,
      principalArn: input.trust?.principalArn ?? "",
      ...(input.applierReservation === undefined ? {} : { applierReservation: input.applierReservation }),
      notes: [],
      boundaryOptions: approvedBoundaryOptions(input.organizationId, input.typed),
      base: {
        ...input.foundation,
        ...(input.approvedNetwork ? { ApprovedEksNetwork: input.approvedNetwork } : {}),
        DefendProduct: input.defendLicensed ? "defend" : "watch",
        SbomSourceAccount: input.sbomSourceAccount ?? "",
        InstallerTrust: input.trust?.InstallerTrust ?? "",
        ...(input.installerMfaWindow === undefined ? {} : { InstallerMfaWindow: String(input.installerMfaWindow) }),
        InstallerPrincipals: input.trust?.InstallerPrincipals ?? "",
        PermissionSetName: input.trust?.PermissionSetName ?? "",
        OrgId: input.organizationId,
        NodeRoleArn: nodeRole,
        ...(input.hosting === "ecs" ? {} : { InstallerClusterName: input.answers.cluster }),
        ...operatorRoleValues(
          input.answers,
          input.operatorRoles.roles,
          input.answers.operatorPermissionSets ??
            input.operatorRoles.permissionSets ??
            input.trust?.PermissionSetName ??
            callerPermissionSet(input.callerArn),
        ),
      },
      gate: {
        ...(input.hosting === "ecs" ? { Hosting: "ecs" } : {}),
        ClusterName: input.answers.cluster,
        ClusterSecurityGroupId: "",
        VpcId: "",
        PrivateSubnetIds: "",
        S3PrefixListId: input.regionalS3PrefixListId ?? "",
        OwnerEmail: owner,
        PagerEmail: alertEmailOf(input.answers),
        NodeRoleArn: nodeRole,
        ...input.bootstrap?.parameters,
      },
    },
    input.bootstrap && { ...input.bootstrap, release: input.release.release, long: true },
  );
  // go plans before the base exists; over a stored index A03's drift check stops it.
  const a03 = a03Plan(input.release, "", null);
  const committed: Record<string, Commits> = {
    A02: a02.ok
      ? (input.hosting === "ecs" ? ecsA02Commits : a02Commits)(a02.changes)
      : { "A02 cannot be planned": a02.unread },
    A03: a03.ok ? a03Commits(a03.changes) : { "A03 cannot be planned": a03.unread },
    A06c: { "stacks it may change": A06C_STACKS, "values it may set": A06C_VALUES },
    A11: { "chart of release": input.releaseSha256, "delivered by": "setup" },
    [CLOSE]: closeIntent(),
  };
  if (input.bootstrap === undefined && input.hosting !== "ecs") {
    for (const name of ["VpcId", "ClusterSecurityGroupId", "PrivateSubnetIds"])
      delete committed.A02?.[`wardensec-gate ${name}`];
  }
  if (input.bootstrap !== undefined && a02.ok && input.hosting !== "ecs") {
    const gate = obj(a02.changes.gate);
    const params = obj(gate.parameters);
    for (const name of Object.keys(input.bootstrap.parameters))
      if (committed.A02 !== undefined) committed.A02[`wardensec-gate ${name}`] = text(params[name]);
  }
  const networkRules =
    input.hosting === "ecs"
      ? [
          { name: "wardensec-base-sign-in Hosting", rule: "ecs, the template's default" },
          { name: "wardensec-base-sign-in ClusterName", rule: "empty, the template's default" },
        ]
      : networkInputs.map((name) => ({
          name: `wardensec-base-deploy ${name}`,
          rule: "the selected IDs verified in the approved EKS network",
        }));
  const foundationRules =
    a02.ok && obj(a02.changes).release_foundation !== undefined
      ? [
          { name: "wardensec-release-foundation InstallId", rule: "the install ID bound by the setup approval" },
          { name: "wardensec-release-foundation GateZipSha256", rule: "the signed release's Gate archive digest" },
          {
            name: "wardensec-release-foundation GateTemplateSha256",
            rule: "the signed release's Gate template digest",
          },
          {
            name: "wardensec-release-foundation ReleaseCustodyStage",
            rule: "admit, seal after role readback, then mark the verified custody stocked",
          },
        ]
      : [];
  const bootstrap = [...foundationRules, ...A02_DERIVED, ...networkRules].filter(
    (row) => !(row.name in (committed.A02 ?? {})),
  );
  const bootstrapNames = [...Object.keys(committed.A02 ?? {}), ...bootstrap.map((row) => row.name)];
  const onUpdate = (stacks: string[], changes: Record<string, string>) =>
    bootstrapNames
      .filter((name) => stacks.includes(name.split(" ")[0] ?? ""))
      .map((name) => ({ name, rule: changes[name] ?? "keep the value read from this stack" }));
  return {
    committed,
    ...(a02.ok && input.bootstrap !== undefined ? { foundationDefaultBusRules: a02.defaultBusRules } : {}),
    resourceIds: {
      ...(a02.ok && input.bootstrap !== undefined ? { A02: a02.resourceIds } : {}),
      ...(a03.ok ? { A03: a03.changes.objects.map((o) => o.what) } : {}),
    },
    inventory: {
      ...(a02.ok && input.bootstrap !== undefined ? { A02: a02.inventory } : {}),
      ...(a03.ok ? { A03: a03.changes.objects.map((o) => `Put ${o.key} (${o.what})`) } : {}),
    },
    derived: {
      A02: bootstrap,
      A03: [
        { name: "release bucket", rule: "wardensec-base's ReleaseBucketName output" },
        ...(a03.ok && a03.changes.image !== undefined
          ? [{ name: "image repository", rule: "wardensec/<InstallId>/wardensec using the base stack's InstallId" }]
          : []),
      ],
      A06c: onUpdate(["wardensec-base", "wardensec-gate"], {
        "wardensec-gate AuthorityBucket": "the hub's ledger bucket, from wardensec-hub's outputs",
        "wardensec-gate NodeRoleArn":
          input.hosting === "ecs" ? "empty on ECS" : "the cluster stack's NodeInstanceRoleArn output",
        "wardensec-base NodeRoleArn":
          input.hosting === "ecs"
            ? "empty on ECS"
            : "the borrowed NodeRoleArn from the cluster stack, empty when the cluster created its node role",
      }),
      [CLOSE]: onUpdate(["wardensec-gate"], {})
        .filter((row) => row.name !== "wardensec-gate GateBootstrap")
        .map((row) => ({ ...row, name: row.name.slice("wardensec-gate ".length) })),
      A11: [{ name: "chart values", rule: "wardensec-edge's ValuesForRender output, rendered by the install service" }],
    },
  };
}
