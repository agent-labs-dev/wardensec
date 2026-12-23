import { createHash } from "node:crypto";
import { parseAllDocuments } from "yaml";
import { type CapabilityAwsRole, CapabilityManifest } from "../../model/capabilities.js";
import { canonicalJson, type Json, parseTemplateStrict } from "../canon.js";
import { isTemplate, RELEASE_FILES_V2 } from "../files.js";
import { STORES } from "../text.js";
import { ADMISSION_KINDS, DETECTOR_TYPES, type DetectionSources, detectionBody, type Named } from "./detection.js";
import {
  CAPABILITY_TEMPLATES,
  cfnName,
  DEFEND_TEMPLATES,
  type Dict,
  dict,
  list,
  modelDocument,
  rolePolicyDocuments,
  rolesOfTemplate,
  type TemplateContext,
  text,
} from "./roles.js";

// The derivation. Taken as declared and shown (the gate cannot
// read them): the release's write and dial rows, the rule modules, the scoreboard, and the organisation-policy
// statements until the gate reads `wardensec-org.yaml`.

export { chartManifests, referenceManifests } from "./render.js";
export { modelDocument } from "./roles.js";

/** The context the vendor's manifests are built in, and the gate's: every capability condition holds. */
export const RELEASE_CONTEXT: TemplateContext = Object.freeze({
  instance: "wardensec",
  consoleEnabled: true,
  provider: "cloudflare-access",
});

const sha256 = (b: string | Uint8Array) => createHash("sha256").update(b).digest("hex");
const hashOf = (v: unknown) => sha256(canonicalJson(v as Json));
const byteOrder = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const basename = (f: string) => f.slice(f.lastIndexOf("/") + 1);

/** A released template's file name to its parsed body. */
export type ParsedTemplates = ReadonlyMap<string, Json>;

/** Parse released templates by the strict canonical subset (canon.ts), the parser the gate trusts. */
export function parseTemplates(templates: ReadonlyMap<string, Uint8Array>): ParsedTemplates {
  return new Map([...templates].map(([name, bytes]) => [name, parseTemplateStrict(bytes)]));
}

/** The roles the capability manifest lists (`read.aws_roles`), in its order: Defend's templates only with Defend on. */
export function awsRolesOf(
  templates: ParsedTemplates,
  defend: boolean,
  ctx: TemplateContext = RELEASE_CONTEXT,
): { roles: CapabilityAwsRole[]; edgeTemplate: boolean } {
  const roles: CapabilityAwsRole[] = [];
  let edgeTemplate = false;
  for (const spec of [...CAPABILITY_TEMPLATES, ...(defend ? DEFEND_TEMPLATES : [])]) {
    const doc = templates.get(basename(spec.file));
    if (doc === undefined) continue;
    if (spec.name === "edge") edgeTemplate = true;
    roles.push(...rolesOfTemplate(dict(doc), spec, ctx));
  }
  roles.sort((a, b) => (a.role < b.role ? -1 : 1));
  return { roles, edgeTemplate };
}

// ---- lines ----

const LINE_BODY = /^[!-~](?:[ -~]{0,510}[!-~])?$/;
type CapCategory = "read" | "write" | "dial" | "egress" | "secret" | "unmodelled:";

/** One line, or an unmodelled line naming the hash of a body the line form cannot carry. */
function line(category: CapCategory | "detector" | "rule" | "statement" | "scenario", body: string): string {
  return LINE_BODY.test(body) ? `${category} ${body}` : `unmodelled: line ${sha256(`${category} ${body}`)}`;
}

const READ_VERBS = /^(Get|List|Describe|Lookup|Search|Query|Scan|BatchGet|Head|Filter|Select|View)/;
/** An IAM action that only reads: a read verb, never a bare wildcard. Anything else writes. */
export function readsOnly(action: string): boolean {
  const verb = action.slice(action.indexOf(":") + 1);
  return action === "iam:SimulatePrincipalPolicy" || (action.includes(":") && verb !== "*" && READ_VERBS.test(verb));
}

/** The actions a modelled document allows. */
function documentActions(statements: readonly Dict[]): string[] {
  const out: string[] = [];
  for (const st of statements) if (st.Effect === "Allow") for (const a of list(st.Action)) out.push(a as string);
  return [...new Set(out)].sort(byteOrder);
}

/** Resource types that carry a grant: their policy (or, for `*`, every property) is held by its hash. */
const GRANT_TYPES: Readonly<Record<string, string>> = Object.freeze({
  "AWS::S3::BucketPolicy": "PolicyDocument",
  "AWS::SNS::TopicPolicy": "PolicyDocument",
  "AWS::SQS::QueuePolicy": "PolicyDocument",
  "AWS::SecretsManager::ResourcePolicy": "ResourcePolicy",
  "AWS::KMS::Key": "KeyPolicy",
  "AWS::ECR::Repository": "RepositoryPolicyText",
  "AWS::EC2::VPCEndpoint": "PolicyDocument",
  "AWS::Events::EventBus": "Policy",
  "AWS::Events::EventBusPolicy": "*",
  "AWS::Logs::ResourcePolicy": "*",
  "AWS::Lambda::Permission": "*",
  // A schedule makes a function run on its own, under a role: held by its hash like the permission that lets it.
  "AWS::Scheduler::Schedule": "*",
  "AWS::EKS::AccessEntry": "*",
  "AWS::EKS::PodIdentityAssociation": "*",
  "AWS::IAM::User": "*",
  "AWS::IAM::OIDCProvider": "*",
  "AWS::Cognito::UserPoolUser": "*",
  // The organisation stack: its policies and delegation, and the StackSet that makes the member roles in every target
  // account, each held by its whole hash, so a changed guard, target or member body is a new write line.
  "AWS::Organizations::Policy": "*",
  "AWS::Organizations::ResourcePolicy": "*",
  "AWS::CloudFormation::StackSet": "*",
});
/** Resource types that open a network path: inbound (`write`) or outbound (`egress`), held by their properties' hash. */
const NETWORK_TYPES: Readonly<Record<string, "write" | "egress">> = Object.freeze({
  "AWS::EC2::SecurityGroup": "egress",
  "AWS::EC2::SecurityGroupIngress": "write",
  "AWS::EC2::SecurityGroupEgress": "egress",
  "AWS::EC2::Route": "egress",
  "AWS::EC2::NatGateway": "egress",
  "AWS::EC2::InternetGateway": "egress",
  "AWS::EC2::VPCGatewayAttachment": "egress",
  "AWS::EC2::VPCPeeringConnection": "egress",
  "AWS::ElasticLoadBalancingV2::LoadBalancer": "write",
  "AWS::ElasticLoadBalancingV2::Listener": "write",
  "AWS::ElasticLoadBalancingV2::ListenerRule": "write",
});
/**
 * Resource types whose security-relevant properties can carry a power or a path out, held by those properties' hash
 * (every property for `*`).
 */
const HELD_TYPES: Readonly<
  Record<string, { readonly as: "write" | "egress"; readonly props: readonly string[] | "*" }>
> = Object.freeze({
  "AWS::Lambda::Function": {
    as: "write",
    props: [
      "Role",
      "Layers",
      "VpcConfig",
      "KmsKeyArn",
      "FileSystemConfigs",
      "DeadLetterConfig",
      "CodeSigningConfigArn",
    ],
  },
  "AWS::SNS::Subscription": { as: "egress", props: "*" },
  // a function's asynchronous delivery can name a destination its results are sent to: a path out.
  "AWS::Lambda::EventInvokeConfig": { as: "egress", props: "*" },
  "AWS::Cognito::UserPool": { as: "write", props: ["LambdaConfig", "AdminCreateUserConfig", "EmailConfiguration"] },
  "AWS::Cognito::UserPoolClient": {
    as: "write",
    props: [
      "CallbackURLs",
      "LogoutURLs",
      "DefaultRedirectURI",
      "AllowedOAuthFlows",
      "AllowedOAuthScopes",
      "AllowedOAuthFlowsUserPoolClient",
      "SupportedIdentityProviders",
      "ExplicitAuthFlows",
      "GenerateSecret",
    ],
  },
  "AWS::EC2::LaunchTemplate": { as: "write", props: ["LaunchTemplateData"] },
  "AWS::EKS::Nodegroup": {
    as: "write",
    props: ["NodeRole", "LaunchTemplate", "RemoteAccess", "Subnets", "Taints", "Labels"],
  },
  "AWS::Route53::RecordSet": { as: "egress", props: "*" },
  // where the workloads' image is fetched from; a changed upstream or prefix is a new way code comes in.
  "AWS::ECR::PullThroughCacheRule": { as: "write", props: "*" },
  // Warden on ECS: what a task runs and as whom, where a service places it, and the cluster's own settings (ECS Exec
  // among them) are each held whole, so any change is a new line; the proxy's private names are a path out.
  "AWS::ECS::TaskDefinition": { as: "write", props: "*" },
  "AWS::ECS::Service": { as: "write", props: "*" },
  "AWS::ECS::Cluster": { as: "write", props: "*" },
  "AWS::ServiceDiscovery::PrivateDnsNamespace": { as: "egress", props: "*" },
  "AWS::ServiceDiscovery::Service": { as: "egress", props: "*" },
});

/** Resource types that grant nothing and detect nothing, as the released templates use them. */
export const INERT_TYPES: readonly string[] = Object.freeze([
  "AWS::AccessAnalyzer::Analyzer",
  "AWS::Athena::WorkGroup",
  "AWS::CertificateManager::Certificate",
  "AWS::CloudFormation::WaitConditionHandle",
  "AWS::CloudWatch::Dashboard",
  "AWS::Cognito::ManagedLoginBranding",
  "AWS::Cognito::UserPoolDomain",
  "AWS::EC2::EIP",
  "AWS::EC2::RouteTable",
  "AWS::EC2::Subnet",
  "AWS::EC2::SubnetRouteTableAssociation",
  "AWS::EC2::VPC",
  "AWS::EKS::Addon",
  "AWS::ElasticLoadBalancingV2::TargetGroup",
  "AWS::Glue::Database",
  "AWS::Glue::Table",
  "AWS::KMS::Alias",
  "AWS::Lambda::Alias",
  "AWS::Lambda::CodeSigningConfig",
  "AWS::Lambda::Version",
  "AWS::Logs::LogGroup",
  "AWS::Logs::QueryDefinition",
  "AWS::Route53::HostedZone",
  "AWS::Route53Resolver::ResolverQueryLoggingConfig",
  "AWS::Route53Resolver::ResolverQueryLoggingConfigAssociation",
  "AWS::S3::Bucket",
  "AWS::SNS::Topic",
  "AWS::SQS::Queue",
  "AWS::Scheduler::ScheduleGroup",
  "AWS::SecretsManager::Secret",
  "AWS::Signer::SigningProfile",
  // Defend's two block sets: created empty, filled only by a signed act, and referenced from the customer's own web ACL
  // as a block list.
  "AWS::WAFv2::IPSet",
  "AWS::WAFv2::LoggingConfiguration",
  "AWS::WAFv2::WebACL",
  "AWS::WAFv2::WebACLAssociation",
]);
const INERT: ReadonlySet<string> = new Set(INERT_TYPES);
const ROLE_TYPES: ReadonlySet<string> = new Set(["AWS::IAM::Role", "AWS::IAM::RolePolicy", "AWS::IAM::ManagedPolicy"]);
const DETECTORS: ReadonlySet<string> = new Set(DETECTOR_TYPES);

/** Every capability line of the templates: roles, managed policies, grants, network paths, and what is unmodelled. */
function templateLines(templates: ParsedTemplates, roles: readonly CapabilityAwsRole[]): string[] {
  const out: string[] = [];
  for (const r of roles) {
    const where = r.accounts === "hub" ? "hub" : "onboarded";
    out.push(line("write", `aws-role ${r.role} in ${where}${r.until === undefined ? "" : ` until ${r.until}`}`));
    if (r.inline_sha256 !== undefined) out.push(line("write", `aws-role ${r.role} policy ${r.inline_sha256}`));
    for (const m of r.managed ?? []) out.push(line("write", `aws-role ${r.role} managed ${m}`));
  }
  for (const [file, doc] of [...templates].sort(([a], [b]) => byteOrder(a, b))) {
    const vars: Record<string, string> = {};
    for (const [name, raw] of Object.entries(dict(dict(doc).Parameters))) {
      const d = text(dict(raw).Default);
      if (d !== undefined && d !== "") vars[name] = d;
    }
    for (const [id, raw] of Object.entries(dict(dict(doc).Resources)).sort(([a], [b]) => byteOrder(a, b))) {
      const res = dict(raw);
      const type = text(res.Type) ?? "";
      const at = `${file}/${id}`;
      const props = dict(res.Properties);
      const held = (v: unknown) => hashOf({ Condition: res.Condition ?? null, value: (v ?? null) as Json });
      if (ROLE_TYPES.has(type)) {
        // Every document the resource carries, each modelled and held by its hash: its actions are the warrant's words,
        // the hash makes a changed resource or condition a new write line too.
        const docs = type === "AWS::IAM::Role" ? rolePolicyDocuments(props.Policies) : [props.PolicyDocument];
        const kind = type === "AWS::IAM::ManagedPolicy" ? "aws-policy" : "aws-role";
        const name = type === "AWS::IAM::ManagedPolicy" ? (cfnName(props.ManagedPolicyName, vars) ?? id) : at;
        for (const d of docs) {
          const m = modelDocument(d);
          if ("unmodelled" in m) {
            out.push(line("unmodelled:", `aws ${at} ${m.unmodelled} ${hashOf((d ?? null) as Json)}`));
            continue;
          }
          for (const a of documentActions(m.statements)) {
            out.push(line(readsOnly(a) ? "read" : "write", `${kind} ${name} ${a}`));
          }
        }
        out.push(line("write", `${kind} ${at} policy ${held(type === "AWS::IAM::Role" ? props.Policies : docs)}`));
        if (type === "AWS::IAM::Role") {
          out.push(line("write", `aws-role ${at} trust ${held(props.AssumeRolePolicyDocument)}`));
          out.push(line("write", `aws-role ${at} attached ${held(props.ManagedPolicyArns)}`));
          if (props.PermissionsBoundary !== undefined) {
            out.push(line("write", `aws-role ${at} boundary ${held(props.PermissionsBoundary)}`));
          }
        }
      } else if (type in GRANT_TYPES) {
        const prop = GRANT_TYPES[type] as string;
        out.push(line("write", `aws-grant ${type} ${at} ${held(prop === "*" ? props : props[prop])}`));
      } else if (type in HELD_TYPES) {
        const h = HELD_TYPES[type] as (typeof HELD_TYPES)[string];
        const picked =
          h.props === "*"
            ? props
            : Object.fromEntries(h.props.filter((k) => props[k] !== undefined).map((k) => [k, props[k]]));
        out.push(line(h.as, `aws-held ${type} ${at} ${held(picked)}`));
      } else if (type in NETWORK_TYPES) {
        out.push(line(NETWORK_TYPES[type] as "write" | "egress", `aws-net ${type} ${at} ${held(props)}`));
      } else if (!DETECTORS.has(type) && !INERT.has(type)) {
        out.push(line("unmodelled:", `aws ${at} ${type === "" ? "no-type" : type} ${held(res)}`));
      }
    }
  }
  return out;
}

type K8sObject = Dict & { kind?: unknown; metadata?: unknown };

/** Every Kubernetes object of the reference render, with the manifest it came from. */
export function renderObjects(manifests: readonly Named[]): { source: string; object: K8sObject }[] {
  const out: { source: string; object: K8sObject }[] = [];
  for (const m of manifests) {
    for (const d of parseAllDocuments(Buffer.from(m.bytes).toString("utf8"))) {
      const v: unknown = d.toJS();
      if (v === null) continue;
      out.push({ source: m.name, object: dict(v) });
    }
  }
  return out;
}

/** Kubernetes kinds that grant nothing, as the chart uses them (pods run as their ServiceAccount, under admission). */
export const INERT_KINDS: readonly string[] = Object.freeze([
  "ConfigMap",
  "CronJob",
  "Deployment",
  "Namespace",
  "PodDisruptionBudget",
  "ResourceQuota",
  "Service",
  "TargetGroupBinding",
]);
const INERT_K8S: ReadonlySet<string> = new Set(INERT_KINDS);
const READ_K8S_VERBS: ReadonlySet<string> = new Set(["get", "list", "watch"]);
const csv = (v: unknown): string | null => {
  const xs = list(v);
  if (!xs.every((x) => typeof x === "string")) return null;
  return (xs as string[]).map((x) => (x === "" ? "core" : x)).join(",");
};

/** Every capability line of the render: RBAC rules, bindings, IRSA roles, secrets, egress policies, the unmodelled. */
function renderLines(objects: readonly { source: string; object: K8sObject }[]): string[] {
  const out: string[] = [];
  for (const { source, object: o } of objects) {
    const kind = text(o.kind) ?? "";
    const meta = dict(o.metadata);
    const name = `${text(meta.namespace) ?? "-"}/${text(meta.name) ?? "-"}`;
    const at = `${kind}/${name}`;
    const unmodelled = () => out.push(line("unmodelled:", `k8s ${source} ${at} ${hashOf(o as Json)}`));
    if (kind === "ClusterRole" || kind === "Role") {
      if (o.aggregationRule !== undefined) {
        unmodelled();
        continue;
      }
      for (const raw of list(o.rules)) {
        const r = dict(raw);
        const verbs = list(r.verbs);
        const groups = csv(r.apiGroups);
        const resources = csv(r.resources);
        const names = csv(r.resourceNames);
        const urls = csv(r.nonResourceURLs);
        const v = csv(verbs);
        if (raw !== r || groups === null || resources === null || names === null || urls === null || v === null) {
          unmodelled();
          continue;
        }
        const reads = verbs.length > 0 && verbs.every((x) => READ_K8S_VERBS.has(x as string));
        const subject = urls !== "" ? `urls ${urls}` : `${groups} ${resources}${names === "" ? "" : ` ${names}`}`;
        out.push(line(reads ? "read" : "write", `k8s ${at} ${subject} ${v}`));
      }
    } else if (kind === "ClusterRoleBinding" || kind === "RoleBinding") {
      const ref = dict(o.roleRef);
      const subjects = list(o.subjects)
        .map(dict)
        .map((s) => `${text(s.kind) ?? "?"}:${text(s.namespace) ?? "-"}/${text(s.name) ?? "?"}`)
        .sort(byteOrder);
      out.push(line("write", `k8s ${at} ${text(ref.kind) ?? "?"}/${text(ref.name) ?? "?"} ${subjects.join(",")}`));
    } else if (kind === "ServiceAccount") {
      const arn = text(dict(meta.annotations)["eks.amazonaws.com/role-arn"]);
      // The whole ARN: a same-named role in another account is another role.
      if (arn !== undefined) out.push(line("write", `k8s ${at} aws-role ${arn}`));
    } else if (kind === "ExternalSecret") {
      const spec = dict(o.spec);
      for (const raw of list(spec.data)) {
        const ref = dict(dict(raw).remoteRef);
        out.push(line("secret", `k8s ${at} ${text(ref.key) ?? "?"} ${text(ref.property) ?? "*"}`));
      }
      for (const raw of list(spec.dataFrom)) {
        out.push(line("secret", `k8s ${at} ${text(dict(dict(raw).extract).key) ?? "?"} *`));
      }
      out.push(line("secret", `k8s ${at} store ${hashOf((spec.secretStoreRef ?? null) as Json)}`));
    } else if (kind === "SecretStore" || kind === "ClusterSecretStore") {
      out.push(line("secret", `k8s ${at} ${hashOf((o.spec ?? null) as Json)}`));
    } else if (kind === "NetworkPolicy") {
      const spec = dict(o.spec);
      const egress = { types: spec.policyTypes ?? null, egress: spec.egress ?? null, pods: spec.podSelector ?? null };
      out.push(line("egress", `k8s ${at} ${hashOf(egress as Json)}`));
    } else if (!(ADMISSION_KINDS as readonly string[]).includes(kind) && !INERT_K8S.has(kind)) {
      unmodelled();
    }
  }
  return out;
}

// ---- the derived manifest ----

/** The bytes a release declares for its three catalogue manifests (capabilities, Defend's, detection). */
export interface DeclaredManifests {
  readonly capabilities: Uint8Array;
  readonly capabilities_defend: Uint8Array;
  readonly detection: Uint8Array;
}

export interface DeriveInput {
  readonly release_sha256: string;
  /**
   * The templates by file name (`wardensec-hub.yaml`, …), as the gate read and hashed them: the release's own, and the
   * role templates the organisation template embeds (`wardensec-member.yaml`), when the deriver has them.
   */
  readonly templates: ReadonlyMap<string, Uint8Array>;
  /** The chart's reference render (render.ts). */
  readonly manifests: readonly Named[];
  readonly declared: DeclaredManifests;
  /** Each store's schema `writes` (release.txt). */
  readonly schema_writes: Readonly<Record<(typeof STORES)[number], number>>;
  /** Organisation-policy files, when the deriver can read them; else the declared statements are taken. */
  readonly orgPolicies?: readonly Named[];
}

/** The kernel's derived-manifest shape (kernel kinds/release-adopt.ts `DerivedManifest`). */
export interface Derived {
  readonly v: 1;
  readonly release_sha256: string;
  readonly capabilities: readonly string[];
  readonly detection: readonly string[];
  readonly schema_writes: Readonly<Record<(typeof STORES)[number], number>>;
  readonly declared: {
    readonly capabilities_sha256: string;
    readonly capabilities_defend_sha256: string;
    readonly detection_sha256: string;
  };
  readonly declared_agrees: boolean;
}

export interface Derivation {
  readonly derived: Derived;
  /** The canonical bytes stored as `gate/derived/<release_sha256>.json`; `derived_sha256` is their hash. */
  readonly bytes: Buffer;
  readonly sha256: string;
  /** Each disagreement with the declared manifests, with both values; empty when they agree. */
  readonly disagreements: readonly string[];
}

type DetectionDoc = {
  templates: unknown[];
  admission: unknown[];
  rules: { id: string; sha256: string }[];
  scoreboard: string[];
  org_policies: { policy: string; sid: string; sha256: string }[];
  fields_sha256?: string;
  fields?: string[];
};

function readJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } catch {
    return undefined;
  }
}

function readDetection(bytes: Uint8Array): DetectionDoc | null {
  const d = dict(readJson(bytes));
  const arr = (v: unknown) => Array.isArray(v);
  if (d.v !== 1 || !arr(d.templates) || !arr(d.admission) || !arr(d.rules) || !arr(d.scoreboard)) return null;
  if (!arr(d.org_policies)) return null;
  const rules = list(d.rules).map(dict);
  const org = list(d.org_policies).map(dict);
  if (!rules.every((r) => typeof r.id === "string" && typeof r.sha256 === "string")) return null;
  if (!org.every((p) => typeof p.policy === "string" && typeof p.sid === "string" && typeof p.sha256 === "string")) {
    return null;
  }
  if (!list(d.scoreboard).every((s) => typeof s === "string")) return null;
  // The WDC1 field table, on releases that carry it: its hash, and its lines.
  if ((d.fields === undefined) !== (d.fields_sha256 === undefined)) return null;
  if (d.fields !== undefined) {
    if (typeof d.fields_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(d.fields_sha256)) return null;
    if (!arr(d.fields) || !list(d.fields).every((s) => typeof s === "string")) return null;
  }
  return d as unknown as DetectionDoc;
}

const differ = (what: string, declared: unknown, derived: unknown): string | null => {
  const a = hashOf(declared as Json);
  const b = hashOf(derived as Json);
  return a === b ? null : `${what}: declared ${a}, derived ${b}`;
};

/**
 * Derive one release's manifest, and compare it with what the release declares. Throws only on a template the strict
 * parser refuses (the gate has already refused such a release by its shape checks).
 */
export function deriveRelease(i: DeriveInput): Derivation {
  const templates = parseTemplates(i.templates);
  const off = awsRolesOf(templates, false);
  const on = awsRolesOf(templates, true);
  const objects = renderObjects(i.manifests);
  const sources: DetectionSources = {
    // Detection holds the released templates, as the vendor build does; a role template the org template embeds
    // (wardensec-member.yaml) adds roles, not detectors.
    templates: [...i.templates]
      .filter(([name]) => (RELEASE_FILES_V2 as readonly string[]).includes(name) && isTemplate(name))
      .sort(([a], [b]) => byteOrder(a, b))
      .map(([name, bytes]) => ({ name, bytes })),
    manifests: i.manifests,
    rules: [],
    scoreboard: [],
    orgPolicies: i.orgPolicies ?? [],
  };
  const body = detectionBody(sources);

  const disagreements: string[] = [];
  const caps = CapabilityManifest.safeParse(readJson(i.declared.capabilities));
  const capsDefend = CapabilityManifest.safeParse(readJson(i.declared.capabilities_defend));
  const det = readDetection(i.declared.detection);
  if (!caps.success) disagreements.push("capabilities.json: not a capability manifest");
  else {
    const d = differ("capabilities.json read.aws_roles", caps.data.read.aws_roles, off.roles);
    if (d !== null) disagreements.push(d);
  }
  if (!capsDefend.success) disagreements.push("capabilities-defend.json: not a capability manifest");
  else {
    const d = differ("capabilities-defend.json read.aws_roles", capsDefend.data.read.aws_roles, on.roles);
    if (d !== null) disagreements.push(d);
  }
  if (det === null) disagreements.push("detection.json: not a detection manifest");
  else {
    for (const d of [
      differ("detection.json templates", det.templates, body.templates),
      differ("detection.json admission", det.admission, body.admission),
      i.orgPolicies === undefined ? null : differ("detection.json org_policies", det.org_policies, body.org_policies),
    ]) {
      if (d !== null) disagreements.push(d);
    }
  }

  const capLines = [...templateLines(templates, on.roles), ...renderLines(objects)];
  // Taken as declared and shown: the release's write and dial rows (code the gate cannot read).
  for (const m of [caps, capsDefend]) {
    if (!m.success) continue;
    for (const w of m.data.write) capLines.push(line("write", `row ${w.who} ${w.where}`));
    for (const [list_, hosts] of Object.entries(m.data.dial)) {
      for (const h of hosts) capLines.push(line("dial", `row ${list_} ${h}`));
    }
  }
  const detLines: string[] = [];
  for (const t of body.templates)
    detLines.push(line("detector", `${t.template} ${t.logical_id} ${t.type} ${t.sha256}`));
  for (const a of body.admission) detLines.push(line("detector", `admission ${a.kind} ${a.name} ${a.sha256}`));
  const org = i.orgPolicies === undefined ? (det?.org_policies ?? []) : body.org_policies;
  for (const p of org) detLines.push(line("statement", `${p.policy} ${p.sid} ${p.sha256}`));
  for (const r of det?.rules ?? []) detLines.push(line("rule", `${r.id} ${r.sha256}`));
  for (const s of det?.scoreboard ?? []) detLines.push(line("scenario", s));
  // Taken as declared and shown, like the rule modules: each field a written rule may read is a detection line, so a
  // release that removes a field, narrows its type or drops one of its values removes a line and quiets.
  for (const f of det?.fields ?? []) detLines.push(line("rule", `field ${f}`));

  const derived: Derived = {
    v: 1,
    release_sha256: i.release_sha256,
    capabilities: [...new Set(capLines)].sort(byteOrder),
    detection: [...new Set(detLines)].sort(byteOrder),
    schema_writes: Object.fromEntries(STORES.map((s) => [s, i.schema_writes[s]])) as Derived["schema_writes"],
    declared: {
      capabilities_sha256: sha256(i.declared.capabilities),
      capabilities_defend_sha256: sha256(i.declared.capabilities_defend),
      detection_sha256: sha256(i.declared.detection),
    },
    declared_agrees: disagreements.length === 0,
  };
  const bytes = Buffer.from(canonicalJson(derived as unknown as Json), "utf8");
  return { derived, bytes, sha256: sha256(bytes), disagreements };
}

/** The lines a widening adds: a new write, dial, egress, secret or unmodelled capability, or a removed detection line. */
export function wideningOf(
  before: Pick<Derived, "capabilities" | "detection">,
  after: Pick<Derived, "capabilities" | "detection">,
): { added: string[]; removed: string[] } {
  const was = new Set(before.capabilities);
  const kept = new Set(after.detection);
  const widening = new Set(["write", "dial", "egress", "secret", "unmodelled:"]);
  return {
    added: after.capabilities.filter((l) => !was.has(l) && widening.has(l.slice(0, l.indexOf(" ")))),
    removed: before.detection.filter((l) => !kept.has(l)),
  };
}
