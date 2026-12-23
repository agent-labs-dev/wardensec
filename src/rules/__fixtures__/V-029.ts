// V-029 scenarios for src/rules/core/V-029.test.ts and the generated fixtures/rules/V-029/* files. Records are shaped
// as normalise/kinds.ts keeps the eks-audit kinds (names keyed, kube-system literal, the identity class and the
// own-namespace mark decided at the boundary); every hash is derived from a synthetic label. Nothing here names a real
// estate.
import type { z } from "zod";
import type { EvidenceKind, EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { EXTERNAL_SECRETS_CONTROLLER, installKubeWorks, keyedKubeWorks } from "../../run/kube-own.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, CLUSTER, healthyReceipts, NOW, nextHandle, RUN_ID, receipt } from "./estate.js";

const RULE_ID = "V-029";
const REGION = "us-west-2";
export const h = (label: string): KeyedHash => sha256Hex(label).slice(0, 32);

export const ADMIN_H = h("user:kubernetes-admin");
export const INTRUDER_H = h("user:intruder");
export const MANAGER = "system:serviceaccount:gitops:application-controller";
export const MANAGER_H = h(MANAGER);
export const APP_SA_H = h("system:serviceaccount:payments:api");
export const LEGACY_SA_H = h("system:serviceaccount:ci:deployer-token");
export const SCHEDULER_H = h("system:kube-scheduler");
export const NODE_H = h("system:node:ip-10-0-1-5");
export const ROGUE_NODE_H = h("system:node:ip-10-0-9-9");
export const NODE_IP_H = h("ip:10.0.1.5");
export const ROGUE_IP_H = h("ip:203.0.113.9");
export const NODE_ROLE_H = h("arn:role/web-nodes");
// The cluster's control-plane interface in the node subnet: an address in the VPC that no node holds.
export const CONTROL_PLANE_IP_H = h("ip:10.0.1.200");
// An instance of the estate that is no node: its own address and a role no node carries.
export const BASTION_IP_H = h("ip:10.0.1.9");
export const BASTION_ROLE_H = h("arn:role/bastion");
export const NODE_PROFILE_H = h("arn:instance-profile/web-nodes");
export const BASTION_PROFILE_H = h("arn:instance-profile/bastion");

const T_FIRST = "2026-09-08T05:10:00.000Z";
const T_LAST = "2026-09-08T05:50:00.000Z";

const TYPE: Partial<Record<EvidenceKind, string>> = {
  "eksaudit.rbac_write": "K8s::AuditRbacWrite",
  "eksaudit.awsauth_write": "K8s::AuditAwsAuthWrite",
  "eksaudit.sensitive_verb": "K8s::AuditSensitiveVerb",
  "eksaudit.anonymous": "K8s::AuditAnonymous",
  "eksaudit.legacy_token": "K8s::AuditLegacyToken",
  "eksaudit.denied": "K8s::AuditDenied",
  "eksaudit.delete": "K8s::AuditDelete",
  "eksaudit.self_admission": "K8s::AuditSelfAdmission",
  "eksaudit.node_identity": "K8s::AuditNodeIdentity",
  "eksaudit.workload_write": "K8s::AuditWorkloadWrite",
};

function auditRecord(
  kind: EvidenceKind,
  id: string,
  material: Record<string, JsonValue>,
  count: number,
  cluster = CLUSTER,
): EvidenceRecord {
  const stable = `${cluster}:${kind}:${id}`;
  return {
    eid: eidFor(kind, ACCOUNT, REGION, stable),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stable}`),
    kind,
    source: {
      api: "logs:GetQueryResults",
      account: ACCOUNT,
      region: REGION,
      cluster,
      page: 1,
      response_sha256: sha256Hex(`page|${stable}`),
      request: { query: kind.slice("eksaudit.".length), hours: 2 },
    },
    resource: { type: TYPE[kind] ?? "K8s::Audit", stable_id_h: h(stable), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: { count, first: T_FIRST, last: T_LAST, sources: 1 },
    untrusted: { "material.username": "STR#1" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface RequestOpts {
  user: KeyedHash;
  identity: "anonymous" | "iam_mapped" | "node" | "service_account" | "control_plane" | "other";
  verb: string;
  resource?: string;
  subresource?: string;
  namespace?: string;
  decision?: "allow" | "forbid";
  code?: number;
  impersonated?: boolean;
  agent_class?: "controller_manager" | "scheduler" | "apiserver" | "other";
  count?: number;
  impersonated_user_h?: KeyedHash;
  impersonates_wardensec?: boolean;
  token_subject_h?: KeyedHash;
  apiGroup?: string;
  // The object's name, keyed as the boundary keys it.
  name_h?: KeyedHash;
}

// One audit request tuple as the boundary keeps it: kube-system stays literal, any other namespace is keyed, the
// install's own namespace marked.
export function request(kind: EvidenceKind, o: RequestOpts): EvidenceRecord {
  const ns = o.namespace;
  const material: Record<string, JsonValue> = {
    username_h: o.user,
    identity: o.identity,
    verb: o.verb,
    ...(o.resource === undefined ? {} : { resource: o.resource }),
    ...(o.subresource === undefined ? {} : { subresource: o.subresource }),
    ...(ns === undefined ? {} : ns === "kube-system" ? { namespace: ns } : { namespace_h: h(`ns:${ns}`) }),
    self_namespace: ns === "wardensec",
    decision: o.decision ?? "allow",
    code: o.code ?? (o.decision === "forbid" ? 403 : 200),
    has_credential: false,
    bound: o.identity === "service_account",
    impersonated: o.impersonated ?? false,
    aws_auth: kind === "eksaudit.awsauth_write",
    agent_class: o.agent_class ?? "other",
    iam_mapped: o.identity === "iam_mapped" || o.identity === "node",
    pod_bound: o.identity === "service_account",
    ...(o.impersonated_user_h === undefined ? {} : { impersonated_user_h: o.impersonated_user_h }),
    ...(o.impersonates_wardensec === undefined ? {} : { impersonates_wardensec: o.impersonates_wardensec }),
    ...(o.token_subject_h === undefined ? {} : { token_subject_h: o.token_subject_h }),
    ...(o.apiGroup === undefined ? {} : { apiGroup: o.apiGroup }),
    ...(o.name_h === undefined ? {} : { name_h: o.name_h }),
  };
  const shape = [o.user, o.verb, o.resource, o.subresource, ns, o.decision, o.impersonated_user_h, o.token_subject_h];
  const object = o.apiGroup === undefined && o.name_h === undefined ? [] : [o.apiGroup, o.name_h];
  const id = [...shape, ...object].map((v) => String(v ?? "")).join("|");
  return auditRecord(kind, id, material, o.count ?? 1);
}

// `named`: whether the source is the address the node's name carries; absent for a name that is the instance's
// resource name.
export function nodeClaim(
  user: KeyedHash,
  source: KeyedHash,
  role: KeyedHash | undefined,
  iam = true,
  named?: boolean,
  region: string = REGION,
  instance?: KeyedHash,
): EvidenceRecord {
  const r = auditRecord(
    "eksaudit.node_identity",
    `${user}|${source}`,
    {
      username_h: user,
      source_h: source,
      ...(named === undefined ? {} : { name_is_source: named }),
      ...(instance === undefined ? {} : { instance_h: instance }),
      ...(role === undefined ? {} : { iam_arn_h: role }),
      iam_mapped: iam,
      impersonated: false,
      identity: iam ? "node" : "other",
    },
    900,
  );
  return region === REGION ? r : { ...r, source: { ...r.source, region } };
}

export function plainRecord(
  kind: EvidenceKind,
  type: string,
  id: string,
  region: string,
  material: Record<string, JsonValue>,
  volatile: Record<string, JsonValue> = {},
): EvidenceRecord {
  return plain(kind, type, id, region, material, volatile);
}

const API: Partial<Record<EvidenceKind, string>> = {
  "ec2.instance": "ec2:DescribeInstances",
  "ec2.eni": "ec2:DescribeNetworkInterfaces",
  "iam.instance_profile": "iam:GetAccountAuthorizationDetails",
};

function plain(
  kind: EvidenceKind,
  type: string,
  id: string,
  region: string,
  material: Record<string, JsonValue>,
  volatile: Record<string, JsonValue> = {},
): EvidenceRecord {
  return {
    eid: eidFor(kind, ACCOUNT, region, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind,
    source: {
      api: API[kind] ?? "ec2:DescribeInstances",
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${id}`),
      request: {},
    },
    resource: { type, stable_id_h: h(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile,
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

// The node the cluster really runs, as the collectors read it: an instance carrying the node role's profile and holding
// its address; the interfaces the ec2 collector reads are the cluster's control-plane ones (ec2.ts, by description),
// never an instance's. Beside it, an instance that is no node.
export function ec2Estate(): EvidenceRecord[] {
  return [
    plain(
      "ec2.instance",
      "AWS::EC2::Instance",
      "i-web-1",
      REGION,
      { InstanceType: "m7g.large", "State.Name": "running", IamInstanceProfile: { Arn_h: NODE_PROFILE_H } },
      { PrivateIpAddress_h: NODE_IP_H },
    ),
    plain(
      "ec2.instance",
      "AWS::EC2::Instance",
      "i-bastion-1",
      REGION,
      { InstanceType: "t4g.micro", "State.Name": "running", IamInstanceProfile: { Arn_h: BASTION_PROFILE_H } },
      { PrivateIpAddress_h: BASTION_IP_H },
    ),
    plain("ec2.eni", "AWS::EC2::NetworkInterface", "eni-web-cp", REGION, {
      InterfaceType: "interface",
      Status: "in-use",
      RequesterManaged: true,
      PrivateIpAddress_h: CONTROL_PLANE_IP_H,
    }),
    plain("iam.instance_profile", "AWS::IAM::InstanceProfile", "ip-web-nodes", "global", {
      Arn_h: NODE_PROFILE_H,
      Roles: [{ Arn_h: NODE_ROLE_H }],
    }),
    plain("iam.instance_profile", "AWS::IAM::InstanceProfile", "ip-bastion", "global", {
      Arn_h: BASTION_PROFILE_H,
      Roles: [{ Arn_h: BASTION_ROLE_H }],
    }),
  ];
}

export function hourlyEstate(): EvidenceRecord[] {
  return [
    // A person writing a ClusterRoleBinding and a namespaced RoleBinding.
    request("eksaudit.rbac_write", {
      user: ADMIN_H,
      identity: "iam_mapped",
      verb: "create",
      resource: "clusterrolebindings",
    }),
    request("eksaudit.rbac_write", {
      user: ADMIN_H,
      identity: "iam_mapped",
      verb: "patch",
      resource: "rolebindings",
      namespace: "payments",
    }),
    // The aws-auth map rewritten by a person.
    request("eksaudit.awsauth_write", {
      user: ADMIN_H,
      identity: "iam_mapped",
      verb: "update",
      resource: "configmaps",
      namespace: "kube-system",
    }),
    // An anonymous request the API server answered.
    request("eksaudit.anonymous", {
      user: h("system:anonymous"),
      identity: "anonymous",
      verb: "list",
      resource: "pods",
    }),
    // The GitOps controller impersonated, its token minted, the install's namespace written.
    request("eksaudit.self_admission", {
      user: INTRUDER_H,
      identity: "iam_mapped",
      verb: "patch",
      resource: "validatingadmissionpolicies",
      impersonated: true,
      impersonated_user_h: MANAGER_H,
      impersonates_wardensec: false,
    }),
    request("eksaudit.self_admission", {
      user: INTRUDER_H,
      identity: "iam_mapped",
      verb: "create",
      resource: "serviceaccounts",
      subresource: "token",
      namespace: "kube-system",
      token_subject_h: h("system:serviceaccount:kube-system:aws-node"),
    }),
    request("eksaudit.self_admission", {
      user: INTRUDER_H,
      identity: "iam_mapped",
      verb: "update",
      resource: "configmaps",
      namespace: "wardensec",
    }),
  ];
}

export function dailyEstate(): EvidenceRecord[] {
  const denied = ["pods", "secrets", "nodes", "configmaps", "serviceaccounts"].map((resource) =>
    request("eksaudit.denied", {
      user: INTRUDER_H,
      identity: "iam_mapped",
      verb: "list",
      resource,
      decision: "forbid",
      count: 12,
    }),
  );
  return [
    request("eksaudit.sensitive_verb", {
      user: ADMIN_H,
      identity: "iam_mapped",
      verb: "create",
      resource: "pods",
      subresource: "exec",
      namespace: "payments",
    }),
    request("eksaudit.sensitive_verb", {
      user: ADMIN_H,
      identity: "iam_mapped",
      verb: "create",
      resource: "pods",
      subresource: "attach",
      namespace: "kube-system",
    }),
    request("eksaudit.sensitive_verb", { user: INTRUDER_H, identity: "iam_mapped", verb: "list", resource: "secrets" }),
    request("eksaudit.legacy_token", {
      user: LEGACY_SA_H,
      identity: "other",
      verb: "get",
      resource: "deployments",
      namespace: "ci",
      count: 40,
    }),
    ...denied,
    request("eksaudit.delete", {
      user: INTRUDER_H,
      identity: "iam_mapped",
      verb: "delete",
      resource: "namespaces",
      count: 3,
    }),
    request("eksaudit.delete", {
      user: INTRUDER_H,
      identity: "iam_mapped",
      verb: "delete",
      resource: "deployments",
      namespace: "payments",
      count: 30,
    }),
    nodeClaim(NODE_H, NODE_IP_H, NODE_ROLE_H),
    nodeClaim(ROGUE_NODE_H, ROGUE_IP_H, NODE_ROLE_H),
    ...ec2Estate(),
  ];
}

// Ordinary days: the deployer writing RBAC, aws-auth and its own namespace; the control plane and a pod-bound
// account reading Secrets; a kubelet writing its pods' status in the install's namespace and minting its pods' tokens;
// refusals and deletions below the bursts; anonymous refusals; the real node; a service account watching Secrets.
export function quietEstate(): EvidenceRecord[] {
  const deployer = { user: MANAGER_H, identity: "service_account" as const };
  return [
    request("eksaudit.rbac_write", { ...deployer, verb: "patch", resource: "clusterrolebindings" }),
    request("eksaudit.awsauth_write", {
      user: SCHEDULER_H,
      identity: "control_plane",
      verb: "update",
      resource: "configmaps",
      namespace: "kube-system",
      agent_class: "scheduler",
    }),
    request("eksaudit.rbac_write", {
      user: ADMIN_H,
      identity: "iam_mapped",
      verb: "create",
      resource: "clusterrolebindings",
      decision: "forbid",
    }),
    request("eksaudit.anonymous", {
      user: h("system:anonymous"),
      identity: "anonymous",
      verb: "get",
      resource: "secrets",
      decision: "forbid",
    }),
    request("eksaudit.self_admission", {
      ...deployer,
      verb: "update",
      resource: "configmaps",
      namespace: "wardensec",
    }),
    request("eksaudit.self_admission", {
      user: NODE_H,
      identity: "node",
      verb: "patch",
      resource: "pods",
      subresource: "status",
      namespace: "wardensec",
    }),
    request("eksaudit.self_admission", {
      user: APP_SA_H,
      identity: "service_account",
      verb: "create",
      resource: "serviceaccounts",
      subresource: "token",
      namespace: "payments",
      token_subject_h: h("system:serviceaccount:payments:worker"),
    }),
    request("eksaudit.self_admission", {
      user: APP_SA_H,
      identity: "service_account",
      verb: "get",
      resource: "pods",
      impersonated: true,
      impersonated_user_h: h("system:serviceaccount:payments:worker"),
      impersonates_wardensec: false,
    }),
    request("eksaudit.sensitive_verb", {
      user: APP_SA_H,
      identity: "service_account",
      verb: "watch",
      resource: "secrets",
    }),
    request("eksaudit.sensitive_verb", {
      user: ADMIN_H,
      identity: "iam_mapped",
      verb: "create",
      resource: "pods",
      subresource: "exec",
      namespace: "payments",
      decision: "forbid",
    }),
    request("eksaudit.legacy_token", {
      user: h("system:serviceaccount:kube-system:replicaset-controller"),
      identity: "control_plane",
      verb: "update",
      resource: "replicasets",
      namespace: "kube-system",
      agent_class: "controller_manager",
    }),
    request("eksaudit.denied", {
      user: ADMIN_H,
      identity: "iam_mapped",
      verb: "get",
      resource: "nodes",
      decision: "forbid",
      count: 80,
    }),
    request("eksaudit.denied", {
      user: h("system:anonymous"),
      identity: "anonymous",
      verb: "get",
      resource: "pods",
      decision: "forbid",
      count: 4000,
    }),
    request("eksaudit.delete", {
      ...deployer,
      verb: "delete",
      resource: "deployments",
      namespace: "payments",
      count: 400,
    }),
    request("eksaudit.delete", { user: NODE_H, identity: "node", verb: "delete", resource: "pods", count: 90 }),
    request("eksaudit.delete", { user: ADMIN_H, identity: "iam_mapped", verb: "delete", resource: "pods", count: 5 }),
    nodeClaim(NODE_H, NODE_IP_H, NODE_ROLE_H),
    ...ec2Estate(),
  ];
}

export function auditReceipts(): RuleCtxInput["receipts"] {
  return healthyReceipts();
}

export function runWithManagers(): RuleCtxInput["run"] {
  return { run_id: RUN_ID, hub_account: ACCOUNT, admission_managers_h: [MANAGER_H] };
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V029_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-029/pos/hourly-writes-impersonation-tokens.json",
    fixture: {
      name: "RBAC and aws-auth written by a person, anonymous access, the GitOps account impersonated, a token minted",
      rule_id: RULE_ID,
      kind: "positive",
      input: baseInput({ run: runWithManagers(), evidence: hourlyEstate() }),
      expect: {
        findings: 7,
        severities: {
          "code=ADMISSION_MANAGER_IMPERSONATED": "critical",
          "code=AWSAUTH_WRITE": "critical",
          "code=ANONYMOUS_ALLOWED": "high",
          "code=TOKEN_FOR_SYSTEM_SA": "high",
          "code=SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER": "high",
        },
        facts: [
          { code: "ADMISSION_MANAGER_IMPERSONATED", target_h: MANAGER_H },
          { code: "ANONYMOUS_ALLOWED", verb: "list", resource: "pods" },
          { code: "AWSAUTH_WRITE", deployer: false },
          { code: "RBAC_WRITE_BY_NON_DEPLOYER", resource: "clusterrolebindings" },
          { code: "RBAC_WRITE_BY_NON_DEPLOYER", resource: "rolebindings" },
          { code: "SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER", resource: "configmaps" },
          { code: "TOKEN_FOR_SYSTEM_SA", kube_system: true },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-029/pos/daily-exec-secrets-bursts-nodes.json",
    fixture: {
      name: "exec and attach, a Secret list, a legacy token, refusal and deletion bursts, a node name from outside",
      rule_id: RULE_ID,
      kind: "positive",
      input: baseInput({ run: runWithManagers(), evidence: dailyEstate() }),
      expect: {
        findings: 7,
        severities: {
          "code=DELETE_BURST": "critical",
          "code=NODE_IDENTITY_OFF_NODE": "high",
          "code=LEGACY_TOKEN_USE": "high",
          "code=DENIED_BURST": "high",
          "code=SECRET_LIST_BY_NON_CONTROL_PLANE": "high",
        },
        facts: [
          { code: "DELETE_BURST", namespaces_deleted: 3 },
          { code: "DENIED_BURST", requests: 60 },
          { code: "EXEC_OR_ATTACH", subresource: "attach", kube_system: true },
          { code: "EXEC_OR_ATTACH", subresource: "exec", kube_system: false },
          { code: "LEGACY_TOKEN_USE", requests: 40 },
          { code: "NODE_IDENTITY_OFF_NODE", reason: "address_not_a_node" },
          { code: "SECRET_LIST_BY_NON_CONTROL_PLANE", cluster_wide: true },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-029/neg/deployer-control-plane-and-nodes.json",
    fixture: {
      name: "the deployer, the control plane, a kubelet in its own lane, refused requests, small deletions and the real node",
      rule_id: RULE_ID,
      kind: "negative",
      input: baseInput({ run: runWithManagers(), evidence: quietEstate() }),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-029/empty/eks-audit-receipt-failed.json",
    fixture: {
      name: "the cluster's audit stream was unread: nothing is called quiet",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        run: runWithManagers(),
        evidence: [...hourlyEstate(), ...dailyEstate()],
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "eks-audit"),
          receipt("eks-audit", { cluster: CLUSTER, status: "FAILED", reason: "AuditLogAbsent" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];

export function ownLeaseInput() {
  const works = keyedKubeWorks(installKubeWorks({ external_secrets: EXTERNAL_SECRETS_CONTROLLER }), h);
  const laneH = h("system:serviceaccount:wardensec:wardensec");
  const leaseWrite = request("eksaudit.self_admission", {
    namespace: "wardensec",
    user: laneH,
    identity: "service_account",
    impersonated: false,
    verb: "update",
    apiGroup: "coordination.k8s.io",
    resource: "leases",
    name_h: h("wardensec-lane"),
  });
  return baseInput({
    run: {
      ...runWithManagers(),
      self_kube_works: works.map(({ verbs, names_h, ...rest }) => ({
        ...rest,
        verbs: [...verbs],
        ...(names_h === undefined ? {} : { names_h: [...names_h] }),
      })),
    },
    evidence: [leaseWrite],
  });
}
