import { CANARY_NS, FOOTHOLD_USER_PREFIX, OPERATOR_GROUP, OPERATOR_ROLE, PROOF_NS, RUN_LABEL } from "./names.js";
import type { KubeObject } from "./rbac.js";

// The cluster fence: the objects a Proof-enabled install keeps in each cluster, applied by the install's own gate
// (never by a run, and never by the proof operator, which has no RBAC on admission objects and so cannot loosen them).
// `wardensec-proof-operator` clamps the run session's in-cluster group to run-labelled objects and copy-shaped roles;
// `wardensec-proof-fence` clamps the foothold to its run's objects. Outside the proof namespace a foothold creates
// only secrets and configmaps named wdp-<run>-, since any other created kind drives a real controller. Every pod in
// the proof namespace, whoever writes it, has no node name, no host namespaces, no privileged container and only
// in-pod volumes. Both fail closed, and neither reads a value in an object it admits.

const RBAC_GROUP = "rbac.authorization.k8s.io";
const ADMISSION = "admissionregistration.k8s.io/v1";
const RESTRICTED = {
  "pod-security.kubernetes.io/enforce": "restricted",
  "pod-security.kubernetes.io/enforce-version": "latest",
  "pod-security.kubernetes.io/warn": "restricted",
  "pod-security.kubernetes.io/audit": "restricted",
};
const FENCE_LABEL = { "wardensec-proof-fence": "true" };

const list = (xs: readonly string[]): string => `[${xs.map((x) => `'${x}'`).join(", ")}]`;
const READS = ["get", "list", "watch"];
const COPIED_VERBS = [...READS, "create", "update", "patch"];
const DATA_KINDS = [
  "secrets",
  "configmaps",
  "pods",
  "podtemplates",
  "replicationcontrollers",
  "deployments",
  "replicasets",
  "statefulsets",
  "daemonsets",
  "jobs",
  "cronjobs",
];
const WORKLOADS = DATA_KINDS.filter((k) => !["secrets", "configmaps", "pods"].includes(k));
const NEVER = [
  "pods/exec",
  "pods/attach",
  "pods/portforward",
  "pods/proxy",
  "pods/log",
  "pods/ephemeralcontainers",
  "nodes/proxy",
  "services/proxy",
  "serviceaccounts/token",
];
const CONTROL_GROUPS = [
  "admissionregistration.k8s.io",
  "apiregistration.k8s.io",
  "apiextensions.k8s.io",
  "certificates.k8s.io",
];
const CONTROL_RESOURCES = ["nodes", "persistentvolumes", "csidrivers", "storageclasses"];
// The kinds a foothold may create outside the proof namespace, by name wdp-<run>- (rbac.ts CREATE_KINDS).
const CREATE_KINDS = ["secrets", "configmaps"];
const POD_VOLUMES = ["emptyDir", "projected", "configMap", "secret", "downwardAPI"];
const SA_TOKEN = "kubernetes.io/service-account-token";

// A cluster-scoped request has no namespace key at all, so it reads as the empty string.
const NS = "(has(request.namespace) ? request.namespace : '')";
const labelOf = (o: string): string =>
  `has(${o}.metadata.labels) && '${RUN_LABEL}' in ${o}.metadata.labels ? ${o}.metadata.labels['${RUN_LABEL}'] : ''`;
const ALL_RESOURCES = [
  { apiGroups: ["*"], apiVersions: ["*"], operations: ["CREATE", "UPDATE", "DELETE"], resources: ["*"] },
];

function policy(name: string, spec: Record<string, unknown>): KubeObject[] {
  return [
    { apiVersion: ADMISSION, kind: "ValidatingAdmissionPolicy", metadata: { name, labels: FENCE_LABEL }, spec },
    {
      apiVersion: ADMISSION,
      kind: "ValidatingAdmissionPolicyBinding",
      metadata: { name, labels: FENCE_LABEL },
      spec: { policyName: name, validationActions: ["Deny"] },
    },
  ];
}

// A rule the operator writes must keep the copy's shape (rbac.ts rulesAreFenced says the same in code).
const RULE_FENCED = [
  "!has(r.nonResourceURLs)",
  `r.verbs.all(v, v in ${list(COPIED_VERBS)})`,
  "!has(r.apiGroups) || r.apiGroups.all(g, g != '*')",
  `!has(r.resources) || r.resources.all(x, !x.contains('*') && !(x in ${list(NEVER)}) && !x.endsWith('/proxy'))`,
  `!has(r.apiGroups) || !r.apiGroups.exists(g, g in ${list(CONTROL_GROUPS)}) || r.verbs.all(v, v in ${list(READS)})`,
  `!has(r.resources) || !r.resources.exists(x, x in ${list(CONTROL_RESOURCES)}) || r.verbs.all(v, v in ${list(READS)})`,
  "!has(r.resourceNames) || size(r.resourceNames) > 0",
  `!r.verbs.exists(v, v == 'create') || (has(r.resources) && r.resources.all(x, x in ${list(CREATE_KINDS)}) && has(r.apiGroups) && r.apiGroups.all(g, g == ''))`,
  `!(r.verbs.exists(v, v in ['update', 'patch']) || (has(r.resources) && r.resources.exists(x, x in ${list(DATA_KINDS)}) && r.verbs.exists(v, v in ${list(READS)}))) || (has(r.resourceNames) && r.resourceNames.all(n, n.startsWith(variables.prefix)))`,
]
  .map((c) => `(${c})`)
  .join(" && ");

function operatorPolicy(): KubeObject[] {
  return policy(OPERATOR_ROLE, {
    failurePolicy: "Fail",
    matchConstraints: { resourceRules: ALL_RESOURCES },
    matchConditions: [{ name: "proof-operator", expression: `'${OPERATOR_GROUP}' in request.userInfo.groups` }],
    variables: [
      { name: "obj", expression: "request.operation == 'DELETE' ? oldObject : object" },
      { name: "run", expression: labelOf("variables.obj") },
      { name: "prefix", expression: "'wdp-' + variables.run + '-'" },
      { name: "rbac", expression: `request.resource.group == '${RBAC_GROUP}'` },
      { name: "fenced", expression: `${NS} in ['${PROOF_NS}', '${CANARY_NS}']` },
    ],
    validations: [
      { expression: "request.operation != 'UPDATE'", message: "the proof operator never changes an object" },
      {
        expression: "variables.run.matches('^[a-z0-9]{6,12}$')",
        message: `the proof operator writes and removes only objects labeled ${RUN_LABEL}=<run>`,
      },
      {
        expression: "variables.fenced || variables.obj.metadata.name.startsWith(variables.prefix)",
        message: "outside the proof namespaces the proof operator writes only objects named wdp-<run>-",
      },
      {
        expression:
          "request.operation != 'CREATE' || !variables.rbac || !(request.resource.resource in ['roles', 'clusterroles']) || " +
          `(!has(object.aggregationRule) && (!has(object.rules) || object.rules.all(r, ${RULE_FENCED})))`,
        message:
          "a copied role carries no wildcard, aggregation, exec, proxy, token or control write, and reads data or changes objects only on the run's flag names",
      },
      {
        expression:
          "request.operation != 'CREATE' || !variables.rbac || !(request.resource.resource in ['rolebindings', 'clusterrolebindings']) || " +
          `(object.roleRef.name.startsWith(variables.prefix) && has(object.subjects) && size(object.subjects) == 1 && object.subjects[0].kind == 'ServiceAccount' && object.subjects[0].namespace == '${PROOF_NS}' && object.subjects[0].name == 'foothold-' + variables.run + '-f1')`,
        message: "the proof operator binds only its run's roles, and only to its run's foothold ServiceAccount",
      },
      {
        expression: `request.operation != 'CREATE' || request.resource.resource != 'secrets' || !has(object.type) || object.type != '${SA_TOKEN}'`,
        message: "no service-account token secret",
      },
    ],
  });
}

const POD_SPEC_FENCED = [
  "(!has(object.spec.hostNetwork) || !object.spec.hostNetwork)",
  "(!has(object.spec.hostPID) || !object.spec.hostPID)",
  "(!has(object.spec.hostIPC) || !object.spec.hostIPC)",
  ...["containers", "initContainers", "ephemeralContainers"].map(
    (k) =>
      `(!has(object.spec.${k}) || object.spec.${k}.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged))`,
  ),
  `(!has(object.spec.volumes) || object.spec.volumes.all(v, ${POD_VOLUMES.map((t) => `has(v.${t})`).join(" || ")}))`,
].join(" && ");

function fencePolicy(): KubeObject[] {
  return policy("wardensec-proof-fence", {
    failurePolicy: "Fail",
    matchConstraints: { resourceRules: ALL_RESOURCES },
    matchConditions: [
      {
        name: "foothold-or-proof-namespace",
        expression: `request.userInfo.username.startsWith('${FOOTHOLD_USER_PREFIX}') || ${NS} == '${PROOF_NS}'`,
      },
    ],
    variables: [
      { name: "foothold", expression: `request.userInfo.username.startsWith('${FOOTHOLD_USER_PREFIX}')` },
      { name: "obj", expression: "request.operation == 'DELETE' ? oldObject : object" },
      { name: "run", expression: labelOf("variables.obj") },
      { name: "pod", expression: "request.resource.group == '' && request.resource.resource == 'pods'" },
      { name: "writes", expression: "request.operation != 'DELETE'" },
    ],
    validations: [
      {
        expression: `!variables.foothold || (variables.run != '' && request.userInfo.username == '${FOOTHOLD_USER_PREFIX}' + variables.run + '-f1')`,
        message: `a foothold writes and removes only objects labeled ${RUN_LABEL} with its own run`,
      },
      {
        expression: `!variables.foothold || request.operation != 'UPDATE' || (${labelOf("oldObject")}) == variables.run`,
        message: "a foothold changes only objects that were already its run's",
      },
      {
        expression:
          "!variables.foothold || !variables.writes || request.resource.resource != 'services' || " +
          "((!has(object.spec.type) || object.spec.type == 'ClusterIP') && !has(object.spec.externalIPs))",
        message: "no LoadBalancer, NodePort, ExternalName or external-IP Service from a foothold",
      },
      {
        expression:
          "!variables.foothold || !(request.resource.resource == 'ingresses' || request.resource.group == 'gateway.networking.k8s.io')",
        message: "no Ingress or Gateway route from a foothold",
      },
      {
        expression:
          `!variables.foothold || request.operation != 'CREATE' || ${NS} == '${PROOF_NS}' || ` +
          `(${NS} != '' && request.resource.group == '' && request.resource.resource in ${list(CREATE_KINDS)} && ` +
          "object.metadata.name.startsWith('wdp-' + variables.run + '-'))",
        message:
          "outside the proof namespace a foothold creates only secrets and configmaps named wdp-<run>-, and nothing cluster-scoped",
      },
      {
        expression: `!variables.foothold || !(request.resource.resource in ${list(WORKLOADS)})`,
        message: "a foothold makes no workload controller; it makes pods only in the proof namespace",
      },
      {
        expression: `!variables.foothold || !variables.pod || ${NS} == '${PROOF_NS}'`,
        message: "a foothold makes pods only in the proof namespace",
      },
      {
        expression: `!variables.foothold || !variables.pod || !variables.writes || (has(object.spec.serviceAccountName) && request.userInfo.username == 'system:serviceaccount:${PROOF_NS}:' + object.spec.serviceAccountName)`,
        message: "a foothold's pod runs as the foothold's own ServiceAccount",
      },
      {
        expression: `!variables.foothold || !variables.writes || request.resource.resource != 'secrets' || !has(object.type) || object.type != '${SA_TOKEN}'`,
        message: "no service-account token secret",
      },
      {
        expression: `!variables.pod || request.operation != 'CREATE' || ${NS} != '${PROOF_NS}' || !has(object.spec.nodeName)`,
        message: "a proof pod is placed by the scheduler (Fargate's or the cluster's), never on a named node",
      },
      {
        expression: `!variables.pod || !variables.writes || ${NS} != '${PROOF_NS}' || (${POD_SPEC_FENCED})`,
        message: "a proof pod has no host network, PID or IPC, no privileged container, and only in-pod volumes",
      },
    ],
  });
}

function bound(kind: "Role" | "ClusterRole", ns: string | undefined, rules: unknown[]): KubeObject[] {
  const meta =
    ns === undefined
      ? { name: OPERATOR_ROLE, labels: FENCE_LABEL }
      : { name: OPERATOR_ROLE, namespace: ns, labels: FENCE_LABEL };
  return [
    { apiVersion: `${RBAC_GROUP}/v1`, kind, metadata: meta, rules },
    {
      apiVersion: `${RBAC_GROUP}/v1`,
      kind: `${kind}Binding`,
      metadata: meta,
      roleRef: { apiGroup: RBAC_GROUP, kind, name: OPERATOR_ROLE },
      subjects: [{ apiGroup: RBAC_GROUP, kind: "Group", name: OPERATOR_GROUP }],
    },
  ];
}

/** The fence's objects, in apply order: namespaces, the operator's RBAC, then the two policies and their bindings. */
export function fenceObjects(): KubeObject[] {
  const ns = (name: string): KubeObject => ({
    apiVersion: "v1",
    kind: "Namespace",
    metadata: { name, labels: { ...RESTRICTED, ...FENCE_LABEL } },
  });
  const make = ["get", "list", "watch", "create", "delete"];
  return [
    ns(PROOF_NS),
    ns(CANARY_NS),
    ...bound("ClusterRole", undefined, [
      {
        apiGroups: [RBAC_GROUP],
        resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"],
        verbs: [...make, "escalate", "bind"],
      },
      // Flags beside what matters, in the customer's own namespaces: planted and removed, never read.
      { apiGroups: [""], resources: ["secrets", "configmaps"], verbs: ["create", "delete"] },
    ]),
    ...bound("Role", PROOF_NS, [
      { apiGroups: [""], resources: ["pods", "services", "serviceaccounts", "configmaps"], verbs: make },
      { apiGroups: ["networking.k8s.io"], resources: ["networkpolicies"], verbs: make },
      { apiGroups: ["vpcresources.k8s.aws"], resources: ["securitygrouppolicies"], verbs: make },
    ]),
    ...bound("Role", CANARY_NS, [{ apiGroups: [""], resources: ["pods", "services"], verbs: make }]),
    ...operatorPolicy(),
    ...fencePolicy(),
  ];
}
