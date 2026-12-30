import { PUBLISHED_CERT } from "../../../fieldpolicy/__fixtures__/certificate.js";
import { FieldPolicy, Keyring } from "../../../fieldpolicy/index.js";
import { sha256Hex } from "../../../model/index.js";
import { assertReadablePath, buildQuery, type K8sGetOptions, type K8sResponse, type K8sTransport } from "../client.js";
import type { K8sScope } from "../types.js";

// An in-memory kube-apiserver for offline tests: collections keyed by list path, paginated with limit/continue
// exactly like the real one, plus /apis discovery and /metrics. Fault injection per path: 401/403/404/410,
// oversized pages. Nothing here is a real cluster, credential or organisation.

export const SCOPE: K8sScope = { account: "123456789012", region: "us-east-1", cluster: "reference-cluster" };
export const KEY = Buffer.alloc(32, 7);
// Warden's own image as an install runs it: through the account's ECR pull-through cache, pinned by digest.
export const WARDEN_IMAGE = `${SCOPE.account}.dkr.ecr.${SCOPE.region}.amazonaws.com/wardensec-cache/wardensec/wardensec@sha256:${"b".repeat(64)}`;
export const policy = (): FieldPolicy => new FieldPolicy({ keyring: new Keyring(KEY) });

// Synthetic, never live.
export const PLANTED = {
  AWS_ACCESS_KEY_ID: "AKIA" + "IOSFODNN7EXAMPLE",
  AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  DATABASE_URL: "postgres://app:s3cr3t@db.internal:5432/app",
};

export interface Fault {
  status?: 401 | 403 | 404 | 500;
  // Fail with 410 Gone on the second page (expired continue).
  expireContinue?: boolean;
}

export interface Call {
  path: string;
  query: Record<string, string>;
}

export class FakeTransport implements K8sTransport {
  // The kubelet mount, as a fake: unset by default, so a transport that says nothing suppresses nothing.
  clusterCa: string | undefined;
  readonly calls: Call[] = [];
  readonly collections = new Map<string, unknown[]>();
  readonly objects = new Map<string, unknown>();
  readonly faults = new Map<string, Fault>();
  discovery: unknown = { groups: [] };
  metrics = "";
  // Extra bytes reported per page (the fake serialises compactly; tests inflate it to hit byte budgets).
  padding = 0;

  set(path: string, items: unknown[]): this {
    this.collections.set(path, items);
    return this;
  }

  fault(path: string, f: Fault): this {
    this.faults.set(path, f);
    return this;
  }

  get(path: string, query: Readonly<Record<string, string>> = {}, opts: K8sGetOptions = {}): Promise<K8sResponse> {
    assertReadablePath(path);
    this.calls.push({ path, query: { ...query } });
    if (opts.signal?.aborted === true) {
      const e = new Error("aborted");
      e.name = "AbortError";
      return Promise.reject(e);
    }
    opts.onDispatch?.();
    const fault = this.faults.get(path);
    if (fault?.status !== undefined) return Promise.resolve(status(fault.status, "Forbidden"));
    if (path === "/apis") return Promise.resolve(json(200, this.discovery));
    if (path === "/metrics") return Promise.resolve(text(200, this.metrics));
    if (this.objects.has(path)) return Promise.resolve(json(200, this.objects.get(path)));
    const items = this.collections.get(path);
    if (items === undefined) return Promise.resolve(status(404, "NotFound"));
    const limit = Number(query.limit ?? "500");
    const start = query.continue === undefined ? 0 : Number(query.continue.replace("c", ""));
    if (fault?.expireContinue === true && start > 0) return Promise.resolve(status(410, "Expired"));
    const page = items.slice(start, start + limit);
    const next = start + limit < items.length ? `c${start + limit}` : undefined;
    const body: Record<string, unknown> = {
      kind: "List",
      apiVersion: "v1",
      metadata: { resourceVersion: "1" },
      items: page,
    };
    if (next !== undefined) (body.metadata as Record<string, unknown>).continue = next;
    const res = json(200, body);
    res.bytes += this.padding;
    return Promise.resolve(res);
  }

  pathsCalled(): string[] {
    return [...new Set(this.calls.map((c) => c.path))].sort();
  }

  queriesFor(path: string): string[] {
    return this.calls.filter((c) => c.path === path).map((c) => buildQuery(c.query));
  }
}

function json(status: number, body: unknown): K8sResponse {
  const raw = Buffer.from(JSON.stringify(body));
  return { status, bytes: raw.length, sha256: sha256Hex(raw), body };
}

function text(status: number, s: string): K8sResponse {
  const raw = Buffer.from(s);
  return { status, bytes: raw.length, sha256: sha256Hex(raw), body: undefined, text: s };
}

function status(code: number, reason: string): K8sResponse {
  return json(code, { kind: "Status", apiVersion: "v1", status: "Failure", reason, code });
}

export function meta(name: string, namespace?: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const m: Record<string, unknown> = {
    name,
    uid: `uid-${namespace ?? "cluster"}-${name}`,
    creationTimestamp: "2026-09-01T00:00:00Z",
    ...extra,
  };
  if (namespace !== undefined) m.namespace = namespace;
  return m;
}

// The pod whose env carries three planted secrets: an access key id, a secret key and a connection string.
export function plantedPod(): Record<string, unknown> {
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: meta("api-7d9f8b6c5-abcde", "payments", {
      labels: { app: "api", "pod-template-hash": "7d9f8b6c5" },
      ownerReferences: [{ kind: "ReplicaSet", name: "api-7d9f8b6c5", controller: true }],
    }),
    spec: {
      serviceAccountName: "api",
      containers: [
        {
          name: "api",
          image: "registry.example/api:1.2.3",
          env: [
            { name: "AWS_ACCESS_KEY_ID", value: PLANTED.AWS_ACCESS_KEY_ID },
            { name: "AWS_SECRET_ACCESS_KEY", value: PLANTED.AWS_SECRET_ACCESS_KEY },
            { name: "DATABASE_URL", value: PLANTED.DATABASE_URL },
            { name: "LOG_LEVEL", value: "info" },
            { name: "PORT", value: "8080" },
            { name: "API_TOKEN", valueFrom: { secretKeyRef: { name: "api-secrets", key: "token" } } },
            { name: "POD_IP", valueFrom: { fieldRef: { fieldPath: "status.podIP" } } },
          ],
          envFrom: [
            { secretRef: { name: "shared-secrets" } },
            { configMapRef: { name: "app-config", optional: true } },
          ],
          securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: ["ALL"] } },
        },
      ],
      volumes: [{ name: "creds", secret: { secretName: "api-secrets" } }],
    },
    status: {
      phase: "Running",
      containerStatuses: [{ name: "api", imageID: `registry.example/api@sha256:${"a".repeat(64)}` }],
    },
  };
}

export function systemPod(name: string): Record<string, unknown> {
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: meta(name, "kube-system", {
      ownerReferences: [{ kind: "DaemonSet", name: "aws-node", controller: true }],
    }),
    spec: {
      containers: [
        {
          name: "aws-node",
          image: "registry.example/amazon-k8s-cni:v1.19.0",
          env: [{ name: "ENABLE_POLICY", value: "true" }],
        },
      ],
    },
    status: { phase: "Running" },
  };
}

export function wardenPod(): Record<string, unknown> {
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: meta("wardensec-29281234-x1y2z", "wardensec", {
      ownerReferences: [{ kind: "Job", name: "wardensec-29281234", controller: true }],
    }),
    spec: {
      serviceAccountName: "wardensec",
      automountServiceAccountToken: false,
      containers: [
        {
          name: "container",
          image: WARDEN_IMAGE,
          args: ["--permission", "/app/dist/main.js"],
        },
      ],
    },
    status: {
      phase: "Succeeded",
      containerStatuses: [{ name: "container", imageID: WARDEN_IMAGE }],
    },
  };
}

export function node(name: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    apiVersion: "v1",
    kind: "Node",
    metadata: meta(name, undefined, {
      labels: { "eks.amazonaws.com/nodegroup": "general", ...(extra.labels as Record<string, string> | undefined) },
    }),
    spec: { providerID: `aws:///us-east-1a/i-0${name.replace(/\D/g, "").padEnd(16, "0").slice(0, 16)}`, taints: [] },
    status: {
      nodeInfo: {
        kubeletVersion: "v1.33.1-eks-abc",
        osImage: "Bottlerocket OS 1.40.0",
        containerRuntimeVersion: "containerd://1.7.25",
        operatingSystem: "linux",
        architecture: "arm64",
      },
      conditions: [{ type: "Ready", status: "True" }],
    },
  };
}

export function bindings(): { crbs: unknown[]; rbs: unknown[] } {
  const crbs = [
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRoleBinding",
      metadata: meta("wardensec-reader"),
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "wardensec-reader" },
      subjects: [{ kind: "ServiceAccount", name: "wardensec", namespace: "wardensec" }],
    },
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRoleBinding",
      metadata: meta("system:basic-user"),
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "system:basic-user" },
      subjects: [{ kind: "Group", name: "system:authenticated", apiGroup: "rbac.authorization.k8s.io" }],
    },
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRoleBinding",
      metadata: meta("cluster-admin"),
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "cluster-admin" },
      subjects: [{ kind: "Group", name: "system:masters", apiGroup: "rbac.authorization.k8s.io" }],
    },
    // The rogue shapes validation 2 refuses: every SA in the cluster, every SA in the wardensec namespace, everyone.
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRoleBinding",
      metadata: meta("all-sas-view"),
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "view" },
      subjects: [{ kind: "Group", name: "system:serviceaccounts", apiGroup: "rbac.authorization.k8s.io" }],
    },
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRoleBinding",
      metadata: meta("ns-sas-admin"),
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "cluster-admin" },
      subjects: [{ kind: "Group", name: "system:serviceaccounts:wardensec", apiGroup: "rbac.authorization.k8s.io" }],
    },
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRoleBinding",
      metadata: meta("everyone-edit"),
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "edit" },
      subjects: [{ kind: "Group", name: "system:authenticated", apiGroup: "rbac.authorization.k8s.io" }],
    },
  ];
  const rbs = [
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "RoleBinding",
      metadata: meta("payments-deployer", "payments"),
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "deployer" },
      subjects: [{ kind: "User", name: "gitops", apiGroup: "rbac.authorization.k8s.io" }],
    },
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "RoleBinding",
      metadata: meta("wardensec-local", "wardensec"),
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "wardensec-reader" },
      subjects: [{ kind: "ServiceAccount", name: "wardensec", namespace: "wardensec" }],
    },
  ];
  return { crbs, rbs };
}

export function roles(): { crs: unknown[]; rs: unknown[] } {
  const crs = [
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRole",
      metadata: meta("wardensec-reader"),
      rules: [
        {
          apiGroups: [""],
          resources: ["namespaces", "nodes", "pods", "serviceaccounts", "configmaps"],
          verbs: ["get", "list"],
        },
        { apiGroups: ["apps", "batch", "rbac.authorization.k8s.io"], resources: ["*"], verbs: ["get", "list"] },
        { nonResourceURLs: ["/metrics", "/apis", "/apis/*"], verbs: ["get"] },
      ],
    },
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRole",
      metadata: meta("cluster-admin"),
      rules: [{ apiGroups: ["*"], resources: ["*"], verbs: ["*"] }],
    },
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "ClusterRole",
      metadata: meta("secret-reader"),
      rules: [{ apiGroups: [""], resources: ["secrets"], verbs: ["get", "list"], resourceNames: ["db-creds"] }],
    },
  ];
  const rs = [
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "Role",
      metadata: meta("deployer", "payments"),
      rules: [{ apiGroups: ["apps"], resources: ["deployments"], verbs: ["get", "list", "update", "patch"] }],
    },
    {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "Role",
      metadata: meta("wardensec-reader", "wardensec"),
      rules: [{ apiGroups: [""], resources: ["pods/exec"], verbs: ["create"] }],
    },
  ];
  return { crs, rs };
}

export function configMaps(): unknown[] {
  return [
    {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: meta("app-config", "payments"),
      data: {
        LOG_LEVEL: "debug",
        "config.yaml": "listen: 8080\n",
        GOOGLE_KEY: "AIzaSyA1234567890abcdefghijklmnopqrstuv",
      },
    },
    {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: meta("kube-root-ca.crt", "payments"),
      // The cluster's own CA, which is what the kubelet mounted into the scanner pod: identical bytes, which
      // is the whole of the test the collector applies (referenceCluster sets `clusterCa` to match).
      data: { "ca.crt": PUBLISHED_CERT },
    },
    {
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: meta("aws-auth", "kube-system"),
      data: {
        mapRoles:
          "- rolearn: arn:aws:iam::123456789012:role/eks-node-role\n  username: system:node:{{EC2PrivateDNSName}}\n  groups: [system:bootstrappers, system:nodes]\n- rolearn: arn:aws:iam::123456789012:role/platform-admin\n  username: admin\n  groups: [system:masters]\n",
        mapUsers:
          "- userarn: arn:aws:iam::123456789012:user/breakglass\n  username: breakglass\n  groups: [system:masters]\n",
      },
    },
  ];
}

export function serviceAccounts(): unknown[] {
  return [
    {
      apiVersion: "v1",
      kind: "ServiceAccount",
      metadata: meta("wardensec", "wardensec"),
      automountServiceAccountToken: false,
    },
    {
      apiVersion: "v1",
      kind: "ServiceAccount",
      metadata: meta("default", "wardensec"),
      automountServiceAccountToken: false,
    },
    {
      apiVersion: "v1",
      kind: "ServiceAccount",
      metadata: meta("api", "payments", {
        annotations: { "eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/payments-api" },
      }),
      secrets: [{ name: "api-token-abcde" }],
    },
    { apiVersion: "v1", kind: "ServiceAccount", metadata: meta("default", "payments") },
  ];
}

export function vap(): unknown[] {
  return [
    {
      apiVersion: "admissionregistration.k8s.io/v1",
      kind: "ValidatingAdmissionPolicy",
      metadata: meta("wardensec-guard"),
      spec: {
        failurePolicy: "Fail",
        matchConstraints: {
          resourceRules: [
            {
              apiGroups: ["rbac.authorization.k8s.io"],
              apiVersions: ["v1"],
              operations: ["CREATE", "UPDATE", "DELETE"],
              resources: ["clusterrolebindings"],
            },
          ],
        },
        validations: [
          {
            expression: "variables.obj.kind == 'Pod' || !variables.isWarden",
            message: "managed only by configured admission managers",
          },
        ],
        variables: [{ name: "obj", expression: "request.operation == 'DELETE' ? oldObject : object" }],
      },
    },
  ];
}

export function vapBindings(): unknown[] {
  return [
    {
      apiVersion: "admissionregistration.k8s.io/v1",
      kind: "ValidatingAdmissionPolicyBinding",
      metadata: meta("wardensec-guard"),
      spec: { policyName: "wardensec-guard", validationActions: ["Deny", "Audit"] },
    },
  ];
}

export function networkPolicies(): unknown[] {
  return [
    {
      apiVersion: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      metadata: meta("wardensec-default-deny", "wardensec"),
      spec: { podSelector: {}, policyTypes: ["Ingress", "Egress"] },
    },
    {
      apiVersion: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      metadata: meta("wardensec-egress", "wardensec"),
      spec: {
        podSelector: { matchLabels: { app: "wardensec" } },
        policyTypes: ["Ingress", "Egress"],
        ingress: [],
        egress: [
          {
            to: [
              {
                namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": "kube-system" } },
                podSelector: { matchLabels: { "k8s-app": "kube-dns" } },
              },
            ],
            ports: [
              { protocol: "UDP", port: 53 },
              { protocol: "TCP", port: 53 },
            ],
          },
          { to: [{ ipBlock: { cidr: "169.254.170.23/32" } }], ports: [{ protocol: "TCP", port: 80 }] },
          {
            to: [{ ipBlock: { cidr: "10.0.0.10/32" } }, { ipBlock: { cidr: "10.0.0.0/24" } }],
            ports: [{ protocol: "TCP", port: 443 }, { port: "https" }],
          },
        ],
      },
    },
  ];
}

export function workloads(): { deployments: unknown[]; cronjobs: unknown[] } {
  return {
    deployments: [
      {
        apiVersion: "apps/v1",
        kind: "Deployment",
        metadata: meta("api", "payments", {
          annotations: {
            "kubectl.kubernetes.io/last-applied-configuration": `{"env":[{"name":"AWS_ACCESS_KEY_ID","value":"${PLANTED.AWS_ACCESS_KEY_ID}"}]}`,
          },
        }),
        spec: {
          replicas: 3,
          template: {
            spec: {
              serviceAccountName: "api",
              containers: [
                {
                  name: "api",
                  image: "registry.example/api:1.2.3",
                  env: [{ name: "AWS_ACCESS_KEY_ID", value: PLANTED.AWS_ACCESS_KEY_ID }],
                },
              ],
            },
          },
        },
        status: { observedGeneration: 4, readyReplicas: 3 },
      },
    ],
    cronjobs: [
      {
        apiVersion: "batch/v1",
        kind: "CronJob",
        metadata: meta("wardensec", "wardensec"),
        spec: {
          // A tick, as the rendered template carries: the pod decides whether a run is due (src/run/gate.ts).
          schedule: "*/5 * * * *",
          concurrencyPolicy: "Forbid",
          jobTemplate: {
            spec: {
              backoffLimit: 0,
              template: {
                spec: {
                  serviceAccountName: "wardensec",
                  // As the chart renders it (charts/wardensec/templates/cronjobs.yaml): placed on the dedicated group.
                  nodeSelector: { "node-group": "wardensec" },
                  containers: [{ name: "container", image: WARDEN_IMAGE }],
                },
              },
            },
          },
        },
      },
    ],
  };
}

export const METRICS_TEXT = `# HELP serviceaccount_legacy_tokens_total Cumulative legacy tokens used
# TYPE serviceaccount_legacy_tokens_total counter
serviceaccount_legacy_tokens_total 7
serviceaccount_stale_tokens_total 2
serviceaccount_valid_tokens_total{foo="bar"} 1500
apiserver_request_total{code="200"} 9
`;

export const DISCOVERY = {
  kind: "APIGroupList",
  groups: [
    { name: "apps", versions: [{ version: "v1" }], preferredVersion: { version: "v1" } },
    { name: "rbac.authorization.k8s.io", versions: [{ version: "v1" }], preferredVersion: { version: "v1" } },
    {
      name: "external-secrets.io",
      versions: [{ version: "v1" }, { version: "v1beta1" }],
      preferredVersion: { version: "v1" },
    },
    { name: "cert-manager.io", versions: [{ version: "v1" }], preferredVersion: { version: "v1" } },
    { name: "karpenter.sh", versions: [{ version: "v1" }], preferredVersion: { version: "v1" } },
    { name: "authentication.k8s.io", versions: [{ version: "v1" }], preferredVersion: { version: "v1" } },
  ],
};

export function externalSecrets(): unknown[] {
  return [
    {
      apiVersion: "external-secrets.io/v1",
      kind: "ExternalSecret",
      metadata: meta("wardensec-secrets", "wardensec"),
      spec: {
        refreshInterval: "1h",
        secretStoreRef: { name: "wardensec", kind: "SecretStore" },
        target: { name: "wardensec-secrets" },
        data: [
          { secretKey: "external_id", remoteRef: { key: "wardensec/wardensec/scanner", property: "external_id" } },
        ],
      },
      status: { conditions: [{ type: "Ready", status: "True", reason: "SecretSynced" }] },
    },
    {
      apiVersion: "external-secrets.io/v1",
      kind: "ExternalSecret",
      metadata: meta("grab-all", "payments"),
      spec: {
        secretStoreRef: { name: "shared", kind: "ClusterSecretStore" },
        dataFrom: [{ find: { name: { regexp: ".*" } } }],
      },
      status: { conditions: [{ type: "Ready", status: "False", reason: "SecretSyncedError" }] },
    },
  ];
}

// A complete small cluster: wardensec's own objects present and well-formed, one workload with planted secrets,
// one rogue binding set, one bad ExternalSecret.
export function referenceCluster(): FakeTransport {
  const t = new FakeTransport();
  // What a real pod has: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt, the same bytes every namespace's
  // kube-root-ca.crt carries.
  t.clusterCa = PUBLISHED_CERT;
  const b = bindings();
  const r = roles();
  const w = workloads();
  t.discovery = DISCOVERY;
  t.metrics = METRICS_TEXT;
  t.set("/api/v1/namespaces", [
    { apiVersion: "v1", kind: "Namespace", metadata: meta("kube-system"), status: { phase: "Active" } },
    {
      apiVersion: "v1",
      kind: "Namespace",
      metadata: meta("payments", undefined, { labels: { "pod-security.kubernetes.io/enforce": "baseline" } }),
      status: { phase: "Active" },
    },
    {
      apiVersion: "v1",
      kind: "Namespace",
      metadata: meta("wardensec", undefined, {
        labels: {
          "pod-security.kubernetes.io/enforce": "restricted",
          "pod-security.kubernetes.io/enforce-version": "v1.33",
        },
      }),
      status: { phase: "Active" },
    },
  ]);
  t.set("/api/v1/nodes", [node("ip-10-0-1-11"), node("ip-10-0-2-22", { labels: { "node-group": "wardensec" } })]);
  t.set("/api/v1/pods", [
    plantedPod(),
    {
      ...plantedPod(),
      metadata: meta("api-7d9f8b6c5-fghij", "payments", {
        labels: { app: "api", "pod-template-hash": "7d9f8b6c5" },
        ownerReferences: [{ kind: "ReplicaSet", name: "api-7d9f8b6c5", controller: true }],
      }),
    },
    systemPod("aws-node-1"),
    systemPod("aws-node-2"),
    wardenPod(),
  ]);
  t.set("/api/v1/serviceaccounts", serviceAccounts());
  t.set("/api/v1/configmaps", configMaps());
  t.set("/api/v1/services", [
    {
      apiVersion: "v1",
      kind: "Service",
      metadata: meta("api", "payments", {
        annotations: { "service.beta.kubernetes.io/aws-load-balancer-scheme": "internet-facing" },
      }),
      spec: {
        type: "LoadBalancer",
        selector: { app: "api" },
        ports: [{ port: 443, targetPort: 8080 }],
        loadBalancerSourceRanges: ["0.0.0.0/0"],
      },
      status: { loadBalancer: { ingress: [{ hostname: "lb.example" }] } },
    },
    {
      apiVersion: "v1",
      kind: "Service",
      metadata: meta("wardensec-sink", "wardensec-sink"),
      spec: { type: "ClusterIP", selector: { app: "wardensec-sink" }, ports: [{ port: 8080 }] },
    },
  ]);
  t.set("/api/v1/endpoints", [
    {
      apiVersion: "v1",
      kind: "Endpoints",
      metadata: meta("api", "payments"),
      subsets: [{ addresses: [{ ip: "10.0.0.1" }, { ip: "10.0.0.2" }] }],
    },
  ]);
  t.set("/apis/apps/v1/deployments", w.deployments);
  t.set("/apis/apps/v1/statefulsets", []);
  t.set("/apis/apps/v1/daemonsets", []);
  t.set("/apis/batch/v1/cronjobs", w.cronjobs);
  t.set("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", b.crbs);
  t.set("/apis/rbac.authorization.k8s.io/v1/rolebindings", b.rbs);
  t.set("/apis/rbac.authorization.k8s.io/v1/clusterroles", r.crs);
  t.set("/apis/rbac.authorization.k8s.io/v1/roles", r.rs);
  t.set("/apis/networking.k8s.io/v1/networkpolicies", networkPolicies());
  t.set("/apis/networking.k8s.io/v1/ingresses", [
    {
      apiVersion: "networking.k8s.io/v1",
      kind: "Ingress",
      metadata: meta("api", "payments"),
      spec: {
        ingressClassName: "alb",
        tls: [{ hosts: ["api.example"] }],
        rules: [
          {
            host: "api.example",
            http: {
              paths: [{ path: "/", pathType: "Prefix", backend: { service: { name: "api", port: { number: 443 } } } }],
            },
          },
        ],
      },
    },
  ]);
  t.set("/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies", vap());
  t.set("/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings", vapBindings());
  t.set("/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations", [
    {
      apiVersion: "admissionregistration.k8s.io/v1",
      kind: "ValidatingWebhookConfiguration",
      metadata: meta("kyverno"),
      webhooks: [
        {
          name: "verify.kyverno.svc",
          clientConfig: {
            service: { namespace: "kyverno", name: "kyverno-svc", path: "/verify" },
            caBundle: Buffer.from("ca").toString("base64"),
          },
          rules: [{ apiGroups: [""], apiVersions: ["v1"], operations: ["CREATE"], resources: ["pods"] }],
          failurePolicy: "Fail",
          sideEffects: "None",
          timeoutSeconds: 10,
        },
      ],
    },
  ]);
  t.set("/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations", []);
  t.set("/apis/external-secrets.io/v1/externalsecrets", externalSecrets());
  return t;
}
