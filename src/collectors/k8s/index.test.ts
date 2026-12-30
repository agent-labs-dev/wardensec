import { describe, expect, it } from "vitest";
import { configSha16 } from "../../chart/render-lite.js";
import { type Detector, FieldPolicy, FieldPolicyError, Keyring, keyedHash } from "../../fieldpolicy/index.js";
import { CollectorReceipt, Token } from "../../model/index.js";
import {
  configMaps,
  KEY,
  meta,
  node,
  PLANTED,
  policy,
  referenceCluster,
  SCOPE,
  systemPod,
} from "./__fixtures__/cluster.js";
import { K8sByteBudgetError, type K8sResponse, MAX_RESPONSE_BYTES } from "./client.js";
import { collectK8s, isContentBearingPath, type K8sCollectorOptions, K8sItem } from "./index.js";

async function run(overrides: Partial<K8sCollectorOptions> = {}, transport = referenceCluster()) {
  const items: K8sItem[] = [];
  const result = await collectK8s({
    transport,
    policy: policy(),
    scope: SCOPE,
    security_relevant_crd_groups: ["cert-manager.io"],
    now: () => new Date("2026-09-08T06:00:00Z"),
    clock: { sleep: () => Promise.resolve() },
    emit: (i) => items.push(i),
    ...overrides,
  });
  return { items, result, transport };
}

function walkStrings(v: unknown, out: string[]): void {
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) for (const x of v) walkStrings(x, out);
  else if (v !== null && typeof v === "object") for (const x of Object.values(v)) walkStrings(x, out);
}

describe("collectK8s on the fixture cluster", () => {
  it("drains every list, emits validated items and an OK receipt with C5 PASS", async () => {
    const { items, result, transport } = await run();
    expect(CollectorReceipt.safeParse(result.receipt).success).toBe(true);
    expect(result.receipt).toMatchObject({
      collector: "k8s",
      account: SCOPE.account,
      cluster: SCOPE.cluster,
      status: "OK",
      next_token_exhausted: true,
      errors: [],
      expected_actions_denied: [],
    });
    expect(result.receipt.reason).toBeUndefined();
    expect(result.receipt.controls).toEqual([
      {
        control_id: "C5",
        scope: { account: SCOPE.account, cluster: SCOPE.cluster },
        status: "PASS",
        observed: { kube_system_pods: 2, nodes: 2 },
        expected: { kube_system_pods: ">=1", nodes: ">=1" },
      },
    ]);
    expect(result.receipt.pages).toBeGreaterThanOrEqual(20);
    expect(result.receipt.api_calls).toBe(result.receipt.pages);
    expect(result.receipt.bytes).toBeGreaterThan(0);
    expect(result.items).toBe(items.length);
    for (const i of items) expect(K8sItem.safeParse(i).success, i.stable_id).toBe(true);
    const kinds = new Set(items.map((i) => i.kind));
    for (const k of [
      "k8s.namespace",
      "k8s.node",
      "k8s.pod",
      "k8s.serviceaccount",
      "k8s.configmap",
      "k8s.service",
      "k8s.workload",
      "k8s.rbac_binding",
      "k8s.rbac_role",
      "k8s.webhook",
      "k8s.vap",
      "k8s.networkpolicy",
      "k8s.ingress",
      "k8s.aws_auth",
      "k8s.externalsecret",
      "k8s.metrics",
    ]) {
      expect(kinds.has(k as K8sItem["kind"]), k).toBe(true);
    }
    // Never a secrets, exec, log or watch request; every request is a GET on the read set with limit=500.
    for (const p of transport.pathsCalled()) {
      expect(
        p.split("/").some((seg) => ["secrets", "exec", "log", "attach", "portforward"].includes(seg)),
        p,
      ).toBe(false);
    }
    expect(transport.calls.some((c) => "watch" in c.query)).toBe(false);
    for (const c of transport.calls.filter((c) => c.path.startsWith("/api"))) {
      if (c.path !== "/apis") expect(c.query.limit).toBe("500");
    }
  });

  it("names failing DaemonSets only on Warden’s node group", async () => {
    const transport = referenceCluster();
    transport.set("/api/v1/nodes", [
      node("warden-node", { labels: { "eks.amazonaws.com/nodegroup": "wardensec", "node-group": "wardensec" } }),
      node("other-node"),
    ]);
    transport.set(
      "/api/v1/pods",
      ["warden-node", "other-node"].map((name) => ({
        ...systemPod(name),
        metadata: meta(name, "kube-system", {
          ownerReferences: [{ kind: "DaemonSet", name: `agent-${name}`, controller: true }],
        }),
        spec: { nodeName: name, containers: [] },
        status: {
          conditions: [{ type: "Ready", status: "False" }],
          initContainerStatuses: [{ state: { waiting: { reason: "CrashLoopBackOff" } } }],
        },
      })),
    );
    const { result } = await run({}, transport);
    expect(result.self.daemonSets).toEqual({
      at: "2026-09-08T06:00:00.000Z",
      complete: true,
      faults: [{ namespace: "kube-system", name: "agent-warden-node", reason: "CrashLoopBackOff" }],
    });
  });

  it("collapses the two api replicas onto one pod record carrying exactly three fingerprints and no raw secret", async () => {
    const { items } = await run();
    const pods = items.filter((i) => i.kind === "k8s.pod");
    expect(pods.map((p) => p.stable_id).sort()).toEqual([
      "reference-cluster/Pod:CronJob/wardensec/wardensec",
      "reference-cluster/Pod:DaemonSet/kube-system/aws-node",
      "reference-cluster/Pod:Deployment/payments/api",
    ]);
    const api = pods.find((p) => p.stable_id.endsWith("payments/api"));
    expect(api?.volatile.pod_count).toBe(2);
    // The namespace join key V-031 matches a pod to its workload by: keyed, never the name; reserved names literal.
    const apiNs = (api?.volatile.join as { ns?: string } | undefined)?.ns;
    expect(apiNs).toMatch(/^[0-9a-f]{32}$/);
    const node = pods.find((p) => p.stable_id.includes("kube-system/aws-node"));
    expect(node?.volatile.join).toEqual({ ns: "kube-system" });
    const deploy = items.find((i) => i.kind === "k8s.workload" && i.stable_id.includes("/payments/"));
    expect((deploy?.volatile.join as { ns?: string } | undefined)?.ns).toBe(apiNs);
    expect(Object.entries(api?.fingerprints ?? {})).toEqual([
      [
        "material.spec.containers[0].env[0].value",
        { detector: "aws_access_key_id", hmac: keyedHash(KEY, PLANTED.AWS_ACCESS_KEY_ID) },
      ],
      [
        "material.spec.containers[0].env[1].value",
        { detector: "aws_secret_key", hmac: keyedHash(KEY, PLANTED.AWS_SECRET_ACCESS_KEY) },
      ],
      [
        "material.spec.containers[0].env[2].value",
        { detector: "url_userinfo", hmac: keyedHash(KEY, PLANTED.DATABASE_URL) },
      ],
    ]);
    expect(api?.material).toMatchObject({
      controller_kind: "Deployment",
      system_namespace: false,
      running_digest_ids: [`sha256:${"a".repeat(64)}`],
    });
    expect(api?.untrusted["material.controller_name"]).toBe("api");
    expect(api?.untrusted["material.spec.containers[0].image"]).toBe("registry.example/api:1.2.3");
    const serialised = JSON.stringify(items);
    for (const raw of Object.values(PLANTED)) expect(serialised).not.toContain(raw);
    expect(serialised).not.toContain("s3cr3t");
    expect(serialised).not.toContain("AIzaSyA");
  });

  it("joins the workload template and the last-applied annotation to the same fingerprint as the live pod", async () => {
    const { items } = await run();
    const dep = items.find((i) => i.stable_id === "reference-cluster/Deployment/payments/api");
    const pod = items.find((i) => i.stable_id === "reference-cluster/Pod:Deployment/payments/api");
    const h = pod?.fingerprints["material.spec.containers[0].env[0].value"]?.hmac;
    expect(dep?.fingerprints["material.template.containers[0].env[0].value"]).toEqual({
      detector: "aws_access_key_id",
      hmac: h,
    });
    expect(dep?.fingerprints["material.annotations[0].value"]).toEqual({ detector: "aws_access_key_id", hmac: h });
    expect(dep?.material).toMatchObject({ workload_kind: "Deployment", replicas: 3 });
    const cron = items.find((i) => i.stable_id === "reference-cluster/CronJob/wardensec/wardensec");
    expect(cron?.material).toMatchObject({ workload_kind: "CronJob", concurrency_policy: "Forbid", backoff_limit: 0 });
    expect(cron?.untrusted["material.schedule"]).toBe("*/5 * * * *");
  });

  it("keeps material and volatile to enum-like tokens and untrusted paths off content-bearing fields", async () => {
    const { items } = await run();
    for (const i of items) {
      const strings: string[] = [];
      walkStrings(i.material, strings);
      walkStrings(i.volatile, strings);
      for (const s of strings) expect(Token.safeParse(s).success, `${i.stable_id}: ${s}`).toBe(true);
      for (const p of Object.keys(i.untrusted)) expect(isContentBearingPath(p), p).toBe(false);
    }
  });

  it("builds the self-check view: own SA, ClusterRole facts, CRB, VAP, NetworkPolicies and the rogue bindings", async () => {
    const { result } = await run();
    const s = result.self;
    expect(s.service_account?.material).toMatchObject({ is_self: true, automount: false });
    expect(s.service_account?.material.uid).toBe("uid-wardensec-wardensec");
    expect(s.cluster_role?.material.is_self_reader).toBe(true);
    expect(s.cluster_role_facts).toEqual({
      get_list_only: true,
      no_secrets: true,
      // The fixture grants all resources in apps, batch and RBAC, including subresources.
      no_subresources: false,
      no_core_wildcard: true,
      no_aggregation: true,
    });
    expect(s.cluster_role_binding?.material).toMatchObject({ is_self_binding: true, binds_self_sa: true });
    expect(s.vap?.material).toMatchObject({ is_self: true, failure_policy: "Fail", validations_count: 1 });
    expect(s.vap?.material.spec_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(s.vap_binding?.material).toMatchObject({ policy_is_self: true, denies: true });
    expect(s.network_policies.map((n) => n.untrusted["material.name"])).toEqual([
      "wardensec-default-deny",
      "wardensec-egress",
    ]);
    expect(s.self_named_roles.map((r) => r.stable_id)).toEqual(["reference-cluster/Role/wardensec/wardensec-reader"]);
    expect(s.bindings_naming_self.map((b) => b.name).sort()).toEqual([
      "all-sas-view",
      "everyone-edit",
      "ns-sas-admin",
      "system:basic-user",
      "wardensec-local",
      "wardensec-reader",
    ]);
    expect(s.unexpected_bindings.map((b) => b.name).sort()).toEqual([
      "all-sas-view",
      "everyone-edit",
      "ns-sas-admin",
      "wardensec-local",
    ]);
    expect(s.bindings_naming_self.find((b) => b.name === "wardensec-reader")?.expected).toBe(true);
  });

  it("reduces ConfigMaps per policy, fingerprints the aws-auth ARN set, and reads discovery", async () => {
    const { items, result } = await run();
    const cm = items.find((i) => i.stable_id === "reference-cluster/ConfigMap/payments/app-config");
    expect(cm?.material).toMatchObject({
      key_count: 3,
      scan_mode: "scan-values",
      fingerprint_count: 1,
      cluster_ca_data: [],
    });
    expect(cm?.untrusted["material.keys[0]"]).toBe("GOOGLE_KEY");
    expect(cm?.fingerprints["material.data[0]"]?.detector).toBe("google_api_key");
    const ca = items.find((i) => i.stable_id === "reference-cluster/ConfigMap/payments/kube-root-ca.crt");
    // The entry holds the same bytes the transport says the kubelet mounted, so V-001 declines it. The value is
    // still fingerprinted like any other — the suppression is the collector's, decided by identity, and it
    // disappears entirely if the transport has no mounted CA.
    expect(ca?.material.cluster_ca_data).toEqual([0]);
    expect(ca?.fingerprints["material.data[0]"]?.detector).toBe("high_entropy");
    const auth = items.find((i) => i.kind === "k8s.aws_auth");
    expect(auth?.material.parse_ok).toBe(true);
    expect(auth?.material.masters_count).toBe(2);
    expect(auth).toBeDefined();
    expect((auth?.material.map_roles as { arn_h: string }[] | undefined)?.map((r) => r.arn_h)).toEqual(
      [
        keyedHash(KEY, "arn:aws:iam::123456789012:role/eks-node-role"),
        keyedHash(KEY, "arn:aws:iam::123456789012:role/platform-admin"),
      ].sort(),
    );
    expect(JSON.stringify(auth)).not.toContain("arn:aws");
    expect(result.discovery?.unreadable).toEqual([
      { group: "cert-manager.io", security_relevant: true },
      { group: "karpenter.sh", security_relevant: false },
    ]);
    const es = items.filter((i) => i.kind === "k8s.externalsecret");
    expect(es.find((e) => e.stable_id.endsWith("payments/grab-all"))?.material).toMatchObject({
      find_count: 1,
      refs_wardensec_prefix: true,
      in_wardensec_namespace: false,
    });
    expect(es.find((e) => e.stable_id.endsWith("wardensec/wardensec-secrets"))?.material).toMatchObject({
      refs_wardensec_prefix: true,
      in_wardensec_namespace: true,
    });
    const sa = items.find((i) => i.stable_id === "reference-cluster/ServiceAccount/payments/api");
    expect(sa?.material.irsa_role_arn_h).toBe(keyedHash(KEY, "arn:aws:iam::123456789012:role/payments-api"));
    const svc = items.find((i) => i.stable_id === "reference-cluster/Service/payments/api");
    expect(svc?.material).toMatchObject({
      type: "LoadBalancer",
      lb_scheme: "internet-facing",
      lb_source_ranges: ["0.0.0.0/0"],
    });
    expect(svc?.volatile.endpoint_addresses).toBe(2);
    const np = items.find((i) => i.stable_id === "reference-cluster/NetworkPolicy/wardensec/wardensec-egress");
    expect(np?.material).toMatchObject({
      cidrs: ["10.0.0.0/24", "10.0.0.10/32", "169.254.170.23/32"],
      non_host_cidrs: 1,
      default_deny_egress: false,
    });
    const dd = items.find((i) => i.stable_id === "reference-cluster/NetworkPolicy/wardensec/wardensec-default-deny");
    expect(dd?.material).toMatchObject({
      default_deny_ingress: true,
      default_deny_egress: true,
      selects_all_pods: true,
    });
  });

  it.each([
    [["*"], ["*"], false, false, false],
    [[""], ["*"], false, false, false],
    [["apps"], ["*"], true, false, true],
    [["*"], ["pods"], true, true, false],
    [[""], ["secrets"], false, true, true],
    [[""], ["pods/log"], true, false, true],
    [[""], ["pods"], true, true, true],
  ] as const)(
    "checks the reader's groups %j and resources %j",
    async (apiGroups, resources, no_secrets, no_subresources, no_core_wildcard) => {
      const t = referenceCluster().set("/apis/rbac.authorization.k8s.io/v1/clusterroles", [
        {
          metadata: meta("wardensec-reader"),
          rules: [{ apiGroups, resources, verbs: ["get", "list"] }],
        },
      ]);
      const { result } = await run({}, t);
      expect(result.self.cluster_role_facts).toEqual({
        get_list_only: true,
        no_secrets,
        no_subresources,
        no_core_wildcard,
        no_aggregation: true,
      });
    },
  );

  it("defaults only namespaced bindings to their own service account namespace", async () => {
    const binding = (name: string, namespace: string, subjectNamespace?: string) => ({
      metadata: meta(name, namespace),
      roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "view" },
      subjects: [{ kind: "ServiceAccount", name: "wardensec", namespace: subjectNamespace }],
    });
    const t = referenceCluster()
      .set("/apis/rbac.authorization.k8s.io/v1/rolebindings", [
        binding("local", "wardensec"),
        binding("foreign", "other"),
        binding("override", "wardensec", "other"),
        binding("explicit", "other", "wardensec"),
      ])
      .set("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", [binding("cluster", "wardensec")]);
    const { result } = await run({}, t);
    expect(result.self.unexpected_bindings.map((b) => b.name).sort()).toEqual(["explicit", "local"]);
    expect(result.self.unexpected_bindings.every((b) => b.binds_self_sa)).toBe(true);
  });

  it("honors names-only and off ConfigMap modes", async () => {
    const namesOnly = await run({
      policy: new FieldPolicy({ keyring: new Keyring(KEY), configmapValues: "names-only" }),
    });
    const cm = namesOnly.items.find((i) => i.stable_id === "reference-cluster/ConfigMap/payments/app-config");
    expect(cm?.fingerprints).toEqual({});
    expect(cm?.untrusted["material.keys[0]"]).toBe("GOOGLE_KEY");
    const off = await run({ policy: new FieldPolicy({ keyring: new Keyring(KEY), configmapValues: "off" }) });
    const cmOff = off.items.find((i) => i.stable_id === "reference-cluster/ConfigMap/payments/app-config");
    expect(cmOff?.material).toMatchObject({ key_count: 3, scan_mode: "off" });
    expect(Object.keys(cmOff?.untrusted ?? {}).some((k) => k.startsWith("material.keys"))).toBe(false);
  });

  it("paginates with continue tokens when a list exceeds the page limit", async () => {
    const { result, transport, items } = await run({ budget: { page_limit: 2 } });
    expect(transport.queriesFor("/api/v1/pods")).toEqual(["?limit=2", "?continue=c2&limit=2", "?continue=c4&limit=2"]);
    expect(result.receipt.status).toBe("OK");
    expect(items.filter((i) => i.kind === "k8s.pod")).toHaveLength(3);
  });
});

describe("collectK8s degraded paths", () => {
  it("fails the receipt on a 403 (AccessDenied) and counts the error", async () => {
    const t = referenceCluster().fault("/api/v1/pods", { status: 403 });
    const { result, items } = await run({}, t);
    expect(result.receipt).toMatchObject({ status: "FAILED", reason: "AccessDenied", next_token_exhausted: false });
    expect(result.receipt.errors).toEqual([{ api: "k8s:core/v1/pods", code: "Forbidden", count: 1 }]);
    expect(result.receipt.controls[0]?.status).toBe("NA");
    expect(items.some((i) => i.kind === "k8s.pod")).toBe(false);
  });

  it("is SUSPECT_ZERO when kube-system has no pods (C5)", async () => {
    const t = referenceCluster();
    t.set(
      "/api/v1/pods",
      (t.collections.get("/api/v1/pods") ?? []).filter(
        (p) => (p as { metadata: { namespace?: string } }).metadata.namespace !== "kube-system",
      ),
    );
    const { result } = await run({}, t);
    expect(result.receipt).toMatchObject({ status: "SUSPECT_ZERO", reason: "ControlFailed" });
    expect(result.receipt.controls[0]).toMatchObject({ status: "FAIL", observed: { kube_system_pods: 0, nodes: 2 } });
  });

  it.each([404, 500] as const)("reports a failed list (%i) as a read failure even when undrained", async (status) => {
    const { result } = await run({}, referenceCluster().fault("/api/v1/pods", { status }));
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "ReadFailed", next_token_exhausted: false });
    expect(result.stats.find((s) => s.api === "k8s:core/v1/pods")?.capped).toBe(
      status === 404 ? "NotFound" : "ApiError",
    );
  });

  it("is PARTIAL(PaginationIncomplete) when a continue token expires", async () => {
    const t = referenceCluster().fault("/api/v1/pods", { expireContinue: true });
    const { result } = await run({ budget: { page_limit: 2 } }, t);
    expect(result.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "PaginationIncomplete",
      next_token_exhausted: false,
    });
  });

  it("counts the requests of a list, of discovery and of metrics that ended without an answer", async () => {
    for (const path of ["/api/v1/pods", "/apis", "/metrics"]) {
      const t = referenceCluster();
      const real = t.get.bind(t);
      let asked = 0;
      let all = 0;
      t.get = (p, query, opts) => {
        all += 1;
        if (p !== path) return real(p, query, opts);
        asked += 1;
        opts?.onDispatch?.();
        if (asked === 1) return Promise.resolve({ status: 429, bytes: 0, sha256: "0".repeat(64), body: undefined });
        return Promise.reject(new Error("socket hang up"));
      };
      const { receipt } = (await run({}, t)).result;
      expect(asked, path).toBe(2);
      expect(receipt.api_calls, path).toBe(all);
    }
  });

  it("is PARTIAL(ByteBudget) when responses exceed bytes_per_collector", async () => {
    const t = referenceCluster();
    t.padding = 1 << 20;
    const { result } = await run({ budget: { bytes: 1 << 21 } }, t);
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "ByteBudget" });
  });

  it("large ConfigMaps never cost the run its RBAC, network policy or admission reads", async () => {
    const big = Array.from({ length: 12 }, (_, i) => ({
      apiVersion: "v1",
      kind: "ConfigMap",
      metadata: meta(`dashboards-${i}`, "payments"),
      data: { "board.json": "x ".repeat(128 * 1024) },
    }));
    const small = await run();
    const t = referenceCluster().set("/api/v1/configmaps", big);
    const { result, items } = await run({ budget: { bytes: 1 << 20, page_limit: 2 } }, t);
    // Only the ConfigMap list stops at the budget, and the receipt says so.
    expect(result.stats.filter((s) => s.capped !== undefined).map((s) => [s.api, s.capped])).toEqual([
      ["k8s:core/v1/configmaps", "ByteBudget"],
    ]);
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "ByteBudget" });
    const others = (all: K8sItem[]) =>
      all
        .filter((i) => i.api !== "k8s:core/v1/configmaps")
        .map((i) => i.stable_id)
        .sort();
    expect(others(items)).toEqual(others(small.items));
  });

  it("counts the bytes of a page dropped for its size against the budget and on the receipt", async () => {
    const t = referenceCluster();
    const real = t.get.bind(t);
    const path = "/api/v1/configmaps";
    let refused = 0;
    t.get = (at, query, opts) => {
      if (at !== path || refused > 0) return real(at, query, opts);
      refused = opts?.maxBytes ?? 0;
      return Promise.reject(new K8sByteBudgetError(at));
    };
    const budget = { bytes: 1 << 30 };
    const listed = async (from: typeof t) =>
      (await run({ budget }, from)).result.stats.find((s) => s.api === "k8s:core/v1/configmaps");
    const whole = await listed(referenceCluster());
    const retried = await listed(t);
    expect(refused).toBe(MAX_RESPONSE_BYTES);
    expect(retried).toMatchObject({ exhausted: true, bytes: (whole?.bytes ?? 0) + refused });
  });

  const CONFIG_MAPS = "k8s:core/v1/configmaps";
  /** The ConfigMap list alone on 50,000 bytes and pages of two, its nth request answered by `answer` when it does. */
  async function configMapsOn(answer: (nth: number, cap: number) => K8sResponse | undefined) {
    const t = referenceCluster();
    const real = t.get.bind(t);
    const caps: number[] = [];
    let consumed = 0;
    t.get = async (at, query, opts) => {
      if (at !== "/api/v1/configmaps") return await real(at, query, opts);
      const cap = opts?.maxBytes ?? Number.POSITIVE_INFINITY;
      caps.push(cap);
      const res = answer(caps.length, cap) ?? (await real(at, query, opts));
      consumed += Math.min(res.bytes, cap);
      if (res.bytes > cap) throw new K8sByteBudgetError(at);
      return res;
    };
    const { result, items } = await run({ budget: { bytes: 50_000, page_limit: 2 } }, t);
    const stats = result.stats.find((s) => s.api === CONFIG_MAPS);
    return { result, stats, caps, consumed, emitted: items.filter((i) => i.api === CONFIG_MAPS).length };
  }
  const answered = (status: number, bytes: number, body: unknown = undefined): K8sResponse => ({
    status,
    bytes,
    sha256: "0".repeat(64),
    body,
  });

  it("charges a refused answer it asks for again, so the list ends at its budget and the receipt says so", async () => {
    const { result, stats, caps, consumed } = await configMapsOn((n) => (n === 1 ? answered(503, 49_998) : undefined));
    expect(caps).toEqual([50_000, 2]);
    expect(consumed).toBe(50_000);
    expect(stats).toMatchObject({ bytes: 50_000, api_calls: 2, exhausted: false, capped: "ByteBudget" });
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "ByteBudget", next_token_exhausted: false });
  });

  it("keeps the pages and items already read when a later page is refused for its size", async () => {
    const { result, stats, caps, emitted } = await configMapsOn((n, cap) =>
      n === 2 ? answered(200, cap + 1) : undefined,
    );
    expect(emitted).toBe(2);
    expect(stats).toMatchObject({ pages: 1, items: 2, bytes: 50_000, capped: "ByteBudget" });
    expect(caps).toHaveLength(2);
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "ByteBudget" });
  });

  it.each([
    ["/api/v1/configmaps", CONFIG_MAPS],
    ["/apis", "k8s:apis"],
  ])("is PARTIAL(ReadFailed) when %s answers 200 without its list", async (path, api) => {
    const t = referenceCluster();
    const real = t.get.bind(t);
    t.get = (at, query, opts) => (at === path ? Promise.resolve(answered(200, 2, {})) : real(at, query, opts));
    const { result } = await run({}, t);
    expect(result.stats.find((s) => s.api === api)).toMatchObject({ items: 0, exhausted: false, capped: "ApiError" });
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "ReadFailed", next_token_exhausted: false });
    expect(result.receipt.errors).toContainEqual({ api, code: "MalformedList", count: 1 });
  });

  it("counts the bytes of a refused discovery or metrics answer asked for again", async () => {
    const whole = (await run()).result;
    for (const [path, api] of [
      ["/apis", "k8s:apis"],
      ["/metrics", "k8s:metrics"],
    ] as const) {
      const t = referenceCluster();
      const real = t.get.bind(t);
      let asked = 0;
      t.get = (at, query, opts) => {
        if (at === path) asked += 1;
        return at === path && asked === 1 ? Promise.resolve(answered(503, 1_000)) : real(at, query, opts);
      };
      const bytesOf = (r: typeof whole) => r.stats.find((s) => s.api === api)?.bytes ?? 0;
      expect(bytesOf((await run({}, t)).result), path).toBe(bytesOf(whole) + 1_000);
    }
  });

  it("lists ConfigMaps on a budget of their own, whatever the other lists spent", async () => {
    const t = referenceCluster();
    const spentBy = async (budget: number) => (await run({ budget: { bytes: budget } }, t)).result;
    const whole = await spentBy(1 << 30);
    const isConfigMaps = (s: { api: string }) => s.api === "k8s:core/v1/configmaps";
    const others = whole.stats.filter((s) => !isConfigMaps(s)).reduce((n, s) => n + s.bytes, 0);
    expect(whole.stats.find(isConfigMaps)?.bytes).toBeGreaterThan(0);
    // Exactly what the other lists need, so nothing is left over for the ConfigMaps.
    const tight = await spentBy(others);
    expect(tight.stats.filter((s) => s.capped !== undefined)).toEqual([]);
    expect(tight.receipt.status).toBe("OK");
  });

  it.each([0.5, 1])("keeps the lists read side by side within %s of the bytes they need", async (share) => {
    const whole = (await run({ budget: { bytes: 1 << 30 } })).result;
    const needed = whole.stats.filter((s) => s.api !== CONFIG_MAPS).reduce((n, s) => n + s.bytes, 0);
    const bytes = Math.floor(needed * share);
    const t = referenceCluster();
    const real = t.get.bind(t);
    let out = 0;
    let taken = 0;
    let most = 0;
    t.get = async (at, query, opts) => {
      if (at === "/api/v1/configmaps") return await real(at, query, opts);
      const cap = opts?.maxBytes ?? Number.POSITIVE_INFINITY;
      out += cap;
      most = Math.max(most, taken + out);
      await new Promise((resolve) => setImmediate(resolve));
      const res = await real(at, query, opts);
      out -= cap;
      taken += Math.min(res.bytes, cap);
      if (res.bytes > cap) throw new K8sByteBudgetError(at);
      return res;
    };
    const { result } = await run({ budget: { bytes } }, t);
    expect(most).toBeLessThanOrEqual(bytes);
    expect(taken).toBe(bytes);
    expect(result.receipt.status).toBe(share === 1 ? "OK" : "PARTIAL");
  });

  it("stays OK through one passing refusal of every read", async () => {
    const t = referenceCluster();
    const real = t.get.bind(t);
    const met = new Set<string>();
    t.get = (path, query, opts) => {
      if (met.has(path)) return real(path, query, opts);
      met.add(path);
      return Promise.resolve({ status: 503, bytes: 0, sha256: "0".repeat(64), body: undefined });
    };
    const { result } = await run({}, t);
    expect(met).toContain("/apis");
    expect(met).toContain("/metrics");
    expect(result.receipt).toMatchObject({ status: "OK", errors: [] });
  });

  it("keeps a CronJob whose schedule is over the string cap, its host access included", async () => {
    const schedule = `${"0,".repeat(1_000)}0 * * * *`;
    const t = referenceCluster().set("/apis/batch/v1/cronjobs", [
      {
        metadata: meta("nightly", "payments"),
        spec: {
          schedule,
          jobTemplate: {
            spec: {
              template: {
                spec: { hostPID: true, containers: [{ name: "c", securityContext: { privileged: true } }] },
              },
            },
          },
        },
      },
    ]);
    const { result, items } = await run({}, t);
    const cron = items.find((i) => i.stable_id === "reference-cluster/CronJob/payments/nightly");
    expect(cron?.untrusted["material.schedule"]).toBe(schedule.slice(0, 1_024));
    expect(cron?.material.template).toMatchObject({ host_pid: true });
    expect(result.receipt.status).toBe("OK");
  });

  it("names a refused item to the run and never on the receipt", async () => {
    const name = `payroll-${"x".repeat(600)}`;
    const t = referenceCluster().set("/api/v1/serviceaccounts", [{ metadata: meta(name, "payments") }]);
    const { result } = await run({}, t);
    const stats = result.stats.find((s) => s.api === "k8s:core/v1/serviceaccounts");
    expect(stats).toMatchObject({
      dropped: 1,
      dropped_ids: [`reference-cluster/ServiceAccount/payments/${name}`],
    });
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "FieldPolicy" });
    expect(JSON.stringify(result.receipt)).not.toContain("payroll");
  });

  it("is PARTIAL(Timeout) when the wall budget is gone", async () => {
    const aborted = AbortSignal.abort();
    const { result, items } = await run({ signal: aborted });
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "Timeout" });
    expect(items).toEqual([]);
  });

  it("drops records whose scan throws and reports PARTIAL(FieldPolicy) rather than proceeding unredacted", async () => {
    const broken: Detector = {
      id: "email",
      pack: "core",
      kind: "credential",
      hashScope: "match",
      match: (v) => {
        if (v.includes(PLANTED.AWS_ACCESS_KEY_ID)) throw new RangeError("boom");
        return undefined;
      },
    };
    const { result, items } = await run({
      policy: new FieldPolicy({ keyring: new Keyring(KEY), detectors: [broken] }),
    });
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "FieldPolicy" });
    expect(result.receipt.errors.some((e) => e.code === "FieldPolicy")).toBe(true);
    expect(items.some((i) => i.stable_id === "reference-cluster/Pod:Deployment/payments/api")).toBe(false);
    expect(items.some((i) => i.stable_id === "reference-cluster/Deployment/payments/api")).toBe(false);
    expect(JSON.stringify(items)).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
  });

  it("treats an absent optional API group as absence, not failure", async () => {
    const t = referenceCluster();
    t.collections.delete("/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies");
    t.collections.delete("/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings");
    const { result } = await run({}, t);
    expect(result.receipt.status).toBe("OK");
    expect(result.self.vap).toBeUndefined();
    expect(result.stats.find((s) => s.api.endsWith("validatingadmissionpolicies"))?.absent).toBe(true);
  });

  it.each([false, true])(
    "reads a 404 after a first page as a list cut short, never as absence (items: %s)",
    async (one) => {
      const path = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies";
      const t = referenceCluster();
      const real = t.get.bind(t);
      const policy = (t.collections.get(path) ?? [])[0];
      expect(policy).toBeDefined();
      t.get = async (p, query, opts) => {
        if (p !== path) return await real(p, query, opts);
        if (query?.continue !== undefined)
          return { status: 404, bytes: 2, sha256: "0".repeat(64), body: { reason: "NotFound" } };
        const body = { metadata: { continue: "c1" }, items: one ? [policy] : [] };
        return { status: 200, bytes: 10, sha256: "0".repeat(64), body };
      };
      const { result } = await run({}, t);
      const api = "k8s:admissionregistration.k8s.io/v1/validatingadmissionpolicies";
      const stats = result.stats.find((s) => s.api === api);
      expect(stats).toMatchObject({ exhausted: false, capped: "NotFound" });
      expect(stats?.absent).not.toBe(true);
      expect(result.receipt.status).toBe("PARTIAL");
      expect(result.receipt.errors).toContainEqual(expect.objectContaining({ api, code: "NotFound" }));
    },
  );

  it("keeps a single extra kube-system pod enough for C5 and still counts nodes", async () => {
    const t = referenceCluster();
    t.set("/api/v1/pods", [systemPod("only")]);
    const { result } = await run({}, t);
    expect(result.receipt.controls[0]).toMatchObject({ status: "PASS", observed: { kube_system_pods: 1, nodes: 2 } });
  });
});

// PROXY_ALLOWLIST_DRIFT, the run side: the self view counts the egress allowlist ConfigMaps in Warden's own
// namespace and how many of them hold content other than the address their name carries. Only a boolean leaves the
// reducer; the list's text never does.
describe("the egress allowlist ConfigMaps in the self view", () => {
  const doc = '{"v":1,"hosts":[{"host":"sts.us-east-1.amazonaws.com","class":"sts"}]}\n';
  const sha = configSha16({ "egress.json": doc });
  const egress = (name: string, data: Record<string, string>, namespace = "wardensec") => ({
    apiVersion: "v1",
    kind: "ConfigMap",
    metadata: meta(name, namespace),
    immutable: true,
    data,
  });

  it("counts the rendered ConfigMap as addressed and a re-created one as drifted", async () => {
    const t = referenceCluster().set("/api/v1/configmaps", [
      ...configMaps(),
      egress(`wardensec-egress-config-${sha}`, { "egress.json": doc }),
      egress(`wardensec-egress-config-${"0".repeat(16)}`, { "egress.json": doc }),
      // Another namespace's look-alike is not Warden's.
      egress(`wardensec-egress-config-${"1".repeat(16)}`, { "egress.json": doc }, "payments"),
    ]);
    const { items, result } = await run({}, t);
    expect(result.self.egress_configs).toEqual({ listed: true, seen: 2, drifted: 1 });
    const drifted = items.find((i) => i.stable_id.endsWith(`wardensec-egress-config-${"0".repeat(16)}`));
    expect(drifted?.material.egress_content_addressed).toBe(false);
    for (const i of items) expect(JSON.stringify(i)).not.toContain("sts.us-east-1.amazonaws.com");
  });

  it("says the read was not whole when the ConfigMap list was refused", async () => {
    const { result } = await run({}, referenceCluster().fault("/api/v1/configmaps", { status: 403 }));
    expect(result.self.egress_configs).toEqual({ listed: false, seen: 0, drifted: 0 });
  });

  // `listed` is the collector's word that the list was read whole: every page, no cap, and every item kept. An egress
  // ConfigMap the collector could not read is one the drift check never saw, so the receipt cannot say complete.
  it("says the read was not whole when the ConfigMap list ended before its last page", async () => {
    const t = referenceCluster()
      .set("/api/v1/configmaps", [...configMaps(), egress(`wardensec-egress-config-${sha}`, { "egress.json": doc })])
      .fault("/api/v1/configmaps", { expireContinue: true });
    const { result } = await run({ budget: { page_limit: 1 } }, t);
    expect(result.stats.find((s) => s.api === "k8s:core/v1/configmaps")?.exhausted).toBe(false);
    expect(result.self.egress_configs?.listed).toBe(false);
  });

  it("says the read was not whole when the ConfigMap list was capped", async () => {
    const { result } = await run({}, referenceCluster().fault("/api/v1/configmaps", { status: 500 }));
    expect(result.stats.find((s) => s.api === "k8s:core/v1/configmaps")?.capped).toBe("ApiError");
    expect(result.self.egress_configs?.listed).toBe(false);
  });

  it("says the read was not whole when an egress ConfigMap failed the schema", async () => {
    const t = referenceCluster().set("/api/v1/configmaps", [
      ...configMaps(),
      egress(`wardensec-egress-config-${sha}`, { "egress.json": doc }),
      { ...egress(`wardensec-egress-config-${"0".repeat(16)}`, {}), data: { "egress.json": 7 } },
    ]);
    const { result } = await run({}, t);
    const cm = result.stats.find((s) => s.api === "k8s:core/v1/configmaps");
    expect(cm).toMatchObject({ exhausted: true, malformed: 1, dropped: 0 });
    expect(cm?.capped).toBeUndefined();
    expect(result.self.egress_configs).toEqual({ listed: false, seen: 1, drifted: 0 });
  });

  it("says the read was not whole when an egress ConfigMap was dropped in reduction", async () => {
    class Refusing extends FieldPolicy {
      override configMap(data: Record<string, string> | undefined, binaryData?: Record<string, string>) {
        if (data?.["refuse.json"] !== undefined) throw new FieldPolicyError("configmap.data", new Error("refused"));
        return super.configMap(data, binaryData);
      }
    }
    const t = referenceCluster().set("/api/v1/configmaps", [
      ...configMaps(),
      egress(`wardensec-egress-config-${sha}`, { "egress.json": doc }),
      egress(`wardensec-egress-config-${"0".repeat(16)}`, { "egress.json": doc, "refuse.json": "{}" }),
    ]);
    const { result } = await run({ policy: new Refusing({ keyring: new Keyring(KEY) }) }, t);
    const cm = result.stats.find((s) => s.api === "k8s:core/v1/configmaps");
    expect(cm).toMatchObject({ exhausted: true, malformed: 0, dropped: 1 });
    expect(cm?.capped).toBeUndefined();
    expect(result.self.egress_configs?.listed).toBe(false);
  });

  it("says the read was whole when every page came back and every item was kept", async () => {
    const t = referenceCluster().set("/api/v1/configmaps", [
      ...configMaps(),
      egress(`wardensec-egress-config-${sha}`, { "egress.json": doc }),
    ]);
    const { result } = await run({ budget: { page_limit: 1 } }, t);
    expect(result.self.egress_configs).toEqual({ listed: true, seen: 1, drifted: 0 });
  });
});
