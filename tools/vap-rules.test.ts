import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { chartVersionOf, parseTemplate, renderNodes } from "../src/chart/render-lite.js";
import { admissionSource, generatedPolicy, inlinePolicies, inlineRule } from "./inline-admission.js";

// Authority 3.14.1: the admission changes that protect the signer and the console. The repository has no CEL evaluator,
// and one is not worth a dependency, so this file holds each rule to its exact form in the policy as shipped: which
// operations and subresources are matched, the expression that refuses each thing, and the image pin that the
// workloads' own image reference must equal. What the expressions do on a real API server is proven by the server-side
// dry-run probes of the first cluster run.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
// the kustomize tree is deleted. Its guard, the policy the chart's guard is a port of, is kept frozen as the reference
// the suite below holds the chart to; the workloads are the chart's own templates.
const TEXT = readFileSync(join(ROOT, "tools", "__fixtures__", "al35-vap.yaml"), "utf8");
const TEMPLATES = join(ROOT, "charts", "wardensec", "templates");
const DEPLOYMENT = readdirSync(TEMPLATES)
  .filter((f) => f.endsWith(".yaml"))
  .map((f) => readFileSync(join(TEMPLATES, f), "utf8"))
  .join("\n");

interface Rule {
  apiGroups: string[];
  apiVersions: string[];
  operations: string[];
  resources: string[];
}
interface Policy {
  kind: string;
  spec: {
    matchConstraints: { resourceRules: Rule[] };
    variables: { name: string; expression: string }[];
    validations: { expression: string; message: string; messageExpression?: string }[];
  };
}

const policy = parseAllDocuments(TEXT)
  .map((d) => d.toJS() as Policy)
  .find((d) => d.kind === "ValidatingAdmissionPolicy") as Policy;
const rules = policy.spec.matchConstraints.resourceRules;
const validations = policy.spec.validations;
const variable = (name: string): string | undefined => policy.spec.variables.find((v) => v.name === name)?.expression;
const flat = (s: string): string => s.replace(/\s+/g, " ").trim();
const holding = (fragment: string) => validations.filter((v) => flat(v.expression).includes(flat(fragment)));

describe("pods are matched on create and update, and ephemeral containers on update (authority 3.14.1)", () => {
  it("matches pods on CREATE and UPDATE, in the core group, and nothing wider", () => {
    const pods = rules.filter((r) => r.resources.includes("pods"));
    expect(pods).toEqual([
      { apiGroups: [""], apiVersions: ["v1"], operations: ["CREATE", "UPDATE"], resources: ["pods"] },
    ]);
  });

  it("matches the pods/ephemeralcontainers subresource on UPDATE", () => {
    const eph = rules.filter((r) => r.resources.includes("pods/ephemeralcontainers"));
    expect(eph).toEqual([
      { apiGroups: [""], apiVersions: ["v1"], operations: ["UPDATE"], resources: ["pods/ephemeralcontainers"] },
    ]);
  });

  it("refuses every ephemeral container request in wardensec, whoever asks", () => {
    const refusal = holding(
      "!(has(request.subResource) && request.subResource == 'ephemeralcontainers') || variables.requestNs != 'wardensec'",
    );
    expect(refusal).toHaveLength(1);
    expect(refusal[0]?.message).toMatch(/no ephemeral container/);
    // And a pod in wardensec that carries one is refused on any operation, however it got there.
    expect(
      holding(
        "variables.obj.kind != 'Pod' || variables.podNs != 'wardensec' || !has(variables.obj.spec.ephemeralContainers) || size(variables.obj.spec.ephemeralContainers) == 0",
      ),
    ).toHaveLength(1);
  });

  it("refuses any change to a container's image on UPDATE in wardensec", () => {
    const refusal = holding(
      "variables.obj.kind != 'Pod' || variables.podNs != 'wardensec' || request.operation != 'UPDATE' || " +
        "(variables.obj.spec.containers.map(c, c.image) == variables.prev.spec.containers.map(c, c.image) && " +
        "(has(variables.obj.spec.initContainers) ? variables.obj.spec.initContainers.map(c, c.image) : []) == " +
        "(has(variables.prev.spec.initContainers) ? variables.prev.spec.initContainers.map(c, c.image) : []))",
    );
    expect(refusal).toHaveLength(1);
    expect(refusal[0]?.message).toMatch(/image/);
  });

  // The pod shape is a CREATE rule: on UPDATE only the image (held above), labels (held by the app-label rule) and a
  // few scheduling fields can move, and a pod admitted under the previous release's digest must still be able to lose
  // its Job's tracking finalizer after an upgrade.
  it("holds the pod shape at CREATE and the app label on every operation", () => {
    const shape = validations.find((v) => v.message.startsWith("pods in wardensec are pinned by serviceAccountName"));
    expect(flat(shape?.expression ?? "")).toMatch(
      /^variables\.obj\.kind != 'Pod' \|\| variables\.podNs != 'wardensec' \|\| request\.operation != 'CREATE' \|\|/,
    );
    const label = validations.find((v) => v.message.startsWith("a pod in wardensec labeled app="));
    expect(flat(label?.expression ?? "")).not.toContain("request.operation");
  });
});

describe("the image is pinned to this release's exact digest (authority 3.14.1)", () => {
  const PIN = "'<IMAGE_REPO>@<IMAGE_DIGEST>'";

  it("compares the image with == against the release digest, never a repository prefix", () => {
    expect(holding(`variables.obj.spec.containers[0].image == ${PIN}`)).toHaveLength(1);
    expect(TEXT).not.toContain("startsWith('<IMAGE_REPO>");
  });
});

describe("no trust root or preload can be added through the environment (authority 3.14.1)", () => {
  const REFUSED = [
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_PATH",
  ];

  it("names the refused variables in one list, and the NODE_ names allowed in a closed one", () => {
    expect(variable("refusedEnv")).toBe(`[${REFUSED.map((n) => `'${n}'`).join(", ")}]`);
    expect(variable("allowedNodeEnv")).toBe("[]");
  });

  it("refuses those names, and every NODE_ name not on the closed list, in every container of a wardensec pod", () => {
    const refusal = holding(
      "variables.obj.kind != 'Pod' || variables.podNs != 'wardensec' || " +
        "(variables.obj.spec.containers + (has(variables.obj.spec.initContainers) ? variables.obj.spec.initContainers : [])).all(c, " +
        "!has(c.env) || c.env.all(e, !(e.name in variables.refusedEnv) && (!e.name.startsWith('NODE_') || e.name in variables.allowedNodeEnv)))",
    );
    expect(refusal).toHaveLength(1);
    for (const name of REFUSED) expect(refusal[0]?.message).toContain(name);
  });

  it("is a rule the shipped workloads already satisfy: none of them sets a refused or a NODE_ variable", () => {
    const names = [...DEPLOYMENT.matchAll(/\{name: ([A-Z_][A-Z0-9_]*), value/g)].map((m) => m[1] as string);
    expect(names.length).toBeGreaterThan(0);
    for (const n of names) {
      expect(REFUSED, n).not.toContain(n);
      expect(n.startsWith("NODE_"), n).toBe(false);
    }
  });
});

// The chart's admission templates, rendered with the gate's values, hold
// rules verbatim but for the changes the distribution design makes, and the images policy in its exact form. From here
// the chart templates are the only source; vap.yaml above is the kustomize copy.
describe("the chart's admission templates (D-K6)", () => {
  const CHART = readChart(join(ROOT, "charts", "wardensec"));
  const RELEASE = "registry.invalid/wardensec@sha256:1111111111111111111111111111111111111111111111111111111111111111";
  const TARGET = "registry.invalid/wardensec@sha256:2222222222222222222222222222222222222222222222222222222222222222";
  const values = chartValues(CHART) as {
    image: { ref: string };
    admission: { allowedImageRefsBySa: Record<string, string[]> };
  };
  values.image.ref = RELEASE;
  values.admission.allowedImageRefsBySa = {
    wardensec: [RELEASE, TARGET],
    "wardensec-console": [RELEASE],
    "wardensec-egress": [RELEASE],
  };
  const rendered = renderChart(CHART, values);
  const withDefend = renderChart(CHART, { ...values, defend: { enabled: true } });
  type Vap = Policy & {
    metadata: { name: string };
    spec: Policy["spec"] & {
      failurePolicy: string;
      matchConstraints: { namespaceSelector?: unknown };
      validations: { expression: string; message: string; reason?: string; messageExpression?: string }[];
    };
  };
  const vap = (name: string, chart = rendered): Vap =>
    chart.objects.find(
      (o) => o.kind === "ValidatingAdmissionPolicy" && (o.metadata as { name: string }).name === name,
    ) as unknown as Vap;
  const binding = (name: string) =>
    rendered.objects.find(
      (o) => o.kind === "ValidatingAdmissionPolicyBinding" && (o.metadata as { name: string }).name === name,
    ) as { spec: { policyName: string; validationActions: string[] } } | undefined;
  const renderExpression = (text: string) =>
    renderNodes(
      parseTemplate(text, "admission"),
      { namespace: "wardensec", chartVersion: chartVersionOf(CHART.chartYaml), values },
      "admission",
    );
  // Compare the authored rules to their historical definitions below, and separately check every
  // rule against the bytes shipped in the chart, after Helm interpolation and YAML folding.
  const authored = (name: string) => {
    const source = admissionSource("admission-" + name);
    const policy = vap("wardensec-" + name);
    return {
      ...policy,
      spec: {
        ...policy.spec,
        variables: source.bindings.map((v) => ({ ...v, expression: renderExpression(v.expression) })),
        validations: source.validations.map((v) => ({ ...v, expression: renderExpression(v.expression) })),
      },
    };
  };
  it("ships the inline expansions of every authored admission rule", () => {
    for (const file of inlinePolicies) {
      expect(readFileSync(join(TEMPLATES, file + ".yaml"), "utf8")).toBe(generatedPolicy(file));
      const policy =
        file === "defend"
          ? vap("wardensec-defend-guard", withDefend)
          : vap(file === "admission-shared" ? "wardensec-guard-shared" : file.replace("admission-", "wardensec-"));
      expect(policy, file).toBeDefined();
      const source = admissionSource(file);
      expect(
        policy.spec.validations.map((v) => ({
          ...v,
          expression: flat(v.expression),
          ...(v.messageExpression ? { messageExpression: flat(v.messageExpression) } : {}),
        })),
      ).toEqual(
        source.validations.map((v) => ({
          ...v,
          expression: flat(renderExpression(inlineRule(source, v.expression))),
          ...(v.messageExpression
            ? { messageExpression: flat(renderExpression(inlineRule(source, v.messageExpression, false))) }
            : {}),
        })),
      );
    }
  });
  const guard = authored("guard");
  const images = authored("images");
  const connect = vap("wardensec-guard-connect");
  const gvar = (name: string) => guard.spec.variables.find((v) => v.name === name)?.expression;
  const gholding = (fragment: string) =>
    guard.spec.validations.filter((v) => flat(v.expression).includes(flat(fragment)));

  it("ships five policies, each bound, the images policy Deny-only and the guards Deny and Audit", () => {
    expect(
      rendered.objects
        .filter((o) => String(o.kind).startsWith("ValidatingAdmissionPolicy"))
        .map((o) => `${String(o.kind)} ${(o.metadata as { name: string }).name}`),
    ).toEqual([
      "ValidatingAdmissionPolicy wardensec-guard",
      "ValidatingAdmissionPolicyBinding wardensec-guard",
      "ValidatingAdmissionPolicy wardensec-guard-connect",
      "ValidatingAdmissionPolicyBinding wardensec-guard-connect",
      "ValidatingAdmissionPolicy wardensec-images",
      "ValidatingAdmissionPolicyBinding wardensec-images",
      "ValidatingAdmissionPolicy wardensec-namespace",
      "ValidatingAdmissionPolicyBinding wardensec-namespace",
      "ValidatingAdmissionPolicy wardensec-guard-shared",
      "ValidatingAdmissionPolicyBinding wardensec-guard-shared",
    ]);
    expect(vap("wardensec-guard-shared").spec.failurePolicy).toBe("Fail");
    expect(vap("wardensec-guard-shared").spec.matchConstraints.resourceRules).toContainEqual({
      apiGroups: [""],
      apiVersions: ["v1"],
      operations: ["UPDATE"],
      resources: ["pods/status"],
    });
    expect(binding("wardensec-guard-shared")?.spec).toEqual({
      policyName: "wardensec-guard-shared",
      validationActions: ["Deny", "Audit"],
    });
    for (const p of [guard, images, connect]) {
      const name = p.metadata.name;
      const rules = p.spec.matchConstraints.resourceRules.map((rule) => ({
        ...rule,
        resources: rule.resources.filter((r) => r !== "clusterroles" && r !== "clusterrolebindings"),
        scope: "Namespaced",
      }));
      expect(binding(name)?.spec).toEqual({
        policyName: name,
        validationActions: name === "wardensec-images" ? ["Deny"] : ["Deny", "Audit"],
        matchResources: {
          namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": "wardensec" } },
          objectSelector: {},
          matchPolicy: "Equivalent",
          resourceRules: rules,
        },
      });
    }
    for (const p of [guard, images, connect]) expect(p.spec.failurePolicy).toBe("Fail");
  });

  it("every guard validation identifies the request or matched subject", () => {
    for (const { message, messageExpression } of [...guard.spec.validations, ...connect.spec.validations]) {
      expect(message).toMatch(/^Warden policy wardensec-guard:/);
      expect(messageExpression).toMatch(/request\.(?:name|subResource)|variables\.boundGroups/);
      expect(messageExpression).toContain("https://wardensec.ai/docs/install-checks");
    }
  });

  it("names a sidecar injector as the likely cause when a pod's shape is refused, and still refuses the second container", () => {
    const [shape, ...more] = guard.spec.validations.filter((v) => v.message.includes("single-container Job pod"));
    expect(more).toEqual([]);
    for (const text of [shape?.message, shape?.messageExpression])
      expect(text).toContain("A second container usually comes from a sidecar injector such as a service mesh");
    expect(shape?.expression).toContain("size(variables.obj.spec.containers) == 1");
    expect(shape?.expression).toContain("!has(variables.obj.spec.initContainers)");
  });

  it("names who made a refused request and how Warden's own objects change", () => {
    const shared = vap("wardensec-guard-shared");
    const namespace = authored("namespace");
    for (const policy of [guard, connect, shared, images, namespace]) {
      for (const { messageExpression } of policy.spec.validations) {
        expect(messageExpression, policy.metadata.name).toContain('" by " + request.userInfo.username');
      }
    }
    for (const policy of [guard, shared]) {
      const managers = policy.spec.validations[0]?.messageExpression ?? "";
      expect(managers).not.toContain("none of these groups");
      expect(managers).toContain("request.operation == 'DELETE'");
      expect(managers).toContain(
        "wardensec-retire required for DELETE. Warden removes its own objects through warden uninstall.",
      );
      expect(managers).toContain(
        'wardensec-gate or wardensec-breakglass required for " + request.operation + ". Warden changes its own objects through warden upgrade.',
      );
      const bindingRefusal = policy.spec.validations[1]?.messageExpression ?? "";
      expect(bindingRefusal).toContain("Matched ");
      expect(bindingRefusal).toContain('request.kind.kind + (request.name == "" ? "" : " " + request.name)');
      expect(bindingRefusal).toContain('" by " + request.userInfo.username');
      expect(bindingRefusal).toContain("Scope this binding to the ServiceAccount that needs it.");
    }
  });

  it("ports the admission match rules and every unchanged rule, expression for expression", () => {
    expect(guard.spec.matchConstraints.resourceRules).toEqual(
      policy.spec.matchConstraints.resourceRules.map((rule) => ({
        ...rule,
        resources: rule.resources.includes("pods/ephemeralcontainers")
          ? ["pods/ephemeralcontainers", "pods/status"]
          : rule.resources.filter((r) => !["clusterroles", "clusterrolebindings"].includes(r)),
        scope: "Namespaced",
      })),
    );
    const REMOVED_VARIABLES = ["managers", "managerGroups", "squidImage", "consoleTargetGroups"];
    const ADDED_VARIABLES = ["writerGroups", "deleterGroups", "isManager", "bySa", "podRefs", "chartNodeOptions"];
    for (const v of policy.spec.variables) {
      if (REMOVED_VARIABLES.includes(v.name)) {
        expect(gvar(v.name), v.name).toBeUndefined();
      } else if (v.name === "refusedEnv") {
        expect(gvar(v.name)).toContain("'NODE_DEBUG', 'AWS_SDK_JS_LOG'"); // held exactly below
      } else if (v.name === "lbController") {
        expect(gvar(v.name)).toBe("'system:serviceaccount:kube-system:aws-load-balancer-controller'");
      } else if (v.name === "bindsReaderSA") {
        // The chart has no signer (distribution M10): the retired signer's account leaves the list.
        expect(gvar(v.name)).toBe(v.expression.replace("'wardensec:wardensec-signer', ", ""));
      } else if (v.name === "isWarden") {
        // Outside namespace wardensec, only the chart's own cluster roles and bindings are Warden's, by exact name.
        expect(flat(gvar(v.name) ?? "")).toBe(
          "(has(request.namespace) && request.namespace == 'wardensec') || (variables.obj.kind in ['ClusterRole', 'ClusterRoleBinding'] && variables.obj.metadata.name in ['wardensec-gate', 'wardensec-breakglass', 'wardensec-retire', 'wardensec-installer-read', 'wardensec-reader'])",
        );
      } else if (v.name === "refsWardenKey") {
        // A find with no path is the customer's own search, never a Warden key.
        expect(flat(gvar(v.name) ?? "")).toContain(
          "has(d.find) && has(d.find.path) && (d.find.path == 'wardensec' || d.find.path.startsWith('wardensec/'))",
        );
      } else if (v.name === "bindsWardenTargetGroup") {
        expect(flat(gvar(v.name) ?? "")).toContain(
          "(variables.consoleTargetGroup != '' && variables.obj.spec.targetGroupARN == variables.consoleTargetGroup)",
        );
      } else {
        expect(gvar(v.name), v.name).toBe(v.expression);
      }
    }
    expect(guard.spec.variables.map((v) => v.name).filter((n) => !variable(n))).toEqual(
      expect.arrayContaining(ADDED_VARIABLES),
    );
    const guardExpressions = new Set(guard.spec.validations.map((v) => flat(v.expression)));
    const kept = validations.filter((v) => guardExpressions.has(flat(v.expression)));
    // The seven the guard words differently: the managers rule, the pod shape's image (the lane pod beside the Job
    // pod), the console target-group rule, the environment rule, the app-label rule, which names no signer, the
    // scanner-runs Role rule, which holds the lane's Lease rules too, and the wardensec-reader rule, which refuses an
    // API-group wildcard. Five more are scoped to Warden's own objects on a shared cluster: the ServiceAccount binding
    // rule and the console's (both admit the cluster's own issuer discovery binding), the namespaced Role name rule,
    // the system:authenticated rule and the Ingress rule, each now limited to Warden's namespaces or names.
    expect(validations.length - kept.length).toBe(12);
    expect(JSON.stringify(guard)).not.toMatch(/signer/i);
    // The shared role and binding protections and the namespaced rollout read grants are pinned.
    expect(guard.spec.validations).toHaveLength(validations.length + 4);
    expect(
      guard.spec.validations.some((v) => v.message.includes("namespaced list rules for pods, ReplicaSets and Jobs")),
    ).toBe(true);
  });

  it("refuses wardensec-reader any API-group wildcard, which would cover the core group and its Secrets", () => {
    const reader = guard.spec.validations.filter((v) =>
      v.message.startsWith("Warden policy wardensec-guard: wardensec-reader must be get/list only"),
    );
    expect(reader).toHaveLength(1);
    const e = flat(reader[0]?.expression ?? "");
    expect(e).toContain("(!has(r.apiGroups) || !('*' in r.apiGroups)) &&");
    expect(e).toContain("!('*' in r.resources)");
    expect(e).toContain("!('secrets' in r.resources)");
    expect(reader[0]?.message).toContain("no API-group wildcard");
  });

  it("admits the lane's one pod and its Lease rules, and nothing wider", () => {
    const shape = guard.spec.validations.find((v) =>
      v.message.startsWith("Warden policy wardensec-guard: pods in wardensec are pinned"),
    );
    expect(flat(shape?.expression ?? "")).toContain(
      "has(variables.obj.metadata.labels) && 'app' in variables.obj.metadata.labels && variables.obj.metadata.labels['app'] in ['wardensec-lane', 'wardensec-preview'] && has(variables.obj.metadata.ownerReferences) && variables.obj.metadata.ownerReferences.exists(o, o.kind == 'ReplicaSet' && o.name.startsWith(variables.obj.metadata.labels['app'] + '-'))",
    );
    const runs = guard.spec.validations.find((v) =>
      v.message.startsWith("Warden policy wardensec-guard: Role wardensec/scanner-runs"),
    );
    const e = flat(runs?.expression ?? "");
    expect(e).toContain("size(variables.obj.rules) == 3");
    expect(e).toContain("variables.obj.rules[1].verbs == ['create'] && !has(variables.obj.rules[1].resourceNames)");
    expect(e).toContain("variables.obj.rules[2].resourceNames == ['wardensec-lane']");
    expect(e).toContain("variables.obj.rules[2].verbs == ['get', 'update']");
  });

  it("lets groups wardensec-gate and wardensec-breakglass create and update, and wardensec-retire delete or suspend the owned CronJobs", () => {
    expect(gvar("writerGroups")).toBe("['wardensec-gate', 'wardensec-breakglass']");
    expect(gvar("deleterGroups")).toBe("['wardensec-retire']");
    expect(flat(gvar("isManager") ?? "")).toBe(
      "request.operation == 'DELETE' ? request.userInfo.groups.exists(g, g in variables.deleterGroups) : " +
        "request.userInfo.groups.exists(g, g in variables.writerGroups)",
    );
    const rule = gholding(
      "variables.obj.kind in ['Pod', 'Job', 'ExternalSecret'] || !variables.isWarden || variables.systemController || variables.isManager || variables.controllerMetadataOnly || variables.npFinalizerOnly || ( request.operation == 'UPDATE'",
    );
    expect(rule).toHaveLength(1);
    expect(JSON.stringify(guard)).not.toContain("serviceaccount:<");
  });

  it("lets the EKS network policy controller only add or remove its one finalizer on a wardensec NetworkPolicy", () => {
    expect(gvar("npController")).toBe("['eks:network-policy-controller']");
    expect(gvar("npFinalizer")).toBe("'networking.k8s.aws/resources'");
    const e = flat(gvar("npFinalizerOnly") ?? "");
    for (const fragment of [
      "request.operation == 'UPDATE' && variables.requestNs == 'wardensec'",
      "request.resource.group == 'networking.k8s.io' && request.resource.resource == 'networkpolicies'",
      "variables.obj.kind == 'NetworkPolicy'",
      "request.userInfo.username in variables.npController",
      "object.spec == oldObject.spec",
      "object.metadata.uid == oldObject.metadata.uid",
      "object.metadata.labels == oldObject.metadata.labels",
      "object.metadata.annotations == oldObject.metadata.annotations",
      "object.metadata.ownerReferences == oldObject.metadata.ownerReferences",
      "wdNewFin.filter(f, f != variables.npFinalizer) == wdOldFin.filter(f, f != variables.npFinalizer)",
      "(variables.npFinalizer in wdNewFin) != (variables.npFinalizer in wdOldFin)",
    ])
      expect(e).toContain(fragment);
  });

  it("scopes the retire patches to the chart's writer objects", () => {
    const expression = flat(gholding("object.spec.jobTemplate == oldObject.spec.jobTemplate")[0]?.expression ?? "");
    for (const fragment of [
      "request.operation == 'UPDATE'",
      "variables.requestNs == 'wardensec'",
      "request.resource.resource == 'cronjobs'",
      "variables.obj.metadata.name in ['wardensec', 'wardensec-preview']",
      "g in variables.deleterGroups",
      "has(object.spec.suspend) && object.spec.suspend",
      "object.spec.jobTemplate == oldObject.spec.jobTemplate",
      "object.metadata.uid == oldObject.metadata.uid",
    ])
      expect(expression).toContain(fragment);
    const retire = rendered.objects.find(
      (o) => o.kind === "Role" && (o.metadata as { name?: unknown } | undefined)?.name === "retire",
    );
    expect(retire).toBeDefined();
    const grants = (retire as { rules: { verbs: string[] }[] }).rules.filter((r) => r.verbs.includes("patch"));
    expect(grants).toEqual([
      {
        apiGroups: ["apps"],
        resources: ["deployments/scale"],
        resourceNames: ["wardensec-console", "wardensec-egress", "wardensec-lane", "wardensec-preview"],
        verbs: ["patch"],
      },
      {
        apiGroups: ["batch"],
        resources: ["cronjobs"],
        resourceNames: ["wardensec", "wardensec-preview"],
        verbs: ["patch"],
      },
    ]);
  });

  it("pins each pod's image to its ServiceAccount's list by exact equality, never a prefix", () => {
    expect(flat(gvar("bySa") ?? "")).toBe(JSON.stringify(values.admission.allowedImageRefsBySa));
    expect(gvar("podRefs")).toContain("variables.generations[variables.scanner]['wardensec']");
    expect(gholding("variables.obj.spec.containers[0].image in variables.podRefs")).toHaveLength(1);
    expect(JSON.stringify(guard)).not.toMatch(/startsWith\('registry|squid/);
  });

  it("refuses NODE_DEBUG, AWS_SDK_JS_LOG, every DEBUG name and any NODE_OPTIONS the chart does not set", () => {
    expect(gvar("refusedEnv")).toBe(
      "['NODE_EXTRA_CA_CERTS', 'NODE_TLS_REJECT_UNAUTHORIZED', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'NODE_PATH', 'NODE_DEBUG', 'AWS_SDK_JS_LOG']",
    );
    expect(gvar("allowedNodeEnv")).toBe("[]");
    // chartNodeOptions is exactly the NODE_OPTIONS values the chart's own workloads set.
    const chartSets = [
      ...JSON.stringify(rendered.objects).matchAll(/\{"name":"NODE_OPTIONS","value":("[^"]*")\}/g),
    ].map((m) => JSON.parse(m[1] as string) as string);
    expect(gvar("chartNodeOptions")).toBe(`[${chartSets.map((s) => `'${s}'`).join(", ")}]`);
    const rule = gholding(
      "!has(c.env) || c.env.all(e, e.name == 'NODE_OPTIONS' ? (has(e.value) && !has(e.valueFrom) && e.value in variables.chartNodeOptions) : " +
        "(!(e.name in variables.refusedEnv) && !e.name.startsWith('DEBUG') && (!e.name.startsWith('NODE_') || e.name in variables.allowedNodeEnv)))",
    );
    expect(rule).toHaveLength(1);
    expect(flat(rule[0]?.expression ?? "")).toContain(
      "(variables.obj.spec.containers + (has(variables.obj.spec.initContainers) ? variables.obj.spec.initContainers : [])).all(c,",
    );
    for (const name of ["NODE_DEBUG", "AWS_SDK_JS_LOG", "DEBUG", "NODE_OPTIONS"])
      expect(rule[0]?.message).toContain(name);
  });

  it("refuses exec, attach and port-forward in wardensec outside break glass, in a policy of its own", () => {
    expect(connect.spec.matchConstraints).toEqual({
      namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": "wardensec" } },
      resourceRules: [
        {
          apiGroups: [""],
          apiVersions: ["v1"],
          operations: ["CONNECT"],
          scope: "Namespaced",
          resources: ["pods/exec", "pods/attach", "pods/portforward"],
        },
      ],
    });
    expect(connect.spec.validations.map((v) => v.expression)).toEqual([
      "request.userInfo.groups.exists(g, g == 'wardensec-breakglass')",
    ]);
  });

  it("holds the images policy in the design's exact form (3.15.1)", () => {
    expect(images.spec.matchConstraints).toEqual({
      namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": "wardensec" } },
      resourceRules: [
        {
          apiGroups: [""],
          apiVersions: ["v1"],
          operations: ["CREATE", "UPDATE"],
          scope: "Namespaced",
          resources: ["pods", "pods/ephemeralcontainers"],
        },
        {
          apiGroups: ["batch"],
          apiVersions: ["v1"],
          operations: ["CREATE", "UPDATE"],
          scope: "Namespaced",
          resources: ["cronjobs", "jobs"],
        },
        {
          apiGroups: ["apps"],
          apiVersions: ["v1"],
          operations: ["CREATE", "UPDATE"],
          scope: "Namespaced",
          resources: ["deployments", "replicasets", "statefulsets", "daemonsets"],
        },
      ],
    });
    const iv = (name: string) => flat(images.spec.variables.find((v) => v.name === name)?.expression ?? "");
    expect(images.spec.variables.map((v) => v.name)).toEqual([
      "generations",
      "selection",
      "current",
      "leaving",
      "scanner",
      "stateValid",
      "bySa",
      "spec",
      "allowed",
      "images",
      "oldImages",
    ]);
    expect(iv("bySa")).toBe(JSON.stringify(values.admission.allowedImageRefsBySa));
    expect(iv("spec")).toBe(
      "object.kind == 'Pod' ? object.spec : object.kind == 'CronJob' ? object.spec.jobTemplate.spec.template.spec : object.spec.template.spec",
    );
    expect(iv("allowed")).toContain(
      "variables.scanner in variables.generations ? variables.generations[variables.scanner]['wardensec']",
    );
    expect(iv("images")).toBe(
      "variables.spec.containers.map(c, c.image) + " +
        "(has(variables.spec.initContainers) ? variables.spec.initContainers.map(c, c.image) : []) + " +
        "(has(variables.spec.ephemeralContainers) ? variables.spec.ephemeralContainers.map(c, c.image) : [])",
    );
    expect(iv("oldImages")).toBe(
      "request.operation == 'UPDATE' && object.kind == 'Pod' ? " +
        "oldObject.spec.containers.map(c, c.image) + " +
        "(has(oldObject.spec.initContainers) ? oldObject.spec.initContainers.map(c, c.image) : []) + " +
        "(has(oldObject.spec.ephemeralContainers) ? oldObject.spec.ephemeralContainers.map(c, c.image) : []) : []",
    );
    expect(images.spec.validations).toEqual([
      {
        // a ReplicaSet update that leaves its pod template as stored (the controller's scale-down) and a Pod update
        // that leaves its images as stored (the Job controller's finalizer removal) are admitted.
        expression:
          "(request.operation == 'UPDATE' && object.kind == 'ReplicaSet' && dyn(object.spec).template == dyn(oldObject.spec).template) || " +
          "(request.operation == 'UPDATE' && object.kind == 'Pod' && variables.images == variables.oldImages) || " +
          "variables.images.all(i, i in variables.allowed)",
        reason: "Forbidden",
        message:
          "wardensec-images: every container in namespace wardensec must use an image of the applied signed release (run: warden status)",
        messageExpression:
          '"wardensec-images: every container in namespace wardensec must use an image of the applied signed release (run: warden status). Request for " + request.kind.kind + (request.name == "" ? "" : " " + request.name) + " by " + request.userInfo.username + "."',
      },
      {
        expression:
          "object.kind == 'Pod' || ((!has(variables.spec.priorityClassName) || variables.spec.priorityClassName == '') && (!has(variables.spec.priority) || variables.spec.priority == 0))",
        reason: "Forbidden",
        message: "Warden workload templates must use ordinary cluster priority.",
        messageExpression:
          '"Warden workload templates must use ordinary cluster priority. Request for " + request.kind.kind + (request.name == "" ? "" : " " + request.name) + " by " + request.userInfo.username + "."',
      },
    ]);
  });

  it("reads images and never commands, so every entry point of the one image (obs and relay too) is admitted alike", () => {
    expect(JSON.stringify(images.spec)).not.toMatch(/\.command|\.args/);
  });

  it("lets the scanner shape alone mount the ember Secret, as the kustomize copy does", () => {
    expect(gvar("podSecrets")).toBe(
      "variables.podShape == 'scanner' ? ['wardensec-secrets', 'wardensec-embers', 'wardensec-push-staged'] : []",
    );
    expect(gvar("podSecrets")).toBe(variable("podSecrets"));
    expect(gholding("(!has(v.secret) || v.secret.secretName in variables.podSecrets)")).toHaveLength(1);
    expect(gholding("(!has(s.secret) || s.secret.name in variables.podSecrets)")).toHaveLength(1);
  });

  it("holds only the scanner's list to a reference the other ServiceAccounts' lists lack (the adoption lane)", () => {
    const bySa = JSON.parse(flat(gvar("bySa") ?? "{}")) as Record<string, string[]>;
    const adopted = new Set([...(bySa["wardensec-console"] ?? []), ...(bySa["wardensec-egress"] ?? [])]);
    expect((bySa.wardensec ?? []).filter((r) => !adopted.has(r))).toEqual([TARGET]);
  });
});

describe("the ember Secret is mountable by the scanner pod shape alone", () => {
  it("lists wardensec-embers among the scanner's Secrets, and no Secret for any other shape", () => {
    expect(variable("podSecrets")).toBe(
      "variables.podShape == 'scanner' ? ['wardensec-secrets', 'wardensec-embers', 'wardensec-push-staged'] : []",
    );
  });

  it("holds every secret volume and projected secret source of a wardensec pod to that list", () => {
    expect(holding("(!has(v.secret) || v.secret.secretName in variables.podSecrets)")).toHaveLength(1);
    expect(holding("(!has(s.secret) || s.secret.name in variables.podSecrets)")).toHaveLength(1);
  });
});
