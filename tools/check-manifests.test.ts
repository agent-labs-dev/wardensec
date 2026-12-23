import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { CLUSTERROLE_GROUPS } from "../src/collectors/k8s/discovery.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { parseTemplate } from "./cfn.js";
import { chartIssues, main, repoIssues } from "./check-manifests.js";
import { type K8sDoc, POD_IDENTITY_ACCOUNTS, podIdentityIssues, ROOT } from "./manifests.js";

const tmp = makeTempDir("warden-check-manifests-");
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

// The chart under a fresh root: nothing touches the repo.
function scratchRoot(name: string): string {
  const root = join(tmp, name);
  cpSync(join(ROOT, "charts"), join(root, "charts"), { recursive: true });
  return root;
}

// This suite's subject changed: the kustomize tree, its values file and an estate's rendered overlay are deleted, so
// the gate holds the chart alone and refuses a deploy/ that comes back. The overlay's own cases (its drift, its blocked
// directories, its two-region proxy render, its guard's image pin) went with it; the chart's counterparts are the to
// suites below.
describe("check-manifests", () => {
  it("the shipped repository has no issues and the CLI exits 0", { timeout: 30_000 }, () => {
    expect(repoIssues()).toEqual([]);
    let out = "";
    expect(
      main([], (s) => {
        out += s;
      }),
    ).toBe(0);
    expect(out).toBe("0 issue(s)\n");
  });

  it("refuses a deploy/ that comes back beside the chart", () => {
    const root = scratchRoot("deploy-back");
    mkdirSync(join(root, "deploy"));
    writeFileSync(join(root, "deploy", "kustomization.yaml"), "resources: []\n");
    expect(repoIssues(root)).toEqual([
      "deploy/: the kustomize tree is retired; the chart under charts/wardensec is the one delivery",
    ]);
  });

  it("the CLI refuses an unknown flag, the retired --values and --overlay among them", () => {
    for (const flag of ["--nope", "--values", "--overlay", "--write-policy-configmap"])
      expect(() => main([flag], () => undefined), flag).toThrow(/unknown argument/);
  });
});

// The service account mapping (authority-and-license.md 3.4). Two ServiceAccounts take an AWS identity from
// the hub stack's Pod Identity associations: the scanner's and the console's. The console's role is Wardensec-Console,
// inside the guard's protected names, and that association is the only way to it. An IRSA annotation on either account
// would be a second identity beside the one the hub grants, governed by nothing the hub template says, so a chart that
// carries one is refused (check-manifests runs podIdentityIssues over its render).
describe("the ServiceAccounts the hub maps to its roles", () => {
  type Obj = Record<string, unknown>;
  const load = (name: string) =>
    parseTemplate(readFileSync(join(ROOT, "infra", "cloudformation", name), "utf8")).Resources as Record<string, Obj>;
  const resources = load("wardensec-hub.yaml");
  const administrator = load("wardensec-base-sign-in.yaml");

  it("maps exactly the scanner's and the console's accounts, each to the role of its fixed name, and the role trusts that account alone", () => {
    const mapped: Record<string, string> = {};
    for (const r of Object.values(resources)) expect(r.Type).not.toBe("AWS::EKS::PodIdentityAssociation");
    for (const r of Object.values(administrator)) {
      if (r.Type !== "AWS::EKS::PodIdentityAssociation") continue;
      const p = r.Properties as Obj;
      expect(p.Namespace).toBe("wardensec");
      expect(p.Tags).toBeUndefined();
      // The pod role is the association's role; the attested hub role, its target, is the identity the pods use.
      const name = /:role\/(Wardensec-[A-Za-z-]+)"?$/.exec(String((p.TargetRoleArn as Obj)["Fn::Sub"]))?.[1];
      const role = Object.values(resources).find(
        (x) => x.Type === "AWS::IAM::Role" && (x.Properties as Obj).RoleName === name,
      )?.Properties as Obj;
      mapped[String(p.ServiceAccount)] = String(role.RoleName);
      const trust = JSON.stringify(role.AssumeRolePolicyDocument);
      expect(trust).toContain('"aws:PrincipalTag/eks-cluster-arn"');
      expect(trust).toContain(`"aws:PrincipalTag/kubernetes-service-account":"${String(p.ServiceAccount)}"`);
      expect(trust).toContain(`role/wardensec-pod-${p.ServiceAccount === "wardensec" ? "scanner" : "console"}`);
      expect(trust).toContain(`"aws:PrincipalTag/kubernetes-namespace":"wardensec"`);
      expect(trust).not.toMatch(/aws:RequestTag\/(eks-cluster-arn|kubernetes-)/);
    }
    expect(mapped).toEqual(POD_IDENTITY_ACCOUNTS);
    expect(POD_IDENTITY_ACCOUNTS["wardensec-console"]).toBe("Wardensec-Console");
  });

  it("the chart's ServiceAccounts carry no IRSA role, and a Pod Identity account that gains one is named", () => {
    const chart = readChart(join(ROOT, "charts", "wardensec"));
    const objects = renderChart(chart, chartValues(chart)).objects as K8sDoc[];
    expect(podIdentityIssues("charts/wardensec", objects)).toEqual([]);
    for (const [account, role] of [
      ["wardensec-console", "wardensec-console"],
      ["wardensec-console", "Wardensec-Console"],
      ["wardensec", "Wardensec-Hub-ReadOnly"],
    ] as const) {
      const changed = objects.map((o) =>
        o.kind === "ServiceAccount" && o.metadata?.name === account
          ? {
              ...o,
              metadata: {
                ...o.metadata,
                annotations: { "eks.amazonaws.com/role-arn": `arn:aws:iam::000000000000:role/${role}` },
              },
            }
          : o,
      );
      expect(podIdentityIssues("charts/wardensec", changed), `${account} -> ${role}`).toContain(
        `charts/wardensec: ServiceAccount wardensec/${account} takes its AWS identity from the administrator's Pod Identity association to ${POD_IDENTITY_ACCOUNTS[account]}; an eks.amazonaws.com/role-arn annotation would be a second identity`,
      );
    }
    const without = objects.filter((o) => !(o.kind === "ServiceAccount" && o.metadata?.name === "wardensec-console"));
    expect(podIdentityIssues("charts/wardensec", without)).toContain(
      "charts/wardensec: ServiceAccount wardensec/wardensec-console is missing: the administrator's Pod Identity association to Wardensec-Console names it",
    );
  });
});

// The chart's part-1 objects, read from the templates themselves. Control lines (`{{-
// if }}`, `{{- range }}`, `{{- end }}`) are dropped and every other action becomes `$V(<expr>)`, so the YAML parses and
// the value each field comes from stays visible.
const TEMPLATES = join(ROOT, "charts", "wardensec", "templates");
type Doc = Record<string, unknown> & {
  kind: string;
  metadata: {
    name: string;
    namespace?: string;
    labels?: Record<string, string>;
    annotations?: Record<string, string>;
  };
};
function staticDocs(file: string): Doc[] {
  const text = readFileSync(join(TEMPLATES, file), "utf8")
    .split("\n")
    .filter((l) => !/^\s*\{\{-?\s*(if|else|end|range)\b/.test(l))
    .join("\n")
    .replaceAll(/\{\{-?\s*(.*?)\s*-?\}\}/g, (_m, e: string) => `$V(${e.replaceAll(/\.Values\.|\s/g, "")})`);
  return parseAllDocuments(text)
    .map((d) => d.toJS() as Doc | null)
    .filter((d): d is Doc => d !== null);
}
describe("the chart, part 1 (D-K1)", () => {
  const all = () =>
    ["namespace.yaml", "serviceaccounts.yaml", "networkpolicy.yaml", "config.yaml", "release.yaml"].flatMap((f) =>
      staticDocs(f).map((d) => ({ file: f, doc: d })),
    );

  it("holds exactly these kinds and names", () => {
    expect(all().map(({ file, doc }) => `${file} ${doc.kind} ${doc.metadata.name}`)).toEqual([
      "namespace.yaml Namespace wardensec",
      "serviceaccounts.yaml ServiceAccount wardensec",
      "serviceaccounts.yaml ServiceAccount wardensec-console",
      "serviceaccounts.yaml ServiceAccount wardensec-egress",
      "serviceaccounts.yaml ServiceAccount default",
      "serviceaccounts.yaml ServiceAccount wardensec-secrets-reader",
      "networkpolicy.yaml NetworkPolicy wardensec-default-deny",
      "networkpolicy.yaml NetworkPolicy wardensec-scanner",
      "networkpolicy.yaml NetworkPolicy wardensec-lane",
      "networkpolicy.yaml NetworkPolicy wardensec-preview",
      "networkpolicy.yaml NetworkPolicy wardensec-console",
      "networkpolicy.yaml NetworkPolicy wardensec-egress",
      "config.yaml ConfigMap wardensec-config-$V(configMaps.config.sha16)",
      "config.yaml ConfigMap wardensec-log-config-$V(configMaps.logConfig.sha16)",
      "config.yaml ConfigMap wardensec-egress-config-$V(configMaps.egressConfig.sha16)",
      "release.yaml ConfigMap wardensec-release-$V(release.sha16)",
    ]);
  });

  it("every namespaced object is in wardensec; the namespace is PSA restricted and carries the delivery mode", () => {
    for (const { doc } of all()) if (doc.kind !== "Namespace") expect(doc.metadata.namespace).toBe("wardensec");
    const ns = staticDocs("namespace.yaml")[0] as Doc;
    expect(ns.metadata.labels).toMatchObject({
      "pod-security.kubernetes.io/enforce": "restricted",
      "pod-security.kubernetes.io/warn": "restricted",
      "pod-security.kubernetes.io/audit": "restricted",
      "wardensec.ai/delivery": "$V(install.delivery|quote)",
    });
  });

  it("every ConfigMap is immutable and named by the 16-hex digest of the very data it carries", () => {
    const cms = all().filter(({ doc }) => doc.kind === "ConfigMap");
    expect(cms).toHaveLength(4);
    for (const { doc } of cms) {
      expect(doc.immutable).toBe(true);
      const m = /^wardensec-[a-z-]+-\$V\(([A-Za-z.]+)\.sha16\)$/.exec(doc.metadata.name);
      expect(m, doc.metadata.name).not.toBeNull();
      expect(doc.data).toBe(`$V(${(m as RegExpExecArray)[1]}.data|toJson)`);
    }
  });

  it("no account mounts a token, there is no signer, and only the secrets reader carries an IRSA role", () => {
    const accounts = all().filter(({ doc }) => doc.kind === "ServiceAccount");
    expect(accounts).toHaveLength(5);
    for (const { doc } of accounts) {
      expect(doc.automountServiceAccountToken, doc.metadata.name).toBe(false);
      expect(doc.metadata.name).not.toMatch(/signer/);
      const irsa = doc.metadata.annotations?.["eks.amazonaws.com/role-arn"];
      expect(irsa !== undefined, doc.metadata.name).toBe(doc.metadata.name === "wardensec-secrets-reader");
    }
  });

  it("the namespace defaults to deny and every pod shape's policy governs both directions", () => {
    const nps = staticDocs("networkpolicy.yaml") as (Doc & { spec: Record<string, unknown> })[];
    expect(nps[0]?.spec).toEqual({ podSelector: {}, policyTypes: ["Ingress", "Egress"] });
    for (const np of nps) expect(np.spec.policyTypes).toEqual(["Ingress", "Egress"]);
    expect(JSON.stringify(nps)).not.toMatch(/signer/);
  });
});

// the chart, complete. Four entry points (scan, console, egress, setup), and fifth,
// `lane`: no workload runs
// the signer, the scanner's CronJobs run the default entry point (scan, or its selftest), the console runs `console`.
describe("the chart, part 2 (D-K2)", () => {
  const FILES = readdirSync(TEMPLATES)
    .filter((f) => f.endsWith(".yaml"))
    .sort();
  type Container = { name: string; image: string; args: string[]; securityContext: Record<string, unknown> };
  type PodSpec = Record<string, unknown> & {
    containers: Container[];
    volumes: { name: string; configMap?: { name: string } }[];
  };
  const docs = () => FILES.flatMap((f) => staticDocs(f).map((d) => ({ file: f, doc: d })));
  function podSpec(d: Doc): PodSpec | undefined {
    type Tree = { [k: string]: Tree | undefined };
    const spec = d.spec as Tree | undefined;
    if (d.kind === "CronJob") return spec?.jobTemplate?.spec?.template?.spec as PodSpec | undefined;
    if (d.kind === "Deployment") return spec?.template?.spec as PodSpec | undefined;
    return undefined;
  }
  const workloads = () =>
    docs().flatMap(({ doc }) => {
      const p = podSpec(doc);
      return p === undefined ? [] : [{ name: doc.metadata.name, kind: doc.kind, pod: p }];
    });
  const entry = (c: Container) => c.args.slice(c.args.indexOf("/app/dist/main.js") + 1);

  it("holds exactly these files and kinds, and nothing named for the signer", () => {
    expect(FILES).toEqual([
      "admission-guard.yaml",
      "admission-images.yaml",
      "admission-namespace.yaml",
      "admission-shared.yaml",
      "config.yaml",
      "console.yaml",
      "cronjobs.yaml",
      "defend.yaml",
      "egress.yaml",
      "externalsecret.yaml",
      "lane.yaml",
      "namespace.yaml",
      "networkpolicy.yaml",
      "pdb.yaml",
      "preview.yaml",
      "rbac.yaml",
      "release.yaml",
      "resourcequota.yaml",
      "secretstore.yaml",
      "serviceaccounts.yaml",
      "services.yaml",
      "targetgroupbinding.yaml",
    ]);
    expect(readdirSync(TEMPLATES).filter((f) => !f.endsWith(".yaml"))).toEqual(["NOTES.txt"]);
    const kinds = docs().map(({ doc }) => `${doc.kind} ${doc.metadata.name}`);
    expect(kinds.filter((k) => !/^(ConfigMap|NetworkPolicy|ServiceAccount|Namespace) /.test(k))).toEqual([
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
      "Deployment wardensec-console",
      "CronJob wardensec",
      "ValidatingAdmissionPolicy wardensec-defend-guard",
      "ValidatingAdmissionPolicyBinding wardensec-defend-guard",
      "ClusterRole wardensec-defend",
      "ClusterRoleBinding wardensec-defend",
      // the egress proxy, the release image's `egress` entry point.
      "Deployment wardensec-egress",
      "ExternalSecret wardensec-secrets",
      // the decoys' identifiers, for the scanner alone.
      "ExternalSecret wardensec-embers",
      // the push step's staged values, for the scanner alone.
      "ExternalSecret wardensec-push-staged",
      "Deployment wardensec-lane",
      "PodDisruptionBudget wardensec-console",
      "PodDisruptionBudget wardensec-egress",
      "Deployment wardensec-preview",
      "ClusterRole wardensec-gate",
      "ClusterRoleBinding wardensec-gate",
      "ClusterRoleBinding wardensec-breakglass",
      "Role gate",
      "RoleBinding gate",
      "ClusterRole wardensec-retire",
      "ClusterRoleBinding wardensec-retire",
      "Role retire",
      "RoleBinding retire",
      "ClusterRole wardensec-installer-read",
      "ClusterRoleBinding wardensec-installer-read",
      "Role installer-read",
      "RoleBinding installer-read",
      "Role scanner-runs",
      "RoleBinding scanner-runs",
      "ClusterRole wardensec-reader",
      "ClusterRoleBinding wardensec-reader",
      "Role console-reads",
      "RoleBinding console-reads",
      "ResourceQuota wardensec",
      "SecretStore wardensec-sm",
      "Service wardensec-console",
      "Service wardensec-egress",
      "TargetGroupBinding wardensec-console",
    ]);
    expect(JSON.stringify(docs())).not.toMatch(/signer/i);
  });

  it("every workload runs one of the four entry points, from the one image by digest", () => {
    const seen = workloads().map(({ name, pod }) => {
      expect(pod.containers).toHaveLength(1);
      const c = pod.containers[0] as Container;
      expect(c.image, name).toBe("$V(image.ref|quote)");
      return `${name} ${entry(c).join(" ") || "scan"}`;
    });
    // one CronJob runs the due list (the log profile and the self-test included). The lane Deployment
    // runs the fifth entry point, `lane`.
    // the preview Deployment runs the sixth, `preview`.
    expect(seen).toEqual([
      "wardensec-console console",
      "wardensec scan",
      "wardensec-egress egress",
      "wardensec-lane lane",
      "wardensec-preview preview --watch",
    ]);
    for (const s of seen)
      expect(["scan", "console", "egress", "setup", "selftest", "lane", "preview"]).toContain(s.split(" ")[1]);
  });

  it("the one CronJob, and only it, may read the cgroup memory limit", () => {
    const flag = "--allow-fs-read=/sys/fs/cgroup/memory.max";
    const has = workloads()
      .filter(({ pod }) => (pod.containers[0] as Container).args.includes(flag))
      .map(({ name }) => name);
    expect(has).toEqual(["wardensec"]);
  });

  it("every pod mounts its config by the hashed name, the CronJob the log profile's beside it, and no policy ConfigMap", () => {
    const cms = workloads().map(({ name, pod }) => [
      name,
      pod.volumes.flatMap((v) => (v.configMap === undefined ? [] : [v.configMap.name])),
    ]);
    expect(Object.fromEntries(cms)).toEqual({
      "wardensec-console": ["wardensec-config-$V(configMaps.config.sha16)"],
      wardensec: [
        "wardensec-config-$V(configMaps.config.sha16)",
        "wardensec-log-config-$V(configMaps.logConfig.sha16)",
      ],
      "wardensec-egress": ["wardensec-egress-config-$V(configMaps.egressConfig.sha16)"],
      "wardensec-lane": ["wardensec-config-$V(configMaps.config.sha16)"],
      "wardensec-preview": ["wardensec-config-$V(configMaps.config.sha16)"],
    });
    expect(JSON.stringify(docs())).not.toMatch(/WARDEN_POLICY_DIR|wardensec-policy/);
  });

  it("every pod is restricted: no token automount, no host namespaces, non-root, read-only root, no privilege", () => {
    for (const { name, pod } of workloads()) {
      expect(pod.automountServiceAccountToken, name).toBe(false);
      expect([pod.hostNetwork, pod.hostPID, pod.hostIPC], name).toEqual([false, false, false]);
      expect(pod.securityContext, name).toMatchObject({
        runAsNonRoot: true,
        seccompProfile: { type: "RuntimeDefault" },
      });
      expect((pod.containers[0] as Container).securityContext, name).toEqual({
        allowPrivilegeEscalation: false,
        readOnlyRootFilesystem: true,
        privileged: false,
        capabilities: { drop: ["ALL"] },
        runAsNonRoot: true,
        seccompProfile: { type: "RuntimeDefault" },
      });
    }
  });

  // The image declares /tmp a volume (Dockerfile; ECS Fargate needs it). On EKS a runtime may give a declared volume a
  // directory of its own on the node's disk, writable whatever readOnlyRootFilesystem says. Every pod mounts its own
  // memory-backed, size-capped emptyDir at /tmp, which stands over the image's, so the declaration changes nothing here:
  // writable where Node's flags let the entry point write /tmp, read-only for the egress proxy, which writes nothing.
  it("every pod mounts its own capped memory emptyDir at /tmp, writable only where its flags write /tmp", () => {
    type Mount = { name: string; mountPath: string; readOnly?: boolean };
    type Volume = { name: string; emptyDir?: { medium?: string; sizeLimit?: string } };
    const tmps = workloads().map(({ name, pod }) => {
      const c = pod.containers[0] as Container & { volumeMounts?: Mount[] };
      const mounts = (c.volumeMounts ?? []).filter((m) => m.mountPath === "/tmp" || m.mountPath.startsWith("/tmp/"));
      expect(mounts, name).toHaveLength(1);
      const mount = mounts[0] as Mount;
      expect(mount.mountPath, name).toBe("/tmp");
      const volume = (pod.volumes as Volume[]).find((v) => v.name === mount.name);
      expect(volume?.emptyDir?.medium, name).toBe("Memory");
      expect(volume?.emptyDir?.sizeLimit, name).toMatch(/^\d+Mi$/);
      expect(Object.keys(volume ?? {}).sort(), name).toEqual(["emptyDir", "name"]);
      const writes = c.args.includes("--allow-fs-write=/tmp");
      expect(mount.readOnly === true, name).toBe(!writes);
      return [name, writes ? "rw" : "ro"];
    });
    expect(Object.fromEntries(tmps)).toEqual({
      "wardensec-console": "rw",
      wardensec: "rw",
      "wardensec-egress": "ro",
      "wardensec-lane": "rw",
      "wardensec-preview": "rw",
    });
  });

  // The egress pod is the release image's `egress` entry point. It alone reaches outside hosts
  // directly, so it carries no proxy variable and no env-proxy flag; every other pod sends through Service
  // wardensec-egress on 3128. It mounts its allowlist by the hashed name, is told that same address to check the mount
  // against (PROXY_ALLOWLIST_DRIFT), and mounts no Secret and no token: it holds nothing to steal.
  type Env = { name: string; value?: string; valueFrom?: unknown };
  const envOf = (pod: PodSpec) => ((pod.containers[0] as Container & { env?: Env[] }).env ?? []) as Env[];
  const PROXY = "http://wardensec-egress.wardensec.svc.cluster.local:3128";

  it("the egress pod runs `egress` on its allowlist alone, reaches out directly, and holds no Secret or token", () => {
    const egress = workloads().find((w) => w.name === "wardensec-egress");
    expect(egress?.kind).toBe("Deployment");
    const pod = egress?.pod as PodSpec;
    const c = pod.containers[0] as Container & {
      ports?: { name: string; containerPort: number }[];
      volumeMounts?: { name: string; mountPath: string; readOnly?: boolean }[];
    };
    expect(pod.serviceAccountName).toBe("wardensec-egress");
    expect(entry(c)).toEqual(["egress"]);
    expect(c.args).not.toContain("--use-env-proxy");
    expect(c.args.filter((a) => a.startsWith("--allow-fs-"))).toEqual([
      "--allow-fs-read=/app",
      "--allow-fs-read=/etc/wardensec-egress",
    ]);
    expect(envOf(pod).map((e) => e.name)).not.toContain("HTTPS_PROXY");
    expect(envOf(pod).find((e) => e.name === "WARDEN_EGRESS_CONFIG_SHA16")?.value).toBe(
      "$V(configMaps.egressConfig.sha16|quote)",
    );
    expect(envOf(pod).every((e) => e.valueFrom === undefined)).toBe(true);
    expect(c.ports).toEqual([{ name: "proxy", containerPort: 3128, protocol: "TCP" }]);
    expect(c.volumeMounts).toEqual([
      { name: "allowlist", mountPath: "/etc/wardensec-egress", readOnly: true },
      { name: "tmp", mountPath: "/tmp", readOnly: true },
    ]);
    expect(JSON.stringify(pod.volumes)).not.toMatch(/secret|serviceAccountToken|projected/i);
  });

  it("every other pod sends through the egress Service, and nothing else names a proxy", () => {
    for (const { name, pod } of workloads()) {
      if (name === "wardensec-egress") continue;
      const proxy = envOf(pod).filter((e) => /_PROXY$/i.test(e.name) && e.name !== "NO_PROXY");
      expect(proxy, name).toEqual([{ name: "HTTPS_PROXY", value: PROXY }]);
      expect((pod.containers[0] as Container).args, name).toContain("--use-env-proxy");
    }
  });
});

// The scanner's cluster read and the console's one grant, ported from the retired
// overlay's clusterrole.yaml, clusterrolebinding.yaml and console-reads.yaml. The reader is held to the guard's rule
// (get and list only, no Secret, no subresource, no core-group wildcard, no API-group wildcard, no aggregation) and to
// the groups the discovery collector reads under it; the gate's hands may create, update and bind each by name, the
// retire deletes them, and the installers read them.
describe("the scanner's reader and the console's reads", () => {
  type Rule = {
    apiGroups?: string[];
    resources?: string[];
    resourceNames?: string[];
    nonResourceURLs?: string[];
    verbs: string[];
  };
  type RbacObj = {
    kind: string;
    metadata: { name: string; namespace?: string };
    rules?: Rule[];
    aggregationRule?: unknown;
    roleRef?: { apiGroup: string; kind: string; name: string };
    subjects?: { kind: string; name: string; namespace?: string }[];
  };
  const chart = readChart(join(ROOT, "charts", "wardensec"));
  const objects = renderChart(chart, chartValues(chart)).objects as RbacObj[];
  const find = (kind: string, name: string) => {
    const o = objects.filter((x) => x.kind === kind && x.metadata.name === name);
    expect(o, `${kind} ${name}`).toHaveLength(1);
    return o[0] as RbacObj;
  };

  it("renders ClusterRole wardensec-reader within the guard's rule, reading exactly the discovery collector's groups", () => {
    const reader = find("ClusterRole", "wardensec-reader");
    expect(reader.aggregationRule).toBeUndefined();
    const rules = reader.rules ?? [];
    for (const r of rules) {
      expect(
        r.verbs.every((v) => v === "get" || v === "list"),
        JSON.stringify(r),
      ).toBe(true);
      expect(r.resources ?? []).not.toContain("secrets");
      expect((r.resources ?? []).filter((x) => x.includes("/"))).toEqual([]);
      expect(r.resources ?? []).not.toContain("*");
      expect(r.apiGroups ?? []).not.toContain("*");
      expect(r.resourceNames).toBeUndefined();
    }
    const core = rules.filter((r) => (r.apiGroups ?? []).includes(""));
    expect(core).toHaveLength(1);
    expect(core[0]?.apiGroups).toEqual([""]);
    const grouped = rules
      .filter((r) => r.apiGroups !== undefined && !r.apiGroups.includes(""))
      .flatMap((r) => {
        expect(r.resources?.length).toBeGreaterThan(0);
        return r.apiGroups as string[];
      });
    expect(grouped).toEqual([...CLUSTERROLE_GROUPS]);
    const urls = rules.filter((r) => r.nonResourceURLs !== undefined);
    expect(urls.flatMap((r) => r.verbs)).toEqual(["get"]);
  });

  it("binds wardensec-reader to the scanner's ServiceAccount alone", () => {
    const binding = find("ClusterRoleBinding", "wardensec-reader");
    expect(binding.roleRef).toEqual({
      apiGroup: "rbac.authorization.k8s.io",
      kind: "ClusterRole",
      name: "wardensec-reader",
    });
    expect(binding.subjects).toEqual([{ kind: "ServiceAccount", name: "wardensec", namespace: "wardensec" }]);
  });

  it("renders Role console-reads as exactly the guard's two rules, bound to the console alone", () => {
    const role = find("Role", "console-reads");
    expect(role.metadata.namespace).toBe("wardensec");
    expect(role.rules).toEqual([
      { apiGroups: ["batch"], resources: ["jobs"], verbs: ["get", "list"] },
      { apiGroups: ["batch"], resources: ["cronjobs"], resourceNames: ["wardensec"], verbs: ["get"] },
    ]);
    expect(objects.some((o) => o.kind === "CronJob" && o.metadata.name === "wardensec")).toBe(true);
    const binding = find("RoleBinding", "console-reads");
    expect(binding.metadata.namespace).toBe("wardensec");
    expect(binding.roleRef).toEqual({ apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "console-reads" });
    expect(binding.subjects).toEqual([{ kind: "ServiceAccount", name: "wardensec-console", namespace: "wardensec" }]);
  });

  it("lets the gate read both by name only, the retire read them and the installers read them", () => {
    const named = (kind: string, name: string, resource: string, object: string) =>
      [
        ...new Set(
          (find(kind, name).rules ?? [])
            .filter((r) => (r.resources ?? []).includes(resource) && (r.resourceNames ?? []).includes(object))
            .flatMap((r) => r.verbs),
        ),
      ].sort();
    // The cluster administrator's manifest creates and binds them; the gate holds no write, bind or escalate.
    expect(named("ClusterRole", "wardensec-gate", "clusterroles", "wardensec-reader")).toEqual(["get", "list"]);
    expect(named("ClusterRole", "wardensec-gate", "clusterrolebindings", "wardensec-reader")).toEqual(["get", "list"]);
    expect(
      (find("Role", "gate").rules ?? []).filter((r) =>
        (r.resources ?? []).some((x) => x === "roles" || x === "rolebindings"),
      ),
    ).toEqual([
      { apiGroups: ["rbac.authorization.k8s.io"], resources: ["roles", "rolebindings"], verbs: ["get", "list"] },
    ]);
    for (const resource of ["clusterroles", "clusterrolebindings"]) {
      expect(named("ClusterRole", "wardensec-retire", resource, "wardensec-reader")).toEqual(["get"]);
      expect(named("ClusterRole", "wardensec-installer-read", resource, "wardensec-reader")).toEqual(["get", "list"]);
    }
  });
});

// npm run check:manifests holds the chart to the subset and to its own content addresses.
describe("check-manifests over the chart (D-K3)", () => {
  it("names a template outside the subset, a stale content address and a mount of a ConfigMap the chart lacks", {
    timeout: 30_000,
  }, () => {
    expect(chartIssues(ROOT)).toEqual([]);
    const lint = scratchRoot("chart-lint");
    const ns = join(lint, "charts", "wardensec", "templates", "namespace.yaml");
    writeFileSync(ns, `${readFileSync(ns, "utf8")}# {{ lookup "v1" "Secret" "wardensec" "x" }}\n`);
    expect(repoIssues(lint)).toEqual([
      'charts/wardensec/templates/namespace.yaml: action not in the subset: {{ lookup "v1" "Secret" "wardensec" "x" }}',
    ]);
    const stale = scratchRoot("chart-stale");
    const values = join(stale, "charts", "wardensec", "values.yaml");
    writeFileSync(
      values,
      readFileSync(values, "utf8").replace("  data: {}\nadmission:", '  data: {"release.txt": "x"}\nadmission:'),
    );
    expect(chartIssues(stale)).toEqual([
      "charts/wardensec: values refused: values.release.sha16: not the digest of values.release.data",
    ]);
    const mount = scratchRoot("chart-mount");
    const cfg = join(mount, "charts", "wardensec", "templates", "config.yaml");
    writeFileSync(cfg, readFileSync(cfg, "utf8").replace("wardensec-log-config-{{", "wardensec-logs-config-{{"));
    expect(chartIssues(mount)).toEqual([
      "charts/wardensec: a pod mounts ConfigMap wardensec-log-config-44136fa355b3678a, which the chart does not render",
    ]);
  });
});
