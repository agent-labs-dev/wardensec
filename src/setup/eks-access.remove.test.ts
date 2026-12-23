import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { packChart } from "../../tools/release/chart-pack.js";
import type { HttpRequest } from "../awslite/http.js";
import { AwsError } from "../awslite/http.js";
import { AdmissionRefused, KubeDeleter } from "../gate/retire/kube.js";
import { KUBE_KINDS, type KubeRef, objectPath } from "../install/kube/address.js";
import { type KubeObject, refOf } from "../install/kube/client.js";
import { LEASE_NAME, LEASE_NAMESPACE } from "../lane/lease.js";
import { jsonAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { memoryIo } from "./__fixtures__/acts.js";
import { SdkError } from "./__fixtures__/sdk.js";
import { goAccount } from "./bootstrap/__fixtures__/go-account.js";
import {
  accessReceipts,
  bindBootstrapInstallId,
  checkBootstrapAccess,
  eksAccessFile,
  eksAccessManifest,
  eksAccessSha256,
  eksRemovalLines,
  LANE_LEASE,
  NamespaceCleanupStopped,
  removeEksAccess,
  seedIdentities,
} from "./eks-access.js";
import { captureNodeEntry, nodeEntryPlan, removeNodeEntry } from "./eks-reader.js";

// eks-access-remove after a finished uninstall, against a fake API server: what stays in namespace wardensec is the
// administrator's manifest and the live-event reader's Lease, which the lane creates at run time and nothing else
// removes.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const INSTALL = "abcdefgh";
const LEASE_PATH = "/apis/coordination.k8s.io/v1/namespaces/wardensec/leases/wardensec-lane";
const GROUPS = ["sg-00000000000000001", "sg-00000000000000002"] as const;

const { tgz, tgzSha256 } = packChart(join(ROOT, "charts", "wardensec"), 1);
const MANIFEST = eksAccessManifest(
  tgz,
  tgzSha256,
  INSTALL,
  "1.32",
  undefined,
  undefined,
  undefined,
  undefined,
  undefined,
  GROUPS,
  { account: "111122223333", nodeGroup: "wardensec" },
);

it("rechecks bootstrap UIDs without cross-namespace role reads only after the scoped installer takes over", async () => {
  const objects = [
    { apiVersion: "v1", kind: "ServiceAccount", metadata: { name: "worker", namespace: "wardensec" } },
    ...["Role", "RoleBinding"].flatMap((kind) => [
      {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind,
        metadata: { namespace: "kube-system", name: `wardensec-controller-read-${INSTALL}` },
      },
      {
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind,
        metadata: { namespace: "kube-node-lease", name: `wardensec-node-lease-${INSTALL}` },
      },
    ]),
  ];
  const manifest = objects.map((o) => JSON.stringify(o)).join("\n---\n");
  const receipts = accessReceipts("/test", "cluster", eksAccessSha256(manifest), memoryIo());
  receipts.offer();
  for (const [i, o] of objects.entries()) receipts.record(refOf(o), `uid-${i}`);
  const expected = seedIdentities(manifest, receipts) as string;
  const caller = {
    arn: "arn:aws:sts::111122223333:assumed-role/Wardensec-Installer/install",
    approved: true,
    installId: INSTALL,
    networkInstall: INSTALL,
  };
  const reads: string[] = [];
  const get = (ref: KubeRef) => {
    reads.push(ref.kind);
    if (ref.namespace !== "wardensec") return Promise.reject(new Error("GET Role was forbidden"));
    return Promise.resolve({
      apiVersion: "v1",
      kind: ref.kind,
      metadata: { name: ref.name, namespace: ref.namespace, uid: "uid-0" },
    });
  };
  expect(await checkBootstrapAccess(manifest, get, receipts, expected, caller)).toEqual({ state: "applied" });
  expect(reads).toEqual(["ServiceAccount"]);
  for (const overrides of [{ approved: false }, { arn: "administrator" }, { networkInstall: "different" }])
    expect(await checkBootstrapAccess(manifest, get, receipts, expected, { ...caller, ...overrides })).toEqual({
      state: "unread",
    });
  receipts.record(refOf(objects[1] as KubeObject), "replacement");
  expect(await checkBootstrapAccess(manifest, get, receipts, expected, caller)).toBeNull();
});

type Resource = { name: string; kind: string; namespaced: boolean; verbs: string[] };

function cluster(leaseLabels: Record<string, string> | null) {
  const store = new Map<string, KubeObject & { metadata: Record<string, unknown> }>();
  const uids = new Map<string, string>();
  let seq = 0;
  const put = (path: string, object: KubeObject) => {
    seq++;
    const metadata = { ...(object.metadata as Record<string, unknown>), uid: `uid-${seq}`, resourceVersion: `${seq}` };
    store.set(path, { ...object, metadata });
    return metadata.uid;
  };
  const key = (r: KubeRef) => `${r.kind}/${r.namespace ?? ""}/${r.name}`;
  for (const doc of parseAllDocuments(MANIFEST)) {
    const object = doc.toJS() as KubeObject;
    const ref = refOf(object);
    uids.set(key(ref), put(objectPath(ref), object));
  }
  if (leaseLabels !== null)
    put(LEASE_PATH, {
      apiVersion: "coordination.k8s.io/v1",
      kind: "Lease",
      metadata: { name: "wardensec-lane", namespace: "wardensec", labels: leaseLabels },
      spec: { leaseDurationSeconds: 15 },
    });

  const served = new Map<string, Resource[]>([["v1", []]]);
  const serve = (apiVersion: string, name: string, kind: string, namespaced: boolean) => {
    const list = served.get(apiVersion) ?? [];
    list.push({ name, kind, namespaced, verbs: ["get", "list", "delete"] });
    served.set(apiVersion, list);
  };
  for (const [kind, spec] of Object.entries(KUBE_KINDS)) serve(spec.apiVersion, spec.plural, kind, spec.namespaced);
  serve("coordination.k8s.io/v1", "leases", "Lease", true);

  const requests: { method: string; path: string; body: string }[] = [];
  const reply = (status: number, body: unknown) => ({ status, headers: {}, body: Buffer.from(JSON.stringify(body)) });
  const notFound = (path: string) => {
    const parts = path.split("/");
    return reply(404, {
      kind: "Status",
      reason: "NotFound",
      details: {
        name: parts.at(-1),
        kind: parts.at(-2),
        ...(path.startsWith("/apis/") ? { group: parts[2] } : {}),
      },
    });
  };
  const transport = async (req: HttpRequest) => {
    await Promise.resolve();
    requests.push({ method: req.method, path: req.path, body: req.body.toString("utf8") });
    if (req.method === "DELETE") {
      const held = store.get(req.path);
      if (!held) return notFound(req.path);
      const { preconditions } = JSON.parse(req.body.toString("utf8")) as {
        preconditions: { uid: string; resourceVersion: string };
      };
      if (preconditions.uid !== held.metadata.uid || preconditions.resourceVersion !== held.metadata.resourceVersion)
        return reply(409, { kind: "Status", reason: "Conflict" });
      store.delete(req.path);
      return reply(200, { kind: "Status", status: "Success" });
    }
    if (req.path === "/apis")
      return reply(200, {
        groups: [...served.keys()]
          .filter((v) => v.includes("/"))
          .map((groupVersion) => ({
            name: groupVersion.split("/")[0],
            versions: [{ groupVersion, version: groupVersion.split("/")[1] }],
          })),
      });
    const root = req.path === "/api/v1" ? "v1" : req.path.startsWith("/apis/") ? req.path.slice(6) : "";
    if (served.has(root)) return reply(200, { resources: served.get(root) });
    if (req.queryString.includes("limit=")) {
      const items = [...store.entries()]
        .filter(([path]) => path.startsWith(`${req.path}/`))
        .map(([, object]) => ({ metadata: object.metadata }));
      return reply(200, {
        apiVersion: "meta.k8s.io/v1",
        kind: "PartialObjectMetadataList",
        metadata: { resourceVersion: `${seq}` },
        items,
      });
    }
    const held = store.get(req.path);
    return held ? reply(200, held) : notFound(req.path);
  };
  const receipts = {
    offered: () => true,
    uid: (r: KubeRef) => uids.get(key(r)) ?? null,
  } as unknown as ReturnType<typeof accessReceipts>;
  return {
    store,
    requests,
    receipts,
    admin: new KubeDeleter({ transport, host: "fixture.invalid", token: async () => "t" }),
  };
}

const remove = (c: ReturnType<typeof cluster>) =>
  removeEksAccess(MANIFEST, eksAccessSha256(MANIFEST), c.receipts, c.admin, () => Promise.resolve());

describe("eks-access-remove after uninstall", () => {
  it("names the Lease the live-event reader takes", () => {
    expect([LEASE_NAMESPACE, LANE_LEASE]).toEqual(["wardensec", LEASE_NAME]);
  });

  it("removes the live-event reader's Lease, then the namespace and the cluster-wide grants", async () => {
    const c = cluster({ app: "wardensec-lane", "app.kubernetes.io/part-of": "wardensec" });
    const removed = await remove(c);
    expect(c.store.size).toBe(0);
    expect(removed.slice(0, 4)).toEqual([
      "ClusterRoleBinding/wardensec-defend",
      "ClusterRole/wardensec-defend",
      "ValidatingAdmissionPolicyBinding/wardensec-defend-guard",
      "ValidatingAdmissionPolicy/wardensec-defend-guard",
    ]);
    expect(removed).toEqual(expect.arrayContaining(["Namespace/wardensec", "ClusterRole/wardensec-gate"]));
    // The pod group's read is the manifest's own Role, removed with it.
    expect(removed).toEqual(
      expect.arrayContaining(["Role/wardensec/installer-network", "RoleBinding/wardensec/installer-network"]),
    );
    const leaseDeletes = c.requests.filter((r) => r.method === "DELETE" && r.path === LEASE_PATH);
    expect(leaseDeletes).toHaveLength(1);
    expect(JSON.parse(leaseDeletes[0]?.body ?? "{}")).toMatchObject({ preconditions: { uid: expect.any(String) } });
  });

  it("removes a Lease that names this install", async () => {
    const c = cluster({
      app: "wardensec-lane",
      "app.kubernetes.io/part-of": "wardensec",
      "wardensec.ai/install-id": INSTALL,
    });
    await remove(c);
    expect(c.store.size).toBe(0);
  });

  const guarded = (c: ReturnType<typeof cluster>, refuse: (ref: KubeRef) => AdmissionRefused | null) => ({
    get: (ref: KubeRef) => c.admin.get(ref),
    inventory: (namespace: string) => c.admin.inventory(namespace),
    lease: (namespace: string, name: string) => c.admin.lease(namespace, name),
    deleteLease: (...args: Parameters<KubeDeleter["deleteLease"]>) => c.admin.deleteLease(...args),
    deleteWithIdentity: async (ref: KubeRef, uid: string, version: string) => {
      const error = refuse(ref);
      if (error) throw error;
      return await c.admin.deleteWithIdentity(ref, uid, version);
    },
  });
  const removeWith = (c: ReturnType<typeof cluster>, client: ReturnType<typeof guarded>, pause: () => Promise<void>) =>
    removeEksAccess(MANIFEST, eksAccessSha256(MANIFEST), c.receipts, client, pause);
  const grant = (ref: KubeRef) => ref.kind === "ClusterRoleBinding" && ref.name === "wardensec-retire";

  it("waits out a guard the API server still enforces after its binding is gone", async () => {
    const c = cluster(null);
    let refusals = 0;
    let pauses = 0;
    const client = guarded(c, (ref) =>
      grant(ref) && refusals < 3 ? (refusals++, new AdmissionRefused("wardensec-guard-shared")) : null,
    );
    await removeWith(c, client, () => {
      pauses++;
      return Promise.resolve();
    });
    expect(c.store.size).toBe(0);
    expect([refusals, pauses]).toEqual([3, 3]);
  });

  it.each([
    ["a policy outside Warden", new AdmissionRefused(null), grant, 1],
    // The namespace's own policy still has its binding when the namespace's Roles go.
    [
      "a Warden policy that is still bound",
      new AdmissionRefused("wardensec-guard"),
      (ref: KubeRef) => ref.kind === "Role" && ref.namespace === "wardensec",
      1,
    ],
    ["a guard that never lets go", new AdmissionRefused("wardensec-guard-shared"), grant, 31],
  ] as const)("stops on the refusal of %s", async (_why, error, target, attempts) => {
    const c = cluster(null);
    let asked = 0;
    const client = guarded(c, (ref) => (target(ref) ? (asked++, error) : null));
    await expect(removeWith(c, client, () => Promise.resolve())).rejects.toBe(error);
    expect(asked).toBe(attempts);
    expect(c.store.size).toBeGreaterThan(0);
  });

  it("finishes when the lane never took its Lease", async () => {
    const c = cluster(null);
    await remove(c);
    expect(c.store.size).toBe(0);
  });

  it.each([
    [
      "another install",
      { app: "wardensec-lane", "app.kubernetes.io/part-of": "wardensec", "wardensec.ai/install-id": "zzzzzzzz" },
    ],
    ["no Warden labels", { app: "something-else" }],
  ])("keeps a Lease of %s and stops at the namespace, naming it", async (_why, labels) => {
    const c = cluster(labels);
    await expect(remove(c)).rejects.toThrow(NamespaceCleanupStopped);
    await expect(remove(cluster(labels))).rejects.toThrow("Lease.coordination.k8s.io/wardensec-lane");
    expect(c.store.has(LEASE_PATH)).toBe(true);
    expect(c.requests.some((r) => r.method === "DELETE" && r.path === LEASE_PATH)).toBe(false);
  });
});

const clusterArn = "arn:aws:eks:us-east-1:111122223333:cluster/demo";
const principalArn = "arn:aws:iam::111122223333:role/wardensec-node";
const accessEntryArn =
  "arn:aws:eks:us-east-1:111122223333:access-entry/demo/role/111122223333/wardensec-node/00000000-0000-4000-8000-000000000001";
const node = {
  principalArn,
  accessEntryArn,
  type: "EC2_LINUX",
  createdAt: new Date(2000),
  modifiedAt: new Date(2000),
  kubernetesGroups: [],
  username: null,
  tags: {},
};
const digest = eksAccessSha256(MANIFEST);
const absent = new AwsError("eks", "DescribeAccessEntry", "not_found", 404, "ResourceNotFoundException", null);
it.each([
  "present",
  "absent",
  "replaced",
  "denied",
  "wrong type",
  "role exists",
  "unread after",
  "pending",
  "lost race",
])("node access cleanup: %s", async (mode) => {
  const calls: string[] = [];
  const port = {
    async describeAccessEntry(name: string, principal: string) {
      await Promise.resolve();
      expect([name, principal]).toEqual(["demo", principalArn]);
      calls.push("read");
      if (mode === "denied" || (mode === "unread after" && calls.includes("delete"))) throw new Error("AccessDenied");
      if (mode === "absent" || (calls.includes("delete") && mode !== "pending")) throw absent;
      return {
        ...node,
        ...(mode === "replaced"
          ? { accessEntryArn: accessEntryArn + "2" }
          : mode === "wrong type"
            ? { type: "STANDARD" }
            : {}),
      };
    },
    async deleteAccessEntry(name: string, principal: string) {
      await Promise.resolve();
      expect([name, principal]).toEqual(["demo", principalArn]);
      calls.push("delete");
      if (mode === "lost race")
        throw new AwsError("eks", "DeleteAccessEntry", "not_found", 404, "ResourceNotFoundException", null);
      return true;
    },
  };
  const plan = nodeEntryPlan(clusterArn, digest, accessEntryArn);
  expect(plan.sha256).not.toBe(digest);
  expect(plan.line).toContain(principalArn);
  const result = removeNodeEntry(
    plan,
    port,
    async () => mode !== "role exists",
    () => Promise.resolve(),
  );
  if (mode === "present" || mode === "lost race" || mode === "absent") {
    await expect(result).resolves.toBe(mode === "present" ? "removed" : "absent");
    expect(calls).toEqual(mode === "absent" ? ["read"] : ["read", "delete", "read"]);
  } else {
    await expect(result).rejects.toThrow();
    expect(calls.includes("delete")).toBe(["pending", "unread after"].includes(mode));
  }
});

it("binds node cleanup to the creating stack, the manifest and the physical access entry", async () => {
  const stack = {
    id: "arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-cluster/00000000-0000-4000-8000-000000000002",
    name: "wardensec-cluster",
    createdAt: new Date(1000),
    lastUpdatedAt: null,
    status: "CREATE_COMPLETE",
    parameters: { InstallId: INSTALL, ClusterName: "demo", NodeRoleArn: "" },
    outputs: { NodeInstanceRoleArn: principalArn },
  };
  const port = {
    describeAccessEntry: () => Promise.resolve(node),
    deleteAccessEntry: () => Promise.reject(new Error("preview wrote")),
  };
  const plan = await captureNodeEntry(stack, INSTALL, clusterArn, digest, port);
  expect(plan).toEqual(nodeEntryPlan(clusterArn, digest, accessEntryArn));
  expect(plan?.sha256).not.toBe(nodeEntryPlan(clusterArn, eksAccessSha256("changed"), accessEntryArn).sha256);
  expect(plan?.sha256).not.toBe(nodeEntryPlan(clusterArn, digest, accessEntryArn + "2").sha256);
  for (const parameters of [
    { ...stack.parameters, NodeRoleArn: principalArn },
    { ...stack.parameters, InstallId: "other" },
    { ...stack.parameters, ClusterName: "other" },
  ])
    expect(await captureNodeEntry({ ...stack, parameters }, INSTALL, clusterArn, digest, port)).toBeNull();
  await expect(
    captureNodeEntry({ ...stack, createdAt: new Date(3000) }, INSTALL, clusterArn, digest, port),
  ).rejects.toThrow("attributed");
  expect(
    await captureNodeEntry(stack, INSTALL, clusterArn, digest, {
      ...port,
      describeAccessEntry: () => Promise.reject(absent),
    }),
  ).toBeNull();
});

it("dispatch removes the recorded node access entry and verifies absence through EKS", async () => {
  const h = goAccount(false, false, undefined, "eks", [], {
    dns: "route53-here",
    protected: true,
    wholeWalk: true,
    admittedEks: true,
    peerEdge: true,
  });
  try {
    const clusterName = "demo-cluster";
    const arn = clusterArn.replace("us-east-1", "eu-central-1").replace("/demo", "/" + clusterName);
    const entry = accessEntryArn.replace("us-east-1", "eu-central-1").replace("/demo/", "/" + clusterName + "/");
    const plan = nodeEntryPlan(arn, digest, entry);
    bindBootstrapInstallId(h.root, INSTALL);
    writeFileSync(join(h.root, eksAccessFile(INSTALL)), MANIFEST);
    const receipts = accessReceipts(h.root, arn, digest);
    receipts.offer();
    const c = cluster(null);
    for (const doc of parseAllDocuments(MANIFEST)) {
      const ref = refOf(doc.toJS() as KubeObject);
      const uid = c.receipts.uid(ref);
      if (uid) receipts.record(ref, uid);
    }
    writeFileSync(join(h.root, `eks-node-${digest}.json`), JSON.stringify({ clusterArn: arn, entryArn: entry }));
    h.wrapRead("iam:GetRole", (read) => (input) => {
      if (input.RoleName === "wardensec-node") throw new SdkError("NoSuchEntity", 404);
      return read?.(input);
    });
    const methods: string[] = [];
    const result = await h.run({
      eksAccess: "remove",
      sha: plan.sha256,
      accessCleanup: {
        eksAccessRemoval: () => c.admin,
        awsTransport: (req) => {
          methods.push(req.method);
          expect(decodeURIComponent(req.path)).toBe(`/clusters/${clusterName}/access-entries/${principalArn}`);
          if (req.method === "DELETE") return Promise.resolve(jsonAnswer({}));
          if (methods.includes("DELETE"))
            return Promise.resolve(jsonAnswer({ __type: "ResourceNotFoundException" }, 404));
          return Promise.resolve(
            jsonAnswer({ accessEntry: { clusterName, principalArn, accessEntryArn: entry, type: "EC2_LINUX" } }),
          );
        },
      },
    });
    expect(result.code, result.errors + " " + result.text).toBe(0);
    expect(methods).toEqual(["GET", "DELETE", "GET"]);
    expect(result.text).toContain(`Verified ${principalArn} access entry removed`);
    expect(c.store.size).toBe(0);
  } finally {
    h.restore();
  }
});

it("orders access and node cleanup, customer rules and network cleanup using separate approvals", () => {
  const access = { digest: "a".repeat(64), node: true };
  const network = { digest: "b".repeat(64), rules: ["Customer rule one", "Customer rule two"] };
  const lines = eksRemovalLines({ release: "1.2.3", access, network });
  expect(lines[0]).toMatch(/^1\. Cluster administrator: .*node access entry/);
  expect(lines[1]).toContain(`setup eks-access-remove --plan-sha ${access.digest}`);
  expect(lines[2]).toMatch(/^2\. Remove each rule/);
  expect(lines.slice(3, 5)).toEqual(["  Customer rule one", "  Customer rule two"]);
  expect(lines[5]).toMatch(/^3\. Administrator: .*network groups/);
  expect(lines[6]).toContain(`setup eks-access-remove --plan-sha ${network.digest}`);
  expect(lines.join("\n")).not.toMatch(/--to|revoke-security-group/);
  expect(eksRemovalLines({ release: "1.2.3", access: undefined, network })[0]).toMatch(/^1\. Remove each rule/);
});

it("omits the rule step and numbers the remaining network cleanup consecutively", () => {
  const network = { digest: "b".repeat(64), rules: [] };
  const access = { digest: "a".repeat(64), node: false };
  const lines = eksRemovalLines({ release: "1.2.3", access, network });
  expect(lines.join("\n")).not.toContain("Remove each rule");
  expect(lines[2]).toMatch(/^2\. Administrator: .*network groups/);
  expect(lines[3]).toContain(`setup eks-access-remove --plan-sha ${network.digest}`);
  expect(eksRemovalLines({ release: "1.2.3", access: undefined, network })[0]).toMatch(/^1\. Administrator:/);
});

it("prints the removal command with the recorded plan hash when --plan-sha is absent or mismatched and no node entry exists", async () => {
  const h = goAccount(false, false, undefined, "eks", [], {
    dns: "route53-here",
    protected: true,
    wholeWalk: true,
    admittedEks: true,
    peerEdge: true,
  });
  try {
    bindBootstrapInstallId(h.root, INSTALL);
    writeFileSync(join(h.root, eksAccessFile(INSTALL)), MANIFEST);
    const c = cluster(null);
    for (const sha of [undefined, "0".repeat(64)]) {
      const result = await h.run({
        eksAccess: "remove",
        ...(sha === undefined ? {} : { sha }),
        accessCleanup: { eksAccessRemoval: () => c.admin },
      });
      expect(result.code).toBe(65);
      expect(result.errors).toContain(`setup eks-access-remove --plan-sha ${digest}`);
    }
    const unavailable = await h.run({ eksAccess: "remove", sha: digest });
    expect(unavailable.code).toBe(65);
    expect(unavailable.errors).toContain("Cluster access removal is unavailable");
  } finally {
    h.restore();
  }
});
