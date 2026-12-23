import { createHash } from "node:crypto";
import { expect, it, vi } from "vitest";
import { refOf } from "../../install/kube/address.js";
import { lineStdout } from "../../obs/line.js";
import { FakeCluster } from "./__fixtures__/apiserver-defaults.js";
import { birthOf, ownCreatedObjects } from "./ownership.js";
import { creationFields } from "./ownership-fields.js";
import { logOwnership, type OwnershipOutcome, ownershipFingerprint, ownershipObjectName } from "./ownership-notice.js";
import { kubeDryRun } from "./plan.js";

it("correlates the Gate event with a scoped Kubernetes object without writing its identity fields", () => {
  const output: string[] = [];
  const target = lineStdout.write;
  lineStdout.write = (line) => output.push(line);
  try {
    const object = { kind: "Deployment", namespace: "first-namespace", name: "sample-workload" };
    const other = { ...object, namespace: "second-namespace" };
    const digest = (ns: string) =>
      createHash("sha256").update(`["Deployment","${ns}","sample-workload"]`, "utf8").digest("hex").slice(0, 12);
    expect(ownershipFingerprint(object)).toBe(digest(object.namespace));
    expect(ownershipFingerprint(other)).toBe(digest(other.namespace));
    expect(ownershipFingerprint(other)).not.toBe(ownershipFingerprint(object));
    const clusterScoped = { kind: "Namespace", namespace: null, name: "sample-workload" };
    const clusterDigest = createHash("sha256")
      .update('["Namespace",null,"sample-workload"]', "utf8")
      .digest("hex")
      .slice(0, 12);
    expect(ownershipObjectName(clusterScoped)).toBe(
      `Namespace (cluster-scoped) sample-workload (fingerprint ${clusterDigest})`,
    );
    logOwnership({ object, attempt: 1, outcome: "create_already_exists" });
    logOwnership({ object: other, attempt: 3, outcome: "handoff_conflicts_exhausted" });
    expect(output.map((line) => JSON.parse(line) as unknown)).toMatchObject([
      {
        msg: "install_gate.kube_ownership",
        object: digest(object.namespace),
        attempt: 1,
        outcome: "create_already_exists",
      },
      {
        msg: "install_gate.kube_ownership",
        object: digest(other.namespace),
        attempt: 3,
        outcome: "handoff_conflicts_exhausted",
      },
    ]);
    expect(output.join("")).not.toMatch(/sample-workload|first-namespace|second-namespace|Deployment/);
  } finally {
    lineStdout.write = target;
  }
});

const namespace = "owned-workloads";
const rendered = {
  kind: "Deployment",
  apiVersion: "apps/v1",
  metadata: { name: "wardensec-sample", namespace },
  spec: {
    replicas: 1,
    revisionHistoryLimit: 10,
    selector: { matchLabels: { app: "sample" } },
    template: {
      metadata: { labels: { app: "sample" } },
      spec: {
        securityContext: {},
        containers: [{ name: "sample", image: "registry.invalid/sample", imagePullPolicy: "IfNotPresent" }],
      },
    },
  },
};
const replacement = "c168e0d0-fdf4-411d-8dc0-0aa0c903b444";

it.each([
  ["handoff_unapproved", "is not an approved creation.", 0],
  ["handoff_object_missing", "was not found. Expected UID", 1],
  ["handoff_uid_changed", `has observed UID ${replacement}. Expected UID`, 1],
  ["handoff_read_unavailable", "could not be read.", 1],
  ["handoff_fields_changed", "fields differ from the approved create.", 1],
  ["handoff_default_changed", "field spec.progressDeadlineSeconds differs from the recorded create.", 1],
  ["handoff_version_unreadable", "resource version could not be read.", 1],
  ["handoff_owners_changed", "ownership differs from the recorded create.", 1],
  ["handoff_write_refused", "ownership could not be recorded.", 1],
  ["handoff_write_unconfirmed", "ownership could not be confirmed.", 1],
  ["handoff_conflicts_exhausted", "kept changing before ownership could be recorded.", 3],
] as const)("logs %s exactly once with the same fingerprint the person sees", async (outcome, reason, attempt) => {
  const cluster = new FakeCluster();
  cluster.put({ kind: "Namespace", apiVersion: "v1", metadata: { name: namespace } });
  const ref = refOf(rendered);
  const preview = await kubeDryRun({
    client: cluster,
    rendered: [rendered],
    namespace,
    cluster_arn: `arn:aws:eks:us-east-1:${"1".repeat(12)}:cluster/fixture`,
    delivery: "setup",
    release_sha256: "a".repeat(64),
    values_sha256: "b".repeat(64),
    keeper_values: [],
  });
  if (!preview.ok) throw new Error("fixture preview refused: " + JSON.stringify(preview.refusals));
  const post = await cluster.dryRunApply(rendered, "create");
  const ssa = await cluster.dryRunApply(rendered, "apply");
  if (!post.ok || !ssa.ok) throw new Error("could not plan fixture CREATE");
  const fields = creationFields(rendered, ssa.object, post.object);
  const stored = await cluster.create(rendered);
  const birth = fields && stored.ok ? birthOf(ref, stored.object, fields) : null;
  if (!birth || !stored.ok) throw new Error("could not observe fixture CREATE");
  const approved = outcome === "handoff_unapproved" ? { ...preview.plan, objects: [] } : preview.plan;
  const live = structuredClone(stored.object);
  const metadata = live.metadata as Record<string, unknown>;
  const spec = live.spec as Record<string, unknown>;
  switch (outcome) {
    case "handoff_uid_changed":
      metadata.uid = replacement;
      break;
    case "handoff_fields_changed":
      ((spec.template as { spec: { containers: { image: string }[] } }).spec.containers[0] as { image: string }).image =
        "registry.invalid/changed";
      break;
    case "handoff_default_changed":
      spec.progressDeadlineSeconds = 123;
      break;
    case "handoff_version_unreadable":
      delete metadata.resourceVersion;
      break;
    case "handoff_owners_changed":
      metadata.managedFields = [];
      break;
  }
  const get = vi.fn(() =>
    outcome === "handoff_read_unavailable"
      ? Promise.reject(new Error("upstream canary"))
      : Promise.resolve(outcome === "handoff_object_missing" ? null : live),
  );
  const handoff = vi.fn(() =>
    outcome === "handoff_write_unconfirmed"
      ? Promise.reject(new Error("upstream canary"))
      : Promise.resolve(outcome === "handoff_conflicts_exhausted" ? ("changed" as const) : ("refused" as const)),
  );
  const log = vi.fn();
  const result = await ownCreatedObjects({ get, handoff }, approved, [rendered], [birth], log);
  expect(result).toContain(`Deployment ${namespace}/wardensec-sample (fingerprint ${ownershipFingerprint(ref)})`);
  expect(result).toContain(reason);
  expect(result).toContain(birth.uid);
  expect(result).not.toContain("upstream canary");
  if (outcome === "handoff_uid_changed" || outcome === "handoff_object_missing") expect(result).toContain(birth.uid);
  expect(log).toHaveBeenCalledExactlyOnceWith({ object: birth, attempt, outcome: outcome satisfies OwnershipOutcome });
  if (outcome === "handoff_conflicts_exhausted") {
    expect(handoff).toHaveBeenCalledTimes(3);
  } else if (outcome !== "handoff_write_refused" && outcome !== "handoff_write_unconfirmed") {
    expect(handoff).not.toHaveBeenCalled();
  }
});
