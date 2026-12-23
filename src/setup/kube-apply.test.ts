import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import { readChart, renderChart } from "../chart/render.js";
import { FakeCluster } from "../gate/kube/__fixtures__/apiserver-defaults.js";
import { FIELD_MANAGER } from "../install/kube/client.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { firstInstallApplier } from "./kube-apply.js";

// A11 before genesis: the first-install applier applies the release's rendered chart with the gate hands' dry run and
// apply and the installer's client. Every object is applied once, as the
// field manager wardensec-gate, and an object with a field NOT DECLARED is refused before anything is written.

const chart = readChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)));
const version = /^version:\s*(\S+)/m.exec(chart.chartYaml)?.[1] ?? "";
const release = verifiedWith({}, { chart: version });
// The gate fills the admission lists from the signed release before any apply: one reference per ServiceAccount.
const values = () => {
  const v = parseYaml(chart.valuesYaml) as Record<string, Record<string, unknown>>;
  const ref = v.image?.ref as string;
  (v.genesis as Record<string, unknown>).releaseSha256 = release.release_sha256;
  (v.admission as Record<string, unknown>).allowedImageRefsBySa = {
    wardensec: [ref],
    "wardensec-console": [ref],
    "wardensec-egress": [ref],
  };
  return v as Record<string, unknown>;
};
const ARN = "arn:aws:eks:eu-central-1:111122223333:cluster/demo";

async function a11(cluster: FakeCluster) {
  const rendered = renderChart(chart, values());
  for (const obj of rendered.objects) {
    if (obj.kind === "Namespace") {
      const ns = structuredClone(obj);
      delete (ns.metadata as Record<string, unknown>).annotations;
      cluster.put(ns);
    }
    if (
      [
        "ClusterRole",
        "ClusterRoleBinding",
        "Role",
        "RoleBinding",
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
      ].includes(String(obj.kind))
    )
      cluster.put(obj);
  }
  const applier = firstInstallApplier({
    client: cluster,
    clusterArn: ARN,
    releaseSha256: release.release_sha256,
    values: values(),
  });
  return { objects: rendered.objects, applied: await applier.apply(rendered.objects, "union") };
}

describe("A11 on a fresh cluster, from the workstation", () => {
  it("applies every manifest once, as the gate's own field manager", async () => {
    const c = new FakeCluster();
    const { objects, applied } = await a11(c);
    const adminKinds = [
      "ClusterRole",
      "ClusterRoleBinding",
      "Role",
      "RoleBinding",
      "ValidatingAdmissionPolicy",
      "ValidatingAdmissionPolicyBinding",
    ];
    const expected = objects.filter((o) => !adminKinds.includes(String(o.kind))).length;
    expect(applied).toEqual({ ok: true, applied: expected });
    const writes = c.calls.filter((x) => x.startsWith("APPLY "));
    expect(writes).toHaveLength(expected);
    expect(writes.some((w) => adminKinds.some((kind) => w.startsWith("APPLY " + kind + "/")))).toBe(false);
    expect(new Set(writes).size).toBe(writes.length);
    for (const live of c.live.values()) {
      const managers = ((live.metadata as { managedFields?: { manager: string }[] }).managedFields ?? []).map(
        (m) => m.manager,
      );
      expect(managers).toEqual([FIELD_MANAGER]);
    }
    expect(FIELD_MANAGER).toBe("wardensec-gate");
  });

  it("refuses an object with a field NOT DECLARED and writes nothing", async () => {
    const c = new FakeCluster();
    // The Namespace exists, so every object is dry-run before the write and a mutating webhook is seen.
    c.put({ apiVersion: "v1", kind: "Namespace", metadata: { name: "wardensec" } });
    c.injections.push({
      manager: "someone-webhook",
      mutate: (body) => {
        if (body.kind !== "ServiceAccount") return null;
        (body as Record<string, unknown>).automountServiceAccountToken = true;
        return { "f:automountServiceAccountToken": {} };
      },
    });
    c.calls.length = 0;
    const { applied } = await a11(c);
    expect(applied).toMatchObject({ ok: false, code: "GATE_KUBE_UNDECLARED" });
    expect(c.calls.filter((x) => x.startsWith("APPLY "))).toEqual([]);
  });
});
