import { describe, expect, it } from "vitest";
import type { HttpRequest } from "../../awslite/http.js";
import { AdmissionRefused, KubeDeleter, type LiveKubeObject, type NamespacedObject } from "../../gate/retire/kube.js";
import { KubeClientError, type KubeRef } from "../../install/kube/address.js";
import { AwsWriterUnverified } from "../../install/removal-evidence.js";
import { admissionStop, stoppedClusterFailure } from "../../install/stopped-cluster.js";
import { stoppedCluster } from "../../install/uninstall-ports.js";

const install = "abcd2345";
const names = ["Deployment/wardensec-lane lane-1", "Namespace/wardensec ns-1", "ClusterRole/wardensec-reader role-1"];

function cluster() {
  const row = (name: string, uid: string): LiveKubeObject => ({
    name,
    uid,
    version: "1",
    install,
    part: "wardensec",
  });
  const objects = new Map<string, LiveKubeObject>([
    ["Namespace/wardensec", row("wardensec", "ns-1")],
    ["Deployment/wardensec-lane", row("wardensec-lane", "lane-1")],
    ["ClusterRole/wardensec-reader", row("wardensec-reader", "role-1")],
  ]);
  const calls: string[] = [];
  let current = 0;
  let foreign = false;
  const remove = (ref: KubeRef, uid: string, version: string, check?: () => void) => {
    check?.();
    const key = `${ref.kind}/${ref.name}`;
    expect(objects.get(key)).toMatchObject({ uid, version });
    objects.delete(key);
    calls.push(`delete ${key}`);
    return Promise.resolve("deleted" as const);
  };
  return {
    calls,
    objects,
    foreign: () => {
      foreign = true;
    },
    clock: {
      now: () => current,
      sleep: (ms: number) => {
        current += ms;
        return Promise.resolve();
      },
    },
    kube: {
      get: (ref: KubeRef) => Promise.resolve(objects.get(`${ref.kind}/${ref.name}`) ?? null),
      contents: () => {
        const object = objects.get("Deployment/wardensec-lane");
        const rows: NamespacedObject[] = object ? [{ ...object, group: "apps", plural: "deployments" }] : [];
        return Promise.resolve(rows);
      },
      inventory: () =>
        Promise.resolve(foreign ? [{ group: "tests.example", plural: "widgets", kind: "Widget", name: "held" }] : []),
      freeze: (ref: KubeRef, uid: string, id: string, check?: () => void) => {
        expect(id).toBe(install);
        expect(objects.get(`${ref.kind}/${ref.name}`)?.uid).toBe(uid);
        check?.();
        if (check) calls.push("pause deployment");
        return Promise.resolve(true);
      },
      delete: remove,
      deleteWithIdentity: remove,
      lease: () => Promise.resolve(null),
      deleteLease: () => Promise.reject(new Error("no Lease")),
    },
  };
}

describe("stopped EKS removal", () => {
  it("previews exact identities, freezes the writer, and confirms removal of the approved objects", async () => {
    const { kube, clock, calls, objects } = cluster();
    await stoppedCluster(
      kube,
      install,
      {
        deadline: 0,
        preview: (targets) => expect(targets).toEqual(names),
      },
      clock,
    );
    expect(calls).toEqual([]);
    const controls = { deadline: 1000, expected: names, beforeWrite: () => undefined };
    await stoppedCluster(kube, install, controls, clock);
    await stoppedCluster(kube, install, { ...controls, remove: true }, clock);
    expect(calls).toEqual([
      "pause deployment",
      "delete Deployment/wardensec-lane",
      "delete Namespace/wardensec",
      "delete ClusterRole/wardensec-reader",
    ]);
    expect(objects.size).toBe(0);
  });

  it("leaves the namespace and unapproved object when a foreign API object survives", async () => {
    const { kube, clock, calls, foreign } = cluster();
    foreign();
    await expect(
      stoppedCluster(
        kube,
        install,
        {
          deadline: 1000,
          expected: names,
          beforeWrite: () => undefined,
          remove: true,
        },
        clock,
      ),
    ).rejects.toThrow("whose removal was not approved");
    expect(calls).toEqual(["delete Deployment/wardensec-lane"]);
  });

  it("refuses a replaced UID before sending any delete", async () => {
    const { kube, clock, calls, objects } = cluster();
    objects.set("ClusterRole/wardensec-reader", {
      name: "wardensec-reader",
      uid: "new-role",
      version: "2",
      install,
      part: "wardensec",
    });
    await expect(
      stoppedCluster(
        kube,
        install,
        {
          deadline: 1000,
          expected: names,
          beforeWrite: () => undefined,
          remove: true,
        },
        clock,
      ),
    ).rejects.toThrow("changed after approval");
    expect(calls).toEqual([]);
  });
});

/**
 * An EKS cluster after A11 with no first signature, as the operator's own session sees it: the chart's guard bindings
 * (from the administrator's eks-access manifest, pinned in BootstrapObjectUIDs) refuse the operator's writes with 422,
 * the lane holds its runtime Lease, and Kubernetes recreates the namespace's default account with a new UID.
 */
function eks(options: { lag?: number; leaseInstall?: string; suspended?: boolean } = {}) {
  const row = (name: string, uid: string, labelled = true): LiveKubeObject => ({
    name,
    uid,
    version: "1",
    install: labelled ? install : undefined,
    part: labelled ? "wardensec" : undefined,
  });
  const objects = new Map<string, LiveKubeObject>([
    ["Namespace/wardensec", row("wardensec", "ns-1")],
    ["CronJob/wardensec", row("wardensec", "cron-1")],
    ["Deployment/wardensec-lane", row("wardensec-lane", "lane-1")],
    ["ServiceAccount/default", row("default", "sa-1")],
    ["ServiceAccount/wardensec-egress", row("wardensec-egress", "egress-1")],
    ["ClusterRoleBinding/wardensec-gate", row("wardensec-gate", "crb-1")],
    ["ValidatingAdmissionPolicyBinding/wardensec-guard-shared", row("wardensec-guard-shared", "vapb-shared")],
    ["ValidatingAdmissionPolicyBinding/wardensec-guard", row("wardensec-guard", "vapb-guard")],
    ["ValidatingAdmissionPolicy/wardensec-guard", row("wardensec-guard", "vap-guard")],
  ]);
  const plural: Record<string, [string, string]> = {
    CronJob: ["batch", "cronjobs"],
    Deployment: ["apps", "deployments"],
    ServiceAccount: ["", "serviceaccounts"],
  };
  const bootstrap = JSON.stringify({
    "Namespace//wardensec": "ns-1",
    "ValidatingAdmissionPolicyBinding//wardensec-guard-shared": "vapb-shared",
    "ValidatingAdmissionPolicyBinding//wardensec-guard": "vapb-guard",
    "ValidatingAdmissionPolicy//wardensec-guard": "vap-guard",
  });
  let lease: (LiveKubeObject & { labels: Record<string, unknown> }) | null = {
    ...row("wardensec-lane", "lease-1", false),
    install: options.leaseInstall,
    part: "wardensec",
    labels: { app: "wardensec-lane", "app.kubernetes.io/part-of": "wardensec" },
  };
  let suspended = options.suspended ?? false;
  let scaled = false;
  // Writes the API server still refuses after a binding's delete, while its admission cache catches up.
  const lag = new Map<string, number>();
  const calls: string[] = [];
  let current = 0;
  const guarded = (policy: "wardensec-guard" | "wardensec-guard-shared") => {
    if (objects.has(`ValidatingAdmissionPolicyBinding/${policy}`)) return true;
    const left = lag.get(policy) ?? 0;
    if (left <= 0) return false;
    lag.set(policy, left - 1);
    return true;
  };
  const refuse = (policy: "wardensec-guard" | "wardensec-guard-shared", what: string) => {
    calls.push(`refused ${what} by ${policy}`);
    return Promise.reject(new AdmissionRefused(policy));
  };
  const drop = (ref: KubeRef, uid: string, version: string, check?: () => void) => {
    check?.();
    const key = `${ref.kind}/${ref.name}`;
    expect(objects.get(key)).toMatchObject({ uid, version });
    objects.delete(key);
    calls.push(`delete ${key}`);
    if (ref.kind === "ValidatingAdmissionPolicyBinding") lag.set(ref.name, options.lag ?? 1);
    // The ServiceAccounts controller recreates default, unlabelled and with a new UID, while the namespace stands.
    if (key === "ServiceAccount/default" && objects.has("Namespace/wardensec"))
      objects.set(key, row("default", "sa-2", false));
    return Promise.resolve("deleted" as const);
  };
  return {
    calls,
    objects,
    bootstrap,
    lease: () => lease,
    clock: {
      now: () => current,
      sleep: (ms: number) => {
        current += ms;
        return Promise.resolve();
      },
    },
    kube: {
      get: (ref: KubeRef) => Promise.resolve(objects.get(`${ref.kind}/${ref.name}`) ?? null),
      contents: () =>
        Promise.resolve(
          [...objects.entries()].flatMap(([key, live]): NamespacedObject[] => {
            const [group, rows] = plural[key.split("/")[0] ?? ""] ?? [];
            return group === undefined || rows === undefined ? [] : [{ ...live, group, plural: rows }];
          }),
        ),
      inventory: () =>
        Promise.resolve([
          ...(objects.has("ServiceAccount/default")
            ? [{ group: "", plural: "serviceaccounts", kind: "ServiceAccount", name: "default" }]
            : []),
          { group: "", plural: "configmaps", kind: "ConfigMap", name: "kube-root-ca.crt" },
          ...(lease ? [{ group: "coordination.k8s.io", plural: "leases", kind: "Lease", name: lease.name }] : []),
        ]),
      freeze: (ref: KubeRef, uid: string, id: string, check?: () => void) => {
        expect(id).toBe(install);
        expect(objects.get(`${ref.kind}/${ref.name}`)?.uid).toBe(uid);
        if (ref.kind === "Deployment") {
          if (!scaled && check) {
            check();
            scaled = true;
            calls.push("scale Deployment/wardensec-lane");
          }
          return Promise.resolve(scaled);
        }
        if (suspended || !check) return Promise.resolve(suspended);
        // wardensec-guard lets only wardensec-retire suspend the writer CronJobs.
        if (guarded("wardensec-guard")) return refuse("wardensec-guard", "suspend CronJob/wardensec");
        check();
        suspended = true;
        calls.push("suspend CronJob/wardensec");
        return Promise.resolve(true);
      },
      delete: (ref: KubeRef, uid: string, version: string, check?: () => void) => {
        expect(ref.namespace).toBe("wardensec");
        if (ref.kind !== "Deployment" && guarded("wardensec-guard"))
          return refuse("wardensec-guard", `delete ${ref.kind}/${ref.name}`);
        return drop(ref, uid, version, check);
      },
      deleteWithIdentity: (ref: KubeRef, uid: string, version: string, check?: () => void) => {
        if ((ref.kind === "ClusterRoleBinding" || ref.kind === "ClusterRole") && guarded("wardensec-guard-shared"))
          return refuse("wardensec-guard-shared", `delete ${ref.kind}/${ref.name}`);
        return drop(ref, uid, version, check);
      },
      lease: (namespace: string, name: string) => {
        expect([namespace, name]).toEqual(["wardensec", "wardensec-lane"]);
        return Promise.resolve(lease);
      },
      deleteLease: (namespace: string, name: string, uid: string, version: string, check?: () => void) => {
        expect([namespace, name, uid, version]).toEqual(["wardensec", "wardensec-lane", "lease-1", "1"]);
        expect(check).toBeTypeOf("function");
        check?.();
        lease = null;
        calls.push("delete Lease/wardensec-lane");
        return Promise.resolve("deleted" as const);
      },
    },
  };
}

const eksTargets = [
  "ValidatingAdmissionPolicyBinding/wardensec-guard-shared vapb-shared",
  "ValidatingAdmissionPolicyBinding/wardensec-guard vapb-guard",
  "CronJob/wardensec cron-1",
  "Deployment/wardensec-lane lane-1",
  "ServiceAccount/wardensec-egress egress-1",
  "Namespace/wardensec ns-1",
  "ClusterRoleBinding/wardensec-gate crb-1",
  "ValidatingAdmissionPolicy/wardensec-guard vap-guard",
];

describe("stopped EKS removal under the guard, as the administrator", () => {
  it("releases the pinned guard bindings before the suspend, removes the lane Lease, and keeps the default account", async () => {
    const { kube, clock, calls, objects, bootstrap, lease } = eks();
    let previewed: readonly string[] = [];
    await stoppedCluster(kube, install, { deadline: 0, bootstrap, preview: (rows) => (previewed = rows) }, clock);
    expect(previewed).toEqual(eksTargets);
    expect(calls).toEqual([]);
    const controls = { deadline: 60_000, bootstrap, expected: previewed, beforeWrite: () => undefined };
    await stoppedCluster(kube, install, controls, clock);
    // The suspend is refused once while the API server applies the binding's removal, then lands.
    expect(calls).toEqual([
      "delete ValidatingAdmissionPolicyBinding/wardensec-guard-shared",
      "delete ValidatingAdmissionPolicyBinding/wardensec-guard",
      "refused suspend CronJob/wardensec by wardensec-guard",
      "scale Deployment/wardensec-lane",
      "suspend CronJob/wardensec",
    ]);
    calls.length = 0;
    await stoppedCluster(kube, install, { ...controls, remove: true }, clock);
    expect(calls).toEqual([
      "delete CronJob/wardensec",
      "delete Deployment/wardensec-lane",
      "delete ServiceAccount/wardensec-egress",
      "delete Lease/wardensec-lane",
      "delete Namespace/wardensec",
      // A refusal by a guard whose binding is gone is retried until the API server applies the removal.
      "refused delete ClusterRoleBinding/wardensec-gate by wardensec-guard-shared",
      "delete ClusterRoleBinding/wardensec-gate",
      "delete ValidatingAdmissionPolicy/wardensec-guard",
    ]);
    expect(lease()).toBeNull();
    // Only the account Kubernetes keeps in a standing namespace is left, with its first UID; the namespace takes it.
    expect([...objects.keys()]).toEqual(["ServiceAccount/default"]);
    expect(objects.get("ServiceAccount/default")?.uid).toBe("sa-1");
  });

  it("removes in one pass when the freeze found nothing to write, the guard bindings first", async () => {
    const { kube, clock, calls, objects, bootstrap } = eks();
    await stoppedCluster(
      kube,
      install,
      { deadline: 60_000, bootstrap, expected: eksTargets, beforeWrite: () => undefined, remove: true },
      clock,
    );
    expect(calls.slice(0, 3)).toEqual([
      "delete ValidatingAdmissionPolicyBinding/wardensec-guard-shared",
      "delete ValidatingAdmissionPolicyBinding/wardensec-guard",
      "refused delete CronJob/wardensec by wardensec-guard",
    ]);
    expect(calls).toContain("delete ClusterRoleBinding/wardensec-gate");
    expect([...objects.keys()]).toEqual(["ServiceAccount/default"]);
  });

  it("keeps the guard bindings in the freeze pass when no writer CronJob needs its suspend", async () => {
    const { kube, clock, calls, objects, bootstrap } = eks({ suspended: true });
    await stoppedCluster(
      kube,
      install,
      { deadline: 60_000, bootstrap, expected: eksTargets, beforeWrite: () => undefined },
      clock,
    );
    expect(calls).toEqual(["scale Deployment/wardensec-lane"]);
    expect(objects.has("ValidatingAdmissionPolicyBinding/wardensec-guard")).toBe(true);
    expect(objects.has("ValidatingAdmissionPolicyBinding/wardensec-guard-shared")).toBe(true);
  });

  it("writes nothing when a guard binding is not the pinned one", async () => {
    const { kube, clock, calls, objects, bootstrap } = eks();
    objects.set("ValidatingAdmissionPolicyBinding/wardensec-guard", {
      name: "wardensec-guard",
      uid: "vapb-other",
      version: "1",
      install,
      part: "wardensec",
    });
    const controls = { deadline: 60_000, bootstrap, expected: eksTargets, beforeWrite: () => undefined };
    await expect(stoppedCluster(kube, install, controls, clock)).rejects.toBeInstanceOf(AwsWriterUnverified);
    await expect(stoppedCluster(kube, install, { ...controls, remove: true }, clock)).rejects.toThrow(
      "ValidatingAdmissionPolicyBinding/wardensec-guard",
    );
    expect(calls).toEqual([]);
  });

  it("writes nothing when the person did not approve the guard bindings", async () => {
    const { kube, clock, calls, bootstrap } = eks();
    const expected = eksTargets.filter((row) => !row.startsWith("ValidatingAdmissionPolicyBinding/"));
    await expect(
      stoppedCluster(kube, install, { deadline: 60_000, bootstrap, expected, beforeWrite: () => undefined }, clock),
    ).rejects.toThrow("changed after approval");
    expect(calls).toEqual([]);
  });

  it("stops with the named admission refusal when the guard still refuses at the deadline", async () => {
    const { kube, clock, calls, bootstrap } = eks({ lag: 1_000 });
    const failure = await stoppedCluster(
      kube,
      install,
      { deadline: 5_000, bootstrap, expected: eksTargets, beforeWrite: () => undefined },
      clock,
    ).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(AdmissionRefused);
    expect((failure as AdmissionRefused).policy).toBe("wardensec-guard");
    expect(calls).not.toContain("suspend CronJob/wardensec");
    expect(admissionStop(failure as AdmissionRefused, "demo-eks")).toBe(
      "Warden admission policy wardensec-guard refused the uninstall's Kubernetes write in demo-eks, so nothing more was removed there. Check that policy's binding, then run warden uninstall again.",
    );
  });

  it("leaves a Lease that names another install, and the namespace inventory stops on it", async () => {
    const { kube, clock, calls, bootstrap, lease } = eks({ leaseInstall: "zzzz2345" });
    await expect(
      stoppedCluster(
        kube,
        install,
        { deadline: 60_000, bootstrap, expected: eksTargets, beforeWrite: () => undefined, remove: true },
        clock,
      ),
    ).rejects.toThrow("whose removal was not approved");
    expect(lease()).not.toBeNull();
    expect(calls).not.toContain("delete Lease/wardensec-lane");
    expect(calls).not.toContain("delete Namespace/wardensec");
  });
});

describe("Kubernetes admission refusals", () => {
  const deleter = (status: number, body: unknown) =>
    new KubeDeleter({
      host: "fixture.invalid",
      token: async () => "t",
      transport: async (_req: HttpRequest) => {
        await Promise.resolve();
        return { status, headers: {}, body: Buffer.from(JSON.stringify(body)) };
      },
    });
  const ref: KubeRef = { apiVersion: "v1", kind: "ServiceAccount", namespace: "wardensec", name: "wardensec-egress" };
  const denied = (policy: string) => ({
    kind: "Status",
    apiVersion: "v1",
    status: "Failure",
    reason: "Invalid",
    code: 422,
    message: `serviceaccounts "wardensec-egress" is forbidden: ValidatingAdmissionPolicy '${policy}' with binding '${policy}' denied request: Only wardensec-retire deletes them`,
  });

  it("names Warden's own policy from a 422 ValidatingAdmissionPolicy denial", async () => {
    const failure = await deleter(422, denied("wardensec-guard"))
      .delete(ref, "egress-1", "1")
      .catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(AdmissionRefused);
    expect(failure).toMatchObject({ code: "KUBE_ADMISSION_REFUSED", policy: "wardensec-guard" });
  });

  it("repeats no server text for another policy, and leaves other 422 answers as they were", async () => {
    const other = await deleter(422, denied("acme-guard"))
      .delete(ref, "egress-1", "1")
      .catch((e: unknown) => e);
    expect(other).toMatchObject({ policy: null });
    expect(String(other)).not.toContain("acme");
    const forged = {
      ...denied("wardensec-guard"),
      message: `admission webhook "acme.example" denied the request: ${denied("wardensec-guard").message}`,
    };
    await expect(deleter(422, forged).delete(ref, "egress-1", "1")).rejects.toThrow("Kubernetes DELETE answered 422");
    await expect(
      deleter(422, { kind: "Status", code: 422, reason: "Invalid", message: "spec is invalid" }).delete(
        ref,
        "egress-1",
        "1",
      ),
    ).rejects.toThrow("Kubernetes DELETE answered 422");
  });
});

it.each([
  ["KUBE_UNAVAILABLE", "Could not reach the Kubernetes API (KUBE_UNAVAILABLE)"],
  ["KUBE_UNAUTHORIZED", "administrator's credentials (401)"],
  ["KUBE_FORBIDDEN", "administrator's role has the cluster access"],
  ["KUBE_OBJECT_CHANGED", "object changed after its identity was checked"],
] as const)("reports %s without printing response text", (code, words) => {
  const failure = stoppedClusterFailure(new KubeClientError(code, "untrusted response body"), "demo");
  expect(failure).toBeInstanceOf(AwsWriterUnverified);
  expect(failure.message).toContain(words);
  expect(failure.message).not.toContain("untrusted response body");
});
