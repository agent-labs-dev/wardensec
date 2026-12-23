import { z } from "zod";
import { CLUSTER_SCOPED_ORDER, NAMESPACED_ORDER } from "../gate/retire/index.js";
import { AdmissionRefused, type KubeDeleter, type LiveKubeObject, type NamespacedObject } from "../gate/retire/kube.js";
import { redactString } from "../redact/log-text.js";
import { AwsWriterUnverified } from "./aws-writer-freeze.js";
import { KUBE_KINDS, KubeClientError, type KubeKind, type KubeRef } from "./kube/address.js";
import { KUBE_UID, namespaceDefaultAccount } from "./kube/identity.js";
import { LANE_LEASE, removeLaneLease } from "./kube/lane-lease.js";

/**
 * The stopped uninstall's Kubernetes freeze and removal on EKS, before the first signature, with the administrator's
 * own session: every object pinned by its bootstrap UID or owned by this install's labels, and approved by the person.
 */
export interface ClusterRemovalControls {
  readonly deadline: number;
  readonly beforeWrite?: () => void;
  readonly expected?: readonly string[];
  readonly preview?: (targets: readonly string[]) => void;
  readonly remove?: true;
  readonly bootstrap?: string;
}

type Cluster = Pick<
  KubeDeleter,
  "get" | "contents" | "freeze" | "inventory" | "delete" | "deleteWithIdentity" | "lease" | "deleteLease"
>;

/**
 * The guard bindings that refuse the administrator's writes (wardensec-guard: updates and deletes in wardensec, the
 * CronJob suspend included; wardensec-guard-shared: deletes of the wardensec-* ClusterRoles and bindings). Before the
 * first signature no signed decommission exists, so the gate's retire identity cannot act; the stopped removal is the
 * administrator's, as eks-access-remove is. It removes these two bindings first (shared, then guard, the reverse of
 * the seed order), each pinned by its bootstrap UID and approved by the person, before any write the guard governs.
 */
const GUARD_BINDINGS: readonly KubeRef[] = Object.freeze(
  (["wardensec-guard-shared", "wardensec-guard"] as const).map((name) =>
    Object.freeze({
      apiVersion: KUBE_KINDS.ValidatingAdmissionPolicyBinding.apiVersion,
      kind: "ValidatingAdmissionPolicyBinding" as const,
      namespace: null,
      name,
    }),
  ),
);
const guardBinding = (ref: KubeRef) =>
  ref.kind === "ValidatingAdmissionPolicyBinding" && GUARD_BINDINGS.some((guard) => guard.name === ref.name);

const namespace = { apiVersion: "v1", kind: "Namespace", namespace: null, name: "wardensec" } as const;
const kinds = [...NAMESPACED_ORDER, "SecurityGroupPolicy"] as const;
const pinKey = (ref: KubeRef) => [ref.kind, ref.namespace ?? "", ref.name].join("/");
const display = (ref: KubeRef) => `${ref.kind}/${ref.name}`;
const changed = (ref: KubeRef) =>
  new AwsWriterUnverified(
    display(ref),
    `${display(ref)} changed after approval. Check its identity and run warden uninstall.`,
  );
const approvedId = (ref: KubeRef, live: LiveKubeObject) => `${display(ref)} ${live.uid}`;
const owned = (live: LiveKubeObject, install: string) => live.install === install && live.part === "wardensec";

function expectedReference(kind: KubeKind, row: NamespacedObject): KubeRef | null {
  const spec = KUBE_KINDS[kind];
  const group = spec.apiVersion.includes("/") ? spec.apiVersion.split("/")[0] : "";
  return row.group === group && row.plural === spec.plural
    ? { apiVersion: spec.apiVersion, kind, namespace: "wardensec", name: row.name }
    : null;
}

export async function stoppedCluster(
  kube: Cluster,
  install: string,
  controls: ClusterRemovalControls,
  clock: { now: () => number; sleep: (ms: number) => Promise<void> },
): Promise<void> {
  const pins = controls.bootstrap
    ? z.record(z.string(), z.string().regex(KUBE_UID)).parse(JSON.parse(controls.bootstrap))
    : {};
  const exactOwner = (ref: KubeRef, live: LiveKubeObject) => {
    const pin = Object.hasOwn(pins, pinKey(ref)) ? pins[pinKey(ref)] : undefined;
    return pin === undefined ? owned(live, install) : pin === live.uid;
  };
  const contents = () => kube.contents("wardensec", ["Deployment", "CronJob"]);
  const ns = await kube.get(namespace);
  if (ns && !exactOwner(namespace, ns)) throw new AwsWriterUnverified(display(namespace));
  const first = ns && !ns.terminating ? await contents() : [];
  const local = kinds.flatMap((kind) =>
    first.flatMap((live) => {
      const ref = expectedReference(kind, live);
      // Kubernetes recreates the namespace's default account while the namespace stands; the namespace delete takes it.
      return ref && !namespaceDefaultAccount(ref) && exactOwner(ref, live) ? [{ ref, live }] : [];
    }),
  );
  const readGuards = async () => {
    const guards: { ref: KubeRef; live: LiveKubeObject }[] = [];
    for (const ref of GUARD_BINDINGS) {
      const live = await kube.get(ref);
      if (!live) continue;
      if (!exactOwner(ref, live)) throw new AwsWriterUnverified(display(ref));
      guards.push({ ref, live });
    }
    return guards;
  };
  const cluster: { ref: KubeRef; live: LiveKubeObject }[] = [];
  if (controls.preview || controls.remove) {
    cluster.push(...(await readGuards()));
    for (const ref of CLUSTER_SCOPED_ORDER) {
      if (guardBinding(ref)) continue;
      const live = await kube.get(ref);
      if (!live) continue;
      if (exactOwner(ref, live)) cluster.push({ ref, live });
      else if (Object.hasOwn(pins, pinKey(ref))) throw changed(ref);
    }
  }
  // The guard bindings go first, so no write the guard governs precedes their removal.
  const targets = [
    ...cluster.filter(({ ref }) => guardBinding(ref)),
    ...local,
    ...(ns ? [{ ref: namespace, live: ns }] : []),
    ...cluster.filter(({ ref }) => !guardBinding(ref)),
  ];
  if (controls.preview) {
    controls.preview(targets.map(({ ref, live }) => approvedId(ref, live)));
    return;
  }
  const approved = new Set(controls.expected ?? []);
  const assertApproved = (ref: KubeRef, live: LiveKubeObject) => {
    if (!exactOwner(ref, live) || !approved.has(approvedId(ref, live))) throw changed(ref);
  };
  const wait = async (subject: string) => {
    const time = clock.now();
    if (time >= controls.deadline) throw new AwsWriterUnverified(subject);
    await clock.sleep(Math.min(5_000, controls.deadline - time));
  };
  // The API server applies a binding's removal after a short delay; until then a write the guard governs is refused
  // again. Only a refusal by a guard whose binding is gone is retried, and only until the deadline.
  const settle = async <T>(write: () => Promise<T>): Promise<T> => {
    for (;;) {
      try {
        return await write();
      } catch (error) {
        const binding = GUARD_BINDINGS.find((ref) => error instanceof AdmissionRefused && error.policy === ref.name);
        if (!binding || clock.now() >= controls.deadline || (await kube.get(binding)) !== null) throw error;
        await clock.sleep(Math.min(1_000, controls.deadline - clock.now()));
      }
    }
  };
  const release = async (ref: KubeRef, exact: LiveKubeObject, beforeWrite: () => void) => {
    await kube.deleteWithIdentity(ref, exact.uid, exact.version, beforeWrite);
    for (;;) {
      const current = await kube.get(ref);
      if (!current) break;
      if (current.uid !== exact.uid) throw changed(ref);
      await wait(display(ref));
    }
  };
  if (controls.remove) {
    if (!controls.beforeWrite) throw new AwsWriterUnverified("Kubernetes removal");
    for (const { ref, live } of targets) assertApproved(ref, live);
    for (const { ref, live } of targets) {
      const exact = await kube.get(ref);
      if (!exact) continue;
      assertApproved(ref, exact);
      if (exact.uid !== live.uid) throw changed(ref);
      if (guardBinding(ref)) {
        await release(ref, exact, controls.beforeWrite);
        continue;
      }
      if (!exact.terminating) {
        if (ref.kind === "Namespace") {
          try {
            await removeLaneLease(kube, ref.name, install, () => wait(`Lease/${LANE_LEASE}`), controls.beforeWrite);
          } catch (error) {
            // The helper's own refusals (a replaced or still-pending Lease) are plain errors; any other passes through.
            if (error instanceof Error && error.constructor === Error)
              throw new AwsWriterUnverified(`Lease/${LANE_LEASE}`);
            throw error;
          }
          const remaining = (await kube.inventory(ref.name)).filter(({ group, plural, kind, name }) => {
            const baseline =
              group === "" &&
              ((plural === "serviceaccounts" && kind === "ServiceAccount" && name === "default") ||
                (plural === "configmaps" && kind === "ConfigMap" && name === "kube-root-ca.crt"));
            const event = (group === "" || group === "events.k8s.io") && plural === "events" && kind === "Event";
            return !baseline && !event;
          });
          if (remaining.length !== 0)
            throw new AwsWriterUnverified(
              display(ref),
              "The wardensec namespace still contains objects whose removal was not approved. Check its inventory, then run warden uninstall.",
            );
        }
        const remove = ref.namespace === "wardensec" ? kube.delete.bind(kube) : kube.deleteWithIdentity.bind(kube);
        const beforeWrite = controls.beforeWrite;
        await settle(() => remove(ref, exact.uid, exact.version, beforeWrite));
      }
      for (;;) {
        const current = await kube.get(ref);
        if (!current) break;
        if (current.uid !== live.uid) throw new AwsWriterUnverified(display(ref));
        await wait(display(ref));
      }
    }
    return;
  }
  if (!ns || ns.terminating) return;
  const controllers = local.filter(({ ref }) => ref.kind === "Deployment" || ref.kind === "CronJob");
  const status = async (write?: () => void) =>
    (
      await Promise.all(
        controllers.map(async ({ ref, live }) => {
          assertApproved(ref, live);
          return (await kube.freeze(ref, live.uid, install, write)) ? null : display(ref);
        }),
      )
    ).find((item) => item !== null);
  const beforeWrite = controls.beforeWrite;
  // Only the CronJob suspend is a write the guard governs (the Deployment scale is not), so the bindings are released
  // here only when a writer CronJob still runs; otherwise they stay until the remove pass.
  const suspends = controllers.filter(({ ref }) => ref.kind === "CronJob");
  if (
    beforeWrite &&
    (await Promise.all(suspends.map(({ ref, live }) => kube.freeze(ref, live.uid, install)))).some((done) => !done)
  ) {
    const guards = await readGuards();
    for (const { ref, live } of guards) assertApproved(ref, live);
    for (const { ref, live } of guards) await release(ref, live, beforeWrite);
  }
  let pending = await settle(() => status(beforeWrite));
  for (;;) {
    const remaining = await contents();
    const unknown = remaining.find(
      (row) =>
        ((row.group === "apps" && row.plural === "deployments") ||
          (row.group === "batch" && row.plural === "cronjobs")) &&
        !controllers.some(
          ({ ref, live }) => expectedReference(ref.kind, row)?.name === ref.name && live.uid === row.uid,
        ),
    );
    if (unknown) throw new AwsWriterUnverified(`${unknown.plural}/${unknown.name}`);
    const active = remaining.find((row) => (row.plural === "jobs" || row.plural === "pods") && !row.terminal);
    if (!pending && !active) return;
    await wait(pending ?? `${active?.plural}/${active?.name}`);
    pending = await status();
  }
}

/** The stop a ValidatingAdmissionPolicy refusal gives: it names the policy, so the person sees what refused the write. */
export function admissionStop(error: AdmissionRefused, cluster: string): string {
  const policy =
    error.policy === null ? "An admission policy outside Warden" : `Warden admission policy ${error.policy}`;
  return `${policy} refused the uninstall's Kubernetes write in ${redactString(cluster)}, so nothing more was removed there. Check that policy's binding, then run warden uninstall again.`;
}

export function stoppedClusterFailure(error: unknown, cluster: string): AwsWriterUnverified {
  if (error instanceof AwsWriterUnverified) return error;
  const subject = `Kubernetes writers in ${cluster}`;
  if (error instanceof AdmissionRefused) return new AwsWriterUnverified(subject, admissionStop(error, cluster));
  if (error instanceof KubeClientError) {
    switch (error.code) {
      case "KUBE_UNAVAILABLE":
        return new AwsWriterUnverified(
          subject,
          "Could not reach the Kubernetes API (KUBE_UNAVAILABLE). Check the endpoint and proxy from the environment running uninstall.",
        );
      case "KUBE_UNAUTHORIZED":
        return new AwsWriterUnverified(
          subject,
          "The Kubernetes API refused the administrator's credentials (401). Verify the session and the administrator role's cluster access.",
        );
      case "KUBE_FORBIDDEN":
        return new AwsWriterUnverified(
          subject,
          "The Kubernetes API refused this operation (403). Verify that the administrator's role has the cluster access needed for uninstall.",
        );
      case "KUBE_OBJECT_CHANGED":
        return new AwsWriterUnverified(
          subject,
          "A Kubernetes object changed after its identity was checked. Review the objects and run warden uninstall again.",
        );
    }
  }
  return new AwsWriterUnverified(subject);
}
