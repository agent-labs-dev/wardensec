// Test fixture: what the API server (Kubernetes 1.35, the envtest pin) and the controllers serving the chart's custom
// kinds add to the chart's objects on a server-side apply dry run, and a small in-memory cluster that answers the
// hands' three requests with it. KUBE_SERVER_DEFAULTED (src/gate/kube/plan.ts) is derived from this file and checked
// against it both ways by plan.test.ts. It is written from the API server's defaulting functions (SetDefaults_* for
// core/v1, apps/v1, batch/v1, admissionregistration/v1), the External Secrets 2.12 CRDs' schema defaults and the load
// balancer controller 3.6 mutating webhook; the first cloud run replaces it with recorded answers.

import type { DryRunOutcome } from "../../../install/kube/client.js";
import {
  FIELD_MANAGER,
  type KubeObject,
  type KubeRef,
  type ListedObject,
  refOf,
} from "../../../install/kube/client.js";

type O = Record<string, unknown>;
const isObj = (v: unknown): v is O => typeof v === "object" && v !== null && !Array.isArray(v);
const obj = (parent: O, key: string): O => {
  if (!isObj(parent[key])) parent[key] = {};
  return parent[key] as O;
};
const setIfAbsent = (o: O, key: string, value: unknown) => {
  if (!Object.hasOwn(o, key)) o[key] = value;
};
const list = (o: O, key: string): O[] => (Array.isArray(o[key]) ? (o[key] as O[]).filter(isObj) : []);

function podTemplateDefaults(template: O): void {
  setIfAbsent(obj(template, "metadata"), "creationTimestamp", null);
  const spec = obj(template, "spec");
  setIfAbsent(spec, "dnsPolicy", "ClusterFirst");
  setIfAbsent(spec, "restartPolicy", "Always");
  setIfAbsent(spec, "schedulerName", "default-scheduler");
  setIfAbsent(spec, "terminationGracePeriodSeconds", 30);
  setIfAbsent(spec, "securityContext", {});
  // The deprecated alias the API server keeps equal to serviceAccountName, and the plain booleans it never writes
  // when false (Go bool fields with omitempty), as Kubernetes 1.35 answers on the envtest server.
  if (typeof spec.serviceAccountName === "string") setIfAbsent(spec, "serviceAccount", spec.serviceAccountName);
  for (const k of ["hostNetwork", "hostPID", "hostIPC"]) if (spec[k] === false) delete spec[k];
  for (const c of [...list(spec, "containers"), ...list(spec, "initContainers")]) {
    setIfAbsent(c, "terminationMessagePath", "/dev/termination-log");
    setIfAbsent(c, "terminationMessagePolicy", "File");
    setIfAbsent(
      c,
      "imagePullPolicy",
      typeof c.image === "string" && c.image.endsWith(":latest") ? "Always" : "IfNotPresent",
    );
    for (const p of list(c, "ports")) setIfAbsent(p, "protocol", "TCP");
    for (const probe of ["livenessProbe", "readinessProbe", "startupProbe"]) {
      if (!isObj(c[probe])) continue;
      const pr = c[probe] as O;
      setIfAbsent(pr, "timeoutSeconds", 1);
      setIfAbsent(pr, "periodSeconds", 10);
      setIfAbsent(pr, "successThreshold", 1);
      setIfAbsent(pr, "failureThreshold", 3);
    }
  }
  for (const v of list(spec, "volumes")) {
    if (isObj(v.configMap)) setIfAbsent(v.configMap, "defaultMode", 420);
    if (isObj(v.secret)) setIfAbsent(v.secret, "defaultMode", 420);
    if (isObj(v.projected)) {
      setIfAbsent(v.projected, "defaultMode", 420);
      for (const s of list(v.projected, "sources")) {
        if (isObj(s.downwardAPI)) {
          for (const item of list(s.downwardAPI, "items")) {
            if (isObj(item.fieldRef)) setIfAbsent(item.fieldRef, "apiVersion", "v1");
          }
        }
      }
    }
  }
}

/** The dry-run result's body for a render, before managed fields: defaults, server metadata and status. */
export function applyServerDefaults(rendered: KubeObject, existing = false): KubeObject {
  const o = structuredClone(rendered) as O;
  const meta = obj(o, "metadata");
  switch (o.kind) {
    case "Namespace": {
      obj(meta, "labels")["kubernetes.io/metadata.name"] = meta.name;
      setIfAbsent(obj(o, "spec"), "finalizers", ["kubernetes"]);
      o.status = { phase: "Active" };
      break;
    }
    case "Service": {
      const s = obj(o, "spec");
      setIfAbsent(s, "type", "ClusterIP");
      setIfAbsent(s, "clusterIP", "10.100.12.34");
      setIfAbsent(s, "clusterIPs", ["10.100.12.34"]);
      setIfAbsent(s, "ipFamilies", ["IPv4"]);
      setIfAbsent(s, "ipFamilyPolicy", "SingleStack");
      setIfAbsent(s, "internalTrafficPolicy", "Cluster");
      setIfAbsent(s, "sessionAffinity", "None");
      for (const p of list(s, "ports")) {
        setIfAbsent(p, "protocol", "TCP");
        setIfAbsent(p, "targetPort", p.port);
      }
      o.status = { loadBalancer: {} };
      break;
    }
    case "ValidatingAdmissionPolicy": {
      const s = obj(o, "spec");
      setIfAbsent(s, "failurePolicy", "Fail");
      const mc = obj(s, "matchConstraints");
      setIfAbsent(mc, "matchPolicy", "Equivalent");
      setIfAbsent(mc, "namespaceSelector", {});
      setIfAbsent(mc, "objectSelector", {});
      for (const r of list(mc, "resourceRules")) setIfAbsent(r, "scope", "*");
      o.status = { observedGeneration: 1, typeChecking: {} };
      break;
    }
    case "Deployment": {
      const s = obj(o, "spec");
      setIfAbsent(s, "replicas", 1);
      setIfAbsent(s, "revisionHistoryLimit", 10);
      setIfAbsent(s, "progressDeadlineSeconds", 600);
      podTemplateDefaults(obj(s, "template"));
      // The deployment controller's mark, present on every Deployment it has rolled out once.
      if (existing) obj(meta, "annotations")["deployment.kubernetes.io/revision"] = "1";
      o.status = {};
      break;
    }
    case "CronJob": {
      const s = obj(o, "spec");
      setIfAbsent(s, "concurrencyPolicy", "Allow");
      setIfAbsent(s, "suspend", false);
      setIfAbsent(s, "successfulJobsHistoryLimit", 3);
      setIfAbsent(s, "failedJobsHistoryLimit", 1);
      const jt = obj(s, "jobTemplate");
      setIfAbsent(obj(jt, "metadata"), "creationTimestamp", null);
      podTemplateDefaults(obj(obj(jt, "spec"), "template"));
      o.status = {};
      break;
    }
    case "ExternalSecret": {
      const s = obj(o, "spec");
      setIfAbsent(s, "refreshInterval", "1h0m0s");
      const t = obj(s, "target");
      setIfAbsent(t, "creationPolicy", "Owner");
      setIfAbsent(t, "deletionPolicy", "Retain");
      if (isObj(t.template)) {
        setIfAbsent(t.template, "engineVersion", "v2");
        setIfAbsent(t.template, "mergePolicy", "Replace");
      }
      break;
    }
    case "SecretStore": {
      const provider = obj(obj(o, "spec"), "provider");
      if (isObj(provider.aws)) setIfAbsent(provider.aws, "sessionTagsPolicy", "None");
      break;
    }
    case "TargetGroupBinding": {
      const s = obj(o, "spec");
      setIfAbsent(s, "targetType", "ip");
      setIfAbsent(s, "ipAddressType", "ipv4");
      setIfAbsent(s, "vpcID", "vpc-0123456789abcdef0");
      setIfAbsent(s, "targetGroupProtocol", "HTTP");
      break;
    }
    case "PodDisruptionBudget":
    case "ResourceQuota":
      o.status = {};
      break;
    default:
      break;
  }
  meta.uid = "00000000-0000-4000-8000-000000000000";
  meta.resourceVersion = "";
  meta.generation = 1;
  meta.creationTimestamp = "2026-10-20T00:00:00Z";
  return o;
}

/** The fieldsV1 a server-side apply records for the fields an applier sent. */
export function fieldsOf(v: unknown): O {
  if (!isObj(v)) return {};
  const out: O = {};
  for (const [k, val] of Object.entries(v)) {
    if (Array.isArray(val) && val.length > 0 && val.every((e) => isObj(e) && typeof e.name === "string")) {
      const l: O = {};
      for (const e of val as O[]) l[`k:${JSON.stringify({ name: e.name })}`] = { ".": {}, ...fieldsOf(e) };
      out[`f:${k}`] = l;
    } else out[`f:${k}`] = isObj(val) ? fieldsOf(val) : {};
  }
  return out;
}

function dropUpdatedFields(owned: O, updated: O) {
  for (const [name, fields] of Object.entries(updated)) {
    const held = owned[name];
    if (!isObj(held) || !isObj(fields)) continue;
    if (Object.keys(fields).length === 0) delete owned[name];
    else {
      if (Object.keys(held).length === 0) continue;
      dropUpdatedFields(held, fields);
      if (Object.keys(held).length === 0) delete owned[name];
    }
  }
}

export interface Injection {
  readonly manager: string;
  /** How the manager wrote: a controller's update (the default) or a server-side apply. */
  readonly operation?: "Apply" | "Update";
  /** Mutates the dry-run body and returns the fieldsV1 the manager now owns. */
  readonly mutate: (body: O) => O | null;
}

const id = (r: KubeRef) => `${r.kind}/${r.namespace ?? ""}/${r.name}`;

/** The chart's kinds that custom resource definitions serve, each with a status subresource. */
const CUSTOM_KINDS: ReadonlySet<string> = new Set(["SecretStore", "ExternalSecret", "TargetGroupBinding"]);
const content = (o: O): O => Object.fromEntries(Object.entries(o).filter(([k]) => k !== "metadata" && k !== "status"));
const canonical = (v: unknown): string =>
  JSON.stringify(v, (_k, x: unknown) =>
    isObj(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) : x,
  );

/** The Ready condition ESO sets on an ExternalSecret whose provider secrets in `empty` hold no value. */
function esoReady(es: O, empty: ReadonlySet<string>): O {
  const spec = isObj(es.spec) ? es.spec : {};
  const keys = [
    ...list(spec, "data").map((d) => (isObj(d.remoteRef) ? d.remoteRef.key : undefined)),
    ...list(spec, "dataFrom").map((d) => (isObj(d.extract) ? d.extract.key : undefined)),
  ];
  const missing = keys.filter((k) => typeof k === "string" && empty.has(k)).length;
  const policy = (isObj(spec.target) ? spec.target.deletionPolicy : undefined) ?? "Retain";
  if (missing === 0) return { type: "Ready", status: "True", reason: "SecretSynced" };
  if (policy === "Retain") return { type: "Ready", status: "False", reason: "SecretSyncedError" };
  const deleted = policy === "Delete" && missing === keys.length;
  return { type: "Ready", status: "True", reason: deleted ? "SecretDeleted" : "SecretSynced" };
}

/** An in-memory cluster with the requests of the hands' client. */
export class FakeCluster {
  readonly live = new Map<string, KubeObject>();
  readonly injections: Injection[] = [];
  readonly refusals = new Map<string, Exclude<DryRunOutcome, { ok: true }>>();
  readonly calls: string[] = [];
  /** the API server's own EndpointSlice (default/kubernetes); null while absent. */
  slice: KubeObject | null = null;
  /**
   * Whether the two cluster controllers act on what is applied: `running` marks a stored SecretStore or ExternalSecret
   * Ready and a TargetGroupBinding reconciled; `none` (CRDs and no controller) leaves them with no status.
   */
  controllers: "running" | "none" = "none";
  /** A Deployment's status a test holds in place of a finished rollout, by object id (running controllers only). */
  readonly rollouts = new Map<string, O>();
  /**
   * Secrets Manager names that hold no value yet. ESO's AWS provider answers each as missing: an ExternalSecret that
   * reads one is Ready=False (SecretSyncedError) under deletionPolicy Retain, the CRD's default, and under Delete
   * Ready=True (SecretDeleted) when nothing it reads holds a value, else Ready=True (SecretSynced).
   */
  readonly emptySecrets = new Set<string>();

  async apiServerSlice(): Promise<KubeObject | null> {
    await Promise.resolve(); // answers asynchronously, as the real client does
    this.calls.push("GET EndpointSlice/default/kubernetes");
    return this.slice === null ? null : structuredClone(this.slice);
  }

  /** What a dry run of `rendered` answers (also what the object looks like once applied). */
  dryRunBody(rendered: KubeObject): KubeObject {
    const existing = this.live.has(id(refOf(rendered)));
    const body = applyServerDefaults(rendered, existing) as O;
    const meta = body.metadata as O;
    const managed: O[] = [
      {
        manager: FIELD_MANAGER,
        operation: "Apply",
        fieldsType: "FieldsV1",
        fieldsV1: fieldsOf(rendered),
        time: "2026-10-20T00:00:00Z",
      },
    ];
    for (const inj of this.injections) {
      const f = inj.mutate(body);
      if (f !== null)
        managed.push({
          manager: inj.manager,
          operation: inj.operation ?? "Update",
          fieldsType: "FieldsV1",
          fieldsV1: f,
          time: "2026-10-20T00:00:01Z",
        });
    }
    meta.managedFields = managed;
    const live = this.live.get(id(refOf(rendered)));
    if (live !== undefined) {
      const lm = live.metadata as O;
      // A selection-only namespace apply leaves the administrator's label ownership intact.
      if (rendered.kind === "Namespace" && isObj(rendered.metadata) && !("labels" in rendered.metadata)) {
        meta.labels = { ...(lm.labels as O), ...(meta.labels as O) };
        meta.annotations = { ...(lm.annotations as O), ...(meta.annotations as O) };
      }
      meta.uid = lm.uid;
      meta.resourceVersion = lm.resourceVersion;
      meta.creationTimestamp = lm.creationTimestamp;
    }
    return body;
  }

  /** Stores `rendered` as if applied earlier, with an optional change to the stored copy. */
  put(rendered: KubeObject, change?: (o: O) => void, resourceVersion = "100"): void {
    this.live.set(id(refOf(rendered)), structuredClone(rendered));
    const body = this.dryRunBody(rendered) as O;
    (body.metadata as O).uid = "11111111-1111-4111-8111-111111111111";
    (body.metadata as O).creationTimestamp = "2026-10-01T00:00:00Z";
    (body.metadata as O).resourceVersion = resourceVersion;
    change?.(body);
    this.live.set(id(refOf(body)), body);
  }

  async get(ref: KubeRef): Promise<KubeObject | null> {
    await Promise.resolve(); // answers asynchronously, as the real client does
    this.calls.push(`GET ${id(ref)}`);
    const o = this.live.get(id(ref));
    return o === undefined ? null : structuredClone(o);
  }

  async list(kind: string, namespace: string): Promise<ListedObject[]> {
    await Promise.resolve(); // answers asynchronously, as the real client does
    this.calls.push(`LIST ${kind}/${namespace}`);
    const out: ListedObject[] = [];
    for (const o of this.live.values()) {
      const r = refOf(o);
      if (r.kind !== kind || r.namespace !== namespace) continue;
      const mf = ((o.metadata as O).managedFields as O[] | undefined) ?? [];
      out.push({ name: r.name, managers: [...new Set(mf.map((m) => String(m.manager)))].sort() });
    }
    return out;
  }

  private conflict(rendered: KubeObject, create: boolean): Exclude<DryRunOutcome, { ok: true }> | null {
    const held = this.live.get(id(refOf(rendered)));
    const version = (rendered.metadata as O).resourceVersion;
    if (
      create
        ? held !== undefined
        : version !== undefined && version !== (held?.metadata as O | undefined)?.resourceVersion
    )
      return { ok: false, why: "conflict", status: 409, reason: create ? "AlreadyExists" : "Conflict", fenced: "" };
    return null;
  }

  async dryRunApply(rendered: KubeObject, operation: "apply" | "create" | "claim" = "apply"): Promise<DryRunOutcome> {
    await Promise.resolve(); // answers asynchronously, as the real client does
    const ref = refOf(rendered);
    this.calls.push(`DRYRUN ${id(ref)}`);
    const conflict = this.conflict(rendered, operation === "create");
    if (conflict) return conflict;
    const refusal = this.refusals.get(id(ref));
    if (refusal) return refusal;
    if (ref.namespace !== null && !this.live.has(`Namespace//${ref.namespace}`)) {
      return { ok: false, why: "namespace_missing", status: 404, reason: "NotFound", fenced: "namespaces not found" };
    }
    const body = this.dryRunBody(rendered);
    this.creationManager(body, rendered, operation === "create");
    if (operation === "claim") this.claimRemainder(body, rendered);
    return { ok: true, object: body };
  }

  /** A forced apply takes the rendered fields from the live creation entry and leaves the rest of it in place. */
  private claimRemainder(body: KubeObject, rendered: KubeObject) {
    const live = this.live.get(id(refOf(rendered)));
    const held = ((live?.metadata as O | undefined)?.managedFields as O[] | undefined)?.find(
      (row) => row.manager === FIELD_MANAGER && row.operation === "Update",
    );
    if (!held || !isObj(held.fieldsV1)) return;
    const rest = structuredClone(held.fieldsV1);
    dropUpdatedFields(rest, fieldsOf(rendered));
    if (Object.keys(rest).length) ((body.metadata as O).managedFields as O[]).push({ ...held, fieldsV1: rest });
  }

  private creationManager(body: KubeObject, rendered: KubeObject, create: boolean) {
    const managers = (body.metadata as O).managedFields as O[];
    const entry = managers.find((row) => row.manager === FIELD_MANAGER);
    if (!entry) return;
    entry.apiVersion = body.apiVersion;
    if (create) {
      const effective = applyServerDefaults(rendered);
      delete effective.status;
      const meta = effective.metadata as O;
      for (const name of ["uid", "resourceVersion", "generation", "creationTimestamp", "managedFields"])
        delete meta[name];
      entry.operation = "Update";
      const owned = fieldsOf(effective);
      for (const other of managers) {
        if (other !== entry && other.operation === "Update" && isObj(other.fieldsV1))
          dropUpdatedFields(owned, other.fieldsV1);
      }
      entry.fieldsV1 = owned;
    }
  }

  /** Refusals the stored apply (not the dry run) answers, by object id. */
  readonly applyRefusals = new Map<string, Exclude<DryRunOutcome, { ok: true }>>();
  private version = 200;

  async handoff(ref: KubeRef, uid: string, version: string, managedFields: readonly unknown[]) {
    await Promise.resolve();
    const live = this.live.get(id(ref));
    const meta = live?.metadata as O | undefined;
    if (!meta || meta.uid !== uid || meta.resourceVersion !== version) return "changed" as const;
    meta.managedFields = structuredClone(managedFields);
    meta.resourceVersion = String(++this.version);
    return "owned" as const;
  }

  create(rendered: KubeObject): Promise<DryRunOutcome> {
    return this.apply(rendered, true);
  }

  async apply(rendered: KubeObject, create = false): Promise<DryRunOutcome> {
    await Promise.resolve(); // answers asynchronously, as the real client does
    const ref = refOf(rendered);
    this.calls.push(`APPLY ${id(ref)}`);
    const conflict = this.conflict(rendered, create);
    if (conflict) return conflict;
    const refusal = this.applyRefusals.get(id(ref)) ?? this.refusals.get(id(ref));
    if (refusal) return refusal;
    if (ref.namespace !== null && !this.live.has(`Namespace//${ref.namespace}`)) {
      return { ok: false, why: "namespace_missing", status: 404, reason: "NotFound", fenced: "namespaces not found" };
    }
    const prior = this.live.get(id(ref));
    // As put() does: once stored, the object is defaulted as an existing one (a Deployment's revision annotation).
    if (prior === undefined) this.live.set(id(ref), structuredClone(rendered));
    const body = this.dryRunBody(rendered) as O;
    const meta = body.metadata as O;
    meta.uid ??= "22222222-2222-4222-8222-222222222222";
    meta.creationTimestamp ??= "2026-10-20T00:00:00Z";
    meta.resourceVersion = String(++this.version);
    this.creationManager(body, rendered, create);
    if (prior !== undefined && CUSTOM_KINDS.has(ref.kind)) {
      // A custom resource's generation counts changes to anything but its metadata and status, and a write to the
      // main resource leaves the status as the controller last wrote it.
      const was =
        isObj(prior.metadata) && typeof prior.metadata.generation === "number" ? prior.metadata.generation : 1;
      meta.generation = canonical(content(prior)) === canonical(content(body)) ? was : was + 1;
      if (Object.hasOwn(prior, "status")) body.status = structuredClone(prior.status);
    }
    this.live.set(id(ref), body);
    if (this.controllers === "running" && ref.kind === "SecretStore") {
      body.status = { conditions: [{ type: "Ready", status: "True", reason: "Valid" }] };
    }
    if (this.controllers === "running" && ref.kind === "ExternalSecret") {
      const ready = esoReady(body, this.emptySecrets);
      // ESO stamps the generation it synced only on a sync that succeeds.
      const synced = isObj(body.status) ? body.status.syncedResourceVersion : undefined;
      const stamp = ready.status === "True" ? `${meta.generation}-0` : synced;
      body.status = { conditions: [ready], ...(stamp === undefined ? {} : { syncedResourceVersion: stamp }) };
    }
    if (this.controllers === "running" && ref.kind === "TargetGroupBinding") {
      body.status = { observedGeneration: meta.generation };
    }
    // The deployment controller's finished rollout, unless a test holds one (rollouts): every replica updated and available.
    if (this.controllers === "running" && ref.kind === "Deployment") {
      const replicas = (isObj(body.spec) && typeof body.spec.replicas === "number" ? body.spec.replicas : 1) as number;
      const roll = this.rollouts.get(id(ref));
      body.status = roll ?? {
        observedGeneration: typeof meta.generation === "number" ? meta.generation : 1,
        replicas,
        updatedReplicas: replicas,
        availableReplicas: replicas,
        readyReplicas: replicas,
        conditions: [
          { type: "Available", status: "True", reason: "MinimumReplicasAvailable" },
          { type: "Progressing", status: "True", reason: "NewReplicaSetAvailable" },
        ],
      };
    }
    return { ok: true, object: structuredClone(body) };
  }
}
