import { type Transport, TransportError } from "../../awslite/http.js";
import {
  DNS_LABEL,
  DNS_SUBDOMAIN,
  isObject,
  KUBE_KINDS,
  KubeClientError,
  type KubeKind,
  type KubeRef,
  objectPath,
  sameIdentity,
} from "../../install/kube/address.js";
import { defendAccessIndex, KUBE_UID } from "../../install/kube/identity.js";

const DEADLINE_MS = 15_000;
const CONNECT_DEADLINE_MS = 5_000;
const ANSWER_MAX_BYTES = 4 * 1024 * 1024;
const LIST_MAX_BYTES = 16 * 1024 * 1024;
const LIST_PAGE = 500;
const LIST_MAX_PAGES = 20;

export class RetireReadError extends KubeClientError {
  constructor(
    readonly subject: string,
    cause?: unknown,
  ) {
    super(cause instanceof KubeClientError ? cause.code : "KUBE_BAD_RESPONSE", `could not verify ${subject}`);
  }
}

/** Warden's own admission policies: the only policy names a refusal repeats, since the client quotes no server text. */
export const WARDEN_ADMISSION_POLICIES = Object.freeze([
  "wardensec-guard",
  "wardensec-guard-shared",
  "wardensec-guard-connect",
  "wardensec-images",
  "wardensec-namespace",
] as const);
export type WardenAdmissionPolicy = (typeof WARDEN_ADMISSION_POLICIES)[number];

/** A write a ValidatingAdmissionPolicy denied (HTTP 422): the policy when it is one of Warden's, else null. */
export class AdmissionRefused extends KubeClientError {
  constructor(readonly policy: WardenAdmissionPolicy | null) {
    super("KUBE_ADMISSION_REFUSED", `admission policy ${policy ?? "outside Warden"} refused a Kubernetes write`);
  }
}

/** The policy a 422 Status names when a ValidatingAdmissionPolicy denied the request; undefined for any other 422. */
function admissionRefusal(body: Buffer): WardenAdmissionPolicy | null | undefined {
  let status: unknown;
  try {
    status = JSON.parse(body.toString("utf8"));
  } catch {
    return undefined;
  }
  if (
    !isObject(status) ||
    status.kind !== "Status" ||
    status.code !== 422 ||
    status.reason !== "Invalid" ||
    typeof status.message !== "string"
  )
    return undefined;
  // The API server's own words for a policy denial, from the start: a webhook's answer begins "admission webhook".
  const named =
    /^[a-z0-9.-]{1,253} "[^"]{0,253}" is forbidden: ValidatingAdmissionPolicy '([^']{1,253})' with binding '([^']{1,253})' denied request: /.exec(
      status.message,
    );
  if (!named) return undefined;
  return WARDEN_ADMISSION_POLICIES.find((policy) => policy === named[1] && policy === named[2]) ?? null;
}

export type DeleteOutcome = "deleted" | "absent";

export interface KubeDeleterOptions {
  readonly transport: Transport;
  readonly host: string;
  readonly token: () => Promise<string>;
}

export interface LiveKubeObject {
  readonly name: string;
  readonly uid: string;
  readonly version: string;
  readonly creationTimestamp?: string;
  readonly terminating?: boolean;
  /** What other controllers still have to clean up before Kubernetes lets the object go. */
  readonly finalizers?: readonly string[];
  readonly install: unknown;
  readonly part: unknown;
}

export interface NamespacedObject extends LiveKubeObject {
  readonly group: string;
  readonly plural: string;
  readonly kind?: string;
  readonly terminal?: boolean;
  readonly writerServiceAccount?: boolean;
  readonly owners?: readonly { uid: string; kind: string }[];
}

interface InventoryEntry {
  group: string;
  plural: string;
  kind: string;
  name: string;
}

// Kubernetes' own finalizers name no controller a person could look for.
const BUILT_IN_FINALIZERS = new Set(["foregroundDeletion", "orphan", "kubernetes"]);
const FINALIZER = /^[a-z0-9][a-z0-9./-]{0,252}$/i;

function metadata(value: unknown): LiveKubeObject {
  const meta = isObject(value) && isObject(value.metadata) ? value.metadata : null;
  if (
    meta === null ||
    typeof meta.name !== "string" ||
    !DNS_SUBDOMAIN.test(meta.name) ||
    typeof meta.uid !== "string" ||
    !KUBE_UID.test(meta.uid) ||
    typeof meta.resourceVersion !== "string" ||
    !KUBE_UID.test(meta.resourceVersion)
  ) {
    throw new KubeClientError("KUBE_BAD_RESPONSE", "an object did not have a readable name and UID");
  }
  const labels = isObject(meta.labels) ? meta.labels : {};
  const finalizers = (Array.isArray(meta.finalizers) ? meta.finalizers : [])
    .filter((f): f is string => typeof f === "string" && FINALIZER.test(f) && !BUILT_IN_FINALIZERS.has(f))
    .slice(0, 8);
  return {
    name: meta.name,
    uid: meta.uid,
    version: meta.resourceVersion,
    ...(typeof meta.creationTimestamp === "string" ? { creationTimestamp: meta.creationTimestamp } : {}),
    ...(typeof meta.deletionTimestamp === "string" ? { terminating: true } : {}),
    ...(finalizers.length ? { finalizers } : {}),
    install: labels["wardensec.ai/install-id"],
    part: labels["app.kubernetes.io/part-of"],
  };
}

function records(value: unknown, field: string): Record<string, unknown>[] {
  const entries = isObject(value) ? value[field] : null;
  if (!Array.isArray(entries) || !entries.every(isObject)) {
    throw new KubeClientError("KUBE_BAD_RESPONSE", `Kubernetes did not return ${field}`);
  }
  return entries;
}

/**
 * A resource served only for reading (metrics.k8s.io PodMetrics: get and list, computed from the pods it reports on)
 * holds nothing a client wrote and nothing namespace deletion removes: the namespace controller deletes only resources
 * that advertise delete. Any verb outside get, list and watch, including an unknown one, counts as a write.
 */
const readOnly = (verbs: readonly unknown[]) => verbs.every((v) => v === "get" || v === "list" || v === "watch");

/** The retire identity reads and deletes through separate requests. Kubernetes enforces the UID and resource version on each delete. */
export class KubeDeleter {
  constructor(private readonly opts: KubeDeleterOptions) {}

  private async send(
    method: "GET" | "DELETE" | "PATCH",
    path: string,
    query: string,
    maxBytes: number,
    body = Buffer.alloc(0),
    accept = "application/json",
    beforeSend?: () => void,
    patchType?: string,
  ) {
    let res: Awaited<ReturnType<Transport>>;
    const unavailable = (error: unknown) => {
      const why = error instanceof TransportError ? error.failure : "network";
      return new KubeClientError("KUBE_UNAVAILABLE", `the API server did not answer (${why})`);
    };
    const token = await this.opts.token().catch((e: unknown) => {
      throw unavailable(e);
    });
    beforeSend?.();
    try {
      res = await this.opts.transport({
        method,
        host: this.opts.host,
        path,
        queryString: query,
        headers: {
          accept,
          authorization: `Bearer ${token}`,
          ...(method === "DELETE" ? { "content-type": "application/json" } : {}),
          ...(patchType ? { "content-type": patchType } : {}),
        },
        body,
        maxResponseBytes: maxBytes,
        deadlineMs: DEADLINE_MS,
        connectDeadlineMs: CONNECT_DEADLINE_MS,
      });
    } catch (e) {
      throw unavailable(e);
    }
    if (res.status === 409 && method !== "GET")
      throw new KubeClientError("KUBE_OBJECT_CHANGED", "the object changed before the write");
    if (res.status === 403) throw new KubeClientError("KUBE_FORBIDDEN", "a Kubernetes request was forbidden");
    if (res.status === 401) throw new KubeClientError("KUBE_UNAUTHORIZED", "the API server refused the token");
    if (res.status === 422 && method !== "GET") {
      const refusal = admissionRefusal(res.body);
      if (refusal !== undefined) throw new AdmissionRefused(refusal);
    }
    return res;
  }

  private async read(
    path: string,
    query = "",
    mode: "discovery" | KubeRef | "metadata" | "negotiated-list" = "discovery",
  ): Promise<unknown> {
    const partial = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1";
    const accept =
      mode === "metadata" ? partial : mode === "negotiated-list" ? partial + ",application/json;q=0.9" : undefined;
    const res = await this.send("GET", path, query, LIST_MAX_BYTES, undefined, accept);
    if (typeof mode === "object" && res.status === 404) {
      const status = JSON.parse(res.body.toString("utf8")) as unknown;
      if (
        isObject(status) &&
        status.kind === "Status" &&
        status.reason === "NotFound" &&
        isObject(status.details) &&
        status.details.name === mode.name &&
        status.details.kind === KUBE_KINDS[mode.kind].plural &&
        (status.details.group ?? "") === (mode.apiVersion.includes("/") ? mode.apiVersion.split("/")[0] : "")
      )
        return null;
    }
    if (res.status !== 200) throw new KubeClientError("KUBE_BAD_RESPONSE", `Kubernetes GET answered ${res.status}`);
    const body: unknown = JSON.parse(res.body.toString("utf8"));
    if (typeof mode === "object") sameIdentity(body, mode);
    return body;
  }

  async get(ref: KubeRef): Promise<LiveKubeObject | null> {
    try {
      const body = await this.read(objectPath(ref), "", ref);
      return body === null ? null : metadata(body);
    } catch (e) {
      throw new RetireReadError(`${ref.kind}/${ref.name}`, e);
    }
  }

  contents(namespace: string, required: readonly KubeKind[] = []): Promise<NamespacedObject[]> {
    return this.discover(namespace, required);
  }

  async inventory(namespace: string): Promise<InventoryEntry[]> {
    const inventory: InventoryEntry[] = [];
    await this.discover(namespace, [], inventory);
    return inventory;
  }

  /** Consult every served version. Inventory includes APIs outside the retire role's resource list. */
  private async discover(
    namespace: string,
    required: readonly KubeKind[],
    inventory?: InventoryEntry[],
  ): Promise<NamespacedObject[]> {
    const allPersisted = inventory !== undefined;
    if (!DNS_LABEL.test(namespace)) throw new KubeClientError("KUBE_BAD_OBJECT", "invalid namespace");
    const allowed = new Set(
      Object.values(KUBE_KINDS)
        .filter((k) => k.namespaced)
        .map((k) => `${k.apiVersion.includes("/") ? k.apiVersion.split("/")[0] : ""}/${k.plural}`),
    );
    // Discovery covers cluster-scoped pins too. Their values are read only by exact GET.
    const missing = new Map<string, KubeKind>(
      required.map((kind) => {
        const { apiVersion, plural } = KUBE_KINDS[kind];
        const root = apiVersion.includes("/") ? `/apis/${apiVersion}` : `/api/${apiVersion}`;
        return [`${root}/${plural}`, kind] as const;
      }),
    );
    const groups = new Set([...allowed].map((key) => key.split("/")[0]));
    for (const kind of required) groups.add(KUBE_KINDS[kind].apiVersion.split("/")[0]);
    const roots = new Map([["/api/v1", ""]]);
    for (const group of records(await this.read("/apis"), "groups")) {
      if (typeof group.name !== "string" || !DNS_SUBDOMAIN.test(group.name))
        throw new KubeClientError("KUBE_BAD_RESPONSE", "invalid API group");
      if (!allPersisted && !groups.has(group.name)) continue;
      const versions = records(group, "versions");
      if (versions.length === 0) throw new KubeClientError("KUBE_BAD_RESPONSE", "an API group had no versions");
      for (const version of versions) {
        if (
          typeof version.version !== "string" ||
          !DNS_LABEL.test(version.version) ||
          version.groupVersion !== `${group.name}/${version.version}`
        )
          throw new KubeClientError("KUBE_BAD_RESPONSE", "invalid API version");
        roots.set(`/apis/${version.groupVersion}`, group.name);
      }
    }
    if (roots.size > 256) throw new KubeClientError("KUBE_TOO_MANY", "too many API versions");
    const seen = new Set<string>();
    const objects: NamespacedObject[] = [];
    for (const [root, group] of roots) {
      for (const resource of records(await this.read(root), "resources")) {
        if (typeof resource.namespaced !== "boolean" || typeof resource.name !== "string")
          throw new KubeClientError("KUBE_BAD_RESPONSE", "invalid API resource");
        const address = `${root}/${resource.name}`;
        const requiredKind = missing.get(address);
        if (requiredKind && KUBE_KINDS[requiredKind].namespaced === resource.namespaced) missing.delete(address);
        if (!resource.namespaced || resource.name.includes("/")) continue;
        const plural = resource.name;
        if (!DNS_LABEL.test(plural) || !Array.isArray(resource.verbs))
          throw new KubeClientError("KUBE_BAD_RESPONSE", "invalid namespaced API resource");
        if (
          allPersisted
            ? !resource.verbs.some((v) => ["list", "delete", "deletecollection", "update"].includes(v)) ||
              readOnly(resource.verbs)
            : !allowed.has(`${group}/${plural}`)
        )
          continue;
        if (allPersisted && (typeof resource.kind !== "string" || !/^[A-Za-z][A-Za-z0-9]{0,127}$/.test(resource.kind)))
          throw new RetireReadError(`resource kind for ${plural}`);
        if (!resource.verbs.includes("list"))
          throw new KubeClientError("KUBE_BAD_RESPONSE", `cannot list ${group || "core"}/${plural}`);
        const key = allPersisted ? address : `${group}/${plural}`;
        if (seen.has(key)) continue;
        seen.add(key);
        await this.listMetadata(
          root,
          group,
          namespace,
          plural,
          objects,
          inventory ? { kind: String(resource.kind), entries: inventory } : undefined,
        );
      }
    }
    for (const kind of missing.values()) throw new RetireReadError(`discovery for ${kind}`);
    if (allPersisted) return objects;
    // These built-in dependant kinds are required even if discovery omits them.
    await this.listMetadata("/apis/apps/v1", "apps", namespace, "replicasets", objects);
    await this.listMetadata("/api/v1", "", namespace, "pods", objects);
    await this.listMetadata("/apis/batch/v1", "batch", namespace, "jobs", objects);
    return objects;
  }

  private async listMetadata(
    root: string,
    group: string,
    namespace: string,
    plural: string,
    objects: NamespacedObject[],
    inventory?: { kind: string; entries: InventoryEntry[] },
  ) {
    const key = `${group}/${plural}`;
    const path = `${root}/namespaces/${namespace}/${plural}`;
    const tokens = new Set<string>();
    let token = "";
    for (let page = 0; ; page++) {
      if (page === LIST_MAX_PAGES) throw new KubeClientError("KUBE_TOO_MANY", `too many pages for ${key}`);
      const workload = plural === "pods" || plural === "jobs";
      const result = await this.read(
        path,
        `limit=${LIST_PAGE}${token ? `&continue=${encodeURIComponent(token)}` : ""}`,
        !inventory && workload ? "discovery" : inventory && group ? "negotiated-list" : "metadata",
      );
      if (!isObject(result) || !isObject(result.metadata))
        throw new KubeClientError("KUBE_BAD_RESPONSE", `unreadable listing for ${key}`);
      const partial = result.kind === "PartialObjectMetadataList" && result.apiVersion === "meta.k8s.io/v1";
      const native =
        group !== "" &&
        result.apiVersion === root.slice("/apis/".length) &&
        typeof result.kind === "string" &&
        result.kind !== "Status" &&
        Array.isArray(result.items);
      if (inventory && !partial && !native) throw new RetireReadError(`metadata listing for ${plural}`);
      const empty =
        result.kind === "PartialObjectMetadataList" &&
        result.apiVersion === "meta.k8s.io/v1" &&
        typeof result.metadata.resourceVersion === "string" &&
        KUBE_UID.test(result.metadata.resourceVersion) &&
        result.items === null;
      const entries = empty ? [] : records(result, "items");
      const count = result.metadata.remainingItemCount;
      if (
        (count !== undefined && (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0)) ||
        (entries.length === 0 && (result.metadata.continue || count)) ||
        (count && !result.metadata.continue)
      )
        throw new RetireReadError(`listing for ${plural}`);
      for (const entry of entries) {
        if (!isObject(entry.metadata) || entry.metadata.namespace !== namespace)
          throw new KubeClientError("KUBE_BAD_RESPONSE", `listing for ${key} returned another namespace`);
        if (inventory) {
          const name = entry.metadata.name;
          if (typeof name !== "string" || !name.length || /\p{C}/u.test(name))
            throw new RetireReadError(`object name for ${key}`);
          inventory.entries.push({ group, plural, kind: inventory.kind, name });
          if (inventory.entries.length > 20_000)
            throw new KubeClientError("KUBE_TOO_MANY", "too many objects in the namespace");
          continue;
        }
        const refs = entry.metadata.ownerReferences;
        if (
          refs !== undefined &&
          (!Array.isArray(refs) ||
            !refs.every(
              (owner) =>
                isObject(owner) &&
                typeof owner.kind === "string" &&
                typeof owner.uid === "string" &&
                KUBE_UID.test(owner.uid),
            ))
        )
          throw new KubeClientError("KUBE_BAD_RESPONSE", "an object's owner UIDs could not be read");
        const owners = Array.isArray(refs)
          ? refs.map((owner) => ({ uid: owner.uid as string, kind: owner.kind as string }))
          : [];
        const status = isObject(entry.status) ? entry.status : {};
        const terminal =
          plural === "pods"
            ? status.phase === "Succeeded" || status.phase === "Failed"
            : Array.isArray(status.conditions) &&
              status.conditions.some(
                (condition: unknown) =>
                  isObject(condition) &&
                  condition.status === "True" &&
                  (condition.type === "Complete" || condition.type === "Failed"),
              );
        const spec = isObject(entry.spec) ? entry.spec : {};
        const podSpec = plural === "pods" ? spec : isObject(spec.template) ? spec.template.spec : null;
        const sa = isObject(podSpec) ? podSpec.serviceAccountName : null;
        const writerServiceAccount = sa === "wardensec" || sa === "wardensec-console" || sa === "wardensec-egress";
        objects.push({
          group,
          plural,
          ...metadata(entry),
          owners,
          ...(workload ? { terminal, writerServiceAccount } : {}),
        });
        if (objects.length > 20_000) throw new KubeClientError("KUBE_TOO_MANY", "too many objects in the namespace");
      }
      const next = result.metadata.continue;
      if (next === undefined || next === "") break;
      if (typeof next !== "string" || next.length > 4096 || tokens.has(next))
        throw new KubeClientError("KUBE_BAD_RESPONSE", `invalid continuation for ${key}`);
      token = next;
      tokens.add(next);
    }
  }

  async freeze(ref: KubeRef, uid: string, install: string, beforeSend?: () => void): Promise<boolean> {
    if (ref.namespace !== "wardensec" || (ref.kind !== "Deployment" && ref.kind !== "CronJob"))
      throw new KubeClientError("KUBE_BAD_OBJECT", "invalid writer");
    const path = objectPath(ref);
    const deployment = ref.kind === "Deployment";
    const read = async () => {
      const object = await this.read(path, "", ref);
      if (object === null) return null;
      if (!isObject(object) || !isObject(object.spec)) throw new RetireReadError(ref.name);
      const live = metadata(object);
      if (live.uid !== uid || live.install !== install || live.part !== "wardensec")
        throw new KubeClientError("KUBE_OBJECT_CHANGED", "the writer identity changed");
      const generation = isObject(object.metadata) ? object.metadata.generation : undefined;
      return { live, generation, spec: object.spec, status: isObject(object.status) ? object.status : {} };
    };
    let current = await read();
    if (current === null) return true;
    if (deployment ? current.spec.replicas !== 0 : current.spec.suspend !== true) {
      if (!beforeSend) return false;
      const patch = [
        { op: "test", path: "/metadata/uid", value: uid },
        { op: "test", path: "/metadata/resourceVersion", value: current.live.version },
        deployment
          ? { op: "replace", path: "/spec/replicas", value: 0 }
          : { op: "add", path: "/spec/suspend", value: true },
      ];
      const response = await this.send(
        "PATCH",
        deployment ? `${path}/scale` : path,
        "",
        ANSWER_MAX_BYTES,
        Buffer.from(JSON.stringify(patch)),
        "application/json",
        beforeSend,
        "application/json-patch+json",
      );
      if (response.status !== 200) throw new RetireReadError(ref.name);
      current = await read();
    }
    if (current === null) return true;
    return deployment
      ? current.spec.replicas === 0 &&
          (current.generation === undefined ||
            (typeof current.generation === "number" &&
              typeof current.status.observedGeneration === "number" &&
              current.status.observedGeneration >= current.generation)) &&
          [current.status.replicas, current.status.readyReplicas, current.status.availableReplicas].every(
            (count) => count === undefined || count === 0,
          )
      : current.spec.suspend === true &&
          (current.status.active === undefined ||
            (Array.isArray(current.status.active) && !current.status.active.length));
  }

  async delete(ref: KubeRef, uid: string, version: string, beforeSend?: () => void): Promise<DeleteOutcome> {
    if (defendAccessIndex(ref) >= 0) return this.deletePinned(ref, uid, version, "Orphan", beforeSend);
    if (ref.namespace !== "wardensec") throw new KubeClientError("KUBE_BAD_OBJECT", "outside the retirement inventory");
    return await this.deletePinned(ref, uid, version, "Foreground", beforeSend);
  }

  /** Called using the customer's administrator session after the bootstrap UID and namespace inventory checks. */
  async deleteWithIdentity(
    ref: KubeRef,
    uid: string,
    version: string,
    beforeSend?: () => void,
  ): Promise<DeleteOutcome> {
    return await this.deletePinned(ref, uid, version, "Orphan", beforeSend);
  }

  /**
   * A Lease by exact name, with its labels. Leases are no chart kind: the live-event reader creates its own at run
   * time (src/lane/lease.ts), and only the administrator's eks-access-remove reads one, to delete it.
   */
  async lease(namespace: string, name: string): Promise<(LiveKubeObject & { labels: Record<string, unknown> }) | null> {
    if (!DNS_LABEL.test(namespace) || !DNS_SUBDOMAIN.test(name))
      throw new KubeClientError("KUBE_BAD_OBJECT", "invalid Lease address");
    const res = await this.send("GET", leasePath(namespace, name), "", ANSWER_MAX_BYTES);
    if (res.status !== 200 && res.status !== 404)
      throw new KubeClientError("KUBE_BAD_RESPONSE", `Kubernetes GET answered ${res.status}`);
    let body: unknown;
    try {
      body = JSON.parse(res.body.toString("utf8"));
    } catch {
      throw new KubeClientError("KUBE_BAD_RESPONSE", "Kubernetes GET answered no JSON");
    }
    if (res.status === 404) {
      if (
        isObject(body) &&
        body.kind === "Status" &&
        body.reason === "NotFound" &&
        isObject(body.details) &&
        body.details.name === name &&
        body.details.kind === "leases" &&
        body.details.group === "coordination.k8s.io"
      )
        return null;
      throw new KubeClientError("KUBE_BAD_RESPONSE", "Kubernetes GET answered 404 for another object");
    }
    if (
      !isObject(body) ||
      body.apiVersion !== "coordination.k8s.io/v1" ||
      body.kind !== "Lease" ||
      !isObject(body.metadata) ||
      body.metadata.name !== name ||
      body.metadata.namespace !== namespace
    )
      throw new KubeClientError("KUBE_BAD_RESPONSE", "the API server returned another object");
    return { ...metadata(body), labels: isObject(body.metadata.labels) ? body.metadata.labels : {} };
  }

  /** Called using the customer's administrator session, with the UID and version just read. */
  async deleteLease(
    namespace: string,
    name: string,
    uid: string,
    version: string,
    beforeSend?: () => void,
  ): Promise<DeleteOutcome> {
    if (!DNS_LABEL.test(namespace) || !DNS_SUBDOMAIN.test(name))
      throw new KubeClientError("KUBE_BAD_OBJECT", "invalid Lease address");
    return await this.deleteAt(
      leasePath(namespace, name),
      uid,
      version,
      "Background",
      async () => (await this.lease(namespace, name)) === null,
      beforeSend,
    );
  }

  private async deletePinned(
    ref: KubeRef,
    uid: string,
    version: string,
    propagationPolicy: "Foreground" | "Orphan",
    beforeSend?: () => void,
  ): Promise<DeleteOutcome> {
    return await this.deleteAt(
      objectPath(ref),
      uid,
      version,
      propagationPolicy,
      async () => (await this.get(ref)) === null,
      beforeSend,
    );
  }

  private async deleteAt(
    path: string,
    uid: string,
    version: string,
    propagationPolicy: "Foreground" | "Orphan" | "Background",
    gone: () => Promise<boolean>,
    beforeSend?: () => void,
  ): Promise<DeleteOutcome> {
    if (!KUBE_UID.test(uid) || !KUBE_UID.test(version)) throw new KubeClientError("KUBE_BAD_OBJECT", "invalid UID");
    const body = Buffer.from(
      JSON.stringify({
        apiVersion: "v1",
        kind: "DeleteOptions",
        preconditions: { uid, resourceVersion: version },
        propagationPolicy,
      }),
    );
    const res = await this.send("DELETE", path, "", ANSWER_MAX_BYTES, body, "application/json", beforeSend);
    if (res.status === 200 || res.status === 202) return "deleted";
    if (res.status === 404 && (await gone())) return "absent";
    throw new KubeClientError("KUBE_BAD_RESPONSE", `Kubernetes DELETE answered ${res.status}`);
  }
}

const leasePath = (namespace: string, name: string) =>
  `/apis/coordination.k8s.io/v1/namespaces/${namespace}/leases/${name}`;
