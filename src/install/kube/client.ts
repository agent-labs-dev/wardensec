import { type Transport, TransportError } from "../../awslite/http.js";
import {
  collectionPath,
  DNS_SUBDOMAIN,
  fence,
  isObject,
  KubeClientError,
  type KubeKind,
  type KubeObject,
  type KubeRef,
  objectPath,
  refOf,
  sameIdentity,
} from "./address.js";

// The addressing the hands' callers use, from its own module (address.ts) so the retire tree can share it.
export {
  collectionPath,
  endpointOf,
  fence,
  KUBE_KINDS,
  type KubeClientCode,
  KubeClientError,
  type KubeEndpoint,
  type KubeKind,
  type KubeObject,
  type KubeRef,
  kubeTransport,
  objectPath,
  refOf,
} from "./address.js";

// The Kubernetes client of the gate's hands. The client keeps such text only as
// `fenced`, printable ASCII and bounded, for a card to show inside a fence; it is never a code, a label or a log format
// (Principle 10).

export const FIELD_MANAGER = "wardensec-gate";
const APPLY_CONTENT_TYPE = "application/apply-patch+yaml";
const API_SERVER_SLICE = "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes";
const DEADLINE_MS = 15_000;
const CONNECT_DEADLINE_MS = 5_000;
const OBJECT_MAX_BYTES = 4 * 1024 * 1024;
const LIST_MAX_BYTES = 16 * 1024 * 1024;
const LIST_PAGE = 500;
const LIST_MAX_PAGES = 20;
const LOG_TAIL_LINES = 20;
const LOG_TAIL_BYTES = 16 * 1024;
const DNS_LABEL_NS = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
/** A named API group and version: a DNS name, a slash, a Kubernetes version. */
const GROUP_VERSION = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\/v[0-9]+((alpha|beta)[0-9]+)?$/;
/** A served resource's plural; a subresource (with a slash) is not a resource. */
const RESOURCE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
/** The API server's words for an admission webhook it could not call (its ErrCallingWebhook), with the name quoted. */
const FAILED_WEBHOOK = /failed calling webhook "([^"]{1,253})"/;
interface Refused {
  readonly ok: false;
  readonly status: number;
  /** The Status reason when it is one word, otherwise "Unknown". */
  readonly reason: string;
  /** The server's message, fenced. */
  readonly fenced: string;
  /** The admission policy and binding that denied the request, from the Status details' causes, when one did. */
  readonly admission?: AdmissionDenial;
}

/** A ValidatingAdmissionPolicy denial as the API server records it in a Status cause. */
export interface AdmissionDenial {
  readonly policy: string;
  readonly binding: string;
  readonly message: string;
}

/** The API server's cause for a policy denial: ValidatingAdmissionPolicy '<policy>' with binding '<binding>' denied request: <message>. */
const POLICY_CAUSE =
  /^ValidatingAdmissionPolicy '([^']{1,253})' with binding '([^']{1,253})' denied request: ([ -~]{1,1024})$/;

/** The single policy denial a Status names in its details' causes; none when it names no policy or more than one. */
function admissionDenial(details: Record<string, unknown>): AdmissionDenial | undefined {
  const causes = Array.isArray(details.causes) ? details.causes : [];
  const denials = causes.flatMap((cause) => {
    const found = isObject(cause) && typeof cause.message === "string" ? POLICY_CAUSE.exec(cause.message) : null;
    const [, policy, binding, message] = found ?? [];
    return policy && binding && message && DNS_SUBDOMAIN.test(policy) && DNS_SUBDOMAIN.test(binding)
      ? [{ policy, binding, message }]
      : [];
  });
  return denials.length === 1 ? denials[0] : undefined;
}
export type DryRunOutcome =
  | { readonly ok: true; readonly object: KubeObject }
  | (Refused & {
      /**
       * `conflict`: another field manager owns a field the render sets (409). `namespace_missing`: the object's
       * namespace does not exist yet, so a namespaced object cannot be dry-run before the Namespace is applied.
       * `not_served`: a 404 that names no missing namespace, so the cluster does not serve the kind at all (its CRD,
       * or the version the chart writes, is absent: install/kube/prerequisites.ts names the controller that serves it).
       * `refused`: admission, validation or RBAC said no.
       */
      readonly why: "conflict" | "namespace_missing" | "not_served" | "refused";
    })
  | (Refused & {
      /** A 500 whose message says the API server failed calling an admission webhook (its failurePolicy is Fail). */
      readonly why: "webhook_unreachable";
      /** The webhook's name as the server named it, when it is a DNS name; null otherwise. */
      readonly webhook: string | null;
    });

/** What an apply answers: the stored object, or the same refusals a dry run gives. */
export type ApplyOutcome = DryRunOutcome;

/** What workloadObjects returns: the raw items, judged by install/kube/workloads.ts. */
export interface WorkloadObjects {
  readonly deployments: readonly KubeObject[];
  readonly jobs: readonly KubeObject[];
  readonly pods: readonly KubeObject[];
}

export interface ListedObject {
  readonly name: string;
  /** The field managers on the object, sorted, each checked as a manager name or replaced. */
  readonly managers: readonly string[];
}

const MANAGER = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
/** A field manager as the plan may carry it: a closed shape, or a placeholder. */
export function managerName(v: unknown): string {
  return typeof v === "string" && MANAGER.test(v) ? v : "(unprintable manager)";
}

export interface KubeClientOptions {
  readonly transport: Transport;
  /** The API server's host name, no scheme or port. */
  readonly host: string;
  /** The hands' token source (token.ts). */
  readonly token: () => Promise<string>;
}

interface Answer {
  readonly status: number;
  readonly body: unknown;
}

export interface ControllerPodBinding {
  readonly serviceAccount: string;
  readonly irsaRoleArn: string | null;
}

export class KubeClient {
  constructor(private readonly opts: KubeClientOptions) {}

  /** One request; `internalError` hands a JSON 500 back to the caller instead of refusing it as unavailable. */
  private async send(
    method: "GET" | "PATCH" | "POST" | "PUT",
    path: string,
    query: string,
    body: string | null,
    maxBytes: number,
    internalError = false,
    asText = false,
    contentType = APPLY_CONTENT_TYPE,
  ): Promise<Answer> {
    const headers: Record<string, string> = {
      accept: asText ? "text/plain" : "application/json",
      authorization: `Bearer ${await this.opts.token()}`,
    };
    if (body !== null) headers["content-type"] = contentType;
    let res: Awaited<ReturnType<Transport>>;
    try {
      res = await this.opts.transport({
        method,
        host: this.opts.host,
        path,
        queryString: query,
        headers,
        body: Buffer.from(body ?? "", "utf8"),
        maxResponseBytes: maxBytes,
        deadlineMs: DEADLINE_MS,
        connectDeadlineMs: CONNECT_DEADLINE_MS,
      });
    } catch (e) {
      const why = e instanceof TransportError ? e.failure : "network";
      throw new KubeClientError("KUBE_UNAVAILABLE", `the API server did not answer (${why})`);
    }
    if (res.status === 401) throw new KubeClientError("KUBE_UNAUTHORIZED", "the API server refused the token");
    const unavailable = () => new KubeClientError("KUBE_UNAVAILABLE", `the API server answered ${res.status}`);
    const admitted = internalError && res.status === 500;
    if (res.status === 429 || (res.status >= 500 && !admitted) || res.status < 200) throw unavailable();
    if (asText) return { status: res.status, body: res.body.toString("utf8") };
    let parsed: unknown;
    try {
      parsed = JSON.parse(res.body.toString("utf8"));
    } catch {
      // A path no API group serves can answer a plain-text 404; it says nothing more than its status.
      if (res.status === 404) return { status: 404, body: {} };
      if (admitted) throw unavailable();
      throw new KubeClientError("KUBE_BAD_RESPONSE", `a ${res.status} answer that is not JSON`);
    }
    if (!isObject(parsed))
      throw new KubeClientError("KUBE_BAD_RESPONSE", `a ${res.status} answer that is not an object`);
    return { status: res.status, body: parsed };
  }

  /** Administrator bootstrap uses a collection POST. A conflict never becomes a patch. */
  async createAccessObject(object: KubeObject): Promise<KubeObject | null> {
    const ref = refOf(object);
    const answer = await this.send(
      "POST",
      collectionPath(ref.kind, ref.namespace),
      `fieldManager=${FIELD_MANAGER}&fieldValidation=Strict`,
      JSON.stringify(object),
      OBJECT_MAX_BYTES,
      false,
      false,
      "application/json",
    );
    if (answer.status === 409) return null;
    if (answer.status !== 201)
      throw new KubeClientError("KUBE_BAD_RESPONSE", `create ${ref.kind} answered ${answer.status}`);
    sameIdentity(answer.body, ref);
    return answer.body as KubeObject;
  }

  /** Update an existing administrator-owned object, with both identity and version preconditions. */
  async replaceAccessObject(object: KubeObject, uid: string, version: string): Promise<KubeObject> {
    const ref = refOf(object);
    if (!isObject(object.metadata) || !uid || !version)
      throw new KubeClientError("KUBE_BAD_OBJECT", "missing update identity");
    const body = { ...object, metadata: { ...object.metadata, uid, resourceVersion: version } };
    const a = await this.send(
      "PUT",
      objectPath(ref),
      `fieldManager=${FIELD_MANAGER}&fieldValidation=Strict`,
      JSON.stringify(body),
      OBJECT_MAX_BYTES,
      false,
      false,
      "application/json",
    );
    if (a.status !== 200)
      throw new KubeClientError("KUBE_BAD_RESPONSE", `update ${ref.kind}/${ref.name} answered ${a.status}`);
    sameIdentity(a.body, ref);
    return a.body as KubeObject;
  }

  /** The live object, or null when it does not exist. */
  async get(ref: KubeRef): Promise<KubeObject | null> {
    const a = await this.send("GET", objectPath(ref), "", null, OBJECT_MAX_BYTES);
    if (a.status === 404) return null;
    if (a.status === 403) throw new KubeClientError("KUBE_FORBIDDEN", `GET ${ref.kind} was forbidden`);
    if (a.status !== 200) throw new KubeClientError("KUBE_BAD_RESPONSE", `GET ${ref.kind} answered ${a.status}`);
    sameIdentity(a.body, ref);
    return a.body as KubeObject;
  }

  /**
   * the API server's own EndpointSlice, `default/kubernetes`, the one object outside the chart's kinds the hands read
   * (the control plane's addresses, for the egress pins).
   */
  async apiServerSlice(): Promise<KubeObject | null> {
    const a = await this.send("GET", API_SERVER_SLICE, "", null, OBJECT_MAX_BYTES);
    if (a.status === 404) return null;
    if (a.status === 403) throw new KubeClientError("KUBE_FORBIDDEN", "GET EndpointSlice was forbidden");
    if (a.status !== 200) throw new KubeClientError("KUBE_BAD_RESPONSE", `GET EndpointSlice answered ${a.status}`);
    const body = a.body as Record<string, unknown>;
    const meta = isObject(body.metadata) ? body.metadata : {};
    if (
      body.apiVersion !== "discovery.k8s.io/v1" ||
      body.kind !== "EndpointSlice" ||
      meta.name !== "kubernetes" ||
      meta.namespace !== "default"
    ) {
      throw new KubeClientError("KUBE_BAD_RESPONSE", "the answer for EndpointSlice names another object");
    }
    return body as KubeObject;
  }

  /**
   * API discovery for one group version (GET /apis/<group>/<version>): the resource names it serves, subresources left
   * out, or null when the cluster does not serve that group version. The group version is a closed constant of the
   * caller's (install/kube/prerequisites.ts), checked here before it becomes a path.
   */
  async servedResources(groupVersion: string): Promise<readonly string[] | null> {
    if (!GROUP_VERSION.test(groupVersion)) {
      throw new KubeClientError("KUBE_UNKNOWN_KIND", "discovery is asked only for a named group version");
    }
    const a = await this.send("GET", `/apis/${groupVersion}`, "", null, OBJECT_MAX_BYTES);
    if (a.status === 404) return null;
    if (a.status === 403) throw new KubeClientError("KUBE_FORBIDDEN", "API discovery was forbidden");
    if (a.status !== 200) throw new KubeClientError("KUBE_BAD_RESPONSE", `API discovery answered ${a.status}`);
    const body = a.body as Record<string, unknown>;
    if (body.kind !== "APIResourceList" || body.groupVersion !== groupVersion || !Array.isArray(body.resources)) {
      throw new KubeClientError("KUBE_BAD_RESPONSE", "the discovery answer is not this group version's resource list");
    }
    const names = body.resources.flatMap((r) =>
      isObject(r) && typeof r.name === "string" && RESOURCE.test(r.name) ? [r.name] : [],
    );
    return [...new Set(names)].sort();
  }

  /** Scheduling inputs only. A partial list cannot support a forecast. */
  async nodeScheduling(): Promise<{ nodes: readonly unknown[]; daemonSets: readonly unknown[] }> {
    const read = async (path: string): Promise<unknown[]> => {
      const rows: unknown[] = [];
      let token = "";
      for (let page = 0; page < LIST_MAX_PAGES; page++) {
        const q = `limit=${LIST_PAGE}${token === "" ? "" : `&continue=${encodeURIComponent(token)}`}`;
        const result = await this.send("GET", path, q, null, LIST_MAX_BYTES);
        const body = result.body as KubeObject;
        if (result.status !== 200 || !Array.isArray(body.items))
          throw new KubeClientError("KUBE_BAD_RESPONSE", "scheduling inventory could not be read");
        rows.push(...body.items);
        const next = isObject(body.metadata) ? body.metadata.continue : undefined;
        if (next === undefined || next === "") return rows;
        if (typeof next !== "string" || next.length > 4096) break;
        token = next;
      }
      throw new KubeClientError("KUBE_TOO_MANY", "scheduling inventory is incomplete");
    };
    const [nodes, daemonSets] = await Promise.all([read("/api/v1/nodes"), read("/apis/apps/v1/daemonsets")]);
    return { nodes, daemonSets };
  }

  /** Every object of one kind in one namespace: names and managers only. */
  async list(kind: KubeKind, namespace: string): Promise<ListedObject[]> {
    const path = collectionPath(kind, namespace);
    const out: ListedObject[] = [];
    let token = "";
    for (let page = 0; page < LIST_MAX_PAGES; page++) {
      const q = `limit=${LIST_PAGE}${token === "" ? "" : `&continue=${encodeURIComponent(token)}`}`;
      const a = await this.send("GET", path, q, null, LIST_MAX_BYTES);
      // No such kind on this cluster (its CRD is absent) or no such namespace: nothing of that kind exists there.
      if (a.status === 404) return out;
      if (a.status === 403) throw new KubeClientError("KUBE_FORBIDDEN", `LIST ${kind} was forbidden`);
      if (a.status !== 200) throw new KubeClientError("KUBE_BAD_RESPONSE", `LIST ${kind} answered ${a.status}`);
      const body = a.body as KubeObject;
      if (!Array.isArray(body.items)) throw new KubeClientError("KUBE_BAD_RESPONSE", `LIST ${kind} has no items`);
      for (const item of body.items) {
        const meta = isObject(item) && isObject(item.metadata) ? item.metadata : null;
        if (meta === null || typeof meta.name !== "string" || !DNS_SUBDOMAIN.test(meta.name)) {
          throw new KubeClientError("KUBE_BAD_RESPONSE", `LIST ${kind} holds an item without a valid name`);
        }
        const managed = Array.isArray(meta.managedFields) ? meta.managedFields : [];
        const managers = [...new Set(managed.map((m) => managerName(isObject(m) ? m.manager : undefined)))].sort();
        out.push({ name: meta.name, managers });
      }
      const next = isObject(body.metadata) ? body.metadata.continue : undefined;
      if (typeof next !== "string" || next === "") return out;
      if (next.length > 4096) throw new KubeClientError("KUBE_BAD_RESPONSE", `LIST ${kind} continue token too long`);
      token = next;
    }
    throw new KubeClientError("KUBE_TOO_MANY", `more than ${LIST_PAGE * LIST_MAX_PAGES} ${kind} objects`);
  }

  async controllerPodBindings(): Promise<readonly ControllerPodBinding[]> {
    const selector = encodeURIComponent("app.kubernetes.io/name=aws-load-balancer-controller");
    const a = await this.send(
      "GET",
      "/api/v1/pods",
      `labelSelector=${selector}&limit=${LIST_PAGE}`,
      null,
      LIST_MAX_BYTES,
    );
    if (a.status === 403) throw new KubeClientError("KUBE_FORBIDDEN", "LIST controller Pods was forbidden");
    const body = isObject(a.body) ? a.body : {};
    const metadata = isObject(body.metadata) ? body.metadata : {};
    if (a.status !== 200 || body.kind !== "PodList" || !Array.isArray(body.items) || metadata.continue) {
      throw new KubeClientError("KUBE_BAD_RESPONSE", "LIST controller Pods did not return a complete result");
    }
    const bindings = new Map<string, ControllerPodBinding>();
    for (const pod of body.items) {
      if (!isObject(pod) || !isObject(pod.metadata) || !isObject(pod.spec) || !isObject(pod.status)) {
        throw new KubeClientError("KUBE_BAD_RESPONSE", "LIST controller Pods returned an invalid Pod");
      }
      if (pod.metadata.deletionTimestamp || pod.status.phase !== "Running") continue;
      const { namespace } = pod.metadata;
      const { serviceAccountName } = pod.spec;
      if (typeof namespace !== "string" || typeof serviceAccountName !== "string") {
        throw new KubeClientError("KUBE_BAD_RESPONSE", "A running controller Pod has no ServiceAccount");
      }
      const containers = Array.isArray(pod.spec.containers) ? pod.spec.containers : [];
      const roles = new Set<string>();
      for (const container of containers) {
        if (!isObject(container) || !Array.isArray(container.env)) continue;
        for (const entry of container.env) {
          if (isObject(entry) && entry.name === "AWS_ROLE_ARN" && typeof entry.value === "string")
            roles.add(entry.value);
        }
      }
      if (roles.size > 1) throw new KubeClientError("KUBE_BAD_RESPONSE", "A controller Pod names several IAM roles");
      const serviceAccount = `system:serviceaccount:${namespace}:${serviceAccountName}`;
      const irsaRoleArn = roles.values().next().value ?? null;
      bindings.set(`${serviceAccount} ${irsaRoleArn ?? ""}`, { serviceAccount, irsaRoleArn });
    }
    return [...bindings.values()];
  }

  /**
   * The workloads of one namespace as the API server reports them (install/kube/workloads.ts judges them): the lane
   * Deployment, the Jobs and the Pods. Read-only; a 404 is an empty answer, a 403 is KUBE_FORBIDDEN.
   */
  async workloadObjects(namespace: string): Promise<WorkloadObjects> {
    if (!DNS_LABEL_NS.test(namespace))
      throw new KubeClientError("KUBE_BAD_OBJECT", "a namespace that is not a DNS label");
    const items = async (path: string, what: string): Promise<KubeObject[]> => {
      const a = await this.send("GET", path, `limit=${LIST_PAGE}`, null, LIST_MAX_BYTES);
      if (a.status === 404) return [];
      if (a.status === 403) throw new KubeClientError("KUBE_FORBIDDEN", `LIST ${what} was forbidden`);
      if (a.status !== 200) throw new KubeClientError("KUBE_BAD_RESPONSE", `LIST ${what} answered ${a.status}`);
      const body = a.body as KubeObject;
      if (!Array.isArray(body.items)) throw new KubeClientError("KUBE_BAD_RESPONSE", `LIST ${what} has no items`);
      return body.items.filter(isObject) as KubeObject[];
    };
    const [deployments, jobs, pods] = await Promise.all([
      items(`/apis/apps/v1/namespaces/${namespace}/deployments`, "Deployment"),
      items(`/apis/batch/v1/namespaces/${namespace}/jobs`, "Job"),
      items(`/api/v1/namespaces/${namespace}/pods`, "Pod"),
    ]);
    return { deployments, jobs, pods };
  }

  /** A live lease renewal is written by the node's own kubelet. */
  async nodeLeaseRenewal(node: string): Promise<number | null> {
    if (!DNS_SUBDOMAIN.test(node)) throw new KubeClientError("KUBE_BAD_OBJECT", "invalid node name");
    const out = await this.send(
      "GET",
      `/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/${node}`,
      "",
      null,
      OBJECT_MAX_BYTES,
    );
    if (out.status === 404) return null;
    if (
      out.status !== 200 ||
      !isObject(out.body) ||
      out.body.kind !== "Lease" ||
      out.body.apiVersion !== "coordination.k8s.io/v1" ||
      !isObject(out.body.metadata) ||
      out.body.metadata.name !== node ||
      out.body.metadata.namespace !== "kube-node-lease" ||
      !isObject(out.body.spec) ||
      out.body.spec.holderIdentity !== node ||
      typeof out.body.spec.renewTime !== "string"
    )
      throw new KubeClientError("KUBE_BAD_RESPONSE", "the node lease could not be verified");
    const time = Date.parse(out.body.spec.renewTime);
    return Number.isFinite(time) ? time : null;
  }

  /** The administrator reads CoreDNS and the VPC CNI before approving an embedded install. */
  async embeddedDnsObjects(): Promise<{ pods: KubeObject[]; daemonSets: KubeObject[] }> {
    const [pods, daemonSets] = await Promise.all([
      this.rolloutList("kube-system", "/api/v1/namespaces/kube-system/pods", "Pod"),
      this.rolloutList("kube-system", "/apis/apps/v1/namespaces/kube-system/daemonsets", "DaemonSet"),
    ]);
    return { pods, daemonSets };
  }

  /** The complete Pods list in the install namespace, in the installer’s read-only session. */
  installPods(): Promise<KubeObject[]> {
    return this.rolloutList("wardensec", "/api/v1/namespaces/wardensec/pods", "Pod");
  }

  private async rolloutList(namespace: string, path: string, kind: string): Promise<KubeObject[]> {
    const items: KubeObject[] = [];
    const tokens = new Set<string>();
    let token = "";
    let resourceVersion: string | null = null;
    for (let page = 0; page < LIST_MAX_PAGES; page++) {
      const q = `limit=${LIST_PAGE}${token === "" ? "" : `&continue=${encodeURIComponent(token)}`}`;
      const a = await this.send("GET", path, q, null, LIST_MAX_BYTES);
      if (a.status === 403) throw new KubeClientError("KUBE_FORBIDDEN", `LIST ${kind} was forbidden`);
      const body = a.body as KubeObject;
      const m = isObject(body.metadata) ? body.metadata : {};
      if (
        a.status !== 200 ||
        body.kind !== `${kind}List` ||
        !Array.isArray(body.items) ||
        typeof m.resourceVersion !== "string" ||
        m.resourceVersion === "" ||
        (resourceVersion !== null && resourceVersion !== m.resourceVersion)
      )
        throw new KubeClientError("KUBE_BAD_RESPONSE", `LIST ${kind} did not return a complete snapshot`);
      resourceVersion = m.resourceVersion;
      for (const item of body.items) {
        const meta = isObject(item) ? item.metadata : null;
        if (!isObject(meta) || meta.namespace !== namespace || typeof meta.uid !== "string" || meta.uid === "") {
          throw new KubeClientError("KUBE_BAD_RESPONSE", `LIST ${kind} returned an invalid object`);
        }
        items.push(item as KubeObject);
      }
      const next = m.continue;
      if (next === undefined || next === "") return items;
      if (typeof next !== "string" || next.length > 4096 || tokens.has(next)) break;
      tokens.add(next);
      token = next;
    }
    throw new KubeClientError("KUBE_TOO_MANY", `LIST ${kind} exceeded the snapshot bound`);
  }

  /** Complete bounded snapshots of the namespace collections used to prove ownership and active Jobs. */
  async rolloutObjects(
    namespace: string,
  ): Promise<{ pods: KubeObject[]; replicaSets: KubeObject[]; jobs: KubeObject[] }> {
    if (!DNS_LABEL_NS.test(namespace)) throw new KubeClientError("KUBE_BAD_OBJECT", "invalid namespace");
    const [pods, replicaSets, jobs] = await Promise.all([
      this.rolloutList(namespace, `/api/v1/namespaces/${namespace}/pods`, "Pod"),
      this.rolloutList(namespace, `/apis/apps/v1/namespaces/${namespace}/replicasets`, "ReplicaSet"),
      this.rolloutList(namespace, `/apis/batch/v1/namespaces/${namespace}/jobs`, "Job"),
    ]);
    return { pods, replicaSets, jobs };
  }

  /** The last lines of one container's log (the previous container's, when it has restarted); null when unreadable. */
  async logTail(namespace: string, pod: string, container: string, previous: boolean): Promise<string | null> {
    if (!DNS_LABEL_NS.test(namespace) || !DNS_SUBDOMAIN.test(pod) || !DNS_LABEL_NS.test(container)) return null;
    const q = `container=${container}&tailLines=${LOG_TAIL_LINES}&limitBytes=${LOG_TAIL_BYTES}${previous ? "&previous=true" : ""}`;
    const a = await this.send(
      "GET",
      `/api/v1/namespaces/${namespace}/pods/${pod}/log`,
      q,
      null,
      LOG_TAIL_BYTES * 2,
      false,
      true,
    );
    return a.status === 200 && typeof a.body === "string" ? a.body : null;
  }

  /**
   * Server-side apply, dry run: every admission controller runs, nothing is stored. A claim is a forced dry run: it
   * shows which fields the apply would own on an object this install created, and is never sent without the dry run.
   */
  dryRunApply(obj: KubeObject, operation: "apply" | "create" | "claim" = "apply"): Promise<DryRunOutcome> {
    if (operation === "create") return this.createOnly(obj, true);
    return this.serverSideApply(obj, true, operation === "claim");
  }

  /**
   * Server-side apply: the same request without the dry run, so the object is stored. One attempt, no retry,
   * never forced; the caller dry-runs and gates every object first.
   */
  apply(obj: KubeObject): Promise<ApplyOutcome> {
    return this.serverSideApply(obj, false);
  }

  /** Create only. The API server refuses if that name already exists. */
  create(obj: KubeObject): Promise<ApplyOutcome> {
    return this.createOnly(obj, false);
  }

  /** Finish a new object's field ownership without writing its desired state. */
  async handoff(
    ref: KubeRef,
    uid: string,
    resourceVersion: string,
    managedFields: readonly unknown[],
  ): Promise<"owned" | "changed" | "refused"> {
    const a = await this.send(
      "PATCH",
      objectPath(ref),
      `fieldManager=${FIELD_MANAGER}`,
      JSON.stringify([
        { op: "test", path: "/metadata/uid", value: uid },
        { op: "test", path: "/metadata/resourceVersion", value: resourceVersion },
        { op: "replace", path: "/metadata/managedFields", value: managedFields },
      ]),
      OBJECT_MAX_BYTES,
      false,
      false,
      "application/json-patch+json",
    );
    if (a.status === 404 || a.status === 409 || a.status === 422) return "changed";
    if (a.status !== 200) return "refused";
    sameIdentity(a.body, ref);
    const meta = isObject(a.body) && isObject(a.body.metadata) ? a.body.metadata : {};
    return meta.uid === uid ? "owned" : "refused";
  }

  private async createOnly(obj: KubeObject, dryRun: boolean): Promise<ApplyOutcome> {
    const ref = refOf(obj);
    const answer = await this.send(
      "POST",
      collectionPath(ref.kind, ref.namespace),
      `${dryRun ? "dryRun=All&" : ""}fieldManager=${FIELD_MANAGER}`,
      JSON.stringify(obj),
      OBJECT_MAX_BYTES,
      true,
      false,
      "application/json",
    );
    if (answer.status === 200) throw new KubeClientError("KUBE_BAD_RESPONSE", "create returned update status");
    return this.applyOutcome(answer, ref, dryRun);
  }

  private async serverSideApply(obj: KubeObject, dryRun: boolean, claim = false): Promise<DryRunOutcome> {
    const ref = refOf(obj);
    const query = `${dryRun ? "dryRun=All&" : ""}fieldManager=${FIELD_MANAGER}&force=${dryRun && claim}`;
    // Namespace labels and spec belong to the administrator. Apply only selection annotations so the gate
    // never takes field ownership of anything else, even when a label in the render equals its stored value.
    let body = obj;
    if (
      ref.kind === "Namespace" &&
      ref.name === "wardensec" &&
      isObject(obj.metadata) &&
      isObject(obj.metadata.annotations)
    ) {
      const { name, annotations, resourceVersion } = obj.metadata;
      body = { apiVersion: obj.apiVersion, kind: obj.kind, metadata: { name, annotations, resourceVersion } };
    }
    const a = await this.send("PATCH", objectPath(ref), query, JSON.stringify(body), OBJECT_MAX_BYTES, true);
    if (a.status === 201 && isObject(obj.metadata) && typeof obj.metadata.resourceVersion === "string")
      throw new KubeClientError("KUBE_BAD_RESPONSE", "versioned apply returned create status");
    return this.applyOutcome(a, ref, dryRun);
  }

  private applyOutcome(a: Answer, ref: KubeRef, dryRun: boolean): DryRunOutcome {
    if (a.status === 200 || a.status === 201) {
      sameIdentity(a.body, ref);
      return { ok: true, object: a.body as KubeObject };
    }
    const s = a.body as KubeObject;
    const reason = typeof s.reason === "string" && /^[A-Za-z]{1,64}$/.test(s.reason) ? s.reason : "Unknown";
    if (a.status === 500) {
      const named = typeof s.message === "string" ? FAILED_WEBHOOK.exec(s.message) : null;
      if (named === null) throw new KubeClientError("KUBE_UNAVAILABLE", "the API server answered 500");
      const webhook = DNS_SUBDOMAIN.test(named[1] as string) ? (named[1] as string) : null;
      return { ok: false, why: "webhook_unreachable", status: 500, reason, webhook, fenced: fence(s.message) };
    }
    if (a.status >= 400 && a.status < 500) {
      const details = isObject(s.details) ? s.details : {};
      const why =
        a.status === 409
          ? "conflict"
          : a.status === 404 &&
              ref.namespace !== null &&
              details.kind === "namespaces" &&
              details.name === ref.namespace
            ? "namespace_missing"
            : a.status === 404 && details.kind !== "namespaces"
              ? "not_served"
              : "refused";
      const admission = a.status === 403 ? admissionDenial(details) : undefined;
      return {
        ok: false,
        why,
        status: a.status,
        reason,
        fenced: fence(s.message),
        ...(admission ? { admission } : {}),
      };
    }
    throw new KubeClientError(
      "KUBE_BAD_RESPONSE",
      `${dryRun ? "dry run" : "apply"} of ${ref.kind} answered ${a.status}`,
    );
  }
}
