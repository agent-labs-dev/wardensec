import { type Transport, TransportError } from "../../awslite/http.js";
import { DNS_LABEL, DNS_SUBDOMAIN, KubeClientError } from "../../install/kube/address.js";
import type { CanaryCluster } from "../cluster/canary.js";
import { CANARY_NS, PROOF_NS, RUN_LABEL } from "../cluster/names.js";
import type { KubeObject } from "../cluster/rbac.js";
import { checkRun, ProofRenderError } from "../names.js";
import type { KubeRef } from "./inventory.js";

// The terminal's Kubernetes reach for a Proof: the cluster canary of preflight (brief 6.5) and the lister's list of
// what a run left. Both go to one cluster's API server over its own CA with an EKS token for the session it is given
// (the proof operator, where the cluster maps one). The canary writes only the run's own labelled Pods and Services
// in the two proof namespaces and deletes only those; the lister only lists. Anything else is refused before a request.

const DEADLINE_MS = 15_000;
const CONNECT_DEADLINE_MS = 5_000;
const LIST_MAX_BYTES = 16 * 1024 * 1024;
const OBJECT_MAX_BYTES = 4 * 1024 * 1024;
const POLL_MS = 2_000;
const POLL_LIMIT_MS = 120_000;

/**
 * The kinds a run's cluster pack makes, as the API addresses them: every one is listed by the run's label. Secrets are
 * not among them: a list of Secrets would carry their data, and the pack makes none.
 */
export const RUN_KINDS = Object.freeze([
  { kind: "Namespace", path: "/api/v1/namespaces" },
  { kind: "Pod", path: "/api/v1/pods" },
  { kind: "Service", path: "/api/v1/services" },
  { kind: "ServiceAccount", path: "/api/v1/serviceaccounts" },
  { kind: "ConfigMap", path: "/api/v1/configmaps" },
  { kind: "Role", path: "/apis/rbac.authorization.k8s.io/v1/roles" },
  { kind: "RoleBinding", path: "/apis/rbac.authorization.k8s.io/v1/rolebindings" },
  { kind: "ClusterRole", path: "/apis/rbac.authorization.k8s.io/v1/clusterroles" },
  { kind: "ClusterRoleBinding", path: "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings" },
  { kind: "NetworkPolicy", path: "/apis/networking.k8s.io/v1/networkpolicies" },
  { kind: "ValidatingAdmissionPolicy", path: "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies" },
  {
    kind: "ValidatingAdmissionPolicyBinding",
    path: "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
  },
] as const);

export interface ProofKubeOptions {
  readonly transport: Transport;
  /** The API server's host name. */
  readonly host: string;
  readonly token: () => Promise<string>;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly now?: () => number;
}

interface Answer {
  readonly status: number;
  readonly body: unknown;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

/** The collection path of a canary object: only a Pod or Service in the proof or the canary namespace. */
function canaryPath(o: KubeObject): string {
  const ns = o.metadata.namespace;
  if (o.apiVersion !== "v1" || (o.kind !== "Pod" && o.kind !== "Service"))
    throw new ProofRenderError(`${o.kind} is not a canary kind`);
  if (ns !== PROOF_NS && ns !== CANARY_NS)
    throw new ProofRenderError(`${o.kind} ${o.metadata.name} is not in a proof namespace`);
  if (!DNS_SUBDOMAIN.test(o.metadata.name)) throw new ProofRenderError("a canary name is not a DNS name");
  return `/api/v1/namespaces/${ns}/${o.kind === "Pod" ? "pods" : "services"}`;
}

export class ProofKube {
  constructor(private readonly o: ProofKubeOptions) {}

  private async send(
    method: "GET" | "POST" | "DELETE",
    path: string,
    query: string,
    body: unknown,
    max: number,
  ): Promise<Answer> {
    let res: Awaited<ReturnType<Transport>>;
    try {
      res = await this.o.transport({
        method,
        host: this.o.host,
        path,
        queryString: query,
        headers: {
          accept: "application/json",
          authorization: `Bearer ${await this.o.token()}`,
          ...(body === null ? {} : { "content-type": "application/json" }),
        },
        body: Buffer.from(body === null ? "" : JSON.stringify(body), "utf8"),
        maxResponseBytes: max,
        deadlineMs: DEADLINE_MS,
        connectDeadlineMs: CONNECT_DEADLINE_MS,
      });
    } catch (e) {
      const why = e instanceof TransportError ? e.failure : "network";
      throw new KubeClientError("KUBE_UNAVAILABLE", `the API server did not answer (${why})`);
    }
    if (res.status === 401) throw new KubeClientError("KUBE_UNAUTHORIZED", "the API server did not accept the session");
    if (res.status === 403) throw new KubeClientError("KUBE_FORBIDDEN", "the session may not do this in the cluster");
    let parsed: unknown = null;
    if (res.body.length > 0) {
      try {
        parsed = JSON.parse(res.body.toString("utf8"));
      } catch {
        throw new KubeClientError("KUBE_BAD_RESPONSE", "the API server's answer is not JSON");
      }
    }
    return { status: res.status, body: parsed };
  }

  /** Every object of a kind carrying the run's label, in all namespaces (a LIST; nothing is read from an object). */
  async labelled(cluster: string, run: string): Promise<readonly KubeRef[]> {
    checkRun(run);
    const out: KubeRef[] = [];
    for (const k of RUN_KINDS) {
      let token: string | null = null;
      do {
        const q = `labelSelector=${encodeURIComponent(`${RUN_LABEL}=${run}`)}&limit=500${token === null ? "" : `&continue=${encodeURIComponent(token)}`}`;
        const a = await this.send("GET", k.path, q, null, LIST_MAX_BYTES);
        // A kind the cluster does not serve (no admission-policy API on an old control plane) has nothing labelled.
        if (a.status === 404) break;
        if (a.status !== 200 || !isObject(a.body) || !Array.isArray(a.body.items))
          throw new KubeClientError("KUBE_BAD_RESPONSE", `listing ${k.kind} gave status ${a.status}`);
        for (const item of a.body.items as unknown[]) {
          const meta = isObject(item) && isObject(item.metadata) ? item.metadata : null;
          const name = meta === null ? null : str(meta.name);
          if (meta === null || name === null) throw new KubeClientError("KUBE_BAD_RESPONSE", `a ${k.kind} has no name`);
          const labels: Record<string, string> = {};
          if (isObject(meta.labels))
            for (const [lk, lv] of Object.entries(meta.labels)) if (typeof lv === "string") labels[lk] = lv;
          out.push({ cluster, kind: k.kind, namespace: str(meta.namespace), name, labels });
        }
        const next = isObject(a.body.metadata) ? str(a.body.metadata.continue) : null;
        token = next === "" ? null : next;
      } while (token !== null);
    }
    return out;
  }

  private async getObject(path: string): Promise<Record<string, unknown> | null> {
    const a = await this.send("GET", path, "", null, OBJECT_MAX_BYTES);
    if (a.status === 404) return null;
    if (a.status !== 200 || !isObject(a.body))
      throw new KubeClientError("KUBE_BAD_RESPONSE", `a read gave status ${a.status}`);
    return a.body;
  }

  /** The canary's port: the run session's in-cluster identity writes and removes only the run's canary objects. */
  canary(): CanaryCluster {
    const sleep = this.o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
    const now = this.o.now ?? (() => Date.now());
    const until = async <T>(read: () => Promise<T | null>): Promise<T | null> => {
      const end = now() + POLL_LIMIT_MS;
      for (;;) {
        const v = await read();
        if (v !== null) return v;
        if (now() >= end) return null;
        await sleep(POLL_MS);
      }
    };
    return {
      create: async (objs) => {
        for (const o of objs) {
          const a = await this.send("POST", canaryPath(o), "", o, OBJECT_MAX_BYTES);
          if (a.status !== 201 && a.status !== 200)
            throw new KubeClientError(
              "KUBE_BAD_RESPONSE",
              `creating ${o.kind} ${o.metadata.name} gave status ${a.status}`,
            );
        }
      },
      addresses: async (run) => {
        checkRun(run);
        const sel = encodeURIComponent(`wardensec-proof-canary=${run}`);
        const service = await until(async () => {
          const a = await this.send(
            "GET",
            `/api/v1/namespaces/${CANARY_NS}/services`,
            `labelSelector=${encodeURIComponent(`${RUN_LABEL}=${run}`)}`,
            null,
            OBJECT_MAX_BYTES,
          );
          const item = isObject(a.body) && Array.isArray(a.body.items) ? a.body.items[0] : undefined;
          const ip = isObject(item) && isObject(item.spec) ? str(item.spec.clusterIP) : null;
          return ip !== null && ip !== "None" && ip !== "" ? ip : null;
        });
        const pod = await until(async () => {
          const a = await this.send(
            "GET",
            `/api/v1/namespaces/${CANARY_NS}/pods`,
            `labelSelector=${sel}`,
            null,
            OBJECT_MAX_BYTES,
          );
          const item = isObject(a.body) && Array.isArray(a.body.items) ? a.body.items[0] : undefined;
          const ip = isObject(item) && isObject(item.status) ? str(item.status.podIP) : null;
          return ip !== null && ip !== "" ? ip : null;
        });
        return service === null || pod === null ? null : { service, pod };
      },
      terminationMessage: async (namespace, name) => {
        if (
          (namespace !== PROOF_NS && namespace !== CANARY_NS) ||
          !DNS_LABEL.test(namespace) ||
          !DNS_SUBDOMAIN.test(name)
        )
          throw new ProofRenderError("not a canary pod");
        return await until(async () => {
          const p = await this.getObject(`/api/v1/namespaces/${namespace}/pods/${name}`);
          const statuses =
            p !== null && isObject(p.status) && Array.isArray(p.status.containerStatuses)
              ? p.status.containerStatuses
              : [];
          const st = isObject(statuses[0]) && isObject(statuses[0].state) ? statuses[0].state : null;
          const done = st !== null && isObject(st.terminated) ? st.terminated : null;
          return done === null ? null : (str(done.message) ?? "");
        });
      },
      remove: async (objs) => {
        for (const o of objs) {
          const a = await this.send("DELETE", `${canaryPath(o)}/${o.metadata.name}`, "", null, OBJECT_MAX_BYTES);
          if (a.status !== 200 && a.status !== 202 && a.status !== 404)
            throw new KubeClientError(
              "KUBE_BAD_RESPONSE",
              `removing ${o.kind} ${o.metadata.name} gave status ${a.status}`,
            );
        }
      },
    };
  }
}

/** A ProofKube opened on first use: the cluster's endpoint is read when a call first needs it. */
export function lazyProofKube(open: () => Promise<ProofKube>): {
  labelled(cluster: string, run: string): Promise<readonly KubeRef[]>;
  canary(): CanaryCluster;
} {
  return {
    labelled: async (cluster, run) => await (await open()).labelled(cluster, run),
    canary: () => ({
      create: async (o) => await (await open()).canary().create(o),
      addresses: async (run) => await (await open()).canary().addresses(run),
      terminationMessage: async (ns, name) => await (await open()).canary().terminationMessage(ns, name),
      remove: async (o) => await (await open()).canary().remove(o),
    }),
  };
}
