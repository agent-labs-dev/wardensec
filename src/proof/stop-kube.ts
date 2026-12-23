import type { Transport } from "../awslite/http.js";
import { CANARY_NS, PROOF_NS, RUN_LABEL } from "./cluster/names.js";
import { checkRun, flagPrefix } from "./names.js";

// Proof-Stop inside a cluster: the IAM deny-all does not reach Kubernetes RBAC, so a proof pod's ServiceAccount token
// would keep working. The stop deletes the run's bindings, then its pods (no grace period), then its ServiceAccounts
// (the tokens already issued stop authenticating). It applies the fence's own test first (labelled with a run and,
// outside the proof namespaces, named for it), so nothing else is ever named.

export class ProofStopKubeError extends Error {
  override readonly name = "ProofStopKubeError";
}

/** The kinds the stop deletes, in the order it deletes them. */
export const STOP_KINDS = ["RoleBinding", "ClusterRoleBinding", "Pod", "ServiceAccount"] as const;
export type StopKind = (typeof STOP_KINDS)[number];

export interface StopObject {
  readonly kind: StopKind;
  readonly namespace: string | null;
  readonly name: string;
}

/** One cluster as Proof-Stop's in-cluster identity reaches it. */
export interface StopKube {
  /** Every object of this kind labelled `wardensec-proof=<run>`: in the proof namespace, or cluster-wide for RBAC. */
  labelled(kind: StopKind, run: string): Promise<readonly (StopObject & { readonly run: string })[]>;
  /** Deletes one object; false when it was already gone. */
  remove(o: StopObject): Promise<boolean>;
}

const RBAC = "/apis/rbac.authorization.k8s.io/v1";
const PATHS: Readonly<Record<StopKind, { list: string; one: (ns: string | null, name: string) => string }>> = {
  RoleBinding: {
    list: `${RBAC}/rolebindings`,
    one: (ns, name) => `${RBAC}/namespaces/${ns}/rolebindings/${name}`,
  },
  ClusterRoleBinding: { list: `${RBAC}/clusterrolebindings`, one: (_, name) => `${RBAC}/clusterrolebindings/${name}` },
  Pod: { list: `/api/v1/namespaces/${PROOF_NS}/pods`, one: (ns, name) => `/api/v1/namespaces/${ns}/pods/${name}` },
  ServiceAccount: {
    list: `/api/v1/namespaces/${PROOF_NS}/serviceaccounts`,
    one: (ns, name) => `/api/v1/namespaces/${ns}/serviceaccounts/${name}`,
  },
};
const NAME = /^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$/;
const NS = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;

/** Whether the stop may delete this object of this run: the operator admission policy's own test, applied first. */
export function stoppable(o: StopObject & { readonly run: string }, run: string): boolean {
  if (o.run !== run || !NAME.test(o.name)) return false;
  if (o.kind === "ClusterRoleBinding") return o.namespace === null && o.name.startsWith(flagPrefix(run));
  if (o.namespace === null || !NS.test(o.namespace)) return false;
  if (o.kind === "Pod" || o.kind === "ServiceAccount") return o.namespace === PROOF_NS;
  return o.namespace === PROOF_NS || o.namespace === CANARY_NS || o.name.startsWith(flagPrefix(run));
}

export interface StopCleared {
  readonly deleted: readonly string[];
  readonly refused: readonly string[];
}

const line = (o: StopObject): string => `${o.kind} ${o.namespace === null ? "" : `${o.namespace}/`}${o.name}`;

/** Deletes the run's bindings, pods and ServiceAccounts in one cluster, in STOP_KINDS order. Reads before it writes. */
export async function clearCluster(k: StopKube, run: string): Promise<StopCleared> {
  checkRun(run);
  const deleted: string[] = [];
  const refused: string[] = [];
  for (const kind of STOP_KINDS) {
    for (const o of await k.labelled(kind, run)) {
      if (o.kind !== kind || !stoppable(o, run)) {
        refused.push(line(o));
        continue;
      }
      if (await k.remove(o)) deleted.push(line(o));
    }
  }
  return { deleted, refused };
}

// ---- the client over one cluster's API server ----

const DEADLINE_MS = 15_000;
const CONNECT_MS = 5_000;
const LIST_MAX_BYTES = 16 * 1024 * 1024;
const PAGE = 500;
const MAX_PAGES = 20;
/** Pods are killed at once; everything goes in the background so a finalizer never holds the stop. */
const DELETE_BODY = JSON.stringify({
  kind: "DeleteOptions",
  apiVersion: "v1",
  gracePeriodSeconds: 0,
  propagationPolicy: "Background",
});

type Obj = Readonly<Record<string, unknown>>;
const obj = (v: unknown): Obj => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : {});

export interface StopKubeOptions {
  readonly transport: Transport;
  readonly host: string;
  readonly token: () => Promise<string>;
}

export function stopKubeClient(o: StopKubeOptions): StopKube {
  const send = async (method: "GET" | "DELETE", path: string, query: string, body: string | null) => {
    const res = await o.transport({
      method,
      host: o.host,
      path,
      queryString: query,
      headers: {
        accept: "application/json",
        authorization: `Bearer ${await o.token()}`,
        ...(body === null ? {} : { "content-type": "application/json" }),
      },
      body: Buffer.from(body ?? "", "utf8"),
      maxResponseBytes: LIST_MAX_BYTES,
      deadlineMs: DEADLINE_MS,
      connectDeadlineMs: CONNECT_MS,
    });
    return res;
  };
  return {
    async labelled(kind, run) {
      const selector = encodeURIComponent(`${RUN_LABEL}=${checkRun(run)}`);
      const out: (StopObject & { run: string })[] = [];
      let token = "";
      for (let page = 0; page < MAX_PAGES; page++) {
        const q = `labelSelector=${selector}&limit=${PAGE}${token === "" ? "" : `&continue=${encodeURIComponent(token)}`}`;
        const res = await send("GET", PATHS[kind].list, q, null);
        // No such namespace: nothing of that kind is there.
        if (res.status === 404) return out;
        if (res.status !== 200) throw new ProofStopKubeError(`listing ${kind} answered ${res.status}`);
        let parsed: Obj;
        try {
          parsed = obj(JSON.parse(res.body.toString("utf8")));
        } catch {
          throw new ProofStopKubeError(`listing ${kind} answered something that is not JSON`);
        }
        if (!Array.isArray(parsed.items)) throw new ProofStopKubeError(`listing ${kind} has no items`);
        for (const item of parsed.items) {
          const meta = obj(obj(item).metadata);
          const name = meta.name;
          if (typeof name !== "string") throw new ProofStopKubeError(`listing ${kind} holds an item without a name`);
          const ns = typeof meta.namespace === "string" ? meta.namespace : null;
          const label = obj(meta.labels)[RUN_LABEL];
          out.push({ kind, namespace: ns, name, run: typeof label === "string" ? label : "" });
        }
        const next = obj(parsed.metadata).continue;
        if (typeof next !== "string" || next === "") return out;
        if (next.length > 4096) throw new ProofStopKubeError(`listing ${kind}: the continue token is too long`);
        token = next;
      }
      throw new ProofStopKubeError(`more than ${PAGE * MAX_PAGES} ${kind} objects labeled with run ${run}`);
    },
    async remove(x) {
      if (!NAME.test(x.name) || (x.namespace !== null && !NS.test(x.namespace)))
        throw new ProofStopKubeError(`${x.kind} ${x.name} is not a name the stop deletes`);
      const res = await send("DELETE", PATHS[x.kind].one(x.namespace, x.name), "", DELETE_BODY);
      if (res.status === 404) return false;
      if (res.status === 200 || res.status === 202) return true;
      throw new ProofStopKubeError(`deleting ${line(x)} answered ${res.status}`);
    },
  };
}
