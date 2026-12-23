import { httpsTransport, type Transport } from "../../awslite/http.js";
import type { ProxyEnv } from "../../awslite/proxy.js";

// Addressing for the gate's Kubernetes clients: the closed table of the chart's kinds, object identities and paths, the
// endpoint and its transport, and the fence for server text.

const FENCED_MAX = 1024;

/** The chart's kinds and nothing else (charts/wardensec/templates). A kind not here is refused before a request. */
export const KUBE_KINDS = Object.freeze({
  Namespace: { apiVersion: "v1", plural: "namespaces", namespaced: false },
  ResourceQuota: { apiVersion: "v1", plural: "resourcequotas", namespaced: true },
  ServiceAccount: { apiVersion: "v1", plural: "serviceaccounts", namespaced: true },
  ConfigMap: { apiVersion: "v1", plural: "configmaps", namespaced: true },
  Service: { apiVersion: "v1", plural: "services", namespaced: true },
  ValidatingAdmissionPolicy: {
    apiVersion: "admissionregistration.k8s.io/v1",
    plural: "validatingadmissionpolicies",
    namespaced: false,
  },
  ValidatingAdmissionPolicyBinding: {
    apiVersion: "admissionregistration.k8s.io/v1",
    plural: "validatingadmissionpolicybindings",
    namespaced: false,
  },
  ClusterRole: { apiVersion: "rbac.authorization.k8s.io/v1", plural: "clusterroles", namespaced: false },
  ClusterRoleBinding: { apiVersion: "rbac.authorization.k8s.io/v1", plural: "clusterrolebindings", namespaced: false },
  Role: { apiVersion: "rbac.authorization.k8s.io/v1", plural: "roles", namespaced: true },
  RoleBinding: { apiVersion: "rbac.authorization.k8s.io/v1", plural: "rolebindings", namespaced: true },
  SecretStore: { apiVersion: "external-secrets.io/v1", plural: "secretstores", namespaced: true },
  ExternalSecret: { apiVersion: "external-secrets.io/v1", plural: "externalsecrets", namespaced: true },
  SecurityGroupPolicy: {
    apiVersion: "vpcresources.k8s.aws/v1beta1",
    plural: "securitygrouppolicies",
    namespaced: true,
  },
  NetworkPolicy: { apiVersion: "networking.k8s.io/v1", plural: "networkpolicies", namespaced: true },
  PodDisruptionBudget: { apiVersion: "policy/v1", plural: "poddisruptionbudgets", namespaced: true },
  TargetGroupBinding: { apiVersion: "elbv2.k8s.aws/v1beta1", plural: "targetgroupbindings", namespaced: true },
  Deployment: { apiVersion: "apps/v1", plural: "deployments", namespaced: true },
  CronJob: { apiVersion: "batch/v1", plural: "cronjobs", namespaced: true },
} as const);
export type KubeKind = keyof typeof KUBE_KINDS;

export type KubeClientCode =
  | "KUBE_UNKNOWN_KIND"
  | "KUBE_BAD_OBJECT"
  | "KUBE_OBJECT_CHANGED"
  | "KUBE_BAD_ENDPOINT"
  | "KUBE_UNAUTHORIZED"
  | "KUBE_FORBIDDEN"
  | "KUBE_ADMISSION_REFUSED"
  | "KUBE_UNAVAILABLE"
  | "KUBE_BAD_RESPONSE"
  | "KUBE_TOO_MANY";

/** A request that could not be made or answered. The message is the client's own words; it quotes no server text. */
export class KubeClientError extends Error {
  override readonly name = "KubeClientError";
  constructor(
    readonly code: KubeClientCode,
    detail: string,
  ) {
    super(`${code}: ${detail}`);
  }
}

export interface KubeRef {
  readonly apiVersion: string;
  readonly kind: KubeKind;
  readonly namespace: string | null;
  readonly name: string;
}

export type KubeObject = Record<string, unknown>;

export const DNS_LABEL = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
export const DNS_SUBDOMAIN = /^(?=.{1,253}$)[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/;

export function isObject(v: unknown): v is KubeObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** The object's identity, checked against the closed kind table. Names in the refusal are only the table's. */
export function refOf(obj: unknown): KubeRef {
  if (!isObject(obj) || !isObject(obj.metadata)) throw new KubeClientError("KUBE_BAD_OBJECT", "not an object");
  const { apiVersion, kind } = obj;
  if (typeof kind !== "string" || !Object.hasOwn(KUBE_KINDS, kind)) {
    throw new KubeClientError("KUBE_UNKNOWN_KIND", "a kind outside the chart's table");
  }
  const spec = KUBE_KINDS[kind as KubeKind];
  if (apiVersion !== spec.apiVersion) throw new KubeClientError("KUBE_UNKNOWN_KIND", `${kind} at another apiVersion`);
  const { name, namespace } = obj.metadata;
  if (typeof name !== "string" || !DNS_SUBDOMAIN.test(name)) {
    throw new KubeClientError("KUBE_BAD_OBJECT", `a ${kind} name is not a DNS subdomain`);
  }
  if (spec.namespaced) {
    if (typeof namespace !== "string" || !DNS_LABEL.test(namespace)) {
      throw new KubeClientError("KUBE_BAD_OBJECT", `a ${kind} has no valid namespace`);
    }
  } else if (namespace !== undefined) {
    throw new KubeClientError("KUBE_BAD_OBJECT", `a ${kind} is cluster-scoped and names a namespace`);
  }
  return Object.freeze({
    apiVersion: spec.apiVersion,
    kind: kind as KubeKind,
    namespace: spec.namespaced ? (namespace as string) : null,
    name,
  });
}

/** The collection path of a kind, in one namespace for a namespaced kind. */
export function collectionPath(kind: KubeKind, namespace: string | null): string {
  const spec = KUBE_KINDS[kind];
  const root = spec.apiVersion.includes("/") ? `/apis/${spec.apiVersion}` : `/api/${spec.apiVersion}`;
  if (!spec.namespaced) {
    if (namespace !== null) throw new KubeClientError("KUBE_BAD_OBJECT", `${kind} is cluster-scoped`);
    return `${root}/${spec.plural}`;
  }
  if (namespace === null || !DNS_LABEL.test(namespace)) {
    throw new KubeClientError("KUBE_BAD_OBJECT", `${kind} needs a valid namespace`);
  }
  return `${root}/namespaces/${namespace}/${spec.plural}`;
}

export function objectPath(ref: KubeRef): string {
  if (!DNS_SUBDOMAIN.test(ref.name)) throw new KubeClientError("KUBE_BAD_OBJECT", "a name is not a DNS subdomain");
  return `${collectionPath(ref.kind, ref.namespace)}/${ref.name}`;
}

/** Printable ASCII only, bounded: the form in which server text may be shown, fenced, and nowhere else. */
export function fence(text: unknown): string {
  if (typeof text !== "string") return "";
  const printable = text.replace(/[^\x20-\x7e]/g, "?");
  return printable.length > FENCED_MAX ? `${printable.slice(0, FENCED_MAX - 3)}...` : printable;
}

export interface KubeEndpoint {
  readonly host: string;
  readonly port: number;
  readonly ca: string;
}

const ENDPOINT = /^https:\/\/([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?)(?::([0-9]{1,5}))?\/?$/;

/** An https URL's host part, up to its port, path, query or user mark; the scheme itself is not matched case-blind. */
const HOST_PART = /^(https:\/\/)([^/:?#@]*)/;

/**
 * The endpoint from the cluster's description: an https URL with no path, user or query, and the cluster CA (base64 of
 * PEM, as EKS returns it). EKS names the host in uppercase hex and host names are case-insensitive, so the host alone
 * is lowercased here, for every caller, before the same strict shape check.
 */
export function endpointOf(url: string, caBase64: string): KubeEndpoint {
  // ASCII A-Z only: String.toLowerCase folds some non-ASCII letters (the Kelvin sign) into ASCII, which would admit them.
  const host = (_all: string, scheme: string, name: string) => scheme + name.replace(/[A-Z]/g, (c) => c.toLowerCase());
  const m = ENDPOINT.exec(url.replace(HOST_PART, host));
  if (!m) throw new KubeClientError("KUBE_BAD_ENDPOINT", "the endpoint is not an https host");
  const port = m[3] === undefined ? 443 : Number(m[3]);
  if (port < 1 || port > 65535) throw new KubeClientError("KUBE_BAD_ENDPOINT", "the endpoint port is out of range");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(caBase64)) {
    throw new KubeClientError("KUBE_BAD_ENDPOINT", "the cluster CA is not base64");
  }
  const ca = Buffer.from(caBase64, "base64").toString("utf8");
  if (!/^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?/.test(ca)) {
    throw new KubeClientError("KUBE_BAD_ENDPOINT", "the cluster CA is not a PEM certificate");
  }
  return Object.freeze({ host: m[1] as string, port, ca });
}

/** The cluster CA is the only root; HTTPS_PROXY tunnels: process.env on a workstation, {} in a Lambda. */
export function kubeTransport(endpoint: KubeEndpoint, env: ProxyEnv): Transport {
  return httpsTransport({ ca: endpoint.ca, port: endpoint.port, maxSockets: 4, env });
}

// An answer must be the object asked about: same kind, name and namespace.
export function sameIdentity(body: unknown, ref: KubeRef): void {
  let got: KubeRef;
  try {
    got = refOf(body);
  } catch {
    throw new KubeClientError("KUBE_BAD_RESPONSE", `the answer for ${ref.kind} is not a ${ref.kind}`);
  }
  if (got.kind !== ref.kind || got.name !== ref.name || got.namespace !== ref.namespace) {
    throw new KubeClientError("KUBE_BAD_RESPONSE", `the answer for ${ref.kind} names another object`);
  }
}
