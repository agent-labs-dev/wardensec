import type { EgressConfigsSeen } from "../../egress/address.js";
import type { JsonValue } from "../../model/index.js";
import { SCANNER_CONTAINER } from "./meta.js";
import type { K8sItem, K8sSelf } from "./types.js";

// The self-check view of the resident cluster (1c): Warden's own SA, ClusterRole, ClusterRoleBinding, VAP + binding
// and NetworkPolicies, plus every binding cluster-wide whose subjects name the SA directly or through
// `system:serviceaccounts`, `system:serviceaccounts:<ns>` or `system:authenticated`.

export interface BindingSummary {
  stable_id: string;
  scope: "Cluster" | "Namespace";
  name: string;
  namespace?: string;
  role_ref_kind: string;
  role_ref_name: string;
  // The exact reconciled bootstrap shape (collectors/k8s/rbac.ts bootstrapDefault), never a name prefix.
  bootstrap_default: boolean;
  binds_self_sa: boolean;
  binds_self_via_group: boolean;
  binds_authenticated: boolean;
  // The single expected shape: the wardensec-reader ClusterRoleBinding to ClusterRole wardensec-reader.
  expected: boolean;
}

// The scan CronJob as this run saw it.
export interface ScanCronJob {
  name: string;
  schedule: string | null;
  suspend: boolean;
  // The image the CronJob's scanner container *declares*, as raw cluster text, or null when the template named no
  // container by that name.
  image: string | null;
  // the node group its pod template's `node-group` nodeSelector places the scan on, raw; null when it names none.
  node_group: string | null;
}

export interface SelfK8sObservation {
  own_cronjob?: ScanCronJob;
  service_account?: K8sItem;
  cluster_role?: K8sItem;
  cluster_role_binding?: K8sItem;
  vap?: K8sItem;
  vap_binding?: K8sItem;
  network_policies: K8sItem[];
  // the `node-group` label of each Ready node this read saw, raw and once each, sorted.
  node_groups: string[];
  self_named_roles: K8sItem[];
  // Every binding naming the SA or its groups (and system:authenticated) beyond the reconciled bootstrap set.
  bindings_naming_self: BindingSummary[];
  unexpected_bindings: BindingSummary[];
  cluster_role_facts?: {
    get_list_only: boolean;
    no_secrets: boolean;
    no_subresources: boolean;
    no_core_wildcard: boolean;
    no_aggregation: boolean;
  };
  // The egress allowlist ConfigMaps in the self namespace (selfcheck/proxy.ts); collectK8s sets `listed`.
  egress_configs?: EgressConfigsSeen;
}

// The declared image of the scan CronJob's scanner container, by container name so an injected sidecar cannot pass for
// the scanner.
const MAX_CONTAINERS = 64;

export function declaredScannerImage(item: K8sItem): string | null {
  for (let i = 0; i < MAX_CONTAINERS; i++) {
    const name = item.untrusted[`material.template.containers[${i}].name`];
    if (name === undefined) return null;
    if (name === SCANNER_CONTAINER) return item.untrusted[`material.template.containers[${i}].image`] ?? null;
  }
  return null;
}

function str(item: K8sItem, path: string): string {
  return item.untrusted[path] ?? "";
}

function bool(v: JsonValue | undefined): boolean {
  return v === true;
}

function bindingSummary(item: K8sItem, self: K8sSelf): BindingSummary {
  const m = item.material;
  const roleRef = (m.role_ref ?? {}) as Record<string, JsonValue>;
  const scope = m.scope === "Cluster" ? "Cluster" : "Namespace";
  const name = str(item, "material.name");
  const roleName = str(item, "material.role_ref.name");
  const s: BindingSummary = {
    stable_id: item.stable_id,
    scope,
    name,
    role_ref_kind: typeof roleRef.kind === "string" ? roleRef.kind : "Unknown",
    role_ref_name: roleName,
    bootstrap_default: bool(m.bootstrap_default),
    binds_self_sa: bool(m.binds_self_sa),
    binds_self_via_group: bool(m.binds_self_via_group),
    binds_authenticated: bool(m.binds_authenticated),
    expected:
      scope === "Cluster" &&
      name === self.cluster_role_binding &&
      roleRef.kind === "ClusterRole" &&
      roleName === self.cluster_role,
  };
  const ns = item.untrusted["material.namespace"];
  if (ns !== undefined) s.namespace = ns;
  return s;
}

interface RoleRule {
  api_groups?: string[];
  resources?: string[];
  verbs?: string[];
}

function clusterRoleFacts(item: K8sItem): SelfK8sObservation["cluster_role_facts"] {
  const rules = Array.isArray(item.material.rules) ? (item.material.rules as unknown as RoleRule[]) : [];
  const coreWildcard = (r: RoleRule) =>
    (r.resources ?? []).includes("*") &&
    (!r.api_groups?.length || r.api_groups.includes("core") || r.api_groups.includes("*"));
  return {
    get_list_only: rules.every((r) => (r.verbs ?? []).every((v) => v === "get" || v === "list")),
    no_secrets: rules.every((r) => !coreWildcard(r) && !(r.resources ?? []).includes("secrets")),
    no_subresources: rules.every((r) => !(r.resources ?? []).some((x) => x === "*" || x.includes("/"))),
    no_core_wildcard: rules.every((r) => !coreWildcard(r) && !(r.api_groups ?? []).includes("*")),
    no_aggregation: item.material.aggregation_rule !== true,
  };
}

export class SelfView {
  readonly #self: K8sSelf;
  #egressSeen = 0;
  #egressDrifted = 0;
  readonly #obs: SelfK8sObservation = {
    network_policies: [],
    node_groups: [],
    self_named_roles: [],
    bindings_naming_self: [],
    unexpected_bindings: [],
  };

  constructor(self: K8sSelf) {
    this.#self = self;
  }

  observe(item: K8sItem): void {
    const m = item.material;
    switch (item.kind) {
      case "k8s.serviceaccount":
        if (bool(m.is_self)) this.#obs.service_account = item;
        return;
      case "k8s.rbac_role":
        if (bool(m.is_self_reader)) {
          this.#obs.cluster_role = item;
          this.#obs.cluster_role_facts = clusterRoleFacts(item);
        } else if (bool(m.is_self_named)) this.#obs.self_named_roles.push(item);
        return;
      case "k8s.rbac_binding": {
        if (bool(m.is_self_binding)) this.#obs.cluster_role_binding = item;
        if (!(bool(m.binds_self) || bool(m.binds_authenticated))) return;
        const s = bindingSummary(item, this.#self);
        this.#obs.bindings_naming_self.push(s);
        const bootstrapAuthenticated =
          s.bootstrap_default && s.binds_authenticated && !s.binds_self_sa && !s.binds_self_via_group;
        if (!s.expected && !bootstrapAuthenticated) this.#obs.unexpected_bindings.push(s);
        return;
      }
      case "k8s.vap":
        if (m.object_kind === "ValidatingAdmissionPolicy" && bool(m.is_self)) this.#obs.vap = item;
        if (m.object_kind === "ValidatingAdmissionPolicyBinding" && (bool(m.is_self) || bool(m.policy_is_self))) {
          this.#obs.vap_binding = item;
        }
        return;
      case "k8s.configmap":
        if (
          typeof m.egress_content_addressed === "boolean" &&
          str(item, "material.namespace") === this.#self.namespace
        ) {
          this.#egressSeen += 1;
          if (!m.egress_content_addressed) this.#egressDrifted += 1;
        }
        return;
      case "k8s.networkpolicy":
        if (bool(m.is_self)) this.#obs.network_policies.push(item);
        return;
      case "k8s.workload": {
        // The scan CronJob, and only it: the one named after its own namespace, which is what the template renders and
        // what boot already asserts the instance id equals.
        const name = str(item, "material.name");
        if (m.workload_kind !== "CronJob" || name !== this.#self.namespace) return;
        if (str(item, "material.namespace") !== this.#self.namespace) return;
        this.#obs.own_cronjob = {
          name,
          schedule: item.untrusted["material.schedule"] ?? null,
          suspend: bool(m.suspend),
          image: declaredScannerImage(item),
          node_group: item.untrusted["material.template.node_group"] ?? null,
        };
        return;
      }
      case "k8s.node": {
        const group = item.untrusted["material.node_group"];
        if (group !== undefined && item.volatile.ready === true && !this.#obs.node_groups.includes(group)) {
          this.#obs.node_groups.push(group);
        }
        return;
      }
      default:
        return;
    }
  }

  // What the self view saw of the egress allowlist ConfigMaps; `listed` is the collector's word on the list's end.
  egressConfigs(listed: boolean): EgressConfigsSeen {
    return { listed, seen: this.#egressSeen, drifted: this.#egressDrifted };
  }

  result(): SelfK8sObservation {
    const o = this.#obs;
    o.bindings_naming_self.sort((a, b) => (a.stable_id < b.stable_id ? -1 : 1));
    o.unexpected_bindings.sort((a, b) => (a.stable_id < b.stable_id ? -1 : 1));
    o.network_policies.sort((a, b) => (a.stable_id < b.stable_id ? -1 : 1));
    o.node_groups.sort();
    return o;
  }
}
