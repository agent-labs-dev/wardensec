import { z } from "zod";
import type { FieldPolicy } from "../../fieldpolicy/index.js";
import type { JsonValue, KeyedHash } from "../../model/index.js";
import type { KindSpec } from "./collect.js";
import { K8sObject, type Reduction, reduceMeta, resourceType, stableId, tokenOr, tokens, truncate } from "./meta.js";

// k8s.networkpolicy and k8s.ingress (networking.k8s.io/v1).

const NET_API = "networking.k8s.io/v1";

const LabelSelector = z.looseObject({
  matchLabels: z.record(z.string(), z.string()).optional(),
  matchExpressions: z.array(z.looseObject({ key: z.string(), operator: z.string() })).optional(),
});
type LabelSelector = z.infer<typeof LabelSelector>;

const Peer = z.looseObject({
  ipBlock: z.looseObject({ cidr: z.string(), except: z.array(z.string()).optional() }).optional(),
  namespaceSelector: LabelSelector.optional(),
  podSelector: LabelSelector.optional(),
});
const Port = z.looseObject({
  protocol: z.string().optional(),
  port: z.union([z.number(), z.string()]).optional(),
  endPort: z.number().optional(),
});
const NetRule = z.looseObject({
  from: z.array(Peer).optional(),
  to: z.array(Peer).optional(),
  ports: z.array(Port).optional(),
});

const NetworkPolicy = K8sObject.extend({
  spec: z
    .looseObject({
      podSelector: LabelSelector.optional(),
      policyTypes: z.array(z.string()).optional(),
      ingress: z.array(NetRule).optional(),
      egress: z.array(NetRule).optional(),
    })
    .optional(),
});

const CIDR = z.union([z.cidrv4(), z.cidrv6()]);
export function cidrToken(s: string | undefined): string | null {
  return s !== undefined && CIDR.safeParse(s).success ? s : null;
}

// The single-host ranges of an allowlist (a /32 or /128), sorted, each beside its keyed hash: the hash is what joins a
// pinned address to the estate's own egress (V-021, the EIP and NAT records' host ranges, keyed the same way), the
// literal is what the organization's declared egress ranges are tested against.
export function sourceHosts(
  ranges: readonly string[],
  policy: FieldPolicy,
): { source_hosts: string[]; source_hosts_h: KeyedHash[] } {
  const hosts = [...new Set(ranges.filter((c) => c.endsWith("/32") || c.endsWith("/128")))].sort();
  return { source_hosts: hosts, source_hosts_h: hosts.map((c) => policy.keyring.hash(c)) };
}

// The source-range allowlists ingress controllers read from annotations: comma-separated CIDRs (nginx's old and new
// names, the AWS load balancer controller's). Only the well-formed CIDRs are kept, sorted; an annotation absent leaves
// no field at all, so an ingress without one keeps its content hash.
export const INGRESS_SOURCE_RANGE_ANNOTATIONS = [
  "nginx.ingress.kubernetes.io/whitelist-source-range",
  "nginx.ingress.kubernetes.io/allowlist-source-range",
  "alb.ingress.kubernetes.io/inbound-cidrs",
] as const;
export function ingressSourceRanges(annotations: Readonly<Record<string, string>> | undefined): string[] | null {
  const present = INGRESS_SOURCE_RANGE_ANNOTATIONS.filter((k) => annotations?.[k] !== undefined);
  if (present.length === 0) return null;
  const all = present.flatMap((k) => (annotations?.[k] ?? "").split(","));
  return [...new Set(all.map((c) => cidrToken(c.trim())).filter((c): c is string => c !== null))].sort();
}

function selectorInto(
  r: Reduction,
  sel: LabelSelector | undefined,
  path: string,
): { empty: boolean; expressions: number } {
  const entries = Object.entries(sel?.matchLabels ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  entries.forEach(([k, v], i) => {
    r.untrusted[`${path}.match_labels[${i}].key`] = truncate(k);
    r.untrusted[`${path}.match_labels[${i}].value`] = truncate(v);
  });
  const expressions = sel?.matchExpressions ?? [];
  expressions.forEach((e, i) => {
    r.untrusted[`${path}.match_expressions[${i}].key`] = truncate(e.key);
  });
  return { empty: entries.length === 0 && expressions.length === 0, expressions: expressions.length };
}

function rulesInto(r: Reduction, rules: z.infer<typeof NetRule>[] | undefined, dir: "ingress" | "egress"): JsonValue[] {
  return (rules ?? []).map((rule, i) => {
    const peers = dir === "ingress" ? rule.from : rule.to;
    const reducedPeers: JsonValue[] = (peers ?? []).map((p, j) => {
      const path = `material.${dir}[${i}].peers[${j}]`;
      const ns =
        p.namespaceSelector === undefined
          ? undefined
          : selectorInto(r, p.namespaceSelector, `${path}.namespace_selector`);
      const pod = p.podSelector === undefined ? undefined : selectorInto(r, p.podSelector, `${path}.pod_selector`);
      return {
        kind:
          p.ipBlock !== undefined
            ? "ipBlock"
            : ns !== undefined && pod !== undefined
              ? "namespaceAndPod"
              : ns !== undefined
                ? "namespace"
                : pod !== undefined
                  ? "pod"
                  : "none",
        cidr: cidrToken(p.ipBlock?.cidr),
        except_count: (p.ipBlock?.except ?? []).length,
        namespace_selector_empty: ns?.empty ?? null,
        pod_selector_empty: pod?.empty ?? null,
      };
    });
    const ports: JsonValue[] = (rule.ports ?? []).map((p, j) => {
      if (typeof p.port === "string") r.untrusted[`material.${dir}[${i}].ports[${j}].port_name`] = truncate(p.port);
      return {
        protocol: tokenOr(p.protocol, "TCP"),
        port: typeof p.port === "number" ? p.port : null,
        end_port: p.endPort ?? null,
      };
    });
    return { peers: reducedPeers, peer_count: reducedPeers.length, all_peers: (peers ?? []).length === 0, ports };
  });
}

export const networkPoliciesSpec: KindSpec<z.infer<typeof NetworkPolicy>> = {
  kind: "k8s.networkpolicy",
  api: "k8s:networking.k8s.io/v1/networkpolicies",
  path: "/apis/networking.k8s.io/v1/networkpolicies",
  schema: NetworkPolicy,
  reduce(np, _page, ctx) {
    const r = reduceMeta(np.metadata, ctx.policy);
    const spec = np.spec;
    const types = tokens(spec?.policyTypes ?? (spec?.egress !== undefined ? ["Ingress", "Egress"] : ["Ingress"]));
    const selector = selectorInto(r, spec?.podSelector, "material.pod_selector");
    const ingress = rulesInto(r, spec?.ingress, "ingress");
    const egress = rulesInto(r, spec?.egress, "egress");
    const cidrs = [
      ...(spec?.ingress ?? []).flatMap((x) => x.from ?? []),
      ...(spec?.egress ?? []).flatMap((x) => x.to ?? []),
    ]
      .map((p) => cidrToken(p.ipBlock?.cidr))
      .filter((c): c is string => c !== null)
      .sort();
    Object.assign(r.material, {
      policy_types: types,
      selects_all_pods: selector.empty,
      ingress,
      egress,
      ingress_rule_count: ingress.length,
      egress_rule_count: egress.length,
      default_deny_ingress: types.includes("Ingress") && ingress.length === 0,
      default_deny_egress: types.includes("Egress") && egress.length === 0,
      cidrs,
      non_host_cidrs: cidrs.filter((c) => !/\/(32|128)$/.test(c)).length,
      is_self: np.metadata.namespace === ctx.self.namespace,
    });
    return {
      ...r,
      kind: "k8s.networkpolicy",
      resource_type: resourceType(NET_API, "NetworkPolicy"),
      stable_id: stableId(ctx.scope.cluster, "NetworkPolicy", np.metadata.name, np.metadata.namespace),
    };
  },
};

const Ingress = K8sObject.extend({
  spec: z
    .looseObject({
      ingressClassName: z.string().optional(),
      defaultBackend: z.unknown().optional(),
      tls: z
        .array(z.looseObject({ hosts: z.array(z.string()).optional(), secretName: z.string().optional() }))
        .optional(),
      rules: z
        .array(
          z.looseObject({
            host: z.string().optional(),
            http: z
              .looseObject({
                paths: z
                  .array(
                    z.looseObject({
                      path: z.string().optional(),
                      pathType: z.string().optional(),
                      backend: z
                        .looseObject({
                          service: z.looseObject({ name: z.string(), port: z.unknown().optional() }).optional(),
                        })
                        .optional(),
                    }),
                  )
                  .optional(),
              })
              .optional(),
          }),
        )
        .optional(),
    })
    .optional(),
  status: z
    .looseObject({
      loadBalancer: z
        .looseObject({ ingress: z.array(z.looseObject({ hostname: z.string().optional() })).optional() })
        .optional(),
    })
    .optional(),
});

export const ingressesSpec: KindSpec<z.infer<typeof Ingress>> = {
  kind: "k8s.ingress",
  api: "k8s:networking.k8s.io/v1/ingresses",
  path: "/apis/networking.k8s.io/v1/ingresses",
  schema: Ingress,
  reduce(ing, _page, ctx) {
    const r = reduceMeta(ing.metadata, ctx.policy);
    const spec = ing.spec;
    if (spec?.ingressClassName !== undefined) r.untrusted["material.class"] = truncate(spec.ingressClassName);
    let paths = 0;
    let wildcard = false;
    (spec?.rules ?? []).forEach((rule, i) => {
      if (rule.host !== undefined) {
        r.untrusted[`material.rules[${i}].host`] = truncate(rule.host);
        if (rule.host.startsWith("*.")) wildcard = true;
      }
      (rule.http?.paths ?? []).forEach((p, j) => {
        paths += 1;
        if (p.backend?.service !== undefined)
          r.untrusted[`material.rules[${i}].paths[${j}].service`] = truncate(p.backend.service.name);
        if (p.path !== undefined) r.untrusted[`material.rules[${i}].paths[${j}].path`] = truncate(p.path);
      });
    });
    const scheme = ing.metadata.annotations?.["alb.ingress.kubernetes.io/scheme"];
    const ranges = ingressSourceRanges(ing.metadata.annotations);
    if (ranges !== null) Object.assign(r.material, { source_ranges: ranges, ...sourceHosts(ranges, ctx.policy) });
    Object.assign(r.material, {
      tls: (spec?.tls ?? []).length > 0,
      tls_hosts_count: (spec?.tls ?? []).reduce((n, t) => n + (t.hosts ?? []).length, 0),
      rules_count: (spec?.rules ?? []).length,
      paths_count: paths,
      has_default_backend: spec?.defaultBackend !== undefined,
      wildcard_host: wildcard,
      path_types: tokens((spec?.rules ?? []).flatMap((x) => (x.http?.paths ?? []).map((p) => p.pathType ?? "unset"))),
      alb_scheme: scheme === "internet-facing" || scheme === "internal" ? scheme : "unset",
      is_self: ing.metadata.namespace === ctx.self.namespace,
    });
    r.volatile.lb_provisioned = (ing.status?.loadBalancer?.ingress ?? []).length > 0;
    return {
      ...r,
      kind: "k8s.ingress",
      resource_type: resourceType(NET_API, "Ingress"),
      stable_id: stableId(ctx.scope.cluster, "Ingress", ing.metadata.name, ing.metadata.namespace),
      asset_class: "sensitive_origin",
    };
  },
};
