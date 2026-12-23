import { z } from "zod";
import type { JsonValue } from "../../model/index.js";
import type { KindSpec } from "./collect.js";
import { K8sObject, reduceMeta, resourceType, stableId, tokenOr, truncate } from "./meta.js";
import { cidrToken, sourceHosts } from "./network.js";

// k8s.service: exposure shape (type, LB scheme, source ranges, ports) with the backing Endpoints folded in as a
// volatile address count — Endpoints have no evidence kind of their own, so `endpointsSpec` only indexes.

export type EndpointIndex = Map<string, number>;

const Endpoints = K8sObject.extend({
  subsets: z
    .array(
      z.looseObject({
        addresses: z.array(z.unknown()).optional(),
        notReadyAddresses: z.array(z.unknown()).optional(),
      }),
    )
    .optional(),
});

export function endpointsSpecFor(index: EndpointIndex): KindSpec<z.infer<typeof Endpoints>> {
  return {
    kind: "k8s.service",
    api: "k8s:core/v1/endpoints",
    path: "/api/v1/endpoints",
    schema: Endpoints,
    reduce(ep) {
      const n = (ep.subsets ?? []).reduce((acc, s) => acc + (s.addresses ?? []).length, 0);
      index.set(`${ep.metadata.namespace ?? ""}/${ep.metadata.name}`, n);
      return undefined;
    },
  };
}

const Service = K8sObject.extend({
  spec: z
    .looseObject({
      type: z.string().optional(),
      clusterIP: z.string().optional(),
      selector: z.record(z.string(), z.string()).optional(),
      externalName: z.string().optional(),
      externalIPs: z.array(z.string()).optional(),
      loadBalancerSourceRanges: z.array(z.string()).optional(),
      externalTrafficPolicy: z.string().optional(),
      ports: z
        .array(
          z.looseObject({
            name: z.string().optional(),
            port: z.number(),
            protocol: z.string().optional(),
            nodePort: z.number().optional(),
            targetPort: z.union([z.number(), z.string()]).optional(),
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

export function servicesSpecFor(index: EndpointIndex): KindSpec<z.infer<typeof Service>> {
  return {
    kind: "k8s.service",
    api: "k8s:core/v1/services",
    path: "/api/v1/services",
    schema: Service,
    reduce(svc, _page, ctx) {
      const r = reduceMeta(svc.metadata, ctx.policy);
      const spec = svc.spec;
      const ann = svc.metadata.annotations ?? {};
      Object.entries(spec?.selector ?? {})
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .forEach(([k, v], i) => {
          r.untrusted[`material.selector[${i}].key`] = truncate(k);
          r.untrusted[`material.selector[${i}].value`] = truncate(v);
        });
      if (spec?.externalName !== undefined) r.untrusted["material.external_name"] = truncate(spec.externalName);
      const ports: JsonValue[] = (spec?.ports ?? []).map((p, i) => {
        if (p.name !== undefined) r.untrusted[`material.ports[${i}].name`] = truncate(p.name);
        return { port: p.port, protocol: tokenOr(p.protocol, "TCP"), node_port: p.nodePort ?? null };
      });
      const scheme = ann["service.beta.kubernetes.io/aws-load-balancer-scheme"];
      const legacyInternal = ann["service.beta.kubernetes.io/aws-load-balancer-internal"];
      const type = tokenOr(spec?.type, "ClusterIP");
      Object.assign(r.material, {
        type,
        headless: spec?.clusterIP === "None",
        has_selector: Object.keys(spec?.selector ?? {}).length > 0,
        ports,
        external_ips_count: (spec?.externalIPs ?? []).length,
        lb_source_ranges: (spec?.loadBalancerSourceRanges ?? [])
          .map(cidrToken)
          .filter((c): c is string => c !== null)
          .sort(),
        external_traffic_policy: tokenOr(spec?.externalTrafficPolicy, "Cluster"),
        lb_scheme:
          scheme === "internet-facing" || scheme === "internal"
            ? scheme
            : legacyInternal === "true" || legacyInternal === "0.0.0.0/0"
              ? "internal"
              : type === "LoadBalancer"
                ? "internet-facing"
                : "none",
        is_self: svc.metadata.namespace === ctx.self.namespace,
      });
      // Pinned single addresses, hashed beside their literal for V-021; absent when none, so the content hash of a
      // service without one is unchanged.
      const hosts = sourceHosts(r.material.lb_source_ranges as string[], ctx.policy);
      if (hosts.source_hosts.length > 0)
        Object.assign(r.material, { lb_source_hosts: hosts.source_hosts, lb_source_hosts_h: hosts.source_hosts_h });
      r.volatile.lb_provisioned = (svc.status?.loadBalancer?.ingress ?? []).length > 0;
      const lbHosts = (svc.status?.loadBalancer?.ingress ?? []).flatMap(({ hostname }) => {
        const host = hostname?.toLowerCase().replace(/\.$/, "");
        return host !== undefined && /^(?=.{1,253}$)[a-z0-9.-]+$/.test(host) ? [ctx.policy.keyring.hash(host)] : [];
      });
      if (lbHosts.length > 0) r.volatile.lb_hostnames_h = [...new Set(lbHosts)].sort();
      r.volatile.endpoint_addresses = index.get(`${svc.metadata.namespace ?? ""}/${svc.metadata.name}`) ?? 0;
      return {
        ...r,
        kind: "k8s.service",
        resource_type: resourceType("v1", "Service"),
        stable_id: stableId(ctx.scope.cluster, "Service", svc.metadata.name, svc.metadata.namespace),
        asset_class: type === "LoadBalancer" ? "sensitive_origin" : "none",
      };
    },
  };
}
