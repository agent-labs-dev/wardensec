// Each reference names a producer, an input slot and an exact field. A field
// cannot be reused for a different consumer just because its wire type matches.
export const links = {
  "pq.elbv2.listeners": { loadBalancer: { producer: "pq.elbv2.load-balancers", fields: { arn: "scalar" } } },
  "pq.elbv2.tag-keys": { loadBalancer: { producer: "pq.elbv2.load-balancers", fields: { arn: "singleton" } } },
  "pq.elbv2.ssl-policies": { listener: { producer: "pq.elbv2.listeners", fields: { sslPolicy: "singleton" } } },
  "pq.elbv2.certificates": { listener: { producer: "pq.elbv2.listeners", fields: { arn: "scalar" } } },
  "pq.classic.policies": {
    loadBalancer: {
      producer: "pq.classic.load-balancers",
      fields: { name: "scalar", listeners: "classic-secure-policies" },
    },
  },
  "pq.cloudfront.distribution": { parent: { producer: "pq.cloudfront.distributions", fields: { id: "scalar" } } },
  "pq.cloudfront.origin-access-control": {
    parent: { producer: "pq.cloudfront.distribution", fields: { accessControlId: "scalar" } },
  },
  "pq.cloudfront.vpc-origin": { parent: { producer: "pq.cloudfront.distribution", fields: { vpcOriginId: "scalar" } } },
} as const;

type Link = { readonly producer: string; readonly fields: Readonly<Record<string, string>> };

export function operationLinks(operation: string): Readonly<Record<string, Link>> {
  return Object.hasOwn(links, operation) ? links[operation as keyof typeof links] : {};
}

export const paging = {
  "pq.elbv2.load-balancers": "Marker",
  "pq.elbv2.listeners": "Marker",
  "pq.elbv2.ssl-policies": "Marker",
  "pq.elbv2.certificates": "Marker",
  "pq.classic.load-balancers": "Marker",
  "pq.cloudfront.distributions": "Marker",
  "pq.cloudfront.tenants": "Marker",
  "pq.cloudfront.groups": "Marker",
} as const;

export function markerField(operation: string): string | undefined {
  return Object.hasOwn(paging, operation) ? paging[operation as keyof typeof paging] : undefined;
}
