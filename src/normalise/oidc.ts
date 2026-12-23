// The issuer host EKS mints for a cluster, in every partition: oidc.eks.<region>.amazonaws.com[.cn]/id/<ID>.
export const EKS_ISSUER = /^oidc\.eks\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?\/id\/[0-9A-Za-z]+$/i;

export type OidcIssuerKind = "eks" | "other";

// A provider Url (GetOpenIDConnectProvider answers without a scheme, DescribeCluster with one) or the host a federated
// principal names after `oidc-provider/`.
export function oidcIssuerKind(urlOrHost: string): OidcIssuerKind {
  return EKS_ISSUER.test(urlOrHost.replace(/^https?:\/\//, "").replace(/\/$/, "")) ? "eks" : "other";
}
