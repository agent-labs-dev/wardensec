import type { Handle } from "./contract.js";

type Read<Input, Projection> = { input: Input; projection: Projection };

type LoadBalancer = Handle<"pq.elbv2.load-balancers">;
type Listener = Handle<"pq.elbv2.listeners">;
type ClassicLoadBalancer = Handle<"pq.classic.load-balancers">;
type Distribution = Handle<"pq.cloudfront.distributions">;
type OriginAccessControl = Handle<"pq.cloudfront.distribution", "origin-access-control">;
type VpcOrigin = Handle<"pq.cloudfront.distribution", "vpc-origin">;
type NoInput = Record<string, never>;
type Text = string | null;

interface OriginPolicy {
  readonly policy: Text;
  readonly protocols: readonly string[] | null;
}

interface CloudFrontOrigin extends OriginPolicy {
  readonly id: string;
  readonly domain: string;
  readonly kind: "custom" | "bucket" | "vpc" | "unknown";
  readonly accessControl: OriginAccessControl | null;
  readonly accessControlId: Text;
  readonly vpcOrigin: VpcOrigin | null;
  readonly vpcOriginId: Text;
}

interface CloudFrontDistribution {
  readonly id: string;
  readonly domain: string;
  readonly status: string;
  readonly mode: Text;
  readonly enabled: boolean | null;
  readonly staging: boolean | null;
  readonly continuousDeploymentPolicyId: Text;
  readonly aliases: readonly string[];
  readonly certificate: {
    readonly defaultCertificate: boolean | null;
    readonly minimumProtocol: Text;
    readonly acmCertificateArn: Text;
    readonly iamCertificateId: Text;
    readonly supportMethod: Text;
  } | null;
  readonly origins: readonly CloudFrontOrigin[];
  readonly groups: readonly { readonly id: string; readonly members: readonly string[] }[];
  readonly routes: readonly { readonly path: Text; readonly target: string; readonly viewerProtocolPolicy: Text }[];
}

export type PostQuantumReads = {
  "pq.elbv2.load-balancers": Read<
    NoInput,
    readonly {
      readonly loadBalancer: LoadBalancer;
      readonly tagSource: Handle<"pq.elbv2.load-balancers", "tag-keys">;
      readonly arn: string;
      readonly type: Text;
      readonly scheme: Text;
      readonly dnsName: Text;
    }[]
  >;
  "pq.elbv2.listeners": Read<
    { loadBalancer: LoadBalancer },
    readonly {
      readonly listener: Listener;
      readonly policySource: Handle<"pq.elbv2.listeners", "ssl-policies"> | null;
      readonly arn: string;
      readonly loadBalancerArn: string;
      readonly port: number | null;
      readonly protocol: Text;
      readonly sslPolicy: Text;
      readonly redirectsToHttps?: boolean | null;
      readonly certificates: readonly string[];
      readonly mutualAuthentication: {
        readonly mode: Text;
        readonly trustStoreArn: Text;
        readonly ignoreClientCertificateExpiry: boolean | null;
        readonly advertiseTrustStoreCaNames: Text;
        readonly trustStoreAssociationStatus: Text;
      } | null;
    }[]
  >;
  "pq.elbv2.tag-keys": Read<{ loadBalancer: Handle<"pq.elbv2.load-balancers", "tag-keys"> }, readonly string[] | null>;
  "pq.elbv2.ssl-policies": Read<
    { listener: Handle<"pq.elbv2.listeners", "ssl-policies"> },
    readonly {
      readonly name: string;
      readonly sslProtocols: readonly string[] | null;
      readonly cipherNames: readonly string[] | null;
    }[]
  >;
  "pq.elbv2.certificates": Read<
    { listener: Listener },
    readonly {
      readonly certificateArn: string;
      readonly isDefault: boolean | null;
    }[]
  >;
  "pq.classic.load-balancers": Read<
    NoInput,
    readonly {
      readonly loadBalancer: ClassicLoadBalancer;
      readonly name: string;
      readonly dnsName: Text;
      readonly scheme: Text;
      readonly listeners:
        | readonly {
            readonly protocol: string;
            readonly port: number;
            readonly certificateId: Text;
            readonly policyNames: readonly string[];
          }[]
        | null;
    }[]
  >;
  "pq.classic.policies": Read<
    { loadBalancer: ClassicLoadBalancer },
    readonly {
      readonly name: string;
      readonly type: string;
      readonly attributes: readonly { readonly name: string; readonly value: Text }[];
    }[]
  >;
  "pq.cloudfront.distributions": Read<NoInput, readonly { readonly distribution: Distribution }[]>;
  "pq.cloudfront.tenants": Read<
    NoInput,
    readonly {
      readonly id: string;
      readonly distributionId: string;
      readonly connectionGroupId: Text;
      readonly enabled: boolean | null;
      readonly status: Text;
      readonly domains: readonly { readonly domain: string; readonly status: Text; readonly serveOn: Text }[];
      readonly customCertificateArn: Text;
    }[]
  >;
  "pq.cloudfront.groups": Read<
    NoInput,
    readonly {
      readonly id: string;
      readonly routingEndpoint: Text;
      readonly enabled: boolean | null;
      readonly status: Text;
    }[]
  >;
  "pq.cloudfront.distribution": Read<{ parent: Distribution }, CloudFrontDistribution>;
  "pq.cloudfront.origin-access-control": Read<
    { parent: OriginAccessControl },
    {
      readonly signingBehavior: string;
      readonly originType: string;
    }
  >;
  "pq.cloudfront.vpc-origin": Read<{ parent: VpcOrigin }, OriginPolicy & { readonly arn: string }>;
};
