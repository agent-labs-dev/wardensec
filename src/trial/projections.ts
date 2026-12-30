import { z } from "zod";
import type { ManifestLimits } from "./contract.js";

const text = z.string().max(2048);
const nullable = text.nullable();
const flag = z.boolean().nullable();
const handle = z.string().regex(/^[A-Za-z0-9_-]{32,128}$/);
const displayId = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/);
const port = z.number().int();
const words = (count: number) => z.array(text).max(count);
const protocol = { policy: nullable, protocols: words(1000).nullable() };
const origin = z
  .strictObject({
    id: text,
    domain: text,
    kind: z.enum(["custom", "bucket", "vpc", "unknown"]),
    ...protocol,
    accessControl: handle.nullable(),
    vpcOrigin: handle.nullable(),
    accessControlId: displayId.nullable(),
    vpcOriginId: displayId.nullable(),
  })
  .refine(
    (value) =>
      Boolean(value.accessControl) === Boolean(value.accessControlId) &&
      Boolean(value.vpcOrigin) === Boolean(value.vpcOriginId),
    "display and handle presence differ",
  );
const distribution = z.strictObject({
  id: displayId,
  domain: text,
  status: text,
  mode: nullable,
  enabled: flag,
  staging: flag,
  continuousDeploymentPolicyId: nullable,
  aliases: words(1000),
  certificate: z
    .strictObject({
      defaultCertificate: flag,
      minimumProtocol: nullable,
      acmCertificateArn: nullable,
      iamCertificateId: nullable,
      supportMethod: nullable,
    })
    .nullable(),
  origins: z.array(origin).max(1000),
  groups: z.array(z.strictObject({ id: text, members: words(1000) })).max(1000),
  routes: z.array(z.strictObject({ path: nullable, target: text, viewerProtocolPolicy: nullable })).max(1001),
});
const many = <T extends z.ZodType>(item: T, limit: number) => z.array(item).max(limit);
const tls = z.strictObject({
  mode: nullable,
  trustStoreArn: nullable,
  ignoreClientCertificateExpiry: flag,
  advertiseTrustStoreCaNames: nullable,
  trustStoreAssociationStatus: nullable,
});
const projections: Readonly<Record<string, z.ZodType>> = {
  "pq.elbv2.load-balancers": many(
    z.strictObject({
      loadBalancer: handle,
      tagSource: handle,
      arn: text,
      type: nullable,
      scheme: nullable,
      dnsName: nullable,
    }),
    400,
  ),
  "pq.elbv2.listeners": many(
    z.strictObject({
      listener: handle,
      policySource: handle.nullable(),
      arn: text,
      loadBalancerArn: text,
      port: port.nullable(),
      protocol: nullable,
      sslPolicy: nullable,
      redirectsToHttps: flag.optional(),
      certificates: words(100),
      mutualAuthentication: tls.nullable(),
    }),
    400,
  ),
  "pq.elbv2.tag-keys": words(64).nullable(),
  "pq.elbv2.ssl-policies": many(
    z.strictObject({ name: text, sslProtocols: words(16).nullable(), cipherNames: words(256).nullable() }),
    400,
  ),
  "pq.elbv2.certificates": many(z.strictObject({ certificateArn: text, isDefault: flag }), 400),
  "pq.classic.load-balancers": many(
    z.strictObject({
      loadBalancer: handle,
      name: text,
      dnsName: nullable,
      scheme: nullable,
      listeners: many(
        z.strictObject({ protocol: text, port, certificateId: nullable, policyNames: words(128) }),
        65535,
      ).nullable(),
    }),
    400,
  ),
  "pq.classic.policies": many(
    z.strictObject({
      name: text,
      type: text,
      attributes: many(z.strictObject({ name: text, value: z.string().max(65536).nullable() }), 256),
    }),
    512,
  ),
  "pq.cloudfront.distributions": many(z.strictObject({ distribution: handle }), 100),
  "pq.cloudfront.tenants": many(
    z.strictObject({
      id: displayId,
      distributionId: displayId,
      connectionGroupId: displayId.nullable(),
      enabled: flag,
      status: nullable,
      domains: many(z.strictObject({ domain: text, status: nullable, serveOn: nullable }), 1000),
      customCertificateArn: nullable,
    }),
    100,
  ),
  "pq.cloudfront.groups": many(
    z.strictObject({ id: displayId, routingEndpoint: nullable, enabled: flag, status: nullable }),
    100,
  ),
  "pq.cloudfront.distribution": distribution,
  "pq.cloudfront.origin-access-control": z.strictObject({ signingBehavior: text, originType: text }),
  "pq.cloudfront.vpc-origin": z.strictObject({ arn: text, ...protocol }),
  "sts.identity": z.strictObject({
    account: z.string().regex(/^\d{12}$/),
    arn: text,
    userId: text,
    date: z.iso.datetime(),
  }),
  "sts.mfa": z.strictObject({ completed: z.literal(true) }),
};

export function knownProjection(operation: string): boolean {
  return Object.hasOwn(projections, operation);
}

function parseFrame<T>(schema: z.ZodType<T>, input: unknown, limits: ManifestLimits): T {
  const result = schema.parse(input);
  if (Buffer.byteLength(JSON.stringify(result)) > limits.frameBytes) throw new Error("FRAME_BYTES_LIMIT");
  return result;
}

export function validateProjection(operation: string, input: unknown, limits: ManifestLimits): unknown {
  const validator = Object.hasOwn(projections, operation) ? projections[operation] : undefined;
  if (!validator) throw new Error("unknown projection");
  return parseFrame(validator, input, limits);
}

export type ProviderDistribution = ReturnType<typeof distribution.parse>;
export type OriginHandleField = "accessControlId" | "vpcOriginId";

type ProviderOrigin = Omit<ProviderDistribution["origins"][number], "accessControl" | "vpcOrigin" | "protocols"> & {
  protocols: readonly string[] | null;
};
type DistributionInput = Omit<ProviderDistribution, "origins" | "certificate" | "aliases" | "groups" | "routes"> & {
  origins: readonly ProviderOrigin[];
  aliases: readonly string[];
  groups: readonly { id: string; members: readonly string[] }[];
  routes: readonly ProviderDistribution["routes"][number][];
  certificate: {
    CloudFrontDefaultCertificate: boolean | null;
    MinimumProtocolVersion: string | null;
    ACMCertificateArn: string | null;
    IAMCertificateId: string | null;
    SSLSupportMethod: string | null;
  } | null;
};

export function projectDistribution(
  input: DistributionInput,
  handleFor: (field: OriginHandleField, id: string) => string,
  limits: ManifestLimits,
) {
  const { certificate, origins, ...rest } = input;
  return parseFrame(
    distribution,
    {
      ...rest,
      certificate: certificate && {
        defaultCertificate: certificate.CloudFrontDefaultCertificate,
        minimumProtocol: certificate.MinimumProtocolVersion,
        acmCertificateArn: certificate.ACMCertificateArn,
        iamCertificateId: certificate.IAMCertificateId,
        supportMethod: certificate.SSLSupportMethod,
      },
      origins: origins.map((item) => ({
        id: item.id,
        domain: item.domain,
        kind: item.kind,
        policy: item.policy,
        protocols: item.protocols,
        accessControlId: item.accessControlId,
        vpcOriginId: item.vpcOriginId,
        accessControl:
          item.accessControlId === null ? null : handleFor("accessControlId", displayId.parse(item.accessControlId)),
        vpcOrigin: item.vpcOriginId === null ? null : handleFor("vpcOriginId", displayId.parse(item.vpcOriginId)),
      })),
    },
    limits,
  );
}

// Report adapters receive display identifiers. The read adapter must resolve
// a consumer-bound handle before reading the referenced configuration.
export function distributionReportInput(input: unknown, limits: ManifestLimits) {
  const { certificate, origins, ...projected } = parseFrame(distribution, input, limits);
  return {
    ...projected,
    certificate: certificate && {
      CloudFrontDefaultCertificate: certificate.defaultCertificate,
      MinimumProtocolVersion: certificate.minimumProtocol,
      ACMCertificateArn: certificate.acmCertificateArn,
      IAMCertificateId: certificate.iamCertificateId,
      SSLSupportMethod: certificate.supportMethod,
    },
    origins: origins.map(({ id, domain, kind, policy, protocols, accessControlId, vpcOriginId }) => ({
      id,
      domain,
      kind,
      policy,
      protocols,
      accessControlId,
      vpcOriginId,
    })),
  };
}
