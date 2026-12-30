import {
  exchange,
  failure,
  globalEndpoint,
  malformed,
  type Page,
  ProtocolInputError,
  type WireRequest,
} from "../protocol.js";
import { queryError } from "../query.js";
import { restPath } from "../restjson.js";
import { isReadOperation } from "../retry.js";
import { bool, type Infer, int, list, opt, req, type Shape, type StructShape, str, struct } from "../shape.js";
import { readRestXml, XmlError } from "../xml.js";
import { checkToken, clientOptionsAt, type ServiceOptions } from "./service.js";

const service = "cloudfront";
const base = "/2020-05-31";
const text = str({ maxLength: 2048 });
const id = str({ pattern: /^[A-Za-z0-9_-]{1,128}$/ });

function counted<M extends Shape>(member: string, shape: M) {
  return struct({ Quantity: req(int()), Items: opt(list(shape, { member, maxItems: 1000 })) });
}

function items<T>(value: { Quantity: number; Items: readonly T[] | null }): readonly T[] {
  const rows = value.Items ?? [];
  if (value.Quantity !== rows.length) throw new XmlError("CloudFront collection count differs from its items");
  return rows;
}

const protocols = counted("SslProtocol", text);
const transportPolicy = {
  OriginProtocolPolicy: opt(text),
  OriginSslProtocols: opt(protocols),
};
const origin = struct({
  Id: req(text),
  DomainName: req(text),
  OriginAccessControlId: opt(text),
  CustomOriginConfig: opt(struct(transportPolicy)),
  S3OriginConfig: opt(struct({})),
  VpcOriginConfig: opt(struct({ VpcOriginId: req(id) })),
});
const route = { TargetOriginId: req(text), ViewerProtocolPolicy: opt(text) };
const distribution = struct({
  Id: req(id),
  DomainName: req(text),
  Status: req(text),
  DistributionConfig: req(
    struct({
      ConnectionMode: opt(text),
      Enabled: opt(bool()),
      Staging: opt(bool()),
      ContinuousDeploymentPolicyId: opt(text),
      Aliases: opt(counted("CNAME", text)),
      ViewerCertificate: opt(
        struct({
          CloudFrontDefaultCertificate: opt(bool()),
          MinimumProtocolVersion: opt(text),
          ACMCertificateArn: opt(text),
          IAMCertificateId: opt(text),
          SSLSupportMethod: opt(text),
        }),
      ),
      Origins: req(counted("Origin", origin)),
      OriginGroups: opt(
        counted(
          "OriginGroup",
          struct({ Id: req(text), Members: req(counted("OriginGroupMember", struct({ OriginId: req(text) }))) }),
        ),
      ),
      DefaultCacheBehavior: req(struct(route)),
      CacheBehaviors: opt(counted("CacheBehavior", struct({ PathPattern: req(text), ...route }))),
    }),
  ),
});
const vpcOrigin = struct({
  Id: req(id),
  VpcOriginEndpointConfig: req(struct({ Arn: req(text), ...transportPolicy })),
});
const page = struct({
  ...counted("DistributionSummary", struct({ Id: req(id) })).fields,
  IsTruncated: req(bool()),
  NextMarker: opt(str({ maxLength: 2048 })),
});

const tenantList = struct({
  DistributionTenantList: opt(
    list(
      struct({
        Id: req(id),
        DistributionId: req(id),
        ConnectionGroupId: opt(id),
        Enabled: opt(bool()),
        Status: opt(text),
        Domains: opt(
          list(struct({ Domain: req(text), Status: opt(text), ServeOn: opt(text) }), {
            member: "DomainResult",
            maxItems: 1000,
          }),
        ),
        Customizations: opt(struct({ Certificate: opt(struct({ Arn: req(text) })) })),
      }),
      { member: "DistributionTenantSummary", maxItems: 100 },
    ),
  ),
  NextMarker: opt(text),
});
const connectionGroupList = struct({
  ConnectionGroups: opt(
    list(
      struct({
        Id: req(id),
        RoutingEndpoint: opt(text),
        Enabled: opt(bool()),
        Status: opt(text),
      }),
      { member: "ConnectionGroupSummary", maxItems: 100 },
    ),
  ),
  NextMarker: opt(text),
});
const accessControl = struct({
  Id: req(id),
  OriginAccessControlConfig: req(struct({ SigningBehavior: req(text), OriginAccessControlOriginType: req(text) })),
});

const sslProtocols = (config: Infer<typeof protocols> | null) => (config ? items(config) : null);

export function cloudFrontInventoryClient(opts: ServiceOptions) {
  const partition: "china" | "unsupported" | "commercial" = opts.region.startsWith("cn-")
    ? "china"
    : /^(us-gov|us-iso[a-z]?|eu-isoe|eusc)-/.test(opts.region)
      ? "unsupported"
      : "commercial";
  const endpoint =
    partition === "china"
      ? globalEndpoint("cloudfront.cn-northwest-1.amazonaws.com.cn", "cn-northwest-1", service)
      : globalEndpoint("cloudfront.amazonaws.com", "us-east-1", service);
  async function get<S extends StructShape, T>(
    operation: string,
    path: string,
    root: string,
    shape: S,
    project: (value: Infer<S>) => T,
    request: Omit<WireRequest, "path"> = { method: "GET" },
  ): Promise<T> {
    if (partition === "unsupported") throw new ProtocolInputError("CloudFront partition is not covered");
    const res = await exchange(
      clientOptionsAt(endpoint, opts),
      {
        ...request,
        path,
        // The POST listings carry a body and are named a read all the same: this client has no write.
        ...(isReadOperation(operation) ? { readErrorCode: (r) => queryError(r.body).code } : {}),
      },
      {},
    );
    const requestId = res.headers["x-amz-request-id"] ?? null;
    if (res.status < 200 || res.status >= 300) {
      const error = queryError(res.body);
      throw failure(service, operation, res, error.code, requestId ?? error.requestId);
    }
    try {
      return project(readRestXml(res.body, root, shape));
    } catch (error) {
      if (error instanceof XmlError) throw malformed(service, operation, res, requestId);
      throw error;
    }
  }

  function postList(operation: string, token: string | null) {
    const marker = checkToken(token, 2048);
    const escaped = marker?.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
    return {
      method: "POST",
      headers: { "content-type": "application/xml" },
      body: Buffer.from(
        `<${operation}Request xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/">${escaped ? `<Marker>${escaped}</Marker>` : ""}<MaxItems>100</MaxItems></${operation}Request>`,
      ),
    } as const;
  }

  return {
    partition,
    listDistributionTenants(token: string | null) {
      const operation = "ListDistributionTenants";
      const path = `${base}/distribution-tenants`;
      return get(
        operation,
        path,
        `${operation}Result`,
        tenantList,
        (value) => ({
          items: value.DistributionTenantList ?? [],
          next: value.NextMarker || null,
        }),
        postList(operation, token),
      );
    },
    listConnectionGroups(token: string | null) {
      const operation = "ListConnectionGroups";
      const path = `${base}/connection-groups`;
      return get(
        operation,
        path,
        `${operation}Result`,
        connectionGroupList,
        (value) => ({
          items: value.ConnectionGroups ?? [],
          next: value.NextMarker || null,
        }),
        postList(operation, token),
      );
    },
    getOriginAccessControl(controlId: string) {
      return get(
        "GetOriginAccessControl",
        restPath(`${base}/origin-access-control/{id}`, { id: controlId }),
        "OriginAccessControl",
        accessControl,
        ({ Id, OriginAccessControlConfig: config }) => {
          if (Id !== controlId) throw new XmlError("CloudFront origin access control identity differs from request");
          return { signingBehavior: config.SigningBehavior, originType: config.OriginAccessControlOriginType };
        },
      );
    },
    listDistributions(token: string | null): Promise<Page<string>> {
      const marker = checkToken(token, 2048);
      return get(
        "ListDistributions",
        `${base}/distribution`,
        "DistributionList",
        page,
        (value) => {
          if (value.IsTruncated !== Boolean(value.NextMarker))
            throw new XmlError("CloudFront page marker is inconsistent");
          return { items: items(value).map(({ Id }) => Id), next: value.NextMarker || null };
        },
        {
          method: "GET",
          query: marker
            ? [
                ["Marker", marker],
                ["MaxItems", "100"],
              ]
            : [["MaxItems", "100"]],
        },
      );
    },

    getDistribution(distributionId: string) {
      return get(
        "GetDistribution",
        restPath(`${base}/distribution/{id}`, { id: distributionId }),
        "Distribution",
        distribution,
        ({ Id, DomainName, Status, DistributionConfig: config }) => {
          if (Id !== distributionId) throw new XmlError("CloudFront distribution identity differs from request");
          const origins = items(config.Origins).map((row) => {
            const { CustomOriginConfig: custom, S3OriginConfig: bucket, VpcOriginConfig: vpc } = row;
            const kind =
              Number(Boolean(custom)) + Number(Boolean(bucket)) + Number(Boolean(vpc)) !== 1
                ? "unknown"
                : custom
                  ? "custom"
                  : bucket
                    ? "bucket"
                    : "vpc";
            return {
              id: row.Id,
              domain: row.DomainName,
              kind,
              policy: custom?.OriginProtocolPolicy ?? null,
              protocols: sslProtocols(custom?.OriginSslProtocols ?? null),
              vpcOriginId: vpc?.VpcOriginId ?? null,
              accessControlId: row.OriginAccessControlId || null,
            } as const;
          });
          return {
            id: Id,
            domain: DomainName,
            status: Status,
            mode: config.ConnectionMode,
            enabled: config.Enabled,
            staging: config.Staging,
            continuousDeploymentPolicyId: config.ContinuousDeploymentPolicyId || null,
            aliases: config.Aliases ? items(config.Aliases) : [],
            certificate: config.ViewerCertificate,
            origins,
            groups: config.OriginGroups
              ? items(config.OriginGroups).map((group) => ({
                  id: group.Id,
                  members: items(group.Members).map(({ OriginId }) => OriginId),
                }))
              : [],
            routes: [
              {
                path: null,
                target: config.DefaultCacheBehavior.TargetOriginId,
                viewerProtocolPolicy: config.DefaultCacheBehavior.ViewerProtocolPolicy,
              },
              ...(config.CacheBehaviors
                ? items(config.CacheBehaviors).map((row) => ({
                    path: row.PathPattern,
                    target: row.TargetOriginId,
                    viewerProtocolPolicy: row.ViewerProtocolPolicy,
                  }))
                : []),
            ],
          };
        },
      );
    },

    getVpcOrigin(vpcId: string) {
      return get(
        "GetVpcOrigin",
        restPath(`${base}/vpc-origin/{id}`, { id: vpcId }),
        "VpcOrigin",
        vpcOrigin,
        ({ Id, VpcOriginEndpointConfig: config }) => {
          if (Id !== vpcId) throw new XmlError("CloudFront VPC origin identity differs from request");
          return {
            arn: config.Arn,
            policy: config.OriginProtocolPolicy,
            protocols: sslProtocols(config.OriginSslProtocols),
          };
        },
      );
    },
  };
}
