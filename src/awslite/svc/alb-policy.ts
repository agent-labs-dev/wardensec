import type { Page } from "../protocol.js";
import { queryClient } from "../query.js";
import { bool, int, list, opt, req, str, struct } from "../shape.js";
import { checkPattern, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// The Watch report reads only load balancer and listener configuration.

const VERSION = "2015-12-01";
const PAGE = 400;
const TOKEN = 1024;
const PREFIX = String.raw`^arn:aws(-[a-z]+)*:elasticloadbalancing:[a-z0-9-]{1,32}:\d{12}:`;
const NAME = "[A-Za-z0-9-]{1,32}";
const LB_ARN = new RegExp(`${PREFIX}loadbalancer/(app|net|gwy)/${NAME}/[0-9a-f]{16}$`);
const LISTENER_ARN = new RegExp(`${PREFIX}listener/(app|net|gwy)/${NAME}/[0-9a-f]{16}/[0-9a-f]{16}$`);
const WORD = /^[A-Za-z0-9_.:-]{1,64}$/;
const DNS = /^[a-zA-Z0-9.-]{1,253}$/;

const Marker = opt(str({ maxLength: TOKEN }));

export interface AlbPolicyClient {
  describeLoadBalancers(token: string | null): Promise<
    Page<{
      arn: string;
      type: string | null;
      scheme: string | null;
      dnsName: string | null;
    }>
  >;
  describeListenerConfigurations(
    arn: string,
    token: string | null,
  ): Promise<
    Page<{
      arn: string;
      loadBalancerArn: string;
      port: number | null;
      protocol: string | null;
      sslPolicy: string | null;
      certificates: readonly string[];
      mutualAuthentication: {
        Mode: string | null;
        TrustStoreArn: string | null;
        IgnoreClientCertificateExpiry?: boolean | null;
        AdvertiseTrustStoreCaNames?: string | null;
        TrustStoreAssociationStatus?: string | null;
      } | null;
    }>
  >;
  describeLoadBalancerTagKeys(arn: string): Promise<readonly string[] | null>;
  describeSslPolicies(
    name: string,
    token: string | null,
  ): Promise<
    Page<{
      Name: string;
      SslProtocols: readonly string[] | null;
      Ciphers: readonly { Name: string }[] | null;
    }>
  >;
  describeListenerCertificates(
    arn: string,
    token: string | null,
  ): Promise<
    Page<{
      CertificateArn: string;
      IsDefault: boolean | null;
    }>
  >;
}

export function albPolicyClient(opts: ServiceOptions): AlbPolicyClient {
  const client = queryClient({ ...clientOptions("elasticloadbalancing", opts), version: VERSION, flavor: "query" });
  return {
    async describeLoadBalancers(token) {
      const r = await client.call(
        "DescribeLoadBalancers",
        { PageSize: PAGE, Marker: checkToken(token, TOKEN) },
        struct({
          LoadBalancers: opt(
            list(
              struct({
                LoadBalancerArn: req(str({ pattern: LB_ARN })),
                Type: opt(str({ pattern: WORD })),
                Scheme: opt(str({ pattern: WORD })),
                DNSName: opt(str({ pattern: DNS })),
              }),
              { maxItems: PAGE },
            ),
          ),
          NextMarker: Marker,
        }),
      );
      return {
        items: (r.value.LoadBalancers ?? []).map((row) => ({
          arn: row.LoadBalancerArn,
          type: row.Type,
          scheme: row.Scheme,
          dnsName: row.DNSName,
        })),
        next: r.value.NextMarker,
      };
    },

    async describeListenerConfigurations(arn, token) {
      const r = await client.call(
        "DescribeListeners",
        {
          LoadBalancerArn: checkPattern(arn, LB_ARN, "load balancer ARN"),
          PageSize: PAGE,
          Marker: checkToken(token, TOKEN),
        },
        struct({
          Listeners: opt(
            list(
              struct({
                ListenerArn: req(str({ pattern: LISTENER_ARN })),
                LoadBalancerArn: req(str({ pattern: LB_ARN })),
                Port: opt(int()),
                Protocol: opt(str({ pattern: WORD })),
                SslPolicy: opt(str({ maxLength: 256 })),
                Certificates: opt(list(struct({ CertificateArn: opt(str({ maxLength: 2048 })) }), { maxItems: 100 })),
                MutualAuthentication: opt(
                  struct({
                    Mode: opt(str({ pattern: WORD })),
                    TrustStoreArn: opt(str({ maxLength: 2048 })),
                    IgnoreClientCertificateExpiry: opt(bool()),
                    AdvertiseTrustStoreCaNames: opt(str({ pattern: WORD })),
                    TrustStoreAssociationStatus: opt(str({ pattern: WORD })),
                  }),
                ),
              }),
              { maxItems: PAGE },
            ),
          ),
          NextMarker: Marker,
        }),
      );
      return {
        items: (r.value.Listeners ?? []).map((row) => ({
          arn: row.ListenerArn,
          loadBalancerArn: row.LoadBalancerArn,
          port: row.Port,
          protocol: row.Protocol,
          sslPolicy: row.SslPolicy,
          certificates: (row.Certificates ?? []).flatMap(({ CertificateArn }) =>
            CertificateArn === null ? [] : [CertificateArn],
          ),
          mutualAuthentication: row.MutualAuthentication,
        })),
        next: r.value.NextMarker,
      };
    },

    async describeLoadBalancerTagKeys(arn: string) {
      const lb = checkPattern(arn, LB_ARN, "load balancer ARN");
      const r = await client.call(
        "DescribeTags",
        { ResourceArns: [lb] },
        struct({
          TagDescriptions: opt(
            list(
              struct({
                ResourceArn: req(str({ pattern: LB_ARN })),
                Tags: opt(list(struct({ Key: req(str({ maxLength: 128 })) }), { maxItems: 64 })),
              }),
              { maxItems: 1 },
            ),
          ),
        }),
      );
      const row = r.value.TagDescriptions?.[0];
      return row?.ResourceArn === lb ? (row.Tags ?? []).map(({ Key }) => Key) : null;
    },

    async describeSslPolicies(name: string, token: string | null) {
      const r = await client.call(
        "DescribeSSLPolicies",
        {
          Names: [checkPattern(name, /^[A-Za-z0-9_.-]{1,256}$/, "security policy name")],
          Marker: checkToken(token, TOKEN),
        },
        struct({
          SslPolicies: opt(
            list(
              struct({
                Name: req(str({ maxLength: 256 })),
                SslProtocols: opt(list(str({ pattern: WORD }), { maxItems: 16 })),
                Ciphers: opt(list(struct({ Name: req(str({ maxLength: 128 })) }), { maxItems: 256 })),
              }),
              { maxItems: PAGE },
            ),
          ),
          NextMarker: Marker,
        }),
      );
      return { items: r.value.SslPolicies ?? [], next: r.value.NextMarker };
    },

    async describeListenerCertificates(arn: string, token: string | null) {
      const r = await client.call(
        "DescribeListenerCertificates",
        {
          ListenerArn: checkPattern(arn, LISTENER_ARN, "listener ARN"),
          Marker: checkToken(token, TOKEN),
        },
        struct({
          Certificates: opt(
            list(
              struct({
                CertificateArn: req(str({ maxLength: 2048 })),
                IsDefault: opt(bool()),
              }),
              { maxItems: PAGE },
            ),
          ),
          NextMarker: Marker,
        }),
      );
      return { items: r.value.Certificates ?? [], next: r.value.NextMarker };
    },
  };
}
