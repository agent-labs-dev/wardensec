import type { Page } from "../protocol.js";
import { queryClient } from "../query.js";
import { int, list, opt, req, str, struct } from "../shape.js";
import { ARN, checkPattern, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// Elastic Load Balancing v2 Query API. Ordinary inventory callers receive their existing projections.

const VERSION = "2015-12-01";
const PAGE = 400;
const TOKEN = 1024;
const PREFIX = String.raw`^arn:aws(-[a-z]+)*:elasticloadbalancing:[a-z0-9-]{1,32}:\d{12}:`;
const NAME = "[A-Za-z0-9-]{1,32}";
const LB_ARN = new RegExp(`${PREFIX}loadbalancer/(app|net|gwy)/${NAME}/[0-9a-f]{16}$`);
const LISTENER_ARN = new RegExp(`${PREFIX}listener/(app|net|gwy)/${NAME}/[0-9a-f]{16}/[0-9a-f]{16}$`);
const TG_ARN = new RegExp(`${PREFIX}targetgroup/${NAME}/[0-9a-f]{16}$`);
const WORD = /^[A-Za-z0-9_.:-]{1,64}$/;
const SG = /^sg-[0-9a-f]{8,17}$/;
const TARGET_ID = /^[A-Za-z0-9:/._-]{1,2048}$/;
const DNS = /^[a-zA-Z0-9.-]{1,253}$/;

export interface LoadBalancerRead {
  readonly arn: string;
  readonly type: string | null;
  readonly scheme: string | null;
  readonly state: string | null;
  readonly securityGroups: readonly string[];
  readonly dnsName?: string;
  readonly vpcId?: string;
  readonly ipAddressType?: string;
}

export interface ListenerRead {
  readonly arn: string;
  readonly loadBalancerArn: string;
  readonly port: number | null;
  readonly protocol: string | null;
  readonly sslPolicy?: string;
  readonly certificateArns?: readonly string[];
  readonly targetGroupArn?: string;
}

export interface TargetGroupRead {
  readonly arn: string;
  readonly targetType: string | null;
  readonly loadBalancerArns: readonly string[];
  readonly protocol?: string;
  readonly vpcId?: string;
}

export interface TargetRead {
  readonly id: string;
  readonly state: string | null;
  readonly port?: number;
}

export interface ElbV2Client {
  describeLoadBalancers(token: string | null): Promise<Page<LoadBalancerRead>>;
  describeListeners(loadBalancerArn: string, token: string | null): Promise<Page<ListenerRead>>;
  describeTargetGroups(token: string | null, arns?: readonly string[]): Promise<Page<TargetGroupRead>>;
  describeTargetHealth(targetGroupArn: string): Promise<readonly TargetRead[]>;
  loadBalancerProtection(arn: string): Promise<boolean | null>;
  describeTargetGroupClientIp(targetGroupArn: string): Promise<boolean | null>;
}

const Marker = opt(str({ maxLength: TOKEN }));

export function elbV2Client(opts: ServiceOptions): ElbV2Client {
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
                State: opt(struct({ Code: opt(str({ pattern: WORD })) })),
                SecurityGroups: opt(list(str({ pattern: SG }), { maxItems: 20 })),
                DNSName: opt(str({ pattern: DNS })),
                VpcId: opt(str({ pattern: /^vpc-[0-9a-f]{8,17}$/ })),
                IpAddressType: opt(str({ pattern: WORD })),
              }),
              { maxItems: PAGE },
            ),
          ),
          NextMarker: Marker,
        }),
      );
      return {
        items: (r.value.LoadBalancers ?? []).map((l) => ({
          arn: l.LoadBalancerArn,
          type: l.Type,
          scheme: l.Scheme,
          state: l.State?.Code ?? null,
          securityGroups: [...(l.SecurityGroups ?? [])],
          ...(l.Type !== "network" || l.DNSName === null ? {} : { dnsName: l.DNSName }),
          ...((l.Type === "application" || l.Type === "network") && l.VpcId !== null ? { vpcId: l.VpcId } : {}),
          ...(l.Type !== "network" || l.IpAddressType === null ? {} : { ipAddressType: l.IpAddressType }),
        })),
        next: r.value.NextMarker,
      };
    },

    async describeListeners(loadBalancerArn, token) {
      const lb = checkPattern(loadBalancerArn, LB_ARN, "load balancer ARN");
      const r = await client.call(
        "DescribeListeners",
        { LoadBalancerArn: lb, PageSize: PAGE, Marker: checkToken(token, TOKEN) },
        struct({
          Listeners: opt(
            list(
              struct({
                ListenerArn: req(str({ pattern: LISTENER_ARN })),
                LoadBalancerArn: req(str({ pattern: LB_ARN })),
                Port: opt(int()),
                Protocol: opt(str({ pattern: WORD })),
                SslPolicy: opt(str({ maxLength: 128 })),
                Certificates: opt(list(struct({ CertificateArn: opt(str({ maxLength: 2048 })) }), { maxItems: 100 })),
                DefaultActions: opt(
                  list(
                    struct({
                      Type: opt(str({ pattern: WORD })),
                      TargetGroupArn: opt(str({ pattern: TG_ARN })),
                      ForwardConfig: opt(
                        struct({
                          TargetGroups: opt(
                            list(
                              struct({
                                TargetGroupArn: opt(str({ pattern: TG_ARN })),
                                Weight: opt(int()),
                              }),
                              { maxItems: 20 },
                            ),
                          ),
                        }),
                      ),
                    }),
                    { maxItems: 20 },
                  ),
                ),
              }),
              { maxItems: PAGE },
            ),
          ),
          NextMarker: Marker,
        }),
      );
      return {
        items: (r.value.Listeners ?? []).map((l) => {
          const action = l.DefaultActions?.length === 1 ? l.DefaultActions[0] : undefined;
          const groups = action?.ForwardConfig?.TargetGroups;
          const configured = groups?.length === 1 && groups[0]?.Weight !== 0 ? groups[0]?.TargetGroupArn : null;
          const group =
            action?.Type !== "forward"
              ? null
              : action.ForwardConfig === null
                ? action.TargetGroupArn
                : action.TargetGroupArn === null || action.TargetGroupArn === configured
                  ? configured
                  : null;
          const refs = (l.Certificates ?? []).flatMap(({ CertificateArn: arn }) => (arn && ARN.test(arn) ? [arn] : []));
          return {
            ...(l.SslPolicy && /^ELBSecurityPolicy-[a-zA-Z0-9-]{1,64}$/.test(l.SslPolicy)
              ? { sslPolicy: l.SslPolicy }
              : {}),
            ...(refs.length ? { certificateArns: refs } : {}),
            arn: l.ListenerArn,
            loadBalancerArn: l.LoadBalancerArn,
            port: l.Port,
            protocol: l.Protocol,
            ...(group == null ? {} : { targetGroupArn: group }),
          };
        }),
        next: r.value.NextMarker,
      };
    },

    async describeTargetGroups(token, arns) {
      const r = await client.call(
        "DescribeTargetGroups",
        {
          ...(arns
            ? { TargetGroupArns: arns.map((a) => checkPattern(a, TG_ARN, "target group ARN")) }
            : { PageSize: PAGE }),
          Marker: checkToken(token, TOKEN),
        },
        struct({
          TargetGroups: opt(
            list(
              struct({
                TargetGroupArn: req(str({ pattern: TG_ARN })),
                TargetType: opt(str({ pattern: WORD })),
                LoadBalancerArns: opt(list(str({ pattern: LB_ARN }), { maxItems: 100 })),
                Protocol: opt(str({ pattern: WORD })),
                VpcId: opt(str({ pattern: /^vpc-[0-9a-f]{8,17}$/ })),
              }),
              { maxItems: PAGE },
            ),
          ),
          NextMarker: Marker,
        }),
      );
      return {
        items: (r.value.TargetGroups ?? []).map((g) => ({
          arn: g.TargetGroupArn,
          targetType: g.TargetType,
          loadBalancerArns: [...(g.LoadBalancerArns ?? [])],
          ...(g.Protocol === null ? {} : { protocol: g.Protocol }),
          ...(g.VpcId === null ? {} : { vpcId: g.VpcId }),
        })),
        next: r.value.NextMarker,
      };
    },

    async describeTargetHealth(targetGroupArn) {
      const tg = checkPattern(targetGroupArn, TG_ARN, "target group ARN");
      const r = await client.call(
        "DescribeTargetHealth",
        { TargetGroupArn: tg },
        struct({
          TargetHealthDescriptions: opt(
            list(
              struct({
                Target: opt(struct({ Id: opt(str({ pattern: TARGET_ID })), Port: opt(int()) })),
                TargetHealth: opt(struct({ State: opt(str({ pattern: WORD })) })),
              }),
              { maxItems: 5000 },
            ),
          ),
        }),
      );
      return (r.value.TargetHealthDescriptions ?? []).flatMap((t) =>
        t.Target?.Id == null
          ? []
          : [
              {
                id: t.Target.Id,
                state: t.TargetHealth?.State ?? null,
                ...(t.Target.Port === null ? {} : { port: t.Target.Port }),
              },
            ],
      );
    },

    async loadBalancerProtection(arn) {
      const r = await client.call(
        "DescribeLoadBalancerAttributes",
        { LoadBalancerArn: checkPattern(arn, LB_ARN, "load balancer ARN") },
        struct({
          Attributes: opt(
            list(struct({ Key: req(str({ maxLength: 256 })), Value: req(str({ maxLength: 1024 })) }), { maxItems: 64 }),
          ),
        }),
      );
      const values = (r.value.Attributes ?? []).filter((a) => a.Key === "deletion_protection.enabled");
      if (values.length !== 1) return null;
      return values[0]?.Value === "true" ? true : values[0]?.Value === "false" ? false : null;
    },
    async describeTargetGroupClientIp(targetGroupArn) {
      const tg = checkPattern(targetGroupArn, TG_ARN, "target group ARN");
      const r = await client.call(
        "DescribeTargetGroupAttributes",
        { TargetGroupArn: tg },
        struct({
          Attributes: opt(
            list(struct({ Key: opt(str({ maxLength: 128 })), Value: opt(str({ maxLength: 1024 })) }), {
              maxItems: 100,
            }),
          ),
        }),
      );
      const values = (r.value.Attributes ?? []).filter((a) => a.Key === "preserve_client_ip.enabled");
      const value = values.length === 1 ? values[0]?.Value : null;
      return value === "true" ? true : value === "false" ? false : null;
    },
  };
}
