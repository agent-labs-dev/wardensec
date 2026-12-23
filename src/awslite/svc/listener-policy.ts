import { queryClient } from "../query.js";
import { list, opt, req, str, struct } from "../shape.js";
import { clientOptions, type ServiceOptions } from "./service.js";

const text = str({ maxLength: 1024 });
const optional = opt(text);

export function listenerPolicyClient(options: ServiceOptions) {
  const client = queryClient({
    ...clientOptions("elasticloadbalancing", options),
    version: "2015-12-01",
    flavor: "query",
  });
  return {
    async describeListener(arn: string) {
      const { value } = await client.call(
        "DescribeListeners",
        { ListenerArns: [arn] },
        struct({
          Listeners: opt(
            list(
              struct({
                ListenerArn: req(text),
                LoadBalancerArn: req(text),
                Protocol: req(text),
                SslPolicy: optional,
                MutualAuthentication: opt(struct({ Mode: req(text) })),
              }),
              { maxItems: 2 },
            ),
          ),
          NextMarker: optional,
        }),
      );
      const row = value.Listeners?.[0];
      return value.Listeners?.length === 1 && value.NextMarker === null && row !== undefined
        ? {
            arn: row.ListenerArn,
            balance: row.LoadBalancerArn,
            protocol: row.Protocol,
            policy: row.SslPolicy,
            mtls: row.MutualAuthentication?.Mode ?? null,
          }
        : null;
    },
    async describeTags(arns: readonly string[]) {
      const { value } = await client.call(
        "DescribeTags",
        { ResourceArns: arns },
        struct({
          TagDescriptions: req(
            list(
              struct({
                ResourceArn: req(text),
                Tags: opt(list(struct({ Key: req(text), Value: req(text) }), { maxItems: 64 })),
              }),
              { maxItems: 2 },
            ),
          ),
        }),
      );
      return value.TagDescriptions.map((row) => ({
        arn: row.ResourceArn,
        tags: (row.Tags ?? []).map((tag) => ({ key: tag.Key, value: tag.Value })),
      }));
    },
    async describeSslPolicy(name: string) {
      const { value } = await client.call(
        "DescribeSSLPolicies",
        { Names: [name] },
        struct({
          SslPolicies: opt(
            list(
              struct({
                Name: req(text),
                SupportedLoadBalancerTypes: req(list(text, { maxItems: 4 })),
                SslProtocols: req(list(text, { maxItems: 8 })),
                Ciphers: req(list(struct({ Name: req(text) }), { maxItems: 128 })),
              }),
              { maxItems: 2 },
            ),
          ),
          NextMarker: optional,
        }),
      );
      const row = value.SslPolicies?.[0];
      return value.SslPolicies?.length === 1 && value.NextMarker === null && row?.Name === name
        ? {
            kinds: row.SupportedLoadBalancerTypes,
            protocols: row.SslProtocols,
            ciphers: row.Ciphers.map((cipher) => cipher.Name),
          }
        : null;
    },
    async describeTargetGroups(arn: string, marker: string | null) {
      const { value } = await client.call(
        "DescribeTargetGroups",
        { LoadBalancerArn: arn, Marker: marker ?? undefined, PageSize: 16 },
        struct({
          TargetGroups: opt(list(struct({ TargetGroupArn: req(text), Protocol: optional }), { maxItems: 16 })),
          NextMarker: optional,
        }),
      );
      return {
        items: (value.TargetGroups ?? []).map((row) => ({ arn: row.TargetGroupArn, protocol: row.Protocol })),
        next: value.NextMarker,
      };
    },
    async describeTargetHealth(arn: string) {
      const { value } = await client.call(
        "DescribeTargetHealth",
        { TargetGroupArn: arn },
        struct({
          TargetHealthDescriptions: opt(
            list(
              struct({
                TargetHealth: req(struct({ State: req(text) })),
              }),
              { maxItems: 1_000 },
            ),
          ),
        }),
      );
      return (value.TargetHealthDescriptions ?? []).map((row) => row.TargetHealth.State);
    },
    async modifyListenerPolicy(arn: string, policy: string) {
      const result = await client.call("ModifyListener", { ListenerArn: arn, SslPolicy: policy }, struct({}));
      return result.requestId;
    },
  };
}
