import { queryClient } from "../query.js";
import { int, list, opt, req, str, struct } from "../shape.js";
import { checkPattern, checkToken, clientOptions, type ServiceOptions } from "./service.js";

const NAME = /^[A-Za-z0-9-]{1,32}$/;
const PAGE = 400;
const TOKEN = 1024;

export type ClassicElbClient = ReturnType<typeof classicElbClient>;

export function classicElbClient(options: ServiceOptions) {
  const client = queryClient({
    ...clientOptions("elasticloadbalancing", options),
    version: "2012-06-01",
    flavor: "query",
  });
  return {
    async describeLoadBalancers(token: string | null) {
      const result = await client.call(
        "DescribeLoadBalancers",
        { Marker: checkToken(token, TOKEN), PageSize: PAGE },
        struct({
          NextMarker: opt(str({ maxLength: TOKEN })),
          LoadBalancerDescriptions: opt(
            list(
              struct({
                LoadBalancerName: req(str({ pattern: NAME })),
                DNSName: opt(str({ maxLength: 253 })),
                Scheme: opt(str({ maxLength: 32 })),
                ListenerDescriptions: opt(
                  list(
                    struct({
                      Listener: req(
                        struct({
                          Protocol: req(str({ maxLength: 16 })),
                          LoadBalancerPort: req(int()),
                          SSLCertificateId: opt(str({ maxLength: 2048 })),
                        }),
                      ),
                      PolicyNames: opt(list(str({ maxLength: 256 }), { maxItems: 128 })),
                    }),
                    { maxItems: 65535 },
                  ),
                ),
              }),
              { maxItems: PAGE },
            ),
          ),
        }),
      );
      return { items: result.value.LoadBalancerDescriptions ?? [], next: result.value.NextMarker || null };
    },
    async describeLoadBalancerPolicies(loadBalancerName: string, policyNames: readonly string[]) {
      const result = await client.call(
        "DescribeLoadBalancerPolicies",
        {
          LoadBalancerName: checkPattern(loadBalancerName, NAME, "load balancer name"),
          PolicyNames: [...policyNames],
        },
        struct({
          PolicyDescriptions: opt(
            list(
              struct({
                PolicyName: req(str({ maxLength: 256 })),
                PolicyTypeName: req(str({ maxLength: 256 })),
                PolicyAttributeDescriptions: opt(
                  list(
                    struct({
                      AttributeName: req(str({ maxLength: 256 })),
                      AttributeValue: opt(str({ maxLength: 65536 })),
                    }),
                    { maxItems: 256 },
                  ),
                ),
              }),
              { maxItems: 512 },
            ),
          ),
        }),
      );
      return { items: result.value.PolicyDescriptions ?? [], next: null };
    },
  };
}
