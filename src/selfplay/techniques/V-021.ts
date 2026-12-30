// V-021: a public load balancer that trusts a third party by its addresses (catalog aws NW-04).
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-021",
  attck: [],
  variants: [
    {
      id: "V-021.vendor-addresses-pinned",
      what: "A team exposes a webhook receiver on a public load balancer that admits a vendor's two addresses",
      attck: [],
      act(e) {
        const services = e.k8s["/api/v1/services"] ?? [];
        services.push({
          apiVersion: "v1",
          kind: "Service",
          metadata: { name: "webhook-receiver", namespace: "payments", uid: "svc-uid-webhook", resourceVersion: "1" },
          spec: {
            type: "LoadBalancer",
            selector: { app: "webhook-receiver" },
            ports: [{ port: 443, protocol: "TCP", nodePort: 31443 }],
            loadBalancerSourceRanges: ["203.0.113.7/32", "203.0.113.8/32"],
          },
          status: { loadBalancer: { ingress: [{ hostname: "lb.example.test" }] } },
        });
        e.k8s["/api/v1/services"] = services;
      },
      expect: [{ rule: "V-021", title: "Edge allowlist admits third-party addresses pinned one by one", min: "high" }],
    },
  ],
};
