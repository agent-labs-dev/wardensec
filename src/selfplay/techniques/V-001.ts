// V-001: a long-lived key pasted into a workload's environment (attck T1552.001 class; catalog aws-09).
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-001",
  attck: [],
  variants: [
    {
      id: "V-001.active-key-in-pod-env",
      what: "A workload ships with the platform user's live access key inline in its environment",
      attck: ["T1552.001"],
      act(e) {
        e.k8s["/api/v1/pods"] = [
          ...(e.k8s["/api/v1/pods"] ?? []),
          {
            apiVersion: "v1",
            kind: "Pod",
            metadata: { name: "billing-7c9", namespace: "apps", uid: "pod-uid-billing", resourceVersion: "4" },
            spec: {
              serviceAccountName: "billing",
              containers: [
                {
                  name: "billing",
                  image: "registry.example.test/billing:3.2",
                  env: [
                    { name: "AWS_ACCESS_KEY_ID", value: "AKIASELFPLAYKEY00001" },
                    { name: "LOG_LEVEL", value: "info" },
                  ],
                },
              ],
            },
            status: { phase: "Running" },
          },
        ];
      },
      expect: [{ rule: "V-001", title: "Active IAM access key inline in workload configuration", min: "critical" }],
    },
  ],
};
