// V-023: registry exfiltration and provenance (catalog aws SC-05, SP-02).
import { ACCOUNT, REGION } from "../estate.js";
import type { Technique } from "../play.js";

const pod = (name: string, image: string) => ({
  apiVersion: "v1",
  kind: "Pod",
  metadata: { name, namespace: "apps", uid: `pod-uid-${name}`, resourceVersion: "7" },
  spec: { containers: [{ name: "main", image }] },
  status: { phase: "Running" },
});

export const technique: Technique = {
  rule: "V-023",
  attck: [],
  variants: [
    {
      id: "V-023.pod-from-outside-registry",
      what: "A pod in an application namespace runs an image from a public registry the organization does not own",
      attck: [],
      act(e) {
        e.k8s["/api/v1/pods"]?.push(pod("cache-warmer", "docker.io/library/busybox:latest"));
      },
      expect: [
        { rule: "V-023", title: "Workload runs an image from a registry outside the allowed list", min: "medium" },
        { rule: "V-023", title: "Workload runs an image by tag, not by digest", min: "low" },
      ],
    },
    {
      id: "V-023.own-registry-by-tag",
      what: "A pod runs the organization's own image by a tag anyone who can push may move",
      attck: [],
      act(e) {
        e.k8s["/api/v1/pods"]?.push(pod("billing", `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/billing:release`));
      },
      expect: [{ rule: "V-023", title: "Workload runs an image by tag, not by digest", min: "low" }],
    },
  ],
};
