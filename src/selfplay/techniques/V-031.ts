// V-031: a workload that reaches the node, outside the system namespaces (catalog aws-05).
import type { Technique } from "../play.js";

const pod = (name: string, spec: Record<string, unknown>) => ({
  apiVersion: "v1",
  kind: "Pod",
  metadata: { name, namespace: "apps", uid: `pod-uid-${name}`, resourceVersion: "9" },
  spec: { containers: [{ name: "main", image: "registry.example.test/tools:1" }], ...spec },
  status: { phase: "Running" },
});

export const technique: Technique = {
  rule: "V-031",
  attck: [],
  variants: [
    {
      id: "V-031.privileged-debug-pod",
      what: "A pod with a privileged container is started in an application namespace to reach the node's devices",
      attck: [],
      act(e) {
        e.k8s["/api/v1/pods"]?.push(
          pod("net-debug", {
            containers: [
              { name: "main", image: "registry.example.test/tools:1", securityContext: { privileged: true } },
            ],
          }),
        );
      },
      expect: [{ rule: "V-031", title: "Workload runs a privileged container", min: "high" }],
    },
    {
      id: "V-031.host-pid-and-container-socket",
      what: "A pod shares the node's process namespace and mounts the container runtime's socket from the node",
      attck: [],
      act(e) {
        e.k8s["/api/v1/pods"]?.push(
          pod("node-reader", {
            hostPID: true,
            volumes: [{ name: "sock", hostPath: { path: "/var/run/docker.sock" } }],
          }),
        );
      },
      expect: [
        { rule: "V-031", title: "Workload shares the node's process, IPC or network namespace", min: "high" },
        { rule: "V-031", title: "Workload mounts a sensitive directory of the node", min: "high" },
      ],
    },
    {
      id: "V-031.root-container",
      what: "A pod runs its container as user 0 with nothing else unusual about it",
      attck: [],
      act(e) {
        e.k8s["/api/v1/pods"]?.push(pod("batch-tool", { securityContext: { runAsUser: 0 } }));
      },
      expect: [{ rule: "V-031", title: "Workload runs a container as root", min: "medium" }],
    },
  ],
};
