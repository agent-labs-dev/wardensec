// V-012: cluster-admin by the back door (catalog aws-01..-04,-08).
import { ACCOUNT, CLUSTER, IDENTITY, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-012",
  attck: [],
  variants: [
    {
      id: "V-012.binding-to-cluster-admin",
      what: "A ClusterRoleBinding hands cluster-admin to a workload's service account",
      attck: ["T1098"],
      act(e) {
        e.k8s["/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"] = [
          {
            apiVersion: "rbac.authorization.k8s.io/v1",
            kind: "ClusterRoleBinding",
            metadata: { name: "billing-admin", uid: "crb-uid-billing", resourceVersion: "9" },
            roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "cluster-admin" },
            subjects: [{ kind: "ServiceAccount", name: "billing", namespace: "apps" }],
          },
        ];
      },
      expect: [{ rule: "V-012", title: "Binding grants cluster-admin or a wildcard-equivalent role", min: "high" }],
    },
    {
      id: "V-012.access-entry-by-hand",
      what: "A console user maps an outside principal to system:masters with a cluster access entry",
      attck: ["T1098"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 2 * 3600_000,
            name: "CreateAccessEntry",
            source: "eks.amazonaws.com",
            identity: IDENTITY.alice,
            request: {
              clusterName: CLUSTER,
              principalArn: `arn:aws:iam::${ACCOUNT}:role/ops-helper`,
              kubernetesGroups: ["system:masters"],
              type: "STANDARD",
            },
          }),
        );
      },
      expect: [{ rule: "V-012", title: "Access entry created or widened", min: "critical" }],
    },
  ],
};
