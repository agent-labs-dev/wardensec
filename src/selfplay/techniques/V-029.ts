// V-029: a person writes who-may-do-what inside a cluster, outside the GitOps deployer (catalog aws-11).
import { ACCOUNT } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-029",
  attck: [],
  variants: [
    {
      id: "V-029.clusterrolebinding-by-hand",
      what: "An administrator mapped through IAM creates a ClusterRoleBinding by hand, as the audit stream records it",
      attck: ["T1098"],
      act(e, at) {
        const t = new Date(at - 30 * 60_000).toISOString();
        e.audit.push({
          query: "rbac_write",
          rows: [
            {
              classes: ["rbac_write"],
              username: "kubernetes-admin",
              verb: "create",
              apiGroup: "rbac.authorization.k8s.io",
              resource: "clusterrolebindings",
              decision: "allow",
              code: 201,
              has_credential: false,
              bound: false,
              impersonated: false,
              aws_auth: false,
              agent_class: "other",
              iam_mapped: true,
              pod_bound: false,
              iam_arn: `arn:aws:iam::${ACCOUNT}:role/admin`,
              count: 1,
              first: t,
              last: t,
              sources: 1,
            },
          ],
        });
      },
      expect: [{ rule: "V-029", title: "Kubernetes RBAC written", min: "critical" }],
    },
  ],
};
