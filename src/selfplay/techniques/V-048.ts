// V-048: end of support and out-of-date platforms. Software past its support is where the flaws nobody will fix
// collect.
import { CLUSTER_ARN } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-048",
  attck: ["T1190", "T1195"],
  variants: [
    {
      id: "V-048.cluster-in-extended-support",
      what: "The cluster runs a Kubernetes version in extended support, which bills every hour",
      attck: ["T1190"],
      act(e) {
        const c = e.eks_clusters[0];
        if (c !== undefined) {
          c.version = "1.28";
          c.upgradePolicy = { supportType: "EXTENDED" };
        }
        e.vulns = {
          feed: [],
          resources: [],
          lifecycle: [
            {
              at: { kind: "eks.cluster", id: CLUSTER_ARN },
              fact: {
                check: "EKS_SUPPORT",
                product: "eks",
                source: "aws",
                support_ends: "2026-03-23",
                extended_ends: "2027-03-23",
                in_extended: true,
                exposure: "inside",
              },
            },
          ],
        };
      },
      expect: [{ rule: "V-048", title: "Kubernetes version is in or near the end of standard support", min: "medium" }],
    },
    {
      id: "V-048.engine-past-end-on-the-internet",
      what: "A database engine version is past the end of its support and the database is reachable from the internet",
      attck: ["T1190"],
      act(e) {
        e.vulns = {
          feed: [],
          resources: [],
          platforms: [
            {
              resource: "db-selfplay-lifecycle",
              identity_class: "aws_engine",
              name: "rds/postgres",
              version: "11.22",
              reported_by: "aws",
            },
          ],
          lifecycle: [
            {
              at: { platform: 0 },
              fact: {
                check: "ENGINE_SUPPORT",
                product: "rds",
                source: "feed",
                support_ends: "2025-02-28",
                extended_ends: "2026-02-28",
                exposure: "internet",
              },
            },
          ],
        };
      },
      expect: [
        {
          rule: "V-048",
          title: "Managed database or data service version is in or near the end of support",
          min: "high",
        },
      ],
    },
  ],
};
