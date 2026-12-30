// V-014a: the cluster's API endpoint opened to the internet (attck T1190).
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-014a",
  attck: [],
  variants: [
    {
      id: "V-014a.public-endpoint-any",
      what: "The cluster API endpoint is made public to every address",
      attck: ["T1190"],
      act(e) {
        for (const c of e.eks_clusters)
          c.resourcesVpcConfig = {
            endpointPublicAccess: true,
            endpointPrivateAccess: true,
            publicAccessCidrs: ["0.0.0.0/0"],
          };
      },
      expect: [{ rule: "V-014a", title: "EKS API endpoint public to any address", min: "high" }],
    },
  ],
};
