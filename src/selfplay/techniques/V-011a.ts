// V-011a: the organization perimeter taken down (catalog aws PS-06, NW-05).
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-011a",
  attck: [],
  variants: [
    {
      id: "V-011a.rcp-detached",
      what: "The resource control policy that pins identities to the organization is detached from the root",
      attck: ["T1562"],
      act(e) {
        e.org.targets = {};
      },
      expect: [
        { rule: "V-011a", title: "No root-attached resource control policy requires aws:PrincipalOrgID", min: "high" },
      ],
    },
  ],
};
