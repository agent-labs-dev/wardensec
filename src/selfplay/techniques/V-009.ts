// V-009: a door left for an outside account (attck T1098, T1199 class; catalog aws ID-10, ID-11).
import { ACCOUNT, doc, FOREIGN_ACCOUNT } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-009",
  attck: [],
  variants: [
    {
      id: "V-009.foreign-trust-no-external-id",
      what: "A role is set to trust a vendor account with no external id",
      attck: ["T1098"],
      act(e) {
        e.roles.push({
          RoleName: "vendor-access",
          RoleId: "AROASELFPLAYVENDOR01",
          Arn: `arn:aws:iam::${ACCOUNT}:role/vendor-access`,
          Path: "/",
          CreateDate: "2024-05-01T00:00:00.000Z",
          AssumeRolePolicyDocument: doc([
            { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${FOREIGN_ACCOUNT}:root` }, Action: "sts:AssumeRole" },
          ]),
          AttachedManagedPolicies: [],
          RolePolicyList: [],
          InstanceProfileList: [],
        });
      },
      expect: [{ rule: "V-009", title: "Third-party role trust without sts:ExternalId", min: "critical" }],
    },
  ],
};
