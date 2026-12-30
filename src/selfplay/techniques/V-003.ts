// V-003: a new principal for persistence (attck T1136.003, T1098; catalog aws ID-04, ID-16).
import { ACCOUNT, doc, IDENTITY, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-003",
  attck: ["T1136.003", "T1098"],
  variants: [
    {
      id: "V-003.role-by-non-deployer",
      what: "A console user creates a role by hand, outside the deploy pipeline",
      attck: ["T1136.003"],
      act(e, at, rand) {
        const when = at - 3 * 3600_000;
        const trust = doc([
          { Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" },
        ]);
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: when,
            name: "CreateRole",
            source: "iam.amazonaws.com",
            identity: IDENTITY.alice,
            request: { roleName: "ops-helper", assumeRolePolicyDocument: decodeURIComponent(trust) },
          }),
        );
        e.roles.push({
          RoleName: "ops-helper",
          RoleId: "AROASELFPLAYOPSHELP1",
          Arn: `arn:aws:iam::${ACCOUNT}:role/ops-helper`,
          Path: "/",
          CreateDate: new Date(when).toISOString(),
          AssumeRolePolicyDocument: trust,
          AttachedManagedPolicies: [],
          RolePolicyList: [],
          InstanceProfileList: [],
        });
      },
      expect: [{ rule: "V-003", title: "IAM role created", min: "critical" }],
    },
  ],
};
