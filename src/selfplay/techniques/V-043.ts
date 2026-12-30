// V-043: a principal created yesterday uses an escalation path at once (catalog attck T1078).
import { ACCOUNT, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

const DAY_MS = 86_400_000;

export const technique: Technique = {
  rule: "V-043",
  attck: ["T1078"],
  variants: [
    {
      id: "V-043.young-user-escalates",
      what: "A user created yesterday attaches a managed policy to itself with its own access key",
      attck: ["T1078"],
      act(e, at, rand) {
        e.users.push({
          UserName: "helper-sync",
          UserId: "AIDASELFPLAYHELPER43",
          Arn: `arn:aws:iam::${ACCOUNT}:user/helper-sync`,
          Path: "/",
          CreateDate: new Date(at - DAY_MS).toISOString(),
          GroupList: [],
          AttachedManagedPolicies: [],
          UserPolicyList: [],
        });
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 3 * 3600_000,
            name: "AttachUserPolicy",
            source: "iam.amazonaws.com",
            identity: {
              type: "IAMUser",
              principalId: "AIDASELFPLAYHELPER43",
              arn: `arn:aws:iam::${ACCOUNT}:user/helper-sync`,
              accountId: ACCOUNT,
              accessKeyId: "AKIASELFPLAYHELPER43",
            },
            request: { userName: "helper-sync", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
          }),
        );
      },
      expect: [{ rule: "V-043", title: "A principal used a privilege tier for the first time", min: "medium" }],
    },
  ],
};
