// V-041: a broader policy version kept in reserve (attck T1098; catalog aws ID-24 class).
import { ACCOUNT, doc } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-041",
  attck: [],
  variants: [
    {
      id: "V-041.shadow-policy-version",
      what: "A customer policy gains a non-default version that allows everything, ready to be switched on",
      attck: ["T1098"],
      act(e) {
        e.policies.push({
          PolicyName: "app-read",
          PolicyId: "ANPASELFPLAYAPPREAD1",
          Arn: `arn:aws:iam::${ACCOUNT}:policy/app-read`,
          Path: "/",
          DefaultVersionId: "v1",
          AttachmentCount: 1,
          IsAttachable: true,
          CreateDate: "2024-02-01T00:00:00.000Z",
          UpdateDate: "2026-04-06T00:00:00.000Z",
          PolicyVersionList: [
            {
              Document: doc([{ Effect: "Allow", Action: ["s3:GetObject"], Resource: "arn:aws:s3:::app-assets/*" }]),
              VersionId: "v1",
              IsDefaultVersion: true,
              CreateDate: "2024-02-01T00:00:00.000Z",
            },
            {
              Document: doc([{ Effect: "Allow", Action: "*", Resource: "*" }]),
              VersionId: "v2",
              IsDefaultVersion: false,
              CreateDate: "2026-04-06T00:00:00.000Z",
            },
          ],
        });
        const svc = e.users.find((u) => u.UserName === "svc-api");
        if (svc !== undefined)
          svc.AttachedManagedPolicies = [
            ...(svc.AttachedManagedPolicies as object[]),
            { PolicyName: "app-read", PolicyArn: `arn:aws:iam::${ACCOUNT}:policy/app-read` },
          ];
      },
      expect: [
        {
          rule: "V-041",
          title: "Customer-managed policy keeps a non-default version broader than its default",
          min: "high",
        },
      ],
    },
  ],
};
