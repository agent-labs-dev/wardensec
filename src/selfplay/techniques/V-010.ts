// V-010: standing admin by hand (catalog aws ID-15, CIS 1.15).
import { doc } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-010",
  attck: [],
  variants: [
    {
      id: "V-010.inline-star-star",
      what: "An inline policy allowing every action on every resource is put on the platform user",
      attck: ["T1098"],
      act(e) {
        const u = e.users.find((x) => x.UserName === "svc-api");
        if (u !== undefined)
          u.UserPolicyList = [
            { PolicyName: "break-glass", PolicyDocument: doc([{ Effect: "Allow", Action: "*", Resource: "*" }]) },
          ];
      },
      expect: [
        {
          rule: "V-010",
          title: "Standing admin: Allow on any action and any resource without a restricting condition",
          min: "high",
        },
      ],
    },
  ],
};
