// V-028: Identity Center principals and assignments (catalog aws ID-14).
import { ACCOUNT } from "../estate.js";
import type { Technique } from "../play.js";

const OTHER_ACCOUNT = "210987654321";
const INSTANCE = "arn:aws:sso:::instance/ssoins-7777777777777777";
const psArn = (id: string) => `arn:aws:sso:::permissionSet/ssoins-7777777777777777/ps-${id}`;
const ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess";

const instance = (owner: string) => ({ InstanceArn: INSTANCE, OwnerAccountId: owner, Status: "ACTIVE" });
const set = (id: string, name: string, seconds: string, managed: string[], inline?: string) => ({
  arn: psArn(id),
  describe: { PermissionSet: { Name: name, PermissionSetArn: psArn(id), SessionDuration: seconds } },
  managed,
  customer: 0,
  ...(inline === undefined ? {} : { inline }),
});
const assignment = (id: string, account: string, type: "USER" | "GROUP", principal: string) => ({
  AccountId: account,
  PermissionSetArn: psArn(id),
  PrincipalType: type,
  PrincipalId: principal,
});

export const technique: Technique = {
  rule: "V-028",
  attck: [],
  variants: [
    {
      id: "V-028.admin-granted-to-one-person",
      what: "An administrator permission set is assigned straight to a user in a member account instead of to a group",
      attck: [],
      act(e) {
        e.idc_instances.push(instance(OTHER_ACCOUNT));
        e.idc_permission_sets.push(set("0001", "Admin", "PT1H", [ADMIN]));
        e.idc_assignments.push(assignment("0001", ACCOUNT, "USER", "aaaaaaaa-1111-4222-8333-444444444444"));
      },
      expect: [{ rule: "V-028", title: "Administrator access is assigned to an individual user", min: "high" }],
    },
    {
      id: "V-028.admin-in-management-account",
      what: "A group is given administrator access in the account that owns the Identity Center instance",
      attck: [],
      act(e) {
        e.idc_instances.push(instance(ACCOUNT));
        e.idc_permission_sets.push(set("0002", "Admin", "PT1H", [ADMIN]));
        e.idc_assignments.push(assignment("0002", ACCOUNT, "GROUP", "bbbbbbbb-1111-4222-8333-444444444444"));
      },
      expect: [
        {
          rule: "V-028",
          title: "Administrator access is assigned in the Identity Center management account",
          min: "high",
        },
      ],
    },
    {
      id: "V-028.twelve-hour-admin-session",
      what: "A permission set whose inline policy allows every action is set to keep sessions open for twelve hours",
      attck: [],
      act(e) {
        e.idc_instances.push(instance(OTHER_ACCOUNT));
        e.idc_permission_sets.push(
          set(
            "0003",
            "Operations",
            "PT12H",
            [],
            JSON.stringify({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }),
          ),
        );
        e.idc_assignments.push(assignment("0003", OTHER_ACCOUNT, "GROUP", "cccccccc-1111-4222-8333-444444444444"));
      },
      expect: [
        {
          rule: "V-028",
          title: "Administrator permission set keeps sessions open for more than eight hours",
          min: "medium",
        },
      ],
    },
  ],
};
