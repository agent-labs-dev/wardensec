// V-100: settings weaker than the usual baseline (catalog aws ID-25, DT-06). Not an attack in themselves: the footholds
// an operator in a hurry leaves behind, which the low-severity pack names without alerting.
import { ACCOUNT, doc } from "../estate.js";
import type { Technique } from "../play.js";

const database = (name: string, over: Record<string, unknown> = {}) => ({
  DBInstanceIdentifier: name,
  DBInstanceArn: `arn:aws:rds:us-east-1:${ACCOUNT}:db:${name}`,
  DbiResourceId: `db-SELFPLAY${name.toUpperCase()}00000000`,
  Engine: "postgres",
  EngineVersion: "16.3",
  DBInstanceClass: "db.t4g.medium",
  DBInstanceStatus: "available",
  PubliclyAccessible: false,
  StorageEncrypted: true,
  MultiAZ: true,
  InstanceCreateTime: "2026-04-01T00:00:00.000Z",
  ...over,
});

export const technique: Technique = {
  rule: "V-100",
  attck: [],
  variants: [
    {
      id: "V-100.unencrypted-database",
      what: "A database is created with its storage unencrypted",
      attck: [],
      act(e) {
        e.db_instances.push(database("scratch", { StorageEncrypted: false }));
      },
      expect: [{ rule: "V-100", title: "Database instance is not encrypted at rest", min: "low" }],
    },
    {
      id: "V-100.single-zone-database",
      what: "A database is created in one zone only",
      attck: [],
      act(e) {
        e.db_instances.push(database("reports", { MultiAZ: false }));
      },
      expect: [{ rule: "V-100", title: "Database instance runs in a single zone", min: "low" }],
    },
    {
      id: "V-100.cloudshell-role",
      what: "A role is given full CloudShell access",
      attck: [],
      act(e) {
        e.roles.push({
          RoleName: "shell-users",
          RoleId: "AROASELFPLAYSHELL001",
          Arn: `arn:aws:iam::${ACCOUNT}:role/shell-users`,
          Path: "/",
          CreateDate: "2024-05-01T00:00:00.000Z",
          AssumeRolePolicyDocument: doc([
            { Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" },
          ]),
          AttachedManagedPolicies: [
            { PolicyName: "AWSCloudShellFullAccess", PolicyArn: "arn:aws:iam::aws:policy/AWSCloudShellFullAccess" },
          ],
          RolePolicyList: [],
          InstanceProfileList: [],
        });
      },
      expect: [{ rule: "V-100", title: "Identity holds full CloudShell access", min: "low" }],
    },
  ],
};
