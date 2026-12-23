import { type ArenaOrder, arenaTemplate } from "./arena.js";
import { checkAccount, flagPrefix, ProofRenderError, RUN_TAG } from "./names.js";

// The member pack: the arena reaches member accounts as one service-managed StackSet, launched from the same template
// URL (so the run session's TemplateUrl pin covers it), in the arena's one Region (its IAM resources are global, made
// once per account), never auto-deployed to accounts that join later, and targeted at exactly the member accounts the
// order plants in, intersected with the order's OUs (or the organisation root). The hub's own arena is a plain stack.
// The first failed instance stops the rest; teardown removes every instance, then the StackSet.

export interface MemberTargets {
  /** The hub account, which takes the arena as a plain stack. */
  hub: string;
  /** The organisation root id, the target for a whole-organisation scope. */
  rootId: string;
  /** DELEGATED_ADMIN when the hub is the organisation's StackSets delegated administrator. */
  callAs: "SELF" | "DELEGATED_ADMIN";
}

export interface MemberPlan {
  members: string[];
  createStackSet: { StackSetName: string; TemplateURL: string } & Record<string, unknown>;
  createStackInstances: InstancesCall | null;
  deleteStackInstances: (InstancesCall & { RetainStacks: false }) | null;
  deleteStackSet: { StackSetName: string; CallAs: string };
}
interface InstancesCall {
  StackSetName: string;
  CallAs: string;
  DeploymentTargets: { OrganizationalUnitIds: string[]; Accounts: string[]; AccountFilterType: "INTERSECTION" };
  Regions: string[];
  OperationPreferences: Record<string, unknown>;
}

const ROOT = /^r-[0-9a-z]{4,32}$/;

/** Every account the arena plants a principal, flag or cluster object in: its footholds', flags' and clusters'. */
export function plantedAccounts(o: Pick<ArenaOrder, "footholds" | "flags" | "clusters">): string[] {
  const named = [
    ...o.footholds.map((f) => f.account),
    ...o.flags.map((g) => g.account),
    ...(o.clusters ?? []).map((c) => c.account),
  ];
  return [...new Set(named)].map(checkAccount).sort();
}

export function memberPack(o: ArenaOrder, t: MemberTargets): MemberPlan {
  checkAccount(t.hub);
  if (!ROOT.test(t.rootId)) throw new ProofRenderError(`"${t.rootId}" is not an organization root id`);
  const template = arenaTemplate(o);
  const name = `${flagPrefix(o.run)}arena`;
  const members = plantedAccounts(o).filter((a) => a !== t.hub);
  const ous = o.orgPaths.length === 0 ? [t.rootId] : o.orgPaths.map((p) => p.split("/").at(-2) as string);
  const base = { StackSetName: name, CallAs: t.callAs };
  const instances: InstancesCall | null =
    members.length === 0
      ? null
      : {
          ...base,
          DeploymentTargets: { OrganizationalUnitIds: ous, Accounts: members, AccountFilterType: "INTERSECTION" },
          Regions: [o.bucketRegion],
          OperationPreferences: {
            RegionConcurrencyType: "SEQUENTIAL",
            FailureToleranceCount: 0,
            MaxConcurrentPercentage: 100,
            ConcurrencyMode: "SOFT_FAILURE_TOLERANCE",
          },
        };
  return {
    members,
    createStackSet: {
      StackSetName: name,
      Description: `Proof arena ${o.run} for member accounts; deleted at teardown`,
      TemplateURL: template.templateUrl,
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      PermissionModel: "SERVICE_MANAGED",
      AutoDeployment: { Enabled: false },
      ManagedExecution: { Active: true },
      CallAs: t.callAs,
      Tags: [{ Key: RUN_TAG, Value: o.run }],
    },
    createStackInstances: instances,
    deleteStackInstances: instances === null ? null : { ...instances, RetainStacks: false },
    deleteStackSet: base,
  };
}
