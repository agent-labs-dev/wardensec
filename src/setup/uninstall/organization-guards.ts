import {
  guardNotSent,
  guardRefused,
  guardReplaced,
  guardUnconfirmed,
  guardUnproved,
  guardUnread,
  HUB_GUARDS_UNREAD,
  hubGuardsAttached,
  type OrganizationState,
} from "../../footprint/organization-words.js";
import type { InstallInventory } from "../../footprint/record.js";
import type { PlanStep } from "../../footprint/uninstall-plan.js";
import { AwsCallError, type AwsCaller, callAllListed } from "../../install/aws-call.js";
import { type RemovalScope, removalOwned } from "../../install/removal-target.js";
import { codeOf } from "../../install/retained.js";
import { Any, OrgTags, Policies } from "../../install/uninstall-ports-model.js";
import type { StepRun } from "./execute.js";

// What an uninstall reads and changes of the organization's policies on its own account: it detaches the install guard
// it proved to be this install's, waits after the hub while the hub's guard still denies the rest, and reads at the end
// what wardensec-org still attaches. Deleting anything in the management account is its administrator's.

export const INSTALL_GUARD = "Wardensec-Install-Guard";
const HUB_GUARD = "Wardensec-Guard-Hub";
const NO_DATA = "Wardensec-NoData";
const POLICY_ID = /^p-[a-z0-9]{8,128}$/;
/** Organizations answers this to an account that is in no organization, where no policy can be attached. */
const NO_ORGANIZATION = /^AWSOrganizationsNotInUse/;
const REFUSED = /^(AccessDenied|UnauthorizedOperation)/;

type Attached = { readonly Id: string; readonly Name: string };

export interface OrganizationGuards {
  /** Detaches the approved install guard, or says exactly why not and what is safe to do. */
  detachInstallGuard(id: string | null): Promise<StepRun>;
  /** Whether no install guard is attached any more, read again on a resume; null when AWS refuses that read. */
  installGuardGone(id: string | null): Promise<boolean | null>;
  /** The guards that would refuse the steps after the hub, as the words that stop the run; null when none is read. */
  hold(): Promise<string | null>;
  /** The outcome of a step after the hub, with the organization's part in a refusal said beside it. */
  explain(run: StepRun): StepRun;
  /** What wardensec-org still attaches to this account, for the end of the run. */
  state(): Promise<OrganizationState>;
}

export function organizationGuards(x: {
  readonly admin: AwsCaller;
  readonly scope: RemovalScope;
  readonly inventory: InstallInventory;
}): OrganizationGuards {
  const { admin, scope } = x;
  const account = scope.account;
  const attached = async (Filter: string): Promise<readonly Attached[]> => {
    const input = { TargetId: account, Filter };
    try {
      return (await callAllListed(admin, "organizations", "ListPoliciesForTarget", input, Policies, "Policies"))
        .Policies;
    } catch (e) {
      if (e instanceof AwsCallError && NO_ORGANIZATION.test(e.code)) return [];
      throw e;
    }
  };
  const approved = (logical: string) =>
    x.inventory.rows
      .filter((r) => r.origin === "stack:wardensec-org" && r.name === logical && POLICY_ID.test(r.id))
      .map((r) => r.id);
  const ours = (p: Attached, name: string, logical: string) => p.Name === name || approved(logical).includes(p.Id);
  const hubGuard = (p: Attached) =>
    ours(p, HUB_GUARD, "GuardHubPolicy") || ours(p, INSTALL_GUARD, "InstallGuardPolicy");
  const words = (p: Attached) => (POLICY_ID.test(p.Id) ? `${p.Name.slice(0, 128)} ${p.Id}` : p.Name.slice(0, 128));
  const notDetached = (why: string, detail: string): StepRun => ({
    failed: `GuardNotDetached.${why}`.slice(0, 64),
    detail,
  });

  return {
    async detachInstallGuard(id) {
      if (id === null || !POLICY_ID.test(id))
        return notDetached("GuardIdentityNotApproved", guardUnproved(null, account));
      try {
        const now = await attached("SERVICE_CONTROL_POLICY");
        if (!now.some((p) => p.Id === id))
          return now.some((p) => p.Name === INSTALL_GUARD)
            ? notDetached("GuardIdentityChanged", guardUnproved(id, account))
            : "absent";
        const tags = await admin.call("organizations", "ListTagsForResource", { ResourceId: id }, OrgTags);
        const owners = tags.Tags.filter((t) => t.Key === "wardensec:install").map((t) => t.Value);
        if (tags.NextToken || !removalOwned(scope, [], owners))
          return notDetached("GuardOwnershipUnverified", guardUnproved(id, account));
      } catch (e) {
        return notDetached(codeOf(e), guardUnread(id, account));
      }
      try {
        await admin.call("organizations", "DetachPolicy", { PolicyId: id, TargetId: account }, Any);
        return "removed";
      } catch (e) {
        // The signed window's own check refuses before anything is sent.
        if (!(e instanceof AwsCallError)) return notDetached(codeOf(e), guardNotSent(id, account));
        // A lost or refused answer does not say what stands: the attached policies do.
        const now = await attached("SERVICE_CONTROL_POLICY").catch(() => null);
        if (now !== null && !now.some((p) => p.Id === id)) {
          const others = now.filter((p) => p.Name === INSTALL_GUARD).map((p) => p.Id);
          return others.length === 0
            ? "removed"
            : notDetached(
                "GuardReplaced",
                guardReplaced(
                  id,
                  others.filter((other) => POLICY_ID.test(other)),
                  account,
                ),
              );
        }
        const refused = e.httpStatus !== null && e.httpStatus >= 400 && e.httpStatus < 500 && e.httpStatus !== 408;
        return now !== null && refused
          ? notDetached(codeOf(e), guardRefused(id, account))
          : notDetached("GuardDetachUnconfirmed", guardUnconfirmed(id, account));
      }
    },
    async installGuardGone(id) {
      try {
        return !(await attached("SERVICE_CONTROL_POLICY")).some((p) => p.Id === id || p.Name === INSTALL_GUARD);
      } catch (e) {
        if (e instanceof AwsCallError && REFUSED.test(e.code)) return null;
        throw e;
      }
    },
    async hold() {
      const guards = (await attached("SERVICE_CONTROL_POLICY").catch(() => [])).filter(hubGuard);
      return guards.length === 0 ? null : hubGuardsAttached(guards.map(words));
    },
    explain: (run) =>
      typeof run === "object" && run.detail === undefined && REFUSED.test(run.failed)
        ? { ...run, detail: HUB_GUARDS_UNREAD }
        : run,
    async state() {
      try {
        const left = [
          ...(await attached("SERVICE_CONTROL_POLICY")).filter(hubGuard),
          ...(await attached("RESOURCE_CONTROL_POLICY")).filter((p) => ours(p, NO_DATA, "NoDataPolicy")),
        ];
        return left.length === 0 ? { state: "done" } : { state: "open", policies: left.map(words) };
      } catch {
        return { state: "unread" };
      }
    },
  };
}

/** A stacks step the hub's guard would refuse: any but the install service's own deletes, which that guard exempts. */
export const afterHubStep = (step: PlanStep, afterHub: boolean): boolean =>
  step.phase === "stacks" && (afterHub || step.by !== "retire" || step.action !== "delete_stack");
