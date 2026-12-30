import { searchScopeLines } from "../../footprint/after-uninstall-scope.js";
import { ORG_POLICIES_STAY, type OrganizationState, organizationEndLines } from "../../footprint/organization-words.js";
import type { InstallInventory } from "../../footprint/record.js";
import type { UninstallPlan } from "../../footprint/uninstall-plan.js";
import { FINAL_CHECK_INCOMPLETE } from "../../footprint/uninstall-words.js";
import type { AwsCaller } from "../../install/aws-call.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { afterUninstallSearch, organizationStateOf } from "../../install/uninstall-ports.js";
import { raiseSetupRefusal } from "../refusal.js";
import type { UninstallEntryDeps, UninstallEntryResult } from "../uninstall-entry.js";
import { uninstallCredentials } from "../uninstall-gate.js";
import { finalSearch } from "./execute.js";
import type { RemovalSession } from "./session-end.js";
import { EXPIRED_INTRO, sessionStopped } from "./window-stop.js";

/**
 * The final search for an approval that has ended with every step settled. Settled steps do not prove the account, so
 * this is the search a removal inside its window ends on, before anything is offered or reported finished. It only
 * reads. The result that ends the run, or what the organization's policies read as when nothing is left.
 */
export async function expiredSearch(
  d: UninstallEntryDeps,
  session: RemovalSession,
  admin: AwsCaller,
  scope: RemovalScope,
  saved: {
    readonly plan: UninstallPlan;
    readonly inventory: InstallInventory;
    readonly run: string;
    readonly until_ms: number;
  },
): Promise<{ readonly stop: UninstallEntryResult } | { readonly organization: OrganizationState | undefined }> {
  const { plan, inventory } = saved;
  const tagSearch = afterUninstallSearch({
    ...scope,
    admin,
    credentials: uninstallCredentials(d),
    transport: d.transport,
    inventory,
    now: d.now,
  });
  const search = await finalSearch(
    {
      tagSearch,
      ...(d.administratorGroups === undefined ? {} : { administratorGroups: d.administratorGroups }),
      ...(plan.handoff === undefined
        ? {}
        : { organizationState: () => organizationStateOf({ admin, scope, inventory }) }),
    },
    { plan, inventory, uninstall_id: saved.run, print: d.print },
  );
  const found = [...(search?.lines ?? []), ...searchScopeLines(inventory)];
  if (search !== null && !search.open) {
    d.print(found);
    return { organization: search.organization };
  }
  const stopped = await sessionStopped(d, session, saved.until_ms);
  if (stopped) return { stop: stopped };
  const failed = search !== null && search.strays > 0;
  const policies = search?.organization === undefined ? [ORG_POLICIES_STAY] : organizationEndLines(search.organization);
  d.print([
    ...EXPIRED_INTRO(scope.account),
    ...found,
    ...(plan.handoff === undefined ? [] : policies),
    ...(failed ? [] : [FINAL_CHECK_INCOMPLETE]),
  ]);
  const code = failed ? "UNINSTALL_PROOF_FAILED" : "UNINSTALL_PROOF_NOT_READ";
  return { stop: { exit: 1, code: raiseSetupRefusal(code, "APPROVED") } };
}
