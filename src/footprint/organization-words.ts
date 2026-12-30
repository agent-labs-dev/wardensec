import type { AwsPlace } from "./record.js";

// The organization's side of an uninstall. wardensec-org, its policies and the member StackSet belong to the management
// account, so its administrator removes them: never this command, and not before the stack they guard is gone.

/** What stands in the management account for this install, as far as the inventory shows it. */
export interface OrganizationHandoff {
  /** wardensec-org as read, or null where the inventory does not reach the management account. */
  readonly stack: { readonly place: AwsPlace | null; readonly resources: number } | null;
  readonly policies: readonly { readonly name: string; readonly id: string }[];
  /** The accounts the member StackSet was seen in. */
  readonly member_accounts: readonly string[];
}

/** What the uninstall read at its end of the organization's policies on the account Warden ran in. */
export type OrganizationState =
  | { readonly state: "done" }
  | { readonly state: "open"; readonly policies: readonly string[] }
  | { readonly state: "unread" };

const DENY =
  "its policies keep denying after this uninstall, until that stack is deleted. Its no-data policy blocks your own self-managed StackSets in the attached accounts and OUs when they use the role name AWSCloudFormationStackSetExecutionRole.";

const ORDER =
  "Keep the stack as it is while wardensec-hub stands: its policies guard it. Once wardensec-hub is gone, the management account administrator sets HubGuards to lifted on wardensec-org, you finish this uninstall, and then they delete wardensec-org. If the account Warden runs in is inside a target OU, they delete wardensec-org as soon as wardensec-hub is gone.";

const EARLIER_ORDER =
  "  This removal was approved under an earlier release, with some of this work among its numbered steps. It stops at such a step and removes nothing after it. Once this approval has ended, run warden uninstall again: its new plan leaves that work until wardensec-hub is gone.";

/** The two statements a customer merged into a policy of their own, which no stack delete takes back. */
export const MERGED_STATEMENTS =
  "Deleting wardensec-org also deletes the organization's resource policy when the stack made it. If ExistingResourcePolicy is yes, the policy is yours and two statements stay in it. Before the stack is deleted, its administrator saves the ResourcePolicyStatements output. Once wardensec-hub is gone, they compare it with the policy (aws organizations describe-resource-policy) and remove only the statements WardensecHubReadsOrganization and WardensecDefendGuardWalk that match, keeping every other statement.";

/** What wardensec-org keeps doing once the install it guarded is gone, and the order that ends it. */
export const ORG_POLICIES_STAY = `If wardensec-org was applied in the management account, ${DENY} ${ORDER} ${MERGED_STATEMENTS}`;

const ACCOUNT = /^[0-9]{12}$/;
const POLICY = /^p-[a-z0-9]{8,128}$/;

/** The organization's work, told apart from the numbered steps: who does it, when, and what the uninstall checks. */
export function organizationHandoffLines(h: OrganizationHandoff, numbered = false): string[] {
  if (h.stack === null && h.member_accounts.length === 0) return [ORG_POLICIES_STAY];
  const where = h.stack?.place && ACCOUNT.test(h.stack.place.account) ? ` (${h.stack.place.account})` : "";
  const policies = h.policies
    .filter((p) => POLICY.test(p.id) && /^Wardensec-[A-Za-z-]{1,40}$/.test(p.name))
    .map((p) => `${p.name} ${p.id}`);
  const n = h.member_accounts.length;
  return [
    `For the administrator of the organization's management account${where}. This command changes nothing there${numbered ? "" : ", and none of it is a numbered step"}:`,
    `  wardensec-org${policies.length === 0 ? "" : `, with ${policies.join(", ")}`}${n === 0 ? "" : `, and the StackSet wardensec-member in ${n} ${n === 1 ? "account" : "accounts"}, which goes with it`}. While the stack stands, ${DENY}`,
    ...(numbered ? [EARLIER_ORDER] : []),
    `  ${ORDER}`,
    "  After wardensec-hub is gone, this uninstall reads the policies on this account and waits for you to run it again if Wardensec-Guard-Hub is still attached.",
    `  ${MERGED_STATEMENTS}`,
  ];
}

/** The same at the end, from what the uninstall just read. Policies that were not read leave it unfinished. */
export function organizationEndLines(o: OrganizationState): string[] {
  switch (o.state) {
    case "done":
      return [
        "No policy of wardensec-org is attached to this account any more. In the management account, check that the stack itself is gone: aws cloudformation describe-stacks --region us-east-1 --stack-name wardensec-org",
        MERGED_STATEMENTS,
      ];
    case "open":
      return [
        `Still attached to this account by wardensec-org: ${o.policies.join(", ")}. While the stack stands, ${DENY} The management account administrator now deletes wardensec-org. Then run warden uninstall again to check it.`,
        MERGED_STATEMENTS,
      ];
    case "unread":
      return [
        `This session could not read which organization policies are attached to this account, so this uninstall is not finished. If wardensec-org was applied and still stands, ${DENY} The management account administrator checks which policies are attached to this account and deletes wardensec-org if it still stands. That stack also granted this account its read of them, so they then allow organizations:ListPoliciesForTarget for this account in the organization's resource policy. Then run warden uninstall again to finish.`,
        MERGED_STATEMENTS,
      ];
  }
}

/** Why the uninstall waits after wardensec-hub: the policies that still deny its last steps, and who lifts them. */
export const hubGuardsAttached = (policies: readonly string[]): string =>
  `wardensec-hub is gone, and ${policies.join(" and ")} from wardensec-org ${policies.length === 1 ? "is" : "are"} still attached to this account, so AWS would refuse the remaining deletes. The management account administrator sets HubGuards to lifted on wardensec-org, or deletes wardensec-org if this account is inside a target OU. Then run warden uninstall again to continue.`;

/** Beside a refusal after wardensec-hub, when the attached policies could not be read. */
export const HUB_GUARDS_UNREAD =
  "AWS refused this step. If wardensec-org was applied, its policies may still be attached to this account. The management account administrator sets HubGuards to lifted on wardensec-org, or deletes wardensec-org if this account is inside a target OU. Then run warden uninstall again to continue.";

// ---- the install guard, which the confirmed decommission detaches ----

const RECONCILE =
  "The management account administrator compares the policies attached to this account with InstallGuardPolicy of the stack wardensec-org and restores the approved one. Then run warden uninstall again.";

const named = (id: string | null) => (id !== null && POLICY.test(id) ? ` ${id}` : "");

/** The attached policy is not proved to be the approved one: no one is told to detach it. */
export const guardUnproved = (id: string | null, account: string): string =>
  `Warden could not prove that the install guard policy attached to account ${account} is the one this uninstall approved${id === null ? "" : `,${named(id)}`}. This run detached nothing. Do not detach a policy by its name: another one may carry it. ${RECONCILE}`;

/** The attached policies or the policy's owner could not be read, so nothing was sent. */
export const guardUnread = (id: string | null, account: string): string =>
  `Warden could not read whether the approved install guard policy${named(id)} is attached to account ${account} and belongs to this install. This run detached nothing. Do not detach a policy by its name. Give this session read access to the organization's policies, then run warden uninstall again.`;

/** The approved policy was proved to be this install's, AWS refused the detach, and it was read attached afterwards. */
export const guardRefused = (id: string, account: string): string =>
  `AWS refused to detach the approved install guard policy ${id} from account ${account}, and it is still attached. In the management account, detach exactly that policy from exactly that account, then run warden uninstall again.`;

/** The signed removal's window or session refused the detach before it was sent. */
export const guardNotSent = (id: string, account: string): string =>
  `The approved install guard policy ${id} is still attached to account ${account}: the signed removal no longer allowed the change, so Warden did not ask AWS to detach it. Run warden uninstall to see what is needed.`;

/** The detach was sent and its outcome is not known. */
export const guardUnconfirmed = (id: string, account: string): string =>
  `Warden asked AWS to detach the approved install guard policy ${id} from account ${account} and could not confirm the result. It may have been detached. Run warden uninstall again: it reads the attached policies first.`;

/** The detach was sent, its answer was not a success, and another policy of the same name is attached since. */
export const guardReplaced = (id: string, now: readonly string[], account: string): string =>
  `Warden asked AWS to detach the approved install guard policy ${id} from account ${account} and did not get a confirmation. ${id} is no longer attached, so that request may have detached it. A different policy with the same name is attached now${now.length === 0 ? "" : `: ${now.join(", ")}`}. Warden did not touch that one. Do not detach a policy by its name. ${RECONCILE}`;

/** For a code that comes without its own detail. */
export const GUARD_NOT_DETACHED = `Warden could not confirm that the approved install guard policy was detached from this account. Do not detach a policy by its name. ${RECONCILE}`;
