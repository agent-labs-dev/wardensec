export { SESSION_CUTOFF_WORDS } from "../../defend/words.js";

export const MEMBER_CUTOFF_WORDS = Object.freeze({
  available: (account: string) =>
    `Session cutoff is enabled for account ${account}. Warden checks the deny policy before attaching it.`,
  enrolled: (account: string) =>
    `Account ${account} has Warden's deny policy enrolled. Warden checks the policy before applying a cutoff.`,
  administrator_required: (account: string) =>
    `For account ${account}, ask its administrator to run bash enroll-member-defend.sh enroll HUB_PROFILE MEMBER_PROFILE HOME_REGION to add Warden's deny policy.`,
});
