import { type ActSpec, MINUTE } from "./spec.js";

export const A07b: ActSpec = {
  id: "A07b",
  title: "The accounts to read",
  kind: "handoff",
  purpose:
    "One read-only role per account you want watched: wardensec-org's member StackSet deploys it to the target OUs, and a wider scope later is the organization admin re-applying wardensec-org with its MemberAccounts. Where the management account is off limits, the hub's own self-managed StackSets deploy it, run in each member account as AWSCloudFormationStackSetExecutionRole.",
  cardNotes: [
    "For member Defend, run the verified release's enroll-member-defend.sh with the hub and member administrator profiles in the home region. The command creates the member's administrator-owned deny policy and enrolls the member into the existing Defend StackSet.",
    "Until an account has its role, a run that plans it reports COVERAGE_GAP (its AssumeRole failed) rather than counting it as watched, and the install service journals a scope.accounts change it cannot carry to wardensec-org as GATE_ORG_ADMIN_ACT.",
  ],
  who: "an admin in each account. Setup mode has no sts:AssumeRole, so it cannot reach into another account on your behalf — that is a ceiling this design chose, not a gap it left.",
  needs: ["A07"],
  because: ["the watched account roles trust the hub's reader role, which does not exist until the hub does"],
  optional: true,
  verifiedBy: "R7",
  typicalMs: 10 * MINUTE,
};
