/** The managed order templates of this release, by the digest an order signs: the template's own sentence and the actions
 * it can take. A signature page shows them in full, so they are held here in the open and describe.test.ts holds them
 * equal to the shipped registry. */
export interface ManagedTemplate {
  readonly id: string;
  readonly version: number;
  readonly sha256: string;
  readonly sentence: string;
  readonly actions: readonly string[];
}

export const MANAGED_TEMPLATES: readonly ManagedTemplate[] = Object.freeze([
  {
    id: "T1-fresh-key",
    version: 1,
    sha256: "50b4b02f5eced7063045eb87d72f76f0419a02f5d8c470728ea0c3d74771e6bf",
    sentence:
      "When a caller Warden has not seen do it before the past 24 hours makes an access key on another user, or makes three or more access keys within five minutes, deactivate each new key that nothing has used yet.",
    actions: ["aws.iam.access_key.deactivate"],
  },
  {
    id: "T2-fresh-identity",
    version: 1,
    sha256: "d6de8684bd7f21f50f2b227d9c9a881dc5b60d0552b5cea25f5cc302ca9fdeda",
    sentence:
      "When a caller Warden has not seen do it before the past 24 hours makes a user, a role or a console password, quarantine each new user or role that nothing has used yet. A console password added to an existing user waits for an approver. Calls AWS services make for themselves never count.",
    actions: ["aws.iam.user.quarantine", "aws.iam.role.quarantine"],
  },
  {
    id: "T3-escalation",
    version: 1,
    sha256: "1b9d1bad2998bd8be3ffaee9b2a1ea95c387617772fae164e06f7151f123b91d",
    sentence:
      "When a caller with no grant in 30 days, using a new network or without MFA, grants full admin or full IAM access: quarantine a grantee it made in the last 15 minutes, otherwise deactivate the caller's access key or attach Warden's deny policy to its role. If Warden cannot judge the grant, such as a group membership, policy version switch or role trust change, it waits for a person.",
    actions: [
      "aws.iam.user.quarantine",
      "aws.iam.role.quarantine",
      "aws.iam.access_key.deactivate",
      "aws.iam.role.fence",
    ],
  },
  {
    id: "T4-console-door",
    version: 1,
    sha256: "e6d345b572e2dafbeaa9cb362d9a8b307de166d84f226cfabe980407d3e7e787",
    sentence:
      "When a caller that set no password or MFA device in 30 days, and also calls from a network it never used or as a person without MFA, sets one on another user: quarantine that user if that same caller made it in the last 15 minutes, otherwise stop the caller: deactivate its access key, or attach Warden's deny policy to its role.",
    actions: ["aws.iam.user.quarantine", "aws.iam.access_key.deactivate", "aws.iam.role.fence"],
  },
  {
    id: "T6-trail-tamper",
    version: 1,
    sha256: "bce98fb3172abfdf6d1ef91ba27e50849a576e24263f3fbf7fd0d8fae8326b60",
    sentence:
      "When anyone but Warden's own roles stops, deletes or changes a trail Warden depends on, or puts, re-targets, strips, disables or deletes one of Warden's own rules, stop the caller: deactivate its access key, or attach Warden's deny policy to its role or user. A change CloudFormation makes for a stack is held for a person.",
    actions: ["aws.iam.access_key.deactivate", "aws.iam.role.fence", "aws.iam.user.fence"],
  },
]);
