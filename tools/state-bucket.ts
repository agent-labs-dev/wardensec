import { statePrefix, WRITE_ONCE_PREFIXES } from "../src/model/manifest.js";
import { RunProfile } from "../src/model/profile.js";

// The state bucket's statement family. The hub template cannot import a constant, so
// tools/policy-docs.test.ts holds the template to the two constants here, exactly and in order.

// The instance id as the template writes it (wardensec/${InstallId}/), in placeholder form.
export const INSTALL_PLACEHOLDER = "<INSTALL_ID>";

// The Witness's three writers, in its own account.
export const WITNESS_ROLE_NAMES = [
  "wardensec-witness-cycle",
  "wardensec-witness-feed",
  "wardensec-witness-updater",
] as const;

// The hub-account role the Witness reads through ("Reader role"). Its reads are its own policy's; the bucket only lets
// it in.
export const WITNESS_READER_ROLE_NAME = "Wardensec-Witness-Reader";

// The key patterns RunObjectsWriteOnce and NoUnversionedDelete cover, relative to the bucket: every write-once prefix
// under the instance prefix and under each profile's prefix inside it, in that order.
export const MEMBER_PLAN_KEY_PATTERN = `wardensec/${INSTALL_PLACEHOLDER}/console/member-plans/*`;

export function writeOnceKeyPatterns(): string[] {
  const out: string[] = [];
  for (const profile of RunProfile.options) {
    const scope = statePrefix({ instance_id: INSTALL_PLACEHOLDER, profile });
    for (const prefix of WRITE_ONCE_PREFIXES) out.push(`${scope}/${prefix}*`);
    if (scope === statePrefix(INSTALL_PLACEHOLDER)) out.push(MEMBER_PLAN_KEY_PATTERN);
  }
  return out;
}

// The prefix the Witness publishes under (WitnessPublish), and the one it alone may write (WitnessNoOtherWrite).
export const WITNESS_KEY_PATTERN = `${statePrefix(INSTALL_PLACEHOLDER)}/witness/*`;

// Who DenyEveryoneElse lets into the state bucket at all, in the template's order and in the design's placeholder form.
export interface AdmittedPrincipal {
  arn: string;
  when?: "CreateConsole" | "HasWitness" | "HasAnalyst" | "HasAuditor" | "HasChecks";
  why: string;
}

export const STATE_BUCKET_ADMITTED: readonly AdmittedPrincipal[] = [
  { arn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Hub-ReadOnly", why: "the scanner writes and reads its run state" },
  { arn: "arn:<P>:iam::<HUB_ACCT>:role/<ANALYST_ROLE>", when: "HasAnalyst", why: "the analyst reads findings" },
  {
    arn: "arn:<P>:iam::<HUB_ACCT>:role/<AUDITOR_ROLE>",
    when: "HasAuditor",
    why: "the auditor reads run records for offline verification",
  },
  { arn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy", why: "the base stack's deploy role applies this template" },
  { arn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Installer", why: "setup reads only the first-signature candidate" },
  {
    arn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Console",
    when: "CreateConsole",
    why: "the console reads state and writes run requests and its intent key",
  },
  {
    arn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate",
    why: "the gate reads only the install's staged member scope plans",
  },
  {
    arn: `arn:<P>:iam::<HUB_ACCT>:role/${WITNESS_READER_ROLE_NAME}`,
    when: "HasWitness",
    why: "the Witness reads run records through its reader role",
  },
  ...WITNESS_ROLE_NAMES.map(
    (name): AdmittedPrincipal => ({
      arn: `arn:<P>:iam::<WITNESS_ACCT>:role/${name}`,
      when: "HasWitness",
      why: "the Witness publishes its checkpoints under witness/",
    }),
  ),
  {
    arn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Defend-Verifier",
    why: "the Defend verifier reads its inputs and writes defend/ (defend 3.3; DF-S34)",
  },
  {
    arn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Checks",
    when: "HasChecks",
    why: "the checks function reads the board and writes its claims under checks/",
  },
  {
    arn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Retire",
    why: "the retirement function reads the footprint and holds and writes removal progress",
  },
  { arn: "arn:<P>:iam::<HUB_ACCT>:role/wardensec-signer", why: "the signer reads only the Defend heartbeat" },
];

// The admitted ARNs for one setting of the two conditions.
export function admittedArns(
  conditions: Readonly<Record<"CreateConsole" | "HasWitness", boolean>> & {
    readonly HasAnalyst?: boolean;
    readonly HasAuditor?: boolean;
    readonly HasChecks?: boolean;
  },
): string[] {
  const on = (p: AdmittedPrincipal): boolean => p.when === undefined || (conditions[p.when] ?? true);
  return STATE_BUCKET_ADMITTED.filter(on).map((p) => p.arn);
}
