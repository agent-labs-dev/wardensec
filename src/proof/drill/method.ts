import { SCRIPT } from "./script.js";

// What a drill run can reach while its window is open, said exactly: printed by the plan before anyone signs, and the
// text the Proof's method section carries. Every sentence is about the rendered policies (render.ts), and a test holds
// the read list here to the script's own reads.

/**
 * What each account-wide read the caller is granted reveals. The grant names every resource ("*"): the script asks only
 * for its own path or one item, but the path is the script's choice, not IAM's, so this is what any session of the
 * caller could read from the whole account while the window is open.
 */
export const CALLER_ACCOUNT_READS: Readonly<Record<string, string>> = Object.freeze({
  GetAccountSummary: "the account's IAM counts and quotas",
  ListAccountAliases: "the account's alias",
  GetAccountPasswordPolicy: "the account's password policy",
  ListUsers: "every IAM user's name, path, ARN, id, creation time and last password use",
  ListRoles: "every IAM role's name, path, ARN, id and trust policy",
  ListGroups: "every IAM group's name, path, ARN and id",
  ListPolicies: "every customer managed policy's name, path, ARN and attachment count, not its document",
  ListInstanceProfiles: "every instance profile with the role it holds",
  ListSAMLProviders: "every SAML provider's ARN",
  ListOpenIDConnectProviders: "every OpenID Connect provider's ARN",
  ListVirtualMFADevices: "every virtual MFA device with the user it is assigned to",
  ListServerCertificates: "every server certificate's name, path and expiry, not its key",
});

/** The method note, one paragraph per subject. */
export function methodNote(): readonly string[] {
  const reads = SCRIPT.reads.filter((r) => r.scope === "account").map((r) => CALLER_ACCOUNT_READS[r.op] as string);
  return [
    `What the test run's caller can read. It makes ${SCRIPT.reads.length} IAM reads, ${reads.length} of them granted on ` +
      "every resource: the script asks only for its own path or one item, but the grant does not hold it to that, so " +
      `while the window is open any session of the caller could read ${reads.join("; ")}. It cannot read a ` +
      "permissions policy's document, a key, a secret or anything outside IAM, and it changes nothing outside its own path.",
    "What a decoy key can do. Until Warden deactivates it, a decoy key can learn the account id and its own ARN (STS " +
      "answers that question for every key, and no policy can refuse it) and nothing else: its user has no policy and " +
      "a deny-all permissions boundary. The test run keeps each key's secret in memory only and uses it once, after the " +
      "key reads inactive.",
    "Who can act as the caller. While the window is open, any session of the role that launches the test run can assume " +
      "the test run's caller: its trust names that role and the run's source identity, and nothing else. Each decoy role " +
      "trusts only the caller, whose own policy refuses to assume it; the test run reads each decoy role's trust back as " +
      "it is made and stops, deleting that role, if it differs.",
  ];
}
