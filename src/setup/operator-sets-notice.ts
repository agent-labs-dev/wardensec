// setup go's A02 rule for the operator roles' sign-in (a02.ts readA02Values), said by `setup answers` from the caller.

/** An Identity Center session's role name, `AWSReservedSSO_<permission set>_<16 hex>`. */
export const SSO_ROLE = /^AWSReservedSSO_([A-Za-z0-9+=,.@-]{1,32})_[0-9a-f]{16}$/;

const CALLER = /^arn:aws(?:-[a-z]+)*:(?:iam|sts)::[0-9]{12}:(user|assumed-role)\/([^/]+)/;

export function operatorRoleGuidance(command = "warden setup answers"): string[] {
  return [
    `For Identity Center, run ${command} --expert --operator-permission-sets <names> with one to four Identity Center permission-set names separated by commas. Use '*' only to allow every permission set.`,
    `Without Identity Center, create wardensec-analyst, wardensec-iac-deploy and wardensec-operator at path / with your account's trust policy. Run ${command} --expert --operator-roles existing.`,
    "Or run setup from an IAM user profile with MFA to have Warden create the roles.",
  ];
}

export function operatorSetsNotice(
  answers: { readonly operatorRoles?: string | undefined; readonly operatorPermissionSets?: string | undefined },
  callerArn: string | undefined,
  command: string,
): string[] {
  if ((answers.operatorRoles ?? "create") !== "create" || (answers.operatorPermissionSets ?? "") !== "") return [];
  if (callerArn === undefined)
    return [
      "operatorPermissionSets is not set. setup go names the operator roles' sign-in from it, else from the Identity Center permission set of the session that runs it, else from an IAM user's MFA. On a fresh install, from any other IAM role it stops before A02 creates anything.",
      ...operatorRoleGuidance(command),
    ];
  const caller = CALLER.exec(callerArn);
  if (caller === null || caller[1] === "user" || SSO_ROLE.test(caller[2] ?? "")) return [];
  return [
    `operatorPermissionSets is not set, and this session is the IAM role ${caller[2]}, not an Identity Center permission set. On a fresh install, setup go from this session stops before A02 creates anything.`,
    ...operatorRoleGuidance(command),
  ];
}
