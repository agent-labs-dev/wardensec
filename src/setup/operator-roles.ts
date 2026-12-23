import { z } from "zod";
import { ADMIN_MFA_PATH } from "../cli/words.js";
import { coversAction, isNotFound, parsePolicyDocument } from "../install/aws.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { sha256Hex } from "../model/primitives.js";
import type { Answers } from "./answers.js";
import { admissionAction, blocksAdmission } from "./people-role-trust.js";
import { raiseSetupRefusal } from "./refusal.js";

// Whether wardensec-base makes the operator roles or keeps the account's own, read when no answer says.

/** The roles wardensec-base and wardensec-base-sign-in make with OperatorRoles=create. */
export const OPERATOR_ROLE_NAMES = ["wardensec-analyst", "wardensec-iac-deploy", "wardensec-operator"] as const;
/** Made only when the answers name a repository for the policy check. */
export const POLICY_CHECK_ROLE = "wardensec-policy-check";
const ROLE_NAMES = [...OPERATOR_ROLE_NAMES, POLICY_CHECK_ROLE] as const;

// setup's own door, not the bootstrap tree's: only A02 reaches that tree (mode.test.ts).
const StackOut = z.object({
  Stacks: z
    .array(
      z.object({
        StackStatus: z.string().optional(),
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .optional(),
      }),
    )
    .optional(),
});

const GetRoleOut = z
  .object({
    Role: z.object({ Arn: z.string().optional(), AssumeRolePolicyDocument: z.unknown().optional() }).optional(),
  })
  .passthrough();

const principalList = z
  .union([z.string(), z.array(z.string()).nonempty()])
  .transform((value) => (typeof value === "string" ? [value] : value));
const localPrincipal = z.strictObject({ AWS: principalList.optional(), Federated: principalList.optional() });
const awsPrincipal =
  /^arn:([^:]+):(iam|sts)::([0-9]{12}):(?:root|user\/[\w+=,.@/-]+|role\/[\w+=,.@/-]+|assumed-role\/[\w+=,.@/-]+)$/;
const providerArn = /^arn:([^:]+):iam::([0-9]{12}):(?:saml|oidc)-provider\/[\w+=,.@:/-]+$/;

type RoleTrust = {
  readonly principals: readonly string[];
  readonly federatedWithoutMfa: boolean;
  readonly digest: string;
};

const DENIED = "its trust policy explicitly denies every allowed principal";
const UNSUPPORTED_NOT_PRINCIPAL = "IAM role trust does not support NotPrincipal";
type RoleTrustRead = RoleTrust | typeof DENIED | typeof UNSUPPORTED_NOT_PRINCIPAL | null;

function readTrust(raw: unknown, caller: string, people: boolean): RoleTrustRead {
  if (typeof raw !== "string") return null;
  const encoding = raw.trimStart().startsWith("{") ? "plain" : "url";
  const statements = parsePolicyDocument(raw, encoding);
  if (statements === null || statements.length === 0) return null;
  if (statements.some((statement) => statement.notPrincipal !== undefined)) return UNSUPPORTED_NOT_PRINCIPAL;
  const [, partition = "", , , account] = caller.split(":");
  const principals = new Set<string>();
  let federatedWithoutMfa = false;
  let blocked = false;
  for (const statement of statements) {
    if (statement.effect === "Deny") continue;
    if (statement.actions.length === 0 || statement.notActions.length > 0) return null;
    if (
      !["sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity"].some((action) =>
        coversAction(statement, action),
      )
    )
      continue;
    const principal = localPrincipal.safeParse(statement.principal);
    if (!principal.success || Object.keys(principal.data).length === 0) return null;
    for (const [kind, ids] of Object.entries(principal.data)) {
      const provider = kind === "Federated";
      for (const id of ids) {
        if (provider || id !== account) {
          const arn = (provider ? providerArn : awsPrincipal).exec(id);
          if (arn === null || arn[1] !== partition || arn[provider ? 2 : 3] !== account) return null;
        }
        if (people) {
          const action = admissionAction(kind, id);
          if (!coversAction(statement, action)) continue;
          if (blocksAdmission(statements, statement, kind, id, action, partition)) {
            blocked = true;
            continue;
          }
        }
        principals.add(id);
        if (provider) {
          const mfa = statement.condition.Bool?.["aws:multifactorauthpresent"];
          federatedWithoutMfa ||= mfa?.length !== 1 || mfa[0] !== "true";
        }
      }
    }
  }
  if (principals.size === 0) return blocked ? DENIED : null;
  return {
    principals: [...principals].sort(),
    federatedWithoutMfa,
    digest: sha256Hex(encoding === "plain" ? raw : decodeURIComponent(raw)),
  };
}

export type OperatorRolesRead =
  | {
      readonly ok: true;
      readonly roles: "create" | "existing";
      readonly source: "answer" | "stack" | "iam" | "default";
      readonly note: string;
      /** The plan's line for where the choice was read from; null when the committed value says it all. */
      readonly plan: string | null;
      readonly permissionSets?: string;
      readonly trustSha256?: string;
    }
  | { readonly ok: false; readonly unread: string };

const list = (names: readonly string[]): string => names.join(", ");

/** The path an IAM role's ARN carries (`/` when none), or null for an ARN that is not the role's. */
function pathOf(arn: string | undefined, name: string): string | null {
  const m =
    /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:role(\/(?:[A-Za-z0-9+=,.@_-]{1,512}\/)*)?([A-Za-z0-9+=,.@_-]{1,64})$/.exec(
      arn ?? "",
    );
  if (m === null || m[2] !== name) return null;
  return m[1] ?? "/";
}

async function found(
  aws: AwsCaller,
  names: readonly string[],
  callerArn?: string,
): Promise<
  { held: string[]; absent: string[]; misplaced: string[]; trusts: Map<string, RoleTrustRead> } | { unread: string }
> {
  const account = callerArn?.split(":")[4];
  const held: string[] = [];
  const absent: string[] = [];
  const misplaced: string[] = [];
  const trusts = new Map<string, RoleTrustRead>();
  for (const name of names) {
    try {
      const out = await aws.call("iam", "GetRole", { RoleName: name }, GetRoleOut);
      held.push(name);
      if (pathOf(out.Role?.Arn, name) !== "/" || (account !== undefined && out.Role?.Arn?.split(":")[4] !== account)) {
        misplaced.push(name);
      }
      if (callerArn !== undefined)
        trusts.set(name, readTrust(out.Role?.AssumeRolePolicyDocument, callerArn, name !== POLICY_CHECK_ROLE));
    } catch (e) {
      if (e instanceof AwsCallError && (e.code === "NoSuchEntity" || e.code === "NoSuchEntityException")) {
        absent.push(name);
      } else if (e instanceof AwsCallError) {
        return { unread: `iam:GetRole of ${name} was refused (${e.code})` };
      } else throw e;
    }
  }
  return { held, absent, misplaced, trusts };
}

/** The base's own OperatorRoles in any state but REVIEW_IN_PROGRESS (an empty shell), so the plan holds while it works. */
async function fromBase(
  aws: AwsCaller,
): Promise<
  { stack: "none" } | { stack: "has"; value: "create" | "existing"; permissionSets?: string } | { unread: string }
> {
  try {
    const d = (await aws.call("cloudformation", "DescribeStacks", { StackName: STACK_NAMES.base }, StackOut))
      .Stacks?.[0];
    if (d === undefined || d.StackStatus === "REVIEW_IN_PROGRESS") return { stack: "none" };
    const v = d.Parameters?.find((p) => p.ParameterKey === "OperatorRoles")?.ParameterValue;
    const sets = d.Parameters?.find((p) => p.ParameterKey === "OperatorPermissionSets")?.ParameterValue;
    const carry = sets !== undefined && sets !== "" ? { permissionSets: sets } : {};
    if (v === "create" || v === "existing") return { stack: "has", value: v, ...carry };
    // No value (another release's base): the default stands and A02's own check refuses it; IAM is not asked.
    return { stack: "has", value: "create", ...carry };
  } catch (e) {
    // Only the stack not existing is no stack; a refusal, a throttle or a timeout is not read as one.
    if (isNotFound(e, "ValidationError")) return { stack: "none" };
    if (e instanceof AwsCallError)
      return { unread: `cloudformation:DescribeStacks of ${STACK_NAMES.base} failed (${e.code})` };
    throw e;
  }
}

const stopped = (why: string): OperatorRolesRead => ({
  ok: false,
  unread: `the operator roles were not read (${why}); nothing was planned`,
});

export const IAM_USER_PEOPLE_ROLES = raiseSetupRefusal("IAM_USER_PEOPLE_ROLES", "PREFLIGHT");

export { ADMIN_MFA_PATH };

/** What the plan shows an IAM user before any MFA code: the roles, their path and their trust. */
export function iamUserPeopleRoleDisclosure(callerArn: string): string {
  return (
    `No Identity Center is needed. wardensec-base makes ${list(OPERATOR_ROLE_NAMES)} at path /, ` +
    `each trusting only ${callerArn} with MFA present (aws:MultiFactorAuthPresent). ` +
    "You can instead run setup from an assumed role (for example an Identity Center session) and keep Identity Center trusts. " +
    ADMIN_MFA_PATH
  );
}

export function isIamUser(arn: string): boolean {
  return /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:user\//.test(arn);
}

export function iamUserPeopleRoleProblem(callerArn: string, roles: OperatorRolesRead): string | null {
  if (!isIamUser(callerArn) || roles.ok) return null;
  return `${roles.unread} ${ADMIN_MFA_PATH}`;
}

function suppliedTrust(names: readonly string[], trusts: ReadonlyMap<string, RoleTrustRead>) {
  const lines: string[] = [];
  const digests: string[] = [];
  for (const name of names) {
    const trust = trusts.get(name);
    if (typeof trust === "string") return { ok: false as const, unread: `${name}: ${trust}` };
    if (trust == null)
      return {
        ok: false as const,
        unread: "every supplied role needs readable trust limited to principals in this account",
      };
    const mfa = trust.federatedWithoutMfa ? " Its federated trust has no AWS MFA condition." : "";
    lines.push(`${name} trusts ${list(trust.principals)}.${mfa}`);
    digests.push(trust.digest);
  }
  return { ok: true as const, line: lines.join(" "), sha: sha256Hex(digests.join(":")) };
}

async function suppliedRoles(aws: AwsCaller, names: readonly string[], callerArn: string): Promise<OperatorRolesRead> {
  const read = await found(aws, names, callerArn);
  if ("unread" in read) return stopped(read.unread);
  const unavailable = [...read.absent, ...read.misplaced];
  if (unavailable.length > 0) {
    return { ok: false, unread: `Warden needs these supplied roles at path /: ${list(unavailable)}` };
  }
  const trust = suppliedTrust(names, read.trusts);
  if (!trust.ok) return stopped(trust.unread);
  return { ok: true, roles: "existing", source: "iam", note: trust.line, plan: trust.line, trustSha256: trust.sha };
}

/** Your answer wins; then the base A02 made, in any state; then IAM by name. Half the roles is refused, never planned. */
export async function resolveOperatorRoles(
  aws: AwsCaller,
  answers: Pick<Answers, "secondInstallerArn" | "operatorRoles" | "operatorPermissionSets" | "policyCheckRepository">,
  callerArn?: string,
): Promise<OperatorRolesRead> {
  const makes = answers.policyCheckRepository === undefined ? OPERATOR_ROLE_NAMES : ROLE_NAMES;
  const answered = answers.operatorRoles;
  const iamUser = callerArn !== undefined && isIamUser(callerArn);
  const disclosure = (arn: string) =>
    iamUserPeopleRoleDisclosure(answers.secondInstallerArn ? `${arn} and ${answers.secondInstallerArn}` : arn);
  if (callerArn !== undefined && answered === "existing") {
    return suppliedRoles(aws, makes, callerArn);
  }
  if (iamUser && answered === "create") {
    return {
      ok: true,
      roles: "create",
      source: "answer",
      note: disclosure(callerArn),
      plan: disclosure(callerArn),
    };
  }
  if (answered === "existing") {
    return {
      ok: true,
      roles: "existing",
      source: "answer",
      note: "operatorRoles existing: your answer, so IAM was not read for it",
      plan: null,
    };
  }
  const base = await fromBase(aws);
  if ("unread" in base) return stopped(base.unread);
  if (answered === "create") {
    if (base.stack === "none") {
      const read = await found(aws, [...makes, "wardensec-auditor"].sort());
      if ("unread" in read) return stopped(read.unread);
      if (read.held.length > 0) {
        return {
          ok: false,
          unread: `operatorRoles create was answered, but ${list(read.held)} already exist in this account and wardensec-base would stop on the name. Answer operatorRoles existing to keep them, or delete ${list(read.held)}, then run this again`,
        };
      }
    }
    return {
      ok: true,
      roles: "create",
      source: "answer",
      note: `operatorRoles create: your answer${base.stack === "none" ? ", and none of those roles exist yet" : ""}`,
      plan: null,
      ...(base.stack === "has" && base.permissionSets !== undefined ? { permissionSets: base.permissionSets } : {}),
    };
  }
  if (base.stack === "has") {
    if (base.value === "create") {
      return {
        ok: true,
        roles: "create",
        source: "stack",
        note: `read from stack ${STACK_NAMES.base}: this step keeps the operator roles it made`,
        plan: null,
        ...(base.permissionSets !== undefined ? { permissionSets: base.permissionSets } : {}),
      };
    }
    if (callerArn !== undefined) return suppliedRoles(aws, makes, callerArn);
    const line = `read from stack ${STACK_NAMES.base}: this step keeps the operator roles it was given as existing`;
    return { ok: true, roles: "existing", source: "stack", note: line, plan: line };
  }
  if (iamUser) {
    return {
      ok: true,
      roles: "create",
      source: "default",
      note: disclosure(callerArn),
      plan: disclosure(callerArn),
    };
  }
  const read = await found(aws, makes, callerArn);
  if ("unread" in read) return stopped(read.unread);
  const held = makes.filter((n) => read.held.includes(n));
  const missing = makes.filter((n) => !read.held.includes(n));
  const misplaced = read.misplaced.filter((n) => (makes as readonly string[]).includes(n));
  if (misplaced.length > 0) {
    return {
      ok: false,
      unread: `Warden needs these supplied roles in this account at path /: ${list(misplaced)}`,
    };
  }
  if (held.length === makes.length && held.length > 0) {
    const unapplied = [
      ...(answers.operatorPermissionSets === undefined ? [] : ["operatorPermissionSets"]),
      ...(answers.policyCheckRepository === undefined ? [] : ["policyCheckRepository"]),
    ];
    if (unapplied.length > 0) {
      return {
        ok: false,
        unread: `${list(held)} exist in this account, and ${list(unapplied)} applies only to roles wardensec-base makes, so no plan was made. Answer operatorRoles existing to keep those roles as they are (the ${unapplied.length === 1 ? "answer is" : "answers are"} then not applied), or delete them so wardensec-base makes them`,
      };
    }
    const trust = callerArn === undefined ? undefined : suppliedTrust(makes, read.trusts);
    if (trust !== undefined && !trust.ok) return stopped(trust.unread);
    const kept = `read from IAM: the roles ${list(read.held)} exist in this account, so this step keeps them`;
    const line = trust === undefined ? kept : `${kept}. ${trust.line}`;
    return {
      ok: true,
      roles: "existing",
      source: "iam",
      note: line,
      plan: line,
      ...(trust === undefined ? {} : { trustSha256: trust.sha }),
    };
  }
  if (held.length === 0) {
    return {
      ok: true,
      roles: "create",
      source: "default",
      note: "none of the operator roles exist yet; wardensec-base makes them",
      plan: null,
    };
  }
  return {
    ok: false,
    unread: `this account holds ${list(held)} but not ${list(missing)}, and wardensec-base makes all of them or none, so no plan was made. Either delete ${list(held)} so wardensec-base can make them, or create ${list(missing)} in the same shape (see the template's wardensec-base roles) and run this again so this step keeps them all`,
  };
}

/** Recheck the exact supplied policies before applying a recorded setup plan. */
export async function readApprovedPeopleTrust(
  aws: AwsCaller,
  answers: Pick<Answers, "policyCheckRepository">,
  callerArn: string,
  approved: string | undefined,
): Promise<string | null> {
  if (approved === undefined) return null;
  const roles = await suppliedRoles(
    aws,
    answers.policyCheckRepository === undefined ? OPERATOR_ROLE_NAMES : ROLE_NAMES,
    callerArn,
  );
  if (!roles.ok) return roles.unread;
  return roles.trustSha256 === approved ? null : "The supplied people-role trust changed after approval.";
}
