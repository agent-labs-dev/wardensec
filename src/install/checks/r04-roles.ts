import { conditionValues, coversAction, type PolicyStatement } from "../aws.js";
import {
  type Evidence,
  fixOf,
  githubRepository,
  githubSubjects,
  hubStack,
  needsOf,
  type OperatorRoleKey,
  operatorRoleName,
  type RowDeps,
  readRole,
  readStack,
  rowResult,
} from "../context.js";
import { STACK_NAMES } from "../contract.js";
import { INSTALL_SECTIONS, installStep, R4 } from "../copy.js";
import { installDocUrl, repoFromOidcSub } from "../links.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R4. Operator roles (INSTALL Steps 6-7).

const HUMAN_ROLES: readonly OperatorRoleKey[] = ["IacDeployRoleName", "AnalystRoleName", "OperatorRoleName"];
// One repository's branch, exactly.
const BRANCH_SUBJECT =
  /^repo:[A-Za-z0-9-]+(?:@[0-9]+)?\/[A-Za-z0-9._-]+(?:@[0-9]+)?:ref:refs\/heads\/[A-Za-z0-9._/-]+$/;

export function r04Roles(_deps: RowDeps): InstallCheck {
  return { id: "R4", needs: needsOf("R4"), phase: 1, run: (ctx) => checkRoles(ctx) };
}

const SSO_PATH = "role/aws-reserved/sso.amazonaws.com/";

const awsPrincipals = (principal: unknown): string[] => {
  const aws = typeof principal === "object" && principal !== null ? (principal as { AWS?: unknown }).AWS : undefined;
  return typeof aws === "string"
    ? [aws]
    : Array.isArray(aws)
      ? aws.filter((p): p is string => typeof p === "string")
      : [];
};

function identityCenterOnly(s: PolicyStatement, home: string): boolean {
  const principals = awsPrincipals(s.principal);
  const patterns = conditionValues(s, ["ArnLike", "ArnEquals"], "aws:PrincipalArn");
  return (
    principals.length > 0 &&
    principals.every((p) => p === `${home}root`) &&
    patterns.length > 0 &&
    patterns.every((v) => v.startsWith(`${home}${SSO_PATH}`))
  );
}

const mfaRequired = (s: PolicyStatement): boolean =>
  conditionValues(s, ["Bool"], "aws:MultiFactorAuthPresent").includes("true");

export function humanTrustGuard(trust: readonly PolicyStatement[], roleArn: string): "mfa" | "identity-center" | null {
  const allows = trust.filter((s) => s.effect === "Allow" && coversAction(s, "sts:AssumeRole"));
  const home = roleArn.slice(0, roleArn.indexOf(":role/") + 1);
  if (allows.length === 0 || !home.startsWith("arn:")) return null;
  if (allows.every(mfaRequired)) return "mfa";
  return allows.every((s) => mfaRequired(s) || identityCenterOnly(s, home)) ? "identity-center" : null;
}

async function checkRoles(ctx: InstallContext): Promise<CheckResult> {
  const hub = await hubStack(ctx);
  const step = installStep(INSTALL_SECTIONS.roles);
  const base = await readStack(ctx.aws, STACK_NAMES.base);
  const noCi =
    ["create", "existing"].includes(base?.parameters.OperatorRoles ?? "") &&
    (base?.parameters.PolicyCheckSubjects ?? "") === "";
  const repo = noCi ? null : await githubRepository(ctx);
  const fix = fixOf(R4.followStep(step), repo === null ? undefined : installDocUrl(INSTALL_SECTIONS.roles));
  const keys: readonly OperatorRoleKey[] = noCi ? HUMAN_ROLES : [...HUMAN_ROLES, "PolicyCheckRoleName"];
  const names = keys.map((k) => operatorRoleName(hub, k));
  const roles = await Promise.all(names.map((n) => readRole(ctx, n)));
  const missing = names.filter((_, i) => roles[i] === null);
  if (missing.length === names.length) return rowResult(ctx, "R4", "needs_you", R4.noneYet, [], fix);
  if (missing.length > 0) return rowResult(ctx, "R4", "problem", R4.missing(missing), [], fix);
  const reserved = names.find((n) => n.startsWith("Wardensec-"));
  if (reserved !== undefined) return rowResult(ctx, "R4", "problem", R4.reservedPrefix(reserved), [], fix);

  const evidence: Evidence[] = [];
  for (const [i, key] of keys.entries()) {
    const role = roles[i];
    if (role === null || role === undefined) continue;
    if (role.trust === null) return rowResult(ctx, "R4", "problem", R4.unreadableTrust(role.name), evidence, fix);
    if (key !== "PolicyCheckRoleName") {
      const guard = humanTrustGuard(role.trust, role.arn);
      if (!role.trust.some((statement) => statement.effect === "Allow" && coversAction(statement, "sts:AssumeRole")))
        return rowResult(ctx, "R4", "needs_you", R4.noHumanTrust(role.name), evidence, fix);
      if (guard === null) return rowResult(ctx, "R4", "problem", R4.unguarded(role.name), evidence, fix);
      evidence.push({ label: role.name, value: guard === "mfa" ? R4.mfaRequired : R4.identityCenterOnly });
      continue;
    }
    const subjects = githubSubjects(role.trust);
    if (subjects.length === 0) return rowResult(ctx, "R4", "problem", R4.noSubject(role.name), evidence, fix);
    const loose = subjects.find((subject) => !BRANCH_SUBJECT.test(subject));
    if (loose !== undefined) {
      const named = repoFromOidcSub(loose) ?? repo;
      const suggested =
        named === null
          ? "repo:<owner>/<repository>:ref:refs/heads/main"
          : `repo:${named.owner}/${named.name}:ref:refs/heads/main`;
      return rowResult(ctx, "R4", "problem", R4.branchPattern(role.name, loose, suggested), evidence, fix);
    }
    evidence.push({ label: role.name, value: R4.trustsBranch(subjects.join(", ")) });
  }
  return rowResult(ctx, "R4", "done", noCi ? R4.doneWithoutCi : R4.done, evidence);
}
