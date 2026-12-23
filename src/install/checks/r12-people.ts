import {
  cognitoUser,
  type Evidence,
  firstOperatorEmail,
  fixOf,
  needsOf,
  type RowDeps,
  rowResult,
  tryLink,
} from "../context.js";
import { R12 } from "../copy.js";
import { cognitoUsersUrl, consolePageUrl } from "../links.js";
import { updateStackUrl } from "../urls.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R12. People and passkeys (decision 4). Production has no visible source (src/install/context.ts
// CONSOLE_CHECKS_SIGNING), so the delegated half must reach a status R14 counts as satisfied.

export function r12People(deps: RowDeps): InstallCheck {
  return { id: "R12", needs: needsOf("R12"), phase: 1, run: (ctx) => checkPeople(deps, ctx) };
}

async function checkPeople(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const s = deps.settings;
  const first = firstOperatorEmail(ctx);
  const passkeys = tryLink(() => consolePageUrl(s.consoleHostname, "/passkeys"));
  // Same rule as R2: no declared address, no guess. Whose passkeys these are is the whole question this row asks.
  if (first === null) {
    const update = tryLink(() => updateStackUrl({ region: s.region, stackId: ctx.stack.stackId }));
    return rowResult(
      ctx,
      "R12",
      "problem",
      R12.noFirstOperator(ctx.stack.stackName),
      [],
      fixOf(R12.noFirstOperatorFix(ctx.stack.stackName), update),
    );
  }
  const user = await cognitoUser(ctx, s.userPoolId, first);
  if (user === null) {
    const link = tryLink(() => cognitoUsersUrl({ region: s.region, userPoolId: s.userPoolId }));
    return rowResult(ctx, "R12", "problem", R12.noUser(first), [], fixOf(R12.noUserFix, link));
  }
  if (user.UserStatus !== "CONFIRMED" || user.Enabled === false) {
    return rowResult(ctx, "R12", "needs_you", R12.notConfirmed(first), [], fixOf(R12.notConfirmedFix));
  }
  const others = s.setupOperators.filter((e) => e !== first);
  const evidence: Evidence[] = [
    { label: R12.cognitoLabel(first), value: R12.cognitoDone },
    { label: R12.otherOperatorsLabel, value: others.length === 0 ? R12.otherOperatorsNone : others.join(", ") },
  ];
  const signing = await deps.signing.read(ctx);
  if (!signing.visible) {
    evidence.push({ label: R12.signingLabel, value: R12.signingByConsole(s.consoleHostname) });
    return rowResult(ctx, "R12", "not_needed", R12.consoleChecks, evidence, fixOf(R12.passkeysFix, passkeys));
  }
  const signers = signing.operators.filter((o) => o.credentials > 0);
  evidence.push({ label: R12.signersLabel, value: String(signers.length) });
  const signer = signers.find((o) => o.email === first) ?? signers[0];
  if (signer === undefined) {
    return rowResult(ctx, "R12", "needs_you", R12.cannotSign, evidence, fixOf(R12.passkeysFix, passkeys));
  }
  return rowResult(ctx, "R12", "done", R12.canSign(signer.email, signer.credentials), evidence);
}
