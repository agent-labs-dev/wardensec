import { isAccessDenied, isTimeout, refusalKind } from "../aws.js";
import { AwsCallError } from "../aws-call.js";
import { bundleFailure } from "../bundle.js";
import { clip, evidenceOf, fixOf, installNames, type RowDeps, rowResult, tryLink } from "../context.js";
import { CHECK, REFUSED, ROWS } from "../copy.js";
import { iamRoleUrl } from "../links.js";
import { r01Address } from "./r01-address.js";
import { r03Capabilities } from "./r03-capabilities.js";
import { r04Roles } from "./r04-roles.js";
import { r05Endpoints } from "./r05-endpoints.js";
import { r06Hub } from "./r06-hub.js";
import { r07Accounts } from "./r07-accounts.js";
import { r08Org } from "./r08-org.js";
import { r09Cluster } from "./r09-cluster.js";
import { r09Ecs } from "./r09-ecs.js";
import { r10Slack } from "./r10-slack.js";
import { r11Deploy } from "./r11-deploy.js";
import { r11Ecs } from "./r11-ecs.js";
import { r12People } from "./r12-people.js";
import { r13FirstRun } from "./r13-first-run.js";
import {
  CHECK_BUDGET_MS,
  type CheckResult,
  type CheckStatus,
  type InstallCheck,
  type InstallContext,
  LIMITS,
  recheckSeconds,
  rowAvailableOn,
} from "./types.js";

// The checklist runner. Every row runs at once within its own budget — the caller's, because the responder answers a
// page load and the setup CLI answers a laptop — and a row that overruns is a problem that says it could not check in
// time, never done.

export const ONLY_FINISH_AFTER_DAYS = 14;
const DAY_MS = 86_400_000;

export { LIMITS } from "./types.js";

const STATUSES: ReadonlySet<string> = new Set<CheckStatus>([
  "done",
  "waiting",
  "needs_you",
  "problem",
  "not_needed",
  "waived",
  "unavailable",
]);

export function setupOpenDays(since: Date, now: Date): number {
  return Math.max(0, Math.floor((now.getTime() - since.getTime()) / DAY_MS));
}

export function showsOnlyFinish(since: Date, now: Date): boolean {
  return now.getTime() - since.getTime() > ONLY_FINISH_AFTER_DAYS * DAY_MS;
}

function unavailableOnEcs(check: InstallCheck): InstallCheck {
  return {
    ...check,
    run: async (ctx) => rowResult(ctx, check.id, "unavailable", CHECK.unavailableOnEcs(check.id), []),
  };
}

export function rowChecks(deps: RowDeps): InstallCheck[] {
  const ecs = deps.hosting === "ecs";
  return [
    r01Address(deps),
    r03Capabilities(deps),
    r04Roles(deps),
    r05Endpoints(deps),
    r06Hub(deps),
    r07Accounts(deps),
    r08Org(deps),
    ecs ? r09Ecs(deps) : r09Cluster(deps),
    r10Slack(deps),
    ecs ? r11Ecs(deps) : r11Deploy(deps),
    r12People(deps),
    r13FirstRun(deps),
  ].map((check) => (rowAvailableOn(deps.hosting, check.id) ? check : unavailableOnEcs(check)));
}

// Shapes a secret takes in operational text: Slack tokens, AWS access key ids, OpenRouter and other sk- keys, private
// keys, JWTs and GitHub tokens.
const SECRET_SHAPES: readonly RegExp[] = [
  /xox[abprs]-/i,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\bsk-or-/i,
  /\bsk-[A-Za-z0-9_-]{16,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/,
  /\bgithub_pat_[A-Za-z0-9_]{10,}/,
];

export function withholdSecrets(text: string): string {
  return SECRET_SHAPES.some((re) => re.test(text)) ? CHECK.withheld : text;
}

export function timedOutResult(check: InstallCheck, ctx: InstallContext, budgetMs: number): CheckResult {
  return rowResult(
    ctx,
    check.id,
    "problem",
    CHECK.timedOut(ROWS[check.id].thing, Math.round(budgetMs / 1000)),
    [],
    fixOf(CHECK.timedOutFix),
  );
}

export function failureResult(
  check: InstallCheck,
  ctx: InstallContext,
  deps: RowDeps,
  e: unknown,
  budgetMs: number = CHECK_BUDGET_MS,
): CheckResult {
  const thing = ROWS[check.id].thing;
  if (isTimeout(e)) return timedOutResult(check, ctx, budgetMs);
  // A data file the row reads beside itself did not load.
  const file = bundleFailure(e);
  if (file !== null) {
    return rowResult(ctx, check.id, "problem", CHECK.fileMissing(thing, file.reason), [], fixOf(file.remedy));
  }
  if (isAccessDenied(e)) {
    const named = e.deniedAction ?? `${e.service}:${e.action}`;
    const kind = refusalKind(e);
    if (kind === "service") {
      return rowResult(
        ctx,
        check.id,
        "problem",
        REFUSED.service(thing, e.service, e.action, e.code, named),
        [],
        fixOf(REFUSED.serviceFix),
      );
    }
    if (kind === "explicit" && e.deniedBy !== null) {
      return rowResult(
        ctx,
        check.id,
        "problem",
        REFUSED.explicit(thing, e.service, e.action, e.code, e.deniedBy, named),
        [],
        fixOf(REFUSED.explicitFix(e.deniedBy)),
      );
    }
    if (named !== `${e.service}:${e.action}`) {
      return rowResult(
        ctx,
        check.id,
        "problem",
        REFUSED.grantElsewhere(thing, e.service, e.action, e.code, named),
        [],
        fixOf(REFUSED.grantElsewhereFix(named)),
      );
    }
    const role = installNames(ctx, deps.settings)?.roles.install ?? null;
    return rowResult(
      ctx,
      check.id,
      "problem",
      CHECK.denied(thing, e.service, e.action, e.code),
      [],
      fixOf(
        CHECK.deniedFix(role ?? "the setup page's role", e.service, e.action),
        role === null ? undefined : tryLink(() => iamRoleUrl(role)),
      ),
    );
  }
  if (e instanceof AwsCallError) {
    return rowResult(
      ctx,
      check.id,
      "problem",
      CHECK.failed(thing, e.service, e.action, e.code),
      [],
      fixOf(CHECK.failedFix),
    );
  }
  return rowResult(ctx, check.id, "problem", CHECK.unexpected(thing), [], fixOf(CHECK.failedFix));
}

function tidy(check: InstallCheck, result: CheckResult, ctx: InstallContext): CheckResult {
  if (result.id !== check.id || !STATUSES.has(result.status)) {
    return rowResult(ctx, check.id, "problem", CHECK.unexpected(ROWS[check.id].thing), [], fixOf(CHECK.failedFix));
  }
  const out: CheckResult = {
    id: result.id,
    status: result.status,
    summary: clip(withholdSecrets(result.summary), LIMITS.summary),
    evidence: result.evidence
      .slice(0, LIMITS.evidence)
      .map((e) =>
        evidenceOf(clip(withholdSecrets(e.label), LIMITS.label), clip(withholdSecrets(e.value), LIMITS.value), e.link),
      ),
    observedAt: result.observedAt,
  };
  const fix = result.fix ?? (result.status === "problem" ? { text: CHECK.noFix } : undefined);
  if (fix !== undefined) {
    out.fix = fixOf(
      clip(withholdSecrets(fix.text), LIMITS.fix),
      fix.link,
      fix.copy === undefined ? undefined : clip(withholdSecrets(fix.copy), LIMITS.copy),
    );
  }
  if (result.status === "waiting") out.retryAfterSec = recheckSeconds(result.retryAfterSec);
  return out;
}

export async function runCheck(
  check: InstallCheck,
  ctx: InstallContext,
  deps: RowDeps,
  budgetMs: number = CHECK_BUDGET_MS,
): Promise<CheckResult> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const budget = new Promise<CheckResult>((resolve) => {
    timer = setTimeout(() => resolve(timedOutResult(check, ctx, budgetMs)), budgetMs);
  });
  let result: CheckResult;
  try {
    result = await Promise.race([check.run(ctx), budget]);
  } catch (e) {
    result = failureResult(check, ctx, deps, e, budgetMs);
  } finally {
    clearTimeout(timer);
  }
  return tidy(check, result, ctx);
}

// How the hosted page was showing the checklist.
export interface FinishMode {
  onlyFinish: boolean;
  openDays: number;
}

export function runChecklist(
  deps: RowDeps,
  ctx: InstallContext,
  mode: FinishMode,
  budgetMs: number = CHECK_BUDGET_MS,
  addressBudgetMs?: number,
): Promise<CheckResult[]> {
  if (mode.onlyFinish) return Promise.resolve([]);
  return Promise.all(
    rowChecks(deps).map((check) =>
      runCheck(check, ctx, deps, check.id === "R1" ? (addressBudgetMs ?? budgetMs) : budgetMs),
    ),
  );
}
