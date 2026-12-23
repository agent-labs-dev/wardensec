import { PROOF_RUN_ID } from "../../authority/kernel/kinds/proof.js";

// Every name a drill run owns derives from its run id, and every one of them sits under the run's own IAM path. The
// prefix stays clear of `Wardensec-*`, which the organisation guard keeps for the install's own gate, and a new run id
// makes a new caller role: Warden judges a creator by the role behind a session, so a reused name would read as seen.

export const DRILL_PATH_ROOT = "/wd-drill/";
const ACCOUNT = /^\d{12}$/;
const PARTITION = /^aws(?:-cn|-us-gov)?$/;
const REGION = /^[a-z]{2}(?:-gov)?-[a-z]+-\d$/;

/**
 * The Region whose CloudTrail event history holds a partition's IAM and STS events: IAM is global, and its events (and
 * those of STS's global endpoint) are recorded there and nowhere else.
 */
export const GLOBAL_REGION: Readonly<Record<string, string>> = Object.freeze({
  aws: "us-east-1",
  "aws-cn": "cn-north-1",
  "aws-us-gov": "us-gov-west-1",
});

export class DrillNameError extends Error {}

export function checkRun(run: string): string {
  if (!PROOF_RUN_ID.test(run)) throw new DrillNameError("a test run id is 6 to 12 lowercase letters and digits");
  return run;
}

export interface Where {
  readonly partition: string;
  readonly account: string;
  readonly region: string;
}

export function checkWhere(w: Where): Where {
  if (!PARTITION.test(w.partition)) throw new DrillNameError("the partition is aws, aws-cn or aws-us-gov");
  if (!ACCOUNT.test(w.account)) throw new DrillNameError("the account is 12 digits");
  if (!REGION.test(w.region)) throw new DrillNameError("the region is not a region name");
  return w;
}

/** The names of one run. `decoyUser(i)` and `decoyRole(i)` are the only identities a run ever makes. */
export function drillNames(run: string, w: Where) {
  checkRun(run);
  checkWhere(w);
  const path = `${DRILL_PATH_ROOT}${run}/`;
  const iam = `arn:${w.partition}:iam::${w.account}`;
  const two = (i: number): string => String(i).padStart(2, "0");
  const caller = `wd-drill-${run}`;
  const boundary = `wd-drill-${run}-boundary`;
  return Object.freeze({
    run,
    partition: w.partition,
    account: w.account,
    region: w.region,
    path,
    stack: `wd-drill-${run}`,
    /** Every id CloudFormation gives this run's stack starts with this: the stack's ARN up to its unique suffix. */
    stack_id_prefix: `arn:${w.partition}:cloudformation:${w.region}:${w.account}:stack/wd-drill-${run}/`,
    source_identity: `wd-drill-${run}`,
    caller_role: caller,
    caller_role_arn: `${iam}:role${path}${caller}`,
    caller_policy: `wd-drill-${run}-caller`,
    boundary,
    boundary_arn: `${iam}:policy${path}${boundary}`,
    user_arns: `${iam}:user${path}*`,
    role_arns: `${iam}:role${path}*`,
    policy_arns: `${iam}:policy${path}*`,
    session: (i: number): string => `s${two(i)}`,
    decoyUser: (i: number): string => `wd-drill-${run}-u-probe-i${two(i)}`,
    decoyRole: (i: number): string => `wd-drill-${run}-r-probe-i${two(i)}`,
    userArn: (name: string): string => `${iam}:user${path}${name}`,
    roleArn: (name: string): string => `${iam}:role${path}${name}`,
  });
}

export type DrillNames = ReturnType<typeof drillNames>;

/** True only for an id CloudFormation gave this run's own stack (its name, then the unique suffix CloudFormation adds). */
export function isRunStack(n: DrillNames, stackId: string): boolean {
  return (
    stackId.startsWith(n.stack_id_prefix) &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(stackId.slice(n.stack_id_prefix.length))
  );
}

/** True only for an ARN of a user, role or policy under this run's own path, with a plain name after it. */
export function underRun(n: DrillNames, arn: string): boolean {
  for (const base of [n.user_arns, n.role_arns, n.policy_arns]) {
    const prefix = base.slice(0, -1);
    if (arn.startsWith(prefix) && /^[A-Za-z0-9+=,.@_-]{1,64}$/.test(arn.slice(prefix.length))) return true;
  }
  return false;
}
