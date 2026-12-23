import { CLOUDTRAIL_EVENTS_RPS } from "../aws/ratelimit.js";
import { LOOKUP_SECONDS_FLOOR } from "../model/config.js";
import { REFRESH_MAX_PER_SCOPE, REFRESH_TABLE, type RefreshApi } from "./refresh.js";

// The throttle budget: how many simulated seconds a profile's calls take in one scope at the rates the scanner plans
// for.

// Keep the original Lambda rate for historical recordings only. It is not a refresh target.
export type BudgetApi =
  | RefreshApi
  | "lambda:GetFunctionConfiguration"
  | "cloudtrail:LookupEvents"
  | "s3:ListBucket"
  | "s3:GetObject";

export const PLANNING_RPS: Readonly<Record<BudgetApi, number>> = Object.freeze({
  "cloudtrail:LookupEvents": CLOUDTRAIL_EVENTS_RPS,
  "iam:GetRole": 10,
  "iam:GetUser": 10,
  "iam:GetPolicy": 10,
  "iam:GetInstanceProfile": 10,
  "s3:GetBucketPolicy": 20,
  "s3:GetAccountPublicAccessBlock": 20,
  "ec2:DescribeSecurityGroups": 20,
  "ec2:DescribeInstances": 20,
  "kms:DescribeKey": 20,
  "lambda:GetFunctionConfiguration": 10,
  "lambda:GetPolicy": 10,
  "lambda:GetRuntimeManagementConfig": 10,
  "lambda:ListFunctionUrlConfigs": 10,
  "secretsmanager:DescribeSecret": 20,
  "eks:DescribeCluster": 5,
  "cloudtrail:GetTrailStatus": 5,
  "rds:DescribeDBInstances": 10,
  // The lane's objects in the install's own bucket.
  "s3:ListBucket": 50,
  "s3:GetObject": 50,
});

// Simulated seconds per scope.
export const SCOPE_BUDGET_S = Object.freeze({ full: LOOKUP_SECONDS_FLOOR, tick: 60 });

export type BudgetProfile = keyof typeof SCOPE_BUDGET_S;

export interface RecordedCalls {
  profile: BudgetProfile;
  scope: string;
  calls: Partial<Record<BudgetApi, number>>;
}

export interface BudgetRow {
  profile: BudgetProfile;
  scope: string;
  seconds: number;
  budget: number;
}

// The calls of one scope taken one after another, each at its API's rate: the serial worst case.
export function simulatedSeconds(calls: Partial<Record<BudgetApi, number>>): number {
  let s = 0;
  for (const [api, count] of Object.entries(calls)) {
    const rps = (PLANNING_RPS as Readonly<Record<string, number>>)[api];
    if (rps === undefined) throw new RangeError(`no planning rate for ${api}`);
    s += (count ?? 0) / rps;
  }
  return Math.round(s * 1000) / 1000;
}

export function throttleBudget(recorded: readonly RecordedCalls[]): { rows: BudgetRow[]; over: BudgetRow[] } {
  const rows = recorded.map((r) => ({
    profile: r.profile,
    scope: r.scope,
    seconds: simulatedSeconds(r.calls),
    budget: SCOPE_BUDGET_S[r.profile],
  }));
  return { rows, over: rows.filter((r) => r.seconds > r.budget) };
}

// The calls one describe makes when each list answers on one page (run/tick-reads.ts): a principal is its read, its
// attached and inline lists (a user also its groups, devices and login profile); a bucket is its five exposure reads.
export const CALLS_PER_DESCRIBE: Readonly<Partial<Record<RefreshApi, number>>> = Object.freeze({
  "iam:GetRole": 3,
  "iam:GetUser": 6,
  "s3:GetBucketPolicy": 5,
});

// A tick that hits its refresh cap in one scope, every describe the costliest the table can make.
export function worstTickScopeSeconds(): number {
  const costliest = Math.max(
    ...[...REFRESH_TABLE.values()].map((r) => (CALLS_PER_DESCRIBE[r.api] ?? 1) / PLANNING_RPS[r.api]),
  );
  return REFRESH_MAX_PER_SCOPE * costliest;
}
