// What turning each blind spot off costs, said in plain words with the price from src/setup/cost.ts (V-050).

import { VULN_PRICES as PRICES } from "./prices.js";

export const FIX_KEYS = [
  "inspector_ec2",
  "inspector_ecr",
  "inspector_lambda",
  "ecr_scanning",
  "pull_through_cache",
  "ssm_agent",
  "inspector_coverage",
  "fresh_inventory",
  "restore_sight",
  "review_filter",
] as const;
export type FixKey = (typeof FIX_KEYS)[number];

export interface Fix {
  key: FixKey;
  /** What one unit is, for the count in the sentence. */
  unit: "instance" | "image" | "function" | "resource" | "match";
  /** USD a month per unit, 0 where the fix is free. */
  month_usd: number;
  /** USD once per unit (an image's first scan), 0 where none. */
  once_usd: number;
  /** The instruction, without a price. */
  text: string;
}

const FIXES: Readonly<Record<FixKey, Omit<Fix, "key">>> = {
  inspector_ec2: {
    unit: "instance",
    month_usd: PRICES.inspectorEc2InstanceMonth,
    once_usd: 0,
    text: "Turn on Amazon Inspector for EC2 in this region.",
  },
  inspector_ecr: {
    unit: "image",
    month_usd: 0,
    once_usd: PRICES.inspectorEcrImageFirstScan,
    text: "Turn on Amazon Inspector for container images in this region; each image is scanned once, then again when it changes.",
  },
  inspector_lambda: {
    unit: "function",
    month_usd: PRICES.inspectorLambdaFunctionMonth,
    once_usd: 0,
    text: "Turn on Amazon Inspector for Lambda in this region; code scanning is a further charge per function.",
  },
  ecr_scanning: {
    unit: "image",
    month_usd: 0,
    once_usd: 0,
    text: "Turn on basic scanning for these repositories, or enhanced scanning through Amazon Inspector.",
  },
  pull_through_cache: {
    unit: "image",
    month_usd: 0,
    once_usd: 0,
    text: "Pull these images through an ECR pull-through cache in this account, so a scanner can read them.",
  },
  ssm_agent: {
    unit: "instance",
    month_usd: 0,
    once_usd: 0,
    text: "Install the Systems Manager agent on these instances, or turn on Default Host Management Configuration for the account.",
  },
  inspector_coverage: {
    unit: "resource",
    month_usd: 0,
    once_usd: 0,
    text: "Fix what Inspector reports as the reason these resources are not scanned.",
  },
  fresh_inventory: {
    unit: "resource",
    month_usd: 0,
    once_usd: 0,
    text: "Find out why the inventory has not been refreshed in a week: the agent, the schedule or a permission.",
  },
  restore_sight: {
    unit: "match",
    month_usd: 0,
    once_usd: 0,
    text: "Restore the read that stopped, or close the finding by hand once the fix is confirmed.",
  },
  review_filter: {
    unit: "resource",
    month_usd: 0,
    once_usd: 0,
    text: "Review the Inspector filter that suppresses findings on running resources; remove it if nobody can say why it is there.",
  },
};

export function fixOf(key: FixKey): Fix {
  return { key, ...FIXES[key] };
}

const cents = (n: number): number => Math.round(n * 100) / 100;

/** What the fix costs for `count` resources: the monthly and the one-time part, rounded to cents. */
export function priceOf(key: FixKey, count: number): { month_usd: number; once_usd: number } {
  const f = FIXES[key];
  return { month_usd: cents(f.month_usd * count), once_usd: cents(f.once_usd * count) };
}

/** The sentence a page shows: the instruction, then what it costs for this many resources, or that it is free. */
export function fixSentence(key: FixKey, count: number): string {
  const f = fixOf(key);
  const p = priceOf(key, count);
  const n = `${count} ${f.unit}${count === 1 ? "" : "s"}`;
  if (p.month_usd > 0) return `${f.text} About USD ${p.month_usd.toFixed(2)} a month for ${n}.`;
  if (p.once_usd > 0) return `${f.text} About USD ${p.once_usd.toFixed(2)} once for ${n}.`;
  return `${f.text} No charge.`;
}
