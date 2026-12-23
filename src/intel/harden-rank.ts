import type { Finding } from "../model/finding.js";
import type { FindingId } from "../model/primitives.js";

// HARDEN's ranking, L1 and pure. The agent may propose; it never orders.

export interface HardenRank {
  readonly jewels: number;
  readonly internet: boolean;
  readonly external_principal: boolean;
  readonly exploit: boolean;
  // The earliest first_seen among the row's findings (ISO); "" when it closes none.
  readonly oldest: string;
}

export interface RankContext {
  // Jewels a finding's subject reaches (the blast radius); absent counts 0.
  readonly jewels?: Readonly<Record<string, number>>;
  // Findings on a subject a confirmed lead or a case names.
  readonly exploited: readonly FindingId[];
}

export const NO_RANK: HardenRank = Object.freeze({
  jewels: 0,
  internet: false,
  external_principal: false,
  exploit: false,
  oldest: "",
});

/** The rank of a row that would close these findings. */
export function rankOf(
  findings: readonly Pick<Finding, "finding_id" | "exposure" | "first_seen">[],
  ctx: RankContext,
): HardenRank {
  if (findings.length === 0) return NO_RANK;
  const exploited = new Set<string>(ctx.exploited);
  let jewels = 0;
  let internet = false;
  let external = false;
  let exploit = false;
  let oldest = "";
  for (const f of findings) {
    jewels = Math.max(jewels, Math.max(0, Math.floor(ctx.jewels?.[f.finding_id] ?? 0)));
    internet ||= f.exposure.internet;
    external ||= f.exposure.external_principal;
    exploit ||= exploited.has(f.finding_id);
    if (oldest === "" || f.first_seen < oldest) oldest = f.first_seen;
  }
  return { jewels, internet, external_principal: external, exploit, oldest };
}

function bool(a: boolean, b: boolean): number {
  return a === b ? 0 : a ? -1 : 1;
}

/** Code's order: jewels, internet, external principal, exploit evidence, age (oldest first), then id. */
export function compareRank(a: HardenRank, b: HardenRank, aId = "", bId = ""): number {
  if (a.jewels !== b.jewels) return b.jewels - a.jewels;
  const exposure = bool(a.internet, b.internet) || bool(a.external_principal, b.external_principal);
  if (exposure !== 0) return exposure;
  const exploit = bool(a.exploit, b.exploit);
  if (exploit !== 0) return exploit;
  if (a.oldest !== b.oldest) {
    if (a.oldest === "") return 1;
    if (b.oldest === "") return -1;
    return a.oldest < b.oldest ? -1 : 1;
  }
  return aId < bId ? -1 : aId > bId ? 1 : 0;
}

/** Rows in code's order; the input is not changed. */
export function rankRows<T extends { readonly id: string; readonly rank: HardenRank }>(rows: readonly T[]): T[] {
  return [...rows].sort((a, b) => compareRank(a.rank, b.rank, a.id, b.id));
}
