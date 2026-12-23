import type { InstallInventory, Part } from "../../footprint/record.js";
import { inventoryHosting } from "../../footprint/where.js";
import { type WhyId, whySentence } from "../../footprint/why.js";
import type { CostLine, Footprint } from "../model/cases.js";
import { COST_GROUP_WHY, COST_KIND_PURPOSE, costKindWords, ECS_ENDPOINT_PURPOSE } from "../words/proactive.js";

// What Warden costs: the one cost function and the one money formatter Now and Footprint both draw from, so a
// figure reads the same on every page.

export const DAYS_PER_MONTH = 30.4;

export function money(n: number): string {
  const cents = Math.round(n * 100) / 100;
  return `${cents < 0 ? "-" : ""}$${Math.abs(cents).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

const cents = (n: number): number => Math.round(n * 100) / 100;

export interface CostInput {
  installed?: boolean;
  /** The install inventory's totals (footprint/record.ts), or null when none is written or it could not be read. */
  inventory: { usd_month_fixed: number } | null;
  footprint: Footprint | null;
}

export interface SpendLine {
  ceiling: "day" | "attack";
  today: number;
  limit: number;
  pct: number;
}

export interface HomeCosts {
  // "inventory": a full scan counted every resource. "templates": the live source's lines, priced from the release's
  // templates, which is what the install costs until a full scan has counted it.
  fixed: { usd: number; from: "inventory" | "templates" } | null;
  spend: SpendLine[];
  // The models' month: the last whole days averaged over a month, in code; never the source's own figure.
  month: { usd: number; days: number; sum: number } | null;
  total: number | null;
}

const pct = (today: number, limit: number): number => (limit > 0 ? Math.round((today / limit) * 100) : 100);

/**
 * The install's fixed month from the live lines: the sum of the priced lines as each is shown, so the table always
 * adds up to its own total. A source that prices no line keeps its own total.
 */
export function linesFixed(f: Footprint): number {
  const priced = f.lines.filter((l) => l.usd_month !== null);
  if (priced.length === 0) return cents(f.usd_month_fixed);
  return cents(priced.reduce((sum, l) => sum + cents(l.usd_month ?? 0), 0));
}

export function homeCosts(i: CostInput): HomeCosts {
  const estimate =
    i.footprint !== null &&
    (i.footprint.usd_month_fixed > 0 ||
      i.footprint.lines.some((line) => line.place !== "bedrock" && line.usd_month !== null))
      ? linesFixed(i.footprint)
      : null;
  const fixed =
    i.inventory !== null && Number.isFinite(i.inventory.usd_month_fixed)
      ? { usd: cents(i.inventory.usd_month_fixed), from: "inventory" as const }
      : estimate !== null
        ? { usd: estimate, from: "templates" as const }
        : null;
  const m = i.installed ? undefined : i.footprint?.models;
  const spend: SpendLine[] =
    m === undefined
      ? []
      : [
          { ceiling: "day", today: m.today_usd, limit: m.ceiling_day_usd, pct: pct(m.today_usd, m.ceiling_day_usd) },
          {
            ceiling: "attack",
            today: m.today_usd,
            limit: m.attack_ceiling_day_usd,
            pct: pct(m.today_usd, m.attack_ceiling_day_usd),
          },
        ];
  const days = (m?.last_7_days_usd ?? []).slice(-7);
  const sum = cents(days.reduce((a, b) => a + b, 0));
  const month = days.length === 0 ? null : { usd: cents((sum / days.length) * DAYS_PER_MONTH), days: days.length, sum };
  return {
    fixed,
    spend,
    month,
    total: fixed !== null && month !== null ? cents(fixed.usd + month.usd) : null,
  };
}

export function fixedWords(fixed: NonNullable<HomeCosts["fixed"]>): string {
  return fixed.from === "inventory"
    ? `${money(fixed.usd)} for the install at list price, from the resources the last full scan counted.`
    : `${money(fixed.usd)} for the install at list price, estimated from the release's templates until the first full scan counts every resource.`;
}

export function monthWords(month: NonNullable<HomeCosts["month"]>): string {
  return `${money(month.usd)} a month for AI: the last ${month.days} ${month.days === 1 ? "day" : "days"} (${money(month.sum)}) averaged over a month.`;
}

/**
 * "AI today: $3.86 of the $15.00 daily cap. While a case is open, up to $45.00 a day.": the second figure is the whole
 * day's ceiling while a case is open, the daily cap plus the attack reserve (run/live-snapshot.ts). A cost line carries
 * no attack word (words/plain.ts ATTACK_WORD).
 */
export function spendWords(m: Footprint["models"]): string {
  return `AI today: ${money(m.today_usd)} of the ${money(m.ceiling_day_usd)} daily cap. While a case is open, up to ${money(m.attack_ceiling_day_usd)} a day.`;
}

const PLACE_OF_PART: Readonly<Partial<Record<Part, CostLine["place"]>>> = {
  base: "hub",
  gate: "hub",
  hub: "hub",
  "hub-global": "hub",
  edge: "edge",
  address: "edge",
  cluster: "cluster",
  chart: "cluster",
  member: "member",
  "member-defend": "member",
  defend: "defend",
  acts: "defend",
  install: "hub",
};

/**
 * What a line's resources are for: their one reason when they share it, else the kind's group sentence. One member's
 * reason never stands for a group whose members differ.
 */
function groupWhy(rs: readonly InstallInventory["rows"][number][], hosting: "ecs" | undefined): string {
  const whys = [...new Set(rs.map((r) => (r.why === null ? r.kind : whySentence(r.why as WhyId, hosting))))];
  if (whys.length === 1) return whys[0] as string;
  if (hosting === "ecs" && rs[0]?.kind === "AWS::EC2::VPCEndpoint") return ECS_ENDPOINT_PURPOSE;
  return COST_KIND_PURPOSE[rs[0]?.kind ?? ""] ?? COST_GROUP_WHY;
}

function groupBasis(rows: readonly InstallInventory["rows"][number][]): string {
  const counts = new Map<string, number>();
  for (const row of rows) counts.set(row.usd_basis, (counts.get(row.usd_basis) ?? 0) + 1);
  const basis = [...counts].map(([price, n]) => (n === 1 ? price : `${n} × ${price}`)).join(" + ");
  return basis.length <= 200 ? basis : "See the inventory for each resource's price.";
}

/**
 * The running-costs table's lines from the inventory: one line per kind of priced resource in each place, largest
 * first, named in plain words. The install card's three dearest are the first three of these same lines.
 */
export function inventoryLines(inv: InstallInventory): CostLine[] {
  type Row = InstallInventory["rows"][number];
  const hosting = inventoryHosting(inv);
  const groups = new Map<string, Row[]>();
  for (const r of inv.rows) {
    if (r.state !== "present" || (r.usd_month ?? 0) <= 0) continue;
    const key = `${PLACE_OF_PART[r.part] ?? "hub"}|${r.kind}`;
    groups.set(key, [...(groups.get(key) ?? []), r]);
  }
  const sum = (rs: readonly Row[]) => cents(rs.reduce((n, r) => n + (r.usd_month ?? 0), 0));
  return [...groups.values()]
    .sort((a, b) => sum(b) - sum(a))
    .slice(0, 79)
    .map((rs, i) => {
      const r = rs[0] as Row;
      return {
        id: `${r.kind.split("::").pop() ?? r.kind}-${i}`
          .toLowerCase()
          .replace(/[^a-z0-9_-]/g, "-")
          .slice(0, 48),
        item: costKindWords(r.kind, rs.length),
        place: PLACE_OF_PART[r.part] ?? "hub",
        why: groupWhy(rs, hosting).slice(0, 300),
        usd_month: sum(rs),
        basis: groupBasis(rs),
      };
    });
}

/** The three dearest of the lines the running-costs table shows, in its order: never a line the table leaves out. */
export function dearest(lines: readonly CostLine[], n = 3): CostLine[] {
  return lines
    .filter((l) => l.usd_month !== null && l.usd_month > 0)
    .map((l, i) => ({ l, i }))
    .sort((a, b) => (b.l.usd_month ?? 0) - (a.l.usd_month ?? 0) || a.i - b.i)
    .slice(0, n)
    .map((x) => x.l);
}
