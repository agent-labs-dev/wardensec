import { type AlertDelivery, PAGER_TEST_RUNBOOK } from "../../notify/alert-delivery.js";
import type { HealthCheckId } from "../../obs/health.js";
import { type SelfCode, selfCodeSpec } from "../../rules/selfcodes/index.js";
import { confirmedPager, pagerEvidence } from "../model/alert-delivery.js";
import { OBSERVED_WORDS } from "../words/install.js";

export type NeedKind = "fail" | "look" | "unknown" | "not_due";
export const NEED_KINDS: readonly NeedKind[] = ["fail", "look", "unknown", "not_due"];

export type NeedBand = "critical" | "high" | "medium" | "low" | "info";

/** One row of Needs a person: one sentence, one action, and since when or first due when, each only when known. */
export interface NeedRow {
  readonly pagerNotice?: boolean;
  readonly command?: string;
  readonly check: HealthCheckId;
  readonly kind: NeedKind;
  readonly text: string;
  readonly act: { readonly text: string; readonly href: string } | null;
  readonly since: string | null;
  readonly due: string | null;
  readonly evidence?: { readonly label: string; readonly at: string } | null;
  readonly code: SelfCode | null;
  readonly band?: NeedBand;
}

// Raised capacity and read bounds: Warden's own limits, listed apart from what needs a person in the accounts.
// Starvation, critical, pager and tamper-grade floods are never own limits.
export const OWN_LIMIT_CODES: ReadonlySet<string> = new Set([
  "EVENT_READ_FLOODED",
  "LANE_FLOODED",
  "GLOB_BOUNDED",
  "NAMEFORM_BOUNDED",
  "GRAPH_BOUNDED",
  "SCAN_BUDGET_TRUNCATED",
  "AGENT_BUDGET_REACHED",
  "CUSTOM_RULE_BUDGET",
  "CUSTOM_WINDOW_FULL",
]);

/** Single classifier for self codes: only non-pager capacity/read limits below high (tamper floods are high). */
export function isOwnLimitCode(code: SelfCode, band?: NeedBand): boolean {
  if (!OWN_LIMIT_CODES.has(code)) return false;
  const spec = selfCodeSpec(code);
  if (spec.channel === "pager") return false;
  const effective = band ?? spec.band[1];
  return effective !== "critical" && effective !== "high";
}

/** Single own-limit classifier shared by headlines, verdict line, action rows, anchors and Self checks tile. */
export function isOwnLimit(r: NeedRow): boolean {
  if (r.kind === "fail") return false;
  if (r.check === "steps.budget" || r.check === "memory") return r.kind === "look";
  return r.code !== null && isOwnLimitCode(r.code, r.band);
}

export const CHECK_ID = /^[a-z][a-z0-9_.-]{0,63}$/;

export function checkAnchorId(check: string): string {
  return `check-${check}`;
}

export function checkAnchorHref(check: string | undefined, fallback = "/install#needs"): string {
  return check !== undefined && CHECK_ID.test(check) ? `/install#${checkAnchorId(check)}` : fallback;
}

// The Pager row Home lists is Install's too, so the Delivery tile's Look always has its row here.
export function pagerRows(delivery: AlertDelivery | null): NeedRow[] {
  // A Pager that cannot page is Health's own failing check, with its own row.
  if (delivery === null || delivery.kind === "cannot_page" || confirmedPager(delivery)) return [];
  const evidence = pagerEvidence(delivery);
  if (delivery.kind === "unread" && evidence === null) return [];
  const none = delivery.kind === "none";
  return [
    {
      pagerNotice: true,
      check: "alarms.pager",
      kind: none ? "fail" : delivery.kind === "unread" ? "unknown" : "look",
      text:
        delivery.kind === "awaiting_defend"
          ? "Pager setup awaits Defend"
          : none
            ? `${delivery.status}. ${delivery.todo}`
            : delivery.kind === "unread"
              ? `${delivery.status}. ${OBSERVED_WORDS.topic_retry}`
              : delivery.status,
      act:
        delivery.kind === "test_needed"
          ? { href: PAGER_TEST_RUNBOOK, text: "Read Pager test steps" }
          : { href: "/settings#alerts", text: "Open alert settings" },
      since: null,
      evidence,
      due: null,
      code: none ? "DEADMAN_UNSUBSCRIBED" : null,
    },
  ];
}

export function installActionRows(
  checks: readonly NeedRow[],
  delivery: AlertDelivery | null,
): { rows: NeedRow[]; limits: NeedRow[] } {
  const pager = pagerRows(delivery);
  return {
    rows: [
      ...pager,
      ...checks.filter(
        (r) => !isOwnLimit(r) && (r.code !== "DEADMAN_UNSUBSCRIBED" || !pager.some((p) => p.code === r.code)),
      ),
    ],
    limits: checks.filter(isOwnLimit),
  };
}

/**
 * Which rendered row owns each check anchor on /install: the first row of the worst kind per check, so an id is never
 * repeated and lands on a failing row whenever one exists for that check.
 */
export function installAnchorOwners(rows: readonly NeedRow[]): ReadonlySet<NeedRow> {
  const best = new Map<HealthCheckId, NeedRow>();
  for (const row of rows) {
    const cur = best.get(row.check);
    if (cur === undefined || NEED_KINDS.indexOf(row.kind) < NEED_KINDS.indexOf(cur.kind)) {
      best.set(row.check, row);
    }
  }
  return new Set(best.values());
}

/**
 * The check id whose anchor /install actually renders for the first actionable check, after /install's own pager
 * replacement and anchor deduplication.
 */
export function installCheckAnchor(
  checks: readonly NeedRow[],
  delivery: AlertDelivery | null = null,
): HealthCheckId | undefined {
  const first = checks.find((r) => r.kind !== "not_due" && !isOwnLimit(r)) ?? checks.find((r) => r.kind !== "not_due");
  if (first === undefined) return undefined;
  const { rows, limits } = installActionRows(checks, delivery);
  const rendered = [...rows, ...limits];
  const owners = installAnchorOwners(rendered);
  const row =
    rendered.find((r) => r === first) ??
    (first.code === null ? undefined : rendered.find((r) => r.code === first.code));
  if (row === undefined) return undefined;
  return rendered.find((r) => r.check === row.check && owners.has(r))?.check;
}
