import type { HealthCheckId } from "../../obs/health.js";
import { runbookHref, type SelfCode } from "../../rules/selfcodes/index.js";
import { HEALTH_ROW_WORDS } from "../words/install.js";

type CheckId = HealthCheckId;

export interface GuideTarget {
  readonly runbook: string;
  readonly fragment: string;
}

/** Anchored runbook sections for Install and Health check/code guide links. */
export const CHECK_GUIDE_ANCHORS: Readonly<Partial<Record<CheckId, GuideTarget>>> = Object.freeze({
  "steps.budget": { runbook: "R-01", fragment: "whether-steps-fit-their-time-budgets" },
});

export const CODE_GUIDE_ANCHORS: Readonly<Partial<Record<SelfCode, GuideTarget>>> = Object.freeze({
  STEP_NEAR_WALL: { runbook: "R-01", fragment: "whether-steps-fit-their-time-budgets" },
  ADVISORIES_STALE: { runbook: "R-01", fragment: "advisory-knowledge-is-stale" },
  GLOB_BOUNDED: { runbook: "R-01", fragment: "policy-patterns-left-unresolved" },
  GRAPH_BOUNDED: { runbook: "R-01", fragment: "attack-path-search-left-incomplete" },
  EVENT_READ_FLOODED: { runbook: "R-14", fragment: "event-name-flooded-past-its-page-cap" },
  LANE_STALLED: { runbook: "R-14", fragment: "live-event-reader-stalled" },
  TICK_SKIPPED: { runbook: "R-obs-run", fragment: "a-5-minute-scan-missed-its-mark" },
});

function buildGuide(
  target: GuideTarget | undefined,
  fallbackRunbook: string | undefined,
  label: string,
): { readonly text: string; readonly href: string } | null {
  const base = runbookHref(target?.runbook ?? fallbackRunbook) ?? runbookHref("R-01");
  if (base === null) return null;
  const href = target === undefined ? base : `${base}#${target.fragment}`;
  return { text: HEALTH_ROW_WORDS.guide(label), href };
}

export function guideActForCode(
  code: SelfCode,
  fallbackRunbook: string | undefined,
  title: string,
): { readonly text: string; readonly href: string } | null {
  return buildGuide(CODE_GUIDE_ANCHORS[code], fallbackRunbook, title);
}

export function guideActForCheck(
  id: CheckId,
  fallbackRunbook: string | undefined,
  what: string,
): { readonly text: string; readonly href: string } | null {
  return buildGuide(CHECK_GUIDE_ANCHORS[id], fallbackRunbook, what);
}
