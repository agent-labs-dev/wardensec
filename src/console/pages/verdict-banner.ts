import { escHtml } from "../../render/escape.js";
import { statusPill } from "../components.js";
import type { ConsoleVerdict, VerdictKind } from "../model/verdict.js";
import { VERDICT_GAPS } from "../words/verdict.js";

function bandClass(kind: VerdictKind): string {
  switch (kind) {
    case "working":
      return "verdict-healthy";
    case "working_with_gaps":
      return "verdict-attention";
    case "action_needed":
      return "verdict-failing";
    case "not_yet_watching":
      return "verdict-unknown";
  }
}

export interface VerdictBannerOptions {
  readonly compact?: boolean;
}

function verdictBadge(v: ConsoleVerdict): string {
  // Never emit .status-pill when the scan board read failed: first-visit guards reserve status-pill for current reads.
  if (v.gaps.some((g) => g.key === "store_read")) {
    return `<span class="pill warn">${escHtml(v.label)}</span>`;
  }
  return statusPill(v.label, v.tone);
}

// Machine alarm names and the state of the alarm itself stay in Health. A recent event alone cannot
// establish that the whole detection path is working again.
function impactOf(gap: ConsoleVerdict["gaps"][number]): string {
  if (gap.key === "alarm") return VERDICT_GAPS.alarm_impact;
  if (gap.impact === VERDICT_GAPS.lane_stalled) return VERDICT_GAPS.lane_stall_impact;
  return gap.impact;
}

function checks(v: ConsoleVerdict, compact: boolean): string {
  const strip = v.strip
    .map(
      (item) =>
        `<a class="verdict-meta" data-strip="${item.key}" href="${escHtml(item.href)}">${escHtml(item.label)}: <b>${escHtml(item.value)}</b></a>`,
    )
    .join(" · ");
  const more = v.gaps
    .slice(1)
    .map((g) => `<p class="verdict-meta" data-verdict-gap="${escHtml(g.key)}">${escHtml(impactOf(g))}</p>`)
    .join("");
  const at = v.asOf === null || compact ? "" : `<p class="verdict-meta">${escHtml(VERDICT_GAPS.as_of(v.asOf))}</p>`;
  return `${at}${more}<div class="verdict-meta" data-verdict-strip>${strip}</div>`;
}

/** One status, its impact and a single next action. Keep detailed checks available without repeating the alert. */
export function shellVerdictStrip(v: ConsoleVerdict, cases = false): string {
  const first = v.gaps[0];
  const cause = first ? impactOf(first) : v.kind === "working" || v.summary === v.label ? "" : v.summary;
  const words = cases && v.liveDetectionDegraded ? VERDICT_GAPS.cases_degraded_quiet(cause) : cause;
  const gap = first ? ` data-verdict-gap="${escHtml(first.key)}"` : "";
  const causeHtml = words === "" ? "" : ` <span class="verdict-strip-cause"${gap}>${escHtml(words)}</span>`;
  const next = v.primaryAction;
  const nextHtml =
    next === null ? "" : ` <a class="verdict-strip-next" href="${escHtml(next.href)}">${escHtml(next.label)}</a>`;
  const title = v.asOf === null ? "" : ` title="${escHtml(VERDICT_GAPS.as_of(v.asOf))}"`;
  return `<div class="shell-verdict-strip" role="status" data-shell-verdict="${v.kind}" data-verdict-label="${escHtml(v.label)}"${title}>${verdictBadge(v)}${causeHtml}${nextHtml}</div>`;
}

export function verdictBanner(v: ConsoleVerdict, opts: VerdictBannerOptions = {}): string {
  const fold = `<details class="verdict-meta"><summary>Checks</summary>${checks(v, opts.compact === true)}</details>`;
  return `<section class="verdict-band ${bandClass(v.kind)}" data-verdict="${v.kind}" aria-label="${escHtml(v.label)}">${shellVerdictStrip(v)}${fold}</section>`;
}

/** Use Install's existing readback fold for the checks. Never add another status badge inside that fold. */
export function mergeVerdictIntoStatus(statusHtml: string, v: ConsoleVerdict): string {
  if (!statusHtml.includes('id="status"')) return statusHtml;
  let out = statusHtml.replace("<section ", `<section data-verdict="${v.kind}" `);
  if (v.kind === "action_needed" || v.kind === "working_with_gaps")
    out = out.replace("verdict-band verdict-healthy", `verdict-band ${bandClass(v.kind)}`);
  const detail = checks(v, true);
  return out.includes("</summary>")
    ? out.replace("</summary>", () => `</summary>${detail}`)
    : out.replace(
        /<\/section>$/,
        () => `<details class="verdict-meta"><summary>Checks</summary>${detail}</details></section>`,
      );
}
