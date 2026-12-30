// The Overview's own words: what is open, what changed, the trend and what each card links to.

const n = (k: number, one: string, many: string): string => `${k.toLocaleString("en-US")} ${k === 1 ? one : many}`;

export const OVERVIEW_WORDS = Object.freeze({
  scan_span: (span: string): string => `Full scan ${span}.`,
  needs_link: "What needs a person",
  nothing_open: "Nothing is open. When a scan finds something, the worst of it appears here first.",
  first_run: (found: number): string =>
    `First full scan: ${n(found, "finding", "findings")} found, all new. There is no earlier scan to compare with.`,
  since: (found: number, changed: number, fixed: number): string =>
    `Since the full scan before: ${n(found, "new finding", "new findings")}, ${changed.toLocaleString("en-US")} changed or back, ${fixed.toLocaleString("en-US")} fixed.`,
  worst: (shown: number, all: number, findings: number): string =>
    shown === all
      ? `${n(findings, "open finding", "open findings")} across ${n(all, "problem", "problems")}, worst first.`
      : `${n(findings, "open finding", "open findings")} across ${n(all, "problem", "problems")}. Showing the worst ${shown}.`,
  see_all: (open: number): string => `See all ${n(open, "open finding", "open findings")}`,
  count_labels: Object.freeze({
    cases: "Cases",
    scan: "Full scan",
    checks: "Change checks",
    checks_found: (fresh: number, raised: number): string =>
      `${[
        ...(fresh === 0 ? [] : [`${n(fresh, "finding", "findings")} found since the full scan and not on its list`]),
        ...(raised === 0 ? [] : [`${n(raised, "finding", "findings")} on its list raised to a higher severity`]),
      ].join("; ")}. Counted in the open findings on this page.`,
    checks_link: "See them on Findings",
  }),
  no_runs: "No full scan has finished yet.",
  trend_first: (day: string, next: string | null): string =>
    `First full scan, on ${day}. The trend starts with the next one${next === null ? "" : `, ${next}`}.`,
  trend: (from: number, fromDay: string, to: number, toDay: string, runs: number): string =>
    `Open critical and high findings went from ${from.toLocaleString("en-US")} on ${fromDay} to ${to.toLocaleString("en-US")} on ${toDay}, across ${runs} runs.`,
  trend_max: (max: number): string => `tallest bar ${max.toLocaleString("en-US")}`,
  trend_mixed: "Runs recorded before this release also count Warden's checks on itself.",
  /** Whose findings the Trend counts: each run recorded one total, the provider's alerts in it. */
  trend_population: (provider: string): string =>
    `The Trend counts every open critical and high finding each run recorded, ${provider}'s alerts included; the tiles above count Warden's own apart.`,
  own: (k: number, by: readonly string[]): string =>
    `Scan findings about Warden: ${n(k, "row", "rows")} open (${by.join(", ")}). Excluded from account findings. Live install checks are counted separately.`,
  own_link: "See them on Install",
  partial: "It did not read everything.",
  /** Home and the menu say the state of Warden; Overview only leads to its checks. */
  checks_link: "See what Warden checks about itself",
  caps: (run: string, day: string, all: string | null): string =>
    `Caps: ${run} a run and ${day} a day for the agents' work.${all === null ? "" : ` With Chat and the reserve kept for the most urgent cases, the most the agents can spend is ${all} a day, as Settings › Agents says.`}`,
  footprint_link: "Footprint",
  reads_link: "Every read that did not complete, on the run's page",
  unchecked: (k: number): string =>
    `${n(k, "finding", "findings")} could not be re-checked; ${k === 1 ? "it stays" : "they stay"} as ${k === 1 ? "it was" : "they were"}.`,
  spend_what: "What the AI checks cost in model calls. The install's own AWS running cost is below.",
  install_usd: (usd: string): string => `The install itself costs about ${usd} a month in AWS, at list price.`,
  licence_ends: (days: number, day: string): string => `Your licence ends in ${n(days, "day", "days")}, on ${day}.`,
  licence_link: "Licence",
});
