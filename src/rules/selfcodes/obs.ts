import type { DeclaredSelfCodeSpec } from "./index.js";

// The observability area: codes about Warden's own telemetry, its delivery and its plane. Only observability codes
// live here, each written in this file (tools/hot-files.test.ts).
export const OBS_CODES = {
  // ---- The run's own records and limits: runbooks/R-obs-run.md ----

  // A sealed run record without its telemetry, counters or facts, or two after-lists missing in a row.
  TELEMETRY_MISSING: {
    band: ["low", "medium"],
    degrades: true,
    title: "A run's telemetry record is missing",
    runbook: "R-obs-run",
    channel: "notice",
  },
  // A counters file whose prev_sha256 does not match the file before it, or whose predecessor is gone.
  COUNTERS_BROKEN: {
    band: ["medium", "medium"],
    degrades: true,
    title: "The run counters chain is broken",
    runbook: "R-obs-run",
    channel: "notice",
  },
  // A step over `steps.budget.near` of its wall in 2 of the last 3 runs.
  STEP_NEAR_WALL: {
    band: ["low", "low"],
    degrades: false,
    title: "A run step is close to its time limit",
    runbook: "R-obs-run",
    channel: "notice",
  },
  // Heap or RSS peak over `memory.attention` of its limit in 2 of the last 3 runs; medium at `memory.fail`.
  MEMORY_NEAR_LIMIT: {
    band: ["low", "medium"],
    degrades: false,
    title: "The scanner is close to its memory limit",
    runbook: "R-obs-run",
    channel: "notice",
  },
  // Today's model spend over `model.spend.day_cap` of the day cap.
  SPEND_DAY_HIGH: {
    band: ["low", "low"],
    degrades: false,
    title: "Today's model spend is close to the day cap",
    runbook: "R-obs-run",
    channel: "notice",
  },
  // A service level burning its error budget faster than `slo.burn.rate`; the subject is the SLO id.
  SLO_BURN: {
    band: ["medium", "medium"],
    degrades: false,
    title: "A service level is burning its budget",
    runbook: "R-obs-run",
    channel: "notice",
  },
  // A 5-minute mark whose tick did not start within two minutes (src/run/tick.ts).
  TICK_SKIPPED: {
    band: ["medium", "medium"],
    degrades: true,
    title: "A 5-minute scan missed its mark",
    runbook: "R-obs-run",
    channel: "notice",
  },
  // A sweep that ran past its next start.
  SWEEP_OVERRUN: {
    band: ["medium", "high"],
    degrades: true,
    title: "The full scheduled check ran past its next start",
    runbook: "R-obs-run",
    channel: "notice",
  },

  // ---- What Warden stopped seeing: runbooks/R-obs-sight.md ----

  // An event family `unobserved` in `coverage.families.streak` consecutive full runs.
  FAMILY_UNOBSERVED_STREAK: {
    band: ["high", "high"],
    degrades: true,
    title: "An event family has gone unobserved for several runs",
    runbook: "R-obs-sight",
    channel: "page",
  },
  // A high or critical finding closed as `lost_sight`: it went away because Warden stopped reading it.
  FINDING_LOST_SIGHT: {
    band: ["high", "high"],
    degrades: true,
    title: "A high finding closed because Warden stopped reading it",
    runbook: "R-obs-sight",
    channel: "page",
  },

  // ---- The analytics Warden keeps about itself: runbooks/R-obs-analytics.md ----

  // A closed day or month with no rollup, or a rollup marked incomplete or unsealed. Never a run state.
  ANALYTICS_GAP: {
    band: ["low", "low"],
    degrades: false,
    title: "An analytics rollup is missing or incomplete",
    runbook: "R-obs-analytics",
    channel: "notice",
  },

  // ---- The observability plane: runbooks/R-obs-plane.md ----

  // A filter, an alarm or the notice topic differs from the release.
  OBSERVE_ALARM_DRIFT: {
    band: ["medium", "medium"],
    degrades: true,
    title: "A Warden alarm or filter differs from the release",
    runbook: "R-obs-plane",
    channel: "page",
  },
  // No confirmed subscriber on wardensec-notice.
  NOTICE_UNSUBSCRIBED: {
    band: ["low", "low"],
    degrades: true,
    title: "Nobody is subscribed to the notice topic",
    runbook: "R-obs-plane",
    channel: "notice",
  },
  // A metric stream or an observability link exports the Warden namespaces; subject `stream` or `link`.
  OBS_METRICS_FORWARDED: {
    band: ["low", "low"],
    degrades: false,
    title: "Warden's metrics are forwarded out of the account",
    runbook: "R-obs-plane",
    channel: "notice",
  },
  // The metrics pod exists and is not ready, or its scrape receipts stopped.
  OBS_ENDPOINT_DOWN: {
    band: ["low", "low"],
    degrades: false,
    title: "The metrics endpoint is down",
    runbook: "R-obs-plane",
    channel: "notice",
  },
  // A scrape receipt written outside its window: a tamper signal.
  OBS_RECEIPT_EARLY: {
    band: ["high", "high"],
    degrades: true,
    title: "A scrape receipt was written outside its window",
    runbook: "R-obs-plane",
    channel: "page",
  },
  // A registered scraper token has not scraped for `obs.scrape.silence`; medium after `obs.scrape.escalate`.
  METRICS_UNSCRAPED: {
    band: ["low", "medium"],
    degrades: false,
    title: "A registered scraper has stopped scraping",
    runbook: "R-obs-plane",
    channel: "notice",
  },
  // The break-glass log level is set. It sets obs.log_override and fails the `log.override` integrity check.
  LOG_OVERRIDE: {
    band: ["high", "high"],
    degrades: true,
    title: "The break-glass log level is set",
    runbook: "R-obs-plane",
    channel: "pager",
  },
  // A label value outside its closed domain was folded to `other`.
  LABEL_REFUSED: {
    band: ["info", "info"],
    degrades: false,
    title: "A metric label value was folded to other",
    runbook: "R-obs-plane",
    channel: "page",
  },

  // ---- Exports: runbooks/R-obs-export.md ----

  // An enabled sink failed; the subject is the sink. Medium after `export.failing.escalate_runs` runs.
  EXPORT_FAILING: {
    band: ["low", "medium"],
    degrades: true,
    title: "An export sink is failing",
    runbook: "R-obs-export",
    channel: "notice",
  },
  // An enabled sink's backlog is older than `export.lag.intervals` intervals.
  EXPORT_STALLED: {
    band: ["medium", "medium"],
    degrades: true,
    title: "An export sink's backlog has stalled",
    runbook: "R-obs-export",
    channel: "notice",
  },
  // A delivery receipt's hash differs from the sealed outbox.
  EXPORT_TAMPERED: {
    band: ["medium", "medium"],
    degrades: true,
    title: "What an export sent differs from the sealed outbox",
    runbook: "R-obs-export",
    channel: "page",
  },
  // A Security Hub provider field or a bus event that Warden did not send.
  EXPORT_FORGED: {
    band: ["high", "high"],
    degrades: true,
    title: "Something published a finding or event as Warden",
    runbook: "R-obs-export",
    channel: "page",
  },
  // A default-bus rule forwards Security Hub imports outside the account.
  EXPORT_FANOUT: {
    band: ["info", "info"],
    degrades: false,
    title: "Security Hub imports are forwarded outside the account",
    runbook: "R-obs-export",
    channel: "page",
  },

  // ---- Delivery: runbooks/R-obs-notify.md. Raised from the push step's delivery book (src/notify/delivery.ts). ----

  // A target the round has sent to has received nothing for 24 hours; the subject is the target id.
  REPORT_UNDELIVERED: {
    band: ["high", "high"],
    degrades: true,
    title: "A delivery target has received nothing for 24 hours",
    runbook: "R-obs-notify",
    channel: "page",
  },
  // A report the push step did not send as built: the gate withheld it (the withheld message went in its place), the
  // target was refused, or its retries ran out after 24 hours.
  REPORT_WITHHELD: {
    band: ["high", "high"],
    degrades: true,
    title: "A report was not sent as built",
    runbook: "R-obs-notify",
    channel: "page",
  },
} as const satisfies Record<string, DeclaredSelfCodeSpec>;
