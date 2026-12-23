import type { RunNotification, RunWebhookV2 } from "../destination.js";

export const BOARD_URL = "https://s3.us-west-2.amazonaws.com/wardensec-state-111122223333-abcdefgh/board.html";
export const RUNBOOKS_URL = "https://runbooks.example.invalid/";

// One notification, the shape a run hands a destination: a summary, some numbers and a link.
export const NOTIFICATION: RunNotification = {
  kind: "digest",
  run_id: "01J8Z5QK7N9M2P4R6T8V0X1Y3Z",
  state: "COMPLETE",
  summary: "3 new, 1 changed, 2 resolved. Nothing critical is open.",
  counts: {
    new: 3,
    changed: 1,
    resolved: 2,
    reopened: 0,
    persisting: 4,
    unobserved: 0,
    suppressed: 1,
    learning: 0,
    shadow: 0,
    open_critical: 0,
    open_high: 2,
    by_severity: { info: 0, low: 0, medium: 4, high: 2, critical: 0 },
  },
  links: [{ label: "Board", url: BOARD_URL }],
};

export const notification = (over: Partial<RunNotification> = {}): RunNotification => ({ ...NOTIFICATION, ...over });

export const CONSOLE_URL = "https://console.example.invalid/";

// One run's webhook body, as the courier composes it from the verified record.
export const WEBHOOK_RUN: RunWebhookV2 = {
  text: `Warden run COMPLETE: 3 new, 1 changed, 2 resolved. ${CONSOLE_URL}runs/01J8Z5QK7N9M2P4R6T8V0X1Y3Z`,
  wardensec: {
    v: 2,
    type: "wardensec.run",
    delivery_id: "d-01J8Z5QK7N9M2P4R",
    target_id: "ops-hook",
    install: { mark: "decoy ash vigil cinder" },
    run: {
      run_id: NOTIFICATION.run_id,
      profile: "full",
      state: "COMPLETE",
      finished: "2026-10-09T07:04:11Z",
      seal: "kindle quiet basalt lantern spark morrow",
    },
    counts: NOTIFICATION.counts,
    summary: NOTIFICATION.summary,
    license: "valid",
    open_alarms: 0,
    links: [{ label: "Run", url: `${CONSOLE_URL}runs/01J8Z5QK7N9M2P4R6T8V0X1Y3Z` }],
  },
};
