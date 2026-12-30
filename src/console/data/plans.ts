// The kernel never reads this table: what a licence turns on is its `features` (licstate.ts).

import { escHtml } from "../../render/escape.js";

/** Plan id to the name the console shows. `community` is retired and still verifies; it reads as Watch. */
export const PLAN_NAMES: Readonly<Record<string, string>> = Object.freeze(
  Object.assign(Object.create(null) as Record<string, string>, {
    watch: "Watch",
    community: "Watch",
    "defend-early": "Defend",
    defend: "Defend",
  }),
);

/** Plain text: whoever draws it escapes it. */
export const planName = (planId: string): string => PLAN_NAMES[planId] ?? planId;

export const planNameHtml = (planId: string): string => escHtml(planName(planId));
