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

/** The table's name for a known id, the escaped id for any other. */
export function planNameHtml(planId: string): string {
  return Object.hasOwn(PLAN_NAMES, planId) ? (PLAN_NAMES[planId] as string) : escHtml(planId);
}
