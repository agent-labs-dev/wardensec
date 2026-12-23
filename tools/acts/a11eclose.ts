import { SETUP_PROPOSAL_ESTIMATE_MS, WINDOW_CLOSE_BUDGET_MS } from "../../src/setup/session-budget.js";
import { CLOSE_ACTIONS } from "../../src/setup/step-actions.js";
import type { ActSpec } from "./spec.js";

export const A11eClose: ActSpec = {
  id: "A11eClose",
  title: "Close the install service's bootstrap window",
  kind: "local",
  purpose: "Verify the running workload, narrow the install service and read the closed marker back.",
  actions: CLOSE_ACTIONS,
  needs: ["A11e"],
  because: ["the services must be running before setup gives up bootstrap access"],
  optional: false,
  verifiedBy: "R11",
  typicalMs: SETUP_PROPOSAL_ESTIMATE_MS + 2 * WINDOW_CLOSE_BUDGET_MS,
};
