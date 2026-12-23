import type { CaseResponseFacts } from "../model/case-response.js";
import { dateTimeWords } from "./when.js";

export function caseTimeWords(at: string, witnessed: boolean): string {
  const ms = Date.parse(at);
  const time = Number.isFinite(ms) ? new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z") : "unknown";
  return witnessed ? `Under attack since ${time}` : `First observed ${time}`;
}

function scanWords(at: string | null): string {
  return at === null ? "this scan (time not recorded)" : `the scan at ${dateTimeWords(Date.parse(at))}`;
}

export function responseSummary(facts: CaseResponseFacts): string {
  if (facts.mode === "unknown") return "No response details were recorded for this scan.";
  if (facts.mode === "defend") {
    switch (facts.state) {
      case "preparing":
        return "Defend is preparing a response plan.";
      case "none":
        return "No response plan was recorded for this scan.";
      case "waiting":
        return `Defend has a verified plan with ${facts.steps} ${facts.steps === 1 ? "step" : "steps"} waiting for an approver to review and sign in the case.`;
      case "recorded":
        return "Defend recorded a response plan for this case.";
    }
  }
  const scan = scanWords(facts.at);
  switch (facts.state) {
    case "empty":
      return `No containment preview is available for ${scan}. The actors and evidence are in the case.`;
    case "unavailable":
      return `Watch preview details from ${scan} are unavailable because the lookup returned no usable preview. Open the case for the actors and evidence.`;
    case "partial":
    case "complete": {
      const count = `${facts.actions} ${facts.actions === 1 ? "action" : "actions"}`;
      const shown = facts.state === "partial" ? `${count} shown, with more actions in the preview` : count;
      return `Watch preview from ${scan}: ${shown}. Watch changed nothing. These actions have not been tested on your accounts, and recovery has not been verified.`;
    }
  }
}
