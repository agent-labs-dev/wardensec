import type { RunState } from "../../model/manifest.js";
import type { Case, NowState } from "../model/cases.js";
import type { FailureCopy } from "./failure-copy.js";

export const NOT_READ_LABEL = "Not read" as FailureCopy;

export const STATUS_WORDS = Object.freeze({
  ok: "OK",
  live: "Live",
  not_receiving: "Not yet receiving",
  unavailable: "Unavailable" as FailureCopy,
  whole: "Read in full",
  partly: "Not all read",
  look: "Look",
  failing: "Failing",
  unknown: "Not checked",
  running: "Running",
  not_due: "Not due yet",
  no_list: "No current list",
  following: "Following",
  not_deployed: "Not deployed",
});

/** The state of the account shown above the case and health details. */
export const ACCOUNT_STATUS_WORDS = Object.freeze({
  watching: "Watching",
  suspected: "Suspected",
  under_attack: "Under attack",
  blinded: "Blinded",
  not_watching: "Not watching",
} as const satisfies Record<NowState, string>);

/** The red line above Warden's own state at the foot of the menu, while an attack is open. */
export const activeAttackWords = (cases: number): string => {
  const n = Number.isSafeInteger(cases) && cases > 0 ? cases : 1;
  return `Active attack: ${n} ${n === 1 ? "case" : "cases"}`;
};

/** Case status labels. Blinded is an overlay selected by the caller. */
export const CASE_STATUS_WORDS = Object.freeze({
  active_attack: "Attack in progress",
  suspected: ACCOUNT_STATUS_WORDS.suspected,
  contained: "Contained",
  closed: "Closed",
  blind: ACCOUNT_STATUS_WORDS.blinded,
} as const satisfies Record<Case["status"] | "blind", string>);

/** Run states as displayed in the run history or status feed. */
export const RUN_STATE_WORDS = Object.freeze({
  COMPLETE: "complete",
  PARTIAL: STATUS_WORDS.partly.toLowerCase(),
  DEGRADED: "done with limits",
  FAILED: "failed",
  FAILED_POST: "alerts not delivered",
  STOPPED: "stopped",
  UNFINISHED: "not finished",
  RUNNING: STATUS_WORDS.running.toLowerCase(),
} as const satisfies Record<RunState | "STOPPED" | "UNFINISHED" | "RUNNING", string>);

export function runStateWord(state: string): string | undefined {
  return Object.hasOwn(RUN_STATE_WORDS, state) ? RUN_STATE_WORDS[state as keyof typeof RUN_STATE_WORDS] : undefined;
}

export const EKS_READER_WORDS = Object.freeze({
  read: "Kubernetes API read from Warden's network",
  enrolledReading: "Enrolled and reading",
  enrolledIncomplete: "Enrolled · Kubernetes read incomplete",
  enrolledUnreachable: "Enrolled · endpoint unreachable",
  profileSkipped: "Kubernetes read skipped by scan profile",
  notEnrolled: "Not enrolled · AWS-side only",
  otherAccountAwsOnly: "AWS-side only · another watched account",
  unreachable: "the scanner could not reach the Kubernetes API endpoint",
  public: "public endpoint enabled; scanner read pending",
  restricted: "allow Warden’s address, then verify a scanner read",
  aws: "AWS-side only",
  unavailable: "Watching inside these clusters is not available in this release." as FailureCopy,
  embedded:
    "Defend can protect AWS resources on ECS and EKS. Kubernetes admission, enforcement and runtime sensors require embedded hosting.",
});
export const CASE_READ_WORDS = Object.freeze({
  live: "Live",
  stale: "Stale",
  unread: "Live events could not be verified." as FailureCopy,
  stalled: (at: string) => `Live events stalled since ${at}.`,
  behind: (at: string) => `Latest live-event cycle incomplete at ${at}.`,
});

export const BUILD_LIMIT_WORD = "Not checked by this release";
