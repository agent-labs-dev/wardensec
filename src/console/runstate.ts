import { SCAN_TICK_PERIOD_MS, tickMarkAtOrBefore } from "../model/grid.js";
import { ECS_SCHEDULE_WORDS } from "../model/hosting-words.js";
import type { RunRequest, RunRequestRecord, RunStart } from "../model/run-request.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../model/scan-deadline.js";
import { runRequestExpired } from "../policy/run-requests.js";
import type { ScheduleRead } from "./freshness.js";
import { RUN_NOW_WORDS } from "./words/run-now.js";
import { isoDateTimeWords } from "./words/when.js";

// What happened to a request that a scan start now, read from the scanner's own objects. The button's promise is that
// the request is recorded and signed — never that the run started.

export type RunRequestState =
  // The console wrote the object and no tick has reached it yet. This is all pressing the button ever establishes.
  | "requested"
  // The install's own limits held it: a check answered it as not taken (a run started inside the minimum gap, the day's
  // limit was reached), or, before any check, the gap will still hold at the next one.
  | "blocked"
  // A tick read it and would not take it: the signature, the signer or the shape did not verify.
  | "refused"
  // Its own signed window closed before a check read it.
  | "expired"
  // A tick took it and wrote the start marker. The run has begun and has not yet been seen running or finished.
  | "starting"
  // The marker is there and the cluster confirms a Job of the scan CronJob is active.
  | "running"
  // The run wrote its manifest.
  | "finished"
  | "failed"
  // The marker is there, no Job is active and no manifest was written.
  | "stopped"
  // No tick will fire, so the request will sit until it expires. The console refuses the button in this state rather
  // than accepting a request nothing will pick up.
  | "suspended";

export interface RunRequestView {
  state: RunRequestState;
  // The sentence the card carries. Always says what was observed and where it was observed from.
  sentence: string;
  run_id?: string;
}

export interface RunRequestInput {
  request_id: string;
  // The object the console wrote, when it can still be read; null when it is gone (the retention window passed).
  request: Pick<RunRequest, "actor" | "note" | "created" | "not_after"> | null;
  // The gate's verdict under runs-requested/, when one has been written.
  verdict: RunRequestRecord | null;
  // The start marker of the run the verdict named, when one has been written.
  start: RunStart | null;
  // Whether that run has written its manifest.
  manifest: boolean;
  failed?: boolean;
  // Whether the cluster reports an active Job of the scan CronJob. Null when the console has no Kubernetes reader or
  // the read failed — which is not the same as "no Job", and is never read as one.
  active: boolean | null;
  schedule: ScheduleRead;
  ecs?: boolean;
  now: Date;
  // When the install's minimum gap ends, from the newest run the console can see; null when no run is recent enough to
  // hold one back.
  blocked_until?: number | null;
  min_gap_seconds?: number;
}

function when(iso: string): string {
  return /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}/.test(iso) ? isoDateTimeWords(iso) : iso;
}

const REFUSAL_WORDS: Readonly<Record<string, string>> = {
  foreign_instance: "it was signed for another instance",
  future: "it was dated ahead of the scanner's clock",
  malformed: "the object under console/runs/ was not a request this build can read",
  not_operator: "its signer is not one of the people who approve on this install",
  unknown_credential: "the passkey that signed it is not listed for that operator",
  no_rp_id: "console.signing_hostname is not set, so no signature can verify",
  signature: "its signature did not verify",
};

// The state machine in full.
export function runRequestState(i: RunRequestInput): RunRequestView {
  const verdict = i.verdict;
  const until = i.blocked_until ?? null;
  const gap = i.min_gap_seconds ?? 0;
  if (verdict !== null && verdict.verdict === "refused" && isHeld(verdict.why)) {
    const again = until !== null && until > i.now.getTime() ? when(new Date(until).toISOString()) : null;
    return { state: "blocked", sentence: RUN_NOW_WORDS.held(verdict.why, when(verdict.decided), gap, again) };
  }
  if (verdict !== null && verdict.verdict === "refused") {
    const why = REFUSAL_WORDS[verdict.why ?? ""] ?? "the scanner would not take it";
    return { state: "refused", sentence: `Refused at ${when(verdict.decided)}: ${why}.` };
  }
  if (verdict !== null && verdict.verdict === "expired") {
    return {
      state: "expired",
      sentence: RUN_NOW_WORDS.expired(i.request === null ? null : when(i.request.created), when(verdict.decided)),
    };
  }
  if (verdict !== null && verdict.verdict === "accepted") {
    const view = acceptedView(i, verdict);
    return verdict.served_by === "scheduled" ? { ...view, sentence: `${RUN_NOW_WORDS.served} ${view.sentence}` } : view;
  }

  // No verdict. Either no check has reached it, or none will.
  if (i.schedule.kind === "ok" && i.schedule.suspended) {
    return {
      state: "suspended",
      sentence:
        "The scan schedule is suspended, so no scheduled scan will fire and this request will sit until it expires. " +
        (i.ecs ? ECS_SCHEDULE_WORDS.enable : "Un-suspend the wardensec CronJob."),
    };
  }
  // Past its signed window no check takes it, whatever the gap says.
  if (i.request !== null && runRequestExpired(i.request, i.now)) {
    return { state: "expired", sentence: RUN_NOW_WORDS.lapsed(when(i.request.created)) };
  }
  // The gap only matters when it outlasts the next check: a gap that ends before it leaves the request to be taken.
  const next = tickMarkAtOrBefore(i.now.getTime()) + SCAN_TICK_PERIOD_MS;
  if (until !== null && until > next) {
    return {
      state: "blocked",
      sentence: RUN_NOW_WORDS.gapAhead(when(new Date(until).toISOString()), when(new Date(next).toISOString()), gap),
    };
  }
  return {
    state: "requested",
    sentence: RUN_NOW_WORDS.requested(i.request === null ? null : when(i.request.not_after)),
  };
}

const HELD = ["min_gap", "daily_limit", "uncounted"] as const;
function isHeld(why: string | undefined): why is (typeof HELD)[number] {
  return (HELD as readonly (string | undefined)[]).includes(why);
}

function acceptedView(i: RunRequestInput, verdict: RunRequestRecord): RunRequestView {
  const runId = verdict.run_id ?? "";
  const started = i.start === null ? when(verdict.decided) : when(i.start.started);
  if (i.failed === true) {
    return { state: "failed", sentence: `The requested full scan failed. See run ${runId} below.`, run_id: runId };
  }
  if (i.manifest) {
    return {
      state: "finished",
      sentence: `Run ${runId} started at ${started} and has written its board.`,
      run_id: runId,
    };
  }
  if (Date.parse(i.start?.started ?? verdict.decided) + RUN_ACTIVE_DEADLINE_MS <= i.now.getTime()) {
    return { state: "stopped", sentence: `Run ${runId} left no result. Check its scanner logs.`, run_id: runId };
  }
  if (i.active === true) {
    return { state: "running", sentence: `Run ${runId} started at ${started} and is still running.`, run_id: runId };
  }
  if (i.active === false && i.start !== null) {
    // The one state the console could not express before the start marker existed.
    return {
      state: "stopped",
      sentence: `Run ${runId} started at ${started}, no Job of the scan CronJob is running and it wrote no board: it stopped without finishing.`,
      run_id: runId,
    };
  }
  return {
    state: "starting",
    sentence:
      i.active === null
        ? `Run ${runId} was accepted at ${started}. Its status is unconfirmed because this console cannot see the cluster. Check the job in the cluster.`
        : `Run ${runId} was accepted at ${started} and has not written its board yet.`,
    run_id: runId,
  };
}

// When the install's minimum gap ends after the newest run.
export function blockedUntil(lastStartMs: number | null, minGapSeconds: number): number | null {
  return lastStartMs === null ? null : lastStartMs + minGapSeconds * 1000;
}
