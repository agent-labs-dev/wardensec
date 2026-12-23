import type { ScanCronJob } from "../collectors/k8s/selfcheck.js";
import { scheduleIntervalSeconds } from "../model/cron.js";
import type { AccountId, RegionOrGlobal } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import { TICK_PERIOD_MAX_S, TICK_PERIOD_MIN_S } from "../run/gate.js";
import type { SelfCheckReceipt } from "./receipt.js";

// Setup-mode, "Drifted — the self-check". What catches that is the append-only ledger, which carries `image_digest` per
// run and cannot be rewritten from the cluster.

export const DECLARED_DIGEST = /@sha256:[0-9a-f]{64}$/;

// The manifest's zero digest: a run that never learned what it is executing.
export const UNSTAMPED = `sha256:${"0".repeat(64)}`;

export interface DeploymentInputs {
  hub_account: AccountId;
  home_region: RegionOrGlobal;
  // The scan CronJob as the k8s collector saw it, or null when this run listed no resident cluster.
  cronjob: ScanCronJob | null;
  // The digest of the image this run is executing, off its own pod (Composition.imageDigest).
  image_digest_running: string;
}

export interface DeploymentResult {
  signals: SelfSignal[];
  receipts: SelfCheckReceipt[];
}

const CODE = "SELF_DRIFT" as const;

function receipt(status: SelfCheckReceipt["status"], sentence: string): SelfCheckReceipt {
  return { code: CODE, status, sentence: status === "complete" ? null : sentence };
}

export function declaredDigest(image: string): string | null {
  const m = DECLARED_DIGEST.exec(image);
  return m === null ? null : m[0].slice(1);
}

export function evaluateDeployment(i: DeploymentInputs): DeploymentResult {
  const where = { account: i.hub_account, region: i.home_region };
  if (i.cronjob === null) {
    return {
      signals: [],
      receipts: [
        receipt(
          "unobserved",
          "This run listed no resident cluster, so nothing here says whether the deployment still declares the image Warden is running.",
        ),
      ],
    };
  }
  if (i.cronjob.image === null) {
    return {
      signals: [],
      receipts: [
        receipt(
          "unobserved",
          `The scan CronJob ${i.cronjob.name} named no scanner container this run, so its declared image was not compared with the one this run is executing.`,
        ),
      ],
    };
  }
  const declared = declaredDigest(i.cronjob.image);
  if (declared === null) {
    return {
      signals: [{ code: CODE, ...where, subject: "image_not_pinned", facts: { declared_pinned: false } }],
      receipts: [receipt("complete", "")],
    };
  }
  if (i.image_digest_running === UNSTAMPED) {
    return {
      signals: [],
      receipts: [
        receipt(
          "unobserved",
          "This run did not learn the digest of the image it is executing (its own pod was not readable), so the deployment's declared image was not compared with it.",
        ),
      ],
    };
  }
  if (declared !== i.image_digest_running) {
    return {
      signals: [
        {
          code: CODE,
          ...where,
          subject: "image_declared_vs_running",
          facts: { declared_pinned: true, matches_running: false },
        },
      ],
      receipts: [receipt("complete", "")],
    };
  }
  return { signals: [], receipts: [receipt("complete", "")] };
}

// ---- the tick ----

const TICK_CODE = "TICK_SCHEDULE_UNEXPECTED" as const;

function tickReceipt(status: SelfCheckReceipt["status"], sentence: string): SelfCheckReceipt {
  return { code: TICK_CODE, status, sentence: status === "complete" ? null : sentence };
}

// The scan CronJob's schedule is a tick — the pod decides whether a run is due (src/run/gate.ts) — so the one thing
// worth checking about it is that it is still a tick.
export function evaluateTickSchedule(i: DeploymentInputs): DeploymentResult {
  const where = { account: i.hub_account, region: i.home_region };
  if (i.cronjob === null) {
    return {
      signals: [],
      receipts: [
        tickReceipt(
          "unobserved",
          "This run listed no resident cluster, so nothing here says whether the scan CronJob still fires on a scheduled scan.",
        ),
      ],
    };
  }
  const schedule = i.cronjob.schedule;
  if (schedule === null) {
    return {
      signals: [{ code: TICK_CODE, ...where, subject: "schedule_absent", facts: { schedule_readable: false } }],
      receipts: [tickReceipt("complete", "")],
    };
  }
  const widest = scheduleIntervalSeconds(schedule, new Date(0));
  if (widest === null) {
    return {
      signals: [{ code: TICK_CODE, ...where, subject: "schedule_unreadable", facts: { schedule_readable: false } }],
      receipts: [tickReceipt("complete", "")],
    };
  }
  if (widest < TICK_PERIOD_MIN_S || widest > TICK_PERIOD_MAX_S) {
    return {
      signals: [
        {
          code: TICK_CODE,
          ...where,
          // Too slow is the one that costs a feature; too fast is the one that costs money and audit noise.
          subject: widest > TICK_PERIOD_MAX_S ? "tick_too_slow" : "tick_too_fast",
          facts: {
            schedule_readable: true,
            tick_period_seconds: widest,
            expected_min_seconds: TICK_PERIOD_MIN_S,
            expected_max_seconds: TICK_PERIOD_MAX_S,
          },
        },
      ],
      receipts: [tickReceipt("complete", "")],
    };
  }
  return { signals: [], receipts: [tickReceipt("complete", "")] };
}
