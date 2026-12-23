import type { z } from "zod";
import type { BehavioralAggregates, EventRecord, KeyedHash } from "../../model/index.js";
import { emptyDailyAggregate, sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-026.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  regionalInput as baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  REGION,
  receipt,
} from "./estate.js";

// V-026 scenarios for src/rules/core/V-026.test.ts and the generated fixtures/rules/V-026/* files. Events are shaped
// as normalise/events.ts emits them (the instance type a token, `enabled` a boolean); every principal is a keyed hash
// derived from a label; the 30-day baseline is a set of daily aggregates on which the compute family drained.
export const RULE_ID = "V-026";
const h = (label: string): KeyedHash => sha256Hex(label).slice(0, 32);
export const TRAINER_H = h("arn:ml-trainer");
export const STOLEN_H = h("arn:stolen-ci-key");
export const OUTSIDER_H = h("arn:outsider");
export const MAILER_H = h("arn:newsletter");
const NOW_MS = Date.parse(NOW);
const DAY_MS = 86_400_000;
export const minutesAgo = (m: number): string => new Date(NOW_MS - m * 60_000).toISOString();
const dayBefore = (n: number): string => new Date(NOW_MS - n * DAY_MS).toISOString().slice(0, 10);

export function call(source: string, name: string, opts: EventOpts = {}): EventRecord {
  return event({
    time: minutesAgo(60),
    source: `${source}.amazonaws.com`,
    name,
    principal_h: STOLEN_H,
    type: "AssumedRole",
    ip_class: "unknown",
    ...opts,
  });
}

export const runInstances = (type: string, opts: EventOpts = {}): EventRecord =>
  call("ec2", "RunInstances", { ...opts, request: { instanceType: type, ...(opts.request ?? {}) } });

// `days` retained days before today with the compute family drained in the account; the trainer launches its GPU
// type in REGION every day, and calls Bedrock.
export function warmCompute(days: number): BehavioralAggregates {
  const daily: BehavioralAggregates["daily"] = {};
  for (let i = days; i >= 1; i--) {
    const day = emptyDailyAggregate();
    day.drained[`${ACCOUNT}|${REGION}|compute`] = 1;
    day.principal_event[`${TRAINER_H}|RunInstances`] = 2;
    day.principal_event[`${TRAINER_H}|CreateTrainingJob`] = 1;
    day.instance_types[`${TRAINER_H}|p4d.24xlarge|${REGION}`] = 2;
    day.bedrock_principals[TRAINER_H] = 5;
    daily[dayBefore(i)] = day;
  }
  return { fingerprint_key_id: "0123456789abcdef", warm_days: days, daily };
}

export function computeHistory(second: string) {
  const first = warmCompute(10);
  const quiet = warmCompute(10);
  for (const date of Object.keys(quiet.daily)) {
    const day = emptyDailyAggregate();
    day.drained[`${ACCOUNT}|${second}|compute`] = 1;
    quiet.daily[date] = day;
  }
  return { [`${ACCOUNT}|${REGION}`]: first, [`${ACCOUNT}|${second}`]: quiet };
}

export function gpuEstate(): Pick<
  RuleCtxInput,
  "events" | "aggregates" | "scoped_history" | "regions_by_account" | "receipts"
> {
  return {
    scoped_history: computeHistory("eu-west-1"),
    regions_by_account: { [ACCOUNT]: [REGION, "eu-west-1"] },
    receipts: [...healthyReceipts(), receipt("cloudtrail-events", { region: "eu-west-1" })],
    aggregates: warmCompute(10),
    events: [
      // A CI key that never launched anything starts GPUs in two regions and asks for a spot fleet.
      runInstances("p4d.24xlarge"),
      runInstances("g5.12xlarge", { region: "eu-west-1" }),
      runInstances("g5.12xlarge", { region: "eu-west-1", error_code: "VcpuLimitExceeded" }),
      call("ec2", "RequestSpotFleet"),
      // The trainer's usual type and region, and a plain instance from anyone: not V-026's.
      runInstances("p4d.24xlarge", { principal_h: TRAINER_H }),
      runInstances("t3.micro"),
      // Auto scaling launching for itself is the group someone configured.
      runInstances("g5.xlarge", { type: "AWSService", principal_h: h("autoscaling") }),
    ],
  };
}

export function aiEstate(): Pick<RuleCtxInput, "events" | "aggregates"> {
  return {
    aggregates: warmCompute(10),
    events: [
      // An outside principal opens model access and removes the invocation log.
      call("bedrock", "PutUseCaseForModelAccess", { principal_h: OUTSIDER_H, in_org: false }),
      call("bedrock", "CreateFoundationModelAgreement", { principal_h: OUTSIDER_H, in_org: false }),
      call("bedrock", "DeleteModelInvocationLoggingConfiguration", { principal_h: OUTSIDER_H, in_org: false }),
      // The trainer has used Bedrock for weeks: its agreement is routine.
      call("bedrock", "CreateFoundationModelAgreement", { principal_h: TRAINER_H }),
      // The trainer's training job is routine; its first notebook is not.
      call("sagemaker", "CreateTrainingJob", { principal_h: TRAINER_H }),
      call("sagemaker", "CreateNotebookInstance", { principal_h: TRAINER_H }),
    ],
  };
}

export function mailEstate(): Pick<RuleCtxInput, "events" | "aggregates"> {
  return {
    // Two days of history: below WARM_DAYS, so the behavioural finding is LEARNING.
    aggregates: warmCompute(2),
    events: [
      call("ses", "PutAccountDetails", { principal_h: MAILER_H, request: { productionAccessEnabled: true } }),
      call("ses", "VerifyDomainIdentity", { principal_h: MAILER_H }),
      // Turning sending off is no hijack.
      call("ses", "UpdateAccountSendingEnabled", { principal_h: STOLEN_H, request: { enabled: false } }),
    ],
  };
}

export interface FixtureFile {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export function v026Fixtures(): FixtureFile[] {
  return [
    {
      path: "fixtures/rules/V-026/pos/gpu-and-fleet-from-a-new-principal.json",
      fixture: {
        name: "a principal that never launched GPUs starts them in two regions and requests a spot fleet",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(gpuEstate()),
        expect: {
          findings: 2,
          severities: { "code=GPU_LAUNCH_NEW": "critical", "code=FLEET_REQUEST_NEW": "high" },
          titles: [TITLES.GPU_LAUNCH_NEW, TITLES.FLEET_REQUEST_NEW],
          facts: [
            { code: "GPU_LAUNCH_NEW", calls: 3, denied: 1, regions: 2, instance_types: 2, learning: false },
            { code: "FLEET_REQUEST_NEW", calls: 1, regions: 1, baseline_days: 10 },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-026/pos/model-access-and-logging-cut.json",
      fixture: {
        name: "an outside principal opens model access and cuts the invocation log; a first notebook is HIGH",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(aiEstate()),
        expect: {
          findings: 3,
          severities: {
            "code=MODEL_ACCESS_NEW": "critical",
            "code=AI_CONTROLS_REMOVED": "critical",
            "code=ML_COMPUTE_NEW": "high",
          },
          titles: [TITLES.MODEL_ACCESS_NEW, TITLES.AI_CONTROLS_REMOVED, TITLES.ML_COMPUTE_NEW],
          facts: [
            { code: "MODEL_ACCESS_NEW", calls: 2, outside_org: true },
            { code: "AI_CONTROLS_REMOVED", calls: 1, outside_org: true },
            { code: "ML_COMPUTE_NEW", calls: 1, outside_org: false },
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-026/pos/mail-sending-learning.json",
      fixture: {
        name: "production mail access and a new domain identity, on two days of history, are LEARNING",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput(mailEstate()),
        expect: {
          findings: 1,
          titles: [TITLES.MAIL_SENDING_NEW],
          facts: [{ code: "MAIL_SENDING_NEW", calls: 2, baseline_days: 2, learning: true }],
        },
      },
    },
    {
      path: "fixtures/rules/V-026/neg/known-launches-services-and-plain-types.json",
      fixture: {
        name: "a principal's usual GPU type and jobs, plain instances and a service's own launches are silent",
        rule_id: RULE_ID,
        kind: "negative",
        input: baseInput({
          aggregates: warmCompute(10),
          events: [
            runInstances("p4d.24xlarge", { principal_h: TRAINER_H }),
            runInstances("t3.micro"),
            runInstances("m7i.large", { region: "eu-west-1" }),
            runInstances("g5.xlarge", { type: "AWSService", principal_h: h("autoscaling") }),
            call("sagemaker", "CreateTrainingJob", { principal_h: TRAINER_H }),
            call("bedrock", "CreateFoundationModelAgreement", { principal_h: TRAINER_H }),
            call("gamelift", "CreateFleet"),
          ],
        }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-026/empty/events-receipt-failed.json",
      fixture: {
        name: "the events collector FAILED: the rule is UNOBSERVED, never clean",
        rule_id: RULE_ID,
        kind: "empty",
        input: baseInput({
          ...gpuEstate(),
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
            receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true },
      },
    },
  ];
}
