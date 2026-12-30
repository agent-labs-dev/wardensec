import { z } from "zod";
import { AwsError } from "../awslite/http.js";
import {
  CONFIRM_TOKEN,
  CONFIRM_TOPIC_NAME,
  confirmTopicArn,
  GLOBAL_PAGER_TOPIC_NAME,
  NOTICE_TOPIC_NAME,
  PAGER_TOPIC_NAME,
} from "../cli/defend-confirm.js";
import { formatStop, type Stop } from "../cli/stop-format.js";
import { AWS_RETRY, AwsCallError, callAllListed, isTransient } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import { recordedReleaseCommand, releaseCommand, shortCommand } from "../release/command.js";
import { ACT } from "./act-record.js";
import { readClosingAdmission } from "./admission.js";
import { type Answers, alertEmailOf, noticeEmailOf, ownerEmailOf } from "./answers.js";
import type { SetupAws } from "./aws.js";
import { type AwsFailureClass, awsFailureClass, awsReadFailure } from "./aws-failure-words.js";
import { raiseSetupRefusal } from "./refusal.js";
import { classifyExpiry } from "./session.js";
import { describeEachResource, describeOneStack } from "./stack-reads.js";

const Listed = z.object({
  Subscriptions: z
    .array(
      z.object({
        SubscriptionArn: z.string(),
        Protocol: z.string(),
        Endpoint: z.string(),
      }),
    )
    .optional(),
});

const SUBSCRIPTION_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

export type AlertTopicName =
  | typeof PAGER_TOPIC_NAME
  | typeof NOTICE_TOPIC_NAME
  | typeof GLOBAL_PAGER_TOPIC_NAME
  | typeof CONFIRM_TOPIC_NAME;

export type AlertRouteState = "confirmed" | "pending" | "mismatch" | "read_failed";

export const ALERT_STEPS: ReadonlySet<string> = new Set([ACT.bootstrap, ACT.hub, ACT.watchers]);

export const DEFEND_ALERT_GATE_ACTS: ReadonlySet<string> = new Set([ACT.defend, ACT.defendHands, ACT.defendClusters]);

export const ALERT_TOPIC_PURPOSE: Readonly<Record<AlertTopicName, string>> = Object.freeze({
  [PAGER_TOPIC_NAME]: "Warden alarms and Defend results",
  [NOTICE_TOPIC_NAME]: "Warden notices and subscription loss warnings",
  [GLOBAL_PAGER_TOPIC_NAME]: "Warden global alarms",
  [CONFIRM_TOPIC_NAME]: "Defend second-reading confirmations",
});

export interface AlertRouteDependency {
  readonly createdBy: string;
  readonly regionScope: "home" | "global";
  readonly independentActs: readonly string[];
  readonly dependentSafetyGates: readonly string[];
}

// The alert dependency map: Watch acts wire topic ARNs only and continue while delivery is pending or unread; the
// workload start waits at the run's one checkpoint (ALERT_DEPENDENCY_GRAPH); Defend channel-opening acts require
// verified confirmed delivery before opening a write path.
export const ALERT_ROUTE_DEPENDENCIES: Readonly<Record<AlertTopicName, AlertRouteDependency>> = Object.freeze({
  [PAGER_TOPIC_NAME]: {
    createdBy: ACT.bootstrap,
    regionScope: "home",
    independentActs: [
      ACT.stock,
      ACT.capabilities,
      ACT.cluster,
      ACT.ecsNetwork,
      ACT.hub,
      ACT.newCode,
      ACT.gateLearnsHub,
      ACT.watchers,
      ACT.address,
      "A09",
      ACT.frontDoor,
      "A10b",
      ACT.genesis,
      ACT.organisation,
      ACT.firstRun,
      ACT.newGeneration,
    ],
    dependentSafetyGates: [ACT.defend, ACT.defendHands, ACT.defendClusters],
  },
  [NOTICE_TOPIC_NAME]: {
    createdBy: ACT.hub,
    regionScope: "home",
    independentActs: [
      ACT.newCode,
      ACT.gateLearnsHub,
      ACT.watchers,
      ACT.address,
      "A09",
      ACT.frontDoor,
      "A10b",
      ACT.genesis,
      ACT.organisation,
      ACT.firstRun,
      ACT.newGeneration,
    ],
    dependentSafetyGates: [],
  },
  [GLOBAL_PAGER_TOPIC_NAME]: {
    createdBy: ACT.watchers,
    regionScope: "global",
    independentActs: [
      ACT.address,
      "A09",
      ACT.frontDoor,
      "A10b",
      ACT.genesis,
      ACT.organisation,
      ACT.firstRun,
      ACT.newGeneration,
    ],
    dependentSafetyGates: [],
  },
  [CONFIRM_TOPIC_NAME]: {
    createdBy: ACT.defend,
    regionScope: "home",
    independentActs: [],
    dependentSafetyGates: [ACT.defend, ACT.defendHands, ACT.defendClusters],
  },
});

export function requiresConfirmedAlertDelivery(actId?: string): boolean {
  return actId !== undefined && DEFEND_ALERT_GATE_ACTS.has(actId);
}

/** True when R6 only reported an unconfirmed pager subscription or an unread SNS subscription listing. */
export function isDeferredAlertReadReason(why: string): boolean {
  return (
    why.includes("has no confirmed subscription, so nobody receives Warden's alerts.") ||
    why.includes("sns:ListSubscriptionsByTopic")
  );
}

export interface AlertObserveRetryPolicy {
  readonly baseMs: number;
  readonly capMs: number;
  readonly maxAttempts: number;
  readonly budgetMs: number;
}

export const ALERT_OBSERVE_RETRY: AlertObserveRetryPolicy = Object.freeze({
  baseMs: 250,
  capMs: 4_000,
  maxAttempts: 4,
  budgetMs: 15_000,
});

export interface AlertRouteLastKnown {
  readonly state: AlertRouteState;
  readonly observedAt: string;
}

export type AlertRouteCache = Map<AlertTopicName, AlertRouteLastKnown>;

export interface AlertRouteTarget {
  readonly topic: AlertTopicName;
  readonly region: string;
  readonly recipients: readonly string[];
  readonly step?: string;
  readonly lastKnown?: AlertRouteLastKnown;
}

export interface AlertRouteObservation {
  readonly state: AlertRouteState;
  readonly topic: AlertTopicName;
  readonly region: string;
  readonly destination: string;
  readonly recipients: readonly string[];
  readonly observedAt: string;
  readonly command: string | null;
  readonly line: string;
  readonly confirmedCount?: number;
  readonly pendingCount?: number;
  readonly pendingRecipients?: readonly string[];
  readonly mismatchedRecipients?: readonly string[];
  readonly errorClass?: AwsFailureClass;
  readonly errorCode?: string;
  readonly attempts?: number;
  readonly lastKnownState?: AlertRouteState;
  readonly lastKnownAgeSec?: number;
}

export interface ObserveAlertRoutesDeps {
  readonly at: { readonly partition: string; readonly region: string; readonly account: string };
  readonly aws: SetupAws | ((region: string) => SetupAws);
  readonly release?: string;
  readonly retryCommand?: string;
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly deadlineMs?: number;
  readonly retry?: Partial<AlertObserveRetryPolicy>;
  readonly cache?: AlertRouteCache;
}

export type SetupAlertAnswers = Pick<Answers, "alertEmail" | "noticeEmail" | "firstOperatorEmail">;

export interface SetupAlertRouteInput extends ObserveAlertRoutesDeps {
  readonly step: string;
  readonly answers: SetupAlertAnswers;
}

export function pinnedAlertsConfirmCommand(release?: string): string {
  return release !== undefined && !release.startsWith("<")
    ? recordedReleaseCommand("alerts", "confirm", [], release)
    : shortCommand("alerts", "confirm");
}

export function pinnedAlertRetryCommand(release?: string, retryCommand?: string): string {
  if (retryCommand !== undefined) return retryCommand;
  return release !== undefined && !release.startsWith("<")
    ? releaseCommand("setup", "plan", [], release)
    : shortCommand("setup", "plan");
}

function dedupeRecipients(addresses: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of addresses) {
    const trimmed = raw.trim();
    if (trimmed === "") continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

export function topicForAlertStep(step: string): AlertTopicName {
  return step === ACT.bootstrap
    ? PAGER_TOPIC_NAME
    : step === ACT.hub
      ? NOTICE_TOPIC_NAME
      : step === ACT.defend || step === ACT.defendHands || step === ACT.defendClusters
        ? CONFIRM_TOPIC_NAME
        : GLOBAL_PAGER_TOPIC_NAME;
}

export function alertTargetForStep(
  step: string,
  at: { readonly region: string },
  answers: SetupAlertAnswers,
  cache?: ReadonlyMap<AlertTopicName, AlertRouteLastKnown>,
): AlertRouteTarget {
  const topic = topicForAlertStep(step);
  const region = topic === GLOBAL_PAGER_TOPIC_NAME ? GLOBAL_REGION : at.region;
  const recipients =
    topic === NOTICE_TOPIC_NAME
      ? dedupeRecipients([ownerEmailOf(answers), noticeEmailOf(answers)])
      : topic === CONFIRM_TOPIC_NAME
        ? dedupeRecipients([ownerEmailOf(answers)])
        : dedupeRecipients([alertEmailOf(answers)]);
  const lastKnown = cache?.get(topic);
  return {
    topic,
    region,
    recipients,
    step,
    ...(lastKnown === undefined ? {} : { lastKnown }),
  };
}

export function setupAlertTargets(
  at: { readonly region: string },
  answers: SetupAlertAnswers,
  cache?: ReadonlyMap<AlertTopicName, AlertRouteLastKnown>,
): readonly AlertRouteTarget[] {
  return [...ALERT_STEPS].map((step) => alertTargetForStep(step, at, answers, cache));
}

export function defendAlertTargets(
  at: { readonly region: string },
  answers: SetupAlertAnswers,
  cache?: ReadonlyMap<AlertTopicName, AlertRouteLastKnown>,
): readonly AlertRouteTarget[] {
  const pager = alertTargetForStep(ACT.bootstrap, at, answers, cache);
  const confirm = alertTargetForStep(ACT.defend, at, answers, cache);
  return [pager, confirm];
}

function isConfirmedForTopic(sub: { SubscriptionArn: string }, arn: string): boolean {
  return sub.SubscriptionArn.startsWith(`${arn}:`) && SUBSCRIPTION_ID.test(sub.SubscriptionArn.slice(arn.length + 1));
}

function classifyReadError(err: unknown): {
  readonly errorClass: AwsFailureClass;
  readonly errorCode: string;
  readonly retryable: boolean;
  readonly doorAttempts: number;
} {
  if (err instanceof AwsCallError) {
    const errorClass = awsFailureClass(err);
    const retryable =
      (errorClass === "temporary" || isTransient(err.code, err.httpStatus)) && err.attempts < AWS_RETRY.maxAttempts;
    return { errorClass, errorCode: err.code, retryable, doorAttempts: err.attempts };
  }
  if (typeof err === "object" && err !== null) {
    const e = err as { name?: unknown; code?: unknown; $metadata?: { httpStatusCode?: unknown } };
    const rawCode =
      typeof e.name === "string" && e.name !== "Error" && /^[A-Za-z0-9_.-]{1,64}$/.test(e.name)
        ? e.name
        : typeof e.code === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(e.code)
          ? e.code
          : "Error";
    const status = e.$metadata?.httpStatusCode;
    const httpStatus = typeof status === "number" && Number.isInteger(status) ? status : null;
    const synthetic = new AwsCallError("sns", "ListSubscriptionsByTopic", rawCode, httpStatus);
    const errorClass = awsFailureClass(synthetic);
    return {
      errorClass,
      errorCode: rawCode,
      retryable: errorClass === "temporary" || isTransient(rawCode, httpStatus),
      doorAttempts: 1,
    };
  }
  return { errorClass: "unknown", errorCode: "Error", retryable: false, doorAttempts: 1 };
}

function lastKnownAge(lastKnown: AlertRouteLastKnown | undefined, nowMs: number): number | undefined {
  if (lastKnown === undefined) return undefined;
  const parsed = Date.parse(lastKnown.observedAt);
  return Number.isFinite(parsed) ? Math.max(0, Math.round((nowMs - parsed) / 1000)) : undefined;
}

async function observeOneRoute(deps: ObserveAlertRoutesDeps, target: AlertRouteTarget): Promise<AlertRouteObservation> {
  const recipients = dedupeRecipients(target.recipients);
  const destination = recipients.join(", ");
  const arn = confirmTopicArn(
    { partition: deps.at.partition, region: target.region, account: deps.at.account },
    target.topic,
  );
  const confirmCmd = pinnedAlertsConfirmCommand(deps.release);
  const retryCmd = pinnedAlertRetryCommand(deps.release, deps.retryCommand);
  const now = deps.now ?? Date.now;
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const policy = { ...ALERT_OBSERVE_RETRY, ...deps.retry };
  const startedAt = now();
  const lastKnown = target.lastKnown ?? deps.cache?.get(target.topic);

  for (let attempt = 1; ; attempt += 1) {
    try {
      const aws = typeof deps.aws === "function" ? deps.aws(target.region) : deps.aws;
      const out = await callAllListed(
        aws,
        "sns",
        "ListSubscriptionsByTopic",
        { TopicArn: arn },
        Listed,
        "Subscriptions",
      );
      const observedAt = new Date(now()).toISOString();
      const email = (out.Subscriptions ?? []).filter((sub) => sub.Protocol === "email");
      const confirmedOnTopic = email.filter((sub) => isConfirmedForTopic(sub, arn));
      const foreignConfirmed = email.filter(
        (sub) =>
          sub.SubscriptionArn !== "PendingConfirmation" &&
          sub.SubscriptionArn !== "Deleted" &&
          !isConfirmedForTopic(sub, arn),
      );
      const pendingSubs = email.filter((sub) => sub.SubscriptionArn === "PendingConfirmation");
      const expectedLower = new Set(recipients.map((address) => address.toLowerCase()));
      const confirmedLower = new Set(confirmedOnTopic.map((sub) => sub.Endpoint.toLowerCase()));
      const allApprovedConfirmed =
        recipients.length > 0 && recipients.every((address) => confirmedLower.has(address.toLowerCase()));
      const unexpectedConfirmed = confirmedOnTopic.filter((sub) => !expectedLower.has(sub.Endpoint.toLowerCase()));
      const pendingRecipients = dedupeRecipients(pendingSubs.map((sub) => sub.Endpoint));
      const mismatchedRecipients = dedupeRecipients([
        ...unexpectedConfirmed.map((sub) => sub.Endpoint),
        ...foreignConfirmed.map((sub) => sub.Endpoint),
      ]);
      const noun = confirmedOnTopic.length === 1 ? "subscription" : "subscriptions";

      let state: Exclude<AlertRouteState, "read_failed">;
      let line: string;
      let command: string | null;
      if (allApprovedConfirmed && pendingSubs.length === 0 && foreignConfirmed.length === 0) {
        state = "confirmed";
        line = `${target.topic}: ${confirmedOnTopic.length} confirmed email ${noun}, 0 awaiting confirmation.`;
        command = null;
      } else if (foreignConfirmed.length > 0 || (!allApprovedConfirmed && unexpectedConfirmed.length > 0)) {
        state = "mismatch";
        const found =
          mismatchedRecipients.length > 0 ? mismatchedRecipients.join(", ") : "a different topic or account ARN";
        line = `${target.topic} (${target.region}): confirmed recipient mismatch (approved: ${destination || "none"}; confirmed: ${found}).`;
        command = confirmCmd;
      } else {
        state = "pending";
        line = `${target.topic}: ${confirmedOnTopic.length} confirmed email ${noun}, ${pendingSubs.length} awaiting confirmation.${destination ? ` Inbox: ${destination}.` : ""}`;
        command = confirmCmd;
      }
      deps.cache?.set(target.topic, { state, observedAt });
      return {
        state,
        topic: target.topic,
        region: target.region,
        destination,
        recipients,
        observedAt,
        command,
        line,
        confirmedCount: confirmedOnTopic.length,
        pendingCount: pendingSubs.length,
        pendingRecipients,
        ...(mismatchedRecipients.length === 0 ? {} : { mismatchedRecipients }),
      };
    } catch (err) {
      const info = classifyReadError(err);
      const currentMs = now();
      const elapsedMs = Math.max(0, currentMs - startedAt);
      const waitMs = Math.min(policy.capMs, policy.baseMs * 2 ** (attempt - 1));
      const withinDeadline = deps.deadlineMs === undefined || currentMs + waitMs <= deps.deadlineMs;
      if (info.retryable && attempt < policy.maxAttempts && elapsedMs + waitMs <= policy.budgetMs && withinDeadline) {
        await sleep(waitMs);
        continue;
      }
      const observedAt = new Date(currentMs).toISOString();
      const ageSec = lastKnownAge(lastKnown, currentMs);
      const priorText =
        lastKnown === undefined
          ? ""
          : `; last known ${lastKnown.state}${ageSec === undefined ? "" : ` ${ageSec}s ago`}`;
      const line = `${target.topic} (${target.region}): subscription read failed (${info.errorClass}, ${info.errorCode}${priorText}).`;
      return {
        state: "read_failed",
        topic: target.topic,
        region: target.region,
        destination,
        recipients,
        observedAt,
        command: retryCmd,
        line,
        errorClass: info.errorClass,
        errorCode: info.errorCode,
        attempts: Math.max(attempt, info.doorAttempts),
        ...(lastKnown === undefined ? {} : { lastKnownState: lastKnown.state }),
        ...(ageSec === undefined ? {} : { lastKnownAgeSec: ageSec }),
      };
    }
  }
}

/** Probe alert topics whose owning stacks already expose topic ARNs so permanent permission denials surface in preflight. */
export async function probeExistingAlertTopics(opts: {
  readonly aws: SetupAws;
  readonly at: { readonly partition: string; readonly region: string; readonly account: string };
  readonly gateOutputs?: readonly { readonly OutputKey?: string; readonly OutputValue?: string }[] | undefined;
  readonly hubOutputs?: readonly { readonly OutputKey?: string; readonly OutputValue?: string }[] | undefined;
}): Promise<void> {
  const targets: AlertRouteTarget[] = [];
  if (opts.gateOutputs?.some((o) => o.OutputKey === "PagerTopicArn" && Boolean(o.OutputValue))) {
    targets.push({ topic: PAGER_TOPIC_NAME, region: opts.at.region, recipients: [] });
  }
  if (opts.hubOutputs?.some((o) => o.OutputKey === "NoticeTopicArn" && Boolean(o.OutputValue))) {
    targets.push({ topic: NOTICE_TOPIC_NAME, region: opts.at.region, recipients: [] });
  }
  if (targets.length === 0) return;
  await observeAlertRoutes({ at: opts.at, aws: opts.aws, retry: { maxAttempts: 1 } }, targets);
}

/** The single alert-route observer for setup: complete pagination, bounded retries, and four typed states. */
export function observeAlertRoutes(
  deps: ObserveAlertRoutesDeps,
  targets: readonly AlertRouteTarget[],
): Promise<readonly AlertRouteObservation[]> {
  return Promise.all(targets.map((target) => observeOneRoute(deps, target)));
}

export async function setupAlertRoute(d: SetupAlertRouteInput): Promise<{
  ready: boolean;
  state: AlertRouteState;
  line: string;
  recipients: readonly string[];
  observation: AlertRouteObservation;
}> {
  const [observation] = await observeAlertRoutes(d, [alertTargetForStep(d.step, d.at, d.answers, d.cache)]);
  const obs = observation as AlertRouteObservation;
  return {
    ready: obs.state === "confirmed",
    state: obs.state,
    line: obs.line,
    recipients: obs.recipients,
    observation: obs,
  };
}

export function alertClosingAction(
  observations: readonly AlertRouteObservation[],
  release?: string,
  retryCommand?: string,
): string | undefined {
  const needsConfirm = observations.filter((obs) => obs.state === "pending" || obs.state === "mismatch");
  const readFailed = observations.filter((obs) => obs.state === "read_failed");
  if (needsConfirm.length === 0 && readFailed.length === 0) return undefined;
  const parts: string[] = [];
  if (needsConfirm.length > 0) {
    const confirmCmd = needsConfirm[0]?.command ?? pinnedAlertsConfirmCommand(release);
    parts.push(`Paste the links from your AWS subscription emails into this command:\n  ${confirmCmd}`);
  }
  if (readFailed.length > 0) {
    const retryCmd = readFailed[0]?.command ?? pinnedAlertRetryCommand(release, retryCommand);
    parts.push(`Alert route status could not be read from AWS. Recheck with:\n  ${retryCmd}`);
  }
  return parts.join("\n");
}

/** Every alert route on one screen at completion: confirmed, pending, mismatch or read_failed, topic by topic. */
export async function alertRoutesReadback(input: SetupAlertRouteInput): Promise<{
  alertsConfirmed: boolean;
  alertRoutes: string[];
  admissionReadback: readonly string[];
  alertAction?: string;
  observations: readonly AlertRouteObservation[];
}> {
  const [observations, admissionReadback] = await Promise.all([
    observeAlertRoutes(input, setupAlertTargets(input.at, input.answers, input.cache)),
    readClosingAdmission(typeof input.aws === "function" ? input.aws(input.at.region) : input.aws, input.at, input.now),
  ]);
  const alertAction = alertClosingAction(observations, input.release, input.retryCommand);
  return {
    alertsConfirmed: observations.every((route) => route.state === "confirmed"),
    alertRoutes: observations.map((route) => route.line),
    admissionReadback,
    ...(alertAction === undefined ? {} : { alertAction }),
    observations,
  };
}

function alertConfirmationIssue(
  line: string,
  recipients: readonly string[],
  opts?: { readonly topic?: AlertTopicName; readonly command?: string },
): Stop {
  const purpose = opts?.topic === undefined ? undefined : ALERT_TOPIC_PURPOSE[opts.topic];
  return {
    code: raiseSetupRefusal("ALERTS_UNCONFIRMED", "APPROVED"),
    cause: line,
    detail: [
      ...(opts?.topic && purpose ? [`${opts.topic} carries ${purpose}.`] : []),
      ...dedupeRecipients(recipients).map((address) => `Check the inbox for ${address} for AWS subscription mail.`),
    ],
    next: opts?.command ?? shortCommand("alerts", "confirm"),
  };
}

export function alertConfirmationStop(
  line: string,
  recipients: readonly string[],
  opts?: { readonly topic?: AlertTopicName; readonly command?: string },
): string {
  return formatStop(alertConfirmationIssue(line, recipients, opts)).lines.join("\n");
}

// The stack parameters that hold the addresses of the two topics in the home Region, one address or one for each slot,
// and where a person changes them. Up to v0.1.0 the hub resources named here had a filter, which an upgrade takes off.
const PARAMETERS_PAGE = "Install › Parameters";
const ALERTS_PAGE = "Settings › Alerts";
const DEPLOYED_ADDRESSES = [
  { topic: PAGER_TOPIC_NAME, stack: STACK_NAMES.gate, parameter: "PagerEmail", page: PARAMETERS_PAGE },
  { topic: PAGER_TOPIC_NAME, stack: STACK_NAMES.hub, parameter: "PagerEndpoint", page: PARAMETERS_PAGE },
  { topic: PAGER_TOPIC_NAME, stack: STACK_NAMES.hub, parameter: "AlertTopicSubscriptions", page: ALERTS_PAGE },
  { topic: NOTICE_TOPIC_NAME, stack: STACK_NAMES.hub, parameter: "OwnerEmail", page: PARAMETERS_PAGE },
  {
    topic: NOTICE_TOPIC_NAME,
    stack: STACK_NAMES.hub,
    parameter: "NoticeEmail",
    page: PARAMETERS_PAGE,
    filtered: () => "NoticeSubscription",
  },
  {
    topic: NOTICE_TOPIC_NAME,
    stack: STACK_NAMES.hub,
    parameter: "NoticeTopicSubscriptions",
    page: ALERTS_PAGE,
    filtered: (slot: number) => `NoticeChannelSubscription${slot + 1}`,
  },
] as const satisfies readonly {
  topic: AlertTopicName;
  stack: string;
  parameter: string;
  page: string;
  filtered?: (slot: number) => string;
}[];

const SubscriptionResource = z.object({
  StackResources: z.array(z.object({ PhysicalResourceId: z.string().optional() })).optional(),
});

interface OpenAddress {
  readonly topic: AlertTopicName;
  readonly address: string;
  readonly page: string;
  readonly filtered: boolean;
  readonly state: "awaiting confirmation" | "no longer subscribed" | "subscribed again outside Warden";
}

/** Whether the deployed hub still filters its notice addresses. An unread template counts as filtering. */
function hubFiltersNotices(aws: SetupAws): Promise<boolean> {
  const read = aws.call(
    "cloudformation",
    "GetTemplate",
    { StackName: STACK_NAMES.hub, TemplateStage: "Original" },
    z.object({ TemplateBody: z.string() }),
  );
  return read.then(
    ({ TemplateBody }) => /FilterPolicy: *\{ *"audience"/.test(TemplateBody),
    () => true,
  );
}

/** The ARN of the subscription each hub resource holds. A resource the stack does not have is left out. */
async function hubSubscriptions(aws: SetupAws, logicalIds: readonly string[]): Promise<ReadonlyMap<string, string>> {
  const reads = logicalIds.map((logicalId) => ({ stack: STACK_NAMES.hub, logicalId }));
  const found = await describeEachResource(aws, reads, SubscriptionResource);
  return new Map(
    found.flatMap((out, i) => {
      const arn = out?.StackResources?.[0]?.PhysicalResourceId;
      return arn?.startsWith("arn:") ? [[logicalIds[i] as string, arn] as const] : [];
    }),
  );
}

/**
 * The look at the alert addresses before a hub update is signed. AWS deletes a subscription that nobody confirms, or
 * that somebody unsubscribes, and CloudFormation cannot change one that is gone, even when the address was subscribed
 * again by hand: the signed update would roll back. Such an address is the returned stop. An unconfirmed address the
 * update leaves alone is one line, and so is a failed read. `signed`: the release is adopted while the hub still runs the
 * earlier one, and the console plans no change of a hub setting in that state.
 */
export async function upgradeAddressStop(
  aws: SetupAws,
  at: { readonly partition: string; readonly region: string; readonly account: string },
  release: string,
  say: (lines: string[]) => void,
  signed = false,
): Promise<string | null> {
  const open: OpenAddress[] = [];
  const unread = (error: unknown) =>
    say([
      `Setup could not read which alert addresses are confirmed (${classifyReadError(error).errorCode}). Check them in ${ALERTS_PAGE} before you sign: the hub update rolls back when AWS has deleted one.`,
    ]);
  try {
    const [filters, gate, hub, ...lists] = await Promise.all([
      hubFiltersNotices(aws),
      describeOneStack(aws, STACK_NAMES.gate),
      describeOneStack(aws, STACK_NAMES.hub),
      ...([PAGER_TOPIC_NAME, NOTICE_TOPIC_NAME] as const).map(async (topic) => {
        const arn = confirmTopicArn(at, topic);
        const input = { TopicArn: arn };
        const listed = await callAllListed(aws, "sns", "ListSubscriptionsByTopic", input, Listed, "Subscriptions");
        const email = (listed.Subscriptions ?? []).filter((sub) => sub.Protocol === "email");
        const confirmed = email.filter((sub) => isConfirmedForTopic(sub, arn));
        const endpoints = (subs: typeof email) => new Set(subs.map((sub) => sub.Endpoint.toLowerCase()));
        return {
          topic,
          arns: new Set(confirmed.map((sub) => sub.SubscriptionArn)),
          confirmed: endpoints(confirmed),
          pending: endpoints(email.filter((sub) => sub.SubscriptionArn === "PendingConfirmation")),
        };
      }),
    ]);
    const deployed = DEPLOYED_ADDRESSES.flatMap((source) => {
      const parameters = (source.stack === STACK_NAMES.gate ? gate : hub)?.Parameters;
      if (
        source.parameter === "PagerEndpoint" &&
        parameters?.find((p) => p.ParameterKey === "PagerProtocol")?.ParameterValue !== "email"
      )
        return [];
      const value = parameters?.find((p) => p.ParameterKey === source.parameter)?.ParameterValue ?? "";
      return value.split(",").flatMap((entry, slot) => {
        const address = entry.trim();
        const resource = filters && "filtered" in source ? source.filtered(slot) : null;
        return address === "" ? [] : [{ topic: source.topic, page: source.page, address, resource }];
      });
    });
    const held = await hubSubscriptions(
      aws,
      deployed.flatMap(({ resource }) => resource ?? []),
    ).catch((error: unknown) => {
      unread(error);
      return new Map<string, string>();
    });
    for (const { topic, page, address, resource } of deployed) {
      const list = lists.find((l) => l.topic === topic);
      const key = address.toLowerCase();
      const confirmed = list?.confirmed.has(key) === true;
      const arn = resource === null ? undefined : held.get(resource);
      if (confirmed && (arn === undefined || list?.arns.has(arn))) continue;
      const state = confirmed
        ? "subscribed again outside Warden"
        : list?.pending.has(key)
          ? "awaiting confirmation"
          : "no longer subscribed";
      open.push({ topic, address, page, filtered: resource !== null, state });
    }
  } catch (error) {
    unread(error);
    return null;
  }
  const words = (some: readonly OpenAddress[]) =>
    [...new Set(some.map((o) => `${o.address} (${o.topic}, ${o.state})`))].join(", ");
  for (const page of [PARAMETERS_PAGE, ALERTS_PAGE]) {
    const quiet = open.filter((o) => !o.filtered && o.page === page);
    if (quiet.length > 0) say([`These addresses get no alerts: ${words(quiet)}. Confirm or replace them in ${page}.`]);
  }
  const blocking = open.filter((o) => o.filtered);
  if (blocking.length === 0) return null;
  const pending = blocking.some((o) => o.state === "awaiting confirmation");
  const lost = blocking.filter((o) => o.state !== "awaiting confirmation");
  const gone = (page: string) => !signed && lost.some((o) => o.page === page);
  return formatStop({
    code: raiseSetupRefusal("ALERTS_UNCONFIRMED", "APPROVED"),
    cause: `The hub update cannot change ${blocking.length === 1 ? "this notice address" : "these notice addresses"}: ${words(blocking)}.`,
    detail: [
      `The update changes the subscription of each notice address. ${STACK_NAMES.hub} rolls back when AWS has deleted one, and AWS deletes an address that nobody confirms.`,
      ...(pending ? ["Confirm an address that awaits confirmation with the link in its AWS subscription mail."] : []),
      ...(gone(PARAMETERS_PAGE)
        ? [`Change or clear the install's own notice address in ${PARAMETERS_PAGE} and sign that change first.`]
        : []),
      ...(gone(ALERTS_PAGE)
        ? [`Replace an approver's notice address in ${ALERTS_PAGE} and sign that change first.`]
        : []),
      ...(gone(PARAMETERS_PAGE) || gone(ALERTS_PAGE)
        ? ["Give a different address: the same one again makes no new subscription."]
        : []),
      ...(signed && lost.length > 0
        ? [
            "The new release is signed, but the hub does not run it yet, so the console cannot change this address now. A repair would roll back again. Keep the running release serving and contact support.",
          ]
        : []),
    ],
    next: pending
      ? pinnedAlertsConfirmCommand(release)
      : releaseCommand("upgrade", undefined, signed ? [] : ["--plan"], release),
  }).lines.join("\n");
}

/** A route's stop as one structured issue, for a caller that renders stops through its own screen and record. */
export function alertRouteIssue(obs: AlertRouteObservation): Stop {
  if (obs.state === "read_failed") {
    const prior =
      obs.lastKnownState === undefined
        ? []
        : [
            `Last known status: ${obs.lastKnownState}${obs.lastKnownAgeSec === undefined ? "" : ` (${obs.lastKnownAgeSec}s ago)`}.`,
          ];
    return {
      code: raiseSetupRefusal("ALERTS_UNCONFIRMED", "APPROVED"),
      cause: obs.line,
      detail: [
        `${obs.topic} in ${obs.region} carries ${ALERT_TOPIC_PURPOSE[obs.topic]}.`,
        `AWS read error class: ${obs.errorClass ?? "unknown"} (${obs.errorCode ?? "Error"}).`,
        ...prior,
      ],
      next: obs.command ?? shortCommand("setup", "plan"),
    };
  }
  return alertConfirmationIssue(obs.line, obs.recipients, {
    topic: obs.topic,
    ...(obs.command === null ? {} : { command: obs.command }),
  });
}

export function alertRouteStop(obs: AlertRouteObservation): string {
  return formatStop(alertRouteIssue(obs)).lines.join("\n");
}

/** Defend channel-opening safety gate: passes only when every required route is verified confirmed. */
export async function gateDefendAlertRoutes(
  deps: ObserveAlertRoutesDeps,
  targets: readonly AlertRouteTarget[],
): Promise<
  | { readonly ok: true; readonly observations: readonly AlertRouteObservation[] }
  | { readonly ok: false; readonly observations: readonly AlertRouteObservation[]; readonly stop: string }
> {
  const observations = await observeAlertRoutes(deps, targets);
  const blocked = observations.find((obs) => obs.state !== "confirmed");
  if (blocked !== undefined) return { ok: false, observations, stop: alertRouteStop(blocked) };
  return { ok: true, observations };
}

export async function confirmSetupAlertRoute(
  input: SetupAlertRouteInput & { readonly forAct?: string; readonly requireConfirmed?: boolean },
  show: (line: string, ready: boolean, observation: AlertRouteObservation) => void,
): Promise<boolean> {
  if (!ALERT_STEPS.has(input.step)) return true;
  const [obs] = await observeAlertRoutes(input, [alertTargetForStep(input.step, input.at, input.answers, input.cache)]);
  const route = obs as AlertRouteObservation;
  const strict = input.requireConfirmed === true || requiresConfirmedAlertDelivery(input.forAct);
  const blocked = strict ? route.state !== "confirmed" : route.state === "mismatch";
  show(blocked ? alertRouteStop(route) : route.line, route.state === "confirmed", route);
  return !blocked;
}

// ---- A1: the written dependency graph, one checkpoint before the workload, and confirmation without a terminal.

/** The acts that start a workload able to page: the run's one alert checkpoint stands immediately before them. */
export const ALERT_CHECKPOINT_ACTS: ReadonlySet<string> = new Set([ACT.deploy, ACT.ecsDeploy]);

/**
 * The whole graph in one table: which act creates each topic, which acts may run while its delivery is unconfirmed,
 * and which acts wait for confirmed delivery (the workload start for setup's three routes, Defend's channel-opening
 * acts for the pager and the confirmation topic). Every act of the record not named for a topic does not read it.
 */
export interface AlertGraphNode extends AlertRouteDependency {
  /** The acts that wait, before they run, for this topic's delivery to read back confirmed. */
  readonly confirmedBefore: readonly string[];
}

const graphNode = (topic: AlertTopicName): AlertGraphNode => ({
  ...ALERT_ROUTE_DEPENDENCIES[topic],
  confirmedBefore: [
    ...(topic === CONFIRM_TOPIC_NAME ? [] : ALERT_CHECKPOINT_ACTS),
    ...ALERT_ROUTE_DEPENDENCIES[topic].dependentSafetyGates,
  ],
});

export const ALERT_DEPENDENCY_GRAPH: Readonly<Record<AlertTopicName, AlertGraphNode>> = Object.freeze({
  [PAGER_TOPIC_NAME]: graphNode(PAGER_TOPIC_NAME),
  [NOTICE_TOPIC_NAME]: graphNode(NOTICE_TOPIC_NAME),
  [GLOBAL_PAGER_TOPIC_NAME]: graphNode(GLOBAL_PAGER_TOPIC_NAME),
  [CONFIRM_TOPIC_NAME]: graphNode(CONFIRM_TOPIC_NAME),
});

/** The poll and the bound of the one in-run wait for a person's confirmation. */
export const ALERT_CHECKPOINT_WAIT = Object.freeze({ pollMs: 5_000, maxMs: 30 * 60_000 });

/**
 * What the deploy role reads back immediately before a wait for a person: closed only on a complete empty read, or
 * when this session holds no deploy-window access at all, so nothing of this run's can be attached.
 */
export type DeployGrantReadback =
  | { readonly closed: true; readonly access: boolean }
  | { readonly closed: false; readonly why: string };

export interface AlertCheckpointInput extends ObserveAlertRoutesDeps {
  readonly answers: SetupAlertAnswers;
  /** The approved plan's resume line, printed when the wait ends without confirmation. */
  readonly resume: string;
  readonly deployGrant: () => Promise<DeployGrantReadback>;
  /** When the approval ends; `deadlineMs` is the earlier of it and the session's end. */
  readonly approvalEndMs?: number;
  readonly say: (lines: readonly string[]) => void;
  readonly wait?: Partial<typeof ALERT_CHECKPOINT_WAIT>;
}

export type AlertCheckpointResult =
  | {
      readonly state: "confirmed";
      readonly polls: number;
      readonly waitedMs: number;
      readonly waited: boolean;
      readonly observations: readonly AlertRouteObservation[];
    }
  | {
      readonly state: "stopped";
      readonly code: number;
      readonly stop: string;
      /** The same stop as one structured issue, for the run's own stop screen and record. */
      readonly issue: Stop;
      readonly polls: number;
      readonly waitedMs: number;
      readonly waited: boolean;
      readonly observations: readonly AlertRouteObservation[];
    }
  | {
      /** The session or the approval ends before the bound: the run hands over to a fresh session, which waits again. */
      readonly state: "session";
      readonly polls: number;
      readonly waitedMs: number;
      readonly waited: boolean;
      readonly observations: readonly AlertRouteObservation[];
    };

/** The same, said in a stop: nothing is waiting any more, so the person confirms and then resumes. */
const ALERT_CONFIRM_THEN_RESUME =
  "Confirm each AWS mail (choose Confirm subscription), then run the command below. For unsubscribe protection, give the links to this command first:";

/** The pinned protected-confirm command, on its own line where a stop or an ask names it. */
const protectedConfirmLine = (release?: string) => `  ${pinnedAlertsConfirmCommand(release)} --url-file <file>`;

/** One line per route the approved answers subscribe: topic, Region and the addresses a person confirms. */
export function alertConfirmationTargetLines(targets: readonly AlertRouteTarget[]): string[] {
  return targets
    .filter((target) => target.recipients.length > 0)
    .map((target) => `  ${target.topic} (${target.region}): ${dedupeRecipients(target.recipients).join(", ")}`);
}

function checkpointStop(
  observations: readonly AlertRouteObservation[],
  resume: string,
  cause: string,
  windowClosed: "read" | "no-access" | "unread",
  release?: string,
): { code: number; stop: string; issue: Stop } {
  const unconfirmed = observations.filter((obs) => obs.state !== "confirmed");
  // Mail instructions only where a person can act; an unread route is AWS's to answer, not a mail to confirm.
  const awaiting = unconfirmed.some((obs) => obs.state === "pending" || obs.state === "mismatch");
  const issue: Stop = {
    code: raiseSetupRefusal("ALERTS_UNCONFIRMED", "APPROVED"),
    cause,
    detail: [
      ...observations.map((obs) => obs.line),
      ...unconfirmed.map((obs) => `${obs.topic} carries ${ALERT_TOPIC_PURPOSE[obs.topic]}.`),
      ...(awaiting ? [ALERT_CONFIRM_THEN_RESUME, protectedConfirmLine(release)] : []),
      windowClosed === "read"
        ? "Nothing that pages has started, and the deploy window read back closed."
        : windowClosed === "no-access"
          ? "Nothing that pages has started, and this session holds no deploy-window access."
          : "Nothing that pages has started. Setup did not wait, because the deploy window was not read back closed.",
    ],
    next: resume,
  };
  const formatted = formatStop(issue);
  return { code: formatted.exit, stop: formatted.lines.join("\n"), issue };
}

const blocksAtOnce = (obs: AlertRouteObservation): boolean =>
  obs.state === "mismatch" || (obs.state === "read_failed" && obs.errorClass !== "temporary");

/**
 * The run's one alert checkpoint, before the workload: setup's three routes are read back exactly; when one still
 * awaits a person, the deploy role is read back closed first (a failed or non-empty read never waits), the ask is
 * printed once, and the routes are polled until all are confirmed or the bound (or the session) ends.
 */
export async function waitForAlertCheckpoint(input: AlertCheckpointInput): Promise<AlertCheckpointResult> {
  const now = input.now ?? Date.now;
  const sleep = input.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const bound = { ...ALERT_CHECKPOINT_WAIT, ...input.wait };
  const targets = setupAlertTargets(input.at, input.answers, input.cache);
  const startedAt = now();
  const maxPolls = Math.max(1, Math.ceil(bound.maxMs / bound.pollMs));
  let observations = await observeAlertRoutes(input, targets);
  let polls = 0;
  let waited = false;
  const result = (state: "confirmed") => ({
    state,
    polls,
    waitedMs: Math.max(0, now() - startedAt),
    waited,
    observations,
  });
  let windowClosed: "read" | "no-access" | "unread" = "unread";
  const stopped = (cause: string) => ({
    state: "stopped" as const,
    ...checkpointStop(observations, input.resume, cause, windowClosed, input.release),
    polls,
    waitedMs: Math.max(0, now() - startedAt),
    waited,
    observations,
  });
  if (observations.every((obs) => obs.state === "confirmed")) return result("confirmed");
  const blocked = observations.find(blocksAtOnce);
  if (blocked !== undefined) return { ...stopped(blocked.line), ...routeStopWith(blocked, input.resume) };
  const session = () => ({
    state: "session" as const,
    polls,
    waitedMs: Math.max(0, now() - startedAt),
    waited,
    observations,
  });
  let grant: Awaited<ReturnType<typeof input.deployGrant>>;
  try {
    grant = await input.deployGrant();
  } catch (error) {
    const expiry = classifyExpiry(error);
    if (expiry === "expired") {
      input.say([
        "The AWS session expired while checking the deploy window. Setup needs a fresh session before it can wait for confirmation.",
      ]);
      return session();
    }
    if (error instanceof AwsCallError || error instanceof AwsError) {
      const call =
        error instanceof AwsCallError
          ? error
          : new AwsCallError(error.service, error.operation, error.code, error.status);
      const why = awsReadFailure(call.service, call.action, call);
      const kind = awsFailureClass(call);
      const next =
        kind === "access"
          ? `Ask your AWS administrator to grant the caller ${call.service}:${call.action}, then resume.`
          : kind === "temporary" || expiry === "network"
            ? "Wait for AWS to respond again, then resume."
            : "Check the reported AWS error, then resume.";
      return stopped(`The deploy window could not be read back closed. ${why}. ${next}`);
    }
    return stopped(
      "The deploy window could not be read back closed. Run `warden setup window-status` for details, then resume.",
    );
  }
  windowClosed = !grant.closed ? "unread" : grant.access ? "read" : "no-access";
  if (!grant.closed)
    return stopped(
      `Alert delivery awaits confirmation, and the deploy window could not be read back closed (${grant.why}), so setup does not wait for a person here.`,
    );
  const pending = observations.filter((obs) => obs.state === "pending");
  const unread = observations.filter((obs) => obs.state === "read_failed").map((obs) => obs.topic);
  const sessionLeft = input.deadlineMs === undefined ? Infinity : input.deadlineMs - now();
  const upTo = `up to ${Math.max(1, Math.round(Math.min(bound.maxMs, sessionLeft) / 60_000))} min${sessionLeft < bound.maxMs ? " in this session" : ""}`;
  input.say([
    ...(pending.length === 0
      ? []
      : [
          `Waiting for ${pending.length === 1 ? "an AWS subscription mail" : `${pending.length} AWS subscription mails`} before Warden starts (${upTo}):`,
          ...alertConfirmationTargetLines(
            targets.filter((target) => pending.some((obs) => obs.topic === target.topic)),
          ),
          "Open each AWS mail and choose Confirm subscription; the run sees it and goes on. For unsubscribe protection, give the links to this command instead:",
          protectedConfirmLine(input.release),
        ]),
    ...(unread.length === 0
      ? []
      : [`AWS did not answer for ${unread.join(", ")}; setup reads it again before Warden starts (${upTo}).`]),
  ]);
  waited = true;
  while (polls < maxPolls) {
    const left = startedAt + bound.maxMs - now();
    const deadlineLeft = input.deadlineMs === undefined ? Infinity : input.deadlineMs - now();
    if (left <= 0) break;
    if (deadlineLeft <= bound.pollMs) {
      // When the approval is what ends, let it end, so the run reports the approval and not the sign-in.
      const approvalLeft = input.approvalEndMs === undefined ? Infinity : input.approvalEndMs - now();
      if (approvalLeft <= deadlineLeft) await sleep(Math.max(0, approvalLeft) + 1);
      input.say([
        approvalLeft <= deadlineLeft
          ? "The approval ends before the mail is confirmed, so Warden has not started."
          : "Your sign-in ends before the mail is confirmed; setup needs a fresh session, which waits again.",
      ]);
      return session();
    }
    await sleep(Math.min(bound.pollMs, left));
    polls += 1;
    observations = await observeAlertRoutes(input, targets);
    if (observations.every((obs) => obs.state === "confirmed")) {
      input.say(["Alert delivery confirmed; continuing."]);
      return result("confirmed");
    }
    const failed = observations.find(blocksAtOnce);
    if (failed !== undefined) return { ...stopped(failed.line), ...routeStopWith(failed, input.resume) };
  }
  return stopped(
    `Alert delivery was not confirmed within ${Math.round((now() - startedAt) / 60_000)} min, so Warden has not started.`,
  );
}

function routeStopWith(obs: AlertRouteObservation, resume: string): { stop: string; issue: Stop } {
  const issue = alertRouteIssue({ ...obs, command: obs.state === "mismatch" ? obs.command : resume });
  return { stop: formatStop(issue).lines.join("\n"), issue };
}

// ---- A2: confirmation links, bound to this install's topics and approved addresses, and never written out.

export type AlertLinkRefusal = "malformed" | "other_topic" | "other_address";

export interface AlertConfirmationLink {
  readonly token: string;
  readonly topicArn: string;
  readonly topic: AlertTopicName;
  readonly region: string;
  /** The address the link names, lower-cased; null for the query form that names none. */
  readonly endpoint: string | null;
}

/** The addresses the approved answers subscribe to each topic; Notice and the regional pager also take the owner. */
export type DeployedRecipients = Partial<Readonly<Record<AlertTopicName, readonly string[]>>>;

/**
 * The addresses approved for each topic: the setup answers', and the recipients the install's own stacks subscribe
 * now (the approved plan's values and every signed change since: Settings › Alerts addresses and the like).
 */
export function approvedAlertRecipients(
  answers: SetupAlertAnswers,
  deployed: DeployedRecipients = {},
): Readonly<Record<AlertTopicName, string[]>> {
  const owner = ownerEmailOf(answers);
  const alert = alertEmailOf(answers);
  const lower = (topic: AlertTopicName, list: readonly string[]) =>
    dedupeRecipients([...list, ...(deployed[topic] ?? [])]).map((address) => address.toLowerCase());
  return {
    [PAGER_TOPIC_NAME]: lower(PAGER_TOPIC_NAME, [alert, owner]),
    [NOTICE_TOPIC_NAME]: lower(NOTICE_TOPIC_NAME, [owner, noticeEmailOf(answers)]),
    [GLOBAL_PAGER_TOPIC_NAME]: lower(GLOBAL_PAGER_TOPIC_NAME, [alert]),
    [CONFIRM_TOPIC_NAME]: lower(CONFIRM_TOPIC_NAME, [owner]),
  };
}

const SNS_LINK = /https?:\/\/sns\.[a-z0-9.-]+\/[^\s"'<>]*/gi;
const TOKEN_VALUE = /(Token(?:=|%3D)|token[\s"':=]+)[0-9A-Za-z%]{16,}/g;
const LONG_HEX = /(?<!sha256:)\b[0-9a-f]{64,2048}\b/gi;

/** Removes every SNS confirmation link and named token value; the go log, which keeps plan hashes, uses this alone. */
export function scrubConfirmationLinks(text: string): string {
  return text.replace(SNS_LINK, "[confirmation link removed]").replace(TOKEN_VALUE, "$1[removed]");
}

/** Also removes a bare token (a long hexadecimal run), for text bound for a screen, a crash log or a journal. */
export function scrubConfirmationText(text: string): string {
  return scrubConfirmationLinks(text).replace(LONG_HEX, "[removed]");
}

export const MAX_CONFIRM_LINKS = 16;
export const MAX_CONFIRM_PASTE = 64 * 1024;
const ConfirmEndpoint = z.string().max(254).email();
const SETUP_ROUTE_TOPICS: ReadonlySet<AlertTopicName> = new Set([
  PAGER_TOPIC_NAME,
  NOTICE_TOPIC_NAME,
  GLOBAL_PAGER_TOPIC_NAME,
]);

export type ParsedAlertInput =
  | { readonly ok: true; readonly links: readonly AlertConfirmationLink[] }
  | {
      readonly ok: false;
      readonly refusal: AlertLinkRefusal | "no_answers";
      readonly topic?: AlertTopicName;
      readonly address?: string;
    };

function linkTopic(
  topicArn: string,
  at: ObserveAlertRoutesDeps["at"],
): { topic: AlertTopicName; region: string } | null {
  for (const topic of [CONFIRM_TOPIC_NAME, PAGER_TOPIC_NAME, NOTICE_TOPIC_NAME] as const)
    if (confirmTopicArn(at, topic) === topicArn) return { topic, region: at.region };
  return confirmTopicArn({ ...at, region: GLOBAL_REGION }, GLOBAL_PAGER_TOPIC_NAME) === topicArn
    ? { topic: GLOBAL_PAGER_TOPIC_NAME, region: GLOBAL_REGION }
    : null;
}

/**
 * Reads pasted, piped or file text into SNS confirmation links for this install, parsed locally and never fetched.
 * A link must name one of this install's four topics in its own account and Region; on setup's three routes the
 * address it names must be one the approved answers name for that topic (none on this machine refuses them). The
 * answer never carries a token or a link, so a refusal can be printed whole.
 */
export function parseAlertConfirmationInput(
  text: string,
  at: ObserveAlertRoutesDeps["at"],
  answers: SetupAlertAnswers | null,
  deployed: DeployedRecipients = {},
): ParsedAlertInput {
  if (text.length > MAX_CONFIRM_PASTE) return { ok: false, refusal: "malformed" };
  const words = [
    ...new Set(
      text
        .trim()
        .split(/\s+/)
        .filter((word) => word !== ""),
    ),
  ];
  if (words.length === 0 || words.length > MAX_CONFIRM_LINKS) return { ok: false, refusal: "malformed" };
  const suffix = at.partition === "aws-cn" ? "amazonaws.com.cn" : "amazonaws.com";
  const approved = answers === null ? null : approvedAlertRecipients(answers, deployed);
  const seen = new Set<string>();
  const links: AlertConfirmationLink[] = [];
  for (const word of words) {
    let url: URL;
    try {
      url = new URL(word);
    } catch {
      return { ok: false, refusal: "malformed" };
    }
    const query = url.searchParams;
    const tokens = query.getAll("Token");
    const topics = query.getAll("TopicArn");
    const [token] = tokens;
    const [topicArn] = topics;
    if (tokens.length !== 1 || token === undefined || !CONFIRM_TOKEN.test(token) || topics.length !== 1 || !topicArn)
      return { ok: false, refusal: "malformed" };
    const bound = linkTopic(topicArn, at);
    if (bound === null)
      return { ok: false, refusal: /^arn:aws[a-z-]*:sns:/.test(topicArn) ? "other_topic" : "malformed" };
    if (
      url.protocol !== "https:" ||
      url.username !== "" ||
      url.password !== "" ||
      url.port !== "" ||
      url.hash !== "" ||
      url.hostname !== `sns.${bound.region}.${suffix}`
    )
      return { ok: false, refusal: "malformed" };
    const actions = query.getAll("Action");
    const queryConfirmation = actions.length === 1 && actions[0] === "ConfirmSubscription";
    const endpoints = query.getAll("Endpoint");
    const classicFields =
      query.size === 2 + actions.length + endpoints.length &&
      (endpoints.length === 0 || (endpoints.length === 1 && ConfirmEndpoint.safeParse(endpoints[0]).success));
    const knownPath =
      (url.pathname === "/" && queryConfirmation && query.size === 3) ||
      (url.pathname === "/confirmation.html" && classicFields && (actions.length === 0 || queryConfirmation)) ||
      (url.pathname === "/confirmation-v2.html" &&
        query.size === 3 &&
        ConfirmEndpoint.safeParse(query.get("Endpoint")).success);
    if (!knownPath) return { ok: false, refusal: "malformed" };
    const endpoint = endpoints[0]?.toLowerCase() ?? null;
    if (SETUP_ROUTE_TOPICS.has(bound.topic)) {
      if (approved === null) return { ok: false, refusal: "no_answers", topic: bound.topic };
      if (endpoint !== null && !approved[bound.topic].includes(endpoint))
        return { ok: false, refusal: "other_address", topic: bound.topic, address: endpoint };
    }
    const key = `${bound.topic} ${token}`;
    if (seen.has(key)) continue;
    seen.add(key);
    links.push({ token, topicArn, topic: bound.topic, region: bound.region, endpoint });
  }
  return { ok: true, links };
}
