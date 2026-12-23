import type { Stop } from "../cli/stop-format.js";
import type { CredentialSnapshot, SdkLoader } from "../install/aws-call.js";
import {
  allWindowPolicies,
  nonFuseAttachments,
  type WindowAttachmentScope,
  WindowJournalHold,
  type WindowPort,
  windowDeployRoleName,
} from "../install/deploy-window.js";
import { ExitCode } from "../model/exit.js";
import { ACT, ACT_RECORD } from "./act-record.js";
import {
  ALERT_CHECKPOINT_ACTS,
  ALERT_STEPS,
  ALERT_TOPIC_PURPOSE,
  type AlertRouteCache,
  type AlertRouteObservation,
  alertClosingAction,
  alertRouteIssue,
  alertRouteStop,
  alertTargetForStep,
  type DeployGrantReadback,
  observeAlertRoutes,
  pinnedAlertRetryCommand,
  requiresConfirmedAlertDelivery,
  type SetupAlertAnswers,
  type SetupAlertRouteInput,
  waitForAlertCheckpoint,
} from "./alert-routes.js";
import type { SetupAws, SetupAwsOptions } from "./aws.js";

export interface AlertInputExtra {
  readonly release?: string;
  readonly retryCommand?: string;
  readonly deadlineMs?: number;
  readonly cache?: AlertRouteCache;
}

export function regionAwsOpts(
  region: string,
  credentials: CredentialSnapshot | undefined,
  deps: {
    readonly loader?: SdkLoader;
    readonly sleep?: (ms: number) => Promise<void>;
    readonly now?: () => number;
  },
): SetupAwsOptions {
  return {
    region,
    credentials,
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    ...(deps.sleep === undefined ? {} : { sleep: deps.sleep }),
    ...(deps.now === undefined ? {} : { now: deps.now }),
  };
}

export function formatAlertClosingLines(
  observations: readonly AlertRouteObservation[],
  release?: string,
  retryCommand?: string,
): string[] {
  const unconfirmed = observations.filter((obs) => obs.state !== "confirmed");
  if (unconfirmed.length === 0) return [];
  const lines = [
    "Alert routes:",
    ...observations.map((obs) => `  ${obs.line}`),
    ...unconfirmed.map((obs) => `  ${obs.topic} carries ${ALERT_TOPIC_PURPOSE[obs.topic]}.`),
  ];
  const action = alertClosingAction(observations, release, retryCommand);
  if (action !== undefined) lines.push(...action.split("\n"));
  return lines;
}

export async function runStandaloneActWithAlerts(opts: {
  readonly actId: string;
  readonly catalogueActIds: readonly string[];
  readonly genesisLanded: () => Promise<boolean | null>;
  readonly alertInput: (step: string, cache: AlertRouteCache) => SetupAlertRouteInput;
  readonly runAct: () => Promise<number>;
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
}): Promise<number> {
  const step = ACT_RECORD.findIndex((act) => act.id === opts.actId);
  if (step < 0) return opts.runAct();
  const inCatalogue = new Set(opts.catalogueActIds);
  const priorSteps = ACT_RECORD.slice(0, step)
    .filter((route) => ALERT_STEPS.has(route.id) && inCatalogue.has(route.id))
    .map((route) => route.id);
  const checking = priorSteps.length > 0 || ALERT_STEPS.has(opts.actId);
  const founding = checking && (await opts.genesisLanded()) !== true;
  const cache: AlertRouteCache = new Map();
  const strict = requiresConfirmedAlertDelivery(opts.actId);
  const observed: AlertRouteObservation[] = [];
  if (founding && priorSteps.length > 0) {
    const first = opts.alertInput(priorSteps[0] as string, cache);
    const targets = priorSteps.map((id) => alertTargetForStep(id, first.at, first.answers, cache));
    const results = await observeAlertRoutes(first, targets);
    for (const obs of results) {
      const blocked = strict ? obs.state !== "confirmed" : obs.state === "mismatch";
      if (blocked) {
        opts.stderr(`${alertRouteStop(obs)}\n`);
        return ExitCode.CONFIG_INVALID;
      }
      observed.push(obs);
    }
  }
  const code = await opts.runAct();
  if (founding && code === ExitCode.OK && ALERT_STEPS.has(opts.actId)) {
    const input = opts.alertInput(opts.actId, cache);
    const [obs] = await observeAlertRoutes(input, [alertTargetForStep(opts.actId, input.at, input.answers, cache)]);
    if (obs !== undefined) {
      const blocked = strict ? obs.state !== "confirmed" : obs.state === "mismatch";
      if (blocked) {
        opts.stderr(`${alertRouteStop(obs)}\n`);
        return ExitCode.CONFIG_INVALID;
      }
      observed.push(obs);
    }
  }
  if (code === ExitCode.OK && observed.some((obs) => obs.state !== "confirmed")) {
    const sample = opts.alertInput(opts.actId, cache);
    opts.stdout(`${formatAlertClosingLines(observed, sample.release, sample.retryCommand).join("\n")}\n`);
  }
  return code;
}

export async function checkWalkCompletedAlerts(
  walk: {
    readonly lines: readonly { readonly act: { readonly id: string }; readonly state: string }[];
    readonly cursor: string | null;
  },
  checked: Set<string>,
  alertInput: (step: string) => SetupAlertRouteInput,
  say: (lines: readonly string[]) => void,
): Promise<boolean> {
  const at = walk.cursor === null ? walk.lines.length : walk.lines.findIndex((l) => l.act.id === walk.cursor);
  const pendingSteps = walk.lines
    .slice(0, at < 0 ? walk.lines.length : at)
    .filter((l) => ALERT_STEPS.has(l.act.id) && !checked.has(l.act.id) && ["done", "executed"].includes(l.state))
    .map((l) => l.act.id);
  if (pendingSteps.length === 0) return true;
  const strict = requiresConfirmedAlertDelivery(walk.cursor ?? undefined);
  const base = alertInput(pendingSteps[0] as string);
  const targets = pendingSteps.map((step) => alertTargetForStep(step, base.at, base.answers, base.cache));
  const observations = await observeAlertRoutes(base, targets);
  for (let i = 0; i < pendingSteps.length; i += 1) {
    const step = pendingSteps[i] as string;
    const obs = observations[i] as AlertRouteObservation;
    const blocked = strict ? obs.state !== "confirmed" : obs.state === "mismatch";
    if (blocked) {
      say([alertRouteStop(obs)]);
      return false;
    }
    checked.add(step);
  }
  return true;
}

/** `setup go`'s read after A02, A06 and A07: a pending route is logged and the run goes on; a mismatch is its stop. */
export async function observeGoAfterActAlert(
  actId: string,
  alertInput: SetupAlertRouteInput,
  log: (text: string) => void,
  screenPrint?: (lines: readonly string[]) => void,
): Promise<true | Stop> {
  if (!ALERT_STEPS.has(actId)) return true;
  const [obs] = await observeAlertRoutes(alertInput, [
    alertTargetForStep(actId, alertInput.at, alertInput.answers, alertInput.cache),
  ]);
  if (obs === undefined) return true;
  if (obs.state === "mismatch") return alertRouteIssue(obs);
  log(`${obs.line}\n`);
  if (obs.state === "pending" && obs.pendingRecipients?.length)
    screenPrint?.([
      `Check your inbox now. AWS Notifications sent "AWS Notification - Subscription Confirmation" to ${obs.pendingRecipients.join(", ")}. Choose Confirm subscription in each mail. Setup keeps going and checks again before Warden starts.`,
    ]);
  return true;
}

export async function observeEarlyRegionalPager(opts: {
  readonly answers: SetupAlertAnswers;
  readonly at: { readonly partition: string; readonly region: string; readonly account: string };
  readonly aws: SetupAws;
  readonly release?: string;
  readonly retryCommand?: string;
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly cache?: AlertRouteCache;
  readonly stderr: (text: string) => void;
}): Promise<readonly string[] | null> {
  const [obs] = await observeAlertRoutes(
    {
      at: opts.at,
      aws: opts.aws,
      ...(opts.release === undefined ? {} : { release: opts.release }),
      ...(opts.retryCommand === undefined ? {} : { retryCommand: opts.retryCommand }),
      ...(opts.now === undefined ? {} : { now: opts.now }),
      ...(opts.sleep === undefined ? {} : { sleep: opts.sleep }),
      ...(opts.cache === undefined ? {} : { cache: opts.cache }),
    },
    [alertTargetForStep(ACT.bootstrap, opts.at, opts.answers, opts.cache)],
  );
  const observation = obs as AlertRouteObservation;
  if (observation.state === "mismatch") {
    opts.stderr(`${alertRouteStop(observation)}\n`);
    return null;
  }
  return observation.state === "confirmed"
    ? []
    : formatAlertClosingLines([observation], opts.release, opts.retryCommand);
}

type GrantReader = WindowAttachmentScope & Pick<WindowPort, "attachedPolicies">;

/** Capture the live writer before finish clears it. A resumed run must prove the
 * generation from the base and use the administrator's reader for that role. */
export function alertWindowReader(
  active: GrantReader | undefined,
  legacy: GrantReader | undefined,
  serial: GrantReader | undefined,
  generation: () => Promise<"V2" | undefined | null>,
) {
  return async () => {
    if (active) return active;
    const role = await generation();
    if (role === null || (role === "V2" && serial?.roleGeneration !== "2"))
      throw new WindowJournalHold("The approved deploy role could not be verified before the alert wait.");
    return role === "V2" ? serial : legacy;
  };
}

/** The deploy role read back: closed only when its attached policies were read and none is a deploy grant. */
export async function deployGrantReadback(window: GrantReader | null | undefined): Promise<DeployGrantReadback> {
  // No window port: this session cannot attach a deploy grant, so nothing of this run's is attached to wait over.
  if (window === null || window === undefined) return { closed: true, access: false };
  // Either hosting's set: an ECS window attaches Wardensec-Deploy-Ecs-n, never the names policyArns lists.
  const known = new Set(allWindowPolicies(window.policyArns));
  const attached = await nonFuseAttachments(window, await window.attachedPolicies());
  const grants = window.roleGeneration === "2" ? attached : attached.filter((arn) => known.has(arn));
  if (grants.length === 0) return { closed: true, access: true };
  return {
    closed: false,
    why: `${grants.length} ${windowDeployRoleName(window)} ${grants.length === 1 ? "policy is" : "policies are"} attached`,
  };
}

/**
 * `setup go`'s one alert checkpoint, before the act that starts the workload; every other act passes untouched. Its
 * ask and progress are printed here; a stop is returned whole for the run's own stop screen and record.
 */
export async function goAlertCheckpoint(
  actId: string,
  input: SetupAlertRouteInput,
  window: GrantReader | null | undefined | ReturnType<typeof alertWindowReader>,
  log: (text: string) => void,
  screenPrint: (lines: readonly string[]) => void,
  approvalEndMs?: number,
  closeWindow?: () => Promise<void>,
): Promise<true | "session" | Stop> {
  if (!ALERT_CHECKPOINT_ACTS.has(actId)) return true;
  const out = await waitForAlertCheckpoint({
    ...input,
    resume: input.retryCommand ?? pinnedAlertRetryCommand(input.release),
    deployGrant: async () => {
      await closeWindow?.();
      return deployGrantReadback(typeof window === "function" ? await window() : window);
    },
    ...(approvalEndMs === undefined ? {} : { approvalEndMs }),
    say: (lines) => {
      log(`${lines.join("\n")}\n`);
      screenPrint(lines);
    },
  });
  return out.state === "confirmed" ? true : out.state === "session" ? "session" : out.issue;
}
