import { join } from "node:path";
import { z } from "zod";
import { inRegion } from "../install/aws.js";
import { AwsCallError, type AwsCaller, isTransient } from "../install/aws-call.js";
import { WindowHeld, type WindowHolder, type WindowRefusal, windowDeployRoleName } from "../install/deploy-window.js";
import {
  type HeldWindow,
  openHeldWindow,
  proposalBudgetMs,
  SetupWindowSessionEnded,
  WindowCleanupError,
} from "../install/deploy-window-caller.js";
import { memberAuditName, REGIONAL_AUDIT_CAUSES, regionalAuditChangesMatch } from "../install/regional-audit.js";
import { deployRoleArnOf } from "../install/serial-window-authority.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import { shortCommand } from "../release/command.js";
import { type CanonLine, canonMatches } from "../release/files.js";
import { RECOVERABLE_SHELLS } from "./a02.js";
import { applyBootstrapStackChange, bootstrapChangeIdentity } from "./a06c.js";
import type { RegionalAuditIntent } from "./audit-regions.js";
import { type LocalStackOps, safeStackFailureReason } from "./gate-client.js";
import { type JournalIo, nodeJournalIo } from "./journal.js";
import { raiseSetupRefusal } from "./refusal.js";
import { classifyExpiry } from "./session.js";
import { type Described, describeOneStack } from "./stack-reads.js";
import type { SetupStop } from "./stop-screen.js";

export interface RegionalAuditOutcome {
  readonly region: string;
  readonly state: "completed" | "already_healthy" | "failed" | "not_started";
  readonly cause: string | null;
  /** Warden's own hold on that Region's stack: which stack, why, and the scoped step. */
  readonly lines?: readonly string[];
  /** Whose refusal AWS reported, which decides whether excluding the Region is offered. */
  readonly refusal?: RegionalRefusal;
  /** AWS refused a deploy-window call for want of access. The Region itself was never asked. */
  readonly accessRefused?: true;
  /** Another step held the deploy window, so AWS was never asked and refused nothing. */
  readonly holder?: WindowHolder;
}

/**
 * organization: a service control policy denies the Region explicitly. session: this session's own permissions refuse,
 * so excluding the Region would hide a grant that is missing. unnamed: AWS did not say. transient: throttled or
 * unavailable after the retries. other: any other AWS answer.
 */
export type RegionalRefusal = "organization" | "session" | "unnamed" | "transient" | "other";

const COMPLETED_FILE = "regional-audit-done.txt";
const TemplateOut = z.object({ TemplateBody: z.string() });

/** Ownership proof for an existing regional forwarding stack or empty REVIEW_IN_PROGRESS shell. */
export function isOwnedRegionalAuditStack(
  stack: Described,
  expected: {
    readonly account: string;
    readonly region: string;
    readonly stack: string;
    readonly installId: string;
    readonly deployRoleSuffix?: "V2";
  },
): boolean {
  const prefix = `arn:aws:cloudformation:${expected.region}:${expected.account}:stack/${expected.stack}/`;
  const installTags = (stack.Tags ?? []).filter((tag) => tag.Key === "wardensec:install");
  return (
    stack.StackId?.startsWith(prefix) === true &&
    stack.RoleARN === deployRoleArnOf({ ...expected, partition: "aws" }) &&
    installTags.length === 1 &&
    installTags[0]?.Value === expected.installId
  );
}

/** Read the set of Regions already completed in earlier runs of this journal directory. */
export function readCompletedAuditRegions(journalDir: string, files: JournalIo = nodeJournalIo()): Set<string> {
  const path = join(journalDir, COMPLETED_FILE);
  if (!files.exists(path)) return new Set();
  try {
    return new Set(
      files
        .read(path)
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((region) => memberAuditName(region) !== null),
    );
  } catch {
    return new Set();
  }
}

/** Record one completed Region immediately so a later failure leaves earlier Regions intact and skipped on resume. */
export function recordCompletedAuditRegion(
  journalDir: string,
  region: string,
  files: JournalIo = nodeJournalIo(),
): void {
  if (memberAuditName(region) === null) return;
  try {
    const existing = readCompletedAuditRegions(journalDir, files);
    if (existing.has(region)) return;
    existing.add(region);
    files.mkdir(journalDir);
    const body = `${[...existing].sort().join("\n")}\n`;
    const path = join(journalDir, COMPLETED_FILE);
    if (files.replace !== undefined) files.replace(path, body);
    else files.write(path, body);
  } catch {
    // Local resume state is best-effort; live stack verification remains authoritative.
  }
}

export interface ApprovedRegionalAuditInput {
  readonly heldSession?: import("./held-session.js").SetupHeldSession;
  readonly deployRoleSuffix?: "V2";
  readonly aws: AwsCaller;
  readonly account: string;
  readonly installId: string;
  readonly intent: RegionalAuditIntent;
  readonly parameters: Readonly<Record<string, string>>;
  readonly expectedCanon: CanonLine | undefined;
  readonly templateUrl: (stack: string) => Promise<string | null>;
  readonly issueOps: (region: string, stack: string, name: string) => Promise<LocalStackOps | null>;
  readonly sleep: (ms: number) => Promise<void>;
  readonly now: () => number;
  readonly deadline: number;
  readonly completed?: ReadonlySet<string>;
  readonly onCompleted?: (region: string) => void;
}

function stackParametersMatch(stack: Described, expected: Readonly<Record<string, string>>): boolean {
  const held = new Map<string, string>();
  for (const row of stack.Parameters ?? []) {
    if (row.ParameterKey !== undefined) held.set(row.ParameterKey, row.ParameterValue ?? "");
  }
  return Object.entries(expected).every(([key, value]) => held.get(key) === value);
}

export const REGIONAL_AUDIT_CONCURRENCY = 6;
const REFUSED = raiseSetupRefusal("BOOTSTRAP_AUDIT_REFUSED", "APPROVED");
const EXPIRED = "SESSION_EXPIRED";
const HELD = "GATE_DEPLOY_WINDOW_BUSY";
/** What applyBootstrapStackChange answers when the Region's stack rolled back, and when its change set failed. */
const STACK_FAILED = /did not settle: [A-Z_]*(FAILED|ROLLBACK)/;
const CHANGE_SET_FAILED = /change set status FAILED/;
type Entry = RegionalAuditIntent["regions"][number];

/** Waits before a throttled or unavailable Region read is sent again. The AWS door has already made its own retries. */
const READ_RETRY_MS = [2_000, 8_000] as const;
const SESSION_POLICIES: ReadonlySet<string> = new Set([
  "identity-based policy",
  "permissions boundary",
  "session policy",
]);

/** The last run's outcomes, by the approved intent, for the one stop screen runGo prints. */
const lastOutcomes = new WeakMap<RegionalAuditIntent, readonly RegionalAuditOutcome[]>();
const onStopScreen = new WeakSet<readonly RegionalAuditOutcome[]>();

function regionalRefusal(error: unknown): RegionalRefusal | undefined {
  if (!(error instanceof AwsCallError)) return undefined;
  if (error.deniedBy === "service control policy") return "organization";
  if (SESSION_POLICIES.has(error.deniedBy ?? error.noAllowIn ?? "")) return "session";
  if (isTransient(error.code, error.httpStatus)) return "transient";
  return /AccessDenied|Unauthorized/.test(error.code) ? "unnamed" : "other";
}

/** The refused window in its own type, so the lines after it can say who holds it or that AWS refused access. */
class WindowNotOpened extends Error {
  constructor(readonly refusal: WindowRefusal) {
    super(refusal.detail);
  }
}
const holderOf = (error: unknown): WindowHolder | undefined =>
  error instanceof WindowHeld
    ? error.holder
    : error instanceof WindowNotOpened
      ? (error.refusal.holder ??
        // This run's own lease, written and not confirmed closed.
        (error.refusal.heldUntilMs === undefined
          ? undefined
          : { opener: "admin", plan: "", own: true, untilMs: error.refusal.heldUntilMs }))
      : undefined;
const windowAccessRefused = (error: unknown): boolean =>
  error instanceof WindowNotOpened &&
  !error.refusal.serviceFault &&
  (error.refusal.deniedBy !== undefined ||
    error.refusal.noAllowIn !== undefined ||
    /AccessDenied|Unauthorized/.test(error.refusal.detail));

/** us-east-1 first, where global events arrive, then the home Region's neighbours, then the rest in plan order. */
function runOrder(intent: RegionalAuditIntent): readonly Entry[] {
  const home = intent.regions[0]?.rules[0]?.target.arn.split(":")[3];
  const near = `${home?.split("-")[0]}-`;
  const rank = ({ region }: Entry) => (region === GLOBAL_REGION ? 0 : region.startsWith(near) ? 1 : 2);
  return [...intent.regions].sort((a, b) => rank(a) - rank(b));
}

async function existingRegion(input: ApprovedRegionalAuditInput, { region, stack }: Entry, aws: AwsCaller) {
  const current = await describeOneStack(aws, stack, false);
  // The bootstrap session alone proves and recovers an empty shell. A foreign tag always refuses it.
  const shell = RECOVERABLE_SHELLS.has(current?.StackStatus ?? "");
  if (
    current === null ||
    (shell && !(current.Tags ?? []).some((t) => t.Key === "wardensec:install" && t.Value !== input.installId))
  )
    return null;
  if (
    !isOwnedRegionalAuditStack(current, {
      account: input.account,
      region,
      stack,
      installId: input.installId,
      ...(input.deployRoleSuffix ? { deployRoleSuffix: input.deployRoleSuffix } : {}),
    })
  )
    return "REGION_STACK_UNOWNED";
  if (!/^(?:CREATE|UPDATE)_COMPLETE$/.test(current.StackStatus ?? "")) return REGIONAL_AUDIT_CAUSES.stackFailed;
  if (!input.expectedCanon || !stackParametersMatch(current, input.parameters)) return "BOOTSTRAP_AUDIT_DRIFT";
  const held = await aws.call(
    "cloudformation",
    "GetTemplate",
    { StackName: stack, TemplateStage: "Original" },
    TemplateOut,
  );
  return canonMatches(input.expectedCanon.name, Buffer.from(held.TemplateBody), input.expectedCanon)
    ? "already_healthy"
    : "BOOTSTRAP_AUDIT_DRIFT";
}

// The journal accepts one claim at a time. A change set can build in AWS while another Region uses
// the writer. Never yield during a send, a retry, or between an execute marker and its terminal proof.
function regionalWriter() {
  let tail = Promise.resolve();
  const acquire = async () => {
    const previous = tail;
    let release!: () => void;
    tail = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    return release;
  };
  return async <T>(sleep: ApprovedRegionalAuditInput["sleep"], run: (poll: typeof sleep) => Promise<T>) => {
    let release = await acquire();
    try {
      return await run(async (ms) => {
        release();
        try {
          await sleep(ms);
        } finally {
          release = await acquire();
        }
      });
    } finally {
      release();
    }
  };
}

export async function reconcileApprovedRegionalAudit(
  input: ApprovedRegionalAuditInput,
): Promise<readonly RegionalAuditOutcome[]> {
  const entries = input.intent.regions;
  const results = new Map<string, RegionalAuditOutcome>();
  const pending = runOrder(input.intent).filter(({ region }) => {
    if (!input.completed?.has(region)) return true;
    results.set(region, { region, state: "already_healthy", cause: null });
    return false;
  });
  let batch: HeldWindow | undefined;
  let stopped: string | undefined;
  let holder: WindowHolder | undefined;
  const stop = new Error("Regional forwarding stopped before dispatch.");
  const write = regionalWriter();
  const retained = () => input.heldSession?.retained || batch?.retained;
  const stopCause = () => (retained() ? REFUSED : input.now() >= input.deadline ? EXPIRED : undefined);
  const complete = (region: string, state: "already_healthy" | "completed") => {
    results.set(region, { region, state, cause: null });
    input.onCompleted?.(region);
  };
  const fail = (region: string, cause: string, error?: unknown) => {
    const refusal = regionalRefusal(error);
    results.set(region, {
      region,
      state: "failed",
      cause,
      ...(error ? { lines: [regionalError(error)] } : {}),
      ...(refusal ? { refusal } : {}),
      ...(windowAccessRefused(error) ? { accessRefused: true as const } : {}),
    });
  };
  // One throttled Region must not stop an install: read it again before it counts as failed.
  const readRegion = async (entry: Entry, aws: AwsCaller) => {
    for (const wait of READ_RETRY_MS) {
      try {
        return await existingRegion(input, entry, aws);
      } catch (error) {
        if (regionalRefusal(error) !== "transient" || input.now() + wait >= input.deadline) throw error;
        await input.sleep(wait);
      }
    }
    return existingRegion(input, entry, aws);
  };
  const refused = (region: string, error: unknown) => {
    if (input.heldSession && (error instanceof SetupWindowSessionEnded || error instanceof WindowCleanupError)) {
      stopped = REFUSED;
      throw error;
    }
    if (error === stop) return;
    holder ??= holderOf(error);
    // Nothing was sent for this Region. It waits with the rest for the hold to end.
    if (holder) stopped = HELD;
    else if (classifyExpiry(error) === "expired") stopped = EXPIRED;
    else if (error instanceof AwsCallError && error.code === "BOOTSTRAP_STACK_HELD")
      results.set(region, { region, state: "failed", cause: error.code, lines: (error.detail ?? "").split("\n") });
    else fail(region, REFUSED, error);
  };

  // Admit in plan order, so a refused read can stop the next Region before it touches AWS.
  async function* remaining() {
    for (const entry of pending) {
      // An executing serial claim also reports retained until its terminal read. Wait for
      // that writer before deciding whether the retention outlived the operation.
      if (retained()) await write(input.sleep, async () => undefined);
      stopped ??= stopCause();
      if (stopped) return;
      const { region } = entry;
      const aws = inRegion(input.aws, region);
      let existing: string | null;
      try {
        existing = await readRegion(entry, aws);
      } catch (error) {
        if (classifyExpiry(error) === "expired") {
          stopped = EXPIRED;
          return;
        }
        fail(region, raiseSetupRefusal(REGIONAL_AUDIT_CAUSES.readFailed, "APPROVED"), error);
        continue;
      }
      if (existing === "already_healthy") complete(region, existing);
      else if (existing !== null) fail(region, existing);
      else yield entry;
    }
  }
  const prepare = async ({ region, stack }: Entry) => {
    const url = await input.templateUrl(stack).catch(() => null);
    if (!url) {
      fail(region, raiseSetupRefusal("BOOTSTRAP_TEMPLATE_UNREAD", "APPROVED"));
      return null;
    }
    const { name } = bootstrapChangeIdentity("a06", url, region, input.parameters);
    const ops = await input.issueOps(region, stack, name);
    if (!ops) {
      fail(region, REFUSED);
      return null;
    }
    return { region, stack, url, ops };
  };
  type Prepared = NonNullable<Awaited<ReturnType<typeof prepare>>>;
  const check = (proposedRegion?: string) => {
    const reason = stopped === REFUSED || stopped === HELD ? stopped : stopCause();
    if (reason) {
      stopped = reason;
      if (proposedRegion)
        results.set(proposedRegion, {
          region: proposedRegion,
          state: "failed",
          cause: reason,
          lines: [
            `${proposedRegion}: setup stopped after creating the change set. Resume to verify it before execution.`,
          ],
        });
      throw stop;
    }
  };
  const deploy = async ({ region, stack, url, ops }: Prepared) => {
    await write(input.sleep, async (proposalSleep) => {
      check();
      const done = await applyBootstrapStackChange(
        { aws: inRegion(input.aws, region), sleep: input.sleep },
        {
          url,
          region,
          issue: async () => ops,
          regional: {
            window: batch,
            sleep: async (ms) => {
              await proposalSleep(ms);
              check(region);
            },
            check: () => check(region),
          },
          heldSession: input.heldSession,
        },
        "a06",
        {},
        input.parameters,
        (rows) =>
          Promise.resolve(
            regionalAuditChangesMatch(
              rows.map((row) => ({
                action: row.action,
                logical_id: row.logicalId,
                resource_type: row.resourceType,
              })),
            ),
          ),
        { stack, type: "CREATE" },
      );
      if (done === "done") return complete(region, "completed");
      // CloudFormation's own failure is this Region's. Any other answer is about the window or the session.
      results.set(region, {
        region,
        state: "failed",
        cause: STACK_FAILED.test(done) ? REGIONAL_AUDIT_CAUSES.stackFailed : REFUSED,
        lines: [safeStackFailureReason(done, 240)],
        ...(CHANGE_SET_FAILED.test(done) ? { refusal: "other" as const } : {}),
      });
    });
  };
  const jobs = remaining();
  const worker = async (first?: Prepared) => {
    if (first) await deploy(first).catch((error) => refused(first.region, error));
    while (!stopped) {
      const next = await jobs.next();
      if (next.done) return;
      try {
        const ready = await prepare(next.value);
        if (ready) await deploy(ready);
      } catch (error) {
        refused(next.value.region, error);
      }
    }
  };
  let closureFailed = false;
  try {
    for (;;) {
      const next = await jobs.next();
      if (next.done) break;
      const first = await prepare(next.value).catch((error) => {
        refused(next.value.region, error);
        return null;
      });
      if (!first) continue;
      stopped ??= stopCause();
      if (stopped) break;
      try {
        const port = first.ops.window;
        if (input.heldSession && port.roleGeneration === "2") {
          const opened = await input.heldSession.acquire(port, 2 * 60_000 + proposalBudgetMs());
          if (!opened.ok) throw new WindowNotOpened(opened);
        } else {
          const opened = await openHeldWindow(port);
          if (!opened.ok) throw new WindowNotOpened(opened);
          batch = opened.held;
        }
      } catch (error) {
        stopped = REFUSED;
        refused(first.region, error);
        break;
      }
      const workers = Array.from({ length: Math.min(REGIONAL_AUDIT_CONCURRENCY, pending.length) }, (_, i) =>
        worker(i === 0 ? first : undefined),
      );
      const settled = await Promise.allSettled(workers);
      for (const result of settled) if (result.status === "rejected") throw result.reason;
      break;
    }
  } finally {
    if (batch) closureFailed = (await batch.finish()).state !== "released";
  }
  const outcomes: RegionalAuditOutcome[] = entries.map(
    ({ region }) =>
      results.get(region) ?? {
        region,
        state: "not_started",
        cause: stopped ?? REFUSED,
        ...(holder ? { holder } : {}),
      },
  );
  if (closureFailed) {
    const last = outcomes.reduce((index, o, i) => (o.state === "completed" || o.state === "failed" ? i : index), -1);
    const entry = outcomes[last];
    const warning = "Regional deployment window closure is unverified. Check the deployment journal before resuming.";
    if (!entry) throw new WindowCleanupError(warning, windowDeployRoleName(batch?.lease.journalPort ?? {}));
    outcomes[last] = {
      ...entry,
      state: "failed",
      cause: entry.cause ?? REFUSED,
      lines: [...(entry.lines ?? []), warning],
    };
  }
  lastOutcomes.set(input.intent, outcomes);
  onStopScreen.add(outcomes);
  return outcomes;
}

const isOpen = (o: RegionalAuditOutcome) => o.state === "failed" || o.state === "not_started";
const STACK_CAUSES: ReadonlySet<string> = new Set([
  REGIONAL_AUDIT_CAUSES.stackFailed,
  "REGION_STACK_UNOWNED",
  "BOOTSTRAP_AUDIT_DRIFT",
  "BOOTSTRAP_STACK_HELD",
]);

/** The causes that leave a stack in the Region, which the installed gate reports and never replaces. */
const STANDING_STACK: ReadonlySet<string> = new Set([
  REGIONAL_AUDIT_CAUSES.stackFailed,
  "REGION_STACK_UNOWNED",
  "BOOTSTRAP_STACK_HELD",
]);

/** Whether leaving the Region out is an honest way on: never for a grant this session lacks, nor for a shared cause. */
function excludable(o: RegionalAuditOutcome): boolean {
  if (o.state !== "failed" || o.region === GLOBAL_REGION || o.refusal === "session") return false;
  return o.refusal !== undefined || STACK_CAUSES.has(o.cause ?? "");
}

const RECOVER_WINDOW = shortCommand("setup", "recover", ["--window"]);
const STILL_HELD = "Another Warden step still holds the deploy window.";
const heldUntil = ({ untilMs }: WindowHolder) =>
  new Date(Math.ceil(untilMs / 1000) * 1000).toISOString().replace(".000Z", "Z");
const OPENER_WORDS: Readonly<Record<string, string>> = {
  admin: "an earlier setup run",
  gate: "the install service",
  retire: "a signed removal",
};

function heldLines(holder: WindowHolder, regions: string, resumeCommand: string): string[] {
  const who = holder.own
    ? "this setup's own earlier attempt"
    : (OPENER_WORDS[holder.opener ?? ""] ?? "an earlier step");
  return [
    `Regional forwarding has not started in: ${regions}`,
    `${STILL_HELD} AWS did not refuse access to these Regions.`,
    `Holder: ${who}${holder.plan ? ` for plan ${holder.plan.slice(0, 8)}` : ""}`,
    `Hold ends: ${heldUntil(holder)}`,
    "At or after that time, run:",
    `  ${RECOVER_WINDOW}`,
    "Then resume:",
    `  ${resumeCommand}`,
  ];
}

const inRegions = (rows: readonly RegionalAuditOutcome[]) => rows.map(({ region }) => region).join(", ");

/** Saves the exclusion, then makes a new plan: `setup go` plans from the saved answers and takes no such option itself. */
function planWithout(regions: readonly string[], fresh: string): string {
  const [go = fresh] = fresh.split(" --parameter ");
  const list = [...new Set(regions)].sort().join(",");
  return `${go.replace("setup go", "setup answers")} --expert --audit-region-opt-out ${list} && ${fresh}`;
}

/**
 * The stop for the last run of this approved intent, or null when every Region was covered or nothing ran. An approved
 * plan is hash-bound, so excluding a Region needs a fresh plan, whose approval screen lists it.
 */
export function regionalAuditStop(
  intent: RegionalAuditIntent | undefined,
  commands: { readonly fresh: string; readonly resume: string },
): SetupStop | null {
  const outcomes = intent && lastOutcomes.get(intent);
  const open = outcomes?.filter(isOpen) ?? [];
  if (!intent || !outcomes || open.length === 0) return null;
  const holder = open.find((o) => o.holder)?.holder;
  if (holder && open.every((o) => o.holder))
    return {
      code: raiseSetupRefusal(HELD, "APPROVED"),
      cause: `${STILL_HELD} Regional forwarding has not started in ${inRegions(open)}.`,
      detail: [`At or after ${heldUntil(holder)}, run the next command. Then resume: ${commands.resume}`],
      next: RECOVER_WINDOW,
    };
  const failed = open.filter(({ state }) => state === "failed");
  const waiting = open.filter(({ state }) => state === "not_started");
  const expired = open.some(({ cause }) => cause === EXPIRED);
  const denied = expired ? [] : failed.filter((o) => o.refusal === "organization");
  const candidates = expired ? [] : failed.filter(excludable);
  const without = (rows: readonly RegionalAuditOutcome[]) =>
    planWithout([...intent.opted_out, ...rows.map((o) => o.region)], commands.fresh);
  const errors = new Map<string, RegionalAuditOutcome[]>();
  for (const row of failed) {
    const said = (row.lines ?? []).filter(Boolean).join(" ") || (row.cause ?? "FAILED");
    errors.set(said, [...(errors.get(said) ?? []), row]);
  }
  const by = (refusal: RegionalRefusal) => failed.filter((o) => o.refusal === refusal);
  const session = by("session");
  const excluded = denied.filter(excludable);
  const others = candidates.filter((o) => o.refusal !== "organization");
  const detail = [
    ...[...errors].map(([said, rows]) => `${inRegions(rows)}: ${said}`),
    ...(waiting.length ? [`Not started: ${inRegions(waiting)}.`] : []),
    ...(holder
      ? [`${STILL_HELD} At or after ${heldUntil(holder)}, run ${RECOVER_WINDOW}, then go on from this screen.`]
      : []),
    ...(expired ? ["Renew the installer session for this account before resuming."] : []),
    ...(denied.length
      ? [
          `A service control policy in your organization denies this in ${inRegions(denied)}. Resuming fails the same way.`,
        ]
      : []),
    ...(denied.some(({ region }) => region === GLOBAL_REGION)
      ? [
          `${GLOBAL_REGION} cannot be left out: global AWS events arrive there. Ask your organization's administrator to allow CloudFormation and EventBridge in it.`,
        ]
      : []),
    ...(excluded.length
      ? [
          `The next command saves that choice and makes a new plan without live detection in ${inRegions(excluded)}. Steps already in place are kept.`,
          `If the policy is changed instead, resume the approved plan: ${commands.resume}`,
        ]
      : []),
    ...(session.length
      ? [
          `This session is missing a permission in ${inRegions(session)}. Grant the refused action named above, then resume.`,
        ]
      : []),
    ...(others.length
      ? [
          `If ${inRegions(others)} cannot be fixed, a new plan can go on without live detection there: ${without([...excluded, ...others])}`,
        ]
      : []),
  ];
  const leaving = [...excluded, ...others];
  // No resource reads the hub's Region list, and CloudFormation refuses an update that changes nothing else.
  if (leaving.length) {
    const blocked = leaving.filter(({ cause }) => STANDING_STACK.has(cause ?? ""));
    const tried = leaving.filter((row) => !blocked.includes(row));
    detail.push(
      `The hub keeps the Region list it was deployed with. After setup the console still lists ${inRegions(leaving)} as a gap.`,
      ...(tried.length ? [`Warden keeps trying to forward from ${inRegions(tried)}.`] : []),
      ...(blocked.length
        ? [`Warden does not try again in ${inRegions(blocked)} until the forwarding stack standing there is removed.`]
        : []),
    );
  }
  return {
    code: expired
      ? raiseSetupRefusal("GO_SESSION_ENDED", "APPROVED")
      : failed.length > 0 && failed.every(({ refusal }) => refusal === "transient")
        ? raiseSetupRefusal("REGION_READ_FAILED", "APPROVED")
        : REFUSED,
    cause: failed.length
      ? `Regional forwarding failed in ${inRegions(failed)}.`
      : `Regional forwarding did not start in ${inRegions(waiting)}.`,
    detail,
    next: excluded.length ? without(excluded) : commands.resume,
  };
}

/** AWS can refuse another action than the one called, such as iam:PassRole inside CreateChangeSet. That one is missing. */
function refusedAction({ service, action, deniedAction }: AwsCallError): string {
  if (deniedAction === null || deniedAction.toLowerCase() === `${service}:${action}`.toLowerCase()) return "";
  return ` (refused action: ${deniedAction})`;
}

export function regionalError(error: unknown): string {
  const reason =
    error instanceof AwsCallError
      ? `${error.service}:${error.action} ${error.code}${refusedAction(error)}`
      : error instanceof Error
        ? `${error.name}: ${error.message}`
        : "No deployment response";
  return safeStackFailureReason(reason, 240);
}

/** Counts describe attempted outcomes and unstarted Regions separately. */
export function formatRegionalAuditLines(outcomes: readonly RegionalAuditOutcome[], resumeCommand: string): string[] {
  if (outcomes.length === 0) return [];
  const covered = outcomes.filter((o) => o.state === "completed" || o.state === "already_healthy").length;
  const failed = outcomes.filter((o) => o.state === "failed");
  const unstarted = outcomes.filter((o) => o.state === "not_started");
  const summary = `Regional forwarding: ${covered} of ${outcomes.length} Regions covered, ${failed.length} failed, ${unstarted.length} not started.`;
  if (failed.length === 0 && unstarted.length === 0) return [summary];
  const holder = unstarted.find((o) => o.holder)?.holder;
  const held = holder ? heldLines(holder, inRegions(unstarted.filter((o) => o.holder)), resumeCommand) : [];
  if (held.length && !failed.length) return [summary, ...held];
  const causes = new Map<string, number>();
  for (const outcome of [...failed, ...unstarted]) {
    if (!outcome.cause && outcome.state === "not_started") continue;
    const cause = outcome.cause ?? "FAILED";
    causes.set(cause, (causes.get(cause) ?? 0) + 1);
  }
  return [
    summary,
    ...[...causes].map(([cause, count]) => `  ${cause}: ${count}.`),
    ...(failed.length ? [`Failed Regions: ${failed.map((row) => row.region).join(", ")}.`] : []),
    ...(unstarted.length ? [`Regions not started: ${unstarted.map((o) => o.region).join(", ")}.`] : []),
    ...new Set([...failed, ...unstarted].flatMap((o) => (o.lines ?? []).filter(Boolean))),
    ...(causes.has("SESSION_EXPIRED") ? ["Renew the installer session for this account before resuming."] : []),
    ...(causes.has("REGION_READ_FAILED") ? ["Check CloudFormation read access in the failed Regions."] : []),
    ...(failed.some((o) => o.accessRefused || ["organization", "session", "unnamed"].includes(o.refusal ?? ""))
      ? ["Verify the account, Region and deployment role access to the installation service before resuming."]
      : []),
    ...held,
    // The stop screen that follows these outcomes names the one next command, which may not be the resume.
    ...(onStopScreen.has(outcomes) ? [`Resume the approved plan: ${resumeCommand}`] : ["Next:", `  ${resumeCommand}`]),
  ];
}
