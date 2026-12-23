import { join } from "node:path";
import { z } from "zod";
import { inRegion } from "../install/aws.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { windowDeployRoleName } from "../install/deploy-window.js";
import {
  type HeldWindow,
  openHeldWindow,
  SETUP_PROPOSAL_ESTIMATE_MS,
  SetupWindowSessionEnded,
  WindowCleanupError,
} from "../install/deploy-window-caller.js";
import { memberAuditName, REGIONAL_AUDIT_CAUSES, regionalAuditChangesMatch } from "../install/regional-audit.js";
import { deployRoleArnOf } from "../install/serial-window-authority.js";
import { type CanonLine, canonMatches } from "../release/files.js";
import { RECOVERABLE_SHELLS } from "./a02.js";
import { applyBootstrapStackChange, bootstrapChangeIdentity } from "./a06c.js";
import type { RegionalAuditIntent } from "./audit-regions.js";
import { type LocalStackOps, safeStackFailureReason } from "./gate-client.js";
import { type JournalIo, nodeJournalIo } from "./journal.js";
import { raiseSetupRefusal } from "./refusal.js";
import { classifyExpiry } from "./session.js";
import { type Described, describeOneStack } from "./stack-reads.js";

export interface RegionalAuditOutcome {
  readonly region: string;
  readonly state: "completed" | "already_healthy" | "failed" | "not_started";
  readonly cause: string | null;
  /** Warden's own hold on that Region's stack: which stack, why, and the scoped step. */
  readonly lines?: readonly string[];
}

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
type Entry = RegionalAuditIntent["regions"][number];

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
  const pending = entries.filter(({ region }) => {
    if (!input.completed?.has(region)) return true;
    results.set(region, { region, state: "already_healthy", cause: null });
    return false;
  });
  let batch: HeldWindow | undefined;
  let stopped: string | undefined;
  const stop = new Error("Regional forwarding stopped before dispatch.");
  const write = regionalWriter();
  const retained = () => input.heldSession?.retained || batch?.retained;
  const stopCause = () => (retained() ? REFUSED : input.now() >= input.deadline ? EXPIRED : undefined);
  const complete = (region: string, state: "already_healthy" | "completed") => {
    results.set(region, { region, state, cause: null });
    input.onCompleted?.(region);
  };
  const fail = (region: string, cause: string, error?: unknown) =>
    results.set(region, { region, state: "failed", cause, ...(error ? { lines: [regionalError(error)] } : {}) });
  const refused = (region: string, error: unknown) => {
    if (input.heldSession && (error instanceof SetupWindowSessionEnded || error instanceof WindowCleanupError)) {
      stopped = REFUSED;
      throw error;
    }
    if (error === stop) return;
    if (classifyExpiry(error) === "expired") stopped = EXPIRED;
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
        existing = await existingRegion(input, entry, aws);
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
    const reason = stopped === REFUSED ? REFUSED : stopCause();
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
      if (done === "done") complete(region, "completed");
      else fail(region, REFUSED);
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
          const opened = await input.heldSession.acquire(port, 2 * 60_000 + SETUP_PROPOSAL_ESTIMATE_MS);
          if (!opened.ok) throw new Error(opened.detail);
        } else {
          const opened = await openHeldWindow(port);
          if (!opened.ok) throw new Error(opened.detail);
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
    ({ region }) => results.get(region) ?? { region, state: "not_started", cause: stopped ?? REFUSED },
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
  return outcomes;
}

export function regionalError(error: unknown): string {
  const reason =
    error instanceof AwsCallError
      ? `${error.service}:${error.action} ${error.code}`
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
    ...(causes.has("BOOTSTRAP_SCOPE_UNREAD") || causes.has(REFUSED)
      ? ["Verify the account, Region and deployment role access to the installation service before resuming."]
      : []),
    "Next:",
    `  ${resumeCommand}`,
  ];
}
