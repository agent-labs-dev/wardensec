import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { formatStop, type Stop } from "../cli/stop-format.js";
import { wrapLines } from "../cli/terminal.js";
import { BOOTSTRAP_WINDOW_MS, type BootstrapWindowState, bootstrapWindowState } from "../gate/mode.js";
import { inRegion } from "../install/aws.js";
import type { AwsCaller } from "../install/aws-call.js";
import { APPLIER_STACK, STACK_NAMES } from "../install/contract.js";
import { ExitCode, exitCodeForStopClass, STOP_CLASSES } from "../model/exit.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import { BOOTSTRAP_STACKS } from "./a02.js";
import { monthlyPlanCost } from "./act.js";
import { GO_PUBLIC_RETRY_REPLY, SESSION_PROGRESS } from "./go-output.js";
import type { WholePlan } from "./go-plan.js";
import { monthlyWithUsage, removalRetention } from "./go-summary.js";
import type { JournalIo } from "./journal.js";
import { describeOneStack } from "./stack-reads.js";

export type AccountObservation = {
  readonly stacks: readonly { readonly name: string; readonly status: string }[];
  readonly unread: readonly string[];
  readonly bootstrapUntil?: string;
  readonly bootstrapWindow?: BootstrapWindowState;
};

export function readStopAccount(aws: AwsCaller, plan: WholePlan, nowMs?: number): Promise<AccountObservation> {
  const targets = new Map<string, string>();
  for (const act of plan.acts) if (act.stack) targets.set(act.stack, act.region ?? plan.region);
  if (plan.acts.some((act) => act.id === "A02")) {
    for (const stack of [...BOOTSTRAP_STACKS, APPLIER_STACK]) targets.set(stack, plan.region);
  }
  for (const target of plan.regional_audit?.regions ?? []) targets.set(target.stack, target.region);
  return observeStopStacks(aws, plan.account, targets, nowMs);
}

async function observeStopStacks(
  aws: AwsCaller,
  account: string,
  targets: ReadonlyMap<string, string>,
  nowMs = Date.now(),
): Promise<AccountObservation> {
  const reads = await Promise.allSettled(
    [...targets].map(async ([name, region]) => {
      const stack = await describeOneStack(inRegion(aws, region), name, true, true);
      if (stack === null) return null;
      if (
        stack.StackName !== name ||
        !["aws", "aws-us-gov", "aws-cn"].some((partition) =>
          stack.StackId?.startsWith(`arn:${partition}:cloudformation:${region}:${account}:stack/${name}/`),
        ) ||
        !stack.StackStatus ||
        !/^[A-Z_]{1,40}$/.test(stack.StackStatus)
      )
        throw new Error("Unverified stack description");
      return { ...stack, name, status: stack.StackStatus };
    }),
  );
  const stacks: { name: string; status: string }[] = [];
  const unread: string[] = targets.size === 0 ? ["stack inventory"] : [];
  let bootstrapUntil: string | undefined;
  let bootstrapWindow: BootstrapWindowState | null = null;
  for (const [index, name] of [...targets.keys()].entries()) {
    const result = reads[index];
    if (result?.status !== "fulfilled") {
      unread.push(name);
      continue;
    }
    const stack = result.value;
    if (stack === null || stack.status === "DELETE_COMPLETE") continue;
    stacks.push({ name, status: stack.status });
    if (name === STACK_NAMES.gate) {
      const marker = stack.Parameters?.find((entry) => entry.ParameterKey === "GateBootstrap")?.ParameterValue;
      const created = stack.CreationTime?.getTime();
      const stackCreatedAtMs = created !== undefined && created > 0 ? created : undefined;
      bootstrapWindow = bootstrapWindowState({ marker, stackCreatedAtMs, nowMs });
      if (marker === "yes" && stackCreatedAtMs !== undefined)
        bootstrapUntil = new Date(stackCreatedAtMs + BOOTSTRAP_WINDOW_MS).toISOString();
    }
  }
  return {
    stacks,
    unread,
    ...(bootstrapUntil === undefined ? {} : { bootstrapUntil }),
    ...(bootstrapWindow === null ? {} : { bootstrapWindow }),
  };
}

export function observedPlanCosts(plan: WholePlan, account: AccountObservation, includeRetention = true): string[] {
  const names = new Set(account.stacks.filter(({ status }) => status !== "REVIEW_IN_PROGRESS").map(({ name }) => name));
  const standing = plan.acts.filter((act) =>
    act.stack ? names.has(act.stack) : act.id === "A02" && BOOTSTRAP_STACKS.some((name) => names.has(name)),
  );
  if (standing.length === 0) return [];
  const sum = monthlyPlanCost(standing.map((act) => ({ id: act.id, stack: act.stack, usd: act.usd_per_month })));
  const incomplete = account.unread.length > 0 || standing.some((act) => act.cost_incomplete);
  return [
    `While they stand: ${monthlyWithUsage(sum, incomplete, " at list prices,")}.`,
    ...(includeRetention ? removalRetention({ ...plan, acts: standing }, "stop") : []),
  ];
}

export interface SetupStop extends Omit<Stop, "next"> {
  readonly next?: string;
  readonly approvalUntil?: string;
  readonly logPath?: string;
  readonly accountDetail?: readonly string[];
}

/** The JSON record and the screen use the same evidence and exit contract. */
export function renderStopScreen(stop: SetupStop, account: AccountObservation | null, columns = 80) {
  const stopClass = STOP_CLASSES[stop.code];
  const detail = (stop.detail ?? []).filter((line) => line.trim().length > 0);
  const record = {
    kind: "warden.stop" as const,
    version: 1 as const,
    code: stop.code,
    origin: stop.origin ?? "warden",
    class: stopClass,
    exit: exitCodeForStopClass(stopClass),
    cause: stop.cause,
    detail,
    nextCommand: stop.next ?? null,
    account,
    approvalUntil: stop.approvalUntil ?? null,
    logPath: stop.logPath ?? null,
  };
  const standing = account?.stacks.filter(({ status }) => status !== "REVIEW_IN_PROGRESS") ?? [];
  const reported =
    account === null
      ? "unread"
      : standing.length > 0
        ? standing.map(({ name, status }) => `${name} (${status})`).join(", ")
        : account.unread.length > 0
          ? "unread"
          : "none";
  const lines = formatStop({ code: stop.code, cause: stop.cause }, columns).lines;
  lines.push(
    ...detail,
    ...wrapLines(
      [
        ...(stop.code === "GO_SESSION_ENDED" && !detail.some((line) => line.includes("Nothing is lost"))
          ? [SESSION_PROGRESS]
          : []),
        `Earlier steps that remain in place: ${reported}.`,
        ...(account?.unread.length ? [`Stack reads incomplete: ${account.unread.join(", ")}.`] : []),
        ...(stop.accountDetail ?? []),
        ...(account?.bootstrapUntil && !detail.some((line) => line.includes(account.bootstrapUntil ?? ""))
          ? [`Bootstrap window deadline: ${account.bootstrapUntil}.`]
          : []),
        ...(stop.approvalUntil && !detail.some((line) => line.includes(stop.approvalUntil ?? ""))
          ? [`Plan approval deadline: ${stop.approvalUntil}.`]
          : []),
      ],
      columns,
    ),
  );
  if (stop.logPath) lines.push(`Run log: ${stop.logPath}`);
  if (stop.next) lines.push("Next:", `  ${stop.next}`);
  return { lines, record, exit: record.exit };
}

export async function reportApprovedStop(
  issue: SetupStop,
  plan: WholePlan,
  aws: AwsCaller,
  output: {
    readonly columns: number;
    readonly approvalEnd: number;
    readonly deadlines?: (window?: BootstrapWindowState) => readonly string[];
    readonly nowMs?: number;
    readonly path: string;
    readonly write: (text: string) => void;
    readonly append: (text: string) => void;
    readonly scrub: (text: string) => string;
  },
) {
  const account = await readStopAccount(aws, plan, output.nowMs);
  const rendered = renderStopScreen(
    {
      ...issue,
      detail: [...(issue.detail ?? []), ...(output.deadlines?.(account.bootstrapWindow) ?? [])],
      logPath: output.path,
      approvalUntil: new Date(output.approvalEnd).toISOString(),
      accountDetail: observedPlanCosts(plan, account, issue.code !== "GO_SESSION_ENDED"),
    },
    account,
    output.columns,
  );
  const exit = writeStopReport(rendered, output);
  return exit === ExitCode.RETRY ? GO_PUBLIC_RETRY_REPLY : exit;
}

function writeStopReport(
  rendered: ReturnType<typeof renderStopScreen>,
  output: {
    readonly write: (text: string) => void;
    readonly append: (text: string) => void;
    readonly scrub: (text: string) => string;
  },
) {
  const { cause, detail, nextCommand } = rendered.record;
  const record = {
    ...rendered.record,
    cause: output.scrub(cause),
    detail: detail.map((line) => output.scrub(line)),
    nextCommand: nextCommand === null ? null : output.scrub(nextCommand),
  };
  let lines = rendered.lines;
  try {
    output.append(`${JSON.stringify(record)}\n`);
  } catch {
    lines = lines.map((line) => (line.startsWith("Run log: ") ? "The run log could not be written." : line));
  }
  output.write(`${lines.join("\n")}\n`);
  return rendered.exit;
}

/** These commands know the local install's stack names; regional readback is reported by their own inventory. */
export async function reportOperationStop(
  command: "upgrade" | "rollback" | "uninstall",
  issue: SetupStop,
  aws: AwsCaller,
  input: {
    readonly region: string;
    readonly account: string;
    readonly dir: string;
    readonly hostDir: string;
    readonly files: JournalIo;
    readonly write: (text: string) => void;
    readonly scrub: (text: string) => string;
  },
) {
  const targets = new Map<string, string>(
    [...Object.values(STACK_NAMES), ...BOOTSTRAP_STACKS, APPLIER_STACK].map((name) => [
      name,
      name === STACK_NAMES.hubGlobal ? GLOBAL_REGION : input.region,
    ]),
  );
  const account = await observeStopStacks(aws, input.account, targets);
  const name = `${command}-${randomBytes(12).toString("hex")}.log`;
  input.files.mkdir(input.dir);
  return writeStopReport(
    renderStopScreen(
      { ...issue, logPath: join(input.hostDir, name) },
      {
        ...account,
        unread:
          issue.code === "UNINSTALL_NOT_SIGNED" ? account.unread : [...account.unread, "regional forwarding stacks"],
      },
    ),
    {
      ...input,
      append: (text) => {
        const path = join(input.dir, name);
        if (input.files.claim === undefined) input.files.write(path, text);
        else if (!input.files.claim(path, text)) throw new Error("The stop log could not be created.");
      },
    },
  );
}
