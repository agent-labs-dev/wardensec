import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { exitCodeForStopClass, isStopCode, STOP_CLASSES } from "../model/exit.js";
import { memoryJournal } from "./__fixtures__/acts.js";
import { goLine } from "./command-lines.js";
import { parseArgs } from "./dispatch-surface.js";
import { goRecordedDeadlines, rememberGoWindow } from "./go-output.js";
import type { PlanAct, WholePlan } from "./go-plan.js";
import { observedPlanCosts, readStopAccount, renderStopScreen, reportApprovedStop } from "./stop-screen.js";

const codes = readFileSync(new URL("../../data/setup-refusals.tsv", import.meta.url), "utf8")
  .trim()
  .split("\n")
  .slice(1)
  .map((line) => line.split("\t")[0] ?? "");

const STACKS = [STACK_NAMES.base, STACK_NAMES.gate, STACK_NAMES.hub, STACK_NAMES.edge, STACK_NAMES.runtime];
const ACCOUNT = "123456789012";
const REGION = "eu-central-1";
const SHA = "a".repeat(64);
const LOG_PATH = `/mnt/install records/run-${SHA}.log`;
const APPROVAL = "2026-09-21T12:00:00.000Z";
const BOOTSTRAP = "2026-09-23T12:00:00.000Z";

const plan: WholePlan = {
  v: 1,
  account: ACCOUNT,
  region: REGION,
  release: "1.2.3",
  release_sha256: SHA,
  acts_sha256: SHA,
  watch_scope: "this-account",
  organization_id: "",
  usd_per_month: 0,
  acts: STACKS.map(
    (stack, index): PlanAct => ({
      id: `step-${index}`,
      title: stack,
      does: "stack",
      stack,
      committed: {},
      derived: [],
      irreversible: [],
      usd_per_month: 0,
    }),
  ),
};

function fixture(
  missing: ReadonlySet<string> = new Set(),
  unread: ReadonlySet<string> = new Set(),
  marker = "yes",
): AwsCaller {
  return {
    call(service, action, input, schema, options) {
      const name = String(input.StackName);
      if (service !== "cloudformation" || action !== "DescribeStacks" || options?.region !== REGION)
        throw new Error("unexpected call");
      if (unread.has(name)) throw new AwsCallError(service, action, "AccessDenied", 403);
      if (missing.has(name)) throw new AwsCallError(service, action, "ValidationError", 400, "Stack does not exist");
      return Promise.resolve(
        schema.parse({
          Stacks: [
            {
              StackName: name,
              StackStatus: "CREATE_IN_PROGRESS",
              StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/test-id`,
              CreationTime: "2026-09-20T12:00:00Z",
              Parameters: [{ ParameterKey: "GateBootstrap", ParameterValue: marker }],
            },
          ],
        }),
      );
    },
  };
}

describe("the stop contract against a live-account fixture", async () => {
  const state = await readStopAccount(fixture(), plan);
  const args = parseArgs(["setup", "go", "--plan-sha", SHA]);
  if ("error" in args) throw new Error(args.error);
  args.shortCommands = true;
  args.sourceProfile = "example team";
  const next = goLine(SHA, args);

  it.each(codes)("%s uses its class, verified stacks, log and exact next command", (code) => {
    if (!isStopCode(code)) throw new Error(`Unclassified refusal ${code}`);
    expect(state.stacks.map(({ name }) => name)).toEqual(STACKS);
    expect(state.unread).toEqual([]);
    const result = renderStopScreen(
      {
        code,
        cause: "Installation stopped.",
        detail: ["", "   "],
        next,
        logPath: LOG_PATH,
        approvalUntil: APPROVAL,
      },
      state,
      100,
    );
    const screen = result.lines.join(" ");
    for (const name of STACKS) expect(screen).toContain(`${name} (CREATE_IN_PROGRESS)`);
    expect(screen).not.toContain("in place: none");
    expect(result.lines).toContain(`  ${next}`);
    expect(result.lines).toContain(`Run log: ${LOG_PATH}`);
    expect(screen).toContain(`Bootstrap window deadline: ${BOOTSTRAP}.`);
    expect(screen).toContain(`Plan approval deadline: ${APPROVAL}.`);
    expect(result.record).toMatchObject({
      code,
      class: STOP_CLASSES[code],
      exit: exitCodeForStopClass(STOP_CLASSES[code]),
      origin: "warden",
      detail: [],
      nextCommand: next,
      logPath: LOG_PATH,
    });
    expect(JSON.parse(JSON.stringify(result.record))).toEqual(result.record);
  });

  it("prices the interrupted step and labels incomplete observations", () => {
    const live = { ...state, unread: ["an additional stack"] };
    const withCost = {
      ...plan,
      acts: plan.acts.map((act) => ({
        ...act,
        usd_per_month: act.stack === STACK_NAMES.runtime ? 17 : 0,
        creation:
          act.stack === STACK_NAMES.runtime
            ? [{ logicalId: "ReleaseBucket", type: "AWS::S3::Bucket", retains: true, targets: {} }]
            : [],
      })),
    };
    expect(observedPlanCosts(withCost, live)).toEqual([
      "While they stand: incomplete subtotal $17.00 a month at list prices, plus usage.",
      "Kept by their stacks, then removed at uninstall unless still in use: 1 (the full plan lists them).",
    ]);
  });

  it("quotes the originating profile and keeps the exact approved hash", () => {
    expect(next).toBe(`warden --profile='example team' setup go --plan-sha ${SHA}`);
  });

  it("returns distinct process codes for retry, human action, unchanged and terminal", () => {
    const codes = ["CFN_OUTCOME_UNKNOWN", "GO_SESSION_ENDED", "LAUNCHER_LOCK_STALE", "COMMAND_FAILED"] as const;
    expect(codes.map((code) => renderStopScreen({ code, cause: "Stopped" }, state).exit)).toEqual([75, 65, 78, 1]);
  });

  it.each(STACKS)("never reports absence for an unread stack (%s)", async (name) => {
    const state = await readStopAccount(
      fixture(new Set(STACKS.filter((stack) => stack !== name)), new Set([name])),
      plan,
    );
    const screen = renderStopScreen({ code: "GO_SESSION_ENDED", cause: "Sign in again." }, state).lines.join(" ");
    expect(screen).toContain("Earlier steps that remain in place: unread.");
    expect(screen).toContain(`Stack reads incomplete: ${name}.`);
  });

  it("reports none only after every relevant stack was read absent", async () => {
    const state = await readStopAccount(fixture(new Set(STACKS)), plan);
    const screen = renderStopScreen({ code: "GO_SESSION_ENDED", cause: "Sign in again." }, state).lines.join(" ");
    expect(screen).toContain("Earlier steps that remain in place: none.");
  });
});

it("uses the live closure and recorded approval deadline in the same private stop record", async () => {
  const { journal } = memoryJournal();
  const started = Date.parse("2026-09-20T12:00:00Z");
  const nowMs = started + 60_000;
  journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: SHA }, new Date(started));
  rememberGoWindow(journal, SHA, { kind: "open", expiresMs: Date.parse(BOOTSTRAP) }, started);
  const stderr: string[] = [];
  const records: string[] = [];
  expect(
    await reportApprovedStop(
      { code: "GO_SESSION_ENDED", cause: "The approved AWS session has ended.", next: "warden setup go" },
      plan,
      fixture(new Set(), new Set(), "no"),
      {
        approvalEnd: Date.parse(APPROVAL),
        nowMs,
        deadlines: (window) => goRecordedDeadlines(journal.lines(), SHA, nowMs, window),
        columns: 80,
        path: LOG_PATH,
        write: (text) => stderr.push(text),
        append: (text) => records.push(text),
        scrub: (text) => text,
      },
    ),
  ).toBe(65);
  expect(stderr.join("")).toContain("The stack reads GateBootstrap=no.");
  expect(stderr.join("")).not.toContain("From the last stack read:");
  expect(JSON.parse(records.join(""))).toMatchObject({
    code: "GO_SESSION_ENDED",
    logPath: LOG_PATH,
    approvalUntil: APPROVAL,
    account: { bootstrapWindow: { kind: "closed" } },
  });
});

it("maps a retry-class stop in reportApprovedStop to the private go reply instead of 75", async () => {
  const stderr: string[] = [];
  const records: string[] = [];
  const exit = await reportApprovedStop(
    { code: "GATE_DEPLOY_WINDOW_BUSY", cause: "Another change is in progress.", next: "warden setup go" },
    plan,
    fixture(new Set(), new Set(), "no"),
    {
      approvalEnd: Date.parse(APPROVAL),
      nowMs: Date.parse("2026-09-20T12:01:00Z"),
      columns: 80,
      path: LOG_PATH,
      write: (text) => stderr.push(text),
      append: (text) => records.push(text),
      scrub: (text) => text,
    },
  );
  expect(exit).toBe(80);
});

it("omits an unopened window and states the approval deadline just once on a session stop", () => {
  const { journal } = memoryJournal();
  const started = new Date("2026-09-20T12:00:00Z");
  journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: SHA }, started);
  const detail = goRecordedDeadlines(journal.lines(), SHA, started.getTime(), null);
  const output = renderStopScreen(
    { code: "GO_SESSION_ENDED", cause: "Renew your sign-in.", detail, approvalUntil: APPROVAL },
    { stacks: [{ name: "wardensec-gate", status: "REVIEW_IN_PROGRESS" }], unread: [] },
  ).lines.join("\n");
  expect(output.split(APPROVAL)).toHaveLength(2);
  expect(output).not.toMatch(/install window|REVIEW_IN_PROGRESS/);
  expect(output).toContain("Nothing is lost");
});
