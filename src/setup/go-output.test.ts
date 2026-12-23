import { expect, it, vi } from "vitest";
import { GATE_CODES } from "../gate/codes.js";
import { ExitCode, exitCodeForStopClass, isStopCode, STOP_CLASSES } from "../model/exit.js";
import { memoryJournal } from "./__fixtures__/acts.js";
import type { Act } from "./act.js";
import { gateActLines } from "./execute.js";
import {
  cleanGoLog,
  collectStepErrors,
  GO_PUBLIC_RETRY_REPLY,
  gateStepStop,
  goExpiryDiagnostic,
  goFailureDiagnostics,
  goFailureIssue,
  goProgress,
  goRecordedWork,
  goSessionIssue,
  goSessionStop,
  goSettling,
  goStepFailureCode,
  goStepFailureExit,
  goStopped,
  pageGoPlan,
  privateGoValues,
  unresolvedWindow,
  WINDOW_SETTLING_REASON,
  windowSettlingLines,
} from "./go-output.js";
import { journalOutcome } from "./journal.js";
import { SETUP_REFUSALS } from "./refusal.js";

it("keeps diagnostic lines and hashes while scrubbing leaked credential shapes", () => {
  const secrets = [
    "untagged-local-input",
    "AKIA0000000000AAAAAA",
    "DUPLICATE-01234",
    "123456",
    "wdd-0123456789ABCDEFGHJKMNPQRS",
    "f".repeat(174),
    "d".repeat(64),
    "able about above absent absorb absurd abuse access accuse across action actor actual",
  ];
  const sha = "e".repeat(64);
  const text = cleanGoLog(
    [
      "WHERE EACH VALUE CAME FROM",
      `plan sha256 ${sha}`,
      secrets[0],
      secrets[1],
      `confirmation token: ${secrets[2]}`,
      `MFA code = ${secrets[3]}`,
      `deployment code: ${secrets[4]}`,
      secrets[5],
      secrets[6],
      secrets[7],
      "AWS::ECS::Service CREATE_IN_PROGRESS",
    ].join("\n"),
    [secrets[0] ?? ""],
    new Set([sha]),
  );
  for (const secret of secrets) expect(text).not.toContain(secret);
  expect(text).toContain(sha);
  expect(text).toContain("WHERE EACH VALUE CAME FROM");
  expect(text).toContain("AWS::ECS::Service CREATE_IN_PROGRESS");
});

it("rewrites one terminal row and prints one completion with elapsed time and resources", () => {
  const out: string[] = [];
  let now = 0;
  const progress = goProgress(
    (s) => out.push(s),
    true,
    () => now,
    () => 42,
  );
  try {
    progress.begin("Build the network");
    now = 140_000;
    progress.note("12:34:56  CREATE_IN_PROGRESS           ConsoleLoadBalancerSecurityGroup (AWS::EC2::SecurityGroup)");
    expect(out.at(-1)).toBe("\r\x1b[2K2m20s  Build the network · ConsoleLoadBa…");
    progress.recordChanges("network", ["LoadBalancer", "SecurityGroup"]);
    progress.recordChanges("network", ["SecurityGroup"]);
    progress.done();
    expect(out.at(-1)).toBe("Build the network  done in 2m20s · 2\n                   resources\n");
    progress.begin("Publish DNS");
    progress.done();
    expect(out.at(-1)).toBe("Publish DNS  done in 0s\n");
    progress.begin("3/12 Network");
    progress.done(true, "applied");
    expect(out.at(-1)).toBe("3/12 Network  applied in 0s\n");
    progress.begin("Network");
    progress.done(false);
    expect(out.at(-1)).toBe("\r\x1b[2K");
  } finally {
    progress.clear();
  }
});

it("prints a plain progress line at least every 15 seconds without a terminal", () => {
  vi.useFakeTimers();
  const out: string[] = [];
  let now = 0;
  const progress = goProgress(
    (s) => out.push(s),
    false,
    () => now,
    () => 80,
  );
  try {
    progress.begin("Build the network");
    progress.note("12:34:56  CREATE_IN_PROGRESS           ConsoleLoadBalancerSecurityGroup (AWS::EC2::SecurityGroup)");
    for (const at of [15_000, 30_000, 45_000]) {
      now = at;
      vi.advanceTimersByTime(15_000);
    }
    expect(out).toEqual([
      "15s  Build the network · ConsoleLoadBalancerSecurityGroup\n",
      "30s  Build the network · ConsoleLoadBalancerSecurityGroup\n",
      "45s  Build the network · ConsoleLoadBalancerSecurityGroup\n",
    ]);
    progress.done();
    vi.advanceTimersByTime(60_000);
    expect(out.slice(3)).toEqual(["Build the network  done in 45s\n"]);
    expect(out.join("")).not.toContain("\r");
    expect(out.join("")).not.toContain(String.fromCharCode(27));
  } finally {
    progress.clear();
    vi.useRealTimers();
  }
});

it("preserves the diagnostic and gives a retryable gate stop the approved resume command", () => {
  const errors: string[] = [];
  collectStepErrors(errors, "GATE_DEPLOY_WINDOW_BUSY\nCloudFormation is updating the console listener.");
  const stop = gateStepStop(errors, "warden setup go --plan-sha abc", 80);
  expect(stop?.exit).toBe(75);
  expect(goStepFailureExit(errors, 1, true)).toBe(75);
  expect(goStepFailureExit(errors, 1, false)).toBe(80);
  expect(goFailureIssue(errors, "warden setup go --plan-sha abc", "warden setup go", 75)).toMatchObject({
    code: "GATE_DEPLOY_WINDOW_BUSY",
    next: "warden setup go --plan-sha abc",
  });
  expect(stop?.lines.join("\n")).toContain("CloudFormation is updating the console listener.");
  expect(stop?.lines.slice(-2)).toEqual(["Next:", "  warden setup go --plan-sha abc"]);
});

it.each([
  "The deploy window's approval, role, lease or invocation deadline is unreadable or expired.",
  "The sealed deploy window has insufficient lease time. Run warden setup recover --window.",
  "Its journal reads phase sample1, lease expired.",
])("directs a stranded deploy window to recovery (%s)", (reason) => {
  const stop = gateStepStop([`GATE_DEPLOY_WINDOW_BUSY: ${reason}`], "warden setup go --plan-sha abc", 100);
  expect(stop?.lines.slice(-2)).toEqual(["Next:", "  warden setup recover --window"]);
  expect(stop?.lines.join(" ")).not.toContain("setup go");
});

it("pages the full plan at a terminal without offering approval", async () => {
  const shown: string[] = [];
  const prompts: string[] = [];
  await pageGoPlan(
    ["the first line", "second line", "third line"],
    { columns: 10, rows: 5 },
    (lines) => shown.push(...lines),
    (question) => {
      prompts.push(question);
      return Promise.resolve("q");
    },
  );
  expect(prompts).toEqual(["Enter for more, or type q to quit: "]);
  expect(shown).toEqual(["the first line"]);
});

it("answers a step failure with the class exit of the refusal it names, for every setup refusal code", () => {
  for (const [code, stopClass] of Object.entries(STOP_CLASSES).filter(([code]) =>
    Object.hasOwn(SETUP_REFUSALS, code),
  )) {
    const exit = exitCodeForStopClass(stopClass);
    const errors = [`${code}: the step could not finish\n`];
    expect(goStepFailureExit(errors, 1, true), code).toBe(exit);
    expect(goStepFailureExit(errors, 1, false), code).toBe(stopClass === "retry" ? GO_PUBLIC_RETRY_REPLY : exit);
    // A step that already chose a distinct exit keeps it, and prose without a code keeps the failure exit.
    expect(goStepFailureExit(errors, 65, true), code).toBe(65);
  }
  expect(goStepFailureExit(["the step could not finish\n"], 1, true)).toBe(1);
  // A code-shaped word inside prose (a stack status) is not a printed stop and keeps the failure exit.
  expect(
    goStepFailureExit(["A change set creates the stack record now, in REVIEW_IN_PROGRESS, and waits.\n"], 1, true),
  ).toBe(1);
  expect(goStepFailureExit(["BOOTSTRAP_STACK_FAILED: the stack ended\n"], 1, true)).toBe(65);
  expect(goStepFailureExit(["CFN_OUTCOME_UNKNOWN: read the outcome\n"], 1, false)).toBe(GO_PUBLIC_RETRY_REPLY);
});

it("reclasses only lines the refusal path prints, never quoted or code-shaped prose", () => {
  // The refusal path's own shapes reclass: an act's stop lines and the bare gate code.
  expect(goStepFailureExit(["A11 stopped (GATE_ANSWER_INVALID): the answer was unread\n"], 1, true)).toBe(65);
  expect(goStepFailureExit(["A03 stopped: GATE_ANSWER_INVALID the answer was unread.\n"], 1, true)).toBe(65);
  expect(goStepFailureExit(["A02 cannot run (BOOTSTRAP_STACK_EXISTS): the stack stands.\n"], 1, true)).toBe(65);
  expect(goStepFailureExit(["GATE_FOLD_DEGRADED\n"], 1, true)).toBe(75);
  // A registered code that is not a setup refusal never reclasses a setup step, in any shape.
  for (const code of Object.keys(STOP_CLASSES).filter((c) => !Object.hasOwn(SETUP_REFUSALS, c))) {
    expect(goStepFailureExit([`${code}: quoted from another command\n`], 1, true), code).toBe(1);
    expect(goStepFailureExit([`${code}\n`], 1, true), code).toBe(1);
  }
  // Code-shaped words the old unanchored shapes admitted keep the plain failure exit now.
  for (const line of [
    "the provider refused: GATE_ANSWER_INVALID was quoted in its message\n",
    "stack ended (BOOTSTRAP_STACK_FAILED) during the wait\n",
    "A note (CALLER) in the middle of a sentence\n",
    "it cannot run CFN_OUTCOME_UNKNOWN today\n",
  ])
    expect(goStepFailureExit([line], 1, true), line).toBe(1);
});

it("never answers the launcher's resume exit from a go stop, for every stop code", () => {
  for (const [code, stopClass] of Object.entries(STOP_CLASSES) as [
    keyof typeof STOP_CLASSES,
    (typeof STOP_CLASSES)[keyof typeof STOP_CLASSES],
  ][]) {
    const stopped = goStopped(() => undefined, { code, cause: "cause", next: "warden setup go" });
    expect(stopped.code, code).not.toBe(75);
    expect(stopped.code, code).toBe(stopClass === "retry" ? GO_PUBLIC_RETRY_REPLY : exitCodeForStopClass(stopClass));
  }
});

it("reclasses every gate refusal code printed by gateActLines to its table exit", () => {
  const act = { id: "A11" } as unknown as Act;
  const unclassed = GATE_CODES.filter((code) => !isStopCode(code));
  expect(unclassed).toEqual([]);
  const wrong: string[] = [];
  for (const code of GATE_CODES) {
    if (!isStopCode(code)) continue;
    const lines = gateActLines(act, { state: "refused", code, detail: "the install service's detail" });
    const diagnostics = goFailureDiagnostics(lines, []);
    const want = exitCodeForStopClass(STOP_CLASSES[code]);
    const got = goStepFailureExit(diagnostics, ExitCode.FAILED, true);
    if (got !== want) wrong.push(`${code} ${STOP_CLASSES[code]} want ${want} got ${got}`);
  }
  expect(wrong).toEqual([]);
  expect(
    goStepFailureExit(["A11: the install service recovery stopped: GATE_STACK_STUCK. detail\n"], ExitCode.FAILED, true),
  ).toBe(ExitCode.RETRY);
});

it("reports the first A02 session expiry once, with the approved command", () => {
  const diagnostic =
    "A02 stopped: GATE_DEPLOY_WINDOW_REFUSED. Deploy-window cleanup on role/Wardensec-Deploy could not be verified: the close call failed (s3:GetObject (ExpiredToken)); role-tag readback failed (iam:ListRoleTags (ExpiredToken)); attachment readback failed (iam:ListAttachedRolePolicies (ExpiredToken)); closure receipt is unresolved.";
  const cause = "Your sign-in ended at 02:56 UTC while setup was running A02.";
  expect(goExpiryDiagnostic(diagnostic)).toBe(true);
  expect(goExpiryDiagnostic(diagnostic.replaceAll("ExpiredToken", "AccessDenied"))).toBe(false);
  const stop = goSessionStop("warden setup go --plan-sha approved", false, 80, cause);
  const screen = stop.lines.join("\n");
  expect(stop.exit).toBe(65);
  expect(screen).not.toMatch(/GATE_DEPLOY_WINDOW_REFUSED|ExpiredToken/);
  expect(screen.split(cause)).toHaveLength(2);
  expect(stop.lines.at(-1)).toContain("warden setup go --plan-sha approved");
});
it("ignores expiry words in provider facts", () => {
  expect(goExpiryDiagnostic("AWS message: Fixture refused (ExpiredToken).")).toBe(false);
});

it.each(["AWS message: Fixture refused (GATE_DEPLOY_WINDOW_BUSY).\n", "AWS error code: GATE_DEPLOY_WINDOW_BUSY\n"])(
  "never reads a refusal code from an AWS fact (%s)",
  (fact) => {
    const errors = [fact];
    expect(goStepFailureCode(errors)).toBeNull();
    expect(gateStepStop(errors, "warden setup go --plan-sha abc", 80)).toBeNull();
  },
);

it("displays an observed stack state and the deploy-window settle deadline", () => {
  const out: string[] = [];
  const progress = goProgress(
    (text) => out.push(text),
    false,
    () => 0,
    () => 80,
  );
  progress.begin("Connect the installer");
  try {
    progress.note(
      "Waiting on CloudFormation stack wardensec-base CREATE_IN_PROGRESS. Checking until 2026-09-20T12:15:00.000Z.",
    );
    progress.waiting("Closing deploy window settle until 2026-09-20T12:30:00.000Z.");
    expect(out).toEqual([
      "Waiting on CloudFormation stack wardensec-base CREATE_IN_PROGRESS. Checking until 2026-09-20T12:15:00.000Z.\n",
      "Closing deploy window settle until 2026-09-20T12:30:00.000Z.\n",
    ]);
  } finally {
    progress.clear();
  }
});

it("shows the deploy-role settle's reason once and counts down to its end", () => {
  vi.useFakeTimers();
  const out: string[] = [];
  let clock = 0;
  const progress = goProgress(
    (text) => out.push(text),
    false,
    () => clock,
    () => 20,
  );
  try {
    progress.begin("Install permissions");
    progress.waitingUntil(WINDOW_SETTLING_REASON, 15 * 60_000);
    expect(out).toHaveLength(2);
    expect(out[0]?.replace(/\s+/g, " ").trim()).toBe(WINDOW_SETTLING_REASON);
    expect(WINDOW_SETTLING_REASON).toContain("at least 1 minute apart");
    expect(out[1]).toBe("Continues at 00:15 UTC, 15 min left\n");
    clock = 10 * 60_000;
    vi.advanceTimersByTime(15_000);
    expect(out.at(-1)).toBe("Continues at 00:15 UTC, 5 min left\n");
    expect(out.filter((line) => line.includes("IAM"))).toHaveLength(1);
    progress.resume();
    expect(out.at(-1)).toBe("10m00s  Install permissions\n");
  } finally {
    progress.clear();
    vi.useRealTimers();
  }
});

it("wraps the settle reason to a narrow terminal and redraws the countdown in place", () => {
  const out: string[] = [];
  const progress = goProgress(
    (text) => out.push(text),
    true,
    () => 0,
    () => 24,
  );
  try {
    progress.begin("Install permissions");
    progress.waitingUntil(WINDOW_SETTLING_REASON, 15 * 60_000);
    const reason = out.find((text) => text.includes("Warden"));
    expect(reason?.split("\n").every((line) => line.length <= 24)).toBe(true);
    expect(reason?.replace(/\s+/g, " ").trim()).toBe(WINDOW_SETTLING_REASON);
    expect(out.at(-1)).toBe("\r\x1b[2KContinues at 00:15 UTC…");
    expect(windowSettlingLines(15 * 60_000 + 1)).toEqual([WINDOW_SETTLING_REASON, "Continues at 00:16 UTC."]);
  } finally {
    progress.clear();
  }
});

it("go's settle hook logs a timed line and starts the countdown", () => {
  const log: string[] = [];
  const waits: [string, number][] = [];
  goSettling(
    { waitingUntil: (reason, until) => void waits.push([reason, until]) },
    (t) => void log.push(t),
    () => 0,
  )(62_000);
  expect(log).toEqual(["1970-01-01T00:00:00.000Z Deploy role settling until 1970-01-01T00:01:02.000Z.\n"]);
  expect(waits).toEqual([[WINDOW_SETTLING_REASON, 62_000]]);
});

it("keeps step diagnostics from both streams and leaves parameter provenance in the log", () => {
  expect(
    goFailureDiagnostics(
      [
        "WHERE EACH VALUE CAME FROM\n",
        "  Workload  ← approved value\n",
        "CloudFormation rollback did not finish (ROLLBACK_FAILED).\n",
        "Open Events for wardensec-ecs in CloudFormation to see why rollback failed.\n",
      ],
      ["wardensec-ecs failed.\n"],
    ),
  ).toEqual([
    "CloudFormation rollback did not finish (ROLLBACK_FAILED).\n",
    "Open Events for wardensec-ecs in CloudFormation to see why rollback failed.\n",
    "wardensec-ecs failed.\n",
  ]);
});

it("reads submitted work from this approval's journal across a resume", () => {
  const { journal } = memoryJournal();
  let clock = new Date("2026-09-12T09:00:00Z");
  const approved = "a".repeat(64);
  const finish = (id: "A02" | "A03" | "A10", minutes: number, outcome: "verified" | "executed" | "stopped") => {
    const started = clock;
    clock = new Date(started.getTime() + minutes * 60_000);
    journalOutcome(journal, { act: id, started, finished: clock, outcome });
  };
  finish("A02", 90, "verified");
  journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: approved }, clock);
  finish("A02", 18, "verified");
  finish("A03", 5, "stopped");
  finish("A03", 2, "executed");
  finish("A10", 50, "stopped");
  expect(goRecordedWork(journal.lines(), approved, new Set(["A02", "A03", "A10"]))).toEqual([
    "Recorded step work: 20m00s across 2 steps.",
    "  Install permissions: 18m00s",
    "  Copy the release: 2m00s",
  ]);
  expect(goRecordedWork(journal.lines(), "b".repeat(64), new Set(["A02"]))).toEqual([]);
  journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: "b".repeat(64) }, clock);
  finish("A02", 90, "verified");
  expect(goRecordedWork(journal.lines(), approved, new Set(["A02", "A03"]))).toEqual([
    "Recorded step work: 20m00s across 2 steps.",
    "  Install permissions: 18m00s",
    "  Copy the release: 2m00s",
  ]);
});

it("keeps password instructions readable while scrubbing credential assignments and codes", () => {
  const prose = "Use the password from that mail with your email address.";
  expect(cleanGoLog(prose, [], new Set())).toBe(prose);
  for (const input of [
    "password: s3cr3tValue",
    "password=abc12345",
    "password: from",
    "password=Ab!12+34",
    "password Password123",
    "session token: tokenValue",
    "AWS_SESSION_TOKEN=tokenValue",
    "AWS_SECRET_ACCESS_KEY=testValue",
    '"password": "with spaces"',
    "setup_code: 123456",
    "setup code 123456",
    "MFA code=654321",
  ])
    expect(cleanGoLog(input, [], new Set())).toMatch(/\[redacted\]$/);
});

it("preserves public plan and root flags and known parameter choices only", () => {
  const sha = "a012cdef".repeat(8);
  const values = privateGoValues({
    parameters: { FootprintSize: "small", CreateUnusedAccessAnalyzer: "no", Custom: "private-value" },
  });
  const command = `warden --root-sha256=${sha} setup eks-access --plan-sha ${sha} --parameter FootprintSize=small --parameter CreateUnusedAccessAnalyzer=no`;
  expect(cleanGoLog(command, values, new Set())).toBe(command);
  expect(cleanGoLog(`--plan-sha ${sha}${sha} --root-sha256=${sha}${sha}`, values, new Set())).toBe(
    "--plan-sha [redacted] --root-sha256=[redacted]",
  );
  expect(cleanGoLog(`--plan-sha=${sha} ${sha} private-value`, values, new Set())).toBe(
    `--plan-sha=${sha} [redacted] [redacted]`,
  );
  expect(cleanGoLog("Abcd4289qRsT_wX7YMnv8NfoLp", [], new Set())).not.toContain("Abcd4289");
  expect(
    privateGoValues({ parameters: { FootprintSize: "private-value", CreateUnusedAccessAnalyzer: "true" } }),
  ).toContain("private-value");
});

it("names the source profile for sign-in and keeps its approved resume command", () => {
  const stop = goSessionIssue("warden setup go --plan-sha approved", false, undefined, [], "install team");
  expect(stop.detail?.join(" ")).toContain("aws sso login --profile 'install team'");
  expect(stop.detail?.join(" ")).toContain("assume your role again");
  expect(stop.detail?.join(" ")).toContain("Only for SSO profiles");
  expect(stop.detail?.join(" ")).toContain("1-minute safety wait");
  expect(stop.next).toBe("warden setup go --plan-sha approved");
});

it.each([
  "An IAM write is unresolved. Reconcile the deployment journal before opening a window.",
  "An earlier deployment write is unresolved. Its marker was retained.",
  "The deploy window is ambiguous.",
])("routes an unresolved deployment to journal recovery and preserves the reason (%s)", (reason) => {
  const diagnostic = `GATE_DEPLOY_WINDOW_BUSY: ${reason}`;
  expect(unresolvedWindow(reason)).toBe(true);
  expect(goFailureIssue([diagnostic], "warden setup go --plan-sha approved", "warden setup go", 75)).toMatchObject({
    code: "GATE_DEPLOY_WINDOW_BUSY",
    detail: [diagnostic],
    next: "warden setup recover --window",
  });
});

it.each([
  "The private EKS API did not answer on TCP 443 (ETIMEDOUT).",
  "An earlier deployment write is in progress.",
  "The deploy window has a live lease.",
  "The closure receipt is unresolved.",
])("keeps network and active-operation stops separate from journal recovery (%s)", (reason) => {
  expect(unresolvedWindow(reason)).toBe(false);
});
