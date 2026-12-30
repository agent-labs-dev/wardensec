import { describe, expect, it } from "vitest";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import { AwsCallError } from "../install/aws-call.js";
import { WindowJournalHold } from "../install/deploy-window.js";
import { CLOSE_SIGNED_HORIZON_MS } from "../install/window-close.js";
import { WindowJournalConflict } from "../install/window-journal.js";
import { ACCOUNT, fakeAws, hubAct, memoryJournal, rowSaying } from "./__fixtures__/acts.js";
import { type ExecuteActDeps, executeAct, type PreparedRequest, preparePlan } from "./execute.js";
import { readPreparedExecution } from "./execute-recovery.js";
import type { LocalStackOps } from "./gate-client.js";
import { SetupHeldSession } from "./held-session.js";
import type { Journal } from "./journal.js";
import { HELD_PLAN } from "./plan.js";
import { SETUP_PROPOSAL_ESTIMATE_MS, WINDOW_CLOSE_BUDGET_MS } from "./session-budget.js";

// Setup writes "ExecuteChangeSet prepared" to the local journal and then asks the held session for the window. If that
// request throws (Ctrl-C, or too little session time left), nothing is sent, and the journal must say so: a later run
// would otherwise wait for a marker that never existed. A request that did leave stays unknown until AWS shows it.

const REGION = "eu-central-1";
const INSTALL = "abcd2345";
const STACK = "wardensec-address";
const T0 = Date.parse("2026-09-12T10:00:00.000Z");
const STACK_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${STACK}/00000000-0000-4000-8000-000000000001`;
const PARAMETERS = { InstallId: INSTALL };

function account() {
  const world = new WindowWorld(ACCOUNT);
  let status: string | null = null;
  let changeSet: { id: string; name: string; execution: string } | null = null;
  const executes: string[] = [];
  // The Date header of AWS's answers: AWS's own time, whatever this computer's clock says.
  const server: { date: () => string | undefined } = { date: () => new Date(world.nowMs).toUTCString() };
  const act = hubAct({
    id: "A08",
    stack: {
      name: STACK,
      templateFile: "wardensec-hub.yaml",
      region: REGION,
      account: ACCOUNT,
      capabilities: ["CAPABILITY_IAM"],
    },
  });
  const answer = (action: string) => {
    if (action === "GetTemplateSummary")
      return {
        Parameters: Object.keys(PARAMETERS).map((ParameterKey) => ({ ParameterKey })),
        ResourceTypes: ["AWS::Lambda::Function"],
        Capabilities: ["CAPABILITY_IAM"],
        DeclaredTransforms: [],
      };
    if (action === "DescribeStacks") {
      if (status === null) throw Object.assign(new Error("not found"), { name: "ValidationError" });
      return {
        Stacks: [
          {
            StackId: STACK_ID,
            StackStatus: status,
            CreationTime: new Date(T0),
            Parameters: Object.entries(PARAMETERS).map(([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue,
            })),
            Tags: [],
          },
        ],
      };
    }
    if (action === "DescribeChangeSet") {
      if (!changeSet) throw Object.assign(new Error("no change set"), { name: "ChangeSetNotFound" });
      return {
        ChangeSetName: changeSet.name,
        ChangeSetId: changeSet.id,
        StackId: STACK_ID,
        StackName: STACK,
        Status: "CREATE_COMPLETE",
        ExecutionStatus: changeSet.execution,
        Changes: act.disclosure.changes.map((change) => ({
          Type: "Resource",
          ResourceChange: {
            Action: change.action,
            LogicalResourceId: change.logicalId,
            ResourceType: change.type,
            Replacement: change.replacement ? "Conditional" : "False",
          },
        })),
      };
    }
    if (action === "DescribeStackEvents") return { StackEvents: [] };
    throw new Error(`unscripted ${action}`);
  };
  const { aws } = fakeAws(answer, undefined, () => server.date());
  return {
    world,
    server,
    act,
    aws,
    executes,
    create(name: string) {
      status ??= "REVIEW_IN_PROGRESS";
      changeSet ??= {
        id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/${name}/00000000-0000-4000-8000-000000000002`,
        name,
        execution: "AVAILABLE",
      };
      world.stack(REGION, STACK, status);
      return { id: changeSet.id, stackId: STACK_ID };
    },
    execute(token: string) {
      executes.push(token);
      if (changeSet) changeSet.execution = "EXECUTE_COMPLETE";
      status = "CREATE_COMPLETE";
      world.stack(REGION, STACK, status);
      world.op(REGION, STACK, token);
    },
    /** AWS took the execute, and the stack does not show it yet. */
    accepted() {
      if (changeSet) changeSet.execution = "EXECUTE_IN_PROGRESS";
    },
    state: () => ({ status, execution: changeSet?.execution ?? null }),
  };
}

type Account = ReturnType<typeof account>;

/** One `setup go` run of this step: its own session and window, the same account and the same local journal. */
async function run(
  a: Account,
  journal: Journal,
  options: {
    sessionMs?: number;
    whileOpening?: (session: SetupHeldSession) => void;
    whileCreating?: (session: SetupHeldSession) => void;
    sending?: () => Promise<void>;
    /** The window's own journal write fails after AWS has accepted the execute. */
    recording?: Error;
    onPrepared?: (request: PreparedRequest) => void;
    /** A layer above the request fails after it was handed over, in words that say it was stopped. */
    afterHanding?: Error;
    /** How far this computer's clock is from AWS's. */
    clockAheadMs?: number;
    /** What the AWS client adds to this computer's clock when it signs. */
    signingOffsetMs?: number;
  } = {},
) {
  const serial = await regionalWindow(a.world, INSTALL, REGION);
  const { recording } = options;
  if (recording) {
    const replace = serial.journal.replace.bind(serial.journal);
    let failed = false;
    serial.journal.replace = (...args) => {
      if (failed || !a.executes.length) return replace(...args);
      failed = true;
      return Promise.reject(recording);
    };
  }
  const session = new SetupHeldSession(
    "a".repeat(64),
    INSTALL,
    () => a.world.nowMs,
    a.world.nowMs + (options.sessionMs ?? 3_200_000),
  );
  if (options.whileOpening) {
    const acquire = session.acquire.bind(session);
    session.acquire = async (...args) => {
      const opened = await acquire(...args);
      options.whileOpening?.(session);
      return opened;
    };
  }
  const said: string[] = [];
  const deleted: string[] = [];
  let createdAt = 0;
  const ops: LocalStackOps = {
    residual: "test",
    window: serial.window,
    createChangeSet: (input, region) =>
      serial.send(region, "CreateChangeSet", { ...input, RoleARN: serial.roleArn }, () => {
        createdAt = a.world.nowMs;
        const made = a.create(String(input.ChangeSetName));
        options.whileCreating?.(session);
        return Promise.resolve(made);
      }),
    executeChangeSet: async (input) => {
      await serial.send(
        input.region,
        "ExecuteChangeSet",
        { StackName: input.stackId, ChangeSetName: input.changeSetId, ClientRequestToken: input.clientToken },
        () => {
          input.onSend?.(options.signingOffsetMs ?? 0);
          if (options.sending) return options.sending();
          a.execute(input.clientToken);
          return Promise.resolve();
        },
      );
      if (options.afterHanding) throw options.afterHanding;
    },
    deleteChangeSet: ({ changeSetId }) => {
      deleted.push(changeSetId);
      return Promise.resolve();
    },
  };
  let tick = a.world.nowMs;
  const now = () => {
    tick += 1000;
    return new Date(tick + (options.clockAheadMs ?? 0));
  };
  a.server.date = () => new Date(tick).toUTCString();
  const deps = {
    aws: a.aws,
    journal,
    now,
    sleep: () => Promise.resolve(),
    verify: rowSaying("done"),
    out: (line: string) => void said.push(line),
    ...(options.onPrepared === undefined ? {} : { onPrepared: options.onPrepared }),
  };
  const made = await preparePlan(deps, {
    act: a.act,
    parameters: PARAMETERS,
    templateUrl: "https://wardensec-release.s3.eu-central-1.amazonaws.com/sha256/t.yaml",
    templateSha256: "b".repeat(64) as never,
    deployWindow: HELD_PLAN,
    installId: INSTALL,
  });
  if (!("prepared" in made)) throw new Error(`prepare refused: ${JSON.stringify(made)}`);
  const outcome = await executeAct(
    { ...deps, sessionEndMs: T0 + 8 * 3_600_000, heldSession: session, stackOps: ops, installId: INSTALL },
    made.prepared,
    { approvedPlanSha256: made.prepared.planSha256, approvedBy: "flags" },
  ).catch((error: unknown) => error as Error);
  // What the walk does at every stop: it closes the window. A run that stops earlier has never opened it. After a send
  // that failed, the window keeps that request until its own recovery has settled it.
  const kept = [options.sending, options.afterHanding, options.onPrepared, recording].some(
    (stop) => stop !== undefined,
  );
  if (kept) await expect(session.finish()).rejects.toThrow("could not be verified closed");
  else await session.finish();
  const phase = (await serial.journal.read())?.state.phase;
  expect(kept ? ["active"] : ["released", "admitted"]).toContain(phase);
  return { outcome, createdAt, deleted, said: said.join("\n"), prepared: made.prepared };
}

const work = hubAct().disclosure.typicalMs;

describe("a stop after the change set is ready and before it is executed", () => {
  it("Ctrl-C: the next run continues", async () => {
    const a = account();
    const { journal } = memoryJournal();
    const first = await run(a, journal, { whileCreating: (session) => session.cancel() });
    expect(first.outcome).toBeInstanceOf(Error);
    expect((first.outcome as Error).message).toContain("Setup was interrupted");
    expect(a.executes).toHaveLength(0);
    expect(a.state()).toEqual({ status: "REVIEW_IN_PROGRESS", execution: "AVAILABLE" });

    const second = await run(a, journal);
    expect(second.outcome).toMatchObject({ state: "done" });
    expect(a.executes).toHaveLength(1);
  });

  it("the setup session gets too short while AWS prepares the change set for 68 seconds: the next run continues", async () => {
    // The first pass only measures when the create is sent, so the second can place the session's end after it.
    const probe = account();
    const begin = probe.world.nowMs;
    const measured = await run(probe, memoryJournal().journal);
    const sessionMs = measured.createdAt - begin + work + WINDOW_CLOSE_BUDGET_MS + SETUP_PROPOSAL_ESTIMATE_MS + 1000;

    const a = account();
    const { journal } = memoryJournal();
    const first = await run(a, journal, { sessionMs, whileCreating: () => (a.world.nowMs += 68_000) });
    expect(first.outcome).toBeInstanceOf(Error);
    expect((first.outcome as Error).constructor.name).toBe("SetupWindowSessionEnded");
    expect(a.executes).toHaveLength(0);

    const second = await run(a, journal);
    expect(second.outcome).toMatchObject({ state: "done" });
    expect(a.executes).toHaveLength(1);
  });

  it("an install already left in this state continues, because AWS still offers the exact change set", async () => {
    const a = account();
    const { journal, io, text } = memoryJournal();
    await run(a, journal, { whileCreating: (session) => session.cancel() });
    // The journal as an earlier release leaves it: the receipt, and no line after it that says it was not sent.
    const lines = text().trimEnd().split("\n");
    const upTo = lines.findIndex((line) => line.includes("ExecuteChangeSet prepared"));
    io.files.set(journal.file, `${lines.slice(0, upTo + 1).join("\n")}\n`);

    // The journal cannot say whether the request left, and one that did may arrive while its signature is valid.
    const early = await run(a, journal);
    expect(early.outcome).toMatchObject({ state: "unknown" });
    expect(early.said).toContain("An earlier request may still reach it until");
    expect(a.executes).toHaveLength(0);

    a.world.nowMs += CLOSE_SIGNED_HORIZON_MS;
    const second = await run(a, journal);
    expect(second.outcome).toMatchObject({ state: "done" });
    expect(a.executes).toHaveLength(1);
  });

  it("an execute AWS refuses is written down as not sent, once", async () => {
    const a = account();
    const { journal, text } = memoryJournal();
    const refused = new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403);
    const first = await run(a, journal, { sending: () => Promise.reject(refused) });
    expect(first.outcome).toMatchObject({ state: "denied" });
    expect(a.executes).toHaveLength(0);
    expect(text().match(/ExecuteChangeSet sending/g)).toHaveLength(1);
    expect(text().match(/ExecuteChangeSet not sent/g)).toHaveLength(1);
  });

  it("an execute whose answer is lost is never written down as unsent", async () => {
    const a = account();
    const { journal, text } = memoryJournal();
    const lost = new AwsCallError("cloudformation", "ExecuteChangeSet", "TimeoutError", 504);
    const refused = new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403);
    let sends = 0;
    const first = await run(a, journal, { sending: () => Promise.reject(sends++ === 0 ? lost : refused) });
    expect(first.outcome).toMatchObject({ state: "unknown" });
    expect(text()).toContain("ExecuteChangeSet prepared");
    expect(text()).not.toContain("ExecuteChangeSet not sent");
  });

  it.each([
    ["the window lost its authority", new WindowJournalHold("The window no longer has live authority.")],
    ["another write came first", new WindowJournalConflict("The window journal changed.")],
    ["S3 refused the write", new AwsCallError("s3", "PutObject", "AccessDenied", 403)],
  ])("an accepted execute that the window could not record stays unknown: %s", async (_, recording) => {
    const a = account();
    const { journal, text } = memoryJournal();
    const first = await run(a, journal, { recording });
    expect(a.executes).toHaveLength(1);
    expect(first.outcome).toMatchObject({ state: "unknown", stackId: STACK_ID });
    expect(text()).toContain("ExecuteChangeSet prepared");
    expect(text()).not.toContain("ExecuteChangeSet not sent");
    expect(first.deleted).toEqual([]);
    expect(first.said).not.toMatch(/nothing was executed|before it was sent/);
  });

  it("an execute that left stays unknown, even when the error after it says the window stopped it", async () => {
    const a = account();
    const { journal, text } = memoryJournal();
    const first = await run(a, journal, { afterHanding: new WindowJournalHold("The window stopped the request.") });
    expect(a.executes).toHaveLength(1);
    expect(first.outcome).toMatchObject({ state: "unknown" });
    expect(text()).not.toContain("ExecuteChangeSet not sent");
    expect(first.deleted).toEqual([]);
  });

  it("a refusal of another call is never read as AWS refusing the execute", async () => {
    const a = account();
    const { journal, text } = memoryJournal();
    const refused = new AwsCallError("s3", "PutObject", "AccessDenied", 403);
    await run(a, journal, { sending: () => Promise.reject(refused) });
    expect(text()).not.toContain("ExecuteChangeSet not sent");
  });

  it("Ctrl-C with the execute prepared closes the entry, and nothing leaves after it", async () => {
    const a = account();
    const { journal, text } = memoryJournal();
    let unsent: boolean | undefined;
    const first = await run(a, journal, {
      onPrepared: (request) => {
        unsent = request.stop();
      },
    });
    expect(unsent).toBe(true);
    expect(a.executes).toHaveLength(0);
    expect(text().match(/ExecuteChangeSet not sent/g)).toHaveLength(1);
    expect(first.outcome).not.toMatchObject({ state: "done" });
  });

  it("Ctrl-C with the execute in flight answers that it may have left, and closes nothing", async () => {
    const a = account();
    const { journal, text } = memoryJournal();
    let request: PreparedRequest | undefined;
    let unsent: boolean | undefined;
    await run(a, journal, {
      onPrepared: (prepared) => {
        request = prepared;
      },
      sending: () => {
        unsent = request?.stop();
        return Promise.reject(new AwsCallError("cloudformation", "ExecuteChangeSet", "TimeoutError", 504));
      },
    });
    expect(unsent).toBe(false);
    expect(text()).not.toContain("ExecuteChangeSet not sent");
  });

  it("waits for a request from when it was sent, not from when it was prepared", async () => {
    const a = account();
    const { journal, io, text } = memoryJournal();
    await run(a, journal, { whileCreating: (session) => session.cancel() });
    const lines = text().trimEnd().split("\n");
    const upTo = lines.findIndex((line) => line.includes("ExecuteChangeSet prepared"));
    io.files.set(journal.file, `${lines.slice(0, upTo + 1).join("\n")}\n`);
    const prepared = journal.lines().at(-1);
    if (!prepared?.stack_id || !prepared.change_set_id || !prepared.client_token) throw new Error("no entry");
    // The window took twelve minutes to open, and the run ended as the request left.
    const late = 12 * 60_000;
    journal.append(
      {
        act_id: prepared.act_id,
        event: "stack_event",
        stack_id: prepared.stack_id,
        change_set_id: prepared.change_set_id,
        client_token: prepared.client_token,
        status: "ExecuteChangeSet sending",
      },
      new Date(Date.parse(prepared.ts) + late),
    );

    a.world.nowMs += CLOSE_SIGNED_HORIZON_MS;
    const early = await run(a, journal);
    expect(early.outcome).toMatchObject({ state: "unknown" });
    expect(early.said).toContain("An earlier request may still reach it until");
    expect(a.executes).toHaveLength(0);

    a.world.nowMs += late;
    const second = await run(a, journal);
    expect(second.outcome).toMatchObject({ state: "done" });
    expect(a.executes).toHaveLength(1);
  });

  it("Ctrl-C while the window opens: no change set is created", async () => {
    const a = account();
    const { journal } = memoryJournal();
    const first = await run(a, journal, { whileOpening: (session) => session.cancel() });
    expect((first.outcome as Error).message).toContain("Setup was interrupted");
    expect(a.state()).toEqual({ status: null, execution: null });

    const second = await run(a, journal);
    expect(second.outcome).toMatchObject({ state: "done" });
    expect(a.executes).toHaveLength(1);
  });

  it("an execute that AWS accepted, but whose marker cannot be read, still stops as unknown", async () => {
    const a = account();
    const { journal, io, text } = memoryJournal();
    await run(a, journal, { whileCreating: (session) => session.cancel() });
    const lines = text().trimEnd().split("\n");
    const upTo = lines.findIndex((line) => line.includes("ExecuteChangeSet prepared"));
    io.files.set(journal.file, `${lines.slice(0, upTo + 1).join("\n")}\n`);
    a.accepted();

    const second = await run(a, journal);
    expect(second.outcome).toMatchObject({ state: "unknown" });
    expect(a.executes).toHaveLength(0);
  });
});

const SENDING = "ExecuteChangeSet sending";
const NOT_SENT = "ExecuteChangeSet not sent";

/** A journal left by a run that ended as its request left, so nobody knows whether AWS has it. */
async function leftSending() {
  const a = account();
  const { journal, io, text } = memoryJournal();
  const { prepared } = await run(a, journal, { whileCreating: (session) => session.cancel() });
  const lines = text().trimEnd().split("\n");
  const upTo = lines.findIndex((line) => line.includes("ExecuteChangeSet prepared"));
  io.files.set(journal.file, `${lines.slice(0, upTo + 1).join("\n")}\n`);
  const receipt = journal.lines()[upTo];
  if (!receipt) throw new Error("no entry");
  const { act_id, plan_sha256, stack_id, change_set_id, client_token } = receipt;
  const sentAt = Date.parse(receipt.ts) + 1000;
  journal.append(
    { act_id, event: "stack_event", plan_sha256, stack_id, change_set_id, client_token, status: SENDING },
    new Date(sentAt),
  );
  return { a, journal, text, prepared, sentAt };
}

/** The next run's first step alone: is the earlier request still able to reach AWS? */
async function nextRun(
  left: Awaited<ReturnType<typeof leftSending>>,
  at: { local: number; aws: number | string | undefined; journal?: Journal },
) {
  const { a, journal, prepared } = left;
  a.server.date = () => (typeof at.aws === "number" ? new Date(at.aws).toUTCString() : at.aws);
  const said: string[] = [];
  const deps = {
    aws: a.aws,
    journal: at.journal ?? journal,
    now: () => new Date(at.local),
    sleep: () => Promise.resolve(),
    out: (line: string) => void said.push(line),
  } as unknown as ExecuteActDeps;
  const outcome = await readPreparedExecution(deps, prepared, 1000).catch((error: unknown) => error);
  return { outcome, said: said.join("\n") };
}

const UNKNOWN = { name: "CloudFormationOutcomeUnknown", code: "CFN_OUTCOME_UNKNOWN" };

describe("when an earlier request can no longer reach AWS", () => {
  it.each(["ExecuteChangeSet prepared", SENDING])(
    "a time in %s that cannot be read never ends the wait",
    async (status) => {
      const left = await leftSending();
      const { journal, sentAt, text } = left;
      const damaged: Journal = {
        ...journal,
        lines: () => journal.lines().map((line) => (line.status === status ? { ...line, ts: "not a time" } : line)),
      };
      const late = sentAt + 10 * CLOSE_SIGNED_HORIZON_MS;
      const { outcome, said } = await nextRun(left, { local: late, aws: late, journal: damaged });
      expect(outcome).toMatchObject(UNKNOWN);
      expect(said).toContain("the journal's time for that request cannot be read");
      expect(text()).not.toContain(NOT_SENT);
    },
  );

  it("a clock on this computer that cannot be read never ends the wait", async () => {
    const left = await leftSending();
    const late = left.sentAt + 10 * CLOSE_SIGNED_HORIZON_MS;
    const { outcome } = await nextRun(left, { local: Number.NaN, aws: late });
    expect(outcome).toMatchObject(UNKNOWN);
    expect(left.text()).not.toContain(NOT_SENT);
  });

  it.each([undefined, "", "yesterday"])("an answer from AWS dated %j never ends the wait", async (aws) => {
    const left = await leftSending();
    const { outcome, said } = await nextRun(left, { local: left.sentAt + 10 * CLOSE_SIGNED_HORIZON_MS, aws });
    expect(outcome).toMatchObject(UNKNOWN);
    expect(said).toContain("AWS's answer did not include its time");
    expect(left.text()).not.toContain(NOT_SENT);
  });

  it("this computer's clock jumping ahead does not end the wait before AWS's time does", async () => {
    const left = await leftSending();
    const ends = left.sentAt + CLOSE_SIGNED_HORIZON_MS;
    const jumped = ends + 3 * 3_600_000;
    for (const aws of [left.sentAt + 60_000, ends]) {
      const { outcome, said } = await nextRun(left, { local: jumped, aws });
      expect(outcome).toMatchObject(UNKNOWN);
      expect(said).toContain(`until ${new Date(ends).toISOString()}. AWS's time is ${new Date(aws).toISOString()}.`);
      expect(left.text()).not.toContain(NOT_SENT);
    }
    expect((await nextRun(left, { local: jumped, aws: ends + 1000 })).outcome).toBeNull();
    expect(left.text().match(/ExecuteChangeSet not sent/g)).toHaveLength(1);
  });

  it("this computer's clock running behind also keeps the wait", async () => {
    const left = await leftSending();
    const { outcome } = await nextRun(left, { local: left.sentAt, aws: left.sentAt + 10 * CLOSE_SIGNED_HORIZON_MS });
    expect(outcome).toMatchObject(UNKNOWN);
    expect(left.text()).not.toContain(NOT_SENT);
  });

  it.each([
    ["behind AWS's, which the client corrects as it signs", -3_600_000, 3_600_000],
    ["ahead of AWS's", 3_600_000, -3_600_000],
  ])(
    "a request sent while this computer's clock is %s is journaled no earlier than it was signed",
    async (_, clockAheadMs, signingOffsetMs) => {
      const a = account();
      const { journal, text } = memoryJournal();
      let signedAt = 0;
      const lost = new AwsCallError("cloudformation", "ExecuteChangeSet", "TimeoutError", 504);
      const first = await run(a, journal, {
        clockAheadMs,
        signingOffsetMs,
        sending: () => {
          signedAt = Date.parse(a.server.date() ?? "");
          return Promise.reject(lost);
        },
      });
      expect(first.outcome).toMatchObject({ state: "unknown" });
      const sentAt = Date.parse(journal.lines().find((line) => line.status === SENDING)?.ts ?? "");
      expect(sentAt).toBeGreaterThanOrEqual(signedAt);

      // The clock is right again on the next run, one minute later.
      const left = { a, journal, text, prepared: first.prepared, sentAt };
      const { outcome } = await nextRun(left, { local: signedAt + 60_000, aws: signedAt + 60_000 });
      expect(outcome).toMatchObject(UNKNOWN);
      expect(text()).not.toContain(NOT_SENT);
    },
  );
});

describe("a stop the journal cannot record", () => {
  /** A journal whose disk refuses the "not sent" line while `full` is true. */
  function fullDisk() {
    const { journal, text } = memoryJournal();
    const disk = { full: true };
    const append: Journal["append"] = (entry, now) => {
      if (disk.full && entry.status === NOT_SENT) throw new Error("no space left on device");
      return journal.append(entry, now);
    };
    return { journal: { ...journal, append }, text, disk };
  }

  it("answers false each time until the line is written, and sends nothing", async () => {
    const a = account();
    const { journal, text, disk } = fullDisk();
    const answers: boolean[] = [];
    const first = await run(a, journal, {
      onPrepared: (request) => {
        answers.push(request.stop(), request.stop());
        expect(text()).not.toContain(NOT_SENT);
        disk.full = false;
        answers.push(request.stop(), request.stop());
      },
    });
    expect(answers).toEqual([false, false, true, true]);
    expect(text().match(/ExecuteChangeSet not sent/g)).toHaveLength(1);
    expect(a.executes).toHaveLength(0);
    expect(first.outcome).not.toMatchObject({ state: "done" });
  });

  it("still sends nothing when the line is never written", async () => {
    const a = account();
    const { journal, text } = fullDisk();
    let answer: boolean | undefined;
    await run(a, journal, {
      onPrepared: (request) => {
        answer = request.stop();
      },
    });
    expect(answer).toBe(false);
    expect(a.executes).toHaveLength(0);
    expect(text()).not.toContain(SENDING);
    expect(text()).not.toContain(NOT_SENT);
  });
});
