import { cpSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { formatStop } from "../../cli/stop-format.js";
import { AwsCallError, runtimeAwsCaller } from "../../install/aws-call.js";
import { deployPolicyArns, fusePolicyArn } from "../../install/deploy-window.js";
import { forgetRoundTrips } from "../../install/network-profile.js";
import { ExitCode } from "../../model/exit.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { a02Blocker } from "../a02.js";
import { setupDispatch } from "../dispatch.js";
import { goFailureDiagnostics, goFailureIssue } from "../go-output.js";
import { SetupHeldSession } from "../held-session.js";
import { CLOSE_ROUND_TRIPS, closeBudgetMs, OPEN_ROUND_TRIPS, proposalBudgetMs } from "../session-budget.js";
import {
  SERIAL_ACCOUNT,
  SERIAL_INSTALL,
  SERIAL_REGION,
  SERIAL_START_MS,
  serialAccount,
} from "./__fixtures__/serial-account.js";
import { freshRelease, SERIAL_KEYS, setupProcess, tally } from "./__fixtures__/serial-install.js";
import { type Kill, slowNetwork } from "./__fixtures__/slow-network.js";

// The approved install from another continent, and the same install killed at every write it makes. Durable state
// changes only when AWS accepts a write, so dying on both sides of each write covers dying anywhere between two of
// them. After a kill only the account and the disk are left. A person then runs what the screen says, when it says to,
// and the install must finish: no AWS console, no hand-edited journal.

const HOSTINGS = ["ecs", "eks"] as const;
const PLAN = "d".repeat(64);
const RESUME = `warden setup go --plan-sha ${PLAN}`;
const RECOVER = "warden setup recover --window";
const release = freshRelease("V2");
/** AWS calls: the whole act, and one policy attached with its journal writes and checks. */
const JOURNEY_CAP = 1_500;
const ATTACH_CAP = 40;

const clock = { now: () => 0 };
beforeEach(() => {
  // The journal's own clock is monotonic. It runs with the account's, or no staleness limit is tested at all.
  vi.spyOn(performance, "now").mockImplementation(() => clock.now() - SERIAL_START_MS + 1000);
});
afterEach(() => {
  vi.restoreAllMocks();
  forgetRoundTrips();
});

type Process = ReturnType<ReturnType<typeof slowNetwork>["process"]>;

const keys = {
  accessKeyId: SERIAL_KEYS.accessKeyId,
  secretAccessKey: "example",
  sessionToken: SERIAL_KEYS.sessionToken,
};

/** `warden setup recover --window` through the command's own entry point. */
function recoverWindow(process: Process, dir: string, screen: string[]): Promise<number> {
  return setupDispatch(["setup", "recover", "--window"], {
    env: {
      AWS_REGION: SERIAL_REGION,
      AWS_ACCESS_KEY_ID: keys.accessKeyId,
      AWS_SECRET_ACCESS_KEY: keys.secretAccessKey,
      AWS_SESSION_TOKEN: keys.sessionToken,
      WARDEN_JOURNAL_DIR: dir,
    },
    stdout: (text) => void screen.push(text),
    stderr: (text) => void screen.push(text),
    isTTY: false,
    exists: () => false,
    loader: (pkg) =>
      pkg === "@aws-sdk/credential-provider-node"
        ? Promise.resolve({ defaultProvider: () => () => Promise.resolve(keys) })
        : process.loader(pkg),
    now: process.now,
    sleep: process.sleep,
  });
}

async function install(hosting: (typeof HOSTINGS)[number], roundTripMs: number, kill?: Kill) {
  const account = serialAccount(hosting, 60_000);
  clock.now = account.now;
  const network = slowNetwork(account, roundTripMs);
  const screens: string[] = [];
  const commands: string[] = [];
  let dir = makeTempDir("serial-chaos-");
  let command = RESUME;
  let first: ReturnType<typeof network.process> | undefined;
  let finished = false;
  while (!finished && commands.length < 5) {
    commands.push(command);
    // A new process has measured nothing and remembers nothing. It finds the disk as the last one left it.
    forgetRoundTrips();
    const disk = makeTempDir("serial-chaos-");
    cpSync(dir, disk, { recursive: true });
    dir = disk;
    const process = network.process(first ? undefined : kill);
    first ??= process;
    const screen: string[] = [];
    const run = async () => {
      if (command === RECOVER) {
        if ((await recoverWindow(process, dir, screen)) === 0) command = RESUME;
        return false;
      }
      const held = new SetupHeldSession(PLAN, SERIAL_INSTALL, process.now, SERIAL_START_MS + 8 * 3_600_000);
      const setup = setupProcess({
        hosting,
        generation: "V2",
        release,
        world: process,
        journalDir: dir,
        approvalSha: PLAN,
        heldSession: held,
      });
      // dispatch.ts a02Ready and doAct: what stops the step, then the screen go makes of what the step said.
      const blocked = await a02Blocker(setup.port, PLAN);
      const result = blocked ? null : await held.run(setup.start).catch((error: unknown) => error);
      if (result && typeof result === "object" && "state" in result && result.state === "done") return true;
      const said = blocked
        ? [`A02 cannot run (${blocked.code}): ${blocked.detail}.`, ...blocked.next]
        : [...setup.said, ...(result instanceof Error ? [result.message] : [])];
      const exit = blocked ? ExitCode.CONFIG_INVALID : ExitCode.FAILED;
      const stop = formatStop(goFailureIssue(goFailureDiagnostics(said, []), RESUME, "warden setup go", exit), 400);
      screen.push(stop.lines.join("\n"));
      command = /Next:\n\s+(warden .*)$/m.exec(stop.lines.join("\n"))?.[1] ?? "nothing";
      return false;
    };
    const end = await Promise.race([process.killed, run()]);
    finished = end === true;
    const shown = screen.join("\n");
    screens.push(end === "killed" ? "killed" : shown);
    // Time passes only when the screen names one to wait for.
    const until = Math.max(0, ...[...shown.matchAll(/\d{4}-\d\d-\d\dT[\d:.]+Z/g)].map(([at]) => Date.parse(at)));
    if (!finished && until > account.now()) await account.sleep(until - account.now());
  }
  return { account, network, screens, commands, finished, first };
}

function expectInstalled(hosting: "ecs" | "eks", run: Awaited<ReturnType<typeof install>>) {
  const { account, network, screens, commands, finished } = run;
  const why = JSON.stringify({ commands, screens, writes: network.accepted.slice(-6), journal: account.journal() });
  expect(finished, why).toBe(true);
  expect(account.journal(), why).toMatchObject({
    phase: "released",
    claims: [],
    pending: null,
    lease: null,
    frozen: null,
  });
  expect([...account.attached], why).toEqual([fusePolicyArn(deployPolicyArns("aws", SERIAL_ACCOUNT), hosting)]);
  expect(
    [...account.tags().keys()].filter((key) => key.startsWith("wardensec:window:")),
    why,
  ).toEqual([]);
  expect(account.estate.stacks.get("wardensec-release-foundation")?.parameters.ReleaseCustodyStage, why).toBe(
    "stocked",
  );
  for (const stack of ["base", "base-sign-in", "boundaries", "base-deploy", "release", "applier", "gate"])
    expect(account.estate.stacks.get(`wardensec-${stack}`)?.status, `${stack} ${why}`).toMatch(
      /^(?:CREATE|UPDATE)_COMPLETE$/,
    );
  // AWS accepts each request once, however often setup had to start again.
  const tokens = network.accepted.flatMap(({ action, target, input }) =>
    action === "ExecuteChangeSet" || action === "UpdateStack" || action === "DeleteStack"
      ? [`${action} ${target} ${String(input.ClientRequestToken)}`]
      : [],
  );
  expect(new Set(tokens).size, why).toBe(tokens.length);
  expect(screens.join("\n"), why).not.toMatch(
    /AccessDenied|not authorized|missing a permission|deployment role access/,
  );
}

describe("the whole install over a slow network", () => {
  for (const hosting of HOSTINGS)
    for (const roundTripMs of [40, 270, 600])
      it(`${hosting} finishes in one run at ${roundTripMs} ms, inside its own time budgets`, async () => {
        const run = await install(hosting, roundTripMs);
        expectInstalled(hosting, run);
        expect(run.commands).toEqual([RESUME]);
        const { calls } = run.account;
        const { accepted } = run.network;
        expect(calls.length, JSON.stringify(tally(calls))).toBeLessThan(JOURNEY_CAP);
        expect(run.network.mostIamWrites).toBe(1);
        // One grant attached costs its two journal writes, the attach and one check of the role around each. The first
        // also reads the fuse's own document.
        const attaches = calls.flatMap((call, at) => (call === "iam:AttachRolePolicy" ? [at] : []));
        const each = attaches.slice(1).map((at, i) => at - (attaches[i] ?? 0));
        expect(Math.max(...each.slice(1)), JSON.stringify(each)).toBeLessThanOrEqual(ATTACH_CAP);
        // The window's opening and its whole close, in the round trips and the time their budgets allow for.
        const last = accepted.at(-1);
        const opening = accepted.findIndex((w) => w.window === "opening");
        const open = accepted.slice(opening - 1).find((w) => w.action === "CreateChangeSet");
        const closing = accepted.filter((w) => !/^(?:closing|sample1|finalizing|released)/.test(w.window)).at(-1);
        const from = accepted[opening - 1];
        if (!from || !open || !closing || !last) throw new Error("the window's writes are missing");
        const trips = { open: open.trip - from.trip, close: last.trip - closing.trip };
        expect(trips.open).toBeLessThanOrEqual(OPEN_ROUND_TRIPS);
        expect(trips.close).toBeLessThanOrEqual(CLOSE_ROUND_TRIPS);
        expect(open.at - from.at).toBeLessThan(proposalBudgetMs());
        expect(last.at - closing.at).toBeLessThan(closeBudgetMs());
      });
});

/** One account and its network, and an install on it that dies where the test says. */
function stoppable(hosting: (typeof HOSTINGS)[number]) {
  const account = serialAccount(hosting, 60_000);
  clock.now = account.now;
  const network = slowNetwork(account, 270);
  const start = (process: Process, journalDir: string) => {
    const heldSession = new SetupHeldSession(PLAN, SERIAL_INSTALL, process.now, SERIAL_START_MS + 8 * 3_600_000);
    const setup = setupProcess({
      hosting,
      generation: "V2",
      release,
      world: process,
      journalDir,
      approvalSha: PLAN,
      heldSession,
    });
    return { said: setup.said, run: () => heldSession.run(setup.start).catch((error: unknown) => error) };
  };
  const stop = async (kill: Kill) => {
    const process = network.process(kill);
    const dir = makeTempDir("serial-chaos-");
    expect(await Promise.race([process.killed, start(process, dir).run()])).toBe("killed");
    return dir;
  };
  return { account, network, start, stop };
}

/** The install stopped with its request for the gate recorded as submitting and never sent. */
async function stoppedBeforeSending() {
  const { account, network, stop } = stoppable("ecs");
  let request: Record<string, unknown> = {};
  await stop({
    when: "before",
    write: (action, input) => {
      const named = account.estate.changeSets.get(String(input.ChangeSetName))?.stack;
      if (action !== "ExecuteChangeSet" || named !== "wardensec-gate") return false;
      request = input;
      return true;
    },
  });
  expect(account.journal()).toMatchObject({ phase: "active", claims: [{ state: "submitting" }] });
  const recover = async () => {
    forgetRoundTrips();
    const screen: string[] = [];
    const code = await recoverWindow(network.process(), makeTempDir("serial-chaos-"), screen);
    return { code, said: screen.join("\n") };
  };
  return { account, network, request, recover };
}

describe("a request recorded as submitting", () => {
  const LATER = 40 * 60_000;

  it("is given up only after its last signed copy has expired", async () => {
    const { account, recover } = await stoppedBeforeSending();
    const early = await recover();
    expect(early.code, early.said).not.toBe(0);
    expect(account.journal()).toMatchObject({ claims: [{ state: "submitting" }] });
    const until = Math.max(...[...early.said.matchAll(/\d{4}-\d\d-\d\dT[\d:.]+Z/g)].map(([at]) => Date.parse(at)));
    expect(until - account.now()).toBeGreaterThan(10 * 60_000);
    await account.sleep(until - account.now());
    const due = await recover();
    expect(due.code, due.said).toBe(0);
    expect(account.journal()).toMatchObject({ phase: "released", claims: [], lease: null });
  });

  it.each(["its token is in the stack's events", "a page of events is unread", "its change set is executing"])(
    "keeps the window when %s",
    async (fact) => {
      const { account, request, recover } = await stoppedBeforeSending();
      const { estate } = account;
      const token = String(request.ClientRequestToken);
      const call = estate.aws.call.bind(estate.aws);
      if (fact.startsWith("its token")) {
        const older = {
          LogicalResourceId: "GateRole",
          ResourceType: "AWS::IAM::Role",
          ResourceStatus: "CREATE_COMPLETE",
        };
        estate.events.set("wardensec-gate", [
          { ...older, ClientRequestToken: token },
          ...(estate.events.get("wardensec-gate") ?? []),
          older,
        ]);
      } else
        estate.aws.call = (async (service, action, input, output, options) => {
          const gate = JSON.stringify(input).includes("wardensec-gate");
          if (gate && action === "DescribeStackEvents" && fact.startsWith("a page")) {
            const page = (await call(service, action, input, z.object({ StackEvents: z.array(z.unknown()) }))) ?? {};
            if (input.NextToken) throw new AwsCallError("cloudformation", action, "InternalFailure", 500);
            return output.parse({ ...page, NextToken: "older" });
          }
          if (gate && action === "DescribeChangeSet" && fact.startsWith("its change set")) {
            const change = await call(service, action, input, z.looseObject({}));
            return output.parse({ ...change, ExecutionStatus: "EXECUTE_IN_PROGRESS" });
          }
          return call(service, action, input, output, options);
        }) as typeof estate.aws.call;
      await account.sleep(LATER);
      const attached = [...account.attached];
      const { code, said } = await recover();
      expect(code, said).not.toBe(0);
      expect(account.journal(), said).toMatchObject({ claims: [{ state: "submitting" }] });
      expect([...account.attached]).toEqual(attached);
      if (fact.startsWith("its token")) return;
      // The same window, once the fact is gone.
      estate.aws.call = call;
      const after = await recover();
      expect(after.code, after.said).toBe(0);
      expect(account.journal()).toMatchObject({ phase: "released", claims: [], lease: null });
    },
  );

  it("keeps the window when another writer changes the journal during the proof", async () => {
    const { account, recover } = await stoppedBeforeSending();
    const { estate } = account;
    const other = runtimeAwsCaller({
      region: SERIAL_REGION,
      loader: account.loader,
      allow: [
        ["s3", "GetObject"],
        ["s3", "PutObject"],
      ],
    });
    const object = {
      Bucket: `wardensec-release-${SERIAL_ACCOUNT}-${SERIAL_INSTALL}`,
      Key: "deploy-window.json",
      ExpectedBucketOwner: SERIAL_ACCOUNT,
    };
    const call = estate.aws.call.bind(estate.aws);
    let changed = false;
    estate.aws.call = (async (service, action, input, output, options) => {
      if (!changed && action === "DescribeStackEvents") {
        changed = true;
        const { ETag } = await other.call("s3", "GetObject", object, z.object({ ETag: z.string() }));
        await other.call(
          "s3",
          "PutObject",
          { ...object, Body: Buffer.from(JSON.stringify(account.journal())), IfMatch: ETag },
          z.unknown(),
        );
      }
      return call(service, action, input, output, options);
    }) as typeof estate.aws.call;
    await account.sleep(LATER);
    const { code, said } = await recover();
    expect(changed).toBe(true);
    expect(code, said).not.toBe(0);
    expect(account.journal(), said).toMatchObject({ claims: [{ state: "submitting" }] });
  });
});

describe("what a stopped install does next", () => {
  const FUSE = fusePolicyArn(deployPolicyArns("aws", SERIAL_ACCOUNT), "ecs");
  /** The times the screens name, in order. */
  const named = (screens: readonly string[]) =>
    [...screens.join("\n").matchAll(/at or after (\d{4}-\d\d-\d\dT[\d:.]+Z)/g)].map(([, at]) => Date.parse(at ?? ""));
  const proposals = (run: Awaited<ReturnType<typeof install>>, stack: string) =>
    run.network.accepted.filter((w) => w.action === "CreateChangeSet" && w.input.StackName === stack);

  it("sends a stack request AWS never got again, once no earlier copy of it can arrive", async () => {
    const run = await install("ecs", 270, {
      when: "before",
      write: (action, input) => action === "CreateChangeSet" && input.StackName === "wardensec-boundaries",
    });
    expectInstalled("ecs", run);
    expect(run.commands).toEqual([RESUME, RESUME, RESUME]);
    expect(run.screens[1]).toContain("CloudFormation has not received it.");
    const [made, ...more] = proposals(run, "wardensec-boundaries");
    expect(more).toEqual([]);
    expect(made?.at).toBeGreaterThanOrEqual(named(run.screens)[0] ?? Number.POSITIVE_INFINITY);
  });

  it("does not call a request spent on a read that began while a copy of it could still arrive", async () => {
    const stack = "wardensec-boundaries";
    const { account, network, stop, start } = stoppable("ecs");
    const dir = await stop({
      when: "before",
      write: (action, input) => action === "CreateChangeSet" && input.StackName === stack,
    });
    const { estate } = account;
    const call = estate.aws.call.bind(estate.aws);
    let reads = 0;
    let slow: { nth: number; until: number } | undefined;
    estate.aws.call = (async (service, action, input, output, options) => {
      if (action === "DescribeStacks" && input.StackName === stack && ++reads === slow?.nth)
        await account.sleep(slow.until + 1000 - account.now());
      return call(service, action, input, output, options);
    }) as typeof estate.aws.call;
    const resume = async () => {
      forgetRoundTrips();
      reads = 0;
      const again = start(network.process(), dir);
      const result = await again.run();
      return { result, said: [...again.said, ...(result instanceof Error ? [result.message] : [])] };
    };
    const made = () => network.accepted.filter((w) => w.action === "CreateChangeSet" && w.input.StackName === stack);

    // The last read before the screen is the one that finds nothing. The next run makes that read too, and there it
    // starts before the named time and ends after it.
    const early = await resume();
    const until = named(early.said)[0];
    if (until === undefined) throw new Error(`no time was named: ${early.said.join(" ")}`);
    slow = { nth: reads, until };
    expect(account.now()).toBeLessThan(until);
    const crossed = await resume();
    expect(reads).toBe(slow.nth);
    expect(account.now()).toBeGreaterThan(until);
    expect(crossed.said.join("\n")).toContain("CloudFormation has not received it.");
    expect(made()).toEqual([]);

    // Read again after that time, it is spent, and the same approval proposes once.
    const after = await resume();
    expect(after.result, after.said.join("\n")).toMatchObject({ state: "done" });
    expect(made()).toHaveLength(1);
  });

  it("continues the change set its first run made instead of asking for a second", async () => {
    const run = await install("ecs", 270, {
      when: "after",
      write: (action, input) => action === "CreateChangeSet" && input.StackName === "wardensec-base",
    });
    expectInstalled("ecs", run);
    expect(run.commands).toEqual([RESUME, RESUME]);
    expect(proposals(run, "wardensec-base")).toHaveLength(1);
  });

  it("attaches the fuse itself when the first window died before it could", async () => {
    const run = await install("ecs", 270, { when: "before", write: (action) => action === "AttachRolePolicy" });
    expectInstalled("ecs", run);
    expect(run.commands).toEqual([RESUME, RESUME, RESUME]);
    const first = run.network.accepted.find((w) => w.action === "AttachRolePolicy");
    expect(first).toMatchObject({ target: FUSE, window: expect.stringMatching(/^recovery/) });
  });

  it("recover --window attaches that fuse on its own, as the resumed install does", async () => {
    const { account, network, stop } = stoppable("ecs");
    await stop({ when: "before", write: (action) => action === "AttachRolePolicy" });
    expect([...account.attached]).toEqual([]);
    await account.sleep(40 * 60_000);
    forgetRoundTrips();
    const screen: string[] = [];
    const code = await recoverWindow(network.process(), makeTempDir("serial-chaos-"), screen);
    expect(code, screen.join("\n")).toBe(0);
    expect([...account.attached]).toEqual([FUSE]);
    expect(account.journal()).toMatchObject({ phase: "released", claims: [], lease: null });
  });

  it.each(["altered", "unreadable"])(
    "stops on a saved request that is %s instead of proposing another",
    async (how) => {
      const { network, stop, start } = stoppable("eks");
      const dir = await stop({
        when: "after",
        write: (action, input) => action === "CreateChangeSet" && input.StackName === "wardensec-base",
      });
      const kept = join(dir, "bootstrap-change-sets");
      const requests = () => readdirSync(kept).filter((name) => name.endsWith(".proposal-intent.json"));
      const saved = requests();
      // The base's request, worded as only the first run words it.
      const own = saved.filter((name) => readFileSync(join(kept, name), "utf8").includes("wardensec EKS A02 v1"));
      expect(own).toHaveLength(1);
      const file = join(kept, own[0] ?? "");
      const bytes = readFileSync(file, "utf8");
      writeFileSync(file, how === "altered" ? bytes.replace("wardensec-base", "wardensec-bas3") : bytes.slice(0, 40));
      const made = network.accepted.filter((w) => w.action === "CreateChangeSet").length;
      const resumed = start(network.process(), dir);
      const result = await resumed.run();
      const said = JSON.stringify([result instanceof Error ? result.message : result, resumed.said]);
      expect(said).toContain("BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH");
      expect(requests()).toEqual(saved);
      expect(network.accepted.filter((w) => w.action === "CreateChangeSet")).toHaveLength(made);
    },
  );

  it("names the end of a renewal the journal had not recorded yet", async () => {
    let renewals = 0;
    const run = await install("ecs", 270, {
      when: "after",
      write: (action, input) => {
        const [tag] = Array.isArray(input.Tags) ? (input.Tags as { Key: string }[]) : [];
        return action === "TagRole" && !!tag && /^wardensec:window:admin:/.test(tag.Key) && ++renewals > 1;
      },
    });
    expectInstalled("ecs", run);
    expect(run.commands).toEqual([RESUME, RESUME, RESUME]);
  });
});

/**
 * Which kills to run: "all", some by number ("12 before,13 after"), or by default one for each different write. That
 * default takes the side before the write on one hosting and the side after it on the other.
 */
const CHOSEN = process.env.WARDEN_CHAOS ?? "";
const SHARD = /^(\d+)\/(\d+)$/.exec(process.env.WARDEN_CHAOS_SHARD ?? "");

function kills(
  hosting: (typeof HOSTINGS)[number],
  accepted: Awaited<ReturnType<typeof install>>["network"]["accepted"],
) {
  const every = accepted.flatMap((made, at) =>
    (["before", "after"] as const).map((when) => ({ write: at + 1, when, made })),
  );
  const seen = new Set<string>();
  const chosen = every.filter(({ write, when, made }) => {
    if (CHOSEN === "all") return true;
    if (CHOSEN) return CHOSEN.split(",").includes(`${write} ${when}`);
    if ((when === "before") !== (hosting === "ecs")) return false;
    // Receipts are named by their digest and policies by their number: any one of them stands for the rest.
    const target = made.target.replace(/[0-9a-f]{16,}|-\d+$/g, "");
    const kind = `${made.action} ${target} ${made.window}`;
    return !seen.has(kind) && seen.add(kind);
  });
  return SHARD ? chosen.filter((_, at) => at % Number(SHARD[2]) === Number(SHARD[1])) : chosen;
}

describe("killed at every write, on both sides of it", () => {
  for (const hosting of HOSTINGS)
    it(
      `${hosting} finishes with what the screen says`,
      async () => {
        const whole = await install(hosting, 270);
        const chosen = kills(hosting, whole.network.accepted);
        const failures: string[] = [];
        for (const { write, when, made } of chosen) {
          const run = await install(hosting, 270, { write, when });
          try {
            expectInstalled(hosting, run);
            expect(run.commands.length - 1, JSON.stringify(run.screens)).toBeLessThanOrEqual(3);
          } catch (error) {
            failures.push(
              `${write} ${when} ${made.action} ${made.target} (${made.window}): ${JSON.stringify(run.commands)} ${JSON.stringify(run.screens).slice(0, 3000)} ${String(error).slice(-900)}`,
            );
          }
        }
        expect(failures).toEqual([]);
      },
      CHOSEN === "all" ? 3_600_000 : 600_000,
    );
});
