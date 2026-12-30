import { describe, expect, it, vi } from "vitest";
import type { ZodType } from "zod";
import { gateWindowMaintenance } from "../gate/window-maintenance.js";
import { onTheWire } from "../install/__fixtures__/aws-wire.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { journalSdk } from "../install/__fixtures__/window-journal-sdk.js";
import { AwsCallError, type AwsCaller, type AwsCallOptions } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import {
  ambiguousLeaseReceipt,
  CLOCK_SKEW_SECONDS,
  fusePolicyArn,
  LEASE_TTL_SECONDS,
} from "../install/deploy-window.js";
import { openHeldWindow } from "../install/deploy-window-caller.js";
import { journalWindowPort } from "../install/journal-window-port.js";
import { UNINSTALL_STACKS } from "../install/removal-target.js";
import { SWEEP_PAGE_RECEIPT } from "../install/window-journal.js";
import { callerWindowJournal } from "../install/window-journal-caller.js";
import { ExitCode } from "../model/exit.js";
import { BANNED_PAGE_WORDS } from "../obs/alert-budget.js";
import { memoryIo } from "./__fixtures__/acts.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { answersPath } from "./answers.js";
import { setupDispatch } from "./dispatch.js";
import { parseArgs } from "./dispatch-surface.js";
import { ecsNotHereLines, hostingPath } from "./hosting.js";
import { recoverInstallerWindow } from "./recover-window.js";
import { clearStaleWindow, judgeWindow, readWindowStatus, wardenStacks } from "./window-status.js";

const REGION = "eu-central-1";

function journalFor(world: WindowWorld) {
  return callerWindowJournal(recordingAws(journalSdk(world, REGION, "abcd2345")), world.account, "abcd2345", REGION);
}

async function interrupted() {
  const world = new WindowWorld();
  const ref = { region: REGION, stack: "wardensec-cluster", token: "a".repeat(64) };
  const raw = world.port();
  const journal = journalFor(world);
  const opened = await openHeldWindow(journalWindowPort(raw, journal));
  if (!opened.ok) throw new Error("fixture open failed");
  await opened.held.mark(ref);
  world.stack(ref.region, ref.stack, "CREATE_COMPLETE");
  world.op(ref.region, ref.stack, ref.token);
  return { world, ref, raw, journal, held: opened.held };
}

describe("the deploy window's first-party readback", () => {
  it("names a proven-owned stale marker from live reads, and changes nothing", async () => {
    const { world, raw, journal } = await interrupted();
    const before = world.calls.length;
    const status = await readWindowStatus(raw, journal);
    expect(status.staleMarkers).toEqual([expect.stringContaining("wardensec:window:stack:")]);
    expect(status.lines.join("\n")).toContain("stale - its operation ended CREATE_COMPLETE under its own token");
    expect(status.lines.join("\n")).toContain("no unresolved IAM write");
    expect(world.calls.slice(before).filter((x) => /^(Attach|Detach|TagRole|UntagRole)/.test(x))).toEqual([]);
    expect(world.open()).toBe(true);
  });

  it("holds on a live operation: its marker is not stale while its stack is running", async () => {
    const { world, ref, raw, journal } = await interrupted();
    world.stack(ref.region, ref.stack, "UPDATE_IN_PROGRESS");
    const status = await readWindowStatus(raw, journal);
    expect(status.staleMarkers).toEqual([]);
    expect(status.lines.join("\n")).toContain("still held");
  });

  it("holds on a token mismatch: the stack's newest operation is not the marker's", async () => {
    const { world, ref, raw, journal } = await interrupted();
    world.op(ref.region, ref.stack, "b".repeat(64));
    const status = await readWindowStatus(raw, journal);
    expect(status.staleMarkers).toEqual([]);
    expect(status.lines.join("\n")).toContain("newest operation is not its token");
  });

  it("reads a retained v2 fuse as empty but a v1 attachment as held", async () => {
    const world = new WindowWorld();
    world.tags.set("wardensec:hosting", "eks");
    const journal = journalFor(world);
    await journal.initialize();
    world.attached.add(fusePolicyArn(world.policyArns, "eks"));
    const raw = world.port();
    const serial = await readWindowStatus({ ...raw, roleGeneration: "2" }, journal);
    expect(serial.verifiedEmpty).toBe(true);
    expect(serial.lines).toContain(
      "Deploy role policies: complete reads found no deployment grants or inline policies.",
    );
    await expect(readWindowStatus(raw, journal)).resolves.toMatchObject({ verifiedEmpty: false });
  });

  it("never reads a failed policies read as empty", async () => {
    const { raw, journal } = await interrupted();
    const unread = {
      ...raw,
      attachedPolicies: () => Promise.reject(new Error("Throttling")),
    };
    const status = await readWindowStatus(unread, journal);
    expect(status.verifiedEmpty).toBe(false);
    expect(status.lines.join("\n")).toContain("not read as empty");
  });
});

describe("the sweep's stale page receipt", () => {
  function unresolvedWindow() {
    const world = new WindowWorld();
    const journal = journalFor(world);
    const lease = "wardensec:window:gate:0123456789abcdef";
    world.tags.set(lease, `${Math.floor(world.nowMs / 1000) - 600}:intent`);
    const receipt = ambiguousLeaseReceipt(Object.fromEntries(world.tags), world.nowMs);
    if (receipt === null) throw new Error("expected an unresolved lease");
    return { world, journal, receipt };
  }

  it("pages only once when two scheduled sweeps overlap", async () => {
    const { world, journal, receipt } = unresolvedWindow();
    let finishPublish: () => void = () => undefined;
    const publishing = new Promise<void>((resolve) => {
      finishPublish = resolve;
    });
    const page = vi.fn().mockResolvedValue(undefined);
    const started = new Promise<void>((resolve) => {
      page.mockImplementationOnce(() => {
        resolve();
        return publishing;
      });
    });
    const sweep = () => gateWindowMaintenance(world.port(), journal, () => 60_000, undefined, page).frozenWindow(true);
    const sweeps = [sweep(), sweep()];
    const completed = Promise.all(sweeps);
    try {
      await expect(Promise.race(sweeps)).resolves.toBe("ambiguous");
      await Promise.race([started, completed]);
      expect(page).toHaveBeenCalledOnce();
      expect(world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
    } finally {
      finishPublish();
      await completed;
    }
    expect(world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(receipt);
    await sweep();
    expect(page).toHaveBeenCalledOnce();
  });

  it("retries failed publishes and records the receipt when publishing succeeds", async () => {
    const { world, journal, receipt } = unresolvedWindow();
    const failureCount = 5;
    const page = vi.fn().mockResolvedValue(undefined);
    for (let n = 0; n < failureCount; n++) page.mockRejectedValueOnce(new Error("Publish refused"));
    const sweep = () => gateWindowMaintenance(world.port(), journal, () => 60_000, undefined, page).frozenWindow(true);
    for (let n = 0; n < failureCount; n++) {
      await expect(sweep()).rejects.toThrow("Publish refused");
      expect(world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
    }
    await expect(Promise.all([sweep(), sweep()])).resolves.toEqual(["ambiguous", "ambiguous"]);
    expect(world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(receipt);
    await expect(sweep()).resolves.toBe("ambiguous");
    expect(page).toHaveBeenCalledTimes(failureCount + 1);
  });

  it("restores a missing tag after a successful publish without paging again", async () => {
    const { world, journal, receipt } = unresolvedWindow();
    const page = vi.fn().mockResolvedValue(undefined);
    const raw = world.port();
    const tagRole = vi.fn(raw.tagRole).mockRejectedValueOnce(new Error("TagRole refused"));
    const sweep = () =>
      gateWindowMaintenance({ ...raw, tagRole }, journal, () => 60_000, undefined, page).frozenWindow(true);
    await expect(sweep()).rejects.toThrow("TagRole refused");
    expect(world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
    await expect(sweep()).resolves.toBe("ambiguous");
    expect(world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(receipt);
    expect(page).toHaveBeenCalledOnce();
  });

  it("reclaims a page reservation left by an interrupted sweep", async () => {
    const { world, journal, receipt } = unresolvedWindow();
    const raw = world.port();
    const page = vi.fn().mockResolvedValue(undefined);
    const sweep = () => gateWindowMaintenance(raw, journal, () => 60_000, undefined, page).frozenWindow(true);
    expect(typeof (await journal.reserveSweepPage(receipt, () => raw.now() - 60_000))).toBe("function");
    world.nowMs += (900 + CLOCK_SKEW_SECONDS) * 1000;
    await expect(sweep()).resolves.toBe("ambiguous");
    expect(page).not.toHaveBeenCalled();
    world.nowMs += 1000;
    await expect(sweep()).resolves.toBe("ambiguous");
    expect(world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(receipt);
    expect(page).toHaveBeenCalledOnce();
  });

  it("honors a successful send recorded during a takeover", async () => {
    const world = new WindowWorld();
    const install = "abcd2345";
    const receipt = "0123456789abcdef";
    const sdk = journalSdk(world, REGION, install);
    let recordSent: (() => Promise<void>) | undefined;
    const aws = recordingAws({
      ...sdk,
      "s3:PutObject": async (input) => {
        if (input.Key === `gate/deploy-window-pages/${receipt}/attempt-2`) await recordSent?.();
        return sdk["s3:PutObject"](input);
      },
    });
    const journal = callerWindowJournal(aws, world.account, install, REGION);
    const now = () => world.nowMs;
    const first = await journal.reserveSweepPage(receipt, now);
    if (typeof first !== "function") throw new Error("expected a page reservation");
    recordSent = () => first(true);
    world.nowMs += 21 * 60_000;
    await expect(journal.reserveSweepPage(receipt, now)).resolves.toBe("sent");
  });

  it("clears its own unconfirmed tag only once the role reads verified empty", async () => {
    const world = new WindowWorld();
    const journal = journalFor(world);
    await journal.initialize();
    world.tags.set(SWEEP_PAGE_RECEIPT, "00000000-0000-4000-8000-000000000000");
    const page = vi.fn().mockResolvedValue(undefined);
    const maintenance = gateWindowMaintenance(world.port(), journal, () => 60_000, undefined, page);
    world.attached.add([...world.policyArns][0] as string);
    await maintenance.frozenWindow(true);
    expect(world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(true);
    world.attached.clear();
    await maintenance.frozenWindow(true);
    expect(world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
    expect(page).not.toHaveBeenCalled();
  });
});

// the first-party readback names what holds the deploy window, and the stale deploy-window tag is
// cleared only when the role is proven to be this installation's, no stack operation or change set is active, and
// the record, the holds and both policy lists read empty. A read that failed is never "nothing pending".
const INSTALL = "abcd2345";
const STALE_REVISION = "00000000-0000-4000-8000-000000000000";

type Summary = { ChangeSetName: string; Status: string; ExecutionStatus: string };
const summary = (stack: string, name: string, status: string, execution: string) => ({
  StackId: `arn:aws:cloudformation:${REGION}:111122223333:stack/${stack}/0f3e2d1c-1111-4222-8333-444455556666`,
  StackName: stack,
  ChangeSetId: `arn:aws:cloudformation:${REGION}:111122223333:changeSet/${name}/9a8b7c6d-1111-4222-8333-444455556666`,
  ChangeSetName: name,
  ExecutionStatus: execution,
  Status: status,
  CreationTime: new Date(1_900_000_000_000),
  IncludeNestedStacks: false,
});

type Regional = (input: Record<string, unknown>, region?: string) => unknown;
type RegionalCall = { action: string; input: Record<string, unknown>; region?: string };

/** A caller that answers through the real response check and records the Region of every call. */
function regionalAws(handlers: Readonly<Record<string, Regional>>): AwsCaller & { calls: RegionalCall[] } {
  const calls: RegionalCall[] = [];
  return {
    calls,
    async call<T>(
      service: string,
      action: string,
      input: Readonly<Record<string, unknown>>,
      output: ZodType<T>,
      opts?: AwsCallOptions,
    ): Promise<T> {
      calls.push({ action, input: { ...input }, ...(opts?.region === undefined ? {} : { region: opts.region }) });
      const h = handlers[`${service}:${action}`];
      if (h === undefined) throw new AwsCallError(service, action, "AccessDenied", 403);
      const parsed = output.safeParse(onTheWire(service, action, await h({ ...input }, opts?.region)));
      if (!parsed.success) throw new AwsCallError(service, action, "InvalidResponse", null);
      return parsed.data;
    },
  };
}

const stackRow = (region: string, stack: string, status: string) => ({
  StackId: `arn:aws:cloudformation:${region}:111122223333:stack/${stack}/0f3e2d1c-1111-4222-8333-444455556666`,
  StackName: stack,
  StackStatus: status,
  CreationTime: new Date(1_800_000_000_000),
});

function staleWorld() {
  const world = new WindowWorld();
  world.tags.set("product", "wardensec");
  world.tags.set("wardensec:install", INSTALL);
  world.tags.set(SWEEP_PAGE_RECEIPT, STALE_REVISION);
  world.stack(REGION, "wardensec-base", "UPDATE_COMPLETE");
  world.stack(REGION, "wardensec-gate", "UPDATE_COMPLETE");
  world.stack(REGION, "wardensec-hub", "UPDATE_COMPLETE");
  world.stack("us-east-1", "wardensec-hub-global", "CREATE_COMPLETE");
  // An approved proposal waiting to be executed is not an active change set.
  const sets = new Map<string, Summary[]>([
    ["wardensec-hub", [summary("wardensec-hub", "wd-gate-proposal", "CREATE_COMPLETE", "AVAILABLE")]],
  ]);
  const failing = new Set<string>();
  /** Whole ListChangeSets pages for a stack, the n-th answered for NextToken `p<n>`. */
  const pages = new Map<string, unknown[]>();
  /** A DescribeStacks answer for a stack name in place of the world's. */
  const stackAnswers = new Map<string, () => unknown>();
  /** Runs on each ListChangeSets call: the last reads of the judgement, before any removal. */
  const onList: { hook?: (stack: string) => void | Promise<void> } = {};
  const describeStacks = (input: Record<string, unknown>, region?: string) => {
    const name = String(input.StackName);
    const answer = stackAnswers.get(name);
    if (answer) return answer();
    const status = world.stacks.get(`${region} ${name}`);
    if (status === "throttled" || status === "refused")
      throw new AwsCallError(
        "cloudformation",
        "DescribeStacks",
        status === "throttled" ? "Throttling" : "AccessDenied",
        400,
      );
    if (status === undefined)
      throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
    return { Stacks: [stackRow(region ?? REGION, name, status)] };
  };
  const cfn = regionalAws({
    "cloudformation:DescribeStacks": describeStacks,
    "cloudformation:ListChangeSets": async (input) => {
      const stack = String(input.StackName);
      await onList.hook?.(stack);
      if (failing.has(stack)) throw new AwsCallError("cloudformation", "ListChangeSets", "Throttling", 400);
      const paged = pages.get(stack);
      if (paged) return paged[input.NextToken === undefined ? 0 : Number(String(input.NextToken).slice(1))];
      return { Summaries: sets.get(stack) ?? [] };
    },
  });
  const journalAws = journalSdk(world, REGION, INSTALL);
  const journalOver: { getObject?: () => unknown; putObject?: () => void } = {};
  const journal = callerWindowJournal(
    recordingAws({
      ...journalAws,
      "s3:GetObject": (input) => (journalOver.getObject ? journalOver.getObject() : journalAws["s3:GetObject"](input)),
      "s3:PutObject": (input) => {
        journalOver.putObject?.();
        return journalAws["s3:PutObject"](input);
      },
    }),
    world.account,
    INSTALL,
    REGION,
  );
  const scope: { install: string; region: string; hosting?: "eks" | "ecs" } = { install: INSTALL, region: REGION };
  return {
    world,
    raw: world.port(),
    journal,
    scope,
    /** Undoes a fixture's transient change once the clear has returned. */
    after: undefined as (() => void) | undefined,
    sets,
    failing,
    journalOver,
    cfn,
    journalAws,
    pages,
    stackAnswers,
    onList,
    describeStacks,
  };
}

type Stale = ReturnType<typeof staleWorld>;
const untags = (world: WindowWorld) => world.calls.filter((call) => call.startsWith("UntagRole"));
const nextLines = (lines: readonly string[]) => lines.filter((line) => line.startsWith("Next: "));

describe("clearing a stale deploy-window tag", () => {
  it("reports nothing pending and clears the stale tag of this installation's own role", async () => {
    const { world, raw, journal, scope, cfn } = staleWorld();
    const status = await judgeWindow(raw, journal, scope, cfn);
    expect(status.verdict).toEqual({ kind: "stale", value: STALE_REVISION });
    expect(status.lines.join("\n")).toMatch(/nothing pending/i);
    expect(untags(world)).toEqual([]);
    const outcome = await clearStaleWindow(raw, journal, scope, cfn);
    expect(outcome.cleared).toBe(true);
    expect(outcome.verdict.kind).toBe("clear");
    expect(untags(world)).toEqual([`UntagRole ${SWEEP_PAGE_RECEIPT}`]);
    expect(world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
    expect(outcome.lines.at(-1)).toContain("a fresh read shows it gone");
    expect(nextLines(outcome.lines)).toEqual([]);
    // Nothing else of the role moved: its ownership tags stay.
    expect(world.tags.get("wardensec:install")).toBe(INSTALL);
  });

  const lease = (world: WindowWorld, seconds: number, suffix = "") =>
    world.tags.set("wardensec:window:gate:0123456789abcdef", `${Math.floor(world.nowMs / 1000) + seconds}${suffix}`);

  // Every way the window can be held, and every read that can fail alone: each refuses, keeps the tag, sends no
  // write, and names exactly one next act.
  const refusals: readonly (readonly [string, "held" | "unread", RegExp, (s: Stale) => void | Promise<void>])[] = [
    [
      "the ownership tag is missing",
      "held",
      /Sign in to the account and Region of installation abcd2345/,
      (s) => {
        s.world.tags.delete("wardensec:install");
      },
    ],
    [
      "the ownership tag names another install",
      "held",
      /Sign in to the account/,
      (s) => {
        s.world.tags.set("wardensec:install", "zzzz2345");
      },
    ],
    [
      "the product tag is missing",
      "held",
      /Sign in to the account/,
      (s) => {
        s.world.tags.delete("product");
      },
    ],
    [
      "a change set is executing",
      "held",
      /Wait for wardensec-hub to finish/,
      (s) => {
        s.sets.set("wardensec-hub", [
          summary("wardensec-hub", "wd-gate-run", "CREATE_COMPLETE", "EXECUTE_IN_PROGRESS"),
        ]);
      },
    ],
    [
      "a change set is being created",
      "held",
      /Wait for wardensec-gate to finish/,
      (s) => {
        s.sets.set("wardensec-gate", [summary("wardensec-gate", "wd-gate-new", "CREATE_PENDING", "UNAVAILABLE")]);
      },
    ],
    [
      "a stack is UPDATE_IN_PROGRESS",
      "held",
      /Wait for wardensec-hub to finish/,
      (s) => {
        s.world.stack(REGION, "wardensec-hub", "UPDATE_IN_PROGRESS");
      },
    ],
    [
      "the global stack is UPDATE_ROLLBACK_IN_PROGRESS",
      "held",
      /Wait for wardensec-hub-global to finish/,
      (s) => {
        s.world.stack("us-east-1", "wardensec-hub-global", "UPDATE_ROLLBACK_IN_PROGRESS");
      },
    ],
    [
      "a deploy-window write is pending",
      "held",
      /^Next: Run warden setup recover --window\.$/,
      async (s) => {
        await expect(
          s.journal.write(
            { actor: "gate", action: "tag", target: "wardensec:window:gate:0123456789abcdef", at: s.raw.now() },
            () => Promise.reject(new Error("process ended")),
          ),
        ).rejects.toThrow();
      },
    ],
    [
      "a deploy window is open",
      "held",
      /wait until \d{4}-.*Run warden setup recover --window/,
      (s) => {
        lease(s.world, 600);
      },
    ],
    [
      "an expired hold is left",
      "held",
      /^Next: Run warden setup recover --window\.$/,
      (s) => {
        lease(s.world, -600, ":intent");
      },
    ],
    [
      "an operation tag is left",
      "held",
      /^Next: Run warden setup recover --window\.$/,
      (s) => {
        s.world.tags.set("wardensec:window:stack:0123456789abcdef", `${REGION} wardensec-hub`);
      },
    ],
    [
      "a policy is attached",
      "held",
      /Wait for the operation to end/,
      (s) => {
        s.world.attached.add(s.world.policyArns[0] as string);
      },
    ],
    [
      "an inline policy is present",
      "held",
      /Wait for the operation to end/,
      (s) => {
        s.world.inline.add("left-behind");
      },
    ],
    [
      "the role's tags are denied",
      "unread",
      /may read what is listed above/,
      (s) => {
        s.world.failing.set("ListRoleTags", "AccessDenied");
      },
    ],
    [
      "the change-set list is throttled past its retries",
      "unread",
      /may read what is listed above/,
      (s) => {
        s.failing.add("wardensec-gate");
      },
    ],
    [
      "a stack read is throttled",
      "unread",
      /may read what is listed above/,
      (s) => {
        s.world.stack(REGION, "wardensec-gate", "throttled");
      },
    ],
    [
      "the deploy-window record is unreadable",
      "unread",
      /may read what is listed above/,
      (s) => {
        s.journalOver.getObject = () => {
          throw new AwsCallError("s3", "GetObject", "AccessDenied", 403);
        };
      },
    ],
    [
      "the deploy-window record is missing",
      "unread",
      /may read what is listed above/,
      (s) => {
        s.journalOver.getObject = () => {
          throw new AwsCallError("s3", "GetObject", "NoSuchKey", 404);
        };
      },
    ],
    [
      "the attached-policy list is denied",
      "unread",
      /may read what is listed above/,
      (s) => {
        s.world.failing.set("ListAttachedRolePolicies", "AccessDenied");
      },
    ],
    [
      "the inline-policy list is denied",
      "unread",
      /may read what is listed above/,
      (s) => {
        s.world.failing.set("ListRolePolicies", "AccessDenied");
      },
    ],
  ];

  it.each(refusals)("refuses when %s, as %s, and changes nothing", async (_why, kind, next, arrange) => {
    const s = staleWorld();
    await arrange(s);
    const before = s.world.calls.length;
    const status = await judgeWindow(s.raw, s.journal, s.scope, s.cfn);
    expect(status.verdict.kind).toBe(kind);
    expect(status.lines.join("\n")).not.toMatch(/^Nothing pending/m);
    const outcome = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
    expect(outcome.cleared).toBe(false);
    expect(outcome.verdict.kind).toBe(kind);
    const named = nextLines(outcome.lines);
    expect(named).toHaveLength(1);
    expect(named[0]).toMatch(next);
    expect(untags(s.world).length, s.world.calls.slice(before).join("\n")).toBe(0);
    expect(s.world.calls.slice(before).filter((call) => /^(TagRole|Attach|Detach)/.test(call))).toEqual([]);
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });

  // Review 656 ruling 8: an ECS install resumes an earlier window through setup go; recover --window is EKS's.
  it.each(refusals)("on an ECS install names a command ECS accepts when %s", async (_why, kind, next, arrange) => {
    const s = staleWorld();
    s.scope.hosting = "ecs";
    await arrange(s);
    const outcome = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
    expect(outcome.verdict.kind).toBe(kind);
    const named = nextLines(outcome.lines);
    expect(named).toHaveLength(1);
    expect(named[0]).not.toContain("--window");
    if (/recover --window/.test(next.source))
      expect(named[0]).toMatch(new RegExp(next.source.replace("recover --window", "go")));
    else expect(named[0]).toMatch(next);
  });

  it("keeps the tag when a deploy window opens between the checks and the write", async () => {
    const s = staleWorld();
    let reads = 0;
    const raw = {
      ...s.raw,
      roleTags: () => {
        reads++;
        // The judgement's read, then the read just before the write, which sees a new hold.
        if (reads === 2) lease(s.world, 600);
        return s.raw.roleTags();
      },
    };
    const outcome = await clearStaleWindow(raw, s.journal, s.scope, s.cfn);
    expect(outcome.cleared).toBe(false);
    expect(outcome.verdict.kind).toBe("held");
    expect(nextLines(outcome.lines)).toEqual(["Next: Run warden setup window-status again."]);
    expect(untags(s.world)).toEqual([]);
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });

  it("does not report a removal the read-back cannot confirm", async () => {
    const s = staleWorld();
    s.world.failing.set("UntagRole", "Throttling");
    const outcome = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
    expect(outcome.cleared).toBe(false);
    // Review 656 ruling 6: a sent removal AWS did not confirm is an unknown outcome, not a read that failed.
    expect(outcome.verdict.kind).toBe("unknown");
    expect(outcome.lines.join("\n")).not.toContain("shows it gone");
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });

  it("reads every stack Warden makes, each in its own Region, for its change sets", async () => {
    const s = staleWorld();
    await judgeWindow(s.raw, s.journal, s.scope, s.cfn);
    const listed = s.cfn.calls.filter((c) => c.action === "ListChangeSets").map((c) => c.input.StackName);
    expect(listed.sort()).toEqual(["wardensec-base", "wardensec-gate", "wardensec-hub", "wardensec-hub-global"]);
    // The stacks are read through the conclusive reader on the administrator's caller, each in its own Region.
    const read = s.cfn.calls
      .filter((c) => c.action === "DescribeStacks")
      .map((c) => `${c.region} ${String(c.input.StackName)}`);
    expect(read).toEqual(wardenStacks(REGION).map((ref) => `${ref.region} ${ref.stack}`));
    expect(read).toContain("us-east-1 wardensec-hub-global");
    for (const stack of [...UNINSTALL_STACKS, ...Object.values(STACK_NAMES)])
      expect(
        read.some((r) => r.endsWith(` ${stack}`)),
        stack,
      ).toBe(true);
  });

  it("lets the next sweep remove the stale tag after an expired intent hold is cleared, with one page", async () => {
    const world = new WindowWorld();
    const journal = journalFor(world);
    await journal.initialize();
    const key = "wardensec:window:gate:0123456789abcdef";
    world.tags.set(key, `${Math.floor(world.nowMs / 1000) - 600}:intent`);
    const page = vi.fn().mockResolvedValue(undefined);
    const maintenance = gateWindowMaintenance(world.port(), journal, () => 60_000, undefined, page);
    await maintenance.frozenWindow(true);
    expect(world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(ambiguousLeaseReceipt(Object.fromEntries(world.tags), world.nowMs));
    world.tags.delete(key);
    await maintenance.frozenWindow(true);
    expect(world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
    await maintenance.frozenWindow(true);
    expect(page).toHaveBeenCalledOnce();
  });
});

// Review 656, ruling 5: a stack or change-set read that does not prove its answer never reads as idle. Each case
// refuses the clear with nothing sent.
const CHANGE_SET_STATUSES = [
  "CREATE_PENDING",
  "CREATE_IN_PROGRESS",
  "CREATE_COMPLETE",
  "DELETE_PENDING",
  "DELETE_IN_PROGRESS",
  "DELETE_COMPLETE",
  "DELETE_FAILED",
  "FAILED",
];
const EXECUTIONS = [
  "UNAVAILABLE",
  "AVAILABLE",
  "EXECUTE_IN_PROGRESS",
  "EXECUTE_COMPLETE",
  "EXECUTE_FAILED",
  "OBSOLETE",
];
const HOLDING = new Set(["CREATE_PENDING", "CREATE_IN_PROGRESS", "DELETE_PENDING", "DELETE_IN_PROGRESS"]);

async function refusedWithNothingSent(s: Stale, kind: "held" | "unread") {
  const judged = await judgeWindow(s.raw, s.journal, s.scope, s.cfn);
  expect(judged.verdict.kind, judged.lines.join("\n")).toBe(kind);
  expect(judged.lines.join("\n")).not.toMatch(/^Nothing pending/m);
  const outcome = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
  expect(outcome.cleared).toBe(false);
  expect(outcome.verdict.kind).toBe(kind);
  expect(untags(s.world)).toEqual([]);
  expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
}

describe("review 656 ruling 5: the window's stack and change-set reads are conclusive", () => {
  const gate = (status: string) => () => ({ Stacks: [stackRow(REGION, "wardensec-gate", status)] });
  const cases: readonly (readonly [string, "held" | "unread", (s: Stale) => void])[] = [
    [
      "a stack read answers ValidationError without saying the stack does not exist",
      "unread",
      (s) =>
        s.stackAnswers.set("wardensec-gate", () => {
          throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400);
        }),
    ],
    [
      "a stack read answers a row without a status",
      "unread",
      (s) =>
        s.stackAnswers.set("wardensec-gate", () => {
          const { StackStatus: _status, ...row } = stackRow(REGION, "wardensec-gate", "UPDATE_COMPLETE");
          return { Stacks: [row] };
        }),
    ],
    ["a stack read answers no stack at all", "unread", (s) => s.stackAnswers.set("wardensec-gate", () => ({}))],
    [
      "a stack read answers an empty list",
      "unread",
      (s) => s.stackAnswers.set("wardensec-gate", () => ({ Stacks: [] })),
    ],
    [
      "a stack read answers two stacks",
      "unread",
      (s) =>
        s.stackAnswers.set("wardensec-gate", () => ({
          Stacks: [gate("UPDATE_COMPLETE")().Stacks[0], gate("UPDATE_COMPLETE")().Stacks[0]],
        })),
    ],
    [
      "a stack read answers another stack",
      "unread",
      (s) =>
        s.stackAnswers.set("wardensec-gate", () => ({
          Stacks: [stackRow(REGION, "wardensec-hub", "UPDATE_COMPLETE")],
        })),
    ],
    [
      "a stack read carries a next page",
      "unread",
      (s) => s.stackAnswers.set("wardensec-gate", () => ({ ...gate("UPDATE_COMPLETE")(), NextToken: "more" })),
    ],
    [
      "a stack reads a status this build does not know",
      "unread",
      (s) => s.stackAnswers.set("wardensec-gate", gate("UPDATE_SOMETHING_NEW")),
    ],
    ...(["DELETE_PENDING", "DELETE_IN_PROGRESS", "CREATE_IN_PROGRESS", "CREATE_PENDING"] as const).map(
      (status) =>
        [
          `a change set is ${status}`,
          "held",
          (s: Stale) => s.sets.set("wardensec-gate", [summary("wardensec-gate", "wd-gate-new", status, "UNAVAILABLE")]),
        ] as const,
    ),
    [
      "a change set reads a status this build does not know",
      "unread",
      (s) => s.sets.set("wardensec-gate", [summary("wardensec-gate", "wd-gate-new", "QUEUED", "UNAVAILABLE")]),
    ],
    [
      "a change set reads an execution status this build does not know",
      "unread",
      (s) => s.sets.set("wardensec-gate", [summary("wardensec-gate", "wd-gate-new", "CREATE_COMPLETE", "PAUSED")]),
    ],
    [
      "a change set has no execution status",
      "unread",
      (s) =>
        s.pages.set("wardensec-gate", [{ Summaries: [{ ChangeSetName: "wd-gate-new", Status: "CREATE_COMPLETE" }] }]),
    ],
    ["the change-set list has no list at all", "unread", (s) => s.pages.set("wardensec-gate", [{}])],
    [
      "the second change-set page names a change set without an execution status",
      "unread",
      (s) =>
        s.pages.set("wardensec-gate", [
          { Summaries: [summary("wardensec-gate", "wd-one", "CREATE_COMPLETE", "EXECUTE_COMPLETE")], NextToken: "p1" },
          { Summaries: [{ ChangeSetName: "wd-two", Status: "CREATE_COMPLETE" }] },
        ]),
    ],
  ];

  it.each(cases)("refuses the clear when %s, as %s, with nothing sent", async (_why, kind, arrange) => {
    const s = staleWorld();
    arrange(s);
    await refusedWithNothingSent(s, kind);
  });

  it("holds every change-set state that is not finished, and reads every finished one as idle", async () => {
    for (const status of CHANGE_SET_STATUSES)
      for (const execution of EXECUTIONS) {
        const s = staleWorld();
        s.sets.set("wardensec-gate", [summary("wardensec-gate", "wd-gate-new", status, execution)]);
        const judged = await judgeWindow(s.raw, s.journal, s.scope, s.cfn);
        const holding = HOLDING.has(status) || execution === "EXECUTE_IN_PROGRESS";
        expect(judged.verdict.kind, `${status} ${execution}`).toBe(holding ? "held" : "stale");
      }
  });

  it("reads a stack CloudFormation says does not exist as absent, and still clears", async () => {
    const s = staleWorld();
    s.world.stack(REGION, "wardensec-gate", null);
    const outcome = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
    expect(outcome.cleared).toBe(true);
    expect(s.cfn.calls.some((c) => c.action === "ListChangeSets" && c.input.StackName === "wardensec-gate")).toBe(
      false,
    );
  });
});

// Review 656, ruling 6: the removal runs inside the deploy-window record's reservation, and every fact the decision
// rested on is read again there. A change between the decision and the send refuses with nothing sent.
describe("review 656 ruling 6: the removal is fenced by the deploy-window record's reservation", () => {
  const leaseKey = "wardensec:window:gate:0123456789abcdef";
  const changes: readonly (readonly [string, (s: Stale) => void | Promise<void>])[] = [
    ["the product tag changes", (s) => void s.world.tags.set("product", "other")],
    ["the product tag is removed", (s) => void s.world.tags.delete("product")],
    ["the install tag changes", (s) => void s.world.tags.set("wardensec:install", "zzzz2345")],
    [
      "the deploy-window record moves to a new revision",
      async (s) => {
        await s.journal.write({ actor: "gate", action: "tag", target: leaseKey, at: s.raw.now() }, () =>
          Promise.resolve(),
        );
      },
    ],
    ["a new lease is written", (s) => void s.world.tags.set(leaseKey, String(Math.floor(s.world.nowMs / 1000) + 600))],
    [
      "the stale tag is written again with a new value",
      (s) => void s.world.tags.set(SWEEP_PAGE_RECEIPT, "11111111-1111-4111-8111-111111111111"),
    ],
    ["a policy is attached", (s) => void s.world.attached.add(s.world.policyArns[0] as string)],
  ];

  it.each(changes)("refuses with nothing sent when %s between the decision and the write", async (_why, change) => {
    const s = staleWorld();
    s.onList.hook = async (stack) => {
      if (stack !== "wardensec-hub-global") return;
      s.onList.hook = undefined;
      await change(s);
      value = s.world.tags.get(SWEEP_PAGE_RECEIPT);
    };
    let value: string | undefined;
    const outcome = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
    expect(s.onList.hook).toBeUndefined();
    expect(outcome.cleared).toBe(false);
    expect(outcome.verdict.kind).toBe("held");
    expect(outcome.lines.join("\n")).toMatch(/^Held: .*The tag was kept\.$/m);
    expect(untags(s.world)).toEqual([]);
    expect(value).toBeDefined();
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(value);
    // The reservation was given back: no unresolved write is left behind.
    expect((await s.journal.read())?.state.pending).toBeNull();
  });

  it("refuses with nothing sent when the product tag changes at send time, and names the recovery", async () => {
    const s = staleWorld();
    let reads = 0;
    const raw = {
      ...s.raw,
      roleTags: () => {
        reads++;
        // The judgement's read, the check after reserving, then the check at send time sees the change.
        if (reads === 3) s.world.tags.set("product", "other");
        return s.raw.roleTags();
      },
    };
    const outcome = await clearStaleWindow(raw, s.journal, s.scope, s.cfn);
    expect(reads).toBe(3);
    expect(outcome.cleared).toBe(false);
    expect(outcome.verdict.kind).toBe("held");
    expect(untags(s.world)).toEqual([]);
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
    expect(nextLines(outcome.lines)).toEqual(["Next: Run warden setup recover --window."]);
    expect((await s.journal.read())?.state.pending).not.toBeNull();
  });

  it("reports an unknown outcome, never a kept tag, when the removal was sent but cannot be read back", async () => {
    const s = staleWorld();
    let sent = false;
    const raw = {
      ...s.raw,
      untagRole: async (keys: readonly string[]) => {
        await s.raw.untagRole(keys);
        sent = true;
      },
      roleTags: () => (sent ? Promise.reject(new Error("Throttling")) : s.raw.roleTags()),
    };
    const outcome = await clearStaleWindow(raw, s.journal, s.scope, s.cfn);
    expect(untags(s.world)).toEqual([`UntagRole ${SWEEP_PAGE_RECEIPT}`]);
    expect(outcome.cleared).toBe(false);
    expect(outcome.verdict.kind).toBe("unknown");
    const text = outcome.lines.join("\n");
    expect(text).toContain("The tag removal was sent but could not be read back");
    expect(text).not.toMatch(/kept/);
    expect(nextLines(outcome.lines)).toEqual(["Next: Run warden setup window-status."]);
  });

  it("reports an unknown outcome when AWS does not confirm the removal it was sent", async () => {
    const s = staleWorld();
    s.world.failing.set("UntagRole", "Throttling");
    const outcome = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
    expect(outcome.verdict.kind).toBe("unknown");
    expect(outcome.lines.join("\n")).not.toMatch(/kept|shows it gone/);
  });

  it("keeps the tag, and says so, when AWS refuses the removal outright", async () => {
    const s = staleWorld();
    const raw = {
      ...s.raw,
      untagRole: () => Promise.reject(new AwsCallError("iam", "UntagRole", "AccessDenied", 403)),
    };
    const outcome = await clearStaleWindow(raw, s.journal, s.scope, s.cfn);
    expect(outcome.verdict.kind).toBe("unread");
    expect(outcome.lines.join("\n")).toContain("AWS refused the tag removal (AccessDenied). The tag was kept.");
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
    expect((await s.journal.read())?.state.pending).toBeNull();
  });

  it("counts the scheduled check's own removal of the same tag as cleared, with nothing more sent", async () => {
    const s = staleWorld();
    const page = vi.fn().mockResolvedValue(undefined);
    const sweep = gateWindowMaintenance(s.world.port(), s.journal, () => 60_000, undefined, page);
    s.onList.hook = async (stack) => {
      if (stack !== "wardensec-hub-global") return;
      s.onList.hook = undefined;
      await sweep.frozenWindow(true);
    };
    const outcome = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
    // The sweep's untag is the only one: the clear read the tag gone inside its reservation and sent nothing.
    expect(untags(s.world)).toEqual([`UntagRole ${SWEEP_PAGE_RECEIPT}`]);
    expect(outcome.cleared).toBe(true);
    expect(outcome.verdict.kind).toBe("clear");
    expect(outcome.lines.at(-1)).toContain("already removed by the scheduled check");
    expect(page).not.toHaveBeenCalled();
    expect((await s.journal.read())?.state.pending).toBeNull();
  });

  // Round 3 ruling 2 changed this case: the scheduled check leaves its tag alone during the removal's reservation.
  it("the scheduled check leaves its tag to the removal during the reservation, which then clears", async () => {
    const s = staleWorld();
    const page = vi.fn().mockResolvedValue(undefined);
    const sweep = gateWindowMaintenance(s.world.port(), s.journal, () => 60_000, undefined, page);
    let reads = 0;
    const raw = {
      ...s.raw,
      roleTags: async () => {
        reads++;
        // The sweep runs while the removal is reserved, just before the check at send time.
        if (reads === 3) await sweep.frozenWindow(true);
        return s.raw.roleTags();
      },
    };
    const outcome = await clearStaleWindow(raw, s.journal, s.scope, s.cfn);
    expect(reads).toBeGreaterThanOrEqual(3);
    expect(page).not.toHaveBeenCalled();
    expect(s.world.calls.filter((c) => c.startsWith("TagRole"))).toEqual([]);
    expect(outcome.cleared).toBe(true);
    expect(untags(s.world)).toEqual([`UntagRole ${SWEEP_PAGE_RECEIPT}`]);
    expect(s.world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
  });

  it("does not call a tag written again after the removal cleared", async () => {
    const s = staleWorld();
    const raw = {
      ...s.raw,
      untagRole: async (keys: readonly string[]) => {
        await s.raw.untagRole(keys);
        s.world.tags.set(SWEEP_PAGE_RECEIPT, "11111111-1111-4111-8111-111111111111");
      },
    };
    const outcome = await clearStaleWindow(raw, s.journal, s.scope, s.cfn);
    expect(outcome.cleared).toBe(false);
    expect(outcome.verdict.kind).toBe("held");
    expect(outcome.lines.join("\n")).not.toContain("shows it gone");
  });
});

// Review 656 round 3, ruling 1: the removal's own reservation never strands the deploy-window record. Once its send
// time has passed, recovery reads the role again and settles it, and the clear settles its own earlier one.
const SETTLED_AFTER_MS = (LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS) * 1000;
const NEW_RECEIPT = "11111111-1111-4111-8111-111111111111";

/** A role read that runs `act` on its n-th call: 1 is the judgement, 2 the check after reserving, 3 the send time. */
function onRead(s: Stale, n: number, act: () => void | Promise<void>) {
  let reads = 0;
  return {
    ...s.raw,
    roleTags: async () => {
      if (++reads === n) await act();
      return s.raw.roleTags();
    },
  };
}

const strandings: readonly (readonly [string, "unknown" | "held", (s: Stale) => Stale["raw"]])[] = [
  [
    "UntagRole times out and was not applied",
    "unknown",
    (s) => {
      s.world.failing.set("UntagRole", "Throttling");
      return s.raw;
    },
  ],
  [
    "UntagRole was applied but its answer was lost",
    "unknown",
    (s) => ({
      ...s.raw,
      untagRole: async (keys: readonly string[]) => {
        await s.raw.untagRole(keys);
        throw Object.assign(new Error("TimeoutError"), { name: "TimeoutError" });
      },
    }),
  ],
  [
    "the record's completion write fails after the removal",
    "unknown",
    (s) => ({
      ...s.raw,
      untagRole: async (keys: readonly string[]) => {
        await s.raw.untagRole(keys);
        // The journal store sends one write four times before it gives up on S3.
        let left = 4;
        s.journalOver.putObject = () => {
          if (--left === 0) s.journalOver.putObject = undefined;
          throw new AwsCallError("s3", "PutObject", "InternalError", 500);
        };
      },
    }),
  ],
  [
    "the product tag flips at send time and back later",
    "held",
    (s) =>
      onRead(s, 3, () => {
        s.world.tags.set("product", "other");
        s.after = () => void s.world.tags.set("product", "wardensec");
      }),
  ],
  [
    "the role read fails at send time",
    "held",
    (s) =>
      onRead(s, 3, () => {
        s.world.failing.set("ListRoleTags", "Throttling");
        s.after = () => void s.world.failing.delete("ListRoleTags");
      }),
  ],
  [
    "the stale tag is written again with a new value at send time",
    "held",
    (s) => onRead(s, 3, () => void s.world.tags.set(SWEEP_PAGE_RECEIPT, NEW_RECEIPT)),
  ],
];

async function stranded(arrange: (s: Stale) => Stale["raw"], kind: string) {
  const s = staleWorld();
  const outcome = await clearStaleWindow(arrange(s), s.journal, s.scope, s.cfn);
  expect(outcome.verdict.kind, outcome.lines.join("\n")).toBe(kind);
  expect((await s.journal.read())?.state.pending?.target).toBe(SWEEP_PAGE_RECEIPT);
  s.world.failing.delete("UntagRole");
  s.after?.();
  return s;
}

/** Later deploy-window work: a gate write through the same record reserves and completes. */
async function laterWorkAllowed(s: Stale) {
  const key = "wardensec:window:gate:0123456789abcdef";
  await s.journal.write({ actor: "gate", action: "tag", target: key, at: s.raw.now() }, () => Promise.resolve());
  expect((await s.journal.read())?.state.pending).toBeNull();
}

describe("review 656 round 3 ruling 1: the removal's own reservation settles", () => {
  it.each(strandings)("recover --window settles it after %s", async (_why, kind, arrange) => {
    const s = await stranded(arrange, kind);
    const receipt = vi.fn();
    // While the removal could still be sent, recovery waits and names when it may settle; nothing is changed.
    const early = recoverInstallerWindow(s.raw, s.journal, "administrator", receipt);
    await expect(early).rejects.toThrow(/may still be sent until .*Run the recovery again after that time/);
    await expect(early).rejects.not.toThrow(/one installer lease/);
    expect((await s.journal.read())?.state.pending).not.toBeNull();
    const left = s.world.tags.get(SWEEP_PAGE_RECEIPT);
    const before = s.world.calls.length;
    s.world.nowMs += SETTLED_AFTER_MS;
    expect(await recoverInstallerWindow(s.raw, s.journal, "administrator", receipt)).toBe(true);
    expect((await s.journal.read())?.state.pending).toBeNull();
    // Settling reads the role; it sends nothing to IAM and leaves the role as it read it.
    expect(s.world.calls.slice(before).filter((c) => /^(TagRole|UntagRole|Attach|Detach)/.test(c))).toEqual([]);
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(left);
    expect(receipt.mock.calls.flat(2).join("\n")).toMatch(
      left === undefined ? /reads the tag removed/ : /still reads the tag .*released as not sent/,
    );
    await laterWorkAllowed(s);
  });

  it.each(strandings)(
    "the clear settles its own earlier reservation after %s, then clears",
    async (_w, kind, arrange) => {
      const s = await stranded(arrange, kind);
      const early = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
      expect(early.verdict.kind).toBe("held");
      expect(nextLines(early.lines)).toEqual([
        expect.stringMatching(/^Next: Wait until .*, then run warden setup recover --clear-stale-window\.$/),
      ]);
      expect((await s.journal.read())?.state.pending).not.toBeNull();
      s.world.nowMs += SETTLED_AFTER_MS;
      const outcome = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
      expect(outcome.verdict.kind, outcome.lines.join("\n")).toBe("clear");
      expect(s.world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
      expect((await s.journal.read())?.state.pending).toBeNull();
      await laterWorkAllowed(s);
    },
  );

  it("keeps the reservation when the role is no longer proven this installation's", async () => {
    const s = await stranded(strandings[0]?.[2] ?? ((x) => x.raw), "unknown");
    s.world.tags.set("wardensec:install", "zzzz2345");
    s.world.nowMs += SETTLED_AFTER_MS;
    await expect(recoverInstallerWindow(s.raw, s.journal, "administrator", vi.fn())).rejects.toThrow(
      /not proven to be this installation's/,
    );
    expect((await s.journal.read())?.state.pending).not.toBeNull();
  });

  it("keeps the reservation while the tag is present and something else holds the role", async () => {
    const s = await stranded(strandings[0]?.[2] ?? ((x) => x.raw), "unknown");
    s.world.attached.add(s.world.policyArns[0] as string);
    s.world.nowMs += SETTLED_AFTER_MS;
    await expect(recoverInstallerWindow(s.raw, s.journal, "administrator", vi.fn())).rejects.toThrow(
      /holds something else/,
    );
    expect((await s.journal.read())?.state.pending).not.toBeNull();
  });

  it("keeps the reservation when the record moves while it is settled", async () => {
    const s = await stranded(strandings[0]?.[2] ?? ((x) => x.raw), "unknown");
    s.world.nowMs += SETTLED_AFTER_MS;
    const id = {
      Bucket: `wardensec-release-${s.world.account}-${INSTALL}`,
      Key: "deploy-window.json",
      ExpectedBucketOwner: s.world.account,
    };
    let moved = false;
    const raw = {
      ...s.raw,
      attachedPolicies: async () => {
        if (!moved) {
          moved = true;
          // Another writer rewrites the record between the settlement's fence and its release.
          const current = (await s.journalAws["s3:GetObject"](id)) as {
            ETag: string;
            Body: { transformToByteArray(): Promise<Uint8Array> };
          };
          await s.journalAws["s3:PutObject"]({
            ...id,
            Body: await current.Body.transformToByteArray(),
            IfMatch: current.ETag,
          });
        }
        return s.raw.attachedPolicies();
      },
    };
    await expect(recoverInstallerWindow(raw, s.journal, "administrator", vi.fn())).rejects.toThrow();
    expect(moved).toBe(true);
    expect((await s.journal.read())?.state.pending?.actor).toBe("setup-clear-stale-window");
  });
});

// Review 656 round 3, ruling 2: the scheduled check and the removal coordinate through the record. While the removal
// can still be sent the check leaves the receipt alone, so no page it sends can have its receipt erased.
describe("review 656 round 3 ruling 2: the sweep and the removal share one fence", () => {
  it("runs the real sweep between the removal's last check and its IAM write without losing a page's receipt", async () => {
    const s = staleWorld();
    const page = vi.fn().mockResolvedValue(undefined);
    const sweep = gateWindowMaintenance(s.world.port(), s.journal, () => 60_000, undefined, page);
    let swept = false;
    const raw = {
      ...s.raw,
      untagRole: async (keys: readonly string[]) => {
        swept = true;
        await sweep.frozenWindow(true);
        await s.raw.untagRole(keys);
      },
    };
    const outcome = await clearStaleWindow(raw, s.journal, s.scope, s.cfn);
    expect(swept).toBe(true);
    // Every page the sweep sent keeps its receipt, or the removal does not report clear.
    const lost = page.mock.calls.length > 0 && !s.world.tags.has(SWEEP_PAGE_RECEIPT);
    expect(lost && outcome.verdict.kind === "clear").toBe(false);
    expect(page).not.toHaveBeenCalled();
    expect(s.world.calls.filter((c) => c.startsWith("TagRole"))).toEqual([]);
    expect(outcome.verdict.kind).toBe("clear");
    expect((await s.journal.read())?.state.pending).toBeNull();
  });

  it("sends nothing once the time allowed for the removal has run out, so the sweep's later receipt is safe", async () => {
    const s = staleWorld();
    const raw = onRead(s, 3, () => {
      s.world.nowMs += LEASE_TTL_SECONDS * 1000;
    });
    const outcome = await clearStaleWindow(raw, s.journal, s.scope, s.cfn);
    expect(outcome.verdict.kind).toBe("held");
    expect(outcome.lines.join("\n")).toContain("the time allowed for the removal ran out");
    expect(untags(s.world)).toEqual([]);
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });

  it("pages once for a removal left unresolved past its send time, and recovery then settles it", async () => {
    const s = await stranded(strandings[0]?.[2] ?? ((x) => x.raw), "unknown");
    const page = vi.fn().mockResolvedValue(undefined);
    const sweep = gateWindowMaintenance(s.world.port(), s.journal, () => 60_000, undefined, page);
    await sweep.frozenWindow(true);
    expect(page).not.toHaveBeenCalled();
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
    s.world.nowMs += SETTLED_AFTER_MS;
    await sweep.frozenWindow(true);
    await sweep.frozenWindow(true);
    expect(page).toHaveBeenCalledOnce();
    expect(page.mock.calls[0]?.[0]).not.toMatch(BANNED_PAGE_WORDS);
    expect(page.mock.calls[0]?.[0]).toContain("warden setup recover --window");
    const revision = (await s.journal.read())?.state.revision;
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(revision);
    expect(await recoverInstallerWindow(s.raw, s.journal, "administrator", vi.fn())).toBe(true);
    expect((await s.journal.read())?.state.pending).toBeNull();
    await laterWorkAllowed(s);
  });

  it("keeps the reservation when the receipt tag is already absent but another lease or policy holds the role", async () => {
    const s = await stranded(strandings[0]?.[2] ?? ((x) => x.raw), "unknown");
    s.world.tags.delete(SWEEP_PAGE_RECEIPT);
    s.world.attached.add(s.world.policyArns[0] as string);
    s.world.nowMs += SETTLED_AFTER_MS;
    await expect(recoverInstallerWindow(s.raw, s.journal, "administrator", vi.fn())).rejects.toThrow(
      /holds something else/,
    );
    expect((await s.journal.read())?.state.pending).not.toBeNull();
    const retry = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
    expect(retry.verdict.kind).toBe("held");
    expect(retry.lines.join("\n")).toContain("holds something else");
    expect((await s.journal.read())?.state.pending).not.toBeNull();
  });

  it("sends nothing when the clock crosses the send deadline during the final journal version check", async () => {
    const s = staleWorld();
    const baseGet = s.journalAws["s3:GetObject"];
    let getCount = 0;
    s.journalAws["s3:GetObject"] = (input) => {
      getCount += 1;
      const res = baseGet(input);
      // 1: clearStaleWindow earlier read, 2: judgeWindow read, 3: reserve read, 4: checkSend final version read.
      if (getCount === 4) s.world.nowMs += LEASE_TTL_SECONDS * 1000;
      return res;
    };
    const outcome = await clearStaleWindow(s.raw, s.journal, s.scope, s.cfn);
    expect(outcome.verdict.kind).toBe("held");
    expect(untags(s.world)).toEqual([]);
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });

  it("skips the sweep's idle untag when a clear reserves the journal after the sweep's initial snapshot", async () => {
    const s = staleWorld();
    const page = vi.fn().mockResolvedValue(undefined);
    let raced = false;
    const sweepPort = {
      ...s.world.port(),
      attachedPolicies: async () => {
        if (!raced) {
          raced = true;
          await s.journal
            .write(
              {
                actor: "setup-clear-stale-window",
                action: "untag",
                target: SWEEP_PAGE_RECEIPT,
                at: s.world.nowMs,
                senderProtocol: 2,
              },
              () => Promise.reject(new Error("hold open for race")),
            )
            .catch(() => undefined);
        }
        return s.world.port().attachedPolicies();
      },
    };
    const sweep = gateWindowMaintenance(sweepPort, s.journal, () => 60_000, undefined, page);
    await sweep.frozenWindow(true);
    expect(raced).toBe(true);
    expect(untags(s.world)).toEqual([]);
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });

  it("skips the sweep's page receipt write when recovery settles and a new clear reserves during the page await", async () => {
    const s = await stranded(strandings[0]?.[2] ?? ((x) => x.raw), "unknown");
    s.world.nowMs += SETTLED_AFTER_MS;
    let raced = false;
    const page = vi.fn().mockImplementation(async () => {
      if (!raced) {
        raced = true;
        expect(await recoverInstallerWindow(s.raw, s.journal, "administrator", vi.fn())).toBe(true);
        await s.journal
          .write(
            {
              actor: "setup-clear-stale-window",
              action: "untag",
              target: SWEEP_PAGE_RECEIPT,
              at: s.world.nowMs,
              senderProtocol: 2,
            },
            () => Promise.reject(new Error("hold open for race")),
          )
          .catch(() => undefined);
      }
    });
    const sweep = gateWindowMaintenance(s.world.port(), s.journal, () => 60_000, undefined, page);
    await sweep.frozenWindow(true);
    expect(raced).toBe(true);
    expect(s.world.calls.filter((c) => c.startsWith("TagRole"))).toEqual([]);
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });
});

// The two commands at the setup entry: parsed, helped, routed on both hostings, and read through the administrator's
// own session with the readers above.
describe("setup window-status and setup recover --clear-stale-window at the setup entry", () => {
  async function run(
    s: Stale,
    argv: readonly string[],
    opts: { ecs?: boolean; deniedChangeSets?: boolean; answers?: Record<string, unknown> } = {},
  ) {
    const sdk = sdkLoader(
      {
        ...s.journalAws,
        // CloudFormation's own answers: a missing stack is the exact not-exist refusal, a present one a full row.
        "cloudformation:DescribeStacks": (input, region) => {
          const name = String(input.StackName);
          if (name === STACK_NAMES.base)
            return {
              Stacks: [
                {
                  ...stackRow(region ?? REGION, name, "UPDATE_COMPLETE"),
                  Parameters: [
                    { ParameterKey: "InstallId", ParameterValue: INSTALL },
                    { ParameterKey: "Hosting", ParameterValue: opts.ecs ? "ecs" : "eks" },
                  ],
                },
              ],
            };
          try {
            return s.describeStacks(input, region);
          } catch (error) {
            if (error instanceof AwsCallError && error.detail === "Stack does not exist")
              throw new SdkError("ValidationError", 400, `Stack with id ${name} does not exist`);
            throw error;
          }
        },
        "cloudformation:ListChangeSets": (input) => {
          if (opts.deniedChangeSets) throw new SdkError("AccessDenied", 403);
          return { Summaries: s.sets.get(String(input.StackName)) ?? [] };
        },
      },
      { Account: s.world.account, Arn: `arn:aws:sts::${s.world.account}:assumed-role/Admin/operator` },
    );
    const files = memoryIo();
    if (opts.ecs) files.write(hostingPath("/j"), JSON.stringify({ v: 1, hosting: "ecs" }));
    if (opts.answers) files.write(answersPath("/j"), JSON.stringify(opts.answers));
    const out: string[] = [];
    const err: string[] = [];
    const code = await setupDispatch(["setup", ...argv], {
      env: { AWS_REGION: REGION, WARDEN_JOURNAL_DIR: "/j" },
      stdout: (text) => void out.push(text),
      stderr: (text) => void err.push(text),
      isTTY: false,
      exists: () => false,
      files,
      loader: sdk.loader,
      now: () => s.world.nowMs,
      sleep: s.world.port().sleep,
    });
    return { code, out: out.join(""), err: err.join(""), files, calls: sdk.calls };
  }

  it("parses both commands, refuses the two flags together, and prints help for each", async () => {
    expect(parseArgs(["setup", "window-status"])).toMatchObject({ command: "window-status" });
    expect(parseArgs(["setup", "recover", "--clear-stale-window"])).toMatchObject({
      command: "recover",
      clearStaleWindow: true,
    });
    expect(parseArgs(["setup", "recover", "--window", "--clear-stale-window"])).toHaveProperty("error");
    expect(parseArgs(["setup", "recover", "--clear-stale-window", "--window"])).toHaveProperty("error");
    expect(parseArgs(["setup", "window-status", "--window"])).toHaveProperty("error");
    const s = staleWorld();
    const help = await run(s, ["help", "window-status"]);
    expect(help.code).toBe(ExitCode.OK);
    expect(help.out).toContain("  warden setup window-status");
    expect(help.out).toContain("Hosting: ECS and EKS");
    const recover = await run(s, ["help", "recover"]);
    expect(recover.code).toBe(ExitCode.OK);
    expect(recover.out).toContain("  warden setup window-status");
    expect(recover.out).toContain("  warden setup recover --window");
    expect(recover.out).toContain("  warden setup recover --clear-stale-window");
    expect(recover.out).toContain("Hosting: ECS and EKS");
    expect((await run(s, ["recover", "--window", "--clear-stale-window"])).code).toBe(ExitCode.USAGE);
  });

  it("window-status reports nothing pending, names the clear, and changes nothing", async () => {
    const s = staleWorld();
    const r = await run(s, ["window-status"]);
    expect(r.code, r.err).toBe(ExitCode.OK);
    expect(r.out).toContain("Nothing pending");
    expect(r.out).toContain("run warden setup recover --clear-stale-window");
    expect(r.out).not.toMatch(/journal|marker/i);
    expect(r.calls.filter((c) => c.action === "UntagRole")).toEqual([]);
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });

  it("recover --window, the command the page names, prints the readback: nothing pending", async () => {
    const s = staleWorld();
    const r = await run(s, ["recover", "--window"]);
    expect(r.code, r.err).toBe(ExitCode.OK);
    expect(r.out).toContain("The deploy-window record: nothing pending");
  });

  it("recover --clear-stale-window removes the stale tag, reads it back and keeps a receipt", async () => {
    const s = staleWorld();
    const r = await run(s, ["recover", "--clear-stale-window"]);
    expect(r.code, r.err).toBe(ExitCode.OK);
    expect(r.out).toContain("a fresh read shows it gone");
    expect(s.world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
    const receipt = JSON.parse(r.files.read("/j/deploy-window-recovery.jsonl").trim()) as Record<string, unknown>;
    expect(receipt).toMatchObject({ account: s.world.account, install: INSTALL, clearStaleWindow: true });
  });

  it("reports a pending write, refuses unchanged and names recover --window", async () => {
    const s = staleWorld();
    await expect(
      s.journal.write({ actor: "gate", action: "untag", target: SWEEP_PAGE_RECEIPT, at: s.raw.now() }, () =>
        Promise.reject(new Error("process ended")),
      ),
    ).rejects.toThrow();
    for (const argv of [["window-status"], ["recover", "--clear-stale-window"]]) {
      const r = await run(s, argv);
      expect(r.code, argv.join(" ")).toBe(ExitCode.REFUSED_UNCHANGED);
      expect(r.out).toContain("an IAM write by gate");
      expect(r.out).toContain("Next: Run warden setup recover --window.");
    }
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });

  it("recover --window, as run at the setup entry, settles a removal the clear left unresolved", async () => {
    const s = await stranded(strandings[0]?.[2] ?? ((x) => x.raw), "unknown");
    const early = await run(s, ["recover", "--window"]);
    expect(early.code).toBe(ExitCode.FAILED);
    expect(early.err).toContain("may still be sent until");
    expect(early.err).not.toContain("one installer lease");
    s.world.nowMs += SETTLED_AFTER_MS;
    const r = await run(s, ["recover", "--window"]);
    expect(r.code, r.err).toBe(ExitCode.OK);
    expect(r.out).toContain("released as not sent");
    expect((await s.journal.read())?.state.pending).toBeNull();
    const cleared = await run(s, ["recover", "--clear-stale-window"]);
    expect(cleared.code, cleared.err).toBe(ExitCode.OK);
    expect(s.world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
  });

  it("says PARTIAL, not clear, when the change sets cannot be read", async () => {
    const s = staleWorld();
    for (const argv of [["window-status"], ["recover", "--clear-stale-window"]]) {
      const r = await run(s, argv, { deniedChangeSets: true });
      expect(r.code, argv.join(" ")).toBe(ExitCode.PARTIAL);
      expect(r.out).not.toContain("Nothing pending");
    }
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });

  it("names, on a held ECS install, a next command that ECS setup accepts", async () => {
    const answers = {
      v: 3,
      hosting: "ecs",
      region: REGION,
      zone: "wardensec.example.com",
      firstOperatorEmail: "you@example.com",
      stateRetentionDays: "30",
      watchScope: "this-account",
    };
    const s = staleWorld();
    await expect(
      s.journal.write({ actor: "gate", action: "untag", target: SWEEP_PAGE_RECEIPT, at: s.raw.now() }, () =>
        Promise.reject(new Error("process ended")),
      ),
    ).rejects.toThrow();
    const named = new Set<string>();
    for (const argv of [["window-status"], ["recover", "--clear-stale-window"]]) {
      const r = await run(s, argv, { ecs: true, answers });
      expect(r.code, `${argv.join(" ")}\n${r.err}`).toBe(ExitCode.REFUSED_UNCHANGED);
      expect(r.out).not.toContain("--window.");
      for (const line of r.out.split("\n")) if (line.startsWith("Next: Run ")) named.add(line);
    }
    expect([...named]).toEqual(["Next: Run warden setup go."]);
    // The named command, run as printed on the same ECS install, takes ECS setup's own path.
    const printed =
      [...named][0]
        ?.replace(/^Next: Run warden setup /, "")
        .replace(/\.$/, "")
        .split(" ") ?? [];
    const resumed = await run(s, printed, { ecs: true, answers });
    const said = resumed.out + resumed.err;
    expect(said).not.toContain("This command recovers the EKS cluster installation step");
    for (const line of ecsNotHereLines(printed[0] ?? "")) expect(said).not.toContain(line);
    expect(said).toContain("ECS setup");
    // recover --window, which every A02 window stop prints first, runs on this ECS install too (the live defect: a
    // release candidate's ECS A02 stop printed it and dispatch refused it as the EKS cluster step's). It reads the
    // record and the role back and stops on the unresolved write's own evidence, never on the hosting.
    const printedByStop = await run(s, ["recover", "--window"], { ecs: true, answers });
    expect(printedByStop.code).not.toBe(ExitCode.CONFIG_INVALID);
    expect(printedByStop.err).not.toContain("This command recovers the EKS cluster installation step");
    expect(printedByStop.out).toContain("an IAM write by gate");
    expect(printedByStop.err).toContain("Deploy window recovery stopped:");
    expect(s.world.tags.get(SWEEP_PAGE_RECEIPT)).toBe(STALE_REVISION);
  });

  it("runs all three on an ECS install, recover --window as on EKS", async () => {
    const s = staleWorld();
    expect((await run(s, ["window-status"], { ecs: true })).code).toBe(ExitCode.OK);
    const recovered = await run(s, ["recover", "--window"], { ecs: true });
    expect(recovered.code, recovered.err).toBe(ExitCode.OK);
    expect(recovered.err).not.toContain("EKS");
    expect(recovered.out).toContain("The deploy-window record: nothing pending");
    expect(recovered.out).toContain("No installer window to recover.");
    expect((await run(s, ["recover", "--clear-stale-window"], { ecs: true })).code).toBe(ExitCode.OK);
    expect(s.world.tags.has(SWEEP_PAGE_RECEIPT)).toBe(false);
  });
});
