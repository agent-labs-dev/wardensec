import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import { AWS_SDK_CLIENTS, type AwsActionPair, AwsCallError, runtimeAwsCaller } from "./aws-call.js";
import { reconcileRecordedCloudFormationRequest } from "./cfn-reconciliation.js";
import {
  closeWindow,
  DEPLOY_POLICY_NAMES,
  DEPLOY_ROLE_NAME,
  detachFrozenOrphans,
  LEASE_RENEW_SECONDS,
  MAX_LIVE_LEASES,
  markerKey,
  openWindow,
  readWindowHold,
  settleLeftWindow,
  verifyWindowClose,
  WINDOW_ACTIONS,
  WINDOW_IDLE_KEY,
} from "./deploy-window.js";
import {
  callerWindowPort,
  conclusiveStackStatus,
  inCreateWindow,
  inOperationWindow,
  openHeldWindow,
  SETUP_PROPOSAL_ESTIMATE_MS,
  SetupWindowSessionEnded,
  stackChangeSets,
  WINDOW_CLOSE_BUDGET_MS,
  withSetupWindowSession,
} from "./deploy-window-caller.js";
import { stackSendSettled } from "./window-no-send.js";

// The administrator's openers run the window through an SDK caller whose allow-list is WINDOW_ACTIONS: a change set's
// creation in a lease of its own, an operation in a fresh lease with its stack's marker, held and renewed through the
// opener's settle wait and closed when the stack settles; a refusal of the window runs nothing.

const ACCOUNT = "111122223333";
const HOME = "eu-central-1";
const HUB = { region: HOME, stack: "wardensec-hub", token: "wd-hub-change-1" };
const DEFEND = { region: "ap-southeast-2", stack: "wardensec-defend-cluster-prod", token: "wd-defend-change-1" };
const SCP_DENY = "User is not authorized to perform: iam:TagRole with an explicit deny in a service control policy";

type Handler = (input: Record<string, unknown>) => unknown;

/** An SDK loader over `routes` that records each call's Region, as the real caller hands the client its Region. */
function loaderOf(routes: Readonly<Record<string, Handler>>, regions: string[]) {
  const byPkg = new Map<string, { service: string; spec: { pkg: string; client: string } }>(
    Object.entries(AWS_SDK_CLIENTS).map(([service, spec]) => [spec.pkg, { service, spec }]),
  );
  return (pkg: string): Promise<unknown> => {
    const hit = byPkg.get(pkg);
    if (hit === undefined) return Promise.reject(new Error(pkg));
    const { service, spec } = hit;
    class Client {
      constructor(readonly opts: { region: string }) {}
      send(cmd: { action: string; input: Record<string, unknown> }): Promise<unknown> {
        regions.push(`${service}:${cmd.action}@${this.opts.region}`);
        const route = routes[`${service}:${cmd.action}`];
        if (route === undefined) {
          return Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }));
        }
        try {
          return Promise.resolve(route(cmd.input));
        } catch (e) {
          return Promise.reject(e);
        }
      }
    }
    return Promise.resolve(
      new Proxy({} as Record<string, unknown>, {
        get(_t, name) {
          if (name === spec.client) return Client;
          if (typeof name === "string" && name.endsWith("Command")) {
            const action = name.slice(0, -"Command".length);
            return class {
              readonly action = action;
              constructor(readonly input: Record<string, unknown>) {}
            };
          }
          return undefined;
        },
      }),
    );
  };
}

function setup(
  opts: { allow?: readonly AwsActionPair[]; routes?: Record<string, Handler>; roleGeneration?: "2" } = {},
) {
  const w = new WindowWorld(ACCOUNT);
  const regions: string[] = [];
  const aws = runtimeAwsCaller({
    sleep: () => Promise.resolve(),
    region: HOME,
    allow: opts.allow ?? WINDOW_ACTIONS,
    loader: loaderOf({ ...w.sdk(), ...opts.routes }, regions),
  });
  const sleep = (ms: number) => {
    w.nowMs += ms;
    return Promise.resolve();
  };
  const port = callerWindowPort({
    aws,
    partition: "aws",
    account: ACCOUNT,
    ...(opts.roleGeneration ? { roleGeneration: opts.roleGeneration } : {}),
    now: () => w.nowMs,
    sleep,
    installationHosting: w.port().installationHosting,
  });
  return { w, port, sleep, regions };
}

const leaseExpiry = (w: WindowWorld): number | null => {
  const [key] = w.leases();
  return key === undefined ? null : Number(w.tags.get(key));
};

describe("inOperationWindow", () => {
  it.each(["one operation", "held window"] as const)(
    "leaves a running stack and hands closure to the sweeper after the session budget expires (%s)",
    async (mode) => {
      const { w, port, sleep } = setup();
      const owed: string[] = [];
      const deadline = w.nowMs + 30 * 60_000;
      const roleId = "AROAFIXTURE";
      const closure = {
        pending: () => Promise.resolve(null),
        begin: () => Promise.resolve(roleId),
        read: (key: string, id: string, value: string) =>
          Promise.resolve(id === roleId && w.tags.get(key) === value ? Object.fromEntries(w.tags) : null),
        forget: () => undefined,
      };
      const start = () => {
        w.stack(HOME, HUB.stack, "UPDATE_IN_PROGRESS");
        w.op(HOME, HUB.stack, HUB.token);
        w.nowMs = deadline - 30_000;
        return Promise.resolve();
      };
      const settle = async (wait: (delay: number) => Promise<void>) => {
        await wait(5000);
        throw new Error("the watcher did not yield");
      };
      await expect(
        withSetupWindowSession(
          { deadline, closure, stepMs: 60_000, now: () => w.nowMs, owed: (line) => owed.push(line) },
          async () => {
            if (mode === "one operation") return inOperationWindow(port, HUB, start, settle, sleep, "verify-cleanup");
            const opened = await openHeldWindow(port);
            if (!opened.ok) throw new Error(opened.detail);
            try {
              return await opened.held.operate(HUB, start, settle, sleep);
            } finally {
              await opened.held.finish();
            }
          },
        ),
      ).rejects.toBeInstanceOf(SetupWindowSessionEnded);
      expect(owed).toEqual([expect.stringContaining("still running in AWS")]);
      expect(
        [...w.tags.entries()].filter(([key]) => key.startsWith("wardensec:window:proof:")).map(([, value]) => value),
      ).toEqual([`owed:${Math.floor(deadline / 1000)}:running`]);
      expect(w.open()).toBe(true);
      expect(w.calls).not.toContain("DetachRolePolicy");
      w.nowMs += 30 * 60_000;
      const notify = () => Promise.resolve();
      expect(await detachFrozenOrphans(port, notify, true)).toBe(false);
      expect(w.open()).toBe(true);
      w.stack(HOME, HUB.stack, "UPDATE_COMPLETE");
      expect(await detachFrozenOrphans(port, notify, true)).toBe(true);
      expect(w.open()).toBe(false);
    },
  );

  it("does not open a second window without enough time for the operation and close", async () => {
    const { w, port } = setup();
    await expect(
      withSetupWindowSession(
        {
          deadline: w.nowMs + WINDOW_CLOSE_BUDGET_MS + SETUP_PROPOSAL_ESTIMATE_MS,
          stepMs: 60_000,
          now: () => w.nowMs,
          owed: () => undefined,
        },
        () => inCreateWindow(port, () => Promise.reject(new Error("a change set should not be sent"))),
      ),
    ).rejects.toMatchObject({ neededMs: SETUP_PROPOSAL_ESTIMATE_MS + WINDOW_CLOSE_BUDGET_MS });
    expect(w.calls).toEqual([]);
  });

  it("includes the verified closure bracket as well as the measured IAM work", () => {
    expect(WINDOW_CLOSE_BUDGET_MS).toBe(162_000);
  });

  it("keeps verify-cleanup held when a replay denial leaves the first send unresolved", async () => {
    const { w, port, sleep } = setup();
    const denied = new AwsCallError("cloudformation", "ExecuteChangeSet", "AccessDenied", 403);
    const start = () =>
      reconcileRecordedCloudFormationRequest({
        operation: "ExecuteChangeSet",
        target: HUB.stack,
        read: () => Promise.resolve({ notPresent: true }),
        sleep,
        replay: {
          operation: "ExecuteChangeSet",
          authorize: () => Promise.resolve(true),
          sendSavedRequest: () => Promise.reject(denied),
        },
      });
    await expect(
      inOperationWindow(
        port,
        HUB,
        start,
        () => {
          throw new Error("The outcome is not ready to watch.");
        },
        sleep,
        "verify-cleanup",
      ),
    ).rejects.toMatchObject({
      cause: { code: "CFN_OUTCOME_UNKNOWN", cause: denied },
    });
    expect(w.open()).toBe(true);
    expect(w.markers()).toHaveLength(1);
  });

  it.each(["lagging acceptance", "second opener"] as const)("reconciles a lost execute reply with %s", async (race) => {
    const world = new WindowWorld(ACCOUNT);
    const port = world.port();
    const stackId = `arn:aws:cloudformation:${HOME}:${ACCOUNT}:stack/${HUB.stack}/00000000-0000-4000-8000-000000000001`;
    let reads = 0;
    let sent = 0;
    const observed = {
      ...port,
      async stackOperation(ref: Parameters<typeof port.stackOperation>[0]) {
        expect(ref.exact?.stackId).toBe(stackId);
        reads++;
        if (race === "second opener" && reads === 1) {
          const successor = await openWindow(port, "gate");
          expect(successor.ok).toBe(true);
        }
        return race === "lagging acceptance" && reads >= 3 ? HUB.token : null;
      },
    };
    const result = inOperationWindow(
      observed,
      HUB,
      () => {
        sent++;
        return Promise.reject(new AwsCallError("cloudformation", "ExecuteChangeSet", "Timeout", null));
      },
      () => Promise.resolve({ value: "continued", settled: true }),
      port.sleep,
      true,
      { executeStackId: stackId },
    );
    if (race === "lagging acceptance") {
      await expect(result).resolves.toEqual({ ok: true, value: "continued" });
    } else {
      await expect(result).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
      expect(world.tags.has(markerKey(HUB))).toBe(true);
    }
    expect(sent).toBe(1);
  });

  it("writes the marker with the lease before the call, renews the lease through the settle wait, closes when settled", async () => {
    const { w, port, sleep } = setup();
    w.stack(HOME, "wardensec-hub", "UPDATE_COMPLETE");
    const seen: { open: boolean; marker: boolean }[] = [];
    const expiries: number[] = [];
    const out = await inOperationWindow(
      port,
      HUB,
      () => {
        seen.push({ open: w.open(), marker: w.tags.has(markerKey(HUB)) });
        w.stack(HOME, "wardensec-hub", "UPDATE_IN_PROGRESS");
        return Promise.resolve();
      },
      async (held) => {
        // Forty minutes of polling, twice a lease's TTL: the lease never lapses while the opener waits.
        for (let i = 0; i < 80; i++) {
          await held(30_000);
          const at = leaseExpiry(w);
          expect(at, `lease at minute ${(i + 1) / 2}`).not.toBeNull();
          expect((at as number) * 1000).toBeGreaterThan(w.nowMs);
          expect(w.open()).toBe(true);
          expiries.push(at as number);
        }
        w.stack(HOME, "wardensec-hub", "UPDATE_COMPLETE");
        return { value: "UPDATE_COMPLETE", settled: true };
      },
      sleep,
    );
    expect(out).toEqual({ ok: true, value: "UPDATE_COMPLETE" });
    expect(seen).toEqual([{ open: true, marker: true }]);
    // The open's write, then one each LEASE_RENEW_SECONDS through the wait (the settle's ten seconds included).
    expect(new Set(expiries).size).toBe(1 + Math.floor((40 * 60 + 10) / LEASE_RENEW_SECONDS));
    // Closed: no lease, no marker, no idle record, no policy attached.
    expect([...w.tags.keys()]).toEqual([]);
    expect(w.attached.size).toBe(0);
    expect(w.calls.filter((c) => c.startsWith("DetachRolePolicy"))).toEqual([
      ...DEPLOY_POLICY_NAMES.map((n) => `DetachRolePolicy ${n}`),
      "DetachRolePolicy Wardensec-Deploy-Fuse",
    ]);
  });

  it("leaves the marker holding the window when the wait ends before the stack settles", async () => {
    const { w, port, sleep } = setup();
    const out = await inOperationWindow(
      port,
      DEFEND,
      async () => w.stack(DEFEND.region, DEFEND.stack, "UPDATE_IN_PROGRESS"),
      async () => ({ value: "UPDATE_IN_PROGRESS", settled: false }),
      sleep,
    );
    expect(out).toEqual({ ok: true, value: "UPDATE_IN_PROGRESS" });
    expect(w.leases()).toHaveLength(1);
    expect(w.tags.get(w.leases()[0] as string)).toBe(String(Math.floor(w.nowMs / 1000)));
    expect(w.markers()).toEqual([markerKey(DEFEND)]);
    expect(w.open()).toBe(true);
    // The first closer to find the window attached with no live lease records when.
    expect(w.tags.get(WINDOW_IDLE_KEY)).toBe(String(Math.floor(w.nowMs / 1000)));
  });

  it("drops its marker and closes when the call that starts the operation is refused, and rethrows", async () => {
    const { w, port, sleep } = setup();
    let waited = false;
    await expect(
      inOperationWindow(
        port,
        HUB,
        () => Promise.reject(new Error("ExecuteChangeSet refused")),
        () => {
          waited = true;
          return Promise.resolve({ value: null, settled: true });
        },
        sleep,
      ),
    ).rejects.toThrow("ExecuteChangeSet refused");
    expect(waited).toBe(false);
    expect([...w.tags.keys()]).toEqual([]);
    expect(w.attached.size).toBe(0);
  });

  it("closes, keeping the marker, when the wait throws", async () => {
    const { w, port, sleep } = setup();
    await expect(
      inOperationWindow(
        port,
        HUB,
        async () => w.stack(HOME, "wardensec-hub", "UPDATE_IN_PROGRESS"),
        () => Promise.reject(new Error("the session expired")),
        sleep,
      ),
    ).rejects.toThrow("the session expired");
    expect(w.leases()).toHaveLength(1);
    expect(w.tags.get(w.leases()[0] as string)).toBe(String(Math.floor(w.nowMs / 1000)));
    expect(w.markers()).toEqual([markerKey(HUB)]);
    expect(w.open()).toBe(true);
  });
});

describe("inCreateWindow", () => {
  it("holds a lease with no marker for the change set's creation and closes after it", async () => {
    const { w, port } = setup();
    const out = await inCreateWindow(port, () => {
      expect(w.leases()).toHaveLength(1);
      expect(w.leases()[0]).toMatch(/^wardensec:window:admin:[0-9a-f]{16}$/);
      expect(w.markers()).toEqual([]);
      expect(w.open()).toBe(true);
      return Promise.resolve("CREATE_COMPLETE");
    });
    expect(out).toEqual({ ok: true, value: "CREATE_COMPLETE" });
    expect([...w.tags.keys()]).toEqual([]);
    expect(w.attached.size).toBe(0);
  });

  it("closes when the creation throws, and rethrows", async () => {
    const { w, port } = setup();
    await expect(inCreateWindow(port, () => Promise.reject(new Error("CreateChangeSet refused")))).rejects.toThrow(
      "CreateChangeSet refused",
    );
    expect([...w.tags.keys()]).toEqual([]);
    expect(w.attached.size).toBe(0);
  });
});

describe("the window's refusals through the administrator's caller", () => {
  it("answers GATE_DEPLOY_WINDOW_BUSY at the live-lease cap and runs nothing", async () => {
    const { w, port, sleep } = setup();
    const expiry = String(Math.floor(w.nowMs / 1000) + 600);
    for (let i = 0; i < MAX_LIVE_LEASES; i++)
      w.tags.set(`wardensec:window:gate:${i.toString(16).padStart(16, "0")}`, expiry);
    let ran = false;
    const create = await inCreateWindow(port, () => {
      ran = true;
      return Promise.resolve();
    });
    const op = await inOperationWindow(
      port,
      HUB,
      () => {
        ran = true;
        return Promise.resolve();
      },
      async () => ({ value: null, settled: true }),
      sleep,
    );
    for (const out of [create, op]) expect(out).toMatchObject({ ok: false, code: "GATE_DEPLOY_WINDOW_BUSY" });
    expect(ran).toBe(false);
    expect(w.calls.some((c) => c.startsWith("TagRole") || c.startsWith("AttachRolePolicy"))).toBe(false);
  });

  it("answers GATE_DEPLOY_WINDOW_REFUSED naming a service control policy when IAM denies the lease write", async () => {
    const { w, port } = setup({
      routes: {
        "iam:TagRole": () => {
          throw Object.assign(new Error(SCP_DENY), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } });
        },
      },
    });
    let ran = false;
    const out = await inCreateWindow(port, () => {
      ran = true;
      return Promise.resolve();
    });
    expect(out).toMatchObject({
      ok: false,
      code: "GATE_DEPLOY_WINDOW_REFUSED",
      deniedBy: "service control policy",
    });
    if (out.ok) throw new Error("refused");
    // The code alone, never AWS's words.
    expect(out.detail).toContain("iam:TagRole (AccessDenied)");
    expect(out.detail).not.toContain("explicit deny");
    expect(ran).toBe(false);
    expect(w.attached.size).toBe(0);
  });

  it("answers GATE_DEPLOY_NOT_SETTLED when the attachments never read back, and lets go of its lease", async () => {
    const { w, port } = setup({
      routes: { "iam:ListAttachedRolePolicies": () => ({ AttachedPolicies: [], IsTruncated: false }) },
    });
    const out = await inCreateWindow(port, async () => "never");
    expect(out).toMatchObject({ ok: false, code: "GATE_DEPLOY_NOT_SETTLED" });
    expect(w.leases()).toEqual([]);
  });

  it("refuses through a caller that does not admit WINDOW_ACTIONS: the port calls nothing else", async () => {
    const reads = WINDOW_ACTIONS.filter(([, a]) => /^(List|Describe)/.test(a));
    const { w, port } = setup({ allow: reads });
    const out = await inCreateWindow(port, async () => "never");
    expect(out).toMatchObject({ ok: false, code: "GATE_DEPLOY_WINDOW_REFUSED" });
    if (out.ok) throw new Error("refused");
    expect(out.detail).toContain("ActionNotAllowed");
    expect(w.calls).toEqual(["ListRoleTags", "ListRoleTags", "ListAttachedRolePolicies"]);
  });
});

// Review 656, ruling 5: the window-status reads of Warden's stacks and their change sets prove what they answer.
describe("the window-status stack and change-set reads", () => {
  const GATE = { region: HOME, stack: "wardensec-gate" };
  const sdkError = (code: string, message: string) =>
    Object.assign(new Error(message), { name: code, $metadata: { httpStatusCode: 400 } });
  const row = (fields: Record<string, unknown> = {}) => ({
    StackId: `arn:aws:cloudformation:${HOME}:${ACCOUNT}:stack/wardensec-gate/0f3e2d1c-1111-4222-8333-444455556666`,
    StackName: "wardensec-gate",
    StackStatus: "UPDATE_COMPLETE",
    CreationTime: new Date(1_800_000_000_000),
    ...fields,
  });
  const reader = (routes: Record<string, Handler>) => {
    const regions: string[] = [];
    const aws = runtimeAwsCaller({
      sleep: () => Promise.resolve(),
      region: "us-east-1",
      allow: [
        ["cloudformation", "DescribeStacks"],
        ["cloudformation", "ListChangeSets"],
      ],
      loader: loaderOf(routes, regions),
    });
    return { aws, regions };
  };
  const stacks = (answer: () => unknown) => reader({ "cloudformation:DescribeStacks": answer }).aws;

  it("reads a stack's status in its own Region, and absent only when CloudFormation says it does not exist", async () => {
    const { aws, regions } = reader({ "cloudformation:DescribeStacks": () => ({ Stacks: [row()] }) });
    expect(await conclusiveStackStatus(aws, GATE)).toBe("UPDATE_COMPLETE");
    expect(regions).toEqual([`cloudformation:DescribeStacks@${HOME}`]);
    const missing = stacks(() => {
      throw sdkError("ValidationError", "Stack with id wardensec-gate does not exist");
    });
    expect(await conclusiveStackStatus(missing, GATE)).toBeNull();
  });

  it.each([
    [
      "a ValidationError that does not say the stack does not exist",
      () => {
        throw sdkError("ValidationError", "1 validation error detected");
      },
    ],
    ["a row without a status", () => ({ Stacks: [row({ StackStatus: undefined })] })],
    ["no stack list", () => ({})],
    ["an empty stack list", () => ({ Stacks: [] })],
    ["two stacks", () => ({ Stacks: [row(), row()] })],
    ["another stack's row", () => ({ Stacks: [row({ StackName: "wardensec-hub" })] })],
  ] as const)("never reads %s as a missing stack", async (_why, answer) => {
    await expect(conclusiveStackStatus(stacks(answer), GATE)).rejects.toThrow();
  });

  const summary = (name: string, Status: string, ExecutionStatus?: string) => ({
    ChangeSetName: name,
    Status,
    ...(ExecutionStatus === undefined ? {} : { ExecutionStatus }),
  });
  const listing = (pages: readonly unknown[]) =>
    reader({
      "cloudformation:ListChangeSets": (input) =>
        pages[input.NextToken === undefined ? 0 : Number(String(input.NextToken).slice(1))],
    }).aws;

  it("reads every page of change sets with their states", async () => {
    const aws = listing([
      { Summaries: [summary("one", "CREATE_COMPLETE", "AVAILABLE")], NextToken: "p1" },
      { Summaries: [summary("two", "DELETE_PENDING", "UNAVAILABLE")] },
    ]);
    expect(await stackChangeSets(aws, GATE)).toEqual([
      { name: "one", status: "CREATE_COMPLETE", execution: "AVAILABLE" },
      { name: "two", status: "DELETE_PENDING", execution: "UNAVAILABLE" },
    ]);
  });

  it.each([
    ["a status this build does not know", [{ Summaries: [summary("one", "QUEUED", "UNAVAILABLE")] }]],
    ["an execution status this build does not know", [{ Summaries: [summary("one", "CREATE_COMPLETE", "PAUSED")] }]],
    ["no execution status", [{ Summaries: [summary("one", "CREATE_COMPLETE")] }]],
    ["no list of change sets", [{}]],
    [
      "a second page with a change set that has no execution status",
      [
        { Summaries: [summary("one", "CREATE_COMPLETE", "AVAILABLE")], NextToken: "p1" },
        { Summaries: [summary("two", "CREATE_COMPLETE")] },
      ],
    ],
  ] as const)("refuses a listing with %s", async (_why, pages) => {
    await expect(stackChangeSets(listing(pages), GATE)).rejects.toThrow();
  });
});

describe("callerWindowPort", () => {
  it.each([
    HUB.stack,
    `arn:aws:cloudformation:${HOME}:${ACCOUNT}:stack/${HUB.stack}/broken`,
    `arn:aws:cloudformation:${HOME}:${ACCOUNT}:stack/wardensec-cluster/00000000-0000-4000-8000-000000000001`,
  ])("refuses a deleted row echoing a nonmatching exact identity %s", async (stackId) => {
    const { port } = setup({
      routes: {
        "cloudformation:DescribeStacks": () => ({ Stacks: [{ StackId: stackId, StackStatus: "DELETE_COMPLETE" }] }),
      },
    });
    await expect(port.stackStatus({ ...HUB, exact: { stackId, owner: "abcd2345" } })).rejects.toThrow("identity");
  });

  it.each(["with id", "brackets"] as const)(
    "recognizes only the requested stack's absence on event reads (%s)",
    async (form) => {
      const gone = (name: string) =>
        form === "brackets" ? `Stack [${name}] does not exist` : `Stack with id ${name} does not exist`;
      const { port } = setup({
        routes: {
          "cloudformation:DescribeStackEvents": () => {
            throw Object.assign(new Error(gone(DEFEND.stack)), {
              name: "ValidationError",
              $metadata: { httpStatusCode: 400 },
            });
          },
        },
      });
      await expect(port.stackOperation(DEFEND)).resolves.toBeNull();
      await expect(port.stackOperation(HUB)).rejects.toMatchObject({ code: "ValidationError" });
    },
  );

  it("keeps validation errors other than a confirmed missing stack unread", async () => {
    const invalid = () => {
      throw Object.assign(new Error("Invalid stack parameter"), {
        name: "ValidationError",
        $metadata: { httpStatusCode: 400 },
      });
    };
    const { port } = setup({
      routes: { "cloudformation:DescribeStacks": invalid, "cloudformation:DescribeStackEvents": invalid },
    });
    await expect(port.stackStatus(DEFEND)).rejects.toMatchObject({ code: "ValidationError" });
    await expect(port.stackOperation(DEFEND)).rejects.toMatchObject({ code: "ValidationError" });
  });

  it.each([
    ["no list of stacks", {}],
    ["an empty list", { Stacks: [] }],
    ["a stack without a status", { Stacks: [{ StackId: "stack" }] }],
    ["a status CloudFormation does not have", { Stacks: [{ StackId: "stack", StackStatus: "GONE" }] }],
  ])("never takes %s as absence, or as proof that a proposal was not sent", async (_, answer) => {
    const changeSet = vi.fn(() => {
      throw Object.assign(new Error("unread"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } });
    });
    const { port } = setup({
      routes: { "cloudformation:DescribeStacks": () => answer, "cloudformation:DescribeChangeSet": changeSet },
    });
    await expect(port.stackStatus(DEFEND)).rejects.toThrow("stack identity is unread");
    const { stackSends } = port;
    if (!stackSends) throw new Error("the port reads no stack sends");
    const sent = {
      ref: { ...DEFEND, token: "wd-proposal" },
      action: "CreateChangeSet",
      input: { StackName: DEFEND.stack, ChangeSetName: "wd-proposal", ClientToken: "wd-proposal" },
    };
    await expect(stackSendSettled(stackSends, (ref) => port.stackStatus(ref), sent)).rejects.toThrow("unread");
    expect(changeSet).not.toHaveBeenCalled();
  });

  it("reads a marked stack by name in its marker's Region: absent when CloudFormation says it does not exist", async () => {
    const { w, port, regions } = setup();
    w.stack(DEFEND.region, DEFEND.stack, "UPDATE_IN_PROGRESS");
    expect(await port.stackStatus(DEFEND)).toBe("UPDATE_IN_PROGRESS");
    expect(regions.at(-1)).toBe("cloudformation:DescribeStacks@ap-southeast-2");
    w.stack(DEFEND.region, DEFEND.stack, "DELETE_COMPLETE");
    expect(await port.stackStatus(DEFEND)).toBeNull();
    w.stack(DEFEND.region, DEFEND.stack, null);
    expect(await port.stackStatus(DEFEND)).toBeNull();
    // Throttled or refused is unread, never absent: the closer keeps the window for it.
    for (const state of ["throttled", "refused"] as const) {
      w.stack(DEFEND.region, DEFEND.stack, state);
      await expect(port.stackStatus(DEFEND)).rejects.toMatchObject({
        code: state === "throttled" ? "Throttling" : "AccessDenied",
      });
    }
    // Every IAM call goes to role/Wardensec-Deploy in the caller's own Region.
    await port.roleTags();
    expect(regions.at(-1)).toBe(`iam:ListRoleTags@${HOME}`);
  });

  it("reads the token on a marked stack's newest event in the marker's Region, null for none or a stack gone", async () => {
    const { w, port, regions } = setup();
    w.stack(DEFEND.region, DEFEND.stack, "UPDATE_IN_PROGRESS");
    w.op(DEFEND.region, DEFEND.stack, "Console-UpdateStack-7f59c3cf-00d2-40c7-b2ff-e75db0987002");
    expect(await port.stackOperation(DEFEND)).toBe("Console-UpdateStack-7f59c3cf-00d2-40c7-b2ff-e75db0987002");
    expect(regions.at(-1)).toBe("cloudformation:DescribeStackEvents@ap-southeast-2");
    w.op(DEFEND.region, DEFEND.stack, null);
    expect(await port.stackOperation(DEFEND)).toBeNull();
    w.stack(DEFEND.region, DEFEND.stack, null);
    expect(await port.stackOperation(DEFEND)).toBeNull();
    w.stack(DEFEND.region, DEFEND.stack, "UPDATE_IN_PROGRESS");
    w.op(DEFEND.region, DEFEND.stack, "throttled");
    await expect(port.stackOperation(DEFEND)).rejects.toMatchObject({ code: "Throttling" });
  });

  it.each([
    {},
    { IsTruncated: false },
    { AttachedPolicies: [] },
    { AttachedPolicies: [{ PolicyArn: "" }], IsTruncated: false },
    { AttachedPolicies: [{ PolicyArn: "not-a-policy-arn" }], IsTruncated: false },
    { AttachedPolicies: [], IsTruncated: false, Marker: "more" },
  ])("refuses an incomplete or contradictory IAM attachment inventory", async (reply) => {
    const { port } = setup({ routes: { "iam:ListAttachedRolePolicies": () => reply } });
    await expect(port.attachedPolicies()).rejects.toThrow();
  });

  it.each(["Marker", "NextToken"])(
    "rejects contradictory pagination in every administrator IAM window read with %s",
    async (marker) => {
      const page = { IsTruncated: false, [marker]: "more" };
      const { port } = setup({
        routes: {
          "iam:ListRoleTags": () => ({ ...page, Tags: [] }),
          "iam:ListRolePolicies": () => ({ ...page, PolicyNames: [] }),
          "iam:ListAttachedRolePolicies": () => ({ ...page, AttachedPolicies: [] }),
        },
      });
      for (const read of [port.roleTags, port.inlinePolicies, port.attachedPolicies])
        await expect(read()).rejects.toThrow();
    },
  );

  it("follows IAM's pages of tags, attached and inline policies, and untags in batches IAM accepts", async () => {
    const tagPages = [
      { Tags: [{ Key: "a", Value: "1" }], IsTruncated: true, Marker: "m1" },
      { Tags: [{ Key: "b", Value: "2" }], IsTruncated: false },
    ];
    const attachedPages = [
      {
        AttachedPolicies: [{ PolicyArn: "arn:aws:iam::111122223333:policy/Wardensec-Deploy-1" }],
        IsTruncated: true,
        Marker: "p1",
      },
      { AttachedPolicies: [{ PolicyArn: "arn:aws:iam::111122223333:policy/Wardensec-Deploy-2" }], IsTruncated: false },
    ];
    const markers: unknown[] = [];
    const untags: number[] = [];
    const { port } = setup({
      routes: {
        "iam:ListRoleTags": (input) => {
          markers.push(input.Marker);
          return tagPages[input.Marker === undefined ? 0 : 1];
        },
        "iam:ListAttachedRolePolicies": (input) => {
          markers.push(input.Marker);
          return attachedPages[input.Marker === undefined ? 0 : 1];
        },
        "iam:ListRolePolicies": (input) => {
          markers.push(input.Marker);
          return input.Marker === undefined
            ? { PolicyNames: ["a"], IsTruncated: true, Marker: "i1" }
            : { PolicyNames: ["b"], IsTruncated: false };
        },
        "iam:UntagRole": (input) => {
          untags.push((input.TagKeys as string[]).length);
          return {};
        },
      },
    });
    expect(await port.roleTags()).toEqual({ a: "1", b: "2" });
    expect(await port.attachedPolicies()).toEqual([
      "arn:aws:iam::111122223333:policy/Wardensec-Deploy-1",
      "arn:aws:iam::111122223333:policy/Wardensec-Deploy-2",
    ]);
    expect(await port.inlinePolicies()).toEqual(["a", "b"]);
    expect(markers).toEqual([undefined, "m1", undefined, "p1", undefined, "i1"]);
    await port.untagRole(Array.from({ length: 51 }, (_, i) => `k${i}`));
    expect(untags).toEqual([50, 1]);
  });

  it.each([
    ["ListRoleTags", "roleTags", "Tags"],
    ["ListAttachedRolePolicies", "attachedPolicies", "AttachedPolicies"],
    ["ListRolePolicies", "inlinePolicies", "PolicyNames"],
  ] as const)("names the actual v2 role when %s exceeds its page bound", async (action, read, field) => {
    const { port } = setup({
      roleGeneration: "2",
      routes: {
        [`iam:${action}`]: ({ RoleName, Marker }) => {
          expect(RoleName).toBe("Wardensec-DeployV2");
          return { [field]: [], IsTruncated: true, Marker: `${String(Marker ?? "")}m` };
        },
      },
    });
    await expect(port[read]()).rejects.toThrow("role/Wardensec-DeployV2 lists more");
  });
});

describe.each(["sweep", "close", "verified close", "edge resume", "read-only resume", "read hold"] as const)(
  "%s with a settled marker and an expired lease",
  (path) => {
    for (const record of ["present", "absent", "unreadable"]) {
      for (const hosting of ["correct", "wrong", "absent"]) {
        for (const attached of ["eks", "ecs", "none"]) {
          it.each([false, true])(
            `${record} record, ${hosting} tag, ${attached} attached, second page fails: %s`,
            async (fails) => {
              const actual = attached === "ecs" ? "ecs" : "eks";
              let secondPages = 0;
              const { w, port } = setup({
                routes: {
                  "iam:ListAttachedRolePolicies": (input) => {
                    expect(input.RoleName).toBe(DEPLOY_ROLE_NAME);
                    if (input.Marker === undefined)
                      return { AttachedPolicies: [], IsTruncated: true, Marker: "second" };
                    expect(input.Marker).toBe("second");
                    secondPages++;
                    if (fails) throw Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
                    return {
                      AttachedPolicies: [...w.attached].map((PolicyArn) => ({ PolicyArn })),
                      IsTruncated: false,
                    };
                  },
                },
              });
              w.tags.set("wardensec:hosting", actual);
              const opened = await openWindow({ ...w.port(), removalToken: HUB.token }, "admin", HUB, true);
              if (!opened.ok) throw new Error(opened.detail);
              const { lease } = opened;
              const key = lease.key.replace(":window:", ":window:targets:");
              if (record === "absent") w.tags.delete(key);
              if (record === "unreadable") w.tags.set(key, "damaged");
              if (hosting === "absent") w.tags.delete("wardensec:hosting");
              if (hosting === "wrong") w.tags.set("wardensec:hosting", actual === "ecs" ? "eks" : "ecs");
              if (attached === "none") w.attached.clear();
              w.nowMs = (lease.expires + 1) * 1000;
              const checked = {
                ...w.port(),
                removalToken: HUB.token,
                attachedPolicies: port.attachedPolicies,
                untagRole: async (keys: readonly string[]) => {
                  expect(secondPages).toBeGreaterThan(0);
                  expect(fails).toBe(false);
                  expect(w.attached.size).toBe(0);
                  await port.untagRole(keys);
                },
              };
              const result = async () => {
                switch (path) {
                  case "read hold":
                    return (await readWindowHold(checked)) === null;
                  case "verified close":
                    return (await verifyWindowClose(checked, lease, true)) === null;
                  case "sweep":
                  case "close": {
                    const closed = await closeWindow(checked, path === "sweep" ? null : lease, { settled: true });
                    return !closed.detachFailed && !closed.attached;
                  }
                  default: {
                    const left = await settleLeftWindow(checked, (m) => m.token === HUB.token, path === "edge resume");
                    return left.state === "settled" || left.state === "clear";
                  }
                }
              };
              const readOnly = path === "read hold" || path === "read-only resume";
              const cleared = await result().catch((error: unknown) => {
                expect(error).toMatchObject({ code: "AccessDenied" });
                return false;
              });
              expect(cleared).toBe(!readOnly && !fails);
              expect(secondPages).toBeGreaterThan(0);
              expect(w.leases()).toHaveLength(cleared ? 0 : 1);
              expect(w.markers()).toHaveLength(cleared ? 0 : 1);
              if (cleared) expect(w.attached.size).toBe(0);
            },
          );
        }
      }
    }
  },
);

it("rechecks a windowed CloudFormation request after access denial and retains its request token", async () => {
  const w = new WindowWorld(ACCOUNT);
  const sent: unknown[] = [];
  const aws = runtimeAwsCaller({
    region: HOME,
    allow: [["cloudformation", "ExecuteChangeSet"]],
    loader: loaderOf(
      {
        "cloudformation:ExecuteChangeSet": (input) => {
          sent.push(input.ClientRequestToken);
          expect(w.open()).toBe(true);
          if (sent.length === 1) {
            w.attached.delete(w.policyArns[0] as string);
            throw Object.assign(new Error("Access denied"), {
              name: "AccessDenied",
              $metadata: { httpStatusCode: 403, attempts: 1 },
            });
          }
          return {};
        },
      },
      [],
    ),
  });
  const result = await inOperationWindow(
    w.port(),
    HUB,
    () =>
      aws
        .call(
          "cloudformation",
          "ExecuteChangeSet",
          { ChangeSetName: "wd-test", ClientRequestToken: HUB.token },
          z.object({}),
        )
        .then(() => undefined),
    () => Promise.resolve({ value: "accepted", settled: true }),
    w.port().sleep,
  );
  expect(result).toEqual({ ok: true, value: "accepted" });
  expect(sent).toEqual([HUB.token, HUB.token]);
});

it("with cleanup, a retried start that ends in a client error retains lease and marker over the running stack", async () => {
  const { w, port, sleep } = setup();
  w.stack(HOME, "wardensec-hub", "UPDATE_IN_PROGRESS");
  w.op(HOME, "wardensec-hub", null);
  const retried = new AwsCallError(
    "cloudformation",
    "ExecuteChangeSet",
    "ValidationError",
    400,
    undefined,
    null,
    null,
    {
      attempts: 8,
      elapsedMs: 0,
    },
  );
  await expect(
    inOperationWindow(
      port,
      HUB,
      () => Promise.reject(retried),
      () => Promise.resolve({ value: "never", settled: true }),
      sleep,
      true,
    ),
  ).rejects.toBe(retried);
  expect(w.open()).toBe(true);
  expect(w.markers()).toHaveLength(1);
  expect(w.leases()).toHaveLength(1);
});

it("R2-L3: callerWindowPort reports above-window fuse drift by default on stderr", async () => {
  const { w, port } = setup();
  const { fuseDocumentText, MAX_FUSE_SPAN_SECONDS } = await import("./deploy-window-fuse.js");
  const aboveS = Math.floor(w.nowMs / 1000) + MAX_FUSE_SPAN_SECONDS + 7200;
  w.fuseDocument(fuseDocumentText(aboveS));
  const writes: string[] = [];
  const origWrite = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string | Uint8Array) => {
    writes.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    return true;
  }) as typeof process.stderr.write;
  try {
    const opened = await openWindow(port, "admin");
    expect(opened.ok).toBe(true);
    if (opened.ok) expect(opened.lease.fuseDrift).toBe(true);
  } finally {
    process.stderr.write = origWrite;
  }
  expect(writes.join("")).toContain("Warden lowered deploy-window fuse Wardensec-Deploy-Fuse");
  expect(writes.join("")).toContain(new Date(aboveS * 1000).toISOString());
});
