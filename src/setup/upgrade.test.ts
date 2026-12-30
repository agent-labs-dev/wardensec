import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { AwsError, TransportError } from "../awslite/http.js";
import { headRelease } from "../gate/__fixtures__/head-world.js";
import { AwsCallError } from "../install/aws-call.js";
import { releaseCommand } from "../release/command.js";
import { installHosting } from "../verifier/inputs.js";
import { foundedWorld, gateHeadAt } from "./__fixtures__/gate-head.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import type { Published } from "./a02.js";
import { moveGateStack } from "./dispatch.js";
import { headUpgradePort } from "./gate-client.js";
import {
  type MoveIo,
  type ReleaseRef,
  runMove,
  type UpgradePort,
  type UpgradeStatus,
  verifySignedDeployment,
} from "./upgrade.js";
import {
  classifyUpgradeObserveError,
  formatObserveFailure,
  observeUpgradeRollout,
  UPGRADE_OBSERVE_STEPS,
  type UpgradeObserveStep,
  verifyGateAliases,
} from "./upgrade-observe.js";

// (wiring audit 2, B3): `warden upgrade` and `rollback` reach the install gate head by Lambda Invoke, over the
// gate's real handler. What the head answers is taken; what it does not answer yet is said, never guessed: the pods'
// running releases and the rollout are the hands', so the engine refuses to move a release it cannot see running, and
// applies nothing.

const io = (): MoveIo & { lines: string[] } => {
  const lines: string[] = [];
  return {
    lines,
    out: (l) => lines.push(...l),
    approve: async () => true,
    consoleLink: (r) => `the console's Version page for ${r.version}`,
    now: () => 0,
    sleep: () => Promise.resolve(),
  };
};

function billingFixture() {
  const w = foundedWorld();
  const port = headUpgradePort(gateHeadAt(w).invoke);
  const target = { release_sha256: w.rel.sha, version: w.rel.m.release, seq: w.rel.m.seq, rollback_floor: 0 };
  const held = {
    signedRole: vi.fn(async () => "standalone" as const),
    present: vi.fn(async () => false),
    publish: vi.fn(async () => ({ ok: true as const })),
    offerIndex: vi.fn<() => Promise<Published>>(async () => ({ ok: true })),
  };
  const offerReleaseIndex = vi.fn<() => Promise<string | null>>(async () => null);
  const pinInstaller = vi.fn();
  const output = io();
  const args: Parameters<typeof verifySignedDeployment>[0] = {
    held,
    offerReleaseIndex,
    management: "management",
    gate: { port: { ...port, readback: async () => true }, target, consoleLink: output.consoleLink },
    io: output,
    planOnly: false,
    at: { region: "eu-west-1", installId: "abcd2345" },
    pinInstaller,
    reads: {
      call: (_svc, _action, _input, schema) =>
        Promise.resolve(
          schema.parse({
            Stacks: [
              {
                StackId: "hub",
                StackName: "wardensec-hub",
                StackStatus: "UPDATE_COMPLETE",
                CreationTime: new Date(0),
                Parameters: [
                  { ParameterKey: "InstallId", ParameterValue: "abcd2345" },
                  { ParameterKey: "ManagementAccount", ParameterValue: "false" },
                ],
              },
            ],
          }),
        ),
    },
  };
  return { args, held, offerReleaseIndex, pinInstaller, output, port };
}

function repairId(
  args: Parameters<typeof verifySignedDeployment>[0],
  target: "all" | { name: string; region: string },
) {
  const review = {
    action: "repair",
    install: args.at.installId,
    management: args.management ?? null,
    region: args.at.region,
    release_sha256: args.gate.target.release_sha256,
    target,
  };
  return createHash("sha256").update(JSON.stringify(review)).digest("hex").slice(0, 8);
}

it("binds a rollback repair review to every stack before publishing", async () => {
  const { args, held, output, port } = billingFixture();
  const target = { name: "wardensec-edge", region: args.at.region };
  const confirm = vi.spyOn(output, "approve").mockResolvedValueOnce(false);
  const rolledBack = {
    ...args,
    management: undefined,
    gate: {
      ...args.gate,
      port: { ...port, readback: () => Promise.resolve(false), verifiedRollback: () => Promise.resolve(target) },
    },
    held: { ...held, failedStack: () => Promise.resolve({ ...target, reason: "Update rolled back" }) },
  };
  expect(await verifySignedDeployment(rolledBack)).not.toBe(0);
  expect(confirm).toHaveBeenCalledExactlyOnceWith(expect.any(Array), repairId(rolledBack, "all"));
  expect(held.publish).not.toHaveBeenCalled();
});

describe("a new review of an adopted release when AWS has dropped an alert address", () => {
  const LINE = "ALERTS_UNCONFIRMED: The hub update cannot change this notice address: ops@example.com.";
  const addressStop = vi.fn(async (_signed?: boolean): Promise<string | null> => LINE);

  async function review(change: `${"gate" | "hub" | "edge"} rollback` | "scope" | "stack changed") {
    addressStop.mockClear();
    const { args, held, output, port } = billingFixture();
    const confirm = vi.spyOn(output, "approve");
    const target = { name: `wardensec-${change.split(" ")[0]}`, region: args.at.region };
    const exit = await verifySignedDeployment({
      ...args,
      management: change === "scope" ? "management" : undefined,
      gate: {
        ...args.gate,
        port: {
          ...port,
          readback: async () => change === "scope",
          verifiedRollback: async () => target,
          verifiedStateChange: async () => change === "stack changed",
        },
      },
      held: { ...held, addressStop, failedStack: async () => ({ ...target, reason: "Update rolled back" }) },
    });
    return { exit, asked: confirm.mock.calls.length, published: held.publish.mock.calls, text: output.lines };
  }

  const HUB_REVIEWED = ["gate rollback", "hub rollback", "edge rollback", "stack changed"] as const;

  it.each(HUB_REVIEWED)("stops before it asks (%s)", async (change) => {
    const r = await review(change);
    expect(r).toMatchObject({ exit: 1, asked: 0, published: [] });
    expect(addressStop).toHaveBeenCalledExactlyOnceWith(true);
    expect(r.text.join("\n").endsWith(LINE)).toBe(true);
  });

  it.each(HUB_REVIEWED)("prepares the review of every stack when no address is in the way (%s)", async (change) => {
    addressStop.mockResolvedValueOnce(null);
    expect(await review(change)).toMatchObject({ exit: 0, asked: 1, published: [["all"]] });
    expect(addressStop).toHaveBeenCalledExactlyOnceWith(true);
  });

  it("does not read the addresses where only the billing scope changes", async () => {
    expect(await review("scope")).toMatchObject({ exit: 0, asked: 1, published: [[{ name: "wardensec-hub" }]] });
    expect(addressStop).not.toHaveBeenCalled();
  });
});

it("requests a new signed hub update when a settled install becomes the management account", async () => {
  const { args, held, pinInstaller, output } = billingFixture();
  const confirm = vi.spyOn(output, "approve");
  expect(await verifySignedDeployment(args)).toBe(0);
  const id = repairId(args, { name: "wardensec-hub", region: args.at.region });
  expect(confirm).toHaveBeenCalledWith(expect.any(Array), id);
  expect(held.present).toHaveBeenCalledWith("management", true);
  expect(held.publish).toHaveBeenCalledWith({ name: "wardensec-hub", region: "eu-west-1" });
  expect(pinInstaller).not.toHaveBeenCalled();
  expect(await verifySignedDeployment({ ...args, management: "standalone" })).toBe(0);
  expect(held.publish).toHaveBeenCalledTimes(1);
  expect(pinInstaller).toHaveBeenCalledOnce();
});

it("refuses a pending standalone plan after the account becomes management on either rerun", async () => {
  const { args, held, output, port } = billingFixture();
  const confirm = vi.spyOn(output, "approve");
  const pending = { ...args, gate: { ...args.gate, port: { ...port, readback: async () => false } } };
  for (const planOnly of [true, false]) {
    output.lines.length = 0;
    expect(await verifySignedDeployment({ ...pending, planOnly })).not.toBe(0);
    expect(output.lines.join(" ")).toMatch(/standalone to management.*stale.*sign/i);
    expect(output.lines.join(" ")).not.toContain("will be applied");
  }
  expect(confirm).toHaveBeenCalledExactlyOnceWith(expect.any(Array), repairId(args, "all"));
  expect(held.publish).toHaveBeenLastCalledWith("all");
});

// The index a release was stocked under can expire while its signed adoption waits. The rerun that checks the
// deployment is then the only command that can offer a newer one to the install service and to the applier.
describe("the current signed index on the rerun that checks a signed deployment", () => {
  async function rerun(
    o: {
      settled?: boolean;
      planOnly?: boolean;
      management?: "management";
      after?: "rollback" | "stack changed";
      approve?: boolean;
      issue?: string;
      cause?: string;
    } = {},
  ) {
    const { args, held, offerReleaseIndex, output, pinInstaller, port } = billingFixture();
    const said: string[] = [];
    const target = { name: "wardensec-hub", region: args.at.region };
    offerReleaseIndex.mockImplementation(() => {
      said.push("release");
      return Promise.resolve(o.issue ?? null);
    });
    held.offerIndex.mockImplementation(() => {
      said.push("deployment");
      return Promise.resolve(o.cause === undefined ? { ok: true } : { ok: false, cause: o.cause });
    });
    held.publish.mockImplementation(() => {
      said.push("publish");
      return Promise.resolve({ ok: true });
    });
    vi.spyOn(output, "approve").mockImplementation(() => {
      said.push("approve");
      return Promise.resolve(o.approve ?? true);
    });
    const exit = await verifySignedDeployment({
      ...args,
      management: o.management,
      planOnly: o.planOnly ?? false,
      gate: {
        ...args.gate,
        port: {
          ...port,
          readback() {
            said.push("readback");
            return Promise.resolve(o.settled ?? false);
          },
          verifiedRollback: async () => (o.after === "rollback" ? target : null),
          verifiedStateChange: async () => o.after === "stack changed",
        },
      },
      held: { ...held, failedStack: async () => ({ ...target, reason: "Update rolled back" }) },
    });
    return { exit, order: said.filter((step, i) => step !== said[i - 1]), text: output.lines.join("\n"), pinInstaller };
  }

  it("offers it to both stores when the deployment has not settled, and asks nothing", async () => {
    const r = await rerun();
    expect(r).toMatchObject({ exit: 2, order: ["readback", "release", "deployment"] });
    expect(r.text).toContain("Could not verify deployment now");
    expect(r.text).not.toContain("could not be offered");
  });

  it("offers nothing once the deployment has settled, or on a plan", async () => {
    const settled = await rerun({ settled: true });
    expect(settled).toMatchObject({ exit: 0, order: ["readback"] });
    expect(settled.pinInstaller).toHaveBeenCalledOnce();
    expect(await rerun({ planOnly: true })).toMatchObject({ exit: 0, order: [] });
    expect(await rerun({ planOnly: true, management: "management" })).toMatchObject({ exit: 1, order: ["readback"] });
  });

  it.each(["rollback", "stack changed"] as const)(
    "waits for the approval of a new review before it writes anything (%s)",
    async (after) => {
      expect(await rerun({ after, approve: false })).toMatchObject({ exit: 2, order: ["readback", "approve"] });
      expect(await rerun({ after })).toMatchObject({
        exit: 0,
        order: ["readback", "approve", "publish", "release", "deployment"],
      });
      const refused = await rerun({ after, cause: "s3:PutObject (AccessDenied)" });
      expect(refused.exit).toBe(1);
      expect(refused.text).toContain("could not be offered to the deployment store: s3:PutObject (AccessDenied).");
      expect(refused.text).not.toContain("choose Review repair");
    },
  );

  it("offers it to the second store when the first refuses, and names each refusal", async () => {
    const r = await rerun({ issue: "The first store refused it.", cause: "the approved session is missing" });
    expect(r).toMatchObject({ exit: 2, order: ["readback", "release", "deployment"] });
    expect(r.text).toContain("The first store refused it.");
    expect(r.text).toContain("could not be offered to the deployment store: the approved session is missing.");
  });
});

describe("the upgrade engine's port over the install gate head", () => {
  it("reads the head's status: its mode, the install's id and the adopted release by name and floor", async () => {
    const w = foundedWorld();
    const port = headUpgradePort(gateHeadAt(w).invoke);
    expect(await port.status()).toEqual({
      mode: "post_genesis",
      running: [],
      adopted: {
        release_sha256: w.rel.sha,
        version: w.rel.m.release,
        seq: w.rel.m.seq,
        rollback_floor: w.rel.m.rollback_floor,
      },
      adoptions: [{ release_sha256: w.rel.sha, lane: "effective", earliest_effective_ms: null }],
      stacks: [],
      rollout: "unread",
      install_id: "abcd2345",
    });
  });

  it("returns only independently measured workloads from the production runtime operation", async () => {
    const w = foundedWorld(headRelease({ minLauncher: 3 }));
    let ready = false;
    w.functions.set("wardensec-gate-kube", (raw) => {
      const request = raw as { op: string; release_sha256: string };
      expect(request).toEqual({ op: "rollout", release_sha256: w.rel.sha });
      return Promise.resolve({
        ok: true,
        op: "rollout",
        release_sha256: request.release_sha256,
        proof: {
          console: "settled",
          egress: "settled",
          lane: ready ? "settled" : "pending",
          preview: ready ? "settled" : "pending",
          scheduled: ready,
        },
      });
    });
    let at = w.L.t + 60_000;
    const port = headUpgradePort(gateHeadAt(w, () => at).invoke);
    expect(await port.status()).toMatchObject({
      release_delivery: "signed_reconcile",
      rollout: "progressing",
      running: [
        { component: "console", release: { release_sha256: w.rel.sha } },
        { component: "egress", release: { release_sha256: w.rel.sha } },
      ],
    });
    expect(await port.readback(w.rel.sha)).toBe(false);
    expect(await port.reconcile()).toMatchObject({ ok: true });
    expect(await port.readback(w.rel.sha)).toBe(false);
    ready = true;
    expect(await port.readback(w.rel.sha)).toBe(false);
    at += 60_000;
    expect(await port.reconcile()).toMatchObject({ ok: true });
    expect(await port.readback(w.rel.sha)).toBe(true);
    expect(await port.consoleHealth()).toBe("ok");
  });

  it("refuses direct Gate application of a stack or an unavailable Kubernetes plan", async () => {
    const w = foundedWorld();
    const port = headUpgradePort(gateHeadAt(w).invoke);
    const planned = await port.planStack("hub", w.rel.sha);
    expect(planned).toMatchObject({
      ok: true,
      plan: { executable: false, blockers: [{ code: "GATE_EXECUTE_PENDING" }] },
    });
    expect(await port.planKube(w.rel.sha)).toMatchObject({ ok: false, refusals: [{ code: "GATE_OP_UNAVAILABLE" }] });
    if (!planned.ok) throw new Error("missing the refused plan");
    expect(await port.applyStack(planned.plan.plan_sha256)).toMatchObject({ ok: false });
    expect(w.executed).toEqual([]);
    expect(w.changeSets.size).toBe(0);
  });

  it("refuses to move a release it cannot see running, and applies nothing", async () => {
    const w = foundedWorld();
    const port = headUpgradePort(gateHeadAt(w).invoke);
    const target = { release_sha256: w.rel.sha, version: w.rel.m.release, seq: w.rel.m.seq, rollback_floor: 0 };
    const r = await runMove(port, io(), { move: "upgrade", target, planOnly: false });
    expect(r.outcome).toBe("refused");
    expect(r.applied).toEqual([]);
    expect(w.executed).toEqual([]);
  });
});

// the reconcile can outlast the walk's connection while the install service still applies; that is late, not a
// refusal, and the caller waits for the readback instead of saying the ring was refused.
describe("the head port's reconcile when the answer does not come back whole", () => {
  it("is late on a deadline or a dropped connection, and a refusal on anything else", async () => {
    for (const failure of ["deadline", "network"] as const) {
      const port = headUpgradePort(() => Promise.reject(new TransportError(failure, "no answer")));
      const a = await port.reconcile();
      expect(a).toMatchObject({ ok: false, late: true });
    }
    const refused = await headUpgradePort(() => Promise.reject(new Error("AccessDenied"))).reconcile();
    expect(refused.ok).toBe(false);
    expect("late" in refused && refused.late).toBeFalsy();
  });
});

const H = (c: string) => c.repeat(64);
const R1: ReleaseRef = { release_sha256: H("1"), version: "v1.1.0", seq: 1, rollback_floor: 0 };
const R2: ReleaseRef = { release_sha256: H("2"), version: "v1.2.0", seq: 2, rollback_floor: 0 };

it.each(["done", "declined", "planned"] as const)(
  "reads back measured apply time only on a completed upgrade (%s)",
  async (outcome) => {
    let now = 0;
    const output = io();
    const plan = {
      plan_sha256: H("a"),
      changed: true,
      executable: true,
      needs: [],
      blockers: [],
      grants: "none",
      scanner_only: false,
      card: [],
    } as const;
    const port: UpgradePort = {
      status: async () => ({
        mode: "post_genesis",
        running: [{ component: "scanner", release: R1 }],
        adopted: R1,
        adoptions: [{ release_sha256: R2.release_sha256, lane: "effective", earliest_effective_ms: null }],
        stacks: ["hub"],
        rollout: "settled",
      }),
      planStack: async () => ({ ok: true, plan }),
      planKube: async () => ({ ok: true, plan: { ...plan, changed: false } }),
      applyStack: () => {
        now += 30_000;
        return Promise.resolve({ ok: true });
      },
      applyKube: () => Promise.reject(new Error("unchanged work must not apply")),
      readback: async () => true,
    };
    const result = await runMove(
      port,
      {
        ...output,
        now: () => now,
        approve: () => {
          now += 9_000;
          return Promise.resolve(outcome !== "declined");
        },
      },
      { move: "upgrade", target: R2, planOnly: outcome === "planned" },
    );
    expect(result.outcome).toBe(outcome);
    expect(
      output.lines.filter((line) => line.startsWith("Recorded step work:") || line.startsWith("  wardensec-hub:")),
    ).toEqual(outcome === "done" ? ["Recorded step work: 30s across 1 step.", "  wardensec-hub: 30s"] : []);
    expect(output.lines.filter((line) => line.startsWith("Upgrade apply and readback"))).toEqual(
      outcome === "done" ? ["Upgrade apply and readback: 30 s."] : [],
    );
  },
);

const UPGRADE_CMD = releaseCommand("upgrade", undefined, [], R2.version);
const UPGRADE_PLAN_CMD = releaseCommand("upgrade", undefined, ["--plan"], R2.version);

type FaultMode = "throttled" | "server_5xx" | "timeout" | "denied" | "malformed";

function faultError(mode: FaultMode): Error {
  switch (mode) {
    case "throttled":
      return new AwsError("cloudformation", "DescribeStacks", "throttled", 429, "TooManyRequestsException", null);
    case "server_5xx":
      return new AwsError("cloudformation", "DescribeStacks", "server", 503, "ServiceUnavailable", null);
    case "timeout":
      return new TransportError("deadline", "request timed out");
    case "denied":
      return new AwsError("lambda", "GetAlias", "denied", 403, "AccessDeniedException", null);
    case "malformed":
      return new AwsCallError("cloudformation", "DescribeStacks", "InvalidResponse", null, "unexpected shape");
  }
}

function makeClock(start = 1_000_000) {
  let now = start;
  const sleeps: number[] = [];
  const ioWithClock = (
    approve = vi.fn(async () => true),
  ): MoveIo & { lines: string[]; sleeps: number[]; approve: ReturnType<typeof vi.fn> } => {
    const lines: string[] = [];
    return {
      lines,
      sleeps,
      out: (l) => lines.push(...l),
      approve,
      consoleLink: (r) => `https://console.example.invalid/adopt/${r.release_sha256}`,
      now: () => now,
      sleep: (ms: number) => {
        sleeps.push(ms);
        now += ms;
        return Promise.resolve();
      },
    };
  };
  return {
    ioWithClock,
    advance: (ms: number) => {
      now += ms;
    },
    current: () => now,
  };
}

describe("bounded upgrade rollout observation helper", () => {
  const transientModes = ["throttled", "server_5xx", "timeout"] as const;
  const permanentModes = ["denied", "malformed"] as const;

  it.each(UPGRADE_OBSERVE_STEPS.flatMap((step) => transientModes.map((mode) => ({ step, mode }))))(
    "recovers from a single $mode fault on $step inside the same wait",
    async ({ step, mode }) => {
      const clock = makeClock();
      const ioClock = clock.ioWithClock();
      let calls = 0;
      const result = await observeUpgradeRollout(
        {
          read: () => {
            calls += 1;
            return calls === 1 ? Promise.reject(faultError(mode)) : Promise.resolve("settled-value");
          },
          evaluate: (value) => ({ kind: "settled", value, state: `${step} settled` }),
          now: ioClock.now,
          sleep: ioClock.sleep,
        },
        { step, subject: `${step} target`, continuationCommand: UPGRADE_CMD },
      );
      expect(result).toMatchObject({ ok: true, value: "settled-value", attempts: 2, transientRetries: 1 });
      expect(ioClock.sleeps).toEqual([200]);
    },
  );

  it.each(UPGRADE_OBSERVE_STEPS)(
    "reports last observed state, observation age, error class and continuation command when %s exhausts retries",
    async (step) => {
      const clock = makeClock();
      const ioClock = clock.ioWithClock();
      let calls = 0;
      const result = await observeUpgradeRollout(
        {
          read: () => {
            calls += 1;
            return calls === 1 ? Promise.resolve("in-progress") : Promise.reject(faultError("server_5xx"));
          },
          evaluate: (value) => ({ kind: "pending", state: `${step} ${value}` }),
          now: ioClock.now,
          sleep: ioClock.sleep,
        },
        { step, subject: `${step} target`, continuationCommand: UPGRADE_CMD },
        { maxTransientAttempts: 3, maxPolls: 5, pollIntervalMs: 5_000, baseBackoffMs: 200 },
      );
      expect(result.ok).toBe(false);
      if (result.ok) return;
      expect(result.reason).toBe("exhausted");
      expect(result.errorClass).toBe("server_5xx");
      expect(result.errorCode).toBe("ServiceUnavailable");
      expect(result.lastObservedState).toBe(`${step} in-progress`);
      expect(result.observationAgeMs).toBe(5_600);
      expect(result.continuationCommand).toBe(UPGRADE_CMD);
      const formatted = formatObserveFailure(result);
      expect(formatted).toContain("error class: server_5xx, ServiceUnavailable");
      expect(formatted).toContain(`last observed 5 s ago: ${step} in-progress`);
      expect(formatted).toContain("The previously admitted release and running state remain intact.");
      expect(formatted).toContain(UPGRADE_CMD);
    },
  );

  it.each(UPGRADE_OBSERVE_STEPS.flatMap((step) => permanentModes.map((mode) => ({ step, mode }))))(
    "fails immediately on attempt 1 with zero retries for permanent $mode on $step",
    async ({ step, mode }) => {
      const clock = makeClock();
      const ioClock = clock.ioWithClock();
      const result = await observeUpgradeRollout(
        {
          read: () => Promise.reject(faultError(mode)),
          evaluate: (value) => ({ kind: "settled", value, state: "done" }),
          now: ioClock.now,
          sleep: ioClock.sleep,
        },
        { step, subject: `${step} target`, continuationCommand: UPGRADE_CMD },
      );
      expect(result.ok).toBe(false);
      if (result.ok) return;
      expect(result.reason).toBe("permanent");
      expect(result.errorClass).toBe(mode);
      expect(result.attempts).toBe(1);
      expect(result.transientRetries).toBe(0);
      expect(ioClock.sleeps).toEqual([]);
      expect(formatObserveFailure(result)).toContain(`error class: ${mode}`);
      expect(formatObserveFailure(result)).toContain(UPGRADE_CMD);
    },
  );

  it("classifies AWS error shapes consistently across awslite and SDK callers", () => {
    expect(
      classifyUpgradeObserveError(new AwsCallError("sts", "GetCallerIdentity", "ExpiredTokenException", 400)),
    ).toMatchObject({
      errorClass: "expired",
      transient: false,
    });
    expect(
      classifyUpgradeObserveError(new AwsCallError("cloudformation", "DescribeStacks", "Throttling", 400)),
    ).toMatchObject({
      errorClass: "throttled",
      transient: true,
    });
    expect(
      classifyUpgradeObserveError(new AwsCallError("cloudformation", "DescribeStacks", "Timeout", null)),
    ).toMatchObject({
      errorClass: "timeout",
      transient: true,
    });
    expect(classifyUpgradeObserveError(new TransportError("network", "socket reset"))).toMatchObject({
      errorClass: "network",
      transient: true,
    });
  });
});

function buildMoveGateFixture(opts: {
  stackRead?: (call: number) => Promise<unknown>;
  aliasVerify?: (call: number) => Promise<{ kind: "proven" }>;
  readback?: (call: number) => Promise<boolean>;
}) {
  const zip = { sha256: H("e") };
  const template = { sha256: H("f") };
  const pin = { GateZipKey: "stock", GateZipSha256: zip.sha256, GateZipVersion: "v-2" };
  const hashed = (v: string) => createHash("sha256").update(v).digest("hex");
  const base = verifiedWith({});
  const release = { ...base, release_sha256: R2.release_sha256, text: { ...base.text, release: R2.version } };
  const applyStack = vi.fn(async () => ({ ok: true as const }));
  const planStack = vi.fn<UpgradePort["planStack"]>(async () => ({
    ok: true,
    plan: {
      plan_sha256: H("9"),
      changed: true,
      executable: true,
      needs: [],
      blockers: [],
      grants: "none",
      scanner_only: false,
      card: ["wardensec-gate: GateZipSha256 changes"],
      stackBinding: {
        release: R2.release_sha256,
        template: template.sha256,
        parameters: Object.fromEntries(Object.entries(pin).map(([k, v]) => [k, hashed(v)])),
        changes: [],
      },
    },
  }));
  let readbackCall = 0;
  const port: UpgradePort = {
    status: async () => ({
      mode: "post_genesis",
      running: [{ component: "scanner", release: R1 }],
      adopted: R2,
      adoptions: [{ release_sha256: R2.release_sha256, lane: "effective", earliest_effective_ms: null }],
      stacks: ["gate"],
      rollout: "settled",
    }),
    planStack,
    planKube: async () => ({ ok: false, refusals: [] }),
    applyStack,
    applyKube: async () => ({ ok: true }),
    readback: () => {
      readbackCall += 1;
      return opts.readback ? opts.readback(readbackCall) : Promise.resolve(true);
    },
  };
  let stackCall = 0;
  const settledStack = {
    Stacks: [
      {
        StackId: "arn:aws:cloudformation:eu-central-1:123456789012:stack/wardensec-gate/fixture",
        StackName: "wardensec-gate",
        StackStatus: "UPDATE_COMPLETE",
        CreationTime: new Date(0),
        Parameters: Object.entries({ Hosting: "eks", ...pin }).map(([ParameterKey, ParameterValue]) => ({
          ParameterKey,
          ParameterValue,
        })),
      },
    ],
  };
  const reads = {
    call: async (_s: string, _a: string, _input: unknown, schema: { parse: (v: unknown) => unknown }) => {
      stackCall += 1;
      const raw = opts.stackRead ? await opts.stackRead(stackCall) : settledStack;
      return schema.parse(raw);
    },
  } as unknown as Parameters<typeof moveGateStack>[0]["reads"];
  let aliasCall = 0;
  const clock = makeClock();
  const ioClock = clock.ioWithClock();
  const run = () =>
    moveGateStack({
      reads,
      verifyLive: () => {
        aliasCall += 1;
        if (aliasCall === 1) return Promise.resolve({ kind: "proven" as const });
        return opts.aliasVerify ? opts.aliasVerify(aliasCall - 1) : Promise.resolve({ kind: "proven" as const });
      },
      gate: { port, target: R2, consoleLink: ioClock.consoleLink },
      io: ioClock,
      planOnly: false,
      release: release as Parameters<typeof moveGateStack>[0]["release"],
      bucket: "wardensec-release-123456789012-abcd2345",
      hosting: "eks",
      stack: { parameters: { Hosting: "eks", GateZipKey: "stock", GateZipSha256: H("d"), GateZipVersion: "v-1" } },
      pin,
      zip,
      template,
    });
  return { run, ioClock, applyStack, planStack, settledStack };
}

function buildRunMoveFixture(opts: {
  includeStack?: boolean;
  onStatus?: (call: number, settled: UpgradeStatus) => Promise<UpgradeStatus>;
  onPreviewPlan?: (call: number) => Promise<void>;
  onReadback?: (call: number) => Promise<boolean>;
}) {
  let appliedKube: ("union" | "narrow")[] = [];
  let appliedStacks: string[] = [];
  let running = R1;
  let statusCall = 0;
  let previewCall = 0;
  let readbackCall = 0;
  const stackPlan = {
    plan_sha256: H("b"),
    changed: true,
    executable: true,
    needs: [] as const,
    blockers: [] as const,
    grants: "none" as const,
    scanner_only: false,
    card: [],
    stackBinding: {
      release: R2.release_sha256,
      template: H("t"),
      parameters: { Release: H("r") },
      changes: ["Modify DeadmanAlarm (AWS::CloudWatch::Alarm), replacement False"],
      changesDigest: H("c"),
    },
  };
  const port: UpgradePort = {
    status: () => {
      statusCall += 1;
      const base: UpgradeStatus = {
        mode: "post_genesis",
        running: [
          { component: "scanner", release: running },
          { component: "console", release: running },
          { component: "egress", release: running },
        ],
        adopted: R2,
        adoptions: [
          { release_sha256: R1.release_sha256, lane: "effective", earliest_effective_ms: null },
          { release_sha256: R2.release_sha256, lane: "effective", earliest_effective_ms: null },
        ],
        stacks: opts.includeStack ? ["hub"] : [],
        rollout: "settled",
      };
      return opts.onStatus ? opts.onStatus(statusCall, base) : Promise.resolve(base);
    },
    planStack: async (_stack, _sha, preview) => {
      if (preview && opts.onPreviewPlan) {
        previewCall += 1;
        await opts.onPreviewPlan(previewCall);
      }
      return { ok: true, plan: stackPlan };
    },
    planKube: async () => ({
      ok: true,
      plan: {
        plan_sha256: H("a"),
        changed: !opts.includeStack,
        executable: true,
        needs: [],
        blockers: [],
        grants: "none",
        scanner_only: false,
        card: [],
      },
    }),
    applyStack: (sha) => {
      appliedStacks = [...appliedStacks, sha];
      return Promise.resolve({ ok: true as const });
    },
    applyKube: (_sha, phase) => {
      appliedKube = [...appliedKube, phase];
      if (phase === "union") running = R2;
      return Promise.resolve({ ok: true as const });
    },
    readback: () => {
      readbackCall += 1;
      return opts.onReadback ? opts.onReadback(readbackCall) : Promise.resolve(true);
    },
  };
  const clock = makeClock();
  const ioClock = clock.ioWithClock();
  return {
    port,
    ioClock,
    appliedKube: () => appliedKube,
    appliedStacks: () => appliedStacks,
  };
}

it("directs a signed rollback awaiting approval to Version", async () => {
  const { port, ioClock, appliedStacks, appliedKube } = buildRunMoveFixture({
    onStatus: async (_call, status) => ({ ...status, release_delivery: "signed_reconcile" }),
  });
  expect(await runMove(port, ioClock, { move: "rollback", target: R1, planOnly: false })).toMatchObject({
    outcome: "waiting",
  });
  expect(ioClock.lines).toContain(
    `Approve the rollback to ${R1.version} in Install › Version and wait for it to become effective.`,
  );
  expect(appliedStacks()).toEqual([]);
  expect(appliedKube()).toEqual([]);
});

describe("end-to-end rollout observation across every upgrade read step", () => {
  it("includes confirmed workload readback in the measured Kubernetes upgrade time", async () => {
    const onReadback = vi.fn(async () => {
      await fixture.ioClock.sleep(17_000);
      return true;
    });
    const fixture = buildRunMoveFixture({ onReadback });
    const applyKube = fixture.port.applyKube;
    const port: UpgradePort = {
      ...fixture.port,
      applyKube: async (sha, phase) => {
        await fixture.ioClock.sleep(phase === "union" ? 7_000 : 3_000);
        return applyKube(sha, phase);
      },
    };

    expect(await runMove(port, fixture.ioClock, { move: "upgrade", target: R2, planOnly: false })).toMatchObject({
      outcome: "done",
      applied: ["kubernetes"],
    });
    expect(fixture.appliedKube()).toEqual(["union", "narrow"]);
    expect(onReadback).toHaveBeenCalledTimes(1);
    expect(fixture.ioClock.lines).toContain("Upgrade apply and readback: 27 s.");
    expect(fixture.ioClock.lines).toEqual(
      expect.arrayContaining([
        "Recorded step work: 27s across 2 steps.",
        "  kubernetes: 10s",
        "  Workload readback: 17s",
      ]),
    );
  });

  const transientModes = ["throttled", "server_5xx", "timeout"] as const;

  it.each(UPGRADE_OBSERVE_STEPS.flatMap((step) => transientModes.map((mode) => ({ step, mode }))))(
    "recovers from a single $mode fault on $step with zero duplicate writes and zero second approvals",
    async ({ step, mode }) => {
      if (step === "stack_status") {
        const fixture = buildMoveGateFixture({
          stackRead: (call) => (call === 1 ? Promise.reject(faultError(mode)) : Promise.resolve(fixture.settledStack)),
        });
        expect(await fixture.run()).toBe(0);
        expect(fixture.applyStack).toHaveBeenCalledTimes(1);
        expect(fixture.ioClock.approve).toHaveBeenCalledTimes(1);
        return;
      }
      if (step === "lambda_alias") {
        let getAliasCalls = 0;
        const sha = H("e");
        const clock = makeClock();
        const ioClock = clock.ioWithClock();
        const proof = await verifyGateAliases(
          {
            aliases: {
              getAlias: (name, alias) => {
                getAliasCalls += 1;
                return getAliasCalls === 1
                  ? Promise.reject(faultError(mode))
                  : Promise.resolve({
                      aliasArn: `arn:aws:lambda:us-east-1:111111111111:function:${name}:${alias}`,
                      name: alias,
                      functionVersion: "3",
                      revisionId: "r1",
                      additionalVersionWeights: {},
                    });
              },
            },
            versions: {
              listVersions: async (name) => ({
                items: [{ functionName: name, version: "3", codeSha256: Buffer.from(sha, "hex").toString("base64") }],
                next: null,
              }),
            },
          },
          sha,
          installHosting("ecs"),
          ioClock,
          UPGRADE_CMD,
        );
        expect(proof).toEqual({ kind: "proven" });
        const fixture = buildMoveGateFixture({
          aliasVerify: (call) =>
            call === 1 ? Promise.reject(faultError(mode)) : Promise.resolve({ kind: "proven" as const }),
        });
        expect(await fixture.run()).toBe(0);
        expect(fixture.applyStack).toHaveBeenCalledTimes(1);
        expect(fixture.ioClock.approve).toHaveBeenCalledTimes(1);
        return;
      }
      if (step === "changeset_status") {
        const fixture = buildRunMoveFixture({
          includeStack: true,
          onPreviewPlan: (call) => (call === 1 ? Promise.reject(faultError(mode)) : Promise.resolve()),
        });
        const out = await runMove(fixture.port, fixture.ioClock, { move: "upgrade", target: R2, planOnly: false });
        expect(out.outcome).toBe("done");
        expect(fixture.appliedStacks()).toHaveLength(1);
        expect(fixture.ioClock.approve).toHaveBeenCalledTimes(1);
        return;
      }
      if (step === "gate_status") {
        const fixture = buildRunMoveFixture({
          onStatus: (call, base) => (call === 2 ? Promise.reject(faultError(mode)) : Promise.resolve(base)),
        });
        const out = await runMove(fixture.port, fixture.ioClock, { move: "upgrade", target: R2, planOnly: false });
        expect(out.outcome).toBe("done");
        expect(fixture.appliedKube()).toEqual(["union", "narrow"]);
        expect(fixture.ioClock.approve).toHaveBeenCalledTimes(1);
        return;
      }
      const fixture = buildRunMoveFixture({
        onReadback: (call) => (call === 1 ? Promise.reject(faultError(mode)) : Promise.resolve(true)),
      });
      const out = await runMove(fixture.port, fixture.ioClock, { move: "upgrade", target: R2, planOnly: false });
      expect(out.outcome).toBe("done");
      expect(fixture.appliedKube()).toEqual(["union", "narrow"]);
      expect(fixture.ioClock.approve).toHaveBeenCalledTimes(1);
    },
  );

  it("preserves the admitted prior release and reports state, age, error class and continuation when settle exhausts 503 retries", async () => {
    const fixture = buildRunMoveFixture({
      onStatus: (call, base) => {
        if (call === 1) return Promise.resolve(base);
        if (call === 2) {
          return Promise.resolve({
            ...base,
            rollout: "progressing",
            running: [
              { component: "scanner", release: R2 },
              { component: "console", release: R1 },
              { component: "egress", release: R1 },
            ],
          });
        }
        return Promise.reject(faultError("server_5xx"));
      },
    });
    const out = await runMove(fixture.port, fixture.ioClock, { move: "upgrade", target: R2, planOnly: false });
    expect(out.outcome).toBe("refused");
    expect(out.issues[0]?.code).toBe("UPGRADE_ROLLOUT_UNSETTLED");
    expect(fixture.appliedKube()).toEqual(["union"]);
    const text = fixture.ioClock.lines.join("\n");
    expect(text).toContain("error class: server_5xx, ServiceUnavailable");
    expect(text).toContain("console and egress do not all run v1.2.0 yet");
    expect(text).toMatch(/last observed \d+ s ago:/);
    expect(text).toContain("The previously admitted release and running state remain intact.");
    expect(text).toContain(UPGRADE_CMD);
  });

  const singleFailures = ["denied", "throttled", "timeout", "malformed"] as const;

  it.each(UPGRADE_OBSERVE_STEPS.flatMap((step) => singleFailures.map((mode) => ({ step, mode }))))(
    "handles a $mode failure alone on $step with exact user-facing output and zero duplicate writes",
    async ({ step, mode }) => {
      const permanent = mode === "denied" || mode === "malformed";
      if (step === "stack_status") {
        const fixture = buildMoveGateFixture({
          stackRead: (call) => {
            if (!permanent && call === 1) {
              return Promise.resolve({
                Stacks: [
                  {
                    ...fixture.settledStack.Stacks[0],
                    StackStatus: "UPDATE_IN_PROGRESS",
                  },
                ],
              });
            }
            return Promise.reject(faultError(mode));
          },
        });
        expect(await fixture.run()).toBe(1);
        expect(fixture.applyStack).toHaveBeenCalledTimes(1);
        const text = fixture.ioClock.lines.join("\n");
        expect(text).toContain("GATE_DEPLOY_NOT_SETTLED:");
        expect(text).toContain(`error class: ${mode}`);
        expect(text).toContain(UPGRADE_CMD);
        expect(text).not.toContain("GATE_CODE_MISMATCH");
        if (permanent) expect(fixture.ioClock.sleeps).toEqual([]);
        else expect(text).toContain("wardensec-gate UPDATE_IN_PROGRESS");
        return;
      }
      if (step === "lambda_alias") {
        const fixture = buildMoveGateFixture({
          aliasVerify: () => Promise.reject(faultError(mode)),
        });
        expect(await fixture.run()).toBe(1);
        expect(fixture.applyStack).toHaveBeenCalledTimes(1);
        const text = fixture.ioClock.lines.join("\n");
        if (mode === "denied") {
          expect(text).toContain("BASE_UPDATE_FIRST:");
          expect(fixture.ioClock.sleeps).toEqual([]);
        } else {
          expect(text).toContain("GATE_ALIAS_UNREAD:");
          expect(text).toContain(`error class: ${mode}`);
          expect(text).toContain(UPGRADE_CMD);
          if (permanent) expect(fixture.ioClock.sleeps).toEqual([]);
        }
        return;
      }
      if (step === "changeset_status") {
        const fixture = buildRunMoveFixture({
          includeStack: true,
          onPreviewPlan: () => Promise.reject(faultError(mode)),
        });
        const out = await runMove(fixture.port, fixture.ioClock, { move: "upgrade", target: R2, planOnly: false });
        expect(out.outcome).toBe("refused");
        expect(fixture.appliedStacks()).toEqual([]);
        const text = fixture.ioClock.lines.join("\n");
        expect(text).toContain(`error class: ${mode}`);
        expect(text).toContain(UPGRADE_PLAN_CMD);
        if (permanent) expect(fixture.ioClock.sleeps).toEqual([]);
        return;
      }
      if (step === "gate_status") {
        const fixture = buildRunMoveFixture({
          onStatus: (call, base) => (call === 1 ? Promise.resolve(base) : Promise.reject(faultError(mode))),
        });
        const out = await runMove(fixture.port, fixture.ioClock, { move: "upgrade", target: R2, planOnly: false });
        expect(out.outcome).toBe("refused");
        expect(out.issues[0]?.code).toBe("UPGRADE_ROLLOUT_UNSETTLED");
        expect(fixture.appliedKube()).toEqual(["union"]);
        const text = fixture.ioClock.lines.join("\n");
        expect(text).toContain(`error class: ${mode}`);
        expect(text).toContain(UPGRADE_CMD);
        if (permanent) expect(fixture.ioClock.sleeps).toEqual([]);
        return;
      }
      const fixture = buildRunMoveFixture({
        onReadback: () => Promise.reject(faultError(mode)),
      });
      const out = await runMove(fixture.port, fixture.ioClock, { move: "upgrade", target: R2, planOnly: false });
      expect(out.outcome).toBe("unconfirmed");
      expect(fixture.appliedKube()).toEqual(["union", "narrow"]);
      const text = fixture.ioClock.lines.join("\n");
      expect(text).toContain(`error class: ${mode}`);
      expect(text).toContain(UPGRADE_CMD);
      if (permanent) expect(fixture.ioClock.sleeps).toEqual([]);
    },
  );
});

describe("rollout observation wiring guard", () => {
  it("routes every upgrade rollout read step through observeUpgradeRollout with no bare error-swallowing stack waits", () => {
    const upgradeSource = readFileSync(new URL("./upgrade.ts", import.meta.url), "utf8");
    const observeSource = readFileSync(new URL("./upgrade-observe.ts", import.meta.url), "utf8");
    const dispatchSource = readFileSync(new URL("./dispatch.ts", import.meta.url), "utf8");
    const allSteps: readonly UpgradeObserveStep[] = UPGRADE_OBSERVE_STEPS;
    for (const step of allSteps) {
      expect(observeSource + upgradeSource + dispatchSource, step).toContain(`"${step}"`);
    }
    expect(upgradeSource).not.toMatch(/\bawait\s+port\.status\(/);
    expect(upgradeSource).not.toMatch(/\bawait\s+port\.readback\(/);
    const gateMoveStart = dispatchSource.indexOf("export async function moveInstallImageGate(");
    const gateMoveEnd = dispatchSource.indexOf("async function signUpgradeArchives(");
    const gateMoveSlice = dispatchSource.slice(gateMoveStart, gateMoveEnd);
    expect(gateMoveSlice).not.toContain("readStack(reads, STACK_NAMES.gate).catch(() => null)");
    expect(gateMoveSlice).not.toContain("readStack(reads, name, undefined, { conclusive: true }).catch(() => null)");
  });
});

it("shows the provider's deterministic apply refusal from the head and stops the upgrade", async () => {
  const fixture = buildRunMoveFixture({ includeStack: true });
  const head = headUpgradePort(async () => ({
    ok: false,
    op: "apply",
    refusals: [
      {
        code: "GATE_CHANGE_SET_FAILED",
        detail:
          "AWS operation: cloudformation:ExecuteChangeSet\nAWS error code: ValidationError (HTTP 400)\nAWS message: Fixture parameter Tier is missing.",
      },
    ],
  }));
  const result = await runMove({ ...fixture.port, applyStack: head.applyStack }, fixture.ioClock, {
    move: "upgrade",
    target: R2,
    planOnly: false,
  });
  const lines = fixture.ioClock.lines.join("\n");
  expect(result.outcome).toBe("refused");
  expect(lines).toContain(
    "wardensec-hub\nAWS operation: cloudformation:ExecuteChangeSet\nAWS error code: ValidationError\nAWS message: Fixture parameter Tier is missing.",
  );
  expect(lines).toContain("Running this release again will stop at the same place.");
  expect(lines).not.toContain("warden uninstall");
  expect(lines).toContain("Send the failure and the run record");
  expect(lines).not.toContain("Resume with");
  expect(fixture.appliedKube()).toEqual([]);
});

it("uses the publication-age note and both kernel lock defaults until the gate reports an active deadline", async () => {
  const { upgradeWaitLines } = await import("./upgrade.js");
  const { FLOORS } = await import("../authority/kernel/classes.js");
  const published = "2026-12-01T01:02:03Z";
  const now = Date.parse(published);
  const preview = upgradeWaitLines(R2.release_sha256, published, [], now).join(" ");
  expect(preview).toContain(new Date(now).toISOString());
  expect(preview).toContain("never an explicitly adopted release");
  for (const [label, row] of [
    ["ordinary", "root"],
    ["widening", "root.long"],
  ] as const) {
    const fmt = (seconds: number) =>
      seconds <= 0 ? "at once" : `${seconds / 3600} hour${seconds === 3600 ? "" : "s"}`;
    const pair = FLOORS.locks[row].lock_s;
    const solo = FLOORS.locks[row].solo_lock_s;
    expect(preview).toContain(`${label} ${fmt(pair)} with two approvers`);
    expect(preview).toContain(`${fmt(solo)} with one approver`);
    expect(preview).toContain(new Date(now + pair * 1000).toISOString());
    expect(preview).toContain(new Date(now + solo * 1000).toISOString());
  }
  // Ordinary is at once with two and 1 hour solo; widening is 1 hour with two and 24 hours solo.
  expect(preview).toContain("ordinary at once with two approvers");
  expect(preview).toContain("1 hour with one approver");
  expect(preview).toContain("widening 1 hour with two approvers");
  expect(preview).toContain("24 hours with one approver");
  const active = [{ release_sha256: R2.release_sha256, lane: "active", earliest_effective_ms: now + 123456 }] as const;
  expect(upgradeWaitLines(R2.release_sha256, published, active, now).join(" ")).not.toContain("earliest");
  const words = upgradeWaitLines(R2.release_sha256, undefined, active, now).join(" ");
  expect(words).toContain("publication time unknown");
  expect(words).toContain(new Date(now + 123456).toISOString());
  expect(upgradeWaitLines(R1.release_sha256, undefined, active, now).join(" ")).not.toContain("Active adoption");
});

it.each([0, 400, 31000])("reports only measured signed deployment readback (%i ms)", async (elapsed) => {
  const { args, output } = billingFixture();
  let now = 0;
  const port = {
    ...args.gate.port,
    readback: () => {
      now += elapsed;
      return Promise.resolve(true);
    },
  };
  expect(
    await verifySignedDeployment({
      ...args,
      management: undefined,
      gate: { ...args.gate, port },
      io: { ...output, now: () => now },
    }),
  ).toBe(0);
  expect(
    output.lines.filter((line) => line.includes("Recorded step work") || line.includes("Deployment readback")),
  ).toEqual(
    elapsed === 400
      ? ["Recorded step work: 400 ms across 1 step.", "  Deployment readback: 400 ms"]
      : elapsed
        ? ["Recorded step work: 31s across 1 step.", "  Deployment readback: 31s"]
        : [],
  );
});

it.each(["refused", "unconfirmed", "zero", "short"] as const)(
  "reports only successful measured runMove work (%s)",
  async (mode) => {
    const f = buildRunMoveFixture({ onReadback: () => Promise.resolve(mode !== "unconfirmed") });
    const port: UpgradePort = {
      ...f.port,
      applyKube: async (sha, phase) => {
        await f.ioClock.sleep(mode === "zero" ? 0 : mode === "short" ? 200 : 3000);
        if (mode === "refused") return { ok: false, refusals: [{ code: "GATE_REQUEST_INVALID", detail: "refused" }] };
        return f.port.applyKube(sha, phase);
      },
    };
    const result = await runMove(port, f.ioClock, { move: "upgrade", target: R2, planOnly: false });
    expect(result.outcome).toBe(mode === "zero" || mode === "short" ? "done" : mode);
    const text = f.ioClock.lines.join(" ");
    if (mode === "short") {
      expect(text).toContain("Recorded step work: 400 ms");
      expect(text).not.toMatch(/: 0 ?s/);
    } else expect(text).not.toMatch(/Recorded step work|Upgrade apply and readback/);
  },
);

it.each(["current", "other", "malformed", "declined"] as const)(
  "requires verified nonapplication for a fresh review (%s)",
  async (mode) => {
    const { args, held, output, pinInstaller } = billingFixture();
    const release = args.gate.target.release_sha256;
    const confirm = vi.spyOn(output, "approve").mockResolvedValue(mode !== "declined");
    const port = headUpgradePort(async () => ({
      ok: true,
      op: "runtime",
      running: [],
      settled_sha256: null,
      deployment_state_changed: mode === "malformed" ? "unknown" : mode === "other" ? "e".repeat(64) : release,
    }));
    const change = { ...args, management: undefined, gate: { ...args.gate, port } };
    const exit = await verifySignedDeployment(change);
    expect(pinInstaller).not.toHaveBeenCalled();
    if (mode === "current" || mode === "declined") {
      expect(confirm).toHaveBeenCalledExactlyOnceWith(expect.any(Array), repairId(change, "all"));
      if (mode === "current") {
        expect(exit).toBe(0);
        expect(held.publish).toHaveBeenCalledExactlyOnceWith("all");
        expect(output.lines.join(" ")).toContain("Review repair");
        return;
      }
    } else expect(confirm).not.toHaveBeenCalled();
    expect(held.publish).not.toHaveBeenCalled();
    expect(exit).toBe(2);
  },
);
