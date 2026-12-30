import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AwsError, TransportError } from "../awslite/http.js";
import { type DeploymentIntent, readDeploymentIntent } from "../install/deployment-intent.js";
import { lineStdout } from "../obs/line.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { gateName, hubName, runtimeName, upgradeWorld } from "./__fixtures__/ecs-upgrade-world.js";
import { REGION } from "./__fixtures__/head-world.js";
import { attemptKey } from "./record-refusal.js";

// An upgrade changes a stack, the update fails, and CloudFormation cannot finish the rollback either. The stack stays in
// UPDATE_ROLLBACK_FAILED and takes no new update. The install service then asks the applier to continue that rollback,
// at most once an hour, and "warden upgrade --to V" offers a repair plan once the stack is back in its earlier state.
//
// The ledger, the signatures, the install service, the outcome records and the review are the real code. AWS is
// replaced. The applier's own part is tested in src/applier/handler-defend.test.ts.

const applier = vi.hoisted(() => ({
  /** Each `continue-rollback` request: the stack that the install service named. */
  asked: [] as string[],
  /** The time of each of these requests, by the clock of the test. */
  times: [] as number[],
  clock: (): number => 0,
  answer: (_stack: string): string | Promise<never> => '{"ok":false,"code":"APPLIER_ROLLBACK_UNPROVEN"}',
  /** Runs when the applier has sent an update to CloudFormation, before the install service reads anything. */
  sent: (_stack: string): void => undefined,
}));
vi.mock("../awslite/svc/lambda.js", async (load) => {
  const real = await load<typeof import("../awslite/svc/lambda.js")>();
  return {
    ...real,
    lambdaClient: (opts: Parameters<typeof real.lambdaClient>[0]) => {
      const client = real.lambdaClient(opts);
      const invoke: typeof client.invoke = async (name, qualifier, payload) => {
        const ask = payload as { op?: string; stack?: string; intent?: string };
        if (name === "wardensec-applier" && ask.op === "continue-rollback") {
          applier.asked.push(String(ask.stack));
          applier.times.push(applier.clock());
          return applier.answer(String(ask.stack));
        }
        const out = await client.invoke(name, qualifier, payload);
        if (name === "wardensec-applier" && ask.op === "apply") {
          const intent = readDeploymentIntent(String(ask.intent)) as DeploymentIntent;
          applier.sent(intent.target.name);
        }
        return out;
      };
      return { ...client, invoke };
    },
  };
});
vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

vi.setConfig({ testTimeout: 120_000 });
beforeEach(() => {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
  applier.asked.length = 0;
  applier.times.length = 0;
  applier.answer = () => '{"ok":false,"code":"APPLIER_ROLLBACK_UNPROVEN"}';
  applier.sent = () => undefined;
});
afterEach(() => vi.restoreAllMocks());

/** One signed upgrade in which `failed` rolls back. With `unfinished`, CloudFormation cannot finish that rollback. */
async function failedUpgrade(failed: string, unfinished = true) {
  const u = upgradeWorld();
  applier.clock = u.at;
  await u.settle();
  const review = await u.reviewInOrder(u.release, [hubName, gateName]);
  u.publish(review, u.release);
  u.adopt(review);
  const live = u.w.stacks.get(failed);
  if (!live) throw new Error(`missing ${failed}`);
  // The newest event that carries the update's own token. A continued rollback has a token of its own.
  const lastEvent = new Map<string, string>();
  Object.assign(u.w.evidence, { status: (name: string) => lastEvent.get(name) ?? u.w.stacks.get(name)?.status });
  u.rollBackNext(failed);
  applier.sent = (stack) => {
    if (!unfinished || stack !== failed || lastEvent.has(failed)) return;
    live.status = "UPDATE_ROLLBACK_FAILED";
    lastEvent.set(failed, "UPDATE_ROLLBACK_FAILED");
  };
  const finish = () => {
    live.status = "UPDATE_ROLLBACK_COMPLETE";
  };
  /** What `warden upgrade --to V` asks the install service before it offers a repair plan. */
  const repair = async () => {
    const answer = (await u.call({ op: "runtime" }, u.at())) as { ok: boolean; deployment_rollback?: unknown };
    expect(answer).toMatchObject({ ok: true, op: "runtime" });
    return answer.deployment_rollback;
  };
  const named = { release_sha256: u.release.sha, name: failed, region: REGION };
  return { u, live, finish, repair, named };
}

describe.each([runtimeName, hubName, gateName])("an upgrade whose rollback failed: %s", (failed) => {
  it("asks the applier to continue the rollback, and then the repair plan is possible", async () => {
    const f = await failedUpgrade(failed);
    applier.answer = () => {
      f.finish();
      return '{"ok":true}';
    };
    await f.u.ring(8);
    expect(applier.asked).toEqual([failed]);
    expect(f.live.status).toBe("UPDATE_ROLLBACK_COMPLETE");
    expect(await f.repair()).toEqual(f.named);
  });

  it("offers the repair plan after an administrator finished the rollback by hand", async () => {
    const f = await failedUpgrade(failed);
    await f.u.ring(8);
    expect(await f.repair()).toBeUndefined();
    f.finish();
    await f.u.ring(1);
    expect(await f.repair()).toEqual(f.named);
  });
});

const stacks = [runtimeName, hubName, gateName];

it.each(stacks)("asks once an hour when the applier refuses, and nothing else changes: %s", async (failed) => {
  const f = await failedUpgrade(failed);
  await f.u.ring(8);
  const first = applier.asked.length;
  expect(first).toBeGreaterThan(0);
  // Three more hours: a ring every five minutes.
  await f.u.ring(36);
  expect(applier.asked.length - first).toBeGreaterThanOrEqual(3);
  expect(applier.asked.length - first).toBeLessThanOrEqual(4);
  // 60 minutes, and not only another hour on the clock.
  const waits = applier.times.slice(1).map((time, i) => time - (applier.times[i] ?? 0));
  expect(Math.min(...waits)).toBeGreaterThanOrEqual(60 * 60_000);
  expect(new Set(applier.asked)).toEqual(new Set([failed]));
  expect(f.live.status).toBe("UPDATE_ROLLBACK_FAILED");
  expect(await f.repair()).toBeUndefined();
});

it.each(stacks)("sends nothing when CloudFormation finished the rollback itself: %s", async (failed) => {
  const f = await failedUpgrade(failed, false);
  await f.u.ring(8);
  expect(applier.asked).toEqual([]);
  expect(await f.repair()).toEqual(f.named);
});

/** The log lines of the install service about rollbacks that were not continued. */
function notContinued(): Record<string, unknown>[] {
  return vi
    .mocked(process.stdout.write)
    .mock.calls.flatMap(([chunk]) => String(chunk).split("\n"))
    .filter((line) => line.includes('"continue-rollback"'))
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

// The operator reads the log to learn who has to act. A lost call, a full account and a refusal need different steps.
it.each<[string, () => string | Promise<never>, string]>([
  ["refuses", () => '{"ok":false,"code":"APPLIER_ROLLBACK_UNPROVEN"}', "APPLIER_ROLLBACK_UNPROVEN"],
  ["gives no answer", () => Promise.reject(new TransportError("network", "connection reset")), "APPLIER_UNAVAILABLE"],
  [
    "is throttled",
    () => Promise.reject(new AwsError("lambda", "Invoke", "throttled", 429, "TooManyRequestsException", null)),
    "APPLIER_THROTTLED",
  ],
])("logs why the rollback was not continued when the applier %s", async (_what, answer, code) => {
  const f = await failedUpgrade(hubName);
  applier.answer = answer;
  // A throttled applier also ends that pass, with the step for the account's quota.
  if (code === "APPLIER_THROTTLED") await expect(f.u.ring(8)).rejects.toThrow("throttled the deployment applier");
  else await f.u.ring(8);
  expect(applier.asked).toEqual([hubName]);
  expect(notContinued()).toMatchObject([{ fn: "head", stack: hubName, region: REGION, code }]);
  expect(notContinued()[0]).not.toHaveProperty("aws_code");
  expect(f.live.status).toBe("UPDATE_ROLLBACK_FAILED");
  expect(await f.repair()).toBeUndefined();
});

it("logs a request that could not be recorded, sends nothing, and asks once it can", async () => {
  const f = await failedUpgrade(hubName);
  const stack = createHash("sha256").update(f.live.id).digest("hex");
  const hour = Math.floor(f.u.at() / 3_600_000);
  for (let i = 0; i < 24; i++) f.u.w.refusedPuts.add(attemptKey(stack, `rollback-${hour + i}`));
  await f.u.ring(8);
  expect(applier.asked).toEqual([]);
  expect(notContinued().length).toBeGreaterThan(0);
  expect(new Set(notContinued().map(({ code }) => code))).toEqual(new Set(["GATE_ATTEMPT_UNRECORDED"]));
  f.u.w.refusedPuts.clear();
  await f.u.ring(1);
  expect(applier.asked).toEqual([hubName]);
});
