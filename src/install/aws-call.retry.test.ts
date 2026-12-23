import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
  AWS_RETRY,
  AWS_SDK_CLIENTS,
  AwsCallError,
  type AwsService,
  failedWith,
  mayRetry,
  runtimeAwsCaller,
} from "./aws-call.js";

const REGION = "eu-central-1";
const Out = z.object({ Stacks: z.array(z.object({ StackName: z.string() })) });
const OK = { $metadata: { httpStatusCode: 200 }, Stacks: [{ StackName: "wardensec-edge" }] };

function awsError(name: string, status: number, extra: Record<string, unknown> = {}): Error {
  return Object.assign(new Error(`${name} secret-message`), { name, $metadata: { httpStatusCode: status }, ...extra });
}

// A fake SDK that answers each call from `answers` in turn (the last answer repeats) and counts the sends.
function door(answers: readonly (() => unknown)[], clock = { now: 0, perSend: 0 }) {
  const sends: string[] = [];
  const sleeps: number[] = [];
  class Command {
    constructor(readonly input: unknown) {}
  }
  const module = {
    CloudFormationClient: class {
      send(command: Command): Promise<unknown> {
        sends.push(String((command as { constructor: { name: string } }).constructor.name));
        clock.now += clock.perSend;
        const answer = answers[Math.min(sends.length - 1, answers.length - 1)] as () => unknown;
        const out = answer();
        return out instanceof Error ? Promise.reject(out) : Promise.resolve(out);
      }
    },
    DescribeStacksCommand: class extends Command {},
    DescribeStackResourcesCommand: class extends Command {},
    CreateStackCommand: class extends Command {},
    DeleteStackCommand: class extends Command {},
    CreateChangeSetCommand: class extends Command {},
  };
  const aws = runtimeAwsCaller({
    region: REGION,
    allow: [
      ["cloudformation", "DescribeStacks"],
      ["cloudformation", "DescribeStackResources"],
      ["cloudformation", "CreateStack"],
      ["cloudformation", "DeleteStack"],
      ["cloudformation", "CreateChangeSet"],
    ],
    loader: () => Promise.resolve(module),
    sleep: (ms) => {
      sleeps.push(ms);
      clock.now += ms;
      return Promise.resolve();
    },
    now: () => clock.now,
    random: () => 1,
  });
  return { aws, sends, sleeps, clock };
}

const throttle = () => awsError("Throttling", 400);

async function failure(p: Promise<unknown>): Promise<AwsCallError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof AwsCallError) return e;
    throw e;
  }
  throw new Error("the call succeeded");
}

describe("the door retries a read that throttles", () => {
  it("answers the call that throttled three times, with full-jitter exponential delays", async () => {
    const d = door([throttle, throttle, throttle, () => OK]);
    expect(await d.aws.call("cloudformation", "DescribeStackResources", { StackName: "x" }, Out)).toEqual({
      Stacks: [{ StackName: "wardensec-edge" }],
    });
    expect(d.sends).toHaveLength(4);
    // random() = 1 is the top of each jitter window: base 200 ms doubling.
    expect(d.sleeps).toEqual([200, 400, 800]);
  });

  it("draws each delay from zero to the window, so two callers do not retry together", async () => {
    const d = door([throttle, () => OK]);
    const aws = runtimeAwsCaller({
      region: REGION,
      allow: [["cloudformation", "DescribeStacks"]],
      loader: () =>
        Promise.resolve({
          CloudFormationClient: class {
            n = 0;
            send() {
              return this.n++ === 0 ? Promise.reject(throttle()) : Promise.resolve(OK);
            }
          },
          DescribeStacksCommand: class {},
        }),
      sleep: (ms) => {
        d.sleeps.push(ms);
        return Promise.resolve();
      },
      random: () => 0.25,
    });
    await aws.call("cloudformation", "DescribeStacks", {}, Out);
    expect(d.sleeps).toEqual([50]);
  });

  it.each([
    ["Throttling", 400],
    ["ThrottlingException", 400],
    ["RequestLimitExceeded", 503],
    ["TooManyRequestsException", 429],
    ["RequestThrottled", 400],
    ["ProvisionedThroughputExceededException", 400],
    ["Whatever", 429],
    ["ServiceUnavailable", 503],
    ["InternalFailure", 500],
  ])("retries %s (HTTP %i) on a read", async (name, status) => {
    const d = door([() => awsError(name, status), () => OK]);
    await d.aws.call("cloudformation", "DescribeStacks", {}, Out);
    expect(d.sends).toHaveLength(2);
  });

  it("retries a network error and a timeout on a read", async () => {
    const reset = Object.assign(new Error("socket hang up"), { code: "ECONNRESET" });
    const d = door([() => reset, () => OK]);
    await d.aws.call("cloudformation", "DescribeStacks", {}, Out);
    expect(d.sends).toHaveLength(2);
    const t = door([() => new Promise(() => undefined), () => OK]);
    await t.aws.call("cloudformation", "DescribeStacks", {}, Out, { timeoutMs: 10 });
    expect(t.sends).toHaveLength(2);
  });

  it("does not retry a 403, a 400 validation error or a missing resource", async () => {
    for (const [name, status] of [
      ["AccessDenied", 403],
      ["ValidationError", 400],
      ["ResourceNotFoundException", 404],
    ] as const) {
      const d = door([() => awsError(name, status)]);
      const err = await failure(d.aws.call("cloudformation", "DescribeStacks", {}, Out));
      expect(err).toMatchObject({ code: name, httpStatus: status });
      expect(d.sends).toHaveLength(1);
      expect(d.sleeps).toEqual([]);
    }
  });

  it("honours Retry-After when it asks for longer than the jitter", async () => {
    const slow = awsError("Throttling", 400, { $response: { headers: { "retry-after": "2" } } });
    const d = door([() => slow, () => OK]);
    await d.aws.call("cloudformation", "DescribeStacks", {}, Out);
    expect(d.sleeps).toEqual([2000]);
  });

  it("gives up after 8 tries over the budget and says so", async () => {
    const d = door([throttle], { now: 0, perSend: 1700 });
    const err = await failure(d.aws.call("cloudformation", "DescribeStackResources", { StackName: "x" }, Out));
    expect(d.sends).toHaveLength(AWS_RETRY.maxAttempts);
    expect(d.sleeps).toEqual([200, 400, 800, 1600, 3200, 5000, 5000]);
    expect(err).toMatchObject({ code: "Throttling", httpStatus: 400, attempts: 8 });
    expect(failedWith(err)).toBe("failed with Throttling after 8 tries over 30 s");
    expect(err.message).toBe(
      "cloudformation:DescribeStackResources failed: Throttling (HTTP 400) after 8 tries over 30 s",
    );
    expect(err.message).not.toContain("secret-message");
  });

  it("stops when the next wait would run past the budget", async () => {
    const d = door([throttle], { now: 0, perSend: 9000 });
    const err = await failure(d.aws.call("cloudformation", "DescribeStacks", {}, Out));
    expect(d.sends.length).toBeLessThan(AWS_RETRY.maxAttempts);
    expect(err.attempts).toBe(d.sends.length);
    expect(failedWith(err)).toMatch(/^failed with Throttling after \d tries over \d+ s$/);
  });

  it("says nothing of tries for a call that was made once", async () => {
    const d = door([() => awsError("AccessDenied", 403)]);
    const err = await failure(d.aws.call("cloudformation", "DescribeStacks", {}, Out));
    expect(failedWith(err)).toBe("failed with AccessDenied");
    expect(err.message).toBe("cloudformation:DescribeStacks failed: AccessDenied (HTTP 403)");
  });
});

describe("the door never retries a write that may have landed", () => {
  it("surfaces a throttled write at once, unchanged", async () => {
    for (const action of ["CreateStack", "DeleteStack", "CreateChangeSet"] as const) {
      const d = door([throttle, () => OK]);
      const err = await failure(d.aws.call("cloudformation", action, { StackName: "x" }, Out));
      expect(err).toMatchObject({ code: "Throttling", httpStatus: 400, attempts: 1 });
      expect(d.sends).toHaveLength(1);
      expect(d.sleeps).toEqual([]);
    }
  });

  it("does not retry a 500 on a write", async () => {
    const d = door([() => awsError("InternalFailure", 500), () => OK]);
    await failure(d.aws.call("cloudformation", "CreateStack", { StackName: "x" }, Out));
    expect(d.sends).toHaveLength(1);
  });

  it("retries a write only when it carries the token that makes it idempotent", async () => {
    const tokened = door([throttle, () => OK]);
    await tokened.aws.call("cloudformation", "DeleteStack", { StackName: "x", ClientRequestToken: "t-1" }, Out);
    expect(tokened.sends).toHaveLength(2);
    const changeSet = door([throttle, () => OK]);
    await changeSet.aws.call("cloudformation", "CreateChangeSet", { ClientToken: "cs-1" }, Out);
    expect(changeSet.sends).toHaveLength(2);
    const bare = door([throttle, () => OK]);
    await failure(bare.aws.call("cloudformation", "DeleteStack", { StackName: "x", ClientRequestToken: "" }, Out));
    expect(bare.sends).toHaveLength(1);
  });
});

describe("mayRetry", () => {
  it("admits the read verbs and refuses the rest", () => {
    for (const a of [
      "DescribeStacks",
      "ListRoles",
      "GetObject",
      "HeadObject",
      "LookupEvents",
      "SimulatePrincipalPolicy",
    ]) {
      expect(mayRetry("s3", a, {}), a).toBe(true);
    }
    for (const a of ["SearchSomething", "BatchGetImage"]) expect(mayRetry("ecr", a, {}), a).toBe(true);
    for (const a of ["CreateStack", "UpdateStack", "DeleteStack", "PutObject", "ExecuteChangeSet", "StartSigningJob"]) {
      expect(mayRetry("cloudformation", a, {}), a).toBe(false);
    }
  });
});

it("keeps the last AWS answer available only through the explicit provider reader", async () => {
  const d = door([
    throttle,
    () => awsError("ValidationError", 400, { message: "Fixture parameter Shape was rejected" }),
  ]);
  const err = await failure(d.aws.call("cloudformation", "CreateChangeSet", { StackName: "x", ClientToken: "t" }, Out));
  expect(err.providerMessage).toBe("Fixture parameter Shape was rejected");
  expect(String(err)).not.toContain("Fixture parameter");
  expect(JSON.stringify(err)).not.toContain("Fixture parameter");
  expect({ ...err }).not.toHaveProperty("providerMessage");
});

it("keeps the AWS answer when bounded retries are exhausted", async () => {
  const d = door([throttle]);
  const err = await failure(d.aws.call("cloudformation", "DescribeStacks", { StackName: "x" }, Out));
  expect(err.attempts).toBe(AWS_RETRY.maxAttempts);
  expect(err.providerMessage).toBe("Throttling secret-message");
});

it.each(Object.keys(AWS_SDK_CLIENTS) as AwsService[])(
  "carries an AWS refusal from the %s SDK sender",
  async (service) => {
    const sender = AWS_SDK_CLIENTS[service];
    const message = "Fixture request was refused by the service.";
    const aws = runtimeAwsCaller({
      region: REGION,
      allow: [[service, "DescribeFixture"]],
      loader: async () => ({
        [sender.client]: class {
          send() {
            return Promise.reject(awsError("ValidationException", 400, { message }));
          }
        },
        DescribeFixtureCommand: class {},
      }),
    });
    const error = await failure(aws.call(service, "DescribeFixture", {}, z.unknown()));
    expect(error).toMatchObject({
      service,
      action: "DescribeFixture",
      code: "ValidationException",
      providerMessage: message,
    });
  },
);
