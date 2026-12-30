import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import {
  AWS_CALL_TIMEOUT_MS,
  AWS_SDK_CLIENTS,
  AwsCallError,
  type AwsCaller,
  refusalIn,
  runtimeAwsCaller,
  type SdkLoader,
  s3FetchErrorIn,
} from "./aws-call.js";
import { RESPONDER_ACTIONS, readOnlyAws } from "./checks/types.js";
import { HELPER_ACTIONS } from "./contract.js";
import { freshRoleAdmission, iamReservation } from "./window-context.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const REGION = "eu-central-1";
const ECHOED = "arn:aws:secretsmanager:eu-central-1:111111111111:secret:never-in-an-error";

type Send = (name: string, input: unknown, options: { abortSignal?: AbortSignal } | undefined) => Promise<unknown>;

function fakeSdk(send: Send) {
  const clients: unknown[] = [];
  class Command {
    constructor(
      readonly name: string,
      readonly input: unknown,
    ) {}
  }
  const module = {
    CloudFormationClient: class {
      constructor(config: unknown) {
        clients.push(config);
      }
      send(command: Command, options?: { abortSignal?: AbortSignal }): Promise<unknown> {
        return send(command.name, command.input, options);
      }
    },
    DescribeStacksCommand: class extends Command {
      constructor(input: unknown) {
        super("DescribeStacks", input);
      }
    },
    DeleteStackCommand: class extends Command {
      constructor(input: unknown) {
        super("DeleteStack", input);
      }
    },
  };
  return { clients, module };
}

const Stacks = z.object({ Stacks: z.array(z.object({ StackName: z.string() })) });

async function failure(p: Promise<unknown>): Promise<AwsCallError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof AwsCallError) return e;
    throw e;
  }
  throw new Error("the call succeeded");
}

describe("runtimeAwsCaller", () => {
  it.each(["TagRole", "ExecuteChangeSet"] as const)(
    "gives %s a full wire timeout after the signed checks",
    async (action) => {
      const iam = action === "TagRole";
      const service = iam ? "iam" : "cloudformation";
      const configs: unknown[] = [];
      const wire = vi.fn(() => Promise.resolve({}));
      type Next = (args: unknown) => Promise<unknown>;
      class Command {
        send: Next = wire;
        middlewareStack = {
          add: (wrap: (next: Next) => Next) => {
            this.send = wrap(this.send);
          },
        };
      }
      class Client {
        constructor(config: unknown) {
          configs.push(config);
        }
        send(command: Command) {
          return command.send({});
        }
      }
      const aws = runtimeAwsCaller({
        region: REGION,
        timeoutMs: 100,
        allow: [[service, action]],
        loader: () => Promise.resolve({ [AWS_SDK_CLIENTS[service].client]: Client, [`${action}Command`]: Command }),
      });
      const slow = () => new Promise<void>((resolve) => setTimeout(resolve, 500));
      const call = () => aws.call(service, action, {}, z.unknown());
      const run = () =>
        iam
          ? iamReservation.run(
              Object.assign(() => Promise.resolve(), { signed: slow }),
              call,
            )
          : freshRoleAdmission.run(slow, call);
      vi.useFakeTimers();
      try {
        const sent = expect(run()).resolves.toEqual({});
        await vi.advanceTimersByTimeAsync(500);
        await sent;
        expect(wire).toHaveBeenCalledOnce();
        if (iam) expect(configs).toEqual([{ region: REGION, maxAttempts: 1 }]);
        wire.mockImplementation(() => new Promise(() => undefined));
        const timeout = failure(run());
        await vi.advanceTimersByTimeAsync(599);
        expect(wire).toHaveBeenCalledTimes(2);
        expect(vi.getTimerCount()).toBe(1);
        await vi.advanceTimersByTimeAsync(1);
        expect((await timeout).code).toBe("Timeout");
      } finally {
        vi.useRealTimers();
      }
    },
  );

  it("says when a request is handed to the client, and a throw there sends nothing", async () => {
    const order: string[] = [];
    const { module } = fakeSdk((name) => {
      order.push(name);
      return Promise.resolve({ Stacks: [] });
    });
    const aws = runtimeAwsCaller({
      region: REGION,
      allow: [["cloudformation", "DescribeStacks"]],
      loader: () => Promise.resolve(module),
    });
    await aws.call("cloudformation", "DescribeStacks", {}, Stacks, { onSend: () => void order.push("handed over") });
    expect(order).toEqual(["handed over", "DescribeStacks"]);
    const onSend = () => {
      throw new Error("stopped");
    };
    const stopped = aws.call("cloudformation", "DescribeStacks", {}, Stacks, { onSend, singleAttempt: true });
    await expect(stopped).rejects.toThrow();
    expect(order).toHaveLength(2);
  });

  // The generic SDK path refuses any SNS subject that is not Warden's own string, before
  // the SDK is loaded or a command is built.
  it.each([
    ["a number", 42],
    ["an object", { text: "Warden" }],
    ["a boolean", true],
    ["null", null],
    ["nothing", undefined],
    ["a blank string", "   "],
    ["SNS's default", "AWS Notification Message"],
  ])("refuses an SNS publish whose subject is %s before loading anything", async (_what, Subject) => {
    const loader = vi.fn<SdkLoader>();
    const aws = runtimeAwsCaller({ region: REGION, allow: [["sns", "Publish"]], loader });
    const input = { TopicArn: `arn:aws:sns:${REGION}:111111111111:wardensec-pager`, Message: "m", Subject };
    expect(await failure(aws.call("sns", "Publish", input, z.unknown()))).toMatchObject({
      service: "sns",
      action: "Publish",
      code: "InvalidSubject",
    });
    expect(loader).not.toHaveBeenCalled();
  });

  it("refuses explicitly tagged stack updates before loading a client", async () => {
    const loader = vi.fn<SdkLoader>();
    const aws = runtimeAwsCaller({
      region: REGION,
      allow: [
        ["cloudformation", "CreateChangeSet"],
        ["cloudformation", "UpdateStack"],
      ],
      loader,
    });
    for (const [action, input] of [
      ["CreateChangeSet", { ChangeSetType: "UPDATE", Tags: [] }],
      ["CreateChangeSet", { Tags: [] }],
      ["UpdateStack", { Tags: [{ Key: "product", Value: "wardensec" }] }],
    ] as const) {
      await expect(aws.call("cloudformation", action, input, z.unknown())).rejects.toThrow("approval to change tags");
    }
    expect(loader).not.toHaveBeenCalled();
  });

  it("refuses a pair outside its allowlist before loading anything", async () => {
    const sdk = fakeSdk(() => Promise.resolve({}));
    const loader = vi.fn<SdkLoader>(() => Promise.resolve(sdk.module));
    const aws = runtimeAwsCaller({ region: REGION, allow: [["cloudformation", "DescribeStacks"]], loader });
    const deleted = await failure(aws.call("cloudformation", "DeleteStack", { StackName: ECHOED }, z.unknown()));
    expect(deleted).toMatchObject({
      service: "cloudformation",
      action: "DeleteStack",
      code: "ActionNotAllowed",
      httpStatus: null,
    });
    expect((await failure(aws.call("secretsmanager", "GetSecretValue", { SecretId: ECHOED }, z.unknown()))).code).toBe(
      "ActionNotAllowed",
    );
    expect((await failure(aws.call("s3" as "acm", "GetObject", {}, z.unknown()))).code).toBe("ActionNotAllowed");
    expect((await failure(aws.call("cloudformation", "describeStacks", {}, z.unknown()))).code).toBe(
      "ActionNotAllowed",
    );
    expect(loader).not.toHaveBeenCalled();
    expect(sdk.clients).toEqual([]);
  });

  it("loads @aws-sdk/client-<service>, sends with an abort signal, and returns the parsed output without $metadata", async () => {
    const seen: unknown[] = [];
    const sdk = fakeSdk((name, input, options) => {
      seen.push({ name, input, signal: options?.abortSignal instanceof AbortSignal });
      return Promise.resolve({ $metadata: { httpStatusCode: 200 }, Stacks: [{ StackName: "wardensec-edge" }] });
    });
    const loader = vi.fn<SdkLoader>(() => Promise.resolve(sdk.module));
    const aws = runtimeAwsCaller({ region: REGION, allow: [["cloudformation", "DescribeStacks"]], loader });
    expect(await aws.call("cloudformation", "DescribeStacks", { StackName: "wardensec-edge" }, Stacks)).toEqual({
      Stacks: [{ StackName: "wardensec-edge" }],
    });
    expect(loader).toHaveBeenCalledWith("@aws-sdk/client-cloudformation");
    expect(seen).toEqual([{ name: "DescribeStacks", input: { StackName: "wardensec-edge" }, signal: true }]);
    await aws.call("cloudformation", "DescribeStacks", {}, Stacks);
    await aws.call("cloudformation", "DescribeStacks", {}, Stacks, { region: "us-east-1" });
    expect(sdk.clients).toEqual([{ region: REGION }, { region: "us-east-1" }]);
    expect(AWS_CALL_TIMEOUT_MS).toBe(5000);
  });

  it("throws when the output fails its schema, naming paths and never values", async () => {
    const sdk = fakeSdk(() => Promise.resolve({ Stacks: [{ StackName: 42, Note: ECHOED }] }));
    const aws = runtimeAwsCaller({
      region: REGION,
      allow: [["cloudformation", "DescribeStacks"]],
      loader: () => Promise.resolve(sdk.module),
    });
    const err = await failure(aws.call("cloudformation", "DescribeStacks", {}, Stacks));
    expect(err.code).toBe("InvalidResponse");
    expect(err.message).toBe(
      "cloudformation:DescribeStacks failed: InvalidResponse: unexpected shape at Stacks.0.StackName",
    );
    expect(err.message).not.toContain("42");
  });

  it("enforces the timeout and aborts the request", async () => {
    let aborted = false;
    const sdk = fakeSdk(
      (_name, _input, options) =>
        new Promise(() => {
          options?.abortSignal?.addEventListener("abort", () => {
            aborted = true;
          });
        }),
    );
    const aws = runtimeAwsCaller({
      region: REGION,
      allow: [["cloudformation", "DescribeStacks"]],
      loader: () => Promise.resolve(sdk.module),
      sleep: () => Promise.resolve(),
    });
    const started = Date.now();
    const err = await failure(aws.call("cloudformation", "DescribeStacks", {}, Stacks, { timeoutMs: 25 }));
    expect(err).toMatchObject({ code: "Timeout", httpStatus: null });
    expect(aborted).toBe(true);
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it("carries the AWS error code and HTTP status, never an input value", async () => {
    const denied = Object.assign(
      new Error(`User: arn:aws:sts::111111111111:assumed-role/x is not authorized on resource: ${ECHOED}`),
      { name: "AccessDeniedException", $metadata: { httpStatusCode: 400 } },
    );
    const sdk = fakeSdk(() => Promise.reject(denied));
    const aws = runtimeAwsCaller({
      region: REGION,
      allow: [["cloudformation", "DescribeStacks"]],
      loader: () => Promise.resolve(sdk.module),
    });
    const err = await failure(aws.call("cloudformation", "DescribeStacks", { StackName: ECHOED }, Stacks));
    expect(err).toMatchObject({
      service: "cloudformation",
      action: "DescribeStacks",
      code: "AccessDeniedException",
      httpStatus: 400,
    });
    expect(err.message).toBe("cloudformation:DescribeStacks failed: AccessDeniedException (HTTP 400)");
    expect(`${err.message}${String(err.stack)}${JSON.stringify(err)}`).not.toContain(ECHOED);
    expect(err.cause).toBeUndefined();
    const odd = fakeSdk(() => Promise.reject(Object.assign(new Error("x"), { name: `bad name ${ECHOED}` })));
    const oddAws = runtimeAwsCaller({
      region: REGION,
      allow: [["cloudformation", "DescribeStacks"]],
      loader: () => Promise.resolve(odd.module),
    });
    expect((await failure(oddAws.call("cloudformation", "DescribeStacks", {}, Stacks))).code).toBe("Error");
  });

  it("reports an SDK package or command the runtime lacks", async () => {
    const allow = [["cloudformation", "DescribeStacks"]] as const;
    const missing = runtimeAwsCaller({ region: REGION, allow, loader: () => Promise.reject(new Error("not found")) });
    expect(await failure(missing.call("cloudformation", "DescribeStacks", {}, Stacks))).toMatchObject({
      code: "SdkUnavailable",
      message: "cloudformation:DescribeStacks failed: SdkUnavailable: @aws-sdk/client-cloudformation did not load",
    });
    const noCommand = runtimeAwsCaller({
      region: REGION,
      allow,
      loader: () => Promise.resolve({ CloudFormationClient: class {} }),
    });
    expect((await failure(noCommand.call("cloudformation", "DescribeStacks", {}, Stacks))).code).toBe("SdkUnavailable");
    expect(() => runtimeAwsCaller({ region: "moon-1", allow })).toThrow(/region/);
  });
});

describe("readOnlyAws", () => {
  it("admits the responder's reads and refuses anything else at run time", async () => {
    const sdk = fakeSdk(() => Promise.resolve({ Stacks: [] }));
    const loader = vi.fn<SdkLoader>(() => Promise.resolve(sdk.module));
    const ro = readOnlyAws({ region: REGION, loader });
    expect(await ro.call("cloudformation", "DescribeStacks", {}, Stacks)).toEqual({ Stacks: [] });
    const widened = ro as unknown as AwsCaller;
    expect((await failure(widened.call("secretsmanager", "GetSecretValue", {}, z.unknown()))).code).toBe(
      "ActionNotAllowed",
    );
    expect((await failure(widened.call("cloudformation", "DeleteStack", {}, z.unknown()))).code).toBe(
      "ActionNotAllowed",
    );
    expect(loader).toHaveBeenCalledTimes(1);
  });

  it("refuses a write at compile time", () => {
    const ro = readOnlyAws({ region: REGION, loader: () => Promise.reject(new Error("unused")) });
    const typed = (): Promise<unknown> =>
      // @ts-expect-error GetSecretValue is not a responder action
      ro.call("secretsmanager", "GetSecretValue", {}, z.unknown());
    expect(typeof typed).toBe("function");
  });
});

describe("the SDK names the port uses", () => {
  it("match the client classes and commands of every SDK package this repository already installs", async () => {
    const actions = [
      ...RESPONDER_ACTIONS.map(([service, action]) => `${service}:${action}`),
      ...HELPER_ACTIONS.address,
      ...HELPER_ACTIONS.edgeRead,
      ...HELPER_ACTIONS.edgeSetupOnly,
    ];
    // Resolved the way the test itself resolves modules: a worktree finds node_modules in a parent checkout.
    const { createRequire } = await import("node:module");
    const resolveFrom = createRequire(import.meta.url);
    const installed = (pkg: string): boolean => {
      try {
        resolveFrom.resolve(pkg);
        return true;
      } catch {
        return false;
      }
    };
    let checked = 0;
    for (const [service, spec] of Object.entries(AWS_SDK_CLIENTS)) {
      if (!installed(spec.pkg)) continue;
      const mod = (await import(spec.pkg)) as Record<string, unknown>;
      expect(typeof mod[spec.client], spec.client).toBe("function");
      for (const action of actions.filter((a) => a.startsWith(`${service}:`))) {
        expect(typeof mod[`${action.slice(service.length + 1)}Command`], action).toBe("function");
        checked++;
      }
    }
    expect(checked).toBeGreaterThan(40);
  }, 120_000);

  it("is the only way anything under src/install reaches AWS: no static SDK import", () => {
    const offenders: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name);
        if (entry.isDirectory()) walk(path);
        else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) {
          if (/from\s+["']@aws-sdk\/|require\(\s*["']@aws-sdk\//.test(readFileSync(path, "utf8"))) {
            offenders.push(relative(ROOT, path));
          }
        }
      }
    };
    walk(join(ROOT, "src", "install"));
    expect(offenders).toEqual([]);
  });
});

// CloudFormation names S3's answer when it cannot fetch a TemplateURL; only S3's code is kept, never the message.
describe("s3FetchErrorIn", () => {
  it("keeps S3's code from a template fetch failure and nothing else", () => {
    expect(s3FetchErrorIn("S3 object does not exist. Bucket: b, Key: releases/r1/x.yaml. Error: NoSuchKey")).toBe(
      "NoSuchKey",
    );
    expect(s3FetchErrorIn("S3 object does not exist")).toBe("NoSuchKey");
    expect(s3FetchErrorIn("S3 error: Access Denied For more information check https://example.com")).toBe(
      "AccessDenied",
    );
    for (const other of ["Template format error: bad", "Stack with id x does not exist", "", undefined, 42]) {
      expect(s3FetchErrorIn(other), String(other)).toBeNull();
    }
    expect(s3FetchErrorIn("S3 object does not exist. Error: <script>")).toBe("NoSuchKey");
  });
});

describe("refusalIn", () => {
  const who = "User: arn:aws:sts::111111111111:assumed-role/Wardensec-Installer/s";
  it("keeps the action AWS names and the policy type it says allows nothing, from the live message", () => {
    // Organizations refusal of a member account, as CloudTrail recorded it.
    expect(
      refusalIn(
        `${who} is not authorized to perform: organizations:ListRoots on resource: * because no resource-based policy allows the organizations:ListRoots action`,
      ),
    ).toEqual({ action: "organizations:ListRoots", noAllowIn: "resource-based policy" });
    expect(
      refusalIn(
        `${who} is not authorized to perform: elasticloadbalancing:GetLoadBalancerWebACL on resource: arn:aws:elasticloadbalancing:eu-central-1:111111111111:loadbalancer/app/x/1 because no identity-based policy allows the elasticloadbalancing:GetLoadBalancerWebACL action`,
      ),
    ).toEqual({ action: "elasticloadbalancing:GetLoadBalancerWebACL", noAllowIn: "identity-based policy" });
  });

  it("names an action alone when no policy type follows, and nothing when the message is not a refusal", () => {
    expect(refusalIn(`${who} is not authorized to perform: wafv2:GetWebACLForResource`)).toEqual({
      action: "wafv2:GetWebACLForResource",
      noAllowIn: null,
    });
    expect(refusalIn("The security token included in the request is invalid")).toBeNull();
    expect(refusalIn(undefined)).toBeNull();
    expect(refusalIn(`${who} is not authorized to perform: not an action`)).toBeNull();
  });

  it("reaches the error a refused call throws, and never carries a resource or input value", async () => {
    const denied = Object.assign(
      new Error(
        `${who} is not authorized to perform: cloudformation:DescribeStacks on resource: ${ECHOED} because no identity-based policy allows the cloudformation:DescribeStacks action`,
      ),
      { name: "AccessDeniedException", $metadata: { httpStatusCode: 400 } },
    );
    const sdk = fakeSdk(() => Promise.reject(denied));
    const aws = runtimeAwsCaller({
      region: REGION,
      allow: [["cloudformation", "DescribeStacks"]],
      loader: () => Promise.resolve(sdk.module),
    });
    const err = await failure(aws.call("cloudformation", "DescribeStacks", { StackName: ECHOED }, Stacks));
    expect(err.deniedAction).toBe("cloudformation:DescribeStacks");
    expect(err.noAllowIn).toBe("identity-based policy");
    expect(`${err.message}${String(err.stack)}${JSON.stringify(err)}`).not.toContain(ECHOED);
  });
});
