import { describe, expect, it } from "vitest";
import { BootstrapOperatorData, type BootstrapOperatorProperties } from "../install/custom-resources.js";
import { ACCOUNT, awsFails, EDGE_STACK, fakeAws, fakeClock, REGION } from "./__fixtures__/aws.js";
import { bootstrapOperator, CODE_LIFETIME_MS, oneTimeCode } from "./bootstrap.js";
import type { DnsEnv } from "./dns.js";
import { createHandler } from "./handler.js";
import { launchLog } from "./log.js";
import { Refusal } from "./respond.js";

const SECRET = `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:wardensec/abcdefgh/bootstrap-operator-AbC123`;
const TOKEN = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-edge-helper`;
const PROPS: BootstrapOperatorProperties = {
  ServiceToken: TOKEN,
  UserPoolId: `${REGION}_Example123`,
  Email: "Operator@Example.com",
  SecretArn: SECRET,
  Nonce: "1",
};

function cognito(initial: string | null) {
  let status = initial;
  return fakeAws({
    "cognito-idp:AdminGetUser": () =>
      status === null ? awsFails("UserNotFoundException") : { Username: "operator", UserStatus: status },
    "cognito-idp:AdminCreateUser": () => {
      status = "FORCE_CHANGE_PASSWORD";
      return { User: { Username: "operator" } };
    },
    "cognito-idp:AdminDeleteUser": () => {
      status = null;
      return {};
    },
    "secretsmanager:PutSecretValue": () => ({ ARN: SECRET }),
  });
}

const actions = (aws: ReturnType<typeof fakeAws>) => aws.calls.map((c) => c.action);
const codes = (aws: ReturnType<typeof fakeAws>) =>
  aws.calls.filter((c) => c.action === "AdminCreateUser").map((c) => String(c.input.TemporaryPassword));

describe("oneTimeCode", () => {
  it("is 36 characters meeting the pool's 16-character policy, fresh each time", () => {
    const a = oneTimeCode();
    expect(a).toHaveLength(36);
    expect(a).toMatch(/[A-Z]/);
    expect(a).toMatch(/[a-z]/);
    expect(a).toMatch(/[0-9]/);
    expect(a).toMatch(/[^A-Za-z0-9]/);
    expect(oneTimeCode()).not.toBe(a);
  });
});

describe("bootstrapOperator", () => {
  it("creates the user without a message, writes the code to the secret, and returns only Username", async () => {
    const aws = cognito(null);
    const clock = fakeClock();
    const data = await bootstrapOperator({ aws: aws.aws, now: clock.now }, PROPS, undefined);
    expect(data).toEqual({ Username: "operator@example.com" });
    expect(BootstrapOperatorData.parse(data)).toEqual(data);
    expect(actions(aws)).toEqual(["AdminGetUser", "AdminCreateUser", "PutSecretValue"]);
    const [code] = codes(aws);
    expect(aws.calls[1]?.input).toEqual({
      UserPoolId: PROPS.UserPoolId,
      Username: "operator@example.com",
      UserAttributes: [
        { Name: "email", Value: "operator@example.com" },
        { Name: "email_verified", Value: "true" },
      ],
      TemporaryPassword: code,
      MessageAction: "SUPPRESS",
    });
    expect(JSON.parse(String(aws.calls[2]?.input.SecretString))).toEqual({
      email: "operator@example.com",
      one_time_code: code,
      expires_utc: new Date(clock.now() + CODE_LIFETIME_MS).toISOString(),
    });
    expect(aws.calls[2]?.input.SecretId).toBe(SECRET);
  });

  it("deletes and recreates the user for a new BootstrapNonce, with a new code", async () => {
    const aws = cognito(null);
    await bootstrapOperator({ aws: aws.aws, now: Date.now }, PROPS, undefined);
    await bootstrapOperator({ aws: aws.aws, now: Date.now }, { ...PROPS, Nonce: "2" }, { ...PROPS, Nonce: "1" });
    expect(actions(aws).slice(3)).toEqual(["AdminGetUser", "AdminDeleteUser", "AdminCreateUser", "PutSecretValue"]);
    const [first, second] = codes(aws);
    expect(second).not.toBe(first);
  });

  it("leaves a user who has signed in alone, and reissues for one who never did when setup reopens", async () => {
    const confirmed = cognito("CONFIRMED");
    await bootstrapOperator({ aws: confirmed.aws, now: Date.now }, PROPS, { ...PROPS });
    await bootstrapOperator({ aws: confirmed.aws, now: Date.now }, PROPS, undefined);
    expect(actions(confirmed)).toEqual(["AdminGetUser", "AdminGetUser"]);
    const pending = cognito("FORCE_CHANGE_PASSWORD");
    await bootstrapOperator({ aws: pending.aws, now: Date.now }, PROPS, undefined);
    expect(actions(pending)).toEqual(["AdminGetUser", "AdminDeleteUser", "AdminCreateUser", "PutSecretValue"]);
  });

  it("waits for the stack's new policy to apply before reporting a denied write", async () => {
    const aws = cognito(null);
    let denials = 2;
    aws.set("cognito-idp:AdminGetUser", () =>
      denials-- > 0 ? awsFails("AccessDeniedException", 403) : awsFails("UserNotFoundException"),
    );
    const sleeps: number[] = [];
    const sleep = (ms: number) => {
      sleeps.push(ms);
      return Promise.resolve();
    };
    await bootstrapOperator({ aws: aws.aws, now: Date.now, sleep }, PROPS, undefined);
    expect(sleeps).toEqual([10_000, 10_000]);
    expect(actions(aws)).toEqual(["AdminGetUser", "AdminGetUser", "AdminGetUser", "AdminCreateUser", "PutSecretValue"]);

    const stuck = cognito(null);
    stuck.set("cognito-idp:AdminGetUser", () => awsFails("AccessDeniedException", 403));
    await expect(bootstrapOperator({ aws: stuck.aws, now: Date.now, sleep }, PROPS, undefined)).rejects.toMatchObject({
      code: "AccessDeniedException",
    });
    expect(actions(stuck)).toHaveLength(6);
  });

  it("refuses an address that is not an e-mail", async () => {
    const aws = cognito(null);
    await expect(
      bootstrapOperator({ aws: aws.aws, now: Date.now }, { ...PROPS, Email: "not an address" }, undefined),
    ).rejects.toBeInstanceOf(Refusal);
    expect(aws.calls).toEqual([]);
  });
});

describe("the one-time code never leaves Cognito and the secret", () => {
  const noDns: DnsEnv = { client: { query: () => Promise.reject(new Error("no DNS here")) }, resolvers: [] };

  function event(requestType: "Create" | "Update", extra: Record<string, unknown> = {}) {
    return {
      RequestType: requestType,
      ServiceToken: TOKEN,
      ResponseURL:
        "https://cloudformation-custom-resource-response-eucentral1.s3.eu-central-1.amazonaws.com/r?X-Amz-Signature=0",
      StackId: EDGE_STACK,
      RequestId: "5f1e2d3c-4b5a-4968-8776-655443322110",
      LogicalResourceId: "BootstrapOperator",
      ResourceType: "Custom::WardensecBootstrapOperator",
      ResourceProperties: { ...PROPS },
      ...extra,
    };
  }

  async function through(aws: ReturnType<typeof fakeAws>, ev: unknown) {
    const lines: string[] = [];
    const bodies: string[] = [];
    await createHandler({
      aws: aws.aws,
      dns: noDns,
      put: (_url, body) => {
        bodies.push(body);
        return Promise.resolve({ status: 200 });
      },
      sleep: () => Promise.resolve(),
      log: launchLog((line) => lines.push(line)),
      now: Date.now,
    })(ev);
    return { lines, bodies };
  }

  it("is absent from every log line, the response and its Data, on success and on failure", async () => {
    const ok = cognito(null);
    const created = await through(ok, event("Create"));
    const [code] = codes(ok);
    expect(code).toBeDefined();
    expect(created.lines.length).toBeGreaterThan(0);
    for (const text of [...created.lines, ...created.bodies]) expect(text).not.toContain(code);
    expect(JSON.parse(created.bodies[0] ?? "{}")).toMatchObject({
      Status: "SUCCESS",
      Data: { Username: "operator@example.com" },
    });
    expect(Object.keys(JSON.parse(created.bodies[0] ?? "{}").Data)).toEqual(["Username"]);

    const failing = cognito(null);
    failing.set("secretsmanager:PutSecretValue", () => awsFails("AccessDeniedException", 403));
    const failed = await through(
      failing,
      event("Update", {
        PhysicalResourceId: "wardensec-bootstrap-operator",
        OldResourceProperties: { ...PROPS, Nonce: "0" },
      }),
    );
    const [lost] = codes(failing);
    expect(JSON.parse(failed.bodies[0] ?? "{}")).toMatchObject({ Status: "FAILED" });
    for (const text of [...failed.lines, ...failed.bodies]) expect(text).not.toContain(lost);
  });
});
