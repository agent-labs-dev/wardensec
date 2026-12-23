import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import { RUN_ID } from "../model/__fixtures__/samples.js";
import { ConfigInvalidError, SecretMissingError, WardenError } from "../model/errors.js";
import { createRequestHandler } from "../net/http.js";
import { ClientFactory } from "./clients.js";
import {
  CredentialBroker,
  detectIdentityMode,
  hubRoleArn,
  parseCallerArn,
  sessionNames,
  spokeRoleArn,
} from "./identity.js";
import type { Clock } from "./ratelimit.js";

const HUB = "123456789012";
const SPOKE_A = "210987654321";
const SPOKE_B = "333333333333";
const HUB_ARN = `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/eks-reference-wardensec-abc123`;
const EXTERNAL_ID = "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b";

const sts = mockClient(STSClient);
const log = createObsLogger({ level: "silent" });

function fakeClock(start = Date.UTC(2026, 8, 8, 6, 0, 0)): Clock & { advance(ms: number): void } {
  let now = start;
  return {
    now: () => now,
    advance: (ms) => {
      now += ms;
    },
    sleep: () => Promise.resolve(),
  };
}

function credentials(expiresInMs: number, clock: Clock, suffix = "") {
  return {
    Credentials: {
      AccessKeyId: `ASIAEXAMPLE${suffix}`,
      SecretAccessKey: `secret${suffix}`,
      SessionToken: `token${suffix}`,
      Expiration: new Date(clock.now() + expiresInMs),
    },
    AssumedRoleUser: {
      AssumedRoleId: `AROAEXAMPLE:wardensec-${RUN_ID}`,
      Arn: `arn:aws:sts::${SPOKE_A}:assumed-role/Wardensec-Spoke-ReadOnly/wardensec-${RUN_ID}`,
    },
  };
}

function deny(name = "AccessDenied", status = 403) {
  return Object.assign(new Error(name), { name, $fault: "client", $metadata: { httpStatusCode: status } });
}

function broker(overrides: Partial<ConstructorParameters<typeof CredentialBroker>[0]> = {}, clock = fakeClock()) {
  const clients = new ClientFactory({ runId: RUN_ID, requestHandler: createRequestHandler({}) });
  return new CredentialBroker({
    runId: RUN_ID,
    partition: "aws",
    stsRegion: "us-west-2",
    spokeRoleName: "Wardensec-Spoke-ReadOnly",
    externalId: EXTERNAL_ID,
    clients,
    log,
    clock,
    env: { AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.23/v1/credentials" },
    ...overrides,
  });
}

beforeEach(() => sts.reset());
afterEach(() => sts.reset());

describe("pure helpers", () => {
  it("parses caller ARNs and derives role ARNs and session names", () => {
    expect(parseCallerArn(HUB_ARN)).toEqual({
      partition: "aws",
      service: "sts",
      account: HUB,
      type: "assumed-role",
      name: "Wardensec-Hub-ReadOnly",
      session_name: "eks-reference-wardensec-abc123",
    });
    expect(parseCallerArn(`arn:aws:iam::${HUB}:user/path/dev`)).toMatchObject({ type: "user", name: "dev" });
    expect(parseCallerArn(`arn:aws:iam::${HUB}:root`)).toMatchObject({ type: "root" });
    expect(parseCallerArn("arn:aws:sts::123:assumed-role/x/y")).toBeNull();
    expect(parseCallerArn(`arn:aws:sts::${HUB}:assumed-role/x`)).toBeNull();
    expect(parseCallerArn("")).toBeNull();
    const caller = parseCallerArn(HUB_ARN);
    expect(caller === null ? null : hubRoleArn(caller)).toBe(`arn:aws:iam::${HUB}:role/Wardensec-Hub-ReadOnly`);
    const user = parseCallerArn(`arn:aws:iam::${HUB}:user/dev`);
    expect(user === null ? "x" : hubRoleArn(user)).toBeNull();
    expect(spokeRoleArn("aws", SPOKE_A, "Wardensec-Spoke-ReadOnly")).toBe(
      `arn:aws:iam::${SPOKE_A}:role/Wardensec-Spoke-ReadOnly`,
    );
    expect(sessionNames(RUN_ID)).toEqual({
      role_session_name: `wardensec-${RUN_ID}`,
      source_identity: `wardensec-run-${RUN_ID}`,
    });
    expect(sessionNames(RUN_ID).role_session_name).toMatch(/^wardensec-[0-9A-Z]{26}$/);
    expect(sessionNames(RUN_ID).role_session_name.length).toBeLessThanOrEqual(64);
  });

  it("detects the identity mode from the credential environment", () => {
    expect(detectIdentityMode({ AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.23/v1/credentials" })).toBe(
      "pod-identity",
    );
    expect(
      detectIdentityMode({ AWS_WEB_IDENTITY_TOKEN_FILE: "/var/run/x", AWS_ROLE_ARN: "arn:aws:iam::1:role/r" }),
    ).toBe("irsa");
    expect(detectIdentityMode({ AWS_ROLE_ARN: "arn:aws:iam::1:role/r" })).toBe("unknown");
    expect(detectIdentityMode({})).toBe("unknown");
  });
});

describe("credential environment reporting", () => {
  it.each([
    [
      {
        AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://169.254.170.23/v1/credentials",
        AWS_CONTAINER_CREDENTIAL_RELATIVE_URI: "/v2/credentials/task",
      },
      "pod-identity",
    ],
    [
      {
        AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/task",
        AWS_WEB_IDENTITY_TOKEN_FILE: "/var/run/x",
        AWS_ROLE_ARN: "arn:aws:iam::1:role/r",
      },
      "unknown",
    ],
    [{ AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://169.254.170.23/v1/credentials" }, "pod-identity"],
    [{ AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://[fd00:ec2::23]/v1/credentials" }, "pod-identity"],
    [{ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/task" }, "ecs-task-role"],
    [{ AWS_CONTAINER_CREDENTIAL_RELATIVE_URI: "/v2/credentials/task" }, "ecs-task-role"],
    [{ AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://169.254.170.2/v2/credentials/task" }, "ecs-task-role"],
    [{ AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.2/v2/credentials/task" }, "ecs-task-role"],
    [{ AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://localhost/credentials" }, "unknown"],
    [{ AWS_CONTAINER_CREDENTIALS_FULL_URI: "not a URI" }, "unknown"],
    [{ AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://169.254.170.23.example/" }, "unknown"],
    [{ AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://user@169.254.170.23/" }, "unknown"],
    [{ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "//elsewhere/credentials" }, "unknown"],
    [{ AWS_CONTAINER_CREDENTIALS_FULL_URI: "" }, "unknown"],
    [{ AWS_EXECUTION_ENV: "AWS_ECS_FARGATE", ECS_CONTAINER_METADATA_URI_V4: "http://metadata/" }, "unknown"],
    [
      {
        AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/task",
        AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://169.254.170.23/v1/credentials",
      },
      "ecs-task-role",
    ],
  ] as const)("classifies %j as %s", (env, expected) => {
    expect(detectIdentityMode(env)).toBe(expected);
  });

  it("reports ECS without changing the STS caller or credential scope", async () => {
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    const b = broker({ env: { AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/task" } });
    expect(await b.hub()).toMatchObject({ identity_mode: "ecs-task-role", arn: HUB_ARN, account: HUB });
    expect(b.scope(HUB, "us-east-1")).toEqual({ account: HUB, region: "us-east-1", credentials: undefined });
    expect(b.scope(SPOKE_A, "us-east-1")).toBeNull();
  });

  it("does not bypass STS identity validation with an ECS environment", async () => {
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN.replace("arn:aws:", "arn:aws-cn:") });
    await expect(
      broker({ env: { AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/task" } }).hub(),
    ).rejects.toBeInstanceOf(ConfigInvalidError);
  });
});

describe("hub session", () => {
  it("resolves the hub from GetCallerIdentity and records the session name and mode", async () => {
    sts
      .on(GetCallerIdentityCommand)
      .resolves({ Arn: HUB_ARN, Account: HUB, UserId: "AROAEXAMPLE:eks-reference-wardensec-abc123" });
    const b = broker();
    const hub = await b.hub();
    expect(hub).toMatchObject({
      kind: "hub",
      account: HUB,
      partition: "aws",
      role_arn: `arn:aws:iam::${HUB}:role/Wardensec-Hub-ReadOnly`,
      session_name: "eks-reference-wardensec-abc123",
      identity_mode: "pod-identity",
      sts_region: "us-west-2",
      credentials: undefined,
    });
    expect(await b.hub()).toBe(hub);
    expect(sts.commandCalls(GetCallerIdentityCommand)).toHaveLength(1);
    expect(b.session(HUB)).toEqual({ account: HUB, kind: "hub", credentials: undefined });
    expect(b.scope(HUB, "eu-west-1")).toEqual({ account: HUB, region: "eu-west-1", credentials: undefined });
  });

  it("exits 65 for a caller outside the configured partition", async () => {
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN.replace("arn:aws:", "arn:aws-cn:") });
    const e = await broker()
      .hub()
      .catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ConfigInvalidError);
    expect((e as ConfigInvalidError).code).toBe("PARTITION_UNSUPPORTED");
    expect((e as ConfigInvalidError).exitCode).toBe(65);
  });

  it("exits 64 when no credentials resolve and 1 for other identity failures", async () => {
    sts
      .on(GetCallerIdentityCommand)
      .rejects(Object.assign(new Error("Could not load credentials"), { name: "CredentialsProviderError" }));
    const missing = await broker()
      .hub()
      .catch((x: unknown) => x);
    expect(missing).toBeInstanceOf(SecretMissingError);
    expect((missing as SecretMissingError).exitCode).toBe(64);

    sts.reset();
    sts.on(GetCallerIdentityCommand).rejects(deny("InvalidClientTokenId", 403));
    const failed = await broker()
      .hub()
      .catch((x: unknown) => x);
    expect(failed).toBeInstanceOf(WardenError);
    expect((failed as WardenError).code).toBe("HUB_IDENTITY_FAILED");
    expect((failed as WardenError).exitCode).toBe(1);

    sts.reset();
    sts.on(GetCallerIdentityCommand).resolves({ Arn: "arn:aws:sts::123:nonsense" });
    const odd = await broker()
      .hub()
      .catch((x: unknown) => x);
    expect((odd as WardenError).code).toBe("HUB_IDENTITY_UNPARSEABLE");
  });
});

describe("spoke sessions", () => {
  it("assumes the spoke with ExternalId, wardensec-<run_id> names, SourceIdentity and a 59-minute session", async () => {
    const clock = fakeClock();
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    sts.on(AssumeRoleCommand).resolves(credentials(3540_000, clock));
    const b = broker({}, clock);
    const r = await b.spoke(SPOKE_A);
    expect(r.status).toBe("OK");
    if (r.status !== "OK") return;
    expect(r).toMatchObject({
      account: SPOKE_A,
      role_arn: `arn:aws:iam::${SPOKE_A}:role/Wardensec-Spoke-ReadOnly`,
      session_name: `wardensec-${RUN_ID}`,
      source_identity: `wardensec-run-${RUN_ID}`,
      assumed_at: "2026-09-08T06:00:00.000Z",
      expires: "2026-09-08T06:59:00.000Z",
    });
    const input = sts.commandCalls(AssumeRoleCommand)[0]?.args[0].input;
    expect(input).toEqual({
      RoleArn: `arn:aws:iam::${SPOKE_A}:role/Wardensec-Spoke-ReadOnly`,
      RoleSessionName: `wardensec-${RUN_ID}`,
      SourceIdentity: `wardensec-run-${RUN_ID}`,
      ExternalId: EXTERNAL_ID,
      DurationSeconds: 3540,
    });
    expect(input?.Tags).toBeUndefined();
    const creds = await r.credentials();
    expect(creds).toMatchObject({ accessKeyId: "ASIAEXAMPLE", secretAccessKey: "secret", sessionToken: "token" });
    expect(await b.spoke(SPOKE_A)).toBe(r);
    expect(sts.commandCalls(AssumeRoleCommand)).toHaveLength(1);
    expect(b.session(SPOKE_A)).toMatchObject({ kind: "spoke", account: SPOKE_A });
    expect(b.scope(SPOKE_A, "eu-west-1")?.credentials).toBe(r.credentials);
    expect(b.failures()).toEqual([]);
  });

  it("re-assumes when the session nears expiry and coalesces concurrent refreshes", async () => {
    const clock = fakeClock();
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    sts
      .on(AssumeRoleCommand)
      .resolvesOnce(credentials(3540_000, clock, "1"))
      .resolvesOnce(credentials(3540_000, clock, "2"));
    const r = await broker({}, clock).spoke(SPOKE_A);
    if (r.status !== "OK") throw new Error("expected OK");
    expect((await r.credentials()).sessionToken).toBe("token1");
    clock.advance(3540_000 - 299_000);
    const [a, c] = await Promise.all([r.credentials(), r.credentials()]);
    expect(a.sessionToken).toBe("token2");
    expect(c.sessionToken).toBe("token2");
    expect(sts.commandCalls(AssumeRoleCommand)).toHaveLength(2);
  });

  it("records a denied spoke as FAILED(AccessDenied) with the code, and never narrows the scope", async () => {
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    sts.on(AssumeRoleCommand).rejects(deny());
    const b = broker();
    const r = await b.spoke(SPOKE_A);
    expect(r).toEqual({
      kind: "spoke",
      status: "FAILED",
      account: SPOKE_A,
      role_arn: `arn:aws:iam::${SPOKE_A}:role/Wardensec-Spoke-ReadOnly`,
      reason: "AccessDenied",
      error_code: "AccessDenied",
      http_status: 403,
    });
    expect(b.session(SPOKE_A)).toBeNull();
    expect(b.scope(SPOKE_A, "us-east-1")).toBeNull();
    expect(b.failures().map((f) => f.account)).toEqual([SPOKE_A]);
    expect(b.results().get(SPOKE_A)?.status).toBe("FAILED");
  });

  it("assumes a FAILED spoke again once its cached answer is forgotten, and keeps an OK one", async () => {
    const clock = fakeClock();
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    sts
      .on(AssumeRoleCommand, { RoleArn: spokeRoleArn("aws", SPOKE_A, "Wardensec-Spoke-ReadOnly") })
      .rejectsOnce(deny("Throttling", 400))
      .resolves(credentials(3540_000, clock));
    sts
      .on(AssumeRoleCommand, { RoleArn: spokeRoleArn("aws", SPOKE_B, "Wardensec-Spoke-ReadOnly") })
      .resolves(credentials(3540_000, clock));
    const b = broker({}, clock);
    expect((await b.spokes([SPOKE_A, SPOKE_B])).get(SPOKE_A)?.status).toBe("FAILED");
    // Cached: without forgetting, the failure is the answer for the life of the process.
    expect((await b.spoke(SPOKE_A)).status).toBe("FAILED");
    expect(b.forgetFailedSpokes()).toBe(1);
    const again = await b.spokes([SPOKE_A, SPOKE_B]);
    expect(again.get(SPOKE_A)?.status).toBe("OK");
    expect(again.get(SPOKE_B)?.status).toBe("OK");
    // SPOKE_A twice (the failure, the retry); SPOKE_B once (its OK session is kept).
    expect(sts.commandCalls(AssumeRoleCommand)).toHaveLength(3);
  });

  it("classifies throttles, transport failures and odd client errors without hiding the code", async () => {
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    sts
      .on(AssumeRoleCommand, { RoleArn: spokeRoleArn("aws", SPOKE_A, "Wardensec-Spoke-ReadOnly") })
      .rejects(deny("Throttling", 400));
    sts
      .on(AssumeRoleCommand, { RoleArn: spokeRoleArn("aws", SPOKE_B, "Wardensec-Spoke-ReadOnly") })
      .rejects(Object.assign(new Error("socket hang up"), { code: "ECONNRESET" }));
    sts
      .on(AssumeRoleCommand, { RoleArn: spokeRoleArn("aws", "444444444444", "Wardensec-Spoke-ReadOnly") })
      .rejects(deny("RegionDisabledException", 403));
    sts.on(AssumeRoleCommand, { RoleArn: spokeRoleArn("aws", "555555555555", "Wardensec-Spoke-ReadOnly") }).resolves({
      Credentials: { AccessKeyId: "x", SecretAccessKey: undefined, SessionToken: undefined, Expiration: undefined },
    });
    const b = broker();
    expect(await b.spoke(SPOKE_A)).toMatchObject({ status: "FAILED", reason: "Throttled", error_code: "Throttling" });
    expect(await b.spoke(SPOKE_B)).toMatchObject({ status: "FAILED", reason: "Timeout", error_code: "ECONNRESET" });
    expect(await b.spoke("444444444444")).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      error_code: "RegionDisabledException",
    });
    expect(await b.spoke("555555555555")).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      error_code: "ASSUME_ROLE_INCOMPLETE",
    });
  });

  it("assumes spokes in parallel, skips the hub account and honors per-account ExternalIds", async () => {
    const clock = fakeClock();
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
    let inFlight = 0;
    let peak = 0;
    sts.on(AssumeRoleCommand).callsFake(async (input: { RoleArn: string; ExternalId?: string }) => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, 5));
      inFlight -= 1;
      if (input.RoleArn.includes(SPOKE_B)) throw deny();
      return credentials(3540_000, clock, input.ExternalId ?? "");
    });
    const b = broker(
      { parallel: 2, externalIdFor: (a) => (a === "444444444444" ? "per-account-id" : undefined) },
      clock,
    );
    const results = await b.spokes([HUB, SPOKE_A, SPOKE_B, "444444444444", "555555555555"]);
    expect([...results.keys()].sort()).toEqual([SPOKE_A, SPOKE_B, "444444444444", "555555555555"].sort());
    expect(results.get(SPOKE_B)?.status).toBe("FAILED");
    expect(results.get(SPOKE_A)?.status).toBe("OK");
    expect(peak).toBeLessThanOrEqual(2);
    const inputs = sts.commandCalls(AssumeRoleCommand).map((c) => c.args[0].input);
    expect(inputs.find((i) => i.RoleArn?.includes("444444444444"))?.ExternalId).toBe("per-account-id");
    expect(inputs.find((i) => i.RoleArn?.includes(SPOKE_A))?.ExternalId).toBe(EXTERNAL_ID);
    expect(inputs.some((i) => i.RoleArn?.includes(HUB))).toBe(false);
    expect(b.failures()).toHaveLength(1);
  });
});
