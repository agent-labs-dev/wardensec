import { Readable } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import { productionArtifacts, productionManifest } from "./artifacts.js";
import type { Broker, Identity } from "./broker.js";
import {
  checkScopeInputs,
  expectedScope,
  exportArgv,
  exportCredentials,
  exportEnvironment,
  exportRemedy,
  openSession,
  parseProcessCredentials,
  profileSetting,
  type Runner,
  readSourceStream,
  SessionError,
  type SessionInput,
  selectRegion,
  selectSource,
} from "./session.js";

const now = new Date("2026-01-01T00:00:00Z");
const KEY = "AKIAFIXTUREKEY000001";
const SECRET = "fixture-secret-marker-0123456789";
const TOKEN = "fixture-session-token-marker-0123456789";
const json = (value: object) => Buffer.from(JSON.stringify(value));
const longTerm = { Version: 1, AccessKeyId: KEY, SecretAccessKey: SECRET };
const temporary = {
  Version: 1,
  AccessKeyId: "ASIAFIXTUREKEY000001",
  SecretAccessKey: SECRET,
  SessionToken: TOKEN,
  Expiration: "2026-01-01T01:00:00Z",
};
const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (error) {
    if (error instanceof SessionError) return { code: error.code, message: error.message };
    throw error;
  }
  return null;
};

describe("the credential source", () => {
  it("reads strict version 1 process output for long-term and temporary sources", () => {
    expect(parseProcessCredentials(json(longTerm), now)).toEqual({
      credentials: { accessKeyId: KEY, secretAccessKey: SECRET, sessionToken: undefined, expiration: undefined },
      family: "long-term",
      accountId: null,
    });
    expect(parseProcessCredentials(json({ ...temporary, AccountId: "000000000001" }), now)).toMatchObject({
      family: "temporary",
      accountId: "000000000001",
      credentials: { sessionToken: TOKEN, expiration: new Date("2026-01-01T01:00:00Z") },
    });
    expect(parseProcessCredentials(Buffer.from(` \n${JSON.stringify(longTerm, null, 2)}\n`), now).family).toBe(
      "long-term",
    );
  });

  it("reads a pre-issued temporary session that carries no expiry, as the environment and credentials file give it", () => {
    expect(parseProcessCredentials(json({ ...temporary, Expiration: undefined }), now)).toEqual({
      credentials: {
        accessKeyId: temporary.AccessKeyId,
        secretAccessKey: SECRET,
        sessionToken: TOKEN,
        expiration: undefined,
      },
      family: "temporary",
      accountId: null,
    });
  });

  it("refuses malformed, duplicate, unknown, trailing, expired and oversized output, with no secret in the error", () => {
    const text = (value: string) => Buffer.from(value);
    const cases: [string, Buffer, string][] = [
      ["not JSON", text("AccessKeyId=x"), "SOURCE_MALFORMED"],
      ["truncated", text(JSON.stringify(longTerm).slice(0, -1)), "SOURCE_MALFORMED"],
      ["trailing bytes", text(`${JSON.stringify(longTerm)} {}`), "SOURCE_MALFORMED"],
      ["two objects", text(`${JSON.stringify(longTerm)}${JSON.stringify(longTerm)}`), "SOURCE_MALFORMED"],
      ["array", text(JSON.stringify([longTerm])), "SOURCE_MALFORMED"],
      ["nested", json({ ...longTerm, SessionToken: { value: TOKEN } }), "SOURCE_MALFORMED"],
      ["boolean", json({ ...longTerm, Version: true }), "SOURCE_MALFORMED"],
      ["version 2", json({ ...longTerm, Version: 2 }), "SOURCE_MALFORMED"],
      ["no version", json({ AccessKeyId: KEY, SecretAccessKey: SECRET }), "SOURCE_MALFORMED"],
      ["no secret", json({ Version: 1, AccessKeyId: KEY }), "SOURCE_MALFORMED"],
      ["short key", json({ ...longTerm, AccessKeyId: "AKIA" }), "SOURCE_MALFORMED"],
      ["secret with a space", json({ ...longTerm, SecretAccessKey: `${SECRET} x` }), "SOURCE_MALFORMED"],
      ["temporary key without token", json({ ...longTerm, AccessKeyId: "ASIAFIXTUREKEY000001" }), "SOURCE_MALFORMED"],
      ["expiry without token", json({ ...longTerm, Expiration: "2026-01-01T01:00:00Z" }), "SOURCE_MALFORMED"],
      ["bad expiry", json({ ...temporary, Expiration: "tomorrow" }), "SOURCE_MALFORMED"],
      ["bad account", json({ ...longTerm, AccountId: "12" }), "SOURCE_MALFORMED"],
      ["invalid UTF-8", Buffer.from([0x7b, 0xff, 0x7d]), "SOURCE_MALFORMED"],
      [
        "duplicate secret",
        text(`{"Version":1,"AccessKeyId":"${KEY}","SecretAccessKey":"${SECRET}","SecretAccessKey":"${SECRET}x"}`),
        "SOURCE_DUPLICATE_FIELD",
      ],
      [
        "duplicate escaped key",
        text(`{"Version":1,"AccessKeyId":"${KEY}","SecretAccessKey":"${SECRET}","Secret\\u0041ccessKey":"x"}`),
        "SOURCE_DUPLICATE_FIELD",
      ],
      ["unknown field", json({ ...longTerm, Region: "us-east-1" }), "SOURCE_UNKNOWN_FIELD"],
      ["expired", json({ ...temporary, Expiration: "2025-12-31T23:59:59Z" }), "SOURCE_EXPIRED"],
      ["expiring now", json({ ...temporary, Expiration: "2026-01-01T00:00:00Z" }), "SOURCE_EXPIRED"],
      ["oversized", json({ ...longTerm, pad: "x".repeat(64 * 1024) }), "SOURCE_TOO_LARGE"],
    ];
    for (const [name, bytes, expected] of cases) {
      const refusal = code(() => parseProcessCredentials(bytes, now));
      expect({ name, code: refusal?.code }).toEqual({ name, code: expected });
      expect(refusal?.message).not.toContain(SECRET);
      expect(refusal?.message).not.toContain(TOKEN);
      expect(refusal?.message).not.toContain(KEY);
    }
  });

  it("bounds the broker's stdin before it keeps a byte past 64 KiB", async () => {
    await expect(readSourceStream(Readable.from([json(longTerm)]))).resolves.toEqual(json(longTerm));
    const flood = Readable.from([Buffer.alloc(40 * 1024, 32), Buffer.alloc(40 * 1024, 32)]);
    await expect(readSourceStream(flood)).rejects.toMatchObject({ code: "SOURCE_TOO_LARGE" });
  });

  it("runs the CLI with fixed words, an explicit profile and no competing static key", async () => {
    expect(exportArgv(selectSource({}, undefined))).toEqual(["configure", "export-credentials", "--format", "process"]);
    const env = {
      AWS_PROFILE: "work",
      AWS_DEFAULT_PROFILE: "other",
      AWS_ACCESS_KEY_ID: KEY,
      AWS_SECRET_ACCESS_KEY: SECRET,
      AWS_SESSION_TOKEN: TOKEN,
      AWS_CONFIG_FILE: "/srv/aws/config",
      AWS_CLI_AUTO_PROMPT: "on",
      PATH: "/usr/bin",
    };
    const selected = selectSource(env, undefined);
    expect(selected).toEqual({ profile: "work", from: "AWS_PROFILE" });
    expect(selectSource({ AWS_DEFAULT_PROFILE: "other" }, undefined)).toEqual({
      profile: "other",
      from: "AWS_DEFAULT_PROFILE",
    });
    expect(selectSource(env, "flagged").from).toBe("flag");
    expect(exportArgv(selected)).toEqual([
      "configure",
      "export-credentials",
      "--format",
      "process",
      "--profile",
      "work",
    ]);
    expect(exportEnvironment(env, selected)).toEqual({
      AWS_CONFIG_FILE: "/srv/aws/config",
      AWS_PAGER: "",
      PATH: "/usr/bin",
    });
    expect(exportEnvironment(env, selectSource({}, undefined))).toMatchObject({ AWS_ACCESS_KEY_ID: KEY });
    for (const profile of ["--debug", "-p", "a b", "x;y", "$(id)", ""]) {
      expect(code(() => selectSource({}, profile))?.code).toBe("SOURCE_PROFILE_INVALID");
      expect(code(() => exportArgv({ profile, from: "flag" }))?.code).toBe("SOURCE_PROFILE_INVALID");
    }
    const never = vi.fn<Runner>();
    await expect(
      profileSetting({ cli: "aws", run: never, env: {}, timeoutMs: 1 }, { profile: "--debug", from: "flag" }, "region"),
    ).rejects.toMatchObject({ code: "SOURCE_PROFILE_INVALID" });
    expect(never).not.toHaveBeenCalled();
    const run = vi.fn<Runner>(() =>
      Promise.resolve({ code: 0, stdout: json(longTerm), overflow: false, timedOut: false }),
    );
    await exportCredentials({ cli: "aws", run, env, timeoutMs: 120_000 }, selected, now);
    expect(run).toHaveBeenCalledWith(
      "aws",
      ["configure", "export-credentials", "--format", "process", "--profile", "work"],
      expect.not.objectContaining({ AWS_SECRET_ACCESS_KEY: SECRET }),
      { stdoutBytes: 64 * 1024, timeoutMs: 120_000 },
    );
    expect(run.mock.calls.flat().join(" ")).not.toContain("--debug");
    for (const [result, expected] of [
      [{ code: 255, stdout: Buffer.alloc(0), overflow: false, timedOut: false }, "SOURCE_FAILED"],
      [{ code: null, stdout: Buffer.alloc(0), overflow: true, timedOut: false }, "SOURCE_TOO_LARGE"],
      [{ code: null, stdout: Buffer.alloc(0), overflow: false, timedOut: true }, "SOURCE_TIMEOUT"],
    ] as const) {
      await expect(
        exportCredentials({ cli: "aws", run: () => Promise.resolve(result), env, timeoutMs: 1 }, selected, now),
      ).rejects.toMatchObject({ code: expected });
    }
  });

  it("selects the Region by flag, then AWS_REGION, then AWS_DEFAULT_REGION, then the profile", () => {
    expect(selectRegion("eu-west-1", { AWS_REGION: "us-east-1" }, "us-west-2")).toEqual({
      region: "eu-west-1",
      from: "flag",
    });
    expect(selectRegion(undefined, { AWS_REGION: "us-east-1", AWS_DEFAULT_REGION: "us-east-2" }, null).from).toBe(
      "AWS_REGION",
    );
    expect(selectRegion(undefined, { AWS_DEFAULT_REGION: "us-east-2" }, "us-west-2").from).toBe("AWS_DEFAULT_REGION");
    expect(selectRegion(undefined, {}, "us-west-2")).toEqual({ region: "us-west-2", from: "profile" });
    expect(code(() => selectRegion(undefined, {}, null))?.code).toBe("REGION_MISSING");
    expect(code(() => selectRegion("us-east-1.example.test", {}, null))?.code).toBe("REGION_INVALID");
  });
});

describe("the scope gate", () => {
  it("refuses an unattended run without a stated account and partition, and an incomplete pair", () => {
    expect(code(() => checkScopeInputs(false, null))?.code).toBe("SCOPE_UNPINNED");
    expect(code(() => checkScopeInputs(true, null))).toBeNull();
    expect(code(() => checkScopeInputs(false, { account: "000000000001", partition: "aws" }))).toBeNull();
    expect(expectedScope(undefined, undefined)).toBeNull();
    for (const [account, partition] of [
      ["000000000001", undefined],
      [undefined, "aws"],
      ["12", "aws"],
      ["000000000001", "aws-iso"],
    ] as const)
      expect(code(() => expectedScope(account, partition))?.code).toBe("EXPECTED_SCOPE_INCOMPLETE");
  });

  const identity: Identity = {
    account: "000000000001",
    partition: "aws",
    arn: "arn:aws:iam::000000000001:user/fixture",
    userId: "AIDAFIXTUREUSER0001",
    principal: "arn:aws:iam::000000000001:user/fixture",
    kind: "iam-user",
  };

  function session(overrides: Partial<SessionInput> = {}) {
    const calls: string[] = [];
    const lifetime = new AbortController();
    const broker = {
      signal: lifetime.signal,
      load: vi.fn(() => calls.push("load")),
      discover: vi.fn(() => {
        calls.push("discover");
        return Promise.resolve(identity);
      }),
      bind: vi.fn((account: string) => {
        calls.push(`bind ${account}`);
        return Promise.resolve(identity);
      }),
      acknowledge: vi.fn(() => calls.push("acknowledge")),
      close: vi.fn(() => {
        lifetime.abort();
        calls.push("close");
      }),
    };
    const run = vi.fn<Runner>((_file, argv) => {
      calls.push(argv.slice(0, 2).join(" "));
      if (argv[1] === "get")
        return Promise.resolve({ code: 1, stdout: Buffer.alloc(0), overflow: false, timedOut: false });
      return Promise.resolve({ code: 0, stdout: json(longTerm), overflow: false, timedOut: false });
    });
    const input: SessionInput = {
      source: { cli: "aws", run, env: { AWS_REGION: "us-east-1" }, timeoutMs: 1000 },
      flags: {},
      interactive: true,
      manifest: productionManifest,
      manifestSha256: productionArtifacts().manifest.sha256,
      command: "post-quantum",
      now: () => now,
      broker: () => broker as unknown as Broker,
      acknowledge: () => Promise.resolve(true),
      sleep: () => new Promise(() => undefined),
      ...overrides,
    };
    return { input, calls, broker, run };
  }

  it("refuses an unattended unpinned run before the CLI runs or any send", async () => {
    const { input, calls } = session({ interactive: false });
    await expect(openSession(input)).rejects.toMatchObject({ code: "SCOPE_UNPINNED" });
    expect(calls).toEqual([]);
  });

  it("binds a pinned run without a prompt and refuses a Region outside the stated partition", async () => {
    const acknowledge = vi.fn(() => Promise.resolve(true));
    const pinned = session({
      interactive: false,
      acknowledge,
      flags: { expectAccount: "000000000001", expectPartition: "aws" },
    });
    await expect(openSession(pinned.input)).resolves.toMatchObject({ identity });
    expect(pinned.calls).toEqual(["configure export-credentials", "load", "bind 000000000001", "acknowledge"]);
    expect(acknowledge).not.toHaveBeenCalled();
    const gov = session({ flags: { expectAccount: "000000000001", expectPartition: "aws-us-gov" } });
    await expect(openSession(gov.input)).rejects.toMatchObject({ code: "EXPECTED_PARTITION_MISMATCH" });
    expect(gov.calls).toEqual([]);
  });

  it("shows the discovered scope with the manifest before inventory, and stops when it is declined or unanswered", async () => {
    const shown = vi.fn(() => Promise.resolve(true));
    const confirmed = session({ acknowledge: shown });
    await openSession(confirmed.input);
    expect(confirmed.calls).toEqual([
      "configure export-credentials",
      "load",
      "discover",
      `bind ${identity.account}`,
      "acknowledge",
    ]);
    expect(shown).toHaveBeenCalledWith(
      expect.objectContaining({
        identity,
        manifestSha256: productionArtifacts().manifest.sha256,
        attempts: 100,
        operations: expect.arrayContaining(["pq.elbv2.load-balancers", "pq.cloudfront.distributions"]),
      }),
      expect.any(AbortSignal),
    );
    const declined = session({ acknowledge: () => Promise.resolve(false) });
    await expect(openSession(declined.input)).rejects.toMatchObject({ code: "SCOPE_DECLINED" });
    expect(declined.calls).toEqual(["configure export-credentials", "load", "discover", "close"]);
    const unanswered = session({ acknowledge: () => new Promise(() => undefined), sleep: () => Promise.resolve() });
    await expect(openSession(unanswered.input)).rejects.toMatchObject({ code: "SCOPE_DECLINED" });
    expect(unanswered.calls).not.toContain("acknowledge");
  });

  it("offers the MFA retry only to a long-term key with a configured device, and refuses a source naming another account", async () => {
    const withDevice = session({ command: "try", code: () => Promise.resolve("975310") });
    withDevice.run.mockImplementation((_file, argv) =>
      Promise.resolve({
        code: 0,
        stdout: argv[1] === "get" ? Buffer.from("arn:aws:iam::000000000001:mfa/fixture\n") : json(longTerm),
        overflow: false,
        timedOut: false,
      }),
    );
    await openSession(withDevice.input);
    expect(withDevice.broker.load).toHaveBeenCalledWith(
      expect.objectContaining({ accessKeyId: KEY }),
      expect.objectContaining({ serial: "arn:aws:iam::000000000001:mfa/fixture" }),
    );
    const temporarySource = session({ code: () => Promise.resolve("975310") });
    temporarySource.run.mockImplementation(() =>
      Promise.resolve({ code: 0, stdout: json(temporary), overflow: false, timedOut: false }),
    );
    await openSession(temporarySource.input);
    expect(temporarySource.broker.load).toHaveBeenCalledWith(expect.anything(), null);
    const other = session();
    other.run.mockImplementation(() =>
      Promise.resolve({
        code: 0,
        stdout: json({ ...temporary, AccountId: "000000000002" }),
        overflow: false,
        timedOut: false,
      }),
    );
    await expect(openSession(other.input)).rejects.toMatchObject({ code: "SOURCE_ACCOUNT_MISMATCH" });
    expect(other.calls).not.toContain("acknowledge");
  });

  it("closes the broker when discovery or the bind fails, so no credential stays loaded", async () => {
    const failing = session();
    failing.broker.discover.mockImplementation(() => {
      failing.calls.push("discover");
      return Promise.reject(new Error("IDENTITY_UNAVAILABLE"));
    });
    await expect(openSession(failing.input)).rejects.toThrow("IDENTITY_UNAVAILABLE");
    expect(failing.calls).toEqual(["configure export-credentials", "load", "discover", "close"]);
    const pinned = session({ flags: { expectAccount: "000000000001", expectPartition: "aws" } });
    pinned.broker.bind.mockImplementation(() => Promise.reject(new Error("EXPECTED_ACCOUNT_MISMATCH")));
    await expect(openSession(pinned.input)).rejects.toThrow("EXPECTED_ACCOUNT_MISMATCH");
    expect(pinned.calls.at(-1)).toBe("close");
  });

  it("reads no MFA device for a command the MFA read does not admit, or when an environment key won", async () => {
    const withDevice = (overrides: Partial<SessionInput>) => {
      const built = session({ code: () => Promise.resolve("975310"), ...overrides });
      built.run.mockImplementation((_file, argv) => {
        built.calls.push(argv.slice(0, 3).join(" "));
        return Promise.resolve({
          code: 0,
          stdout: argv[1] === "get" ? Buffer.from("arn:aws:iam::000000000001:mfa/fixture\n") : json(longTerm),
          overflow: false,
          timedOut: false,
        });
      });
      return built;
    };
    const pq = withDevice({ command: "post-quantum" });
    await openSession(pq.input);
    expect(pq.calls).not.toContain("configure get mfa_serial");
    expect(pq.broker.load).toHaveBeenCalledWith(expect.anything(), null);
    const tryManifest = {
      ...productionManifest,
      operations: productionManifest.operations.map((operation) =>
        operation.phase === "inventory"
          ? { ...operation, commands: ["try" as const, "post-quantum" as const] }
          : operation,
      ),
    };
    const envKey = withDevice({ command: "try", manifest: tryManifest });
    envKey.input = {
      ...envKey.input,
      source: { ...envKey.input.source, env: { AWS_REGION: "us-east-1", AWS_ACCESS_KEY_ID: KEY } },
    };
    await openSession(envKey.input);
    expect(envKey.calls).not.toContain("configure get mfa_serial");
    const named = withDevice({ command: "try", manifest: tryManifest, flags: { profile: "work" } });
    await openSession(named.input);
    expect(named.calls).toContain("configure get mfa_serial");
  });

  it("cancels the confirmation timer once the person has answered", async () => {
    const signals: AbortSignal[] = [];
    const answered = session({
      sleep: (_ms, signal) => {
        signals.push(signal);
        return new Promise(() => undefined);
      },
    });
    await openSession(answered.input);
    expect(signals).toHaveLength(1);
    expect(signals[0]?.aborted).toBe(true);
  });

  it("cancels the confirmation prompt when its time runs out", async () => {
    const prompts: AbortSignal[] = [];
    const unanswered = session({
      acknowledge: (_display, signal) => {
        prompts.push(signal);
        return new Promise(() => undefined);
      },
      sleep: () => Promise.resolve(),
    });
    await expect(openSession(unanswered.input)).rejects.toMatchObject({ code: "SCOPE_DECLINED" });
    expect(prompts).toHaveLength(1);
    expect(prompts[0]?.aborted).toBe(true);
  });

  it("cancels a pending confirmation prompt and timer when the broker closes", async () => {
    const signals: AbortSignal[] = [];
    const brokerRef: { current: Broker | null } = { current: null };
    const closing = session({
      acknowledge: (_display, signal) => {
        signals.push(signal);
        return new Promise(() => undefined);
      },
      sleep: (_ms, signal) => {
        signals.push(signal);
        return new Promise<void>((resolve) => signal.addEventListener("abort", () => resolve(), { once: true }));
      },
    });
    const baseBroker = closing.input.broker;
    const pending = openSession({
      ...closing.input,
      broker(region) {
        const created = baseBroker(region);
        brokerRef.current = created;
        return created;
      },
    });
    await vi.waitFor(() => expect(signals).toHaveLength(2));
    expect(signals.every((signal) => !signal.aborted)).toBe(true);
    brokerRef.current?.close();
    await expect(pending).rejects.toMatchObject({ code: "SCOPE_DECLINED" });
    expect(signals.every((signal) => signal.aborted)).toBe(true);
  });
});

it.each([
  ["InvalidClientTokenId", "Renew the selected profile"],
  ["AccessDenied", "permission to assume the role"],
  [
    "AccessDenied: assumed-role/AWSReservedSSO_Audit/user cannot perform sts:AssumeRole",
    "permission to assume the role",
  ],
  ["The config profile (prod-sso) could not be found", "aws configure list-profiles"],
  ["AccessDenied: multi-factor authentication failed", "complete MFA"],
  ["The SSO session associated with this profile has expired", "aws sso login --profile team"],
  ["Error loading SSO Token", "aws sso login --profile team"],
  ["Token has expired and refresh failed", "aws sso login --profile team"],
  ["Error when retrieving credentials from custom-process:", "credential_process helper"],
  ["Error when retrieving credentials from custom-process: MFA AccessDenied", "credential_process helper"],
  ["Your session has expired. Please reauthenticate using 'aws login'.", "aws login --profile team"],
  ["Could not connect to the endpoint URL", "network, DNS"],
  ["Connect timeout on endpoint URL", "network, DNS"],
  ["Read timeout on endpoint URL", "network, DNS"],
  ["SSL validation failed", "HTTPS proxy"],
  ["Unable to locate credentials", "No AWS credentials"],
  ["SSO session has expired", "aws sso login --profile team"],
  ["Invalid choice", "Update AWS CLI v2"],
  ["Enter MFA code for role", "aws sts get-caller-identity --profile team"],
  ["EOF when reading a line", "MFA"],
  ["unknown", "Check your AWS CLI sign-in"],
  ["", "aws sts get-caller-identity --profile team"],
])("gives private AWS export advice for %s", (message, next) => {
  const advice = exportRemedy("team", Buffer.from(message + SECRET), new Error(SECRET));
  expect(advice).toContain(next);
  expect(advice).not.toContain(SECRET);
  expect(exportRemedy(null, Buffer.alloc(0), Object.assign(new Error(), { code: "ENOENT" }))).toContain(
    "Install AWS CLI v2",
  );
});
