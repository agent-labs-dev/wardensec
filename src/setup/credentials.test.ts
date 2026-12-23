import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  CREDENTIALS_PKG,
  classifyCredentialFailure,
  regionFrom,
  resolveSetupCredentials,
  SESSION_EXPIRES_ENV,
} from "./credentials.js";
import { TRUST_ROOT_ENV } from "./launcher-trust.js";

// The credential chain (setup). Two things must hold and both are load-bearing: the chain is the SDK's own and nothing
// else, and the credential itself never leaves this module.

const SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const KEY_ID = "ASIAIOSFODNN7EXAMPLE";

function chain(credential: Record<string, unknown>) {
  return vi.fn((pkg: string) => {
    expect(pkg).toBe(CREDENTIALS_PKG);
    return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve(credential) });
  });
}

const env = { AWS_REGION: "eu-central-1", AWS_PROFILE: "example-mfa" };

describe("regionFrom", () => {
  it("takes AWS_REGION, then AWS_DEFAULT_REGION, and refuses anything that is not a region", () => {
    expect(regionFrom({ AWS_REGION: "eu-central-1" })).toBe("eu-central-1");
    expect(regionFrom({ AWS_DEFAULT_REGION: "ap-northeast-1" })).toBe("ap-northeast-1");
    expect(regionFrom({ AWS_REGION: "eu-central-1" }, "ap-southeast-2")).toBe("ap-southeast-2");
    expect(regionFrom({})).toBeNull();
    expect(regionFrom({ AWS_REGION: "not a region" })).toBeNull();
    expect(regionFrom({ AWS_REGION: "US-WEST-1" })).toBeNull();
  });
});

describe("resolveSetupCredentials", () => {
  it("takes the chain under the name the image actually ships", async () => {
    // @aws-sdk/credential-provider-node exports `defaultProvider`. `fromNodeProviderChain` is the same function
    // under the name @aws-sdk/credential-providers re-exports it, and that package is not in the image: asking only
    // for the second refused every real session with a message about the image being wrong.
    const expiration = new Date("2026-09-12T14:52:00.000Z");
    const loader = vi.fn((pkg: string) => {
      expect(pkg).toBe(CREDENTIALS_PKG);
      return Promise.resolve({
        defaultProvider: () => () => Promise.resolve({ accessKeyId: KEY_ID, secretAccessKey: SECRET, expiration }),
      });
    });
    const outcome = await resolveSetupCredentials({ env, isTTY: true, loader });
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    expect(outcome.session.expiresAt).toEqual(expiration);
  });

  it("names both when the package has neither", async () => {
    const loader = vi.fn(() => Promise.resolve({ somethingElse: () => undefined }));
    const outcome = await resolveSetupCredentials({ env, isTTY: true, loader });
    expect(outcome.ok).toBe(false);
    if (outcome.ok) return;
    expect(outcome.failure.reason).toBe("chain-unavailable");
    expect(outcome.failure.message).toContain("defaultProvider");
  });

  it("asks the SDK's default chain and keeps only the expiry", async () => {
    const expiration = new Date("2026-09-12T14:52:00.000Z");
    const loader = chain({ accessKeyId: KEY_ID, secretAccessKey: SECRET, sessionToken: "tok", expiration });
    const outcome = await resolveSetupCredentials({ env, isTTY: true, loader });
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    expect(outcome.session).toEqual({
      expiresAt: expiration,
      recordedExpiry: null,
      profile: env.AWS_PROFILE,
      region: "eu-central-1",
    });
    // The whole returned value, serialised: no key id, no secret, no session token, no room for one.
    const serialised = JSON.stringify(outcome.session);
    expect(serialised).not.toContain(KEY_ID);
    expect(serialised).not.toContain(SECRET);
    expect(serialised).not.toContain("tok");
    expect(loader).toHaveBeenCalledTimes(1);
  });

  it("accepts an ISO expiry and reports no expiry as null rather than guessing one", async () => {
    const iso = await resolveSetupCredentials({
      env,
      isTTY: true,
      loader: chain({ accessKeyId: KEY_ID, expiration: "2026-09-12T14:52:00.000Z" }),
    });
    expect(iso.ok && iso.session.expiresAt?.toISOString()).toBe("2026-09-12T14:52:00.000Z");
    const none = await resolveSetupCredentials({ env, isTTY: true, loader: chain({ accessKeyId: KEY_ID }) });
    expect(none.ok && none.session.expiresAt).toBeNull();
    const bad = await resolveSetupCredentials({
      env,
      isTTY: true,
      loader: chain({ accessKeyId: KEY_ID, expiration: "soon" }),
    });
    expect(bad.ok && bad.session.expiresAt).toBeNull();
  });

  it("takes the launcher's word for the expiry of the session file it mounted, and only a well-formed time", async () => {
    const launched = (value: string) => ({ ...env, [SESSION_EXPIRES_ENV]: value });
    const told = await resolveSetupCredentials({
      env: launched("2026-09-12T14:52:00+00:00"),
      isTTY: false,
      loader: chain({ accessKeyId: KEY_ID }),
    });
    expect(told.ok && told.session.expiresAt?.toISOString()).toBe("2026-09-12T14:52:00.000Z");
    // When both report expiry, the shorter lifetime governs.
    const own = await resolveSetupCredentials({
      env: launched("2026-09-12T14:52:00+00:00"),
      isTTY: false,
      loader: chain({ accessKeyId: KEY_ID, expiration: new Date("2026-09-12T13:00:00.000Z") }),
    });
    expect(own.ok && own.session.expiresAt?.toISOString()).toBe("2026-09-12T13:00:00.000Z");
    const mountedFirst = await resolveSetupCredentials({
      env: launched("2026-09-12T14:52:00+00:00"),
      isTTY: false,
      loader: chain({ accessKeyId: KEY_ID, expiration: new Date("2026-09-12T15:00:00.000Z") }),
    });
    expect(mountedFirst.ok && mountedFirst.session.expiresAt?.toISOString()).toBe("2026-09-12T14:52:00.000Z");
    // A time the launcher read from the profile itself, because the AWS CLI exports none for its static token.
    const noted = await resolveSetupCredentials({
      env: launched("profile-file:2026-09-12T14:52:00Z"),
      isTTY: false,
      loader: chain({ accessKeyId: KEY_ID, sessionToken: "t" }),
    });
    // Shown, never acted on: a time a tool wrote into the profile may be stale, so no expiry is taken from it.
    expect(noted.ok && noted.session.expiresAt).toBeNull();
    expect(noted.ok && noted.session.recordedExpiry?.toISOString()).toBe("2026-09-12T14:52:00.000Z");
    expect(told.ok && told.session.recordedExpiry).toBeNull();
    const ownWins = await resolveSetupCredentials({
      env: launched("profile-file:2026-09-12T14:52:00Z"),
      isTTY: false,
      loader: chain({ accessKeyId: KEY_ID, expiration: new Date("2026-09-12T13:00:00.000Z") }),
    });
    expect(ownWins.ok && ownWins.session.expiresAt?.toISOString()).toBe("2026-09-12T13:00:00.000Z");
    expect(ownWins.ok && ownWins.session.recordedExpiry).toBeNull();
    for (const bad of [
      "unknown",
      "soon",
      "2026-09-12",
      "2026-13-40T99:99:99Z",
      "",
      "profile-file:soon",
      "profile-file:",
      "profile-file:-2026-09-12T14:52:00Z",
      "profile-file:profile-file:2026-09-12T14:52:00Z",
      "file:2026-09-12T14:52:00Z",
    ]) {
      const r = await resolveSetupCredentials({
        env: launched(bad),
        isTTY: false,
        loader: chain({ accessKeyId: KEY_ID }),
      });
      expect(r.ok && r.session.expiresAt, bad).toBeNull();
      expect(r.ok && r.session.recordedExpiry, bad).toBeNull();
    }
  });

  it("refuses without a region rather than picking one", async () => {
    const loader = chain({ accessKeyId: KEY_ID });
    const outcome = await resolveSetupCredentials({ env: { AWS_PROFILE: "p" }, isTTY: true, loader });
    expect(outcome.ok).toBe(false);
    if (outcome.ok) return;
    expect(outcome.failure.reason).toBe("no-region");
    expect(outcome.failure.message).toContain("will not guess");
    // And it did not even ask the chain: a region is decided before a credential is touched.
    expect(loader).not.toHaveBeenCalled();
  });

  it("does not hang on an MFA prompt with no terminal: it says what the prompt is waiting for", async () => {
    const loader = vi.fn(() =>
      Promise.resolve({ fromNodeProviderChain: () => () => new Promise<never>(() => undefined) }),
    );
    const outcome = await resolveSetupCredentials({ env, isTTY: false, loader, timeoutMs: 20 });
    expect(outcome.ok).toBe(false);
    if (outcome.ok) return;
    expect(outcome.failure.reason).toBe("needs-terminal");
    expect(outcome.failure.message).toContain("mfa_serial");
    expect(outcome.failure.message).toContain("Re-run with `-it`");
  });

  it("waits for the human when there is a terminal", async () => {
    let release: (c: Record<string, unknown>) => void = () => undefined;
    const loader = vi.fn(() =>
      Promise.resolve({
        fromNodeProviderChain: () => () =>
          new Promise<Record<string, unknown>>((resolve) => {
            release = resolve;
          }),
      }),
    );
    const pending = resolveSetupCredentials({ env, isTTY: true, loader, timeoutMs: 5 });
    await new Promise((r) => setTimeout(r, 30));
    release({ accessKeyId: KEY_ID });
    const outcome = await pending;
    expect(outcome.ok).toBe(true);
  });
});

describe("classifyCredentialFailure", () => {
  const ctx = { profile: "example-mfa", isTTY: true, timeoutMs: 10_000 };

  it("sends a stale SSO token to the host, with the command, and opens no browser", () => {
    for (const e of [
      Object.assign(new Error("token expired"), { name: "SSOTokenProviderFailure" }),
      new Error("The SSO session associated with this profile has expired. Please run aws sso login."),
    ]) {
      const failure = classifyCredentialFailure(e, ctx);
      expect(failure.reason).toBe("sso-expired");
      expect(failure.message).toContain("aws sso login --profile example-mfa");
      expect(failure.message).toContain("it will not open one");
    }
  });

  it("says where a missing session is looked for, without naming a file it read", () => {
    const failure = classifyCredentialFailure(
      Object.assign(new Error("Could not load credentials"), { name: "CredentialsProviderError" }),
      ctx,
    );
    expect(failure.reason).toBe("no-session");
    expect(failure.message).toContain("reads no credential file of its own");
    expect(failure.message).toContain("-e AWS_PROFILE");
  });

  it("under the launcher, says its session export failed and names export-credentials, never a ~/.aws mount", async () => {
    const outcome = await resolveSetupCredentials({
      env: { ...env, [TRUST_ROOT_ENV]: `1:${"a".repeat(64)}` },
      isTTY: false,
      loader: vi.fn(() =>
        Promise.resolve({
          fromNodeProviderChain: () => () =>
            Promise.reject(
              Object.assign(new Error("Could not load credentials"), { name: "CredentialsProviderError" }),
            ),
        }),
      ),
    });
    expect(outcome.ok).toBe(false);
    if (outcome.ok) return;
    expect(outcome.failure.reason).toBe("no-session");
    expect(outcome.failure.message).toContain("launcher");
    expect(outcome.failure.message).toContain("aws configure export-credentials --format env");
    // Inside the container AWS_PROFILE is the launcher's own session profile, never the caller's.
    expect(outcome.failure.message).not.toContain("example-mfa");
    expect(outcome.failure.message).not.toContain("-v ");
    expect(outcome.failure.message).not.toContain("/home/nonroot");
    expect(outcome.failure.message).toContain("never sees ~/.aws");
  });

  it("says an absent chain is an image problem, not the operator's AWS setup", async () => {
    const outcome = await resolveSetupCredentials({
      env,
      isTTY: true,
      loader: vi.fn(() => Promise.reject(new Error("Cannot find module"))),
    });
    expect(outcome.ok).toBe(false);
    if (outcome.ok) return;
    expect(outcome.failure.reason).toBe("chain-unavailable");
    expect(outcome.failure.message).toContain("image problem, not a problem with your AWS setup");
    expect(outcome.failure.message).toContain("/opt/wardensec");
  });

  it("repeats an error it does not recognize rather than inventing an instruction", () => {
    const failure = classifyCredentialFailure(Object.assign(new Error("kaput"), { name: "WeirdError" }), ctx);
    expect(failure.reason).toBe("unresolved");
    expect(failure.message).toContain("WeirdError");
    expect(failure.message).toContain("kaput");
    expect(failure.message).toContain("Nothing has been read");
  });
});

describe("what this module may contain at all", () => {
  it("resolves signing material through the SDK without parsing a credential file", () => {
    // Comments are stripped first: the module's promise is written down in them ("never parses ~/.aws/credentials"),
    // and a test that forbade the words would forbid stating the promise. What is checked is the code.
    const code = readFileSync(fileURLToPath(new URL("credentials.ts", import.meta.url)), "utf8")
      .split("\n")
      .filter((line) => !line.trim().startsWith("//"))
      .join("\n");
    for (const forbidden of [
      "readFileSync",
      "readFile",
      "credentials.ini",
      ".aws/credentials",
      "AWS_SECRET_ACCESS_KEY=",
    ]) {
      expect(code, forbidden).not.toContain(forbidden);
    }
    // What it does hold: one package, resolved through the injectable loader, and one field taken off the result.
    expect(code).toContain("fromNodeProviderChain");
    expect(code).toContain("const { expiration } = credential");
  });

  it("loads one package, and that package is in deps.allowlist", () => {
    // The setup tree resolves its own node_modules, but every package in the image is still reviewed in one place.
    const allowlist = readFileSync(fileURLToPath(new URL("../../deps.allowlist", import.meta.url)), "utf8")
      .split("\n")
      .map((line) => line.trim());
    expect(allowlist.some((line) => line.startsWith(`${CREDENTIALS_PKG}@`))).toBe(true);
  });
});

it("keeps launcher recovery on the host for a missing Region and a timed out session", async () => {
  const launched = { [TRUST_ROOT_ENV]: `1:${"a".repeat(64)}` };
  const loader = () => Promise.resolve({ fromNodeProviderChain: () => () => new Promise<never>(() => undefined) });
  for (const [region, action] of [
    [undefined, "export AWS_REGION="],
    ["us-east-1", "terminal"],
  ] as const) {
    const outcome = await resolveSetupCredentials({
      env: { ...launched, AWS_REGION: region },
      isTTY: false,
      timeoutMs: 10,
      loader,
    });
    if (outcome.ok) throw new Error("unexpected session");
    expect(outcome.failure.message).toContain(action);
    expect(outcome.failure.message).not.toMatch(/-it|-v "|-e AWS_/);
  }
});
