import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { LAUNCHER_SETUP_TABLE } from "../../tools/setup-cmd.js";
import { SETUP_ENTRY } from "../cli/mode.js";
import { ADMIN_TREE_WORDS } from "../cli/words.js";
import { A, B, ROOT2, hex as stockedHex, release as stockedRelease } from "../gate/__fixtures__/stocked.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { MANIFEST } from "../install/__fixtures__/estate.js";
import { journalSdk } from "../install/__fixtures__/window-journal-sdk.js";
import { CAPABILITIES_FILE } from "../install/bundle.js";
import { type CapabilityManifestBody, capabilitiesSha256 } from "../model/capabilities.js";
import { ExitCode } from "../model/exit.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { builtInRootBytes } from "../release/builtin-root.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import { jsonAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { missingStackError, SDK_ACCOUNT, sdkLoader } from "./__fixtures__/sdk.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { CREDENTIALS_PKG } from "./credentials.js";
import {
  capabilitiesFileOf,
  capabilitiesShaOfFile,
  printable,
  releaseTrustOfDeps,
  SETUP_COMMANDS,
  type SetupDeps,
  setupDispatch,
} from "./dispatch.js";
import { EDGE_DOOR_ACTIONS, EDGE_STACK } from "./edge-door.js";
import { launcherTrustLines, readLauncherTrust, TRUST_ROOT_ENV, type TrustIo } from "./launcher-trust.js";
import { ORG_DOOR, ORG_READ_DOOR, ORG_STACK } from "./org/door.js";
import { setupBundleDir, setupBundlePaths } from "./rows.js";
import { sessionCard } from "./session-card.js";

// What `warden setup` does: refuse the wrong context, resolve the operator's own session, say who AWS says they are,
// and then walk the act catalogue against a read of the estate. Every AWS answer arrives through the injected loader,
// so the suite is hermetic and the door is the real one.

const ARN = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin/you@example.com";
const ACCOUNT = "123456789012";

function harness(over: Partial<SetupDeps> = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: "eu-central-1", AWS_PROFILE: "example-mfa" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: true,
    now: () => Date.parse("2026-09-12T11:11:00.000Z"),
    loader: loaderFor({ expiration: new Date("2026-09-12T14:52:00.000Z") }),
    ...over,
  };
  return { deps, text: () => out.join(""), errors: () => err.join("") };
}

// One loader answering both packages setup mode loads: the credential chain and the STS client. Any other package
// is a failure, because asking for one would mean a capability nobody declared.
function loaderFor(credential: Record<string, unknown>, identity: Record<string, unknown> = {}) {
  return vi.fn((pkg: string) => {
    if (pkg === CREDENTIALS_PKG) {
      return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve(credential) });
    }
    if (pkg === "@aws-sdk/client-sts") {
      class GetCallerIdentityCommand {
        constructor(readonly input: unknown) {}
      }
      class STSClient {
        send() {
          return Promise.resolve({ Arn: ARN, Account: ACCOUNT, ...identity });
        }
      }
      return Promise.resolve({ STSClient, GetCallerIdentityCommand });
    }
    return Promise.reject(new Error(`setup mode asked for ${pkg}`));
  });
}

describe("warden setup", () => {
  // `warden setup` with no subcommand is the WALK (src/setup/interactive.ts), which reads the estate and needs the
  // operator's answers; `whoami` is the session card on its own, which is what these four are about.
  it("prints the session card: who AWS says you are, and when it runs out", async () => {
    const h = harness();
    expect(await setupDispatch(["setup", "whoami"], h.deps)).toBe(0);
    const text = h.text();
    const lines = text.trimEnd().split("\n");
    expect(lines.length).toBeLessThanOrEqual(8);
    expect(lines.at(-1)).toMatch(/^warden .*setup answers/);
    expect(text.split(ARN)).toHaveLength(2);
    expect(text).not.toContain("A02");
    expect(text).toContain(ARN);
    expect(text).toContain(ACCOUNT);
    expect(text).toContain("eu-central-1");
    expect(text).toContain('profile "example-mfa"');
    expect(text).toContain("14:52 UTC — in 3 h 41 min");
    expect(text).toContain("Nothing has been answered yet");
  });

  it("ends a saved ECS session summary with the plan command", async () => {
    const dir = makeTempDir("wd-whoami-");
    writeFileSync(join(dir, "hosting.json"), JSON.stringify({ v: 1, hosting: "ecs" }));
    writeFileSync(
      join(dir, "answers.json"),
      JSON.stringify({
        v: 3,
        hosting: "ecs",
        region: "eu-central-1",
        zone: "security.example.com",
        whereDnsLives: "elsewhere",
        firstOperatorEmail: "ops@example.com",
        stateRetentionDays: "30",
        watchScope: "this-account",
      }),
    );
    const h = harness();
    expect(await setupDispatch(["setup", "whoami", "--journal", dir], h.deps), h.errors()).toBe(0);
    const lines = h.text().trimEnd().split("\n");
    expect(lines.length).toBeLessThanOrEqual(8);
    expect(h.text()).toContain("Your answers are on file.");
    expect(lines.at(-1)).toMatch(/^warden .*setup plan/);
  });

  it("says MFA is unknown rather than claiming it, because AWS does not tell a caller", async () => {
    const h = harness();
    await setupDispatch(["setup", "whoami"], h.deps);
    expect(h.text()).toContain("MFA         unknown");
    expect(h.text()).toContain("AWS does not tell a caller");
  });

  it("says a long-lived key has no expiry rather than inventing one", async () => {
    const h = harness({ loader: loaderFor({}, { Arn: "arn:aws:iam::123456789012:user/ops" }) });
    expect(await setupDispatch(["setup", "whoami"], h.deps)).toBe(0);
    expect(h.text()).toContain("never — this is a long-lived key, not a session");
  });

  it("never calls a role session long-lived: it shows the launcher's expiry, or says the expiry did not arrive", async () => {
    // The launcher's mounted session file carries no expiry the SDK can read; the launcher says it beside the file.
    const told = harness({
      loader: loaderFor({}),
      env: {
        AWS_REGION: "eu-central-1",
        [TRUST_ROOT_ENV]: `1:${"a".repeat(64)}`,
        WARDEN_SESSION_EXPIRES: "2026-09-12T12:11:00+00:00",
      },
    });
    expect(await setupDispatch(["setup", "whoami"], told.deps)).toBe(0);
    expect(told.text()).toContain("12:11 UTC — in 1 h");
    expect(told.text()).not.toContain("long-lived");
    // An assumed-role ARN is a session whatever the chain could say of its expiry.
    const role = harness({ loader: loaderFor({}) });
    expect(await setupDispatch(["setup", "whoami"], role.deps)).toBe(0);
    expect(role.text()).not.toContain("long-lived");
    expect(role.text()).toContain("unknown — this is a session");
    // The launcher held a session token and no expiry for it, from the AWS CLI or the profile.
    const unknown = harness({
      loader: loaderFor({}, { Arn: "arn:aws:iam::123456789012:user/ops" }),
      env: {
        AWS_REGION: "eu-central-1",
        [TRUST_ROOT_ENV]: `1:${"a".repeat(64)}`,
        WARDEN_SESSION_EXPIRES: "unknown",
      },
    });
    expect(await setupDispatch(["setup", "whoami"], unknown.deps)).toBe(0);
    expect(unknown.text()).not.toContain("long-lived");
    expect(unknown.text().replace(/\n +/g, " ")).toContain(
      "expires     unknown — the AWS CLI exports none for this session token, and the profile records none Warden",
    );
    expect(unknown.text()).not.toContain("did not reach setup");
    expect(unknown.text()).toContain("MFA         only if a device code was given");
    // A marked token whose time setup cannot read is still a session token, never a long-lived key.
    const odd = harness({
      loader: loaderFor({}, { Arn: "arn:aws:iam::123456789012:user/ops" }),
      env: { AWS_REGION: "eu-central-1", WARDEN_SESSION_EXPIRES: "profile-file:2029-05-06T07:08:09" },
    });
    expect(await setupDispatch(["setup", "whoami"], odd.deps)).toBe(0);
    expect(odd.text()).toContain("expires     unknown — the AWS CLI exports none for this session token");
    expect(odd.text()).toContain("MFA         only if a device code was given");
    expect(odd.text()).not.toContain("long-lived");
  });

  it("distinguishes stale profile metadata from a working session", async () => {
    const h = harness({
      loader: loaderFor({}, { Arn: "arn:aws:iam::123456789012:user/ops" }),
      env: {
        AWS_REGION: "eu-central-1",
        [TRUST_ROOT_ENV]: `1:${"a".repeat(64)}`,
        WARDEN_SESSION_EXPIRES: "profile-file:2026-09-12T12:11:00+00:00",
      },
    });
    expect(await setupDispatch(["setup", "whoami"], h.deps)).toBe(0);
    expect(h.text()).toContain("expires     12:11 UTC — in 1 h 0 min, recorded in the profile");
    expect(h.text()).toContain("MFA         only if a device code was given");
    expect(h.text()).not.toMatch(/^! /m);
    const past = harness({
      loader: loaderFor({}, { Arn: "arn:aws:iam::123456789012:user/ops" }),
      env: {
        AWS_REGION: "eu-central-1",
        [TRUST_ROOT_ENV]: `1:${"a".repeat(64)}`,
        AWS_PROFILE: "warden-session",
        WARDEN_SOURCE_PROFILE: "example-sso",
        WARDEN_SESSION_EXPIRES: "profile-file:2026-09-12T11:10:00Z",
      },
    });
    expect(await setupDispatch(["setup", "whoami"], past.deps)).toBe(0);
    expect(past.text().replace(/\s+/g, " ")).toContain("AWS verified this session; the profile expiry note is stale");
    expect(past.text()).toContain('profile "example-sso"');
    expect(past.text()).not.toContain("warden-session");
    expect(past.text()).not.toContain("Session may be expired");
    expect(past.text()).not.toContain("a time already past");
    // The AWS CLI's own time carries no such note.
    const cli = harness({
      loader: loaderFor({}, { Arn: "arn:aws:iam::123456789012:user/ops" }),
      env: {
        AWS_REGION: "eu-central-1",
        [TRUST_ROOT_ENV]: `1:${"a".repeat(64)}`,
        WARDEN_SESSION_EXPIRES: "2026-09-12T12:11:00+00:00",
      },
    });
    expect(await setupDispatch(["setup", "whoami"], cli.deps)).toBe(0);
    expect(cli.text()).toContain("12:11 UTC — in 1 h 0 min\n");
    expect(cli.text()).not.toContain("recorded in the profile");
  });

  it("reports the expiry of the credentials in use", async () => {
    const user = "arn:aws:iam::123456789012:user/ops";
    const future = harness({
      loader: loaderFor({ expiration: new Date("2026-09-13T12:11:00Z") }, { Arn: user }),
      env: { AWS_REGION: "eu-central-1", WARDEN_SESSION_EXPIRES: "profile-file:2026-09-12T00:00:00Z" },
    });
    expect(await setupDispatch(["setup", "whoami"], future.deps)).toBe(0);
    expect(future.text()).toContain("2026-09-13 12:11 UTC");
    expect(future.text()).not.toContain("already past");
    const expired = harness({ loader: loaderFor({ expiration: new Date("2026-09-12T10:00:00Z") }, { Arn: user }) });
    expect(await setupDispatch(["setup", "whoami"], expired.deps)).toBe(0);
    expect(expired.text()).toContain("10:00 UTC — already past");
  });

  it("says what MFA can be known for the caller's kind of credential: user session, role, long-lived key", async () => {
    const user = "arn:aws:iam::123456789012:user/ops";
    // An IAM user's credential with an expiry is a session token minted by sts get-session-token.
    const token = harness({ loader: loaderFor({ expiration: new Date("2026-09-12T14:52:00.000Z") }, { Arn: user }) });
    expect(await setupDispatch(["setup", "whoami"], token.deps)).toBe(0);
    expect(token.text().replace(/\n +/g, " ")).toContain(
      "MFA         only if a device code was given when this session token was minted, which AWS does not show",
    );
    expect(token.text()).not.toContain("the role you assumed");
    // The launcher measured no token: a long-lived key. Without the launcher, nothing told the two apart.
    const launched = { AWS_REGION: "eu-central-1", [TRUST_ROOT_ENV]: `1:${"a".repeat(64)}` };
    const key = harness({ loader: loaderFor({}, { Arn: user }), env: launched });
    expect(await setupDispatch(["setup", "whoami"], key.deps)).toBe(0);
    expect(key.text()).toContain("MFA         none: a long-lived key carries no MFA");
    const bare = harness({ loader: loaderFor({}, { Arn: user }) });
    expect(await setupDispatch(["setup", "whoami"], bare.deps)).toBe(0);
    expect(bare.text()).toContain("MFA         none if this is a long-lived key; a session token whose expiry");
    const root = harness({ loader: loaderFor({}, { Arn: "arn:aws:iam::123456789012:root" }), env: launched });
    expect(await setupDispatch(["setup", "whoami"], root.deps)).toBe(0);
    expect(root.text()).toContain("MFA         none: a long-lived key carries no MFA");
    const fed = harness({ loader: loaderFor({}, { Arn: "arn:aws:sts::123456789012:federated-user/ops" }) });
    expect(await setupDispatch(["setup", "whoami"], fed.deps)).toBe(0);
    expect(fed.text()).toContain(
      "MFA         none: sts get-federation-token, which made this federated user's session",
    );
    expect(fed.text()).not.toContain("the role you assumed");
    const role = harness();
    expect(await setupDispatch(["setup", "whoami"], role.deps)).toBe(0);
    expect(role.text()).toContain("MFA         unknown");
    expect(role.text()).toContain("trust");
    expect(role.text()).not.toContain("long-lived key carries");
  });

  it("explains the installer role and where its audit identity comes from on the full walk card", () => {
    const card = sessionCard({
      arn: ARN,
      account: ACCOUNT,
      columns: 80,
      env: {},
      now: 0,
      session: { profile: null, expiresAt: null, recordedExpiry: null, region: "eu-central-1" },
    }).replace(/\s+/g, " ");
    expect(card).toContain("this uses YOUR AWS session. Warden never stores it.");
    expect(card).toContain(
      "Your AWS session starts setup. CloudTrail records the caller, including the role used for delegated calls.",
    );
    expect(card).not.toMatch(/created BY YOU|CloudTrail records your name on every call/i);
    expect(card).toContain(
      "After the base foundation seals the release store, the launcher can assume Wardensec-Installer.",
    );
    expect(card).toContain("It uses part of the caller ARN as the source identity for that session.");
    expect(card).toContain("Approved setup can use your session to assume a scoped deployment role.");
    expect(card).not.toContain("Warden will never, in this mode or any other");
  });

  it("refuses in a cluster before it touches a credential", async () => {
    const loader = vi.fn(() => Promise.reject(new Error("must not be asked")));
    const h = harness({ env: { KUBERNETES_SERVICE_HOST: "10.100.0.1", AWS_REGION: "eu-central-1" }, loader });
    expect(await setupDispatch(["setup"], h.deps)).toBe(64);
    expect(h.errors()).toContain("will not create anything");
    expect(loader).not.toHaveBeenCalled();
    expect(h.text()).toBe("");
  });

  const failPrompt = (): never => {
    throw new Error("setup asked for answers before checking the session");
  };

  it("stops with exit 64 and no card when there is no usable session", async () => {
    const h = harness({
      prompt: failPrompt,
      loader: vi.fn((pkg: string) => {
        if (pkg === CREDENTIALS_PKG) {
          return Promise.resolve({
            fromNodeProviderChain: () => () =>
              Promise.reject(Object.assign(new Error("no creds"), { name: "CredentialsProviderError" })),
          });
        }
        return Promise.reject(new Error(`asked for ${pkg}`));
      }),
    });
    expect(await setupDispatch(["setup"], h.deps)).toBe(64);
    expect(h.errors()).toContain("found no credentials");
    expect(h.text()).toBe("");
  });

  it("refuses to pick a region", async () => {
    const h = harness({ env: { AWS_PROFILE: "p" }, prompt: failPrompt });
    expect(await setupDispatch(["setup"], h.deps)).toBe(64);
    expect(h.errors()).toContain("will not guess");
    expect(
      await setupDispatch(["setup", "whoami", "--region", "eu-central-1"], harness({ env: { AWS_PROFILE: "p" } }).deps),
    ).toBe(0);
  });

  it("tells an expired session apart from a denial, and neither from a network fault", async () => {
    const stsFails = (name: string, status: number | null) =>
      vi.fn((pkg: string) => {
        if (pkg === CREDENTIALS_PKG) {
          return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve({}) });
        }
        class GetCallerIdentityCommand {
          constructor(readonly input: unknown) {}
        }
        class STSClient {
          send() {
            return Promise.reject(Object.assign(new Error(name), { name, $metadata: { httpStatusCode: status } }));
          }
        }
        return Promise.resolve({ STSClient, GetCallerIdentityCommand });
      });

    const expired = harness({ prompt: failPrompt, loader: stsFails("ExpiredToken", 403) });
    expect(await setupDispatch(["setup"], expired.deps)).toBe(64);
    expect(expired.errors()).toContain("SESSION_EXPIRED: The AWS session expired before it could identify");
    expect(expired.errors().replace(/\s+/g, " ")).toContain("aws sso login --profile example-mfa");

    const denied = harness({ prompt: failPrompt, loader: stsFails("AccessDenied", 403) });
    expect(await setupDispatch(["setup"], denied.deps)).toBe(64);
    expect(denied.errors()).toContain("SCP or a session policy");

    const network = harness({ prompt: failPrompt, loader: stsFails("ECONNREFUSED", null) });
    expect(await setupDispatch(["setup"], network.deps)).toBe(1);
    expect(network.errors()).toContain("could not reach AWS");
  });

  it("runs one command and says so when given another", async () => {
    const h = harness();
    expect(await setupDispatch(["run"], h.deps)).toBe(64);
    // The error and its help command are separate lines.
    expect(h.errors()).toBe(
      "USAGE: this entry point runs one command, `setup`; it was given `run`\nNext:\n  warden help setup\n",
    );
    const h2 = harness();
    expect(await setupDispatch(["setup", "plan", "A11"], h2.deps)).toBe(64);
    expect(h2.errors()).toContain("unknown argument `A11`");
    const h3 = harness();
    expect(await setupDispatch([], h3.deps)).toBe(64);
    expect(h3.errors()).toContain("it was given nothing");
  });

  it("lists alerts confirm in offline help and asks AWS nothing", async () => {
    const loader = vi.fn(() => Promise.reject(new Error("must not be asked")));
    const h = harness({ loader });
    expect(await setupDispatch(["setup", "--help"], h.deps)).toBe(0);
    expect(h.text()).toContain("alerts confirm");
    expect(h.text()).toContain("See https://wardensec.ai/install for the signed launcher and first-run command.");
    expect(h.text()).not.toContain("--root-sha256=<root-sha256>");
    expect(h.text()).toContain(`${SETUP_ENTRY} setup`);
    expect(h.text()).not.toContain("docker run");
    expect(loader).not.toHaveBeenCalled();
  });
});

describe("estate strings are printed as data", () => {
  it("strips control characters and caps the length", () => {
    expect(printable("arn:aws:sts::123456789012:assumed-role/r\u001b[31m/s")).toBe(
      "arn:aws:sts::123456789012:assumed-role/r?[31m/s",
    );
    expect(printable("a\u0000b\u007fc")).toBe("a?b?c");
    expect(printable("x".repeat(40), 10)).toBe(`${"x".repeat(10)}\u2026`);
  });

  it("keeps an ARN a role invented out of the terminal", async () => {
    const hostile = "arn:aws:sts::123456789012:assumed-role/\u001b]0;pwned\u0007evil/s";
    const h = harness({ loader: loaderFor({}, { Arn: hostile }) });
    await setupDispatch(["setup", "whoami"], h.deps);
    expect(h.text()).not.toContain("\u001b");
    expect(h.text()).not.toContain("\u0007");
    expect(h.text()).toContain("assumed-role/?]0;pwned?evil/s");
  });
});

// `--capabilities FILE` exists for a run from a checkout, where the image's copy beside the entry point does not
// exist. The hash it produces travels as ReviewedCapabilities on every launch link, so the file it reads has to be
// the file the operator named — a version of this that derived a directory and read the standard name out of it
// hashed `capabilities.json` for a `--capabilities release-capabilities.json`, which is a link claiming review of a
// manifest nobody passed.
describe("the capability manifest a run from a checkout names", () => {
  const write = (dir: string, file: string, body: unknown): string => {
    const path = join(dir, file);
    writeFileSync(path, JSON.stringify(body));
    return path;
  };

  it("hashes the file it was given, whatever the file is called", () => {
    const dir = makeTempDir("warden-capabilities-");
    try {
      // The standard name is there too, and holds a DIFFERENT manifest, so reading the wrong one is visible.
      const other: CapabilityManifestBody = { ...MANIFEST, release: "v0.0.0-other" };
      write(dir, CAPABILITIES_FILE, { ...other, sha256: capabilitiesSha256(other) });
      const named = write(dir, "release-capabilities.json", MANIFEST);
      expect(capabilitiesShaOfFile(named)).toBe(MANIFEST.sha256);
      expect(capabilitiesShaOfFile(named)).not.toBe(capabilitiesSha256(other));
      // The same file by a bare name, from a run whose working directory is the checkout.
      const here = process.cwd();
      try {
        process.chdir(dir);
        expect(capabilitiesShaOfFile("release-capabilities.json")).toBe(MANIFEST.sha256);
      } finally {
        process.chdir(here);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // THE HASH AND THE R3 ROW READ THE SAME PATH. They did not: this command read `--capabilities` and the checklist
  // read whatever sat beside the entry point, which from a checkout is a directory that has never held the file. So
  // a run that passed a manifest `npm run -s up` had just built, and put its hash in the journal and in every launch
  // link, still had R3 report "capabilities.json is missing beside the setup page's code" and send the operator off
  // to publish the release again. One resolution, used by both.
  it("gives the checklist the same file it hashed", () => {
    const dir = makeTempDir("warden-capabilities-");
    try {
      const named = write(dir, "release-capabilities.json", MANIFEST);
      expect(capabilitiesFileOf({ capabilities: named })).toBe(named);
      expect(capabilitiesShaOfFile(capabilitiesFileOf({ capabilities: named }))).toBe(MANIFEST.sha256);
      expect(setupBundlePaths({ dir: "/opt/wardensec/setup", capabilitiesFile: named }).capabilities).toEqual([named]);
      // Without the flag it is the standard name beside the entry point, which is where the image puts it.
      expect(capabilitiesFileOf({})).toBe(join(setupBundleDir(), CAPABILITIES_FILE));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a file that is not a capability manifest rather than hashing it into something", () => {
    const dir = makeTempDir("warden-capabilities-");
    try {
      expect(capabilitiesShaOfFile(join(dir, "absent.json"))).toBeNull();
      writeFileSync(join(dir, "not-json.json"), "{");
      expect(capabilitiesShaOfFile(join(dir, "not-json.json"))).toBeNull();
      // JSON, and of the right shape, but its own sha256 does not match its content.
      expect(capabilitiesShaOfFile(write(dir, "stale.json", { ...MANIFEST, release: "v9.9.9" }))).toBeNull();
      expect(capabilitiesShaOfFile(write(dir, "acts.json", { v: 1, acts: [] }))).toBeNull();
      // A directory carrying the standard name is not an answer either: the file named is the file read.
      expect(capabilitiesShaOfFile(dir)).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// Every command in the launcher's launch table reaches a setup entry that takes it, and the two
// admin trees whose readers are not in this release refuse there, reading nothing.
describe("the launcher's command table reaches the setup entry", () => {
  const fill = (argv: readonly string[]) =>
    argv.map((a) =>
      a === "<release>"
        ? "v1.2.3"
        : a === "<e-mail>"
          ? "a@example.com"
          : a === "<act12>"
            ? "0123456789ab"
            : a === "<token>"
              ? "ab".repeat(40)
              : a === "<hub-account-id>"
                ? "222222222222"
                : a === "<ou-id>"
                  ? "ou-ab12-cdefgh34"
                  : a,
    );

  it("names only commands the setup dispatch takes", () => {
    for (const [cmd, row] of Object.entries(LAUNCHER_SETUP_TABLE)) {
      expect(row.argv[0], cmd).toBe("setup");
      if (row.argv.length > 1) expect(SETUP_COMMANDS.has(row.argv[1] as string), cmd).toBe(true);
    }
  });

  it("parses every entry's argv: none is an unknown argument or the usage text", async () => {
    for (const [cmd, row] of Object.entries(LAUNCHER_SETUP_TABLE)) {
      if (row.argv.length === 1) continue; // the walk itself
      const h = harness({ isTTY: false });
      const argv = fill(row.argv);
      if (cmd === "uninstall") argv.push("--confirm-install", "abcdefgh");
      const code = await setupDispatch(argv, h.deps);
      expect(h.errors(), cmd).not.toContain("unknown argument");
      expect(h.errors(), cmd).not.toContain("usage:");
      expect([ExitCode.OK, ExitCode.FAILED, ExitCode.CONFIG_INVALID], cmd).toContain(code);
    }
  });

  it("parses the launcher's local probe for every setup route", async () => {
    for (const [command, row] of Object.entries(LAUNCHER_SETUP_TABLE)) {
      const h = harness({ isTTY: false });
      const result = await setupDispatch([...fill(row.argv), "--launcher-local-only"], h.deps);
      expect(result, command).not.toBe(ExitCode.USAGE);
      expect(h.errors(), command).not.toContain("unknown argument");
      expect(h.deps.loader, command).not.toHaveBeenCalled();
    }
  });

  it("requires a terminal for decoy creation before opening an AWS session", async () => {
    for (const args of [[], ["--launcher-local-only"]]) {
      const h = harness({ isTTY: false });
      expect(await setupDispatch(["setup", "embers", "create", ...args], h.deps)).toBe(1);
      expect(h.errors()).toContain("needs a terminal");
      expect(h.deps.loader).not.toHaveBeenCalled();
    }
    const bare = harness();
    expect(await setupDispatch(["setup", "embers"], bare.deps)).toBe(64);
    expect(bare.errors()).toContain("Use `warden embers create`");
  });

  it("allows the printed cluster cleanup and limits other removal recovery commands", async () => {
    const dir = makeTempDir("wd-removal-");
    const marker = join(dir, "removal-started");
    writeFileSync(marker, "2026-11-27T18:20:00.000Z");
    const probe = async (args: string[], allowed: boolean) => {
      const h = harness({ env: { WARDEN_JOURNAL_DIR: dir, AWS_REGION: "eu-central-1" } });
      const code = await setupDispatch(["setup", ...args, "--launcher-local-only"], h.deps);
      expect(code, args.join(" ") + h.errors()).toBe(allowed ? 79 : ExitCode.FAILED);
      expect(h.errors().includes("Removal in progress since"), args.join(" ")).toBe(!allowed);
      expect(h.deps.loader).not.toHaveBeenCalled();
      expect(existsSync(marker)).toBe(true);
    };
    for (const args of [
      ["recover", "--window"],
      ["eks-access-remove", "--plan-sha", "a".repeat(64)],
      ["defend", "undo", "--print", "abc123abc123"],
      ["reader", "--defend"],
    ])
      await probe(args, true);
    for (const args of [
      [],
      ["upgrade"],
      ["eks-access"],
      ["reader"],
      ["recover", "--clear-stale-window"],
      ["recover", "--window", "--yes"],
      ["defend", "on"],
      ["defend", "undo", "abc123abc123"],
      ["defend", "undo", "--print"],
      ["defend", "undo", "--print", "abc123abc123", "upgrade"],
    ])
      await probe(args, false);
  });

  it("refuses uninstall without a terminal before reading credentials", async () => {
    for (const [argv, words, code, over] of [
      [["setup", "uninstall"], ADMIN_TREE_WORDS.uninstallNeedsTerminal, 64, {}],
      [["setup", "uninstall"], ADMIN_TREE_WORDS.uninstallNeedsTerminal, 64, { isTTY: false }],
    ] as const) {
      const h = harness(over);
      expect(await setupDispatch([...argv], h.deps)).toBe(code);
      expect(h.errors()).toContain(words);
      expect(h.deps.loader).not.toHaveBeenCalled();
    }
  });
});

// (wiring audit 2, B5): `setup uninstall` with a terminal reaches the uninstall tree over setup's own readers. With no
// hub stack and no inventory to read it says "not read", asks nothing and removes nothing.
describe("setup uninstall reaches its tree", () => {
  it("reads the hub and the inventory through the session, and starts nothing it could not read", async () => {
    const { loader, calls } = sdkLoader({});
    const asked: string[] = [];
    const h = harness({
      loader,
      prompt: () => ({
        ask: (q: string) => {
          asked.push(q);
          return Promise.resolve("");
        },
        close: () => undefined,
      }),
    });
    expect(await setupDispatch(["setup", "uninstall"], h.deps)).toBe(1);
    expect(h.text()).toContain("Uninstall: not read.");
    expect(asked).toEqual([]);
    const pairs = calls.map((c) => `${c.service}:${c.action}`);
    expect(pairs).toContain("cloudformation:DescribeStacks");
    expect(pairs.filter((p) => /Delete|Put|Detach|Update/.test(p))).toEqual([]);
  });

  it("removes the installed-release pin once an uninstall finishes, and only then", async () => {
    const journal = makeTempDir("wd-uninstall-pin-");
    try {
      const pin = join(journal, "installer-release");
      const prompt = () => ({ ask: () => Promise.resolve(""), close: () => undefined });
      writeFileSync(pin, "v1.0.0\n");
      // Not read: nothing finished, so the pin stays.
      const unread = harness({ loader: sdkLoader({}).loader, prompt });
      expect(await setupDispatch(["setup", "uninstall", "--journal", journal], unread.deps)).toBe(65);
      expect(unread.errors()).toContain("UNINSTALL_NOT_READ");
      expect(unread.errors()).toContain("Stack reads incomplete");
      expect(unread.errors()).not.toContain("remain in place: none");
      expect(readFileSync(pin, "utf8")).toBe("v1.0.0\n");
      // An install that stopped before genesis, with nothing left in AWS: the uninstall is done.
      const sdk = sdkLoader({
        "cloudformation:DescribeStacks": ({ StackName }) => {
          throw missingStackError(StackName);
        },
      }).loader;
      const session = { accessKeyId: "ASIAEXAMPLE", secretAccessKey: "secret", sessionToken: "token" };
      const loader = (pkg: string) =>
        pkg === CREDENTIALS_PKG
          ? Promise.resolve({
              fromNodeProviderChain: () => () =>
                Promise.resolve({ ...session, expiration: new Date("2026-09-12T14:52:00.000Z") }),
            })
          : sdk(pkg);
      // The tag search answers an empty page; nothing else is asked of the signed transport.
      const h = harness({
        loader,
        prompt,
        awsTransport: () => Promise.resolve(jsonAnswer({ ResourceTagMappingList: [] })),
      });
      expect(
        await setupDispatch(["setup", "uninstall", "--stopped", "--journal", journal], h.deps),
        h.text() + h.errors(),
      ).toBe(0);
      expect(h.text()).toContain("Nothing to remove.");
      expect(existsSync(pin)).toBe(false);
    } finally {
      rmSync(journal, { recursive: true, force: true });
    }
  });

  it("puts the help for a usage error on its own line", async () => {
    for (const [argv, line] of [
      [["setup", "--bogus"], "USAGE: unknown argument `--bogus`\nNext:\n  warden help setup\n"],
      [["setup", "plan", "--bogus"], "USAGE: unknown argument `--bogus`\nNext:\n  warden help setup\n"],
      [["setup", "upgrade", "--bogus"], "USAGE: unknown argument `--bogus`\nNext:\n  warden help upgrade\n"],
      [
        ["setup", "--to", "latest"],
        "USAGE: --to needs a release name as warden releases lists it.\nNext:\n  warden help setup\n",
      ],
    ] as const) {
      const bad = harness();
      expect(await setupDispatch(argv, bad.deps), argv.join(" ")).toBe(64);
      expect(bad.errors()).toBe(line);
    }
  });

  it.each([{ args: [] }, { args: ["--wait"] }])(
    "reaches removal headlessly with an explicit install id (%j)",
    async ({ args }) => {
      const { loader } = sdkLoader({});
      const h = harness({ loader, isTTY: false });
      expect(await setupDispatch(["setup", "uninstall", ...args, "--confirm-install", "abcdefgh"], h.deps)).toBe(1);
      expect(h.errors()).not.toContain("needs a terminal");
      expect(h.text()).toContain("Uninstall: not read.");
    },
  );

  it("takes --wait on uninstall, and only there", async () => {
    const { loader } = sdkLoader({});
    const h = harness({
      loader,
      prompt: () => ({ ask: () => Promise.resolve(""), close: () => undefined }),
    });
    expect(await setupDispatch(["setup", "uninstall", "--wait"], h.deps)).toBe(1);
    expect(h.errors()).not.toContain("unknown argument");
    expect(h.text()).toContain("Uninstall: not read.");
    for (const argv of [
      ["setup", "refresh", "--wait"],
      ["setup", "--wait"],
      ["setup", "footprint", "--wait"],
    ]) {
      const bad = harness();
      expect(await setupDispatch(argv, bad.deps), argv.join(" ")).toBe(64);
      expect(bad.errors()).toContain("unknown argument `--wait`");
    }
  });
});

// the trust the launcher verified, mounted read-only at /trust and pinned on the run line, reaches setup; a mounted
// root that is not the one the launcher verified stops setup before any credential is read.
describe("the launcher's verified trust", () => {
  const BUILT = new Uint8Array(FIXTURE_ROOT_1);
  const rel = stockedRelease();
  const sigs = new Map(
    [A, B].map((k) => [
      `release.txt.${k.kid}.sig`,
      new Uint8Array(Buffer.from(k.sign(rel.text, RELEASE_NAMESPACE, { counter: 7 }))),
    ]),
  );
  const files = (over: Record<string, Uint8Array | null> = {}): TrustIo => {
    const all = new Map<string, Uint8Array | null>([
      ["/trust/root-1.txt", BUILT],
      ["/trust/root-2.txt", new Uint8Array(ROOT2)],
      ["/release/release.txt", new Uint8Array(rel.text)],
      ...[...sigs].map(([n, b]) => [`/release/${n}`, b] as [string, Uint8Array]),
      ...Object.entries(over),
    ]);
    return {
      read: (p) => all.get(p) ?? null,
      list: (d) => [...all.keys()].filter((p) => p.startsWith(`${d}/`)).map((p) => p.slice(d.length + 1)),
    };
  };
  const pin = (serial: number, bytes: Uint8Array) => ({ [TRUST_ROOT_ENV]: `${serial}:${stockedHex(bytes)}` });

  it("takes the pinned root and shows the classes and custody of the keys that signed the running release", () => {
    const t = readLauncherTrust(pin(2, new Uint8Array(ROOT2)), files(), BUILT);
    expect(t.kind).toBe("verified");
    if (t.kind !== "verified") return;
    expect(t.root).toEqual({ serial: 2, sha256: stockedHex(new Uint8Array(ROOT2)) });
    const lines = launcherTrustLines(t).join("\n");
    expect(lines).toContain(`release signed by ${A.kid}, security key, 2 of 2 needed`);
    expect(lines).toContain(`release signed by ${B.kid}`);
    expect(lines).toMatch(/^root 2: /m);
    expect(lines).toContain(`release key ${A.kid}: security key (as the key reports)`);
    // Code signing then holds that root as its floor.
    expect(releaseTrustOfDeps({ launcherTrust: t })).toMatchObject({ verifiedRoot: t.root });
  });

  it("refuses a mounted root that differs from the one the launcher verified, before any credential", async () => {
    const other = new Uint8Array(Buffer.concat([Buffer.from(ROOT2)]));
    other[other.length - 2] = 0x20;
    const t = readLauncherTrust(pin(2, new Uint8Array(ROOT2)), files({ "/trust/root-2.txt": other }), BUILT);
    expect(t).toMatchObject({ kind: "refused", code: expect.stringMatching(/^TRUST_ROOT_(MISMATCH|MISSING)$/) });
    const tampered = readLauncherTrust(pin(2, other), files(), BUILT);
    expect(tampered).toMatchObject({ kind: "refused", code: "TRUST_ROOT_MISMATCH" });
    const h = harness({ launcherTrust: tampered });
    expect(await setupDispatch(["setup", "whoami"], h.deps)).toBe(65);
    expect(h.errors()).toContain("TRUST_ROOT_MISMATCH:");
    expect(h.errors()).toContain("Next:\n  warden version --trust\n");
    expect(h.deps.loader).not.toHaveBeenCalled();
    expect(releaseTrustOfDeps({ launcherTrust: tampered })).toBeNull();
  });

  it("refuses a root 1 that is not this image's, a missing root, and a malformed pin; no pin is the built-in root only", () => {
    const notOurs = new Uint8Array(BUILT);
    notOurs[0] = 0x46;
    expect(
      readLauncherTrust(pin(2, new Uint8Array(ROOT2)), files({ "/trust/root-1.txt": notOurs }), BUILT),
    ).toMatchObject({
      code: "TRUST_ROOT_NOT_BUILT_IN",
    });
    expect(readLauncherTrust(pin(2, new Uint8Array(ROOT2)), files({ "/trust/root-2.txt": null }), BUILT)).toMatchObject(
      {
        code: "TRUST_ROOT_MISSING",
      },
    );
    expect(readLauncherTrust({ [TRUST_ROOT_ENV]: "2:nothex" }, files(), BUILT)).toMatchObject({
      code: "TRUST_PIN_MALFORMED",
    });
    expect(readLauncherTrust(pin(2, new Uint8Array(ROOT2)), files(), null)).toMatchObject({
      code: "TRUST_NO_BUILT_IN_ROOT",
    });
    const none = readLauncherTrust({}, files(), BUILT);
    expect(none).toEqual({ kind: "none" });
    expect(releaseTrustOfDeps({ launcherTrust: none })).toEqual({ builtInRoot: builtInRootBytes() });
    // A release whose signatures do not meet the threshold shows no signers rather than a partial card.
    const one = readLauncherTrust(
      pin(2, new Uint8Array(ROOT2)),
      files({ [`/release/release.txt.${B.kid}.sig`]: null }),
      BUILT,
    );
    expect(one).toMatchObject({ kind: "verified", posture: null });
  });
});

describe("setup org routes --admin-door to the organization's door, and plain org writes nothing", () => {
  const HUB = "222222222222";
  const SSO = "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_OrgAdmin_0123456789abcdef";
  const pairsOf = (list: readonly (readonly [string, string])[]) => new Set(list.map(([s, a]) => `${s}:${a}`));
  const WRITE = /^(Create|Execute|Delete)ChangeSet$/;
  // A management account holding wardensec-org with the door's parameter; the value moves only when the change set
  // executes. Plain org's reads answer too, so any write either form made would be recorded, not refused.
  function estate() {
    let door = "1970-01-01T00:00:00Z";
    let pending = door;
    return {
      "organizations:DescribeOrganization": () => ({
        Organization: { Id: "o-abcdefghij", MasterAccountId: SDK_ACCOUNT },
      }),
      "organizations:ListAccounts": () => ({
        Accounts: [
          { Id: SDK_ACCOUNT, Status: "ACTIVE" },
          { Id: HUB, Status: "ACTIVE" },
        ],
      }),
      "organizations:ListPoliciesForTarget": () => ({
        Policies: [{ Id: "p-FullAWSAccess", Name: "FullAWSAccess", AwsManaged: true }],
      }),
      "organizations:ListRoots": () => ({
        Roots: [
          {
            Id: "r-ab12",
            PolicyTypes: [
              { Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" },
              { Type: "RESOURCE_CONTROL_POLICY", Status: "ENABLED" },
            ],
          },
        ],
      }),
      "organizations:ListAWSServiceAccessForOrganization": () => ({
        EnabledServicePrincipals: [{ ServicePrincipal: "member.org.stacksets.cloudformation.amazonaws.com" }],
      }),
      "iam:GetRole": () => ({ Role: { Arn: SSO } }),
      "iam:SimulatePrincipalPolicy": () => ({
        EvaluationResults: [{ EvalActionName: "iam:CreateUser", EvalDecision: "implicitDeny" }],
      }),
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            StackStatus: "UPDATE_COMPLETE",
            Capabilities: ["CAPABILITY_NAMED_IAM"],
            Parameters: [
              { ParameterKey: "HubAccountId", ParameterValue: HUB },
              { ParameterKey: "AdminDoorUntil", ParameterValue: door },
            ],
          },
        ],
      }),
      "cloudformation:CreateChangeSet": (input: Record<string, unknown>) => {
        const p = input.Parameters as { ParameterKey: string; ParameterValue?: string }[];
        pending = p.find((x) => x.ParameterKey === "AdminDoorUntil")?.ParameterValue ?? door;
        return { Id: `arn:aws:cloudformation:us-east-1:${SDK_ACCOUNT}:changeSet/${String(input.ChangeSetName)}/0a1b` };
      },
      "cloudformation:DescribeChangeSet": () => ({
        Status: "CREATE_COMPLETE",
        Changes: ["GuardHubPolicy", "GuardMemberPolicy", "InstallGuardPolicy"].map((id) => ({
          Type: "Resource",
          ResourceChange: {
            Action: "Modify",
            Scope: ["Properties"],
            Details: [],
            LogicalResourceId: id,
            ResourceType: "AWS::Organizations::Policy",
            Replacement: "False",
          },
        })),
      }),
      "cloudformation:DeleteChangeSet": () => ({}),
      "cloudformation:ExecuteChangeSet": () => {
        door = pending;
        return {};
      },
    };
  }
  async function run(argv: readonly string[], typed: string | null) {
    const sdk = sdkLoader(estate());
    const out: string[] = [];
    const err: string[] = [];
    const asked: string[] = [];
    const code = await setupDispatch([...argv], {
      env: { AWS_REGION: "us-east-1" },
      stdout: (t) => void out.push(t),
      stderr: (t) => void err.push(t),
      exists: () => false,
      isTTY: typed !== null,
      now: () => Date.parse("2026-10-23T12:00:30Z"),
      sleep: () => Promise.resolve(),
      loader: sdk.loader,
      ...(typed === null
        ? {}
        : {
            prompt: () => ({
              ask: (q: string) => {
                asked.push(q);
                return Promise.resolve(typed);
              },
              close: () => undefined,
            }),
          }),
    });
    return { code, out: out.join(""), err: err.join(""), asked, calls: sdk.calls };
  }

  it("runs org --admin-door through the org door alone: one change set on wardensec-org, executed on the typed word", async () => {
    const r = await run(["setup", "org", "--admin-door"], "open");
    expect(r.err).toBe("");
    expect(r.code).toBe(0);
    expect(r.asked).toHaveLength(1);
    expect(r.asked[0]).toContain("AWS's change list:");
    expect(r.calls.map((c) => c.action).filter((a) => WRITE.test(a))).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    const door = pairsOf(ORG_DOOR);
    for (const c of r.calls) expect(door.has(`${c.service}:${c.action}`), `${c.service}:${c.action}`).toBe(true);
    for (const c of r.calls.filter((x) => x.service === "cloudformation")) expect(c.input.StackName).toBe(ORG_STACK);
    expect(r.calls.find((c) => c.action === "CreateChangeSet")?.input).toMatchObject({ UsePreviousTemplate: true });
    expect(r.out).toContain("AdminDoorUntil=2026-10-23T14:00:00Z");
  });

  it("executes nothing on any other word, and deletes the change set it made", async () => {
    for (const typed of ["yes", "OPEN it", ""]) {
      const r = await run(["setup", "org", "--admin-door"], typed);
      expect(r.code, typed).toBe(1);
      expect(r.calls.map((c) => c.action).filter((a) => WRITE.test(a))).toEqual(["CreateChangeSet", "DeleteChangeSet"]);
    }
  });

  it("refuses --admin-door with any account or OU id, before any credential or call", async () => {
    for (const argv of [
      ["setup", "org", "--admin-door", HUB],
      ["setup", "org", HUB, "--admin-door"],
      ["setup", "org", "--admin-door", "--admin-door"],
    ]) {
      const r = await run(argv, "open");
      expect(r.code, argv.join(" ")).toBe(64);
      expect(r.calls, argv.join(" ")).toEqual([]);
      expect(r.asked).toEqual([]);
    }
  });

  it("keeps plain org read only: the read door's pairs, no CloudFormation call, no question, even at a terminal typing open", async () => {
    const r = await run(["setup", "org", HUB], "open");
    expect(r.code).toBe(0);
    expect(r.asked).toEqual([]);
    expect(r.calls.filter((c) => c.service === "cloudformation")).toEqual([]);
    const read = pairsOf(ORG_READ_DOOR);
    for (const c of r.calls) expect(read.has(`${c.service}:${c.action}`), `${c.service}:${c.action}`).toBe(true);
    expect(r.calls.map((c) => c.action)).toContain("ListPoliciesForTarget");
  });
});

// `warden edge stop | start | remove [--address]`: one verb from a closed set, judged before any credential; start
// needs the terminal its typed word comes from; stop runs end to end through the administrator's door alone.
describe("setup edge routes the front door's switch and removal", () => {
  it("refuses any other form with the usage exit, before any credential or call", async () => {
    for (const argv of [
      ["setup", "edge"],
      ["setup", "edge", "stop", "stop"],
      ["setup", "edge", "stop", "start"],
      ["setup", "edge", "--address"],
      ["setup", "edge", "start", "--address"],
      ["setup", "edge", "remove", "--address", "--address"],
      ["setup", "edge", "halt"],
    ]) {
      const h = harness();
      expect(await setupDispatch(argv, h.deps), argv.join(" ")).toBe(64);
      expect(h.deps.loader, argv.join(" ")).not.toHaveBeenCalled();
    }
  });

  it("refuses start without a terminal, before any credential, so no change set is made that nobody can confirm", async () => {
    for (const over of [{ isTTY: false }, { isTTY: true, prompt: undefined }]) {
      const h = harness(over);
      expect(await setupDispatch(["setup", "edge", "start"], h.deps)).toBe(1);
      expect(h.errors()).toContain("warden edge start");
      expect(h.errors()).toContain("terminal");
      expect(h.deps.loader).not.toHaveBeenCalled();
    }
  });

  it("routes protected stop and start without a terminal to keeper verification and submits no AWS writes", async () => {
    const verified = verifiedWith({ "wardensec-applier.zip": { bytes: Buffer.from("applier") } });
    const sdk = sdkLoader({
      "cloudformation:DescribeStacks": () => ({ Stacks: [{ StackId: "test", StackStatus: "UPDATE_COMPLETE" }] }),
    });
    for (const verb of ["stop", "start"]) {
      const h = harness({
        isTTY: false,
        loader: sdk.loader,
        releaseDir: () => ({
          release: { verified, read: () => null },
          bytes: { text: Buffer.of(), json: Buffer.of(), sigs: [], roots: [], indexes: [] },
        }),
      });
      expect(await setupDispatch(["setup", "edge", verb], h.deps)).toBe(1);
      expect(h.errors()).toContain("The approval ledger could not be verified.");
    }
    expect(sdk.calls.filter((call) => call.service === "cloudformation").map((call) => call.action)).toEqual([
      "DescribeStacks",
      "DescribeStacks",
      "DescribeStacks",
      "DescribeStacks",
    ]);
  });

  it("stops through the administrator's door: one change set on wardensec-edge inside the window, closed after", async () => {
    const region = "eu-central-1";
    const world = new WindowWorld(SDK_ACCOUNT);
    world.stack(region, EDGE_STACK, "UPDATE_COMPLETE");
    let enabled = "yes";
    let pending = enabled;
    const opened: boolean[] = [];
    const journal = journalSdk(world, region, "abcd2345");
    const sdk = sdkLoader({
      ...journal,
      "cloudformation:DescribeStacks": (i) => {
        if (i.StackName === "wardensec-base") return journal["cloudformation:DescribeStacks"](i);
        if (i.StackName !== EDGE_STACK) throw missingStackError(i.StackName);
        return {
          Stacks: [
            {
              StackName: EDGE_STACK,
              StackStatus: "UPDATE_COMPLETE",
              Capabilities: ["CAPABILITY_NAMED_IAM"],
              Parameters: [
                { ParameterKey: "EdgeEnabled", ParameterValue: enabled },
                { ParameterKey: "SessionHours", ParameterValue: "8" },
              ],
            },
          ],
        };
      },
      "cloudformation:CreateChangeSet": (i) => {
        opened.push(world.open());
        const p = i.Parameters as { ParameterKey: string; ParameterValue?: string }[];
        pending = p.find((x) => x.ParameterKey === "EdgeEnabled")?.ParameterValue ?? enabled;
        return { Id: `arn:aws:cloudformation:${region}:${SDK_ACCOUNT}:changeSet/${String(i.ChangeSetName)}/0a1b` };
      },
      "cloudformation:DescribeChangeSet": () => ({
        Status: "CREATE_COMPLETE",
        Changes: ["SignedOutRule", "ConsoleSignInRestartRule", "SignInHelpRule", "ConsoleRule"].map((id) => ({
          Type: "Resource",
          ResourceChange: {
            Action: "Modify",
            Scope: ["Properties"],
            Details: [],
            LogicalResourceId: id,
            ResourceType: "AWS::ElasticLoadBalancingV2::ListenerRule",
            Replacement: "False",
          },
        })),
      }),
      "cloudformation:ExecuteChangeSet": () => {
        opened.push(world.open());
        enabled = pending;
        return {};
      },
    });
    const h = harness({ isTTY: false, loader: sdk.loader, now: () => world.nowMs, sleep: world.port().sleep });
    expect(await setupDispatch(["setup", "edge", "stop"], h.deps)).toBe(0);
    expect(h.text()).toContain("EdgeEnabled=no");
    expect(enabled).toBe("no");
    const writes = sdk.calls.filter((c) => /^(Create|Execute|Delete)ChangeSet$/.test(c.action));
    expect(writes.map((c) => c.action)).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    expect(writes[0]?.input).toMatchObject({ StackName: EDGE_STACK, UsePreviousTemplate: true });
    expect(opened).toEqual([true, true]);
    // Every call is the door's, setup's own reads of the stack and its change set, or who the caller is.
    const allowed = new Set([
      ...EDGE_DOOR_ACTIONS.map(([sv, a]) => `${sv}:${a}`),
      "cloudformation:DescribeChangeSet",
      "sts:GetCallerIdentity",
    ]);
    for (const c of sdk.calls) {
      if (c.service === "s3" && ["GetObject", "PutObject"].includes(c.action)) {
        if (c.input.Key === "fuse-lock/eks.json" || c.input.Key === "fuse-lock/ecs.json") {
          expect(c.input).toMatchObject({
            Bucket: `wardensec-templates-${SDK_ACCOUNT}-eu-central-1-abcd2345`,
            ExpectedBucketOwner: SDK_ACCOUNT,
          });
        } else {
          expect(c.input).toMatchObject({
            Key: "deploy-window.json",
            Bucket: `wardensec-release-${SDK_ACCOUNT}-abcd2345`,
            ExpectedBucketOwner: SDK_ACCOUNT,
          });
        }
        continue;
      }
      expect(allowed.has(`${c.service}:${c.action}`), `${c.service}:${c.action}`).toBe(true);
    }
    expect(world.attached.size).toBe(0);
    expect(world.leases()).toEqual([]);
    expect(world.markers()).toEqual([]);
  });
});
