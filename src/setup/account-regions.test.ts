import { describe, expect, it, vi } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { STATIC_REGIONS } from "../run/scope.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { ALWAYS_ENABLED_REGIONS, homeRegionStanding } from "./account-regions.js";
import { answersPath } from "./answers.js";
import type { SetupAws } from "./aws.js";
import { CREDENTIALS_PKG, resolveSetupCredentials } from "./credentials.js";
import { setupDispatch } from "./dispatch.js";
import type { JournalIo } from "./journal.js";

const LISTED = {
  Regions: [
    ...STATIC_REGIONS.map((RegionName) => ({ RegionName, OptInStatus: "opt-in-not-required" })),
    { RegionName: "me-central-1", OptInStatus: "not-opted-in" },
    { RegionName: "eu-central-2", OptInStatus: "opted-in" },
  ],
};

function account(answer: () => unknown = () => LISTED) {
  const asked: { input: Record<string, unknown>; region: string | undefined }[] = [];
  const sdk = sdkLoader({
    "ec2:DescribeRegions": (input, region) => {
      asked.push({ input, region });
      return answer();
    },
  });
  return { ...sdk, asked };
}

const session = (region: string, loader: ReturnType<typeof account>["loader"]) =>
  resolveSetupCredentials({ env: {}, isTTY: false, region, loader });

describe("the home Region is judged against the account's Regions before any other AWS call", () => {
  it("calls a Region AWS does not list a name to correct", async () => {
    const a = account();
    const got = await session("us-eats-1", a.loader);
    if (got.ok) throw new Error("a Region that does not exist was accepted");
    expect(got.failure.reason).toBe("region-unlisted");
    expect(got.failure.message).toContain("AWS lists no Region named us-eats-1.");
    expect(got.failure.message).toContain("Check the spelling");
    // The command never carries a real Region: pasted as it is, it would move the saved home Region.
    expect(got.failure.message).toContain("warden setup answers --set 'region=<region>'");
    expect(got.failure.message).toContain("Replace <region> with your own Region,\nfor example eu-west-1:");
    expect(got.failure.message).not.toMatch(/region=[a-z]/);
    expect(got.failure.message).not.toContain("enable-region");
    expect(got.failure.message).toContain("Nothing was changed.");
    // us-east-1 answers for every Region: us-eats-1 has no endpoint to ask.
    expect(a.asked).toEqual([{ input: { AllRegions: true }, region: "us-east-1" }]);
  });

  it("calls a Region the account has not enabled one to enable, with the command", async () => {
    const a = account();
    const got = await session("me-central-1", a.loader);
    if (got.ok) throw new Error("a Region that is not enabled was accepted");
    expect(got.failure.reason).toBe("region-not-enabled");
    expect(got.failure.message).toContain("me-central-1 is an AWS Region, but this account has not enabled it.");
    expect(got.failure.message).toContain("aws account enable-region --region-name me-central-1");
    expect(got.failure.message).not.toContain("spelling");
  });

  it("accepts an enabled opt-in Region", async () => {
    const a = account();
    expect(await session("eu-central-2", a.loader)).toMatchObject({ ok: true, session: { region: "eu-central-2" } });
    expect(a.asked).toHaveLength(1);
  });

  it("asks nothing about a Region every account has", async () => {
    expect([...ALWAYS_ENABLED_REGIONS].sort()).toEqual([...STATIC_REGIONS].sort());
    const a = account();
    for (const region of ALWAYS_ENABLED_REGIONS)
      expect(await session(region, a.loader), region).toMatchObject({ ok: true, session: { region } });
    expect(a.asked).toEqual([]);
  });

  it.each([
    [
      "a denied read",
      () => {
        throw new SdkError("UnauthorizedOperation", 403);
      },
    ],
    [
      "an expired session",
      () => {
        throw new SdkError("RequestExpired", 400);
      },
    ],
    ["an answer without us-east-1", () => ({ Regions: [{ RegionName: "eu-west-1" }] })],
    ["a malformed answer", () => ({ Regions: [] })],
  ])("claims nothing about the Region after %s", async (_what, answer) => {
    const a = account(answer);
    expect(await session("us-eats-1", a.loader)).toMatchObject({ ok: true, session: { region: "us-eats-1" } });
  });

  it("claims nothing when the SDK does not load", async () => {
    const loader = vi.fn((pkg: string) =>
      pkg === CREDENTIALS_PKG
        ? Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve({ accessKeyId: "ASIAEXAMPLE" }) })
        : Promise.reject(new Error(pkg)),
    );
    expect((await resolveSetupCredentials({ env: {}, isTTY: true, region: "us-eats-1", loader })).ok).toBe(true);
  });

  it("does not read a Region with no opt-in status as disabled", async () => {
    const aws: SetupAws = {
      call: async (_s, _a, _i, output) =>
        output.parse({ Regions: [{ RegionName: "us-east-1" }, { RegionName: "me-central-1" }] }),
    };
    expect(await homeRegionStanding(aws, "me-central-1")).toBe("enabled");
    const denied: SetupAws = {
      call: () => Promise.reject(new AwsCallError("ec2", "DescribeRegions", "AccessDenied", 403)),
    };
    expect(await homeRegionStanding(denied, "me-central-1")).toBe("unread");
  });
});

describe("setup with a mistyped Region in its saved answers", () => {
  it("names the Region and never reaches the caller read", async () => {
    const saved = JSON.stringify({
      v: 3,
      hosting: "ecs",
      region: "us-eats-1",
      zone: "wardensec.example.com",
      firstOperatorEmail: "you@example.com",
      stateRetentionDays: "30",
      watchScope: "this-account",
    });
    const files: Record<string, string> = { [answersPath("/j")]: saved };
    const io: JournalIo = {
      exists: (f) => Object.hasOwn(files, f),
      read: (f) => files[f] ?? "",
      write: vi.fn(),
      append: vi.fn(),
      mkdir: vi.fn(),
    };
    const a = account();
    const out: string[] = [];
    const code = await setupDispatch(["setup", "recover", "--window", "--journal", "/j"], {
      env: { AWS_REGION: "us-east-1" },
      isTTY: false,
      exists: () => false,
      stdout: (s) => out.push(s),
      stderr: (s) => out.push(s),
      files: io,
      loader: a.loader,
    });
    expect(code).toBe(64);
    expect(out.join("")).toContain("AWS lists no Region named us-eats-1.");
    expect(out.join("")).not.toMatch(/GetCallerIdentity|ask who you are/);
    expect(a.calls.map((c) => `${c.service}:${c.action}`)).toEqual(["ec2:DescribeRegions"]);
  });
});
