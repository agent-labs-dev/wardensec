import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { Answers } from "./answers.js";
import {
  isPlannedSigned,
  isSignedKeyFor,
  plannedSignedKey,
  plannedSignedSha256,
  signedPrefix,
} from "./code-signing.js";
import { type DefendReads, resolveDefendSources, type SignerToSign } from "./resolve-defend.js";
import type { ParameterSource } from "./sources.js";

// A10's signer values are planned from the release's zip digest alone. The plan hash cannot depend on a signing
// job having run, because only `do` runs one and `show` must print the line that approves it.

const ANSWERS = Answers.parse({
  v: 2,
  region: "eu-central-1",
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
});

const ZIP_SHA = "ab".repeat(32);
const OTHER_SHA = "cd".repeat(32);
const BUCKET = "wardensec-signed-123456789012-abcd2345";
const CSC = "arn:aws:lambda:eu-central-1:123456789012:code-signing-config:csc-0123456789abcdef0";
const WANTED = new Set<ParameterSource>(["signerSignedKey", "signerCodeSha256"]);

function world(o: { edge?: Record<string, string> } = {}): { aws: ReadOnlyAws; calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    aws: {
      call: (service: string, action: string, input: Record<string, unknown>) => {
        calls.push(`${service}:${action}`);
        if (`${service}:${action}` !== "cloudformation:DescribeStacks")
          return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
        if (input.StackName === "wardensec-hub")
          return Promise.resolve({
            Stacks: [
              {
                StackId: "arn:aws:cloudformation:eu-central-1:123456789012:stack/wardensec-hub/1",
                StackName: "wardensec-hub",
                StackStatus: "CREATE_COMPLETE",
                CreationTime: new Date("2026-11-01T00:00:00Z"),
                Outputs: [
                  { OutputKey: "CodeSigningConfigArn", OutputValue: CSC },
                  { OutputKey: "SignedCodeBucketName", OutputValue: BUCKET },
                  { OutputKey: "CodeSigningProfileName", OutputValue: "wardensec_profile_0" },
                ],
              },
            ],
          });
        if (input.StackName === "wardensec-edge" && o.edge !== undefined)
          return Promise.resolve({
            Stacks: [
              {
                StackId: "arn:aws:cloudformation:eu-central-1:123456789012:stack/wardensec-edge/1",
                StackName: "wardensec-edge",
                StackStatus: "CREATE_COMPLETE",
                CreationTime: new Date("2026-11-01T00:00:00Z"),
                Parameters: Object.entries(o.edge).map(([k, v]) => ({ ParameterKey: k, ParameterValue: v })),
              },
            ],
          });
        return Promise.reject(new AwsCallError(service, action, "ValidationError", 400));
      },
    } as unknown as ReadOnlyAws,
  };
}

const resolve = (aws: ReadOnlyAws, defend: DefendReads | undefined, sha: string | { unread: string } = ZIP_SHA) =>
  resolveDefendSources(
    {
      aws,
      answers: ANSWERS,
      release: { bucket: "wardensec-release-x", release: "v0.4.1" },
      ...(defend === undefined ? {} : { defend }),
    },
    WANTED,
  ).then((r) => ({ r, sha }));

function reads(over: Partial<DefendReads> = {}, sha: string | { unread: string } = ZIP_SHA): DefendReads {
  return {
    verifierSha256: () => Promise.resolve({ unread: "not this act" }),
    genesisSha256: () => Promise.resolve({ unread: "not this act" }),
    signerSha256: () => Promise.resolve(typeof sha === "string" ? { sha256: sha } : sha),
    ...over,
  };
}

describe("A10's signer values are planned, not signed, when the card is made", () => {
  it("plans the key and the digest from the release's zip digest alone, and signs and writes nothing", async () => {
    const { aws, calls } = world();
    const { r } = await resolve(aws, reads());
    expect(r.unread).toEqual([]);
    expect(r.values.get("signerSignedKey")).toBe(plannedSignedKey("wardensec-signer.zip", ZIP_SHA));
    expect(r.values.get("signerCodeSha256")).toBe(plannedSignedSha256("wardensec-signer.zip", ZIP_SHA));
    expect(calls.every((c) => c === "cloudformation:DescribeStacks")).toBe(true);
  });

  it("plans the same values whether or not a signed zip exists, so the hash cannot move when one is made", async () => {
    const { aws: before } = world();
    const carried = `${signedPrefix("wardensec-signer.zip", ZIP_SHA)}0123abcd-job.zip`;
    const { aws: after } = world({
      edge: { Release: "v0.4.1", SignerSignedKey: carried, SignerCodeSha256: "x".repeat(43) + "=" },
    });
    const a = (await resolve(before, reads())).r;
    const b = (await resolve(after, reads())).r;
    expect(b.values.get("signerSignedKey")).toBe(a.values.get("signerSignedKey"));
    expect(b.values.get("signerCodeSha256")).toBe(a.values.get("signerCodeSha256"));
  });

  it("plans another value for another zip digest, which is what binds the plan to the release's zip", async () => {
    const { aws } = world();
    const a = (await resolve(aws, reads())).r;
    const b = (await resolve(aws, reads({}, OTHER_SHA))).r;
    expect(b.values.get("signerSignedKey")).not.toBe(a.values.get("signerSignedKey"));
    expect(b.values.get("signerCodeSha256")).not.toBe(a.values.get("signerCodeSha256"));
    expect(b.values.get("signerSignedKey")).toContain(OTHER_SHA);
  });

  it("marks a planned value so it can never be taken for a real key or digest", () => {
    const key = plannedSignedKey("wardensec-signer.zip", ZIP_SHA);
    expect(key.startsWith(signedPrefix("wardensec-signer.zip", ZIP_SHA))).toBe(true);
    expect(isSignedKeyFor(key, "wardensec-signer.zip", ZIP_SHA)).toBe(false);
    expect(isPlannedSigned(key)).toBe(true);
    expect(isPlannedSigned(plannedSignedSha256("wardensec-signer.zip", ZIP_SHA))).toBe(true);
    expect(isPlannedSigned(`${signedPrefix("wardensec-signer.zip", ZIP_SHA)}0123abcd-job.zip`)).toBe(false);
    expect(isPlannedSigned("x".repeat(43) + "=")).toBe(false);
  });

  it("hands what the act will sign to the run, with the key this stack already carries for the same release", async () => {
    const carried = `${signedPrefix("wardensec-signer.zip", ZIP_SHA)}0123abcd-job.zip`;
    const seen: SignerToSign[] = [];
    const { aws } = world({
      edge: { Release: "v0.4.1", SignerSignedKey: carried, SignerCodeSha256: "y".repeat(43) + "=" },
    });
    await resolve(aws, reads({ signerPlanned: (s) => void seen.push(s) }));
    expect(seen).toEqual([
      {
        at: {
          profileName: "wardensec_profile_0",
          signedBucket: BUCKET,
          releaseSha256: ZIP_SHA,
          carriedKey: carried,
        },
        carriedSha256: "y".repeat(43) + "=",
      },
    ]);
  });

  it("names why it cannot plan when the release lists no digest for the zip, or the hub has no signing profile", async () => {
    const { aws } = world();
    const none = (await resolve(aws, reads({}, { unread: "the release v0.4.1 does not list wardensec-signer.zip" }))).r;
    expect(none.values.size).toBe(0);
    expect(none.unread.map((u) => u.source).sort()).toEqual(["signerCodeSha256", "signerSignedKey"]);
    expect(none.unread[0]?.why).toContain("does not list wardensec-signer.zip");
    const bare = {
      call: () => Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400)),
    } as unknown as ReadOnlyAws;
    const noHub = (await resolve(bare, reads())).r;
    expect(noHub.unread.map((u) => u.source).sort()).toEqual(["signerCodeSha256", "signerSignedKey"]);
  });
});
