import { describe, expect, it } from "vitest";
import { z } from "zod";
import { AwsCallError } from "../install/aws-call.js";
import { DEPLOYMENT_TEMPLATE_FILES, HUB_DEPLOYMENT_ARCHIVES } from "../install/deployment-intent.js";
import { recordingAws, sha256, verifiedWith } from "./__fixtures__/verified.js";
import { applierBehind, ecsApplierMigrationNeeded, readReviewPresent } from "./upgrade-protected-reads.js";

const failReads = [
  ["AccessDenied", 403, "HTTP 403"],
  ["ThrottlingException", 429, "HTTP 429"],
  ["ECONNRESET", null, "HTTP status unavailable"],
] as const;

describe("whether the deployed applier is behind the target release", () => {
  const release = (seq: number, applier: string) => {
    const made = verifiedWith({ "wardensec-applier.zip": { bytes: Buffer.from(applier) } });
    return { ...made, release_sha256: String(seq).repeat(64), text: { ...made.text, seq } };
  };
  const [first, target, later] = [release(1, "first"), release(2, "second"), release(3, "third")];
  const zip = (of: typeof target) => of.manifest.files["wardensec-applier.zip"]?.sha256;
  const behind = (live: string | undefined, adopted: readonly (typeof target)[] = [first, target, later]) => {
    const read: string[] = [];
    return applierBehind(
      { Parameters: live === undefined ? [] : [{ ParameterKey: "ApplierZipSha256", ParameterValue: live }] },
      target,
      {
        hashes: adopted.map(({ release_sha256 }) => release_sha256),
        read(sha) {
          read.push(sha);
          return Promise.resolve([first, target, later].find((r) => r.release_sha256 === sha) ?? null);
        },
      },
    ).then((answer) => ({ answer, read: read.length }));
  };

  it("is not behind when it runs the code of the target, and needs no other read", async () => {
    expect(await behind(zip(target))).toEqual({ answer: false, read: 0 });
  });

  it("is not behind when it runs the code of a later adopted release", async () => {
    expect((await behind(zip(later))).answer).toBe(false);
  });

  it("is behind when it runs the code of an earlier adopted release", async () => {
    expect((await behind(zip(first))).answer).toBe(true);
  });

  it.each([
    ["it runs the code of no known release", "0".repeat(64), [first, target, later]],
    ["the later release was never adopted here", zip(later), [first, target]],
    ["the stack names no code", undefined, [first, target, later]],
  ])("counts as behind when %s", async (_why, live, adopted) => {
    expect((await behind(live, adopted)).answer).toBe(true);
  });

  it("counts as behind when the later release could not be verified", async () => {
    const stack = { Parameters: [{ ParameterKey: "ApplierZipSha256", ParameterValue: zip(later) }] };
    const adopted = { hashes: [later.release_sha256] };
    expect(await applierBehind(stack, target, { ...adopted, read: () => Promise.resolve(null) })).toBe(true);
    expect(await applierBehind(stack, target, { ...adopted, read: () => Promise.reject(new Error("denied")) })).toBe(
      true,
    );
  });
});

describe("the protected upgrade's reads", () => {
  it.each(failReads)("does not infer a migration decision from DescribeStacks %s", async (code, status, fact) => {
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () => {
        throw new AwsCallError("cloudformation", "DescribeStacks", code, status, "private provider details");
      },
    });
    const details: string[] = [];
    expect(await ecsApplierMigrationNeeded(aws, (lines) => details.push(...lines))).toBeNull();
    expect(details).toEqual([`cloudformation:DescribeStacks (${fact}, ${code})`]);
    expect(aws.calls.map(({ action }) => action)).toEqual(["DescribeStacks"]);
  });

  it("names a conclusively absent applier stack", async () => {
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () => {
        throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
      },
    });
    const details: string[] = [];
    await expect(ecsApplierMigrationNeeded(aws, (lines) => details.push(...lines))).resolves.toBeNull();
    expect(details).toEqual(["cloudformation:DescribeStacks found no wardensec-applier stack."]);
  });

  it.each(["InvalidResponse", "SdkUnavailable"])("reports an unavailable HTTP status for %s", async (code) => {
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () => {
        throw new AwsCallError("cloudformation", "DescribeStacks", code, null);
      },
    });
    const details: string[] = [];
    await expect(ecsApplierMigrationNeeded(aws, (lines) => details.push(...lines))).resolves.toBeNull();
    expect(details).toEqual([`cloudformation:DescribeStacks (HTTP status unavailable, ${code})`]);
  });

  const files = [
    ...new Set([
      ...DEPLOYMENT_TEMPLATE_FILES,
      ...Object.values(HUB_DEPLOYMENT_ARCHIVES),
      "wardensec-gate.zip",
      "wardensec-applier.zip",
      "wardensec-signer.zip",
      "wardensec-verifier.zip",
      "wardensec-fence-writer.zip",
    ]),
  ];
  const bytes = Buffer.from("protected archive fixture");
  const release = verifiedWith(Object.fromEntries(files.map((name) => [name, { bytes }])));

  const reads = (operation: string, code: string, status: number | null, headNumber = 1) => {
    const fail = () => {
      throw new AwsCallError("s3", operation, code, status, "private provider details");
    };
    const aws = recordingAws({
      "s3:HeadObject": (_input, calls) => {
        if (operation === "HeadObject" && calls.length === headNumber) return fail();
        return { VersionId: "fixture-version", ChecksumSHA256: Buffer.from(sha256(bytes), "hex").toString("base64") };
      },
      "s3:ListObjectsV2": fail,
    });
    const custody = { aws, account: "123456789012", region: "us-east-1", installId: "abcd2345" };
    const details: string[] = [];
    return {
      details,
      calls: aws.calls,
      present: () =>
        readReviewPresent(
          custody,
          release,
          (lines) => details.push(...lines),
          () =>
            aws.call(
              "s3",
              "ListObjectsV2",
              { Bucket: "release.example.test", MaxKeys: 1 },
              z.object({ KeyCount: z.number() }),
            ),
        ),
    };
  };

  it.each(
    ["HeadObject", "ListObjectsV2"].flatMap((op) =>
      failReads.map(([code, status, fact]) => [op, code, status, fact] as const),
    ),
  )("does not treat inconclusive %s %s as unstocked", async (op, code, status, fact) => {
    const r = reads(op, code, status);
    expect(await r.present()).toBeNull();
    expect(r.details).toEqual([`s3:${op} (${fact}, ${code})`]);
    expect(r.calls.map(({ action }) => action)).toEqual(
      op === "HeadObject" ? [op] : [...Array<string>(files.length + 1).fill("HeadObject"), op],
    );
  });

  it.each(Array.from({ length: files.length + 1 }, (_, i) => i + 1))(
    "stops before reading more artifacts or listing reviews when protected head %s fails",
    async (headNumber) => {
      const r = reads("HeadObject", "AccessDenied", 403, headNumber);
      expect(await r.present()).toBeNull();
      expect(r.details).toEqual(["s3:HeadObject (HTTP 403, AccessDenied)"]);
      expect(r.calls.map(({ action }) => action)).toEqual(Array<string>(headNumber).fill("HeadObject"));
    },
  );

  it("uses a legacy listing only for a plan and never as evidence for signing", async () => {
    const aws = recordingAws({
      "s3:HeadObject": () => ({
        VersionId: "fixture-version",
        ChecksumSHA256: Buffer.from(sha256(bytes), "hex").toString("base64"),
      }),
    });
    const custody = { aws, account: "123456789012", region: "us-east-1", installId: "abcd2345" };
    const list = async () => ({ KeyCount: 1 });
    expect(await readReviewPresent("plan", release, () => undefined, list)).toBe(true);
    expect(await readReviewPresent(custody, release, () => undefined, list)).toBe(false);
    expect(
      await readReviewPresent(
        custody,
        release,
        () => undefined,
        list,
        async () => null,
      ),
    ).toBeNull();
    expect(
      await readReviewPresent(
        custody,
        release,
        () => undefined,
        list,
        async () => true,
      ),
    ).toBe(true);
  });

  it("recognizes a missing object only from a conclusive 404", async () => {
    const absent = reads("HeadObject", "NotFound", 404);
    expect(await absent.present()).toBe(false);
    expect(absent.details).toEqual([]);
    expect(absent.calls).toHaveLength(1);
    const unread = reads("HeadObject", "NotFound", 400);
    expect(await unread.present()).toBeNull();
    expect(unread.details).toEqual(["s3:HeadObject (HTTP 400, NotFound)"]);
  });
});
