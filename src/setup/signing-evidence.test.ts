import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { readSigningEvidence } from "../install/signing-evidence.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { publishSigningEvidence } from "./signing-evidence.js";

const hash = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const input = Buffer.from("release signature covers this archive");
const output = Buffer.from("signing job output read by its pinned version");
const source = {
  input,
  inputSha256: hash(input),
  output,
  profileArn: "arn:aws:signer:us-east-1:111122223333:/signing-profiles/warden_profile",
  profileVersion: "0123456789",
  jobId: "01234567-0000-0000-0000-000000000001",
  signerKey: `signed/wardensec-signer/${hash(input)}/job.zip`,
  signerVersion: "original-version",
};

describe("the administrator signing evidence", () => {
  it("hashes the output and records the actual protected object's returned version", async () => {
    let writes = 0;
    const aws = recordingAws({ "s3:PutObject": () => ({ VersionId: `v${++writes}` }) });
    const result = await publishSigningEvidence(
      { aws, account: "111122223333", region: "us-east-1", installId: "abcd2345" },
      source,
    );
    expect(result?.evidence).toMatchObject({
      input_sha256: hash(input),
      profile_version: source.profileVersion,
      job_id: source.jobId,
      output: { sha256: hash(output), key: `code/${hash(output)}`, version: "v2" },
    });
    expect(aws.calls).toHaveLength(3);
    const stored = aws.calls[2]?.input;
    expect(stored).toMatchObject({ IfNoneMatch: "*", ExpectedBucketOwner: "111122223333" });
    expect(readSigningEvidence(Buffer.from(stored?.Body as Uint8Array).toString())).toEqual(result?.evidence);
  });

  it("makes no writes when the input differs from the verified release digest", async () => {
    const aws = recordingAws({});
    await expect(
      publishSigningEvidence(
        { aws, account: "111122223333", region: "us-east-1", installId: "abcd2345" },
        {
          ...source,
          inputSha256: "a".repeat(64),
        },
      ),
    ).resolves.toBeNull();
    expect(aws.calls).toEqual([]);
  });
});
