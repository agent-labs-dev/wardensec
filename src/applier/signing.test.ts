import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { pinMemberDefendTemplate } from "../../tools/release/tree.js";
import type { S3Client } from "../awslite/s3.js";
import type { SigningJob } from "../awslite/svc/signer.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import {
  type SigningEvidence,
  signingEvidenceKey,
  signingEvidencePrefix,
  signingEvidenceText,
} from "../install/signing-evidence.js";
import { parseTemplateStrict } from "../release/canon.js";
import type { VerifiedRelease } from "../release/verify.js";
import { stackCode } from "./code.js";
import { memberCode } from "./member.js";
import { evidenceReader, type SignedArchiveStore, verifySignedArchive, verifySignerProvenance } from "./signing.js";

const hash = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const input = Buffer.from("vendor-signed archive");
const output = Buffer.from("the signing service's output");
const file = { name: "wardensec-signer.zip", bytes: input.length, sha256: hash(input) };
const evidence: SigningEvidence = {
  v: 1,
  input_sha256: file.sha256,
  profile_arn: "arn:aws:signer:us-east-1:111122223333:/signing-profiles/warden_profile",
  profile_version: "0123456789",
  job_id: "01234567-0000-0000-0000-000000000001",
  signer_output: { key: `signed/wardensec-signer/${file.sha256}/job.zip`, version: "original-version" },
  output: { key: `code/${hash(output)}`, version: "signed-version", sha256: hash(output) },
};
const expected = {
  input: file,
  release: "v1.2.3",
  profileArn: evidence.profile_arn,
  profileVersion: evidence.profile_version,
  key: evidence.output.key,
  version: evidence.output.version,
  functionName: "wardensec-signer",
  step: "A10",
};
const prefix = signingEvidencePrefix(file.sha256, hash(output));

function fixture() {
  const objects = new Map<string, { bytes: Uint8Array; version: string }>([
    [`code/${hash(input)}`, { bytes: input, version: "input-version" }],
    [evidence.output.key, { bytes: output, version: evidence.output.version }],
  ]);
  const store: SignedArchiveStore = {
    verifyJob: () => Promise.resolve(true),
    list: (stem) => Promise.resolve([...objects.keys()].filter((key) => key.startsWith(stem))),
    get: (key) => Promise.resolve(objects.get(key) ?? null),
  };
  function record(value: SigningEvidence, under?: string) {
    const bytes = Buffer.from(signingEvidenceText(value));
    const key = under === undefined ? signingEvidenceKey(value, hash(bytes)) : `${under}${hash(bytes)}.json`;
    objects.set(key, { bytes, version: "evidence-version" });
  }
  return { objects, store, record };
}

describe("the member fence writer's administrator-owned signing configuration", () => {
  it("independently verifies the signed archive at the held version for the approved member and rejects other fence ARNs", async () => {
    const account = "111122223333";
    const member = "222233334444";
    const region = "us-east-1";
    const install_id = "abcd2345";
    const memberFile = { ...file, name: "wardensec-fence-writer.zip" };
    const memberRecord: SigningEvidence = {
      ...evidence,
      signer_output: {
        ...evidence.signer_output,
        key: evidence.signer_output.key.replace("wardensec-signer", "wardensec-fence-writer"),
      },
      output: { ...evidence.output, key: `member-code/${hash(output)}` },
    };
    const release = { text: { release: expected.release, files: [memberFile] } } as unknown as VerifiedRelease;
    const { objects, store, record } = fixture();
    objects.set(memberRecord.output.key, { bytes: output, version: memberRecord.output.version });
    record(memberRecord);
    const template = parseTemplateStrict(
      pinMemberDefendTemplate(readFileSync("infra/cloudformation/wardensec-member-defend.yaml")),
    );
    const deployment: DeploymentIntent = {
      v: 2,
      account,
      region,
      install_id,
      release_sha256: "a".repeat(64),
      template_sha256: "b".repeat(64),
      before_sha256: "c".repeat(64),
      nonce: "d".repeat(64),
      target: {
        kind: "member-instances",
        name: "wardensec-member-defend",
        stackset_id: "wardensec-member-defend:64f02cd7-8911-42f9-bad0-d18c519d66f9",
        accounts: [member],
      },
      parameters: {
        InstallId: install_id,
        HubAccountId: account,
        HubRegion: region,
        MemberExecutionRoleName: "Wardensec-MemberExec",
        FencePolicyArn: `arn:aws:iam::${member}:policy/wardensec/Wardensec-Defend-Fence-${install_id}`,
        SigningProfileVersionArn: `${evidence.profile_arn}/${evidence.profile_version}`,
        FenceWriterSignedKey: memberRecord.output.key,
        FenceWriterSignedVersion: memberRecord.output.version,
        FenceWriterCodeSha256: Buffer.from(hash(output), "hex").toString("base64"),
      },
      code: { FenceWriterFunction: memberFile.sha256 },
    };
    const at = { store, profileArn: evidence.profile_arn, version: evidence.profile_version };
    await expect(memberCode(deployment, template, release, at)).resolves.toEqual(deployment.code);
    await expect(
      memberCode(
        { ...deployment, parameters: { ...deployment.parameters, FencePolicyArn: "another-policy" } },
        template,
        release,
        at,
      ),
    ).resolves.toBeNull();
  });
});

describe("the AWS Signer output", () => {
  it("returns the protected object's exact key and version for the signed input", async () => {
    const { store, record } = fixture();
    record(evidence);
    expect(await verifySignedArchive(store, expected)).toEqual({
      ok: true,
      inputSha256: file.sha256,
      key: expected.key,
      version: expected.version,
    });
  });

  it("refuses an output altered after signing", async () => {
    const { store, objects, record } = fixture();
    record(evidence);
    objects.set(expected.key, { bytes: Buffer.from("different output"), version: expected.version });
    expect(await verifySignedArchive(store, expected)).toMatchObject({ ok: false, code: "APPLIER_CODE_MISMATCH" });
  });

  it("refuses an evidence record for another input even under the expected prefix", async () => {
    const { store, record } = fixture();
    const wrong = "a".repeat(64);
    record(
      {
        ...evidence,
        input_sha256: wrong,
        signer_output: { ...evidence.signer_output, key: evidence.signer_output.key.replace(file.sha256, wrong) },
      },
      prefix,
    );
    expect(await verifySignedArchive(store, expected)).toMatchObject({ ok: false, code: "APPLIER_CODE_MISMATCH" });
  });

  it("refuses evidence for a different output version", async () => {
    const { store, record } = fixture();
    record({ ...evidence, output: { ...evidence.output, version: "not-the-approved-version" } });
    expect(await verifySignedArchive(store, expected)).toMatchObject({ ok: false, code: "APPLIER_CODE_MISMATCH" });
  });

  it("refuses a self-consistent receipt when the actual Signer job used another input", async () => {
    const { store, record } = fixture();
    record(evidence);
    const account = "111122223333";
    const installId = "abcd2345";
    const source = {
      bucketName: `wardensec-release-${account}-${installId}`,
      key: "releases/v1.2.3/wardensec-signer.zip",
      version: "source-version",
    };
    const result = { bucketName: `wardensec-signed-${account}-${installId}`, key: evidence.signer_output.key };
    const job = {
      jobId: evidence.job_id,
      jobOwner: account,
      profileName: "warden_profile",
      profileVersion: evidence.profile_version,
      status: "Succeeded",
      source: { s3: source },
      signedObject: { s3: result },
      revocationRecord: null,
    } satisfies SigningJob;
    const s3 = {
      getObject: vi.fn<S3Client["getObject"]>().mockImplementation((bucket, _key, options) =>
        Promise.resolve({
          body: bucket === source.bucketName ? input : output,
          versionId: options?.versionId,
        } as Awaited<ReturnType<S3Client["getObject"]>>),
      ),
      listAllVersions: vi.fn<S3Client["listAllVersions"]>().mockResolvedValue([
        {
          kind: "version",
          key: result.key,
          versionId: evidence.signer_output.version,
          isLatest: true,
          lastModified: new Date(0),
          etag: '"signer-output"',
          size: output.length,
          storageClass: "STANDARD",
        },
      ]),
    };
    const readJob = vi.fn<(id: string) => Promise<SigningJob>>().mockResolvedValue(job);
    const checked: SignedArchiveStore = {
      ...store,
      verifyJob: (receipt, input, name) =>
        verifySignerProvenance(s3, readJob, { account, installId }, receipt, input, name),
    };
    await expect(verifySignedArchive(checked, expected)).resolves.toMatchObject({ ok: true });
    const other = { ...source, key: "releases/v1.2.3/wardensec-verifier.zip" };
    readJob.mockResolvedValue({ ...job, source: { s3: other } });
    await expect(verifySignedArchive(checked, expected)).resolves.toMatchObject({
      ok: false,
      code: "APPLIER_CODE_MISMATCH",
    });
  });

  it("names the function and the step when the record is missing", async () => {
    const { store } = fixture();
    expect(await verifySignedArchive(store, expected)).toEqual({
      ok: false,
      code: "APPLIER_SIGNING_EVIDENCE_MISSING",
      detail: "Run A10 to record the AWS Signer output for wardensec-signer.",
    });
  });
});

it("bounds every Defend function to the vendor input and the exact protected output and signing config", async () => {
  const { store, record } = fixture();
  const defendFile = { ...file, name: "wardensec-verifier.zip" };
  const defendEvidence = {
    ...evidence,
    signer_output: { ...evidence.signer_output, key: `signed/wardensec-verifier/${file.sha256}/job.zip` },
  };
  const release = { text: { files: [defendFile], image: { index: "" } } } as unknown as VerifiedRelease;
  const ids = ["VerifierFunction", "IntakeFunction", "PlanFunction", "OrdersFunction"];
  const intent = {
    target: { kind: "stack", name: "wardensec-defend" },
    parameters: { VerifierCodeSha256: Buffer.from(hash(output), "hex").toString("base64") },
  } as unknown as DeploymentIntent;
  const signing = { store, profileArn: evidence.profile_arn, version: evidence.profile_version, configArn: "config" };
  const template = {
    Resources: Object.fromEntries(
      ids.map((id) => [
        id,
        {
          Type: "AWS::Lambda::Function",
          Properties: {
            Code: { S3Bucket: "bucket", S3Key: expected.key, S3ObjectVersion: expected.version },
            CodeSigningConfigArn: "config",
          },
        },
      ]),
    ),
  };
  const s3 = {
    getObject: () => {
      throw new Error("direct archive read");
    },
  };
  await expect(stackCode(s3, "bucket", intent, template, release, signing)).rejects.toMatchObject({
    code: "APPLIER_SIGNING_EVIDENCE_MISSING",
    message: "Run A17 to record the AWS Signer output for wardensec-defend.",
  });
  record(defendEvidence);
  expect(await stackCode(s3, "bucket", intent, template, release, signing)).toEqual(
    Object.fromEntries(ids.map((id) => [id, file.sha256])),
  );
  const wrongConfig = { ...signing, configArn: "another-config" };
  expect(await stackCode(s3, "bucket", intent, template, release, wrongConfig)).toBeNull();
});

it("opens the exact evidence reader once and never falls back after a refusal", async () => {
  const assumeRole = vi.fn(() => Promise.reject(new Error("reader unavailable")));
  const credentials = vi.fn(() => {
    throw new Error("unexpected deployment credentials");
  });
  const reader = evidenceReader(
    { assumeRole },
    { region: "us-east-1", credentials },
    { account: "111122223333", installId: "abcdefgh" },
  );
  expect(assumeRole).not.toHaveBeenCalled();
  await expect(reader.verifyJob(evidence, file, expected.release)).rejects.toThrow("reader unavailable");
  await expect(reader.subscriptions("arn:aws:sns:us-east-1:111122223333:wardensec-pager", null)).rejects.toThrow(
    "reader unavailable",
  );
  expect(assumeRole).toHaveBeenCalledExactlyOnceWith({
    roleArn: "arn:aws:iam::111122223333:role/Wardensec-Applier-Read",
    roleSessionName: "wardensec-applier-read",
    durationSeconds: 900,
  });
  expect(credentials).not.toHaveBeenCalled();
});
