import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { verifySignedArchive } from "../applier/signing.js";
import { signingEvidenceKey, signingEvidenceText } from "../install/signing-evidence.js";
import type { VerifiedRelease } from "../release/verify.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { type HeldDeployment, pruneDeploymentArtifacts, retainedDeploymentArtifacts } from "./artifact-retention.js";

const account = "111122223333";
const region = "us-east-1";
const installId = "abcd2345";
const currentHash = "1".repeat(64);
const incomingHash = "2".repeat(64);
const signer = "3".repeat(64);
const installedApplier = "4".repeat(64);
const currentTemplate = "5".repeat(64);
const incomingTemplate = "6".repeat(64);

function release(release_sha256: string, template: string, signerDigest = signer): VerifiedRelease {
  return {
    release_sha256,
    text: {
      files: [
        { name: "wardensec-gate.yaml", sha256: template },
        { name: "wardensec-hub.yaml", sha256: template },
        { name: "wardensec-gate.zip", sha256: release_sha256 },
        { name: "wardensec-signer.zip", sha256: signerDigest },
      ],
      canon: [
        { name: "wardensec-gate.yaml", sha256: template },
        { name: "wardensec-hub.yaml", sha256: template },
      ],
    },
  } as unknown as VerifiedRelease;
}

const current = release(currentHash, currentTemplate);
const incoming = release(incomingHash, incomingTemplate);
const retired = "8".repeat(64);
const retiredRelease = release(retired, retired, retired);
const states: HeldDeployment[] = ["wardensec-gate", "wardensec-hub"].map((name) => ({
  target: { kind: "stack", name },
  region,
  before: {
    stack_id: `arn:aws:cloudformation:${region}:${account}:stack/${name}/id`,
    template_sha256: currentTemplate,
    parameters: {
      InstallId: installId,
      ReleaseSha256: currentHash,
      GateZipSha256: currentHash,
      GateZipVersion: "live-version",
    },
  },
}));

describe("the administrator's retained deployment artifacts", () => {
  it("keeps both signed releases, live applier code, signing evidence and its exact outputs", async () => {
    const retained = retainedDeploymentArtifacts(
      current,
      incoming,
      [retiredRelease],
      states,
      installedApplier,
      installId,
    );
    if (!retained) throw new Error("current stack references were refused");
    const output = "7".repeat(64);
    const liveReceipt = `signing/${signer}/${output}/${"a".repeat(64)}.json`;
    const obsoleteReceipt = `signing/${retired}/${retired}/${"b".repeat(64)}.json`;
    const deleted = [
      { Key: `templates/wardensec-gate/${retired}.yaml`, VersionId: "old-template" },
      { Key: `code/${retired}`, VersionId: "old-archive" },
      { Key: `code/${retired}`, VersionId: "old-delete-marker" },
      { Key: obsoleteReceipt, VersionId: "old-record" },
    ];
    const keys = [...retained.keys, liveReceipt, `code/${output}`, `member-code/${output}`].map((Key) => ({
      Key,
      VersionId: "keep",
    }));
    const aws = recordingAws({
      "s3:ListObjectVersions": (input) => ({
        Versions: [...keys, ...deleted.filter(({ VersionId }) => VersionId !== "old-delete-marker")].filter(({ Key }) =>
          Key.startsWith(String(input.Prefix)),
        ),
        DeleteMarkers: deleted.filter(
          ({ Key, VersionId }) => VersionId === "old-delete-marker" && Key.startsWith(String(input.Prefix)),
        ),
        IsTruncated: false,
      }),
      "s3:DeleteObject": () => ({}),
    });
    const permit = vi.fn<() => Promise<boolean>>().mockResolvedValue(true);
    await expect(pruneDeploymentArtifacts({ aws, account, region, installId }, retained, permit)).resolves.toBe(4);
    expect(permit).toHaveBeenCalledTimes(deleted.length);
    expect(aws.calls.filter(({ action }) => action === "DeleteObject").map(({ input }) => input)).toEqual(
      deleted.map((entry) => ({
        ...entry,
        Bucket: `wardensec-templates-${account}-${region}-${installId}`,
        ExpectedBucketOwner: account,
      })),
    );
    expect(aws.calls.filter(({ action }) => action === "ListObjectVersions").map(({ input }) => input.Prefix)).toEqual([
      "templates/",
      "code/",
      "member-code/",
      "signing/",
    ]);
  });

  it("can verify a member archive after pruning its retired release", async () => {
    const digest = (body: Uint8Array) => createHash("sha256").update(body).digest("hex");
    const input = Buffer.from("vendor input");
    const signed = Buffer.from("signing output");
    const inputSha = digest(input);
    const outputSha = digest(signed);
    const old = release(retired, retired, inputSha);
    const retained = retainedDeploymentArtifacts(current, incoming, [old], states, installedApplier, installId);
    if (!retained) throw new Error("current stack references were refused");
    const version = "held-version";
    const live = `member-code/${outputSha}`;
    const profile = `arn:aws:signer:${region}:${account}:/signing-profiles/warden_profile`;
    const evidence = {
      v: 1 as const,
      input_sha256: inputSha,
      profile_arn: profile,
      profile_version: "0123456789",
      job_id: "01234567-0000-0000-0000-000000000001",
      signer_output: { key: `signed/wardensec-fence-writer/${inputSha}/job.zip`, version: "original" },
      output: { sha256: outputSha, key: live, version },
    };
    const data = Buffer.from(signingEvidenceText(evidence));
    const receipt = signingEvidenceKey(evidence, digest(data));
    const orphan = `signing/${inputSha}/${"d".repeat(64)}/${"e".repeat(64)}.json`;
    const objects = new Map([
      [receipt, data],
      [orphan, Buffer.from("retired evidence")],
      [live, signed],
      [`code/${inputSha}`, input],
    ]);
    retained.keys.add(live);
    const aws = recordingAws({
      "s3:ListObjectVersions": ({ Prefix }) => ({
        Versions: [...objects.keys()]
          .filter((key) => key.startsWith(String(Prefix)))
          .map((Key) => ({ Key, VersionId: version })),
      }),
      "s3:DeleteObject": ({ Key }) => {
        objects.delete(String(Key));
        return {};
      },
    });
    await expect(
      pruneDeploymentArtifacts({ aws, account, region, installId }, retained, () => Promise.resolve(true)),
    ).resolves.toBe(1);
    expect(aws.calls.filter(({ action }) => action === "DeleteObject").map(({ input }) => input.Key)).toEqual([orphan]);
    await expect(
      verifySignedArchive(
        {
          list: (prefix) => Promise.resolve([...objects.keys()].filter((key) => key.startsWith(prefix))),
          get: (key) => Promise.resolve(objects.has(key) ? { bytes: objects.get(key) as Buffer, version } : null),
          verifyJob: () => Promise.resolve(true),
        },
        {
          input: { name: "wardensec-fence-writer.zip", bytes: input.length, sha256: inputSha },
          release: "v1.0.0",
          profileArn: profile,
          profileVersion: evidence.profile_version,
          key: live,
          version,
          functionName: "fence writer",
          step: "A17b",
        },
      ),
    ).resolves.toMatchObject({ ok: true });
  });

  it("rechecks live references after each delete", async () => {
    const retained = retainedDeploymentArtifacts(
      current,
      incoming,
      [retiredRelease],
      states,
      installedApplier,
      installId,
    );
    if (!retained) throw new Error("unread retention");
    const aws = recordingAws({
      "s3:ListObjectVersions": ({ Prefix }) => ({
        Versions:
          Prefix === "code/" ? ["first", "second"].map((VersionId) => ({ Key: `code/${retired}`, VersionId })) : [],
      }),
      "s3:DeleteObject": () => ({}),
    });
    const stillCurrent = vi.fn<() => Promise<boolean>>().mockResolvedValueOnce(true).mockResolvedValue(false);
    await expect(
      pruneDeploymentArtifacts({ aws, account, region, installId }, retained, stillCurrent),
    ).resolves.toBeNull();
    expect(aws.calls.filter(({ action }) => action === "DeleteObject").map(({ input }) => input.VersionId)).toEqual([
      "first",
    ]);
  });

  it("does not prune if a deployed template belongs to a different release", () => {
    const changed = states.map((state) => ({
      ...state,
      before: { ...state.before, template_sha256: incomingTemplate },
    })) as HeldDeployment[];
    expect(
      retainedDeploymentArtifacts(current, incoming, [retiredRelease], changed, installedApplier, installId),
    ).toBeNull();
  });

  it("does not delete any version when the held deployments change during enumeration", async () => {
    const retained = retainedDeploymentArtifacts(
      current,
      incoming,
      [retiredRelease],
      states,
      installedApplier,
      installId,
    );
    if (!retained) throw new Error("current stack references were refused");
    const aws = recordingAws({
      "s3:ListObjectVersions": (input) => ({
        Versions: input.Prefix === "code/" ? [{ Key: `code/${retired}`, VersionId: "retired" }] : [],
      }),
    });
    await expect(
      pruneDeploymentArtifacts({ aws, account, region, installId }, retained, () => Promise.resolve(false)),
    ).resolves.toBeNull();
    expect(aws.calls.some(({ action }) => action === "DeleteObject")).toBe(false);
  });
});
