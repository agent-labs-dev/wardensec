import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AwsCallError, runtimeAwsCaller } from "../install/aws-call.js";
import { clusterRecordBytes } from "../install/kube/cluster-record.js";
import type { ControllersRecord } from "../install/kube/controllers.js";
import { codeRecordKey, codeRecordText } from "../release/stock.js";
import { hubAct } from "./__fixtures__/acts.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { SETUP_ACTIONS } from "./actions.js";
import type { SetupAws } from "./aws.js";
import type { Journal, JournalEntry, JournalLine } from "./journal.js";
import {
  isReleaseAct,
  launcherReleaseOf,
  publishInstructionLines,
  readControllers,
  readReleaseAt,
  readReleaseFileSha256,
  readReleaseRow,
  readReleaseVersions,
  recordedReleaseSha,
  recordRelease,
  releaseLocation,
  stockManifestUrl,
} from "./release.js";
import { isCodeZip } from "./stock.js";
import type { ActResult } from "./verify.js";

// R0 — the read that answers the act that comes first. The AWS door here is the real one (src/install/aws-call.ts)
// with a fake S3 module behind its loader, so the allowlist, the zod parse and the error mapping are all real and only
// the wire is fake. That matters twice over here: s3:GetObject has to be IN the setup allowlist for this to work at
// all, and ExpectedBucketOwner has to reach the command, which is asserted below rather than assumed.

const ACCOUNT = "111122223333";
const NOW = new Date("2026-09-13T09:00:00.000Z");

const AT = releaseLocation(
  { bucket: "wardensec-release-111122223333-eu-central-1", release: "v0.4.1" },
  "eu-central-1",
  ACCOUNT,
);

// The release the launcher verified, and A03's code record for it as stockObjects writes it: every zip the release
// delivers by bucket, with the version S3 gave the copy at releases/<release>/<zip>.
const STOCKED = verifiedWith({});
const AT_STOCKED = releaseLocation({ bucket: AT.bucket, release: STOCKED.text.release }, "eu-central-1", ACCOUNT);
const CODE_KEY = codeRecordKey(STOCKED.release_sha256);
const codeEntries = (over: Record<string, string> = {}) =>
  Object.entries(STOCKED.manifest.files)
    .filter(([name]) => isCodeZip(STOCKED, name))
    .map(([zip, f]) => ({ zip, sha256: over[zip] ?? f.sha256, version: `ver-${zip.slice(0, -4)}` }));
const CODE_RECORD = codeRecordText(codeEntries());

type Answer = { body: string | Uint8Array } | { error: Error };

interface Wire {
  aws: SetupAws;
  inputs: Record<string, unknown>[];
  regions: (string | undefined)[];
}

function s3(answer: Answer): Wire {
  const inputs: Record<string, unknown>[] = [];
  const regions: (string | undefined)[] = [];
  const aws = runtimeAwsCaller({
    region: "us-east-1",
    allow: SETUP_ACTIONS,
    sleep: () => Promise.resolve(),
    loader: () =>
      Promise.resolve({
        S3Client: class {
          constructor(readonly config: { region?: string }) {
            regions.push(config.region);
          }
          send(command: { input: Record<string, unknown> }): Promise<unknown> {
            inputs.push(command.input);
            if ("error" in answer) return Promise.reject(answer.error);
            return Promise.resolve({
              Body: {
                transformToByteArray: () =>
                  Promise.resolve(
                    typeof answer.body === "string" ? new TextEncoder().encode(answer.body) : answer.body,
                  ),
              },
              $metadata: { httpStatusCode: 200 },
            });
          }
        },
        GetObjectCommand: class {
          constructor(readonly input: Record<string, unknown>) {}
        },
      }),
  }) as SetupAws;
  return { aws, inputs, regions };
}

function awsError(name: string, httpStatusCode: number): Error {
  const e = new Error(name);
  e.name = name;
  Object.assign(e, { $metadata: { httpStatusCode } });
  return e;
}

// section 3 changed this test's subject: there is no fork to clone and no release to publish by hand. The release is
// the one the launcher verified, and setup stocks it into the bucket the base stack made.
describe("what A01 tells the operator", () => {
  it("asks them to run nothing: no clone, no build, no repository", () => {
    const lines = publishInstructionLines(AT).join("\n");
    expect(lines).toContain("nothing for you to run");
    expect(lines).not.toMatch(/git clone|npm (ci|run)|--repo|github\.com/);
  });

  // The subject changed: R0 reads the stock A03 puts under the release.txt hash, not a manifest under the release name.
  it("says where it will look afterwards", () => {
    const lines = publishInstructionLines(AT, "a".repeat(64)).join("\n");
    expect(lines).toContain(stockManifestUrl(AT.bucket, "a".repeat(64)));
    expect(stockManifestUrl(AT.bucket, "a".repeat(64))).toBe(
      `s3://wardensec-release-111122223333-eu-central-1/stock/${"a".repeat(64)}.txt`,
    );
    expect(lines).toContain("a load that differs stops the install");
  });

  it("before the base stack exists, says there is no bucket yet instead of guessing one", () => {
    const lines = publishInstructionLines({ release: "v0.4.1", unread: "the base stack does not exist yet" }).join(
      "\n",
    );
    expect(lines).toContain("the base stack does not exist yet");
    expect(lines).not.toContain("s3://");
  });

  it("is the step R0 verifies, and no other", () => {
    expect(isReleaseAct(hubAct({ id: "A01", verifiedBy: "R0", kind: "local", stack: undefined }))).toBe(true);
    expect(isReleaseAct(hubAct())).toBe(false);
  });
});

// What an act fills from the release (a card's code versions, A17's verifier digest, the zip a signing job signs) is
// read from what A03 stocks: the code record at stock/<release.txt sha256>.code.txt, held to the verified release.
describe("what a step reads from the release A03 loaded", () => {
  it("reads the zips' object versions from A03's code record, on a call naming the owner, in the install's region", async () => {
    const wire = s3({ body: CODE_RECORD });
    // The release ships the signer zip and neither the helper's nor the install zip: the one it ships is still taken.
    expect(await readReleaseVersions(wire.aws, AT_STOCKED, STOCKED)).toEqual({
      signerCodeVersion: "ver-wardensec-signer",
    });
    expect(wire.inputs).toEqual([{ Bucket: AT.bucket, Key: CODE_KEY, ExpectedBucketOwner: ACCOUNT }]);
    expect(wire.regions).toEqual(["eu-central-1"]);
  });

  it("takes a file's digest from the verified release and its object version from the code record", async () => {
    const wire = s3({ body: CODE_RECORD });
    for (const zip of ["wardensec-verifier.zip", "wardensec-fence-writer.zip"] as const) {
      expect(await readReleaseFileSha256(wire.aws, AT_STOCKED, STOCKED, zip)).toEqual({
        sha256: STOCKED.manifest.files[zip]?.sha256,
        versionId: `ver-${zip.slice(0, -4)}`,
      });
    }
    expect(wire.inputs.every((i) => i.Key === CODE_KEY && i.ExpectedBucketOwner === ACCOUNT)).toBe(true);
  });

  it("takes no version for bytes the release did not sign, nor from a record that leaves a zip out", async () => {
    const other = codeRecordText(codeEntries({ "wardensec-verifier.zip": "9".repeat(64) }));
    expect(await readReleaseVersions(s3({ body: other }).aws, AT_STOCKED, STOCKED)).toBeNull();
    expect(
      await readReleaseFileSha256(s3({ body: other }).aws, AT_STOCKED, STOCKED, "wardensec-verifier.zip"),
    ).toMatchObject({ unread: /not the release's wardensec-verifier.zip/ });
    const short = codeRecordText(codeEntries().filter((e) => e.zip !== "wardensec-signer.zip"));
    expect(await readReleaseVersions(s3({ body: short }).aws, AT_STOCKED, STOCKED)).toBeNull();
  });

  it("reads nothing for a release other than the one the launcher verified", async () => {
    const wire = s3({ body: CODE_RECORD });
    expect(await readReleaseVersions(wire.aws, AT, STOCKED)).toBeNull();
    expect(await readReleaseFileSha256(wire.aws, AT, STOCKED, "wardensec-verifier.zip")).toMatchObject({
      unread: /v0.4.1/,
    });
    expect(wire.inputs).toEqual([]);
  });

  it("says A03 has not loaded it when S3 answers 404, or 403 to an installer without ListBucket", async () => {
    for (const e of [awsError("NoSuchKey", 404), awsError("AccessDenied", 403)]) {
      expect(await readReleaseVersions(s3({ error: e }).aws, AT_STOCKED, STOCKED)).toBeNull();
      expect(
        await readReleaseFileSha256(s3({ error: e }).aws, AT_STOCKED, STOCKED, "wardensec-verifier.zip"),
      ).toMatchObject({ unread: new RegExp(`${CODE_KEY}.*A03`) });
    }
  });

  it("is null or unread, never a throw, when what is there is not a code record", async () => {
    expect(await readReleaseVersions(s3({ body: "{" }).aws, AT_STOCKED, STOCKED)).toBeNull();
    expect(
      await readReleaseFileSha256(s3({ body: "{" }).aws, AT_STOCKED, STOCKED, "wardensec-verifier.zip"),
    ).toMatchObject({ unread: /not a code record/ });
    const slow = s3({ error: awsError("SlowDown", 503) });
    expect(await readReleaseFileSha256(slow.aws, AT_STOCKED, STOCKED, "wardensec-verifier.zip")).toMatchObject({
      unread: /failed with SlowDown/,
    });
  });
});

// section 3: the release bucket is no answer. It is the base stack's ReleaseBucketName output, read with the operator's
// own session; before the base stack exists there is no bucket, and that is said, not guessed.
describe("where the release lives", () => {
  const fake = (answer: () => unknown): { aws: Pick<SetupAws, "call">; calls: string[] } => {
    const calls: string[] = [];
    return {
      calls,
      aws: {
        call: (service: string, action: string, input: Readonly<Record<string, unknown>>) => {
          calls.push(`${service}:${action}:${String(input.StackName)}`);
          try {
            return Promise.resolve(answer());
          } catch (e) {
            return Promise.reject(e);
          }
        },
      } as Pick<SetupAws, "call">,
    };
  };

  it("reads the bucket from the base stack's output and the release from the catalog the run carries", async () => {
    const wire = fake(() => ({
      Stacks: [
        { Outputs: [{ OutputKey: "ReleaseBucketName", OutputValue: "wardensec-release-111122223333-abcdefgh" }] },
      ],
    }));
    const at = await readReleaseAt(wire.aws, "v0.4.1", "eu-central-1", ACCOUNT);
    expect(wire.calls).toEqual(["cloudformation:DescribeStacks:wardensec-base"]);
    expect(at).toEqual({
      bucket: "wardensec-release-111122223333-abcdefgh",
      release: "v0.4.1",
      region: "eu-central-1",
      owner: ACCOUNT,
    });
  });

  it("before the base stack exists, names that and no bucket", async () => {
    const wire = fake(() => {
      throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400);
    });
    const at = await readReleaseAt(wire.aws, "v0.4.1", "eu-central-1", ACCOUNT);
    expect(at).toMatchObject({ release: "v0.4.1" });
    expect("unread" in at && at.unread).toContain("does not exist yet");
  });

  it("refuses an output that is not a bucket name rather than reading from it", async () => {
    const wire = fake(() => ({
      Stacks: [{ Outputs: [{ OutputKey: "ReleaseBucketName", OutputValue: "Not/A/Bucket" }] }],
    }));
    const at = await readReleaseAt(wire.aws, "v0.4.1", "eu-central-1", ACCOUNT);
    expect("unread" in at).toBe(true);
  });
});

// R0 as A01's verifier: the release the launcher verified while nothing is stocked, the stock once it is.
describe("R0 holds A01 to the release the launcher verified", () => {
  const enc = (s: string) => new TextEncoder().encode(s);
  const hex = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
  const TEXT = enc("wardensec-release 15\nend\n");
  const JSON_BYTES = enc('{"v":2}');
  const LAUNCHER = { release: "v0.4.1", releaseSha256: hex(TEXT), jsonSha256: hex(JSON_BYTES), seq: 15, rootSerial: 2 };
  const STOCK = enc(`json sha256:${hex(JSON_BYTES)}\n`);

  const bucket = (objects: Record<string, Uint8Array | Error>) => {
    const calls: Record<string, unknown>[] = [];
    const aws = {
      call: (_service: string, _action: string, input: Readonly<Record<string, unknown>>) => {
        calls.push({ ...input });
        const o = objects[String(input.Key)] ?? new AwsCallError("s3", "GetObject", "NoSuchKey", 404);
        if (o instanceof Error) return Promise.reject(o);
        return Promise.resolve({ Body: { transformToByteArray: () => Promise.resolve(o) } });
      },
    } as Pick<SetupAws, "call">;
    return { aws, calls };
  };
  const row = (aws: Pick<SetupAws, "call">, at: Parameters<typeof readReleaseRow>[0]["at"] = AT, launcher = LAUNCHER) =>
    readReleaseRow({ aws, at, launcher, now: NOW });
  const stocked = (over: Record<string, Uint8Array | Error> = {}) =>
    bucket({ [`stock/${LAUNCHER.releaseSha256}.txt`]: STOCK, [`sha256/${LAUNCHER.releaseSha256}`]: TEXT, ...over });

  it("is done by the launcher's verification on an account with no base stack, and reads no bucket", async () => {
    const b = bucket({});
    const r = await row(b.aws, { release: "v0.4.1", absent: true, unread: "the base stack does not exist yet" });
    expect(r).toMatchObject({ id: "R0", status: "done" });
    expect(r.evidence).toContainEqual({ label: "verified by", value: "the launcher's verification" });
    expect(r.evidence).toContainEqual({ label: "release.txt sha256", value: LAUNCHER.releaseSha256 });
    expect(b.calls).toEqual([]);
  });

  it("claims nothing without a verified release, or when where the bucket is could not be read", async () => {
    const b = bucket({});
    expect(await readReleaseRow({ aws: b.aws, at: AT, launcher: null, now: NOW })).toMatchObject({ status: "waiting" });
    expect(
      await row(b.aws, { release: "v0.4.1", unread: "reading the base stack failed with Throttling" }),
    ).toMatchObject({ status: "waiting" });
    expect(b.calls).toEqual([]);
  });

  it("is done by the launcher while the load is not there, whether S3 answers 404 or, without ListBucket, 403", async () => {
    for (const missing of [
      new AwsCallError("s3", "GetObject", "NoSuchKey", 404),
      new AwsCallError("s3", "GetObject", "AccessDenied", 403),
    ]) {
      const b = bucket({ [`stock/${LAUNCHER.releaseSha256}.txt`]: missing });
      const r = await row(b.aws);
      expect(r, missing.code).toMatchObject({ status: "done" });
      expect(r.evidence).toContainEqual({ label: "verified by", value: "the launcher's verification" });
      expect(b.calls[0]).toMatchObject({ Key: `stock/${LAUNCHER.releaseSha256}.txt`, ExpectedBucketOwner: ACCOUNT });
    }
    const slow = bucket({
      [`stock/${LAUNCHER.releaseSha256}.txt`]: new AwsCallError("s3", "GetObject", "SlowDown", 503),
    });
    expect(await row(slow.aws)).toMatchObject({ status: "waiting" });
  });

  it("is done by the bucket when the load names the same release.json and its release.txt hashes to its name", async () => {
    const b = stocked();
    const r = await row(b.aws);
    expect(r).toMatchObject({ status: "done" });
    expect(r.evidence).toContainEqual({ label: "verified by", value: "the release bucket's load" });
    expect(b.calls.map((c) => c.Key)).toEqual([
      `stock/${LAUNCHER.releaseSha256}.txt`,
      `sha256/${LAUNCHER.releaseSha256}`,
    ]);
    expect(b.calls.every((c) => c.ExpectedBucketOwner === ACCOUNT)).toBe(true);
  });

  it("refuses a load that is not the release the launcher verified, and never passes it", async () => {
    const cases: Record<string, Record<string, Uint8Array | Error>> = {
      "another release.json": { [`stock/${LAUNCHER.releaseSha256}.txt`]: enc(`json sha256:${"9".repeat(64)}\n`) },
      "not a stock manifest": { [`stock/${LAUNCHER.releaseSha256}.txt`]: enc("not a load") },
      "a release.txt of other bytes": { [`sha256/${LAUNCHER.releaseSha256}`]: enc("other bytes") },
      "a release.txt that cannot be read": {
        [`sha256/${LAUNCHER.releaseSha256}`]: new AwsCallError("s3", "GetObject", "AccessDenied", 403),
      },
    };
    for (const [what, over] of Object.entries(cases)) {
      expect(await row(stocked(over).aws), what).toMatchObject({ id: "R0", status: "problem" });
    }
  });

  it("records the release it held A01 to in the journal once, by its release.txt hash, and nothing it did not", () => {
    const lines: JournalLine[] = [];
    const journal = {
      dir: "",
      file: "",
      lines: () => lines,
      render: () => undefined,
      append: (entry: JournalEntry) => {
        const line = {
          act_id: entry.act_id,
          event: entry.event,
          row: entry.row,
          ...entry.release,
        } as unknown as JournalLine;
        lines.push(line);
        return line;
      },
    } as Journal;
    const done: ActResult = { id: "R0", status: "done", summary: "ok", evidence: [], observedAt: NOW.toISOString() };
    recordRelease(journal, LAUNCHER, { ...done, status: "problem" }, NOW);
    recordRelease(journal, LAUNCHER, { ...done, status: "waiting" }, NOW);
    recordRelease(journal, null, done, NOW);
    expect(lines).toEqual([]);
    recordRelease(journal, LAUNCHER, done, NOW);
    recordRelease(journal, LAUNCHER, done, NOW);
    expect(lines).toEqual([
      {
        act_id: "A01",
        event: "verified",
        row: "R0",
        release_sha256: LAUNCHER.releaseSha256,
        release_seq: 15,
        root_serial: 2,
      },
    ]);
    expect(recordedReleaseSha(lines)).toBe(LAUNCHER.releaseSha256);
  });

  it("takes the launcher's release only when the bytes held hash to the name it was verified under", () => {
    const dir = (text: Uint8Array) =>
      ({
        release: { verified: { release_sha256: hex(TEXT), root_serial: 2, text: { release: "v0.4.1", seq: 15 } } },
        bytes: { text, json: JSON_BYTES },
      }) as unknown as Parameters<typeof launcherReleaseOf>[0];
    expect(launcherReleaseOf(dir(TEXT))).toEqual(LAUNCHER);
    expect(launcherReleaseOf(dir(enc("other")))).toBeNull();
    expect(launcherReleaseOf(null)).toBeNull();
  });
});

// R11's read of the gate's cluster record: what the cluster controllers answered when the gate last applied the chart.
// A record is a measurement only in the gate's own shape; anything S3 does not hand over is not read, with S3's answer.
describe("the install service's cluster record, as R11 reads it", () => {
  const ENDPOINT = {
    cluster_arn: "arn:aws:eks:eu-central-1:111122223333:cluster/prod",
    endpoint: "https://ABCDEF.gr7.eu-central-1.eks.amazonaws.com",
    certificate_authority: "LS0tLS1CRUdJTg==",
  };
  const MEASURED: ControllersRecord = {
    kube_plan_sha256: "a".repeat(64),
    measured_at: "2026-10-29T10:00:00.000Z",
    waited_s: 60,
    eso: { state: "settled", object: null, reason: null },
    lbc: { state: "not_reconciling", object: "TargetGroupBinding wardensec-console", reason: null },
  };
  const body = (controllers?: ControllersRecord) =>
    new TextDecoder().decode(
      clusterRecordBytes({ ...ENDPOINT, ...(controllers === undefined ? {} : { controllers }) }),
    );

  it("reads the one key, owner-checked, in the bucket's region, and hands over the measurement", async () => {
    const wire = s3({ body: body(MEASURED) });
    expect(await readControllers(wire.aws, AT)).toEqual({ read: true, record: MEASURED });
    expect(wire.inputs).toEqual([
      {
        Bucket: "wardensec-release-111122223333-eu-central-1",
        Key: "gate/cluster.json",
        ExpectedBucketOwner: ACCOUNT,
      },
    ]);
    expect(wire.regions).toEqual(["eu-central-1"]);
  });

  it("is no measurement when the install service has written its record without one, or none at all", async () => {
    expect(await readControllers(s3({ body: body() }).aws, AT)).toEqual({ read: true, record: null });
    expect(await readControllers(s3({ error: awsError("NoSuchKey", 404) }).aws, AT)).toEqual({
      read: true,
      record: null,
    });
  });

  it("is not read, and says why, for a record outside the install service's shape", async () => {
    for (const text of ["{", JSON.stringify({ v: 1 }), body().replace('"v":1', '"v":2')]) {
      expect(await readControllers(s3({ body: text }).aws, AT), text).toEqual({
        read: false,
        why: "gate/cluster.json is not a record the install service writes",
      });
    }
  });

  // This session may GetObject the one key and may not list the bucket, so S3 answers AccessDenied both for a read it
  // refuses and for a key not written yet: the row says that, and never picks one.
  it("is not read on AccessDenied, which it never takes for an absent record or a refusal alone", async () => {
    const read = await readControllers(s3({ error: awsError("AccessDenied", 403) }).aws, AT);
    expect(read).toEqual({
      read: false,
      why: "S3 answered AccessDenied for gate/cluster.json, its answer both to a read it refuses and, to a session that may not list the bucket, for a key not written yet",
    });
    expect(await readControllers(s3({ error: awsError("SlowDown", 503) }).aws, AT)).toEqual({
      read: false,
      why: "s3:GetObject on gate/cluster.json failed with SlowDown after 8 tries over 1 s",
    });
  });
});
