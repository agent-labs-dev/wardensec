import { createHash } from "node:crypto";
import { z } from "zod";
import { isAccessDenied, isNotFound } from "../install/aws.js";
import { AwsCallError, failedWith } from "../install/aws-call.js";
import type { CheckResult, EvidenceItem } from "../install/checks/types.js";
import { releaseObjectKey as contentKey, type ReleaseFile, STACK_NAMES } from "../install/contract.js";
import { CLUSTER_KEY, parseClusterRecord } from "../install/kube/cluster-record.js";
import type { ControllersRead } from "../install/kube/controllers.js";
import { codeRecordKey, codeVersionsFor, parseCodeRecord, parseStock, stockKey } from "../release/stock.js";
import { parseReleaseText } from "../release/text.js";
import type { VerifiedRelease } from "../release/verify.js";
import type { ReleaseDirPort } from "./a03.js";
import { type Act, SETUP_ROW } from "./act.js";
import { ACT } from "./act-record.js";
import type { SetupAws } from "./aws.js";
import { isTransientAwsCode, isTransientAwsFailure } from "./code-signing.js";
import type { Journal, JournalEntry, JournalLine } from "./journal.js";
import type { ActResult } from "./verify.js";
import { upgradeScope } from "./watch-scope.js";

// R0, A01's verifier (readReleaseRow): the launcher's verified release until it is stocked, then the stock.

const GetObjectOut = z.object({ Body: z.unknown() });

export function isReleaseAct(act: Act): boolean {
  return act.verifiedBy === SETUP_ROW;
}

// Where the release lives: the base stack's bucket. `owner` is the account sts:GetCallerIdentity reported, sent as
// ExpectedBucketOwner on every bucket call.
export interface ReleaseLocation {
  bucket: string;
  installId?: string;
  organizationScoped?: boolean;
  release: string;
  region: string;
  owner: string;
}

/**
 * Where this run's release lives (section 3): the release the launcher verified, which the catalogue this image carries
 * names, in the bucket the base stack made.
 */
export function releaseLocation(
  at: { readonly bucket: string; readonly release: string },
  region: string,
  owner: string,
): ReleaseLocation {
  return { bucket: at.bucket, release: at.release, region, owner };
}

/** A release whose bucket could not be read: the release is known, where it is stocked is not yet. */
export interface ReleaseUnread {
  readonly unread: string;
  readonly release: string;
  // True when the base stack does not exist or names no bucket yet: nothing can have been stocked. Absent when the
  // read itself failed, which says nothing either way.
  readonly absent?: true;
  readonly organizationScoped?: boolean;
}

const BaseOutputs = z.object({
  Stacks: z
    .array(
      z.object({
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .optional(),
        Outputs: z.array(z.object({ OutputKey: z.string().optional(), OutputValue: z.string().optional() })).optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
const BUCKET_NAME = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

/** The release bucket, read from the base stack's ReleaseBucketName output with the operator's own session. */
export async function readReleaseAt(
  aws: Pick<SetupAws, "call">,
  release: string,
  region: string,
  owner: string,
): Promise<ReleaseLocation | ReleaseUnread> {
  try {
    const out = await aws.call("cloudformation", "DescribeStacks", { StackName: STACK_NAMES.base }, BaseOutputs, {
      region,
    });
    const base = out.Stacks?.[0];
    const organizationScoped =
      out.Stacks?.length === 1 && out.NextToken === undefined ? upgradeScope(base?.Parameters) : undefined;
    const scope = organizationScoped === undefined ? {} : { organizationScoped };
    const bucket = base?.Outputs?.find((o) => o.OutputKey === "ReleaseBucketName")?.OutputValue ?? "";
    if (bucket === "") {
      return {
        release,
        ...scope,
        absent: true,
        unread: `the base stack ${STACK_NAMES.base} has no ReleaseBucketName output yet`,
      };
    }
    if (!BUCKET_NAME.test(bucket)) {
      return {
        release,
        ...scope,
        unread: `the base stack ${STACK_NAMES.base} names a ReleaseBucketName that is not a bucket name`,
      };
    }
    const installId = base?.Outputs?.find((o) => o.OutputKey === "InstallId")?.OutputValue;
    return {
      ...releaseLocation({ bucket, release }, region, owner),
      ...scope,
      ...(installId !== undefined && /^[a-z2-7]{8}$/.test(installId) ? { installId } : {}),
    };
  } catch (e) {
    if (isNotFound(e, "ValidationError"))
      return {
        release,
        absent: true,
        unread: `the base stack ${STACK_NAMES.base} does not exist yet, so there is no release bucket`,
      };
    const code = e instanceof AwsCallError ? e.code : "an error";
    return { release, unread: `reading the base stack ${STACK_NAMES.base} failed with ${code}` };
  }
}

/** Where R0 reads a stocked release: the stock manifest A03 puts under the release.txt hash. */
export function stockManifestUrl(bucket: string, releaseSha256: string | null): string {
  return `s3://${bucket}/${releaseSha256 === null ? "stock/<release.txt sha256>.txt" : stockKey(releaseSha256)}`;
}

export function publishInstructionLines(
  at: ReleaseLocation | ReleaseUnread,
  releaseSha256: string | null = null,
): string[] {
  if ("unread" in at) {
    return [
      "",
      `This release, ${at.release}, is the one the launcher verified, and that verification is A01: setup checks it again`,
      `from the root built into this image and records its release.txt hash in your journal. A03 loads it into your`,
      `release bucket once the base stack has made it; until then ${at.unread}. Nothing for you to run.`,
    ];
  }
  return [
    "",
    `This release, ${at.release}, is the one the launcher verified. Setup loads it into ${at.bucket} at A03, by content`,
    `address and add-only; nothing for you to run. Once it is loaded, ${SETUP_ROW} reads ${stockManifestUrl(at.bucket, releaseSha256)}`,
    "and holds it to the release the launcher verified: a load that differs stops the install.",
  ];
}

function result(
  status: CheckResult["status"],
  summary: string,
  evidence: EvidenceItem[],
  now: Date,
  fix?: string,
): ActResult {
  return {
    id: SETUP_ROW,
    status,
    summary,
    evidence,
    observedAt: now.toISOString(),
    ...(fix === undefined ? {} : { fix: { text: fix } }),
  };
}

// Each present exactly when the release ships that zip by bucket: A03 records every such zip or the record is refused.
export interface ReleaseVersions {
  helperCodeVersion?: string;
  responderCodeVersion?: string;
  signerCodeVersion?: string;
}

// The zips each parameter names, from the templates' own ConstraintDescription: HelperCodeVersion is
// releases/<Release>/wardensec-helper.zip, ResponderCodeVersion is releases/<Release>/wardensec-install.zip and
// SignerCodeVersion is releases/<Release>/wardensec-signer.zip.
export const HELPER_ZIP = "wardensec-helper.zip";
export const RESPONDER_ZIP = "wardensec-install.zip";
export const SIGNER_ZIP = "wardensec-signer.zip";

export type StockedRelease = Pick<VerifiedRelease, "release_sha256" | "manifest"> & {
  readonly text: { readonly release: string };
};

// A03's code record for this release: each zip's object version, taken only where the recorded hash is the release's
// own signed line and only when every zip the release delivers by bucket is recorded.
async function readStockedCode(
  aws: Pick<SetupAws, "call">,
  at: ReleaseLocation,
  release: StockedRelease,
): Promise<{ versions: Readonly<Record<string, string>> } | { unread: string; retryable?: boolean }> {
  if (release.text.release !== at.release)
    return {
      unread: `the release the launcher verified is ${release.text.release}, not ${at.release}`,
      retryable: false,
    };
  const key = codeRecordKey(release.release_sha256);
  const where = `s3://${at.bucket}/${key}`;
  const got = await readBytes(aws, at, key);
  if (!got.ok) {
    return {
      unread: got.absent
        ? `${where} is not there for this session to read (${got.code}): A03 puts it`
        : `reading ${where} failed with ${got.code}`,
      retryable: !got.absent && isTransientAwsCode(got.code),
    };
  }
  const entries = parseCodeRecord(got.bytes);
  if (entries === null) return { unread: `${where} is not a code record`, retryable: false };
  const held = codeVersionsFor(entries, release.manifest.files);
  return held.ok ? { versions: held.versions } : { unread: `${where}: ${held.why}`, retryable: false };
}

// A card's code versions. Any failure is null: a value the act cannot fill, never a verdict about the release.
export async function readReleaseVersions(
  aws: Pick<SetupAws, "call">,
  at: ReleaseLocation,
  release: StockedRelease,
): Promise<ReleaseVersions | null> {
  try {
    const code = await readStockedCode(aws, at, release);
    if ("unread" in code) return null;
    const [helper, responder, signer] = [HELPER_ZIP, RESPONDER_ZIP, SIGNER_ZIP].map((z) => code.versions[z]);
    return {
      ...(helper === undefined ? {} : { helperCodeVersion: helper }),
      ...(responder === undefined ? {} : { responderCodeVersion: responder }),
      ...(signer === undefined ? {} : { signerCodeVersion: signer }),
    };
  } catch {
    return null;
  }
}

// One release zip's SHA-256 (hex) as the verified release signs it, and the object version A03 recorded for its copy
// under releases/<release>/: the one version a signing job may sign (A17's verifier digest, A10's signer).
export async function readReleaseFileSha256(
  aws: Pick<SetupAws, "call">,
  at: ReleaseLocation,
  release: StockedRelease,
  file: ReleaseFile | "wardensec-fence-writer.zip",
): Promise<{ sha256: string; versionId: string } | { unread: string; retryable?: boolean }> {
  const sha256 = release.manifest.files[file]?.sha256;
  if (sha256 === undefined)
    return { unread: `the release ${release.text.release} does not list ${file}`, retryable: false };
  try {
    const code = await readStockedCode(aws, at, release);
    if ("unread" in code) return code;
    const versionId = code.versions[file];
    return versionId === undefined
      ? { unread: `A03's code record names no object version for ${file}`, retryable: false }
      : { sha256, versionId };
  } catch (e) {
    return { unread: `reading A03's code record for ${file} failed`, retryable: isTransientAwsFailure(e) };
  }
}

// What R0 says when there is nothing to read it with — no answers, no session. Waiting, never done and never a problem:
// nothing was read, so nothing is claimed (the same rule src/setup/rows.ts keeps for the checklist).
export function unreadRelease(reason: string, now: Date): ActResult {
  return result("waiting", reason, [], now);
}

// ---- A01: the release the launcher verified, then its stock ----

/** The release the launcher verified for this run, as setup verified it again from the root built into this image. */
export interface LauncherRelease {
  readonly release: string;
  /** SHA-256 of the exact release.txt bytes: the release's one name. */
  readonly releaseSha256: string;
  /** SHA-256 of the release.json bytes it was verified with: the stock manifest's `json` line names it. */
  readonly jsonSha256: string;
  readonly seq: number;
  readonly rootSerial: number;
}

const HEX64 = /^[0-9a-f]{64}$/;
const sha256Hex = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

/** The launcher's release from the verified release directory; null when the directory did not verify. */
export function launcherReleaseOf(dir: Pick<ReleaseDirPort, "release" | "bytes"> | null): LauncherRelease | null {
  if (dir === null) return null;
  const v = dir.release.verified;
  // The hash the release was verified under is the hash of the bytes held: anything else is not this release.
  if (!HEX64.test(v.release_sha256) || sha256Hex(dir.bytes.text) !== v.release_sha256) return null;
  return {
    release: v.text.release,
    releaseSha256: v.release_sha256,
    jsonSha256: sha256Hex(dir.bytes.json),
    seq: v.text.seq,
    rootSerial: v.root_serial,
  };
}

export function recordedReleaseSha(lines: readonly JournalLine[]): string | null {
  const recorded = lines.filter(
    (l) => l.act_id === ACT.release && l.event === "verified" && l.row === SETUP_ROW && l.release_sha256 !== undefined,
  );
  return recorded.at(-1)?.release_sha256 ?? null;
}

export function recordRelease(journal: Journal, launcher: LauncherRelease | null, r: ActResult, now: Date): void {
  if (launcher === null || r.id !== SETUP_ROW || r.status !== "done") return;
  if (recordedReleaseSha(journal.lines()) === launcher.releaseSha256) return;
  const entry: JournalEntry = {
    act_id: ACT.release,
    event: "verified",
    row: SETUP_ROW,
    status: "done",
    reason: r.summary,
    release: {
      release_sha256: launcher.releaseSha256,
      release_seq: launcher.seq,
      root_serial: launcher.rootSerial,
    },
  };
  journal.append(entry, now);
}

// The largest object R0 reads whole: the stock manifest's own cap is 256 KiB, and a release.txt is a few KiB.
const READ_MAX_BYTES = 1024 * 1024;

type Read = { ok: true; bytes: Uint8Array } | { ok: false; absent: boolean; code: string };

async function readBytes(aws: Pick<SetupAws, "call">, at: ReleaseLocation, key: string): Promise<Read> {
  try {
    const got = await aws.call(
      "s3",
      "GetObject",
      { Bucket: at.bucket, Key: key, ExpectedBucketOwner: at.owner },
      GetObjectOut,
      { region: at.region },
    );
    const raw = got.Body as { transformToByteArray?: unknown } | null | undefined;
    if (raw === null || typeof raw !== "object" || typeof raw.transformToByteArray !== "function") {
      return { ok: false, absent: false, code: "an unreadable body" };
    }
    const bytes = (await (raw as { transformToByteArray(): Promise<Uint8Array> }).transformToByteArray()) as Uint8Array;
    if (bytes.length > READ_MAX_BYTES) return { ok: false, absent: false, code: "an object too large to be one" };
    return { ok: true, bytes };
  } catch (e) {
    if (!(e instanceof AwsCallError)) throw e;
    // A missing key is 403 to a caller without s3:ListBucket (GetObject, "Permissions"): the installer before A03.
    const absent =
      isNotFound(e, "NoSuchKey") || isNotFound(e, "NotFound") || isNotFound(e, "NoSuchBucket") || isAccessDenied(e);
    return { ok: false, absent, code: e.code };
  }
}

/** The outgoing image digest comes from the bytes bound by the gate's adopted release hash. */
export async function adoptedImageIndex(
  aws: Pick<SetupAws, "call">,
  at: ReleaseLocation,
  sha: string,
): Promise<string | null> {
  if (!/^[a-f0-9]{64}$/.test(sha)) return null;
  const read = await readBytes(aws, at, contentKey(sha));
  if (!read.ok || sha256Hex(read.bytes) !== sha) return null;
  const parsed = parseReleaseText(read.bytes);
  return parsed.ok ? parsed.text.image.index : null;
}

export interface ReleaseRowInput {
  aws: Pick<SetupAws, "call">;
  at: ReleaseLocation | ReleaseUnread;
  launcher: LauncherRelease | null;
  now: Date;
}

/**
 * R0's run(). Done by the launcher's verification while nothing is stocked; done by the bucket only when the stock
 * under this release's hash names the same release.json and its release.txt object hashes to that name; a problem when
 * either differs; waiting when nothing could be read.
 */
export async function readReleaseRow(d: ReleaseRowInput): Promise<ActResult> {
  const l = d.launcher;
  if (l === null) {
    return unreadRelease(
      `${SETUP_ROW} holds A01 to the release the launcher verified, and this run carries no release directory that verifies from the root built into this image. Nothing is claimed about the release.`,
      d.now,
    );
  }
  const named = `${l.release} (release.txt ${l.releaseSha256.slice(0, 16)}, seq ${l.seq}, root ${l.rootSerial})`;
  const evidence: EvidenceItem[] = [
    { label: "release", value: l.release },
    { label: "release.txt sha256", value: l.releaseSha256 },
    { label: "release.json sha256", value: l.jsonSha256 },
  ];
  const byLauncher = (why: string): ActResult =>
    result(
      "done",
      `${named} is the release the launcher verified, verified again here from the root built into this image and recorded in your journal. ${why}; ${SETUP_ROW} holds the bucket's copy to this release once A03 loads it.`,
      [...evidence, { label: "verified by", value: "the launcher's verification" }],
      d.now,
    );
  if ("unread" in d.at) {
    if (d.at.absent === true) return byLauncher(`Nothing is loaded yet: ${d.at.unread}`);
    return unreadRelease(`${SETUP_ROW} could not tell whether ${l.release} is loaded: ${d.at.unread}.`, d.now);
  }
  const at = d.at;
  const stockUrl = stockManifestUrl(at.bucket, l.releaseSha256);
  const stock = await readBytes(d.aws, at, stockKey(l.releaseSha256));
  if (!stock.ok) {
    if (stock.absent) return byLauncher(`${stockUrl} is not there for this session to read (${stock.code})`);
    return unreadRelease(`${SETUP_ROW} could not read ${stockUrl}: ${stock.code}. Nothing is claimed.`, d.now);
  }
  const refused = (summary: string): ActResult =>
    result(
      "problem",
      summary,
      [...evidence, { label: "release bucket", value: at.bucket }],
      d.now,
      "Objects in the release bucket are add-only and never replaced, so setup cannot correct this. Find out who wrote that object: until the load is the release the launcher verified, no step after A01 is planned.",
    );
  const parsed = parseStock(stock.bytes);
  if (parsed === null)
    return refused(`${stockUrl} is not a load manifest, so it is not the release the launcher verified.`);
  if (parsed.json !== l.jsonSha256) {
    return refused(
      `${stockUrl} names release.json ${parsed.json.slice(0, 16)}, and the release the launcher verified is release.json ${l.jsonSha256.slice(0, 16)}. The load is not this release.`,
    );
  }
  const textKey = contentKey(l.releaseSha256);
  const text = await readBytes(d.aws, at, textKey);
  if (!text.ok) {
    return refused(
      `${stockUrl} is there and s3://${at.bucket}/${textKey}, the release.txt it stands for, could not be read (${text.code}). A load is put last, so this is not a load A03 left.`,
    );
  }
  if (sha256Hex(text.bytes) !== l.releaseSha256) {
    return refused(
      `s3://${at.bucket}/${textKey} hashes to ${sha256Hex(text.bytes).slice(0, 16)}, not to the name it is stored under. The load is not this release.`,
    );
  }
  return result(
    "done",
    `${named} is loaded in ${at.bucket}, and the load is the release the launcher verified: ${stockUrl} names its release.json, and its release.txt hashes to its name.`,
    [
      ...evidence,
      { label: "release bucket", value: at.bucket },
      { label: "verified by", value: "the release bucket's load" },
    ],
    d.now,
  );
}

/**
 * R11's read of the gate's cluster record (gate/cluster.json) in the same bucket, owner-checked: what the cluster
 * controllers answered when the gate last applied the chart. No record is no measurement; a record outside the gate's
 * shape, or a read refused, is not read.
 */
export async function readControllers(aws: Pick<SetupAws, "call">, at: ReleaseLocation): Promise<ControllersRead> {
  const failed = (why: string): ControllersRead => ({ read: false, why });
  try {
    const got = await aws.call(
      "s3",
      "GetObject",
      { Bucket: at.bucket, Key: CLUSTER_KEY, ExpectedBucketOwner: at.owner },
      GetObjectOut,
      { region: at.region },
    );
    const raw = got.Body as { transformToByteArray?: unknown } | null | undefined;
    if (raw === null || typeof raw !== "object" || typeof raw.transformToByteArray !== "function") {
      return failed(`S3 answered for ${CLUSTER_KEY} with no body`);
    }
    const bytes = (await (raw as { transformToByteArray(): Promise<Uint8Array> }).transformToByteArray()) as Uint8Array;
    if (bytes.length > READ_MAX_BYTES)
      return failed(`${CLUSTER_KEY} is too large to be a record the install service writes`);
    const rec = parseClusterRecord(bytes);
    if (rec === null) return failed(`${CLUSTER_KEY} is not a record the install service writes`);
    return { read: true, record: rec.controllers ?? null };
  } catch (e) {
    if (isNotFound(e, "NoSuchKey")) return { read: true, record: null };
    // This session may get the one key and may not list the bucket, so S3 answers a key not written yet as it answers
    // a read it refuses: the two are one answer, said as such.
    if (isAccessDenied(e)) {
      return failed(
        `S3 answered ${e.code} for ${CLUSTER_KEY}, its answer both to a read it refuses and, to a session that may not list the bucket, for a key not written yet`,
      );
    }
    if (e instanceof AwsCallError) return failed(`s3:GetObject on ${CLUSTER_KEY} ${failedWith(e)}`);
    return failed(`s3:GetObject on ${CLUSTER_KEY} failed`);
  }
}
