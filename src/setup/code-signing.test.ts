import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { stockKey } from "../gate/release-load.js";
import { AwsCallError } from "../install/aws-call.js";
import { ExitCode, launcherStopExit } from "../model/exit.js";
import { ROOT2_RELEASE, ROOT2_ROOT, sampleManifest } from "../release/__fixtures__/release.js";
import { FIXTURE_ROOT_1, R1_ROOT } from "../release/__fixtures__/root-1.js";
import { rootText } from "../release/__fixtures__/roots.js";
import { signer, type TestSigner } from "../release/__fixtures__/sshsig/sign.js";
import { manifestText } from "../release/manifest.js";
import { ROOT_NAMESPACE } from "../release/root.js";
import { ED25519 } from "../release/sshsig.js";
import { releaseText } from "../release/text.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import { recordingAws } from "./__fixtures__/verified.js";
import type { SetupAws } from "./aws.js";
import {
  isSignedKeyFor,
  isTransientAwsFailure,
  objectSha256,
  SIGNED_CODE_PARAMETERS,
  SIGNED_FILES,
  type SignRequest,
  signedCodeFor,
  signedPrefix,
  signReleaseZip,
} from "./code-signing.js";

//: the verifier zip is signed with the install's own profile, and only after the exact object
// version the job will sign hashed to the digest the verified release lists.

const OWNER = "444455556666";
const ZIP = Buffer.from("the verifier, as released");
const SIGNED = Buffer.from("the verifier, as released, signed");
const OLDER_SIGNED = Buffer.from("an older release's verifier, signed by the same profile");
const sha = (b: Buffer | Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const RELEASE_HEX = sha(ZIP);
const PREFIX = signedPrefix("wardensec-verifier.zip", RELEASE_HEX);
const BUILT_IN = FIXTURE_ROOT_1;
const ROOT2 = rootText({ serial: 2, root: ROOT2_ROOT, release: ROOT2_RELEASE });
const [RA, RB] = ROOT2_RELEASE as TestSigner[];

/** A signed release listing `zipSha` for the verifier, stocked as setup stocks it: by content address. */
function stockedRelease(zipSha: string, o: { signers?: TestSigner[]; also?: Record<string, string> } = {}) {
  const m = sampleManifest();
  (m.files["wardensec-verifier.zip"] as { sha256: string }).sha256 = zipSha;
  for (const [file, digest] of Object.entries(o.also ?? {})) (m.files[file] as { sha256: string }).sha256 = digest;
  // release.json's verifier guard is the verifier zip's hash, so the two move together.
  m.guards = { ...m.guards, verifier: zipSha };
  const json = Buffer.from(JSON.stringify(m));
  const text = Buffer.from(releaseText(manifestText(m)), "latin1");
  const objects = new Map<string, Uint8Array>();
  const put = (b: Uint8Array | string) => {
    const bytes = new Uint8Array(Buffer.from(b));
    objects.set(`sha256/${sha(bytes)}`, bytes);
    return sha(bytes);
  };
  put(text);
  const lines = [`json sha256:${put(json)}`, `root 2 sha256:${put(ROOT2)}`];
  for (const k of o.signers ?? ([RA, RB] as TestSigner[])) {
    lines.push(`sig release.txt ${k.kid} sha256:${put(k.sign(text, RELEASE_NAMESPACE, { counter: 7 }))}`);
  }
  for (const k of [R1_ROOT[0], R1_ROOT[1], ROOT2_ROOT[0], ROOT2_ROOT[1]] as TestSigner[]) {
    lines.push(`sig root ${k.kid} sha256:${put(k.sign(ROOT2, ROOT_NAMESPACE))}`);
  }
  objects.set(stockKey(sha(text)), new TextEncoder().encode(`${lines.sort().join("\n")}\n`));
  return { objects, releaseTextSha256: sha(text), release: m.release };
}

const STOCKED = stockedRelease(RELEASE_HEX);
const SIGNING_JOB = "01234567-0000-0000-0000-000000000001";

interface Call {
  service: string;
  action: string;
  input: Record<string, unknown>;
}

const isStockRead = (c: Call) => c.action === "GetObject" && /^(stock|sha256)\//.test(String(c.input.Key));

function fakeAws(o: {
  source?: Buffer;
  statuses?: string[];
  signedKey?: string;
  signedBucket?: string;
  stocked?: Map<string, Uint8Array>;
  /** The signed key's versions, oldest first; the default is the one the job wrote. */
  versions?: { id: string; body: Buffer }[];
  protectedJob?: { sourceVersion?: string; outputVersion?: string };
  calls: Call[];
}): SetupAws {
  const statuses = [...(o.statuses ?? ["InProgress", "Succeeded"])];
  const stocked = o.stocked ?? STOCKED.objects;
  const versions = o.versions ?? [{ id: "sv-1", body: SIGNED }];
  return {
    call: (service: string, action: string, input: Record<string, unknown>) => {
      o.calls.push({ service, action, input });
      const body = (b: Uint8Array) => ({ Body: { transformToByteArray: () => Promise.resolve(new Uint8Array(b)) } });
      if (action === "GetObject") {
        const key = String(input.Key);
        if (input.Bucket === "wardensec-release-x") {
          if (/\/wardensec-(verifier|signer|fence-writer)\.zip$/.test(key))
            return Promise.resolve({ ...body(o.source ?? ZIP), VersionId: input.VersionId });
          const got = stocked.get(key);
          if (got === undefined) return Promise.reject(Object.assign(new Error("NoSuchKey"), { name: "NoSuchKey" }));
          return Promise.resolve(body(got));
        }
        const v = input.VersionId === undefined ? versions.at(-1) : versions.find((x) => x.id === input.VersionId);
        return v === undefined
          ? Promise.reject(new Error("NoSuchVersion"))
          : Promise.resolve({ ...body(v.body), VersionId: o.protectedJob?.outputVersion ?? v.id });
      }
      if (action === "ListObjectVersions")
        return Promise.resolve({
          IsTruncated: false,
          Versions: versions.map((v) => ({ Key: o.signedKey ?? `${PREFIX}0123abcd-job.zip`, VersionId: v.id })),
        });
      if (action === "StartSigningJob")
        return Promise.resolve({ jobId: o.protectedJob ? SIGNING_JOB : "0123abcd-job" });
      if (action === "DescribeSigningJob")
        return Promise.resolve({
          status: statuses.shift() ?? "InProgress",
          profileName: "wardensec_profile_0",
          ...(o.protectedJob === undefined
            ? {}
            : {
                profileVersion: "0123456789",
                source: {
                  s3: {
                    bucketName: request.releaseBucket,
                    key: `releases/${STOCKED.release}/wardensec-verifier.zip`,
                    version: o.protectedJob.sourceVersion ?? request.sourceVersion,
                  },
                },
              }),
          signedObject: {
            s3: {
              bucketName: o.signedBucket ?? "wardensec-signed-x",
              key: o.signedKey ?? `${PREFIX}0123abcd-job.zip`,
            },
          },
        });
      return Promise.reject(new Error(action));
    },
  } as unknown as SetupAws;
}

const request: SignRequest = {
  file: "wardensec-verifier.zip",
  releaseBucket: "wardensec-release-x",
  release: STOCKED.release,
  sourceVersion: "vers-1",
  releaseSha256: RELEASE_HEX,
  releaseTextSha256: STOCKED.releaseTextSha256,
  profileName: "wardensec_profile_0",
  signedBucket: "wardensec-signed-x",
};

const TRUST = { builtInRoot: BUILT_IN, allowTestRoots: true };
const sign = (aws: SetupAws, over: Partial<SignRequest> = {}, trust: typeof TRUST | null = TRUST) =>
  signReleaseZip({ aws, owner: OWNER, trust, sleep: () => Promise.resolve(), maxPolls: 5 }, { ...request, ...over });

describe("signing the verifier zip with the install's own profile", () => {
  it("publishes the actual version and bytes returned for the approved signing job", async () => {
    const calls: Call[] = [];
    const writer = recordingAws({ "s3:PutObject": () => ({ VersionId: "protected-version" }) });
    const custody = { aws: writer, account: OWNER, region: "us-east-1", installId: "abcd2345" };
    const run = (protectedJob: NonNullable<Parameters<typeof fakeAws>[0]["protectedJob"]>) =>
      signReleaseZip(
        { aws: fakeAws({ calls, protectedJob }), custody, owner: OWNER, trust: TRUST, sleep: () => Promise.resolve() },
        request,
      );
    await expect(run({ sourceVersion: "other-input" })).resolves.toMatchObject({ ok: false });
    await expect(run({ outputVersion: "other-output" })).resolves.toMatchObject({ ok: false });
    expect(writer.calls).toHaveLength(0);
    await expect(run({})).resolves.toMatchObject({
      ok: true,
      protected: { evidence: { job_id: SIGNING_JOB, output: { sha256: sha(SIGNED), version: "protected-version" } } },
    });
    expect(writer.calls).toHaveLength(3);
  });
  it("signs exactly the release's object version, after it hashed to the release's digest, and pins the signed zip", async () => {
    const calls: Call[] = [];
    const r = await sign(fakeAws({ calls }));
    expect(r).toEqual({
      ok: true,
      jobId: "0123abcd-job",
      signed: { key: `${PREFIX}0123abcd-job.zip`, sha256: sha(SIGNED) },
    });
    // The release is verified from its stocked objects first; then the chain as before.
    const stockReads = calls.filter(isStockRead);
    expect(stockReads.length).toBeGreaterThan(0);
    expect(calls.slice(0, stockReads.length).every(isStockRead)).toBe(true);
    calls.splice(0, stockReads.length);
    expect(calls.map((c) => `${c.service}:${c.action}`)).toEqual([
      "s3:GetObject",
      "signer:StartSigningJob",
      "signer:DescribeSigningJob",
      "signer:DescribeSigningJob",
      "s3:ListObjectVersions",
      "s3:GetObject",
    ]);
    expect(calls[0]?.input).toEqual({
      Bucket: "wardensec-release-x",
      Key: `releases/${STOCKED.release}/wardensec-verifier.zip`,
      ExpectedBucketOwner: OWNER,
      VersionId: "vers-1",
    });
    expect(calls[1]?.input).toMatchObject({
      source: {
        s3: {
          bucketName: "wardensec-release-x",
          key: `releases/${STOCKED.release}/wardensec-verifier.zip`,
          version: "vers-1",
        },
      },
      destination: { s3: { bucketName: "wardensec-signed-x", prefix: `signed/wardensec-verifier/${RELEASE_HEX}/` } },
      profileName: "wardensec_profile_0",
    });
    expect(calls[5]?.input).toEqual({
      Bucket: "wardensec-signed-x",
      Key: `${PREFIX}0123abcd-job.zip`,
      ExpectedBucketOwner: OWNER,
      VersionId: "sv-1",
    });
  });

  it("signs nothing when the release bucket holds another zip than the release signed", async () => {
    const calls: Call[] = [];
    const r = await sign(fakeAws({ calls, source: Buffer.from("something else") }));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.why).toMatch(/not the zip release v1\.4\.2 signed/);
    expect(calls.filter((c) => !isStockRead(c)).map((c) => c.action)).toEqual(["GetObject"]);
  });

  it("takes nothing a job wrote outside its prefix or bucket, and nothing from a failed or unfinished job", async () => {
    for (const aws of [
      fakeAws({ calls: [], signedKey: `signed/wardensec-verifier/${"0".repeat(64)}/job.zip` }),
      fakeAws({ calls: [], signedKey: "elsewhere/job.zip" }),
      fakeAws({ calls: [], signedBucket: "someone-elses" }),
    ]) {
      const r = await sign(aws);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.why).toMatch(/wrote somewhere other than/);
    }
    const failed = await sign(fakeAws({ calls: [], statuses: ["Failed"] }));
    expect(failed).toEqual({ ok: false, why: "signing job 0123abcd-job failed; nothing was deployed" });
    const slow = await sign(fakeAws({ calls: [], statuses: [] }));
    expect(slow.ok).toBe(false);
    if (!slow.ok) expect(slow.why).toMatch(/did not finish/);
  });

  it("refuses inputs it cannot name before any call", async () => {
    for (const over of [
      { releaseSha256: "nope" },
      { profileName: "has-dash" },
      { sourceVersion: "" },
      { release: "1.0" },
      { signedBucket: "UPPER" },
    ]) {
      const calls: Call[] = [];
      expect((await sign(fakeAws({ calls }), over)).ok, JSON.stringify(over)).toBe(false);
      expect(calls).toEqual([]);
    }
  });

  it("signs nothing when release.json and the zip were swapped in the bucket: the signed release decides (review v1-14b)", async () => {
    // An in-account writer to the release bucket replaces the zip and rewrites the unsigned release.json to its digest.
    const evil = Buffer.from("attacker code");
    const calls: Call[] = [];
    const r = await sign(fakeAws({ calls, source: evil }), { releaseSha256: sha(evil) });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.why).toMatch(/lists another digest/);
    expect(calls.some((c) => c.action === "StartSigningJob")).toBe(false);
    // Or restocks a release of its own whose release.json lists its zip: its signatures do not verify.
    const forged = stockedRelease(sha(evil), {
      signers: [signer("not a release key a", ED25519), signer("b", ED25519)],
    });
    const f: Call[] = [];
    const r2 = await sign(fakeAws({ calls: f, source: evil, stocked: forged.objects }), {
      releaseSha256: sha(evil),
      releaseTextSha256: forged.releaseTextSha256,
    });
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.why).toMatch(/does not verify against this launcher's root/);
    expect(f.some((c) => c.action === "StartSigningJob")).toBe(false);
    // A launcher without its root, or a release that was never stocked, signs nothing either.
    const n: Call[] = [];
    expect((await sign(fakeAws({ calls: n }), {}, null)).ok).toBe(false);
    expect(n).toEqual([]);
    const m: Call[] = [];
    expect((await sign(fakeAws({ calls: m, stocked: new Map() }))).ok).toBe(false);
    expect(m.some((c) => c.action === "StartSigningJob")).toBe(false);
    // A built-in test root is refused outside the suites.
    const t: Call[] = [];
    expect((await sign(fakeAws({ calls: t }), {}, { builtInRoot: BUILT_IN, allowTestRoots: false })).ok).toBe(false);
    expect(t.some((c) => c.action === "StartSigningJob")).toBe(false);
  });

  it("holds the launcher's verified root as a floor: a chain that does not carry it signs nothing", async () => {
    const root2 = { serial: 2, sha256: sha(new Uint8Array(ROOT2)) };
    const ok = await signReleaseZip(
      {
        aws: fakeAws({ calls: [] }),
        owner: OWNER,
        trust: { ...TRUST, verifiedRoot: root2 },
        sleep: () => Promise.resolve(),
        maxPolls: 5,
      },
      request,
    );
    expect(ok.ok).toBe(true);
    for (const verifiedRoot of [
      { serial: 3, sha256: root2.sha256 },
      { serial: 2, sha256: "0".repeat(64) },
    ]) {
      const calls: Call[] = [];
      const r = await signReleaseZip(
        {
          aws: fakeAws({ calls }),
          owner: OWNER,
          trust: { ...TRUST, verifiedRoot },
          sleep: () => Promise.resolve(),
          maxPolls: 5,
        },
        request,
      );
      expect(r.ok).toBe(false);
      if (!r.ok)
        expect(r.why).toMatch(new RegExp(`does not hold root ${verifiedRoot.serial} as the launcher verified it`));
      expect(calls.some((c) => c.action === "StartSigningJob")).toBe(false);
    }
  });

  it("pins only the one version the job wrote: an older signed zip copied over the key is refused (review v1-14b)", async () => {
    const calls: Call[] = [];
    const r = await sign(
      fakeAws({
        calls,
        versions: [
          { id: "sv-1", body: SIGNED },
          { id: "sv-2", body: OLDER_SIGNED },
        ],
      }),
    );
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.why).toMatch(/holds more than the one version/);
    expect(
      calls.filter((c) => c.service === "s3" && c.input.Bucket === "wardensec-signed-x" && c.action === "GetObject"),
    ).toEqual([]);
  });

  it("accepts a carried key only under this release's prefix", () => {
    expect(isSignedKeyFor(`${PREFIX}job.zip`, "wardensec-verifier.zip", RELEASE_HEX)).toBe(true);
    expect(isSignedKeyFor(`${PREFIX}`, "wardensec-verifier.zip", RELEASE_HEX)).toBe(false);
    expect(isSignedKeyFor(`${PREFIX}a/b.zip`, "wardensec-verifier.zip", RELEASE_HEX)).toBe(false);
    expect(
      isSignedKeyFor(`signed/wardensec-verifier/${"0".repeat(64)}/job.zip`, "wardensec-verifier.zip", RELEASE_HEX),
    ).toBe(false);
  });
});

// the signer and the fence writer run signed zips too.
describe("signing the signer and fence writer zips", () => {
  const SIGNER_ZIP = Buffer.from("the signer, as released");
  const SIGNER_HEX = sha(SIGNER_ZIP);
  const SIGNER_PREFIX = signedPrefix("wardensec-signer.zip", SIGNER_HEX);

  it("names every Defend-path zip and the parameters that carry its signed key and digest", () => {
    expect([...SIGNED_FILES]).toEqual(["wardensec-verifier.zip", "wardensec-signer.zip", "wardensec-fence-writer.zip"]);
    expect(SIGNED_CODE_PARAMETERS["wardensec-signer.zip"]).toEqual({
      key: "SignerSignedKey",
      sha256: "SignerCodeSha256",
    });
    expect(SIGNED_CODE_PARAMETERS["wardensec-fence-writer.zip"]).toEqual({
      key: "FenceWriterSignedKey",
      sha256: "FenceWriterCodeSha256",
    });
    expect(signedPrefix("wardensec-fence-writer.zip", RELEASE_HEX)).toBe(
      `signed/wardensec-fence-writer/${RELEASE_HEX}/`,
    );
  });

  it("signs the signer zip's exact object version under its own prefix, and pins the signed copy", async () => {
    const stocked = stockedRelease(RELEASE_HEX, { also: { "wardensec-signer.zip": SIGNER_HEX } });
    const calls: Call[] = [];
    const aws = fakeAws({
      calls,
      source: SIGNER_ZIP,
      stocked: stocked.objects,
      signedKey: `${SIGNER_PREFIX}0123abcd-job.zip`,
    });
    const r = await sign(aws, {
      file: "wardensec-signer.zip",
      releaseSha256: SIGNER_HEX,
      releaseTextSha256: stocked.releaseTextSha256,
      release: stocked.release,
    });
    expect(r).toEqual({
      ok: true,
      jobId: "0123abcd-job",
      signed: { key: `${SIGNER_PREFIX}0123abcd-job.zip`, sha256: sha(SIGNED) },
    });
    const job = calls.find((c) => c.action === "StartSigningJob")?.input as { source: { s3: Record<string, string> } };
    expect(job.source.s3.key).toBe(`releases/${stocked.release}/wardensec-signer.zip`);
    expect(job.source.s3.version).toBe("vers-1");
  });

  it("refuses an unsigned zip: the release's own key is never a signed key, and another file's prefix is not this one's", async () => {
    expect(isSignedKeyFor(`releases/r1/wardensec-signer.zip`, "wardensec-signer.zip", SIGNER_HEX)).toBe(false);
    expect(isSignedKeyFor(`${SIGNER_PREFIX}job.zip`, "wardensec-signer.zip", SIGNER_HEX)).toBe(true);
    expect(isSignedKeyFor(`${SIGNER_PREFIX}job.zip`, "wardensec-verifier.zip", SIGNER_HEX)).toBe(false);
    // A job that wrote the signer zip outside its own prefix is not taken.
    const stocked = stockedRelease(RELEASE_HEX, { also: { "wardensec-signer.zip": SIGNER_HEX } });
    const r = await sign(
      fakeAws({ calls: [], source: SIGNER_ZIP, stocked: stocked.objects, signedKey: `${PREFIX}0123abcd-job.zip` }),
      {
        file: "wardensec-signer.zip",
        releaseSha256: SIGNER_HEX,
        releaseTextSha256: stocked.releaseTextSha256,
        release: stocked.release,
      },
    );
    expect(r.ok).toBe(false);
  });
});

// A bucket that keeps what each signing job wrote, and jobs that answer as AWS Signer does: one new job id, and so one
// new key, per StartSigningJob.
function signedStore(calls: Call[]) {
  const objects = new Map<string, { id: string; body: Buffer; at: Date; deleted?: boolean }>();
  const jobs = new Map<string, { key: string; profile: string; source: unknown }>();
  let n = 0;
  const aws = {
    call: (service: string, action: string, input: Record<string, unknown>) => {
      calls.push({ service, action, input });
      const body = (b: Uint8Array) => ({ Body: { transformToByteArray: () => Promise.resolve(new Uint8Array(b)) } });
      if (action === "GetObject" && input.Bucket === "wardensec-release-x") {
        const key = String(input.Key);
        if (key.endsWith("/wardensec-verifier.zip")) return Promise.resolve(body(ZIP));
        const got = STOCKED.objects.get(key);
        if (got === undefined) return Promise.reject(Object.assign(new Error("NoSuchKey"), { name: "NoSuchKey" }));
        return Promise.resolve(body(got));
      }
      if (action === "GetObject") {
        const o = objects.get(String(input.Key));
        return o === undefined || o.id !== input.VersionId
          ? Promise.reject(new Error("NoSuchVersion"))
          : Promise.resolve(body(o.body));
      }
      if (action === "StartSigningJob") {
        n += 1;
        const jobId = `job-${n}`;
        const key = `${String((input.destination as { s3: { prefix: string } }).s3.prefix)}${jobId}`;
        objects.set(key, { id: `sv-${n}`, body: Buffer.from(`${SIGNED.toString()} #${n}`), at: new Date(n * 1000) });
        jobs.set(jobId, { key, profile: String(input.profileName), source: input.source });
        return Promise.resolve({ jobId });
      }
      if (action === "DescribeSigningJob") {
        const job = jobs.get(String(input.jobId));
        if (job === undefined) return Promise.reject(new Error("ResourceNotFoundException"));
        return Promise.resolve({
          status: "Succeeded",
          profileName: job.profile,
          source: job.source,
          signedObject: { s3: { bucketName: "wardensec-signed-x", key: job.key } },
        });
      }
      if (action === "ListObjectVersions") {
        const prefix = String(input.Prefix);
        const listed = [...objects].filter(([k]) => k.startsWith(prefix));
        return Promise.resolve({
          IsTruncated: false,
          Versions: listed.map(([Key, o]) => ({ Key, VersionId: o.id, LastModified: o.at })),
          DeleteMarkers: listed.filter(([, o]) => o.deleted === true).map(([Key]) => ({ Key })),
        });
      }
      return Promise.reject(new Error(action));
    },
  } as unknown as SetupAws;
  return { aws, objects };
}

describe("one signed zip for every run of an act (show, then do, then do --plan-sha)", () => {
  const at = {
    file: "wardensec-verifier.zip" as const,
    releaseSha256: RELEASE_HEX,
    profileName: "wardensec_profile_0",
    signedBucket: "wardensec-signed-x",
    carriedKey: null,
  };
  const source = {
    bucket: "wardensec-release-x",
    key: `releases/${STOCKED.release}/wardensec-verifier.zip`,
    version: "vers-1",
  };

  it("signs once, then every later run reads that signing back, so the values the plan hash covers do not move", async () => {
    const calls: Call[] = [];
    const { aws } = signedStore(calls);
    const deps = { aws, owner: OWNER };
    const signNow = async () => {
      const r = await signReleaseZip({ ...deps, trust: TRUST, sleep: () => Promise.resolve(), maxPolls: 5 }, request);
      return r.ok ? r.signed : { unread: r.why };
    };
    expect(await signedCodeFor(deps, at, source, null)).toBeNull();
    const first = await signedCodeFor(deps, at, source, signNow);
    const shown = await signedCodeFor(deps, at, source, null);
    const done = await signedCodeFor(deps, at, source, signNow);
    expect(first).toEqual({ key: `${PREFIX}job-1`, sha256: sha(`${SIGNED.toString()} #1`) });
    expect(shown).toEqual({ ...first, earlier: true });
    expect(done).toEqual(shown);
    expect(calls.filter((c) => c.action === "StartSigningJob")).toHaveLength(1);
  });

  it("does not read back a signing whose object was deleted or that another profile made", async () => {
    const calls: Call[] = [];
    const { aws, objects } = signedStore(calls);
    const deps = { aws, owner: OWNER };
    const sign = () =>
      signReleaseZip({ ...deps, trust: TRUST, sleep: () => Promise.resolve(), maxPolls: 5 }, request).then((r) =>
        r.ok ? r.signed : { unread: r.why },
      );
    await signedCodeFor(deps, at, source, sign);
    const one = objects.get(`${PREFIX}job-1`);
    if (one !== undefined) one.deleted = true;
    expect(await signedCodeFor(deps, at, source, null)).toBeNull();
    await signedCodeFor(deps, at, source, sign);
    expect(await signedCodeFor(deps, { ...at, profileName: "another_profile" }, source, null)).toBeNull();
    expect(await signedCodeFor(deps, at, source, null)).toMatchObject({ key: `${PREFIX}job-2`, earlier: true });
  });

  it("reads every page of the prefix's versions, so an earlier signing past the first page is still found", async () => {
    const calls: Call[] = [];
    const { aws, objects } = signedStore(calls);
    const deps = { aws, owner: OWNER };
    const sign = () =>
      signReleaseZip({ ...deps, trust: TRUST, sleep: () => Promise.resolve(), maxPolls: 5 }, request).then((r) =>
        r.ok ? r.signed : { unread: r.why },
      );
    await signedCodeFor(deps, at, source, sign);
    // The one real signing is listed after a key that is none of this profile's: two pages, one version each.
    objects.set(`${PREFIX}a-decoy`, { id: "sv-decoy", body: Buffer.from("decoy"), at: new Date(9_000_000) });
    const paged = {
      call: (service: string, action: string, input: Record<string, unknown>, out: unknown) => {
        if (action !== "ListObjectVersions") {
          return (aws as unknown as { call: (...a: unknown[]) => Promise<unknown> }).call(service, action, input, out);
        }
        const keys = [...objects.keys()].sort();
        const at = input.KeyMarker === undefined ? 0 : keys.indexOf(String(input.KeyMarker)) + 1;
        const key = keys[at] as string;
        return Promise.resolve({
          Versions: [
            { Key: key, VersionId: (objects.get(key) as { id: string }).id, LastModified: objects.get(key)?.at },
          ],
          IsTruncated: at + 1 < keys.length,
          ...(at + 1 < keys.length ? { NextKeyMarker: key, NextVersionIdMarker: "v" } : {}),
        });
      },
    } as unknown as SetupAws;
    const found = await signedCodeFor({ aws: paged, owner: OWNER }, at, source, null);
    expect(found).toMatchObject({ key: `${PREFIX}job-1`, earlier: true });
    expect(found).not.toBeNull();
  });

  it("does not read back a signing of any object but the release's own version", async () => {
    const calls: Call[] = [];
    const { aws } = signedStore(calls);
    const deps = { aws, owner: OWNER };
    for (const s3 of [
      { bucketName: "wardensec-other-x", key: source.key, version: "vers-1" },
      { bucketName: source.bucket, key: source.key, version: "vers-0" },
    ]) {
      const destination = { s3: { bucketName: "wardensec-signed-x", prefix: PREFIX } };
      await aws.call(
        "signer",
        "StartSigningJob",
        { source: { s3 }, destination, profileName: at.profileName },
        z.unknown(),
      );
    }
    expect(await signedCodeFor(deps, at, source, null)).toBeNull();
    expect(await signedCodeFor(deps, at, { unread: "no release" }, null)).toBeNull();
    expect(calls.filter((c) => c.action === "DescribeSigningJob")).toHaveLength(2);
  });

  it("marks transient settlement read errors (including HTTP 400 throttles) retryable and permanent states non-retryable", async () => {
    const awsErr = (code: string, status: number) => new AwsCallError("s3", "GetObject", code, status);
    const signerErr = (code: string, status: number) => new AwsCallError("signer", "DescribeSigningJob", code, status);
    expect(isTransientAwsFailure(awsErr("ServiceUnavailable", 503))).toBe(true);
    expect(isTransientAwsFailure(awsErr("Throttling", 429))).toBe(true);
    expect(isTransientAwsFailure(signerErr("ThrottlingException", 400))).toBe(true);
    expect(isTransientAwsFailure(signerErr("Throttling", 400))).toBe(true);
    expect(isTransientAwsFailure(awsErr("RequestTimeout", 408))).toBe(true);
    expect(isTransientAwsFailure(signerErr("ValidationException", 400))).toBe(false);
    expect(isTransientAwsFailure(awsErr("AccessDenied", 403))).toBe(false);
    expect(isTransientAwsFailure(awsErr("NoSuchKey", 404))).toBe(false);
    expect(isTransientAwsFailure(awsErr("InvalidObjectState", 403))).toBe(false);

    // End-to-end through signReleaseZip: HTTP 400 ThrottlingException on DescribeSigningJob yields retryable failure.
    const throttled400Aws = {
      call: (_service: string, action: string, input: Record<string, unknown>) => {
        const body = (b: Uint8Array) => ({ Body: { transformToByteArray: () => Promise.resolve(new Uint8Array(b)) } });
        if (action === "GetObject" && input.Bucket === "wardensec-release-x") {
          const key = String(input.Key);
          if (key.endsWith("/wardensec-verifier.zip")) return Promise.resolve(body(ZIP));
          const got = STOCKED.objects.get(key);
          if (got === undefined) return Promise.reject(awsErr("NoSuchKey", 404));
          return Promise.resolve(body(got));
        }
        if (action === "StartSigningJob") return Promise.resolve({ jobId: "job-throttle-400" });
        if (action === "DescribeSigningJob") return Promise.reject(signerErr("ThrottlingException", 400));
        return Promise.reject(new Error(action));
      },
    } as unknown as SetupAws;
    const throttled = await signReleaseZip(
      { aws: throttled400Aws, owner: OWNER, trust: TRUST, sleep: () => Promise.resolve(), maxPolls: 2 },
      request,
    );
    expect(throttled.ok).toBe(false);
    if (!throttled.ok) {
      expect(throttled.retryable).toBe(true);
      expect(launcherStopExit("SIGNER_SETTLEMENT_RETRY")).toBe(ExitCode.RETRY);
    }

    const deniedAws = {
      call: () => Promise.reject(awsErr("AccessDenied", 403)),
    } as unknown as SetupAws;
    const deniedRead = await objectSha256(deniedAws, { bucket: "wardensec-signed-x", key: "k", owner: OWNER });
    expect("unread" in deniedRead && deniedRead.retryable).toBe(false);

    const transientAws = {
      call: () => Promise.reject(awsErr("ServiceUnavailable", 503)),
    } as unknown as SetupAws;
    const transientRead = await objectSha256(transientAws, { bucket: "wardensec-signed-x", key: "k", owner: OWNER });
    expect("unread" in transientRead && transientRead.retryable).toBe(true);

    const multiAws = {
      call: (_service: string, action: string, input: Record<string, unknown>) => {
        const body = (b: Uint8Array) => ({ Body: { transformToByteArray: () => Promise.resolve(new Uint8Array(b)) } });
        if (action === "GetObject" && input.Bucket === "wardensec-release-x") {
          const key = String(input.Key);
          if (key.endsWith("/wardensec-verifier.zip")) return Promise.resolve(body(ZIP));
          const got = STOCKED.objects.get(key);
          if (got === undefined) return Promise.reject(awsErr("NoSuchKey", 404));
          return Promise.resolve(body(got));
        }
        if (action === "StartSigningJob") return Promise.resolve({ jobId: "job-multi" });
        if (action === "DescribeSigningJob")
          return Promise.resolve({
            status: "Succeeded",
            profileName: request.profileName,
            signedObject: { s3: { bucketName: request.signedBucket, key: `${PREFIX}job-multi.zip` } },
          });
        if (action === "ListObjectVersions")
          return Promise.resolve({
            IsTruncated: false,
            Versions: [
              { Key: `${PREFIX}job-multi.zip`, VersionId: "v1" },
              { Key: `${PREFIX}job-multi.zip`, VersionId: "v2" },
            ],
          });
        return Promise.reject(new Error(action));
      },
    } as unknown as SetupAws;
    const multi = await signReleaseZip(
      { aws: multiAws, owner: OWNER, trust: TRUST, sleep: () => Promise.resolve(), maxPolls: 2 },
      request,
    );
    expect(multi.ok).toBe(false);
    if (!multi.ok) expect(multi.retryable).toBeUndefined();
  });
});
