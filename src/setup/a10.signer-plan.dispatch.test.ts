import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { stockKey, verifyStocked } from "../gate/release-load.js";
import { releaseObjectKey, STACK_NAMES } from "../install/contract.js";
import { ROOT2_RELEASE, ROOT2_ROOT, sampleManifest } from "../release/__fixtures__/release.js";
import { FIXTURE_ROOT_1, R1_ROOT } from "../release/__fixtures__/root-1.js";
import { rootText } from "../release/__fixtures__/roots.js";
import type { TestSigner } from "../release/__fixtures__/sshsig/sign.js";
import { releaseCommand } from "../release/command.js";
import { manifestText } from "../release/manifest.js";
import { ROOT_NAMESPACE } from "../release/root.js";
import { codeRecordKey, codeRecordText } from "../release/stock.js";
import { releaseText } from "../release/text.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { catalogueSha256 } from "./catalogue.js";
import { signedPrefix } from "./code-signing.js";
import { type SetupDeps, setupDispatch } from "./dispatch.js";
import { JOURNAL_NDJSON, openJournal } from "./journal.js";

// The dispatcher can preview A10 using the release input digest. Only the approved whole setup can
// start signing and submit the initial Edge deployment.

const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const enc = (s: string) => new TextEncoder().encode(s);

const REGION = "eu-central-1";
const ACCOUNT = "123456789012";
const RELEASE_BUCKET = `wardensec-release-${ACCOUNT}-abcd2345`;
const SIGNED_BUCKET = `wardensec-signed-${ACCOUNT}-abcd2345`;
const CSC = `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-0123456789abcdef0`;
const PROFILE = "wardensec_profile_0";
const HOST = `${RELEASE_BUCKET}.s3.${REGION}.amazonaws.com`;
const SIGNER_ZIP = Buffer.from("the signer, as released");
const SIGNER_SHA = sha(SIGNER_ZIP);
const SIGNER_FILE = "wardensec-signer.zip";
const SIGNER_OBJECT = `releases/v1.4.2/${SIGNER_FILE}`;
const SIGNER_VERSION = `cv-${SIGNER_FILE}`;
const PREFIX = signedPrefix(SIGNER_FILE, SIGNER_SHA);
const TEMPLATE = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: edge\nResources: {}\n");
const TEMPLATE_SHA = sha(TEMPLATE);
const ROOT2 = rootText({ serial: 2, root: ROOT2_ROOT, release: ROOT2_RELEASE });
const [RA, RB] = ROOT2_RELEASE as TestSigner[];

// A release signed under root 2 and stocked as setup stocks it, with A03's code record beside it.
function stockedRelease() {
  const m = sampleManifest();
  (m.files[SIGNER_FILE] as { sha256: string }).sha256 = SIGNER_SHA;
  Object.assign(m.files["wardensec-edge.yaml"] as object, { sha256: TEMPLATE_SHA, bytes: TEMPLATE.length });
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
  for (const k of [RA, RB] as TestSigner[])
    lines.push(`sig release.txt ${k.kid} sha256:${put(k.sign(text, RELEASE_NAMESPACE, { counter: 7 }))}`);
  for (const k of [R1_ROOT[0], R1_ROOT[1], ROOT2_ROOT[0], ROOT2_ROOT[1]] as TestSigner[])
    lines.push(`sig root ${k.kid} sha256:${put(k.sign(ROOT2, ROOT_NAMESPACE))}`);
  objects.set(stockKey(sha(text)), new TextEncoder().encode(`${lines.sort().join("\n")}\n`));
  const entries = Object.entries(m.files)
    .filter(([n, f]) => n.endsWith(".zip") && f.delivery.includes("bucket"))
    .map(([zip, f]) => ({ zip, sha256: f.sha256, version: `cv-${zip}` }));
  objects.set(codeRecordKey(sha(text)), new TextEncoder().encode(codeRecordText(entries)));
  return { objects, textSha: sha(text), text, release: m.release };
}

const STOCKED = stockedRelease();

const A10_PARAMETERS = [
  { name: "ReleaseBucket", from: "releaseBucket" },
  { name: "Release", from: "release" },
  { name: "CodeSigningConfigArn", from: "codeSigningConfigArn" },
  { name: "SignedCodeBucket", from: "signedCodeBucket" },
  { name: "SignerSignedKey", from: "signerSignedKey" },
  { name: "SignerCodeSha256", from: "signerCodeSha256" },
];

type FileAct = { id: string; kind: string; needs: string[]; stack?: Record<string, unknown> };
const A10 = (buildCatalogue({ release: STOCKED.release }).acts as unknown as FileAct[]).find(
  (a) => a.id === "A10",
) as FileAct;

interface SignedObject {
  key: string;
  version: string;
  bytes: Buffer;
  job: string;
  /** The release object version the job signed. */
  source: string;
}

async function harness(
  o: {
    /** Signed zips of the same digest that exist before the act runs. */
    presigned?: readonly { source: string }[];
    /** Where the next signing job says it wrote. */
    writesTo?: string;
  } = {},
) {
  const verified = await verifyStocked(
    {
      get: (k: string) => Promise.resolve(STOCKED.objects.get(k) ?? null),
    },
    STOCKED.textSha,
    FIXTURE_ROOT_1,
    true,
  );
  if (!verified.ok) throw new Error(`fixture release: ${verified.code}`);

  const signedObjects: SignedObject[] = [];
  const jobs = new Map<string, SignedObject>();
  let jobNo = 0;
  const sign = (source: string, at?: string): SignedObject => {
    jobNo += 1;
    const job = `job-${String(jobNo).padStart(4, "0")}`;
    // Two signings of one zip are two different objects: the signature carries its own time.
    const made: SignedObject = {
      key: at ?? `${PREFIX}${job}.zip`,
      version: `sv-${jobNo}`,
      bytes: Buffer.from(`${SIGNER_ZIP.toString()} signed by ${job}`),
      job,
      source,
    };
    jobs.set(job, made);
    signedObjects.push(made);
    return made;
  };
  for (const p of o.presigned ?? []) sign(p.source);
  const startedJobs: Record<string, unknown>[] = [];

  const dir = makeTempDir("warden-a10-signer-");
  writeFileSync(
    join(dir, "answers.json"),
    JSON.stringify({
      v: 3,
      hosting: "ecs",
      region: REGION,
      zone: "wardensec.example.com",
      whereDnsLives: "elsewhere",
      firstOperatorEmail: "you@example.com",
      stateRetentionDays: "30",
      watchScope: "this-account",
    }),
    "utf8",
  );
  // Embedded EKS holds A10 before any write (shared controllers); the signer is planned the same way on ECS.
  writeFileSync(join(dir, "hosting.json"), JSON.stringify({ v: 1, hosting: "ecs" }), "utf8");
  const act = {
    ...A10,
    needs: [],
    stack: { ...A10.stack, parameters: A10_PARAMETERS, defaults: undefined, templateSha256: TEMPLATE_SHA },
  };
  const body = { v: 1 as const, release: STOCKED.release, acts: [act] };
  const acts = join(dir, "acts.json");
  writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
  // The run that verified and stocked the release is on record, as it is by the time A10 runs.
  const opened = openJournal(dir, {
    install_id: "01J0000000000000000000000A",
    actor: "you",
    account: ACCOUNT,
    sessionExpires: null,
    release: STOCKED.release,
    capabilitiesSha256: null,
    actsSha256: null,
  });
  if (!opened.ok) throw new Error(opened.reason);
  opened.journal.append(
    {
      act_id: "A01",
      event: "verified",
      row: "R0",
      status: "done",
      release: { release_sha256: STOCKED.textSha, release_seq: 15, root_serial: 2 },
    },
    new Date("2026-10-23T09:00:00Z"),
  );

  const applied = new Set<string>();
  const notFound = (code: string, status = 404) => new SdkError(code, status);
  const body_ = (b: Uint8Array) => ({ Body: { transformToByteArray: () => Promise.resolve(new Uint8Array(b)) } });
  const sdk = sdkLoader({
    "cloudformation:DescribeStacks": (input) => {
      const name = String(input.StackName);
      const stack = (extra: Record<string, unknown>) => ({
        Stacks: [
          {
            StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/1111`,
            StackName: name,
            StackStatus: "CREATE_COMPLETE",
            CreationTime: new Date("2026-10-22T00:00:00Z"),
            ...extra,
          },
        ],
      });
      if (name === "wardensec-base")
        return stack({ Outputs: [{ OutputKey: "ReleaseBucketName", OutputValue: RELEASE_BUCKET }] });
      if (name === "wardensec-hub")
        return stack({
          Parameters: [
            { ParameterKey: "InstallId", ParameterValue: "abcd2345" },
            { ParameterKey: "AuthorityGeneration", ParameterValue: "01" },
          ],
          Outputs: [
            { OutputKey: "CodeSigningConfigArn", OutputValue: CSC },
            { OutputKey: "SignedCodeBucketName", OutputValue: SIGNED_BUCKET },
            { OutputKey: "CodeSigningProfileName", OutputValue: PROFILE },
          ],
        });
      if (!applied.has(name)) throw new SdkError("ValidationError", 400);
      return stack({});
    },
    "cloudformation:GetTemplateSummary": (input) => {
      const url = new URL(String(input.TemplateURL));
      if (url.host !== HOST || url.pathname.slice(1) !== releaseObjectKey(TEMPLATE_SHA))
        throw new SdkError("ValidationError", 400);
      return {
        Parameters: A10_PARAMETERS.map((p) => ({ ParameterKey: p.name })),
        Capabilities: (A10.stack?.capabilities as string[] | undefined) ?? [],
      };
    },
    "cloudformation:DescribeStackResources": () => ({ StackResources: [] }),
    "cloudformation:DescribeStackEvents": () => ({ StackEvents: [] }),
    "s3:GetObject": (input) => {
      const key = String(input.Key);
      if (input.Bucket === RELEASE_BUCKET) {
        if (key === SIGNER_OBJECT) {
          if (input.VersionId !== undefined && input.VersionId !== SIGNER_VERSION) throw notFound("NoSuchVersion");
          return body_(SIGNER_ZIP);
        }
        const got = STOCKED.objects.get(key);
        if (got === undefined) throw notFound("NoSuchKey");
        return body_(got);
      }
      if (input.Bucket === SIGNED_BUCKET) {
        const made = signedObjects.find(
          (s) => s.key === key && (input.VersionId === undefined || input.VersionId === s.version),
        );
        if (made === undefined) throw notFound("NoSuchKey");
        return body_(made.bytes);
      }
      throw notFound("NoSuchKey");
    },
    "s3:HeadObject": () => {
      throw notFound("NotFound");
    },
    "s3:ListObjectVersions": (input) => {
      if (input.Bucket !== SIGNED_BUCKET) return {};
      const prefix = String(input.Prefix);
      return {
        Versions: signedObjects
          .filter((s) => s.key.startsWith(prefix))
          .map((s) => ({ Key: s.key, VersionId: s.version, LastModified: new Date("2026-10-23T09:30:00Z") })),
      };
    },
    "signer:StartSigningJob": (input) => {
      startedJobs.push(input);
      const source = (input.source as { s3: { version: string } }).s3.version;
      return { jobId: sign(source, o.writesTo).job };
    },
    "signer:DescribeSigningJob": (input) => {
      const made = jobs.get(String(input.jobId));
      if (made === undefined) throw notFound("ResourceNotFoundException");
      return {
        status: "Succeeded",
        profileName: PROFILE,
        source: { s3: { bucketName: RELEASE_BUCKET, key: SIGNER_OBJECT, version: made.source } },
        signedObject: { s3: { bucketName: SIGNED_BUCKET, key: made.key } },
      };
    },
  });

  const gatePlans: { stack: string; keeper_params: Record<string, string> }[] = [];
  let planned = "";
  const gate = clientShaped({
    executor: "gate" as const,
    send(request: unknown) {
      const r = request as { op: string; stack: string; keeper_params?: Record<string, string> };
      if (r.op === "plan") {
        planned = r.stack;
        gatePlans.push({ stack: r.stack, keeper_params: r.keeper_params ?? {} });
        return Promise.resolve({
          ok: true as const,
          op: "plan" as const,
          plan: {
            v: 1 as const,
            executor: "gate" as const,
            plan_sha256: "e".repeat(64),
            stack: r.stack,
            change_set_arn: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/x/2222`,
            release_sha256: STOCKED.textSha,
            template: { file: "wardensec-edge.yaml", raw_sha256: TEMPLATE_SHA, matched: "raw" as const },
            // The install service reads the release bucket itself, as AWS will receive it.
            params: Object.entries({ ...(r.keeper_params ?? {}), ReleaseBucket: RELEASE_BUCKET }).map(
              ([name, value]) => ({
                name,
                class: "keeper" as const,
                value_sha256: sha(value),
                shown: value,
                source: "proposed" as const,
                record_ref: null,
              }),
            ),
            changes_sha256: "d".repeat(64),
            changes: [],
            refusals: [],
          },
        });
      }
      applied.add(planned);
      return Promise.resolve({
        ok: true as const,
        op: "apply" as const,
        change_set_arn: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:changeSet/x/2222`,
        stack: planned,
      });
    },
  });

  let out: string[] = [];
  let err: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: REGION, AWS_PROFILE: "example" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: false,
    now: () => Date.parse("2026-10-23T10:00:00.000Z"),
    sleep: () => Promise.resolve(),
    loader: sdk.loader,
    gate: () => gate,
    releaseTrust: { builtInRoot: FIXTURE_ROOT_1, allowTestRoots: true },
    releaseDir: () =>
      ({
        release: { verified: verified.release, read: (n: string) => (n === "wardensec-edge.yaml" ? TEMPLATE : null) },
        bytes: {
          text: STOCKED.text,
          json: enc("{}"),
          sigs: [],
          roots: [],
          indexes: [{ serial: 2, bytes: enc("index 2") }],
          bootstrapEligible: true,
        },
      }) as never,
  };
  const run = async (...argv: string[]) => {
    out = [];
    err = [];
    const code = await setupDispatch(["setup", ...argv, "--journal", dir, "--steps", acts], deps);
    return { code, text: out.join(""), errors: err.join("") };
  };
  const planShaOf = (text: string) => /--plan-sha ([0-9a-f]{64})/.exec(text.replace(/\\\n */g, ""))?.[1] ?? "";
  return { run, planShaOf, gatePlans, startedJobs, signedObjects, applied, journal: join(dir, JOURNAL_NDJSON), sdk };
}

describe("A10's signer zip, planned before it is signed", () => {
  it("show prints a plan hash and the approving line, with both signer values planned from the zip's digest", async () => {
    const h = await harness();
    const shown = await h.run("show", "--step", "A10");
    expect(shown.code, shown.errors).toBe(0);
    expect(shown.errors).not.toContain("not read");
    expect(h.planShaOf(shown.text)).toMatch(/^[0-9a-f]{64}$/);
    expect(shown.text.replace(/\\\n */g, "").replace(/\s+/g, " ")).toContain(
      `approve it: ${releaseCommand("setup", "do", ["--step", "A10", "--plan-sha", h.planShaOf(shown.text)], "v1.4.2")} --yes`,
    );
    expect(shown.text).toContain(`SignerSignedKey`);
    expect(shown.text).toContain(`${PREFIX}`);
    expect(shown.text).toContain("SignerCodeSha256");
    // Reading signs nothing and writes nothing.
    expect(h.startedJobs).toEqual([]);
    expect(h.sdk.calls.filter((c) => c.service === "signer")).toEqual([]);
  });

  it("show plans the same hash before and after a signed zip of that digest exists", async () => {
    const before = await harness();
    const after = await harness({ presigned: [{ source: SIGNER_VERSION }] });
    const a = before.planShaOf((await before.run("show", "--step", "A10")).text);
    const b = after.planShaOf((await after.run("show", "--step", "A10")).text);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(b).toBe(a);
  });

  it.each([
    ["a fresh archive", {}],
    ["a matching signed archive", { presigned: [{ source: SIGNER_VERSION }] }],
    ["an archive signed from another input version", { presigned: [{ source: "another-version" }] }],
    [
      "an output key outside the signing prefix",
      { writesTo: `signed/wardensec-signer/${"f".repeat(64)}/elsewhere.zip` },
    ],
  ] as const)("requires the approved whole setup before A10 can use %s", async (_label, options) => {
    const h = await harness(options);
    const shown = await h.run("show", "--step", "A10");
    const hash = h.planShaOf(shown.text);
    const done = await h.run("do", "--step", "A10", "--plan-sha", hash, "--yes");
    expect(done.code).toBe(65);
    expect(done.errors).toContain("requires the administrator's approved setup session before founding");
    expect(done.errors).toContain(`Run ${releaseCommand("setup", "go", [], "v1.4.2")}.`);
    expect(h.startedJobs).toEqual([]);
    expect(h.gatePlans).toEqual([]);
    expect(h.applied.has(STACK_NAMES.edge)).toBe(false);
  });

  it("refuses a hash that is not the plan, and signs nothing for it", async () => {
    const h = await harness();
    const done = await h.run("do", "--step", "A10", "--plan-sha", "f".repeat(64), "--yes");
    expect(done.code).not.toBe(0);
    expect(h.startedJobs).toEqual([]);
    expect(h.gatePlans).toEqual([]);
  });
});
