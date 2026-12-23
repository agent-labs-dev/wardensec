import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseAllDocuments } from "yaml";
import { buildCatalogue } from "../../../tools/acts/index.js";
import { GENESIS_TAG } from "../../authority/kernel/read.js";
import type { GateResponse } from "../../gate/api.js";
import { runtimeAwsCaller } from "../../install/aws-call.js";
import { type KubeObject, refOf } from "../../install/kube/address.js";
import { chartObjectKey } from "../../install/kube/identity.js";
import type { SigningEvidence } from "../../install/signing-evidence.js";
import { signingEvidenceKey, signingEvidenceText } from "../../install/signing-evidence.js";
import { FIXTURE_ROOT_1 } from "../../release/__fixtures__/root-1.js";
import { chartArchiveName } from "../../release/blob.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import type { Ledger } from "../../testing/authority-ledger.js";
import { catalogueSha256 } from "../catalogue.js";
import { type SetupDeps, setupDispatch } from "../dispatch.js";
import {
  accessReceipts,
  bindBootstrapInstallId,
  eksAccessFile,
  eksAccessManifest,
  eksAccessSha256,
} from "../eks-access.js";
import { openJournal } from "../journal.js";
import { JOURNAL_CONTEXT } from "./acts.js";
import { defendNetworkFixture } from "./defend-network.js";
import { defendSigning } from "./defend-signing.js";
import { SdkError, sdkLoader } from "./sdk.js";

const retainedCatalogues = new Map<string, string>();
function retainedCatalogueText(release: string): string {
  let retainedCatalogue = retainedCatalogues.get(release);
  if (retainedCatalogue === undefined) {
    const { sha256: _digest, ...body } = buildCatalogue({ release }) as { sha256?: string };
    retainedCatalogue = JSON.stringify({ ...body, sha256: catalogueSha256(body as never) });
  }
  retainedCatalogues.set(release, retainedCatalogue);
  return retainedCatalogue;
}

export async function retainedCli(input: {
  hosting: "ecs" | "eks";
  onOutput?(text: string): void;
  missingVerifierRule?: boolean;
  stock?(key: string): Uint8Array | null;
  full?: boolean;
  preparing?: boolean;
  region: string;
  install: string;
  ledger: Ledger;
  release: VerifiedRelease;
  read(name: string): Uint8Array | null;
  gate(request: unknown): Promise<GateResponse>;
  member: {
    id: string;
    account: string;
    defaults: Record<string, string>;
    template: string;
    regions: string[];
    evidence: SigningEvidence;
  };
}) {
  const { ledger: L, region, install, release, member } = input;
  const account = L.account;
  const bucket = `wardensec-authority-${account}-${install}-g01`;
  const hub = `arn:aws:cloudformation:${region}:${account}:stack/wardensec-hub/1111`;
  const key = signingEvidenceKey(
    member.evidence,
    createHash("sha256").update(signingEvidenceText(member.evidence)).digest("hex"),
  );
  const receipt = Buffer.from(signingEvidenceText(member.evidence));
  const records = L.hub.filter((row) => /^r\/\d{12}\.json$/.test(row.key));
  const params = (p: Record<string, string>) =>
    Object.entries(p).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }));
  const network = defendNetworkFixture({ region, account, install, cluster: "prod-eks" });
  const buckets = {
    release: `wardensec-release-${account}-${install}`,
    signed: `wardensec-signed-${account}-${install}`,
    templates: `wardensec-templates-${account}-${region}-${install}`,
  };
  const admin = { accessKeyId: "admin", secretAccessKey: "fixture", sessionToken: "session" };
  const signing = input.stock && defendSigning(release, input.stock, buckets);
  const sdk = sdkLoader(
    {
      ...(input.hosting === "eks" ? network.handlers : {}),
      ...signing?.handlers,
      "cloudformation:DescribeStacks": (i) => {
        if (input.hosting === "eks" && (i.StackName === "wardensec-defend" || i.StackName === "wardensec-cluster"))
          return { Stacks: [network.stack(i.StackName)] };
        if (i.StackName === "wardensec-base")
          return {
            Stacks: [
              {
                Outputs: [
                  { OutputKey: "InstallId", OutputValue: install },
                  { OutputKey: "ReleaseBucketName", OutputValue: `wardensec-release-${account}-${install}` },
                ],
              },
            ],
          };
        if (i.StackName === "wardensec-hub" || i.StackName === hub)
          return {
            Stacks: [
              {
                StackId: hub,
                StackName: "wardensec-hub",
                StackStatus: "UPDATE_COMPLETE",
                CreationTime: new Date(0),
                Parameters: params({
                  InstallId: install,
                  AuthorityGeneration: "01",
                  ...(input.stock
                    ? {
                        ReleaseSha256: release.release_sha256,
                        ReleaseBucket: buckets.release,
                        KernelSha256: release.manifest.files["authority-kernel.js"]?.sha256 ?? "",
                      }
                    : {}),
                }),
                Outputs: [
                  { OutputKey: "AuthorityBucketName", OutputValue: bucket },
                  { OutputKey: "CodeSigningProfileName", OutputValue: "WardenProfile" },
                  { OutputKey: "SignedCodeBucketName", OutputValue: buckets.signed },
                ],
              },
            ],
          };
        const e = new SdkError("ValidationError", 400);
        e.message = `Stack with id ${i.StackName} does not exist`;
        throw e;
      },
      "iam:ListRoleTags": () => ({ Tags: [{ Key: GENESIS_TAG, Value: L.genesisCommitment }], IsTruncated: false }),
      "s3:ListObjectVersions": (i) =>
        i.Bucket === buckets.signed
          ? { Versions: [{ Key: i.Prefix, VersionId: "signed-version" }], IsTruncated: false }
          : i.Prefix?.toString().startsWith("signing/")
            ? { Versions: [{ Key: key, VersionId: "pinned" }], IsTruncated: false }
            : {
                Versions: (i.Bucket === bucket ? records : []).map((r) => ({
                  Key: r.key,
                  VersionId: r.version_id,
                  LastModified: new Date(r.lm),
                  Size: r.bytes?.length,
                  ETag: '"e"',
                  StorageClass: "STANDARD",
                  IsLatest: true,
                })),
                IsTruncated: false,
              },
      "s3:GetObject": (i) => {
        const bytes =
          signing?.get(i.Bucket, String(i.Key)) ??
          (i.Key === key
            ? receipt
            : records.find((r) => r.key === i.Key && r.version_id === (i.VersionId ?? r.version_id))?.bytes);
        if (!bytes) throw new SdkError("NoSuchKey", 404);
        return {
          VersionId: i.VersionId,
          ContentLength: bytes.length,
          Body: { transformToByteArray: async () => bytes },
        };
      },
      "cloudformation:DescribeStackSet": () => ({
        StackSet: {
          StackSetName: "wardensec-member-defend",
          StackSetId: member.id,
          StackSetARN: `arn:aws:cloudformation:${region}:${account}:stackset/${member.id}`,
          Status: "ACTIVE",
          TemplateBody: member.template,
          PermissionModel: "SELF_MANAGED",
          AdministrationRoleARN: `arn:aws:iam::${account}:role/Wardensec-MemberAdmin`,
          ExecutionRoleName: "Wardensec-MemberExec",
          Parameters: params(member.defaults),
          Tags: [{ Key: "wardensec:member-executor", Value: install }],
        },
      }),
      "cloudformation:ListStackInstances": () => ({
        Summaries: member.regions.map((Region) => ({ Account: member.account, Region, Status: "CURRENT" })),
      }),
      "cloudformation:DescribeStackInstance": (i) => ({
        StackInstance: {
          Account: member.account,
          Region: i.StackInstanceRegion,
          StackSetId: member.id,
          Status: "CURRENT",
          ParameterOverrides: params({ DefendEnabled: "no" }),
        },
      }),
    },
    { Arn: `arn:aws:sts::${account}:assumed-role/Wardensec-Installer/installer`, Account: account },
    undefined,
    undefined,
    ({ service, action, input: request }, actor) => {
      const administrator = actor === admin.accessKeyId;
      if (administrator && request.Bucket === bucket) throw new SdkError("AccessDenied", 403);
      if (
        !administrator &&
        (["ec2", "eks", "signer"].includes(service) ||
          request.Bucket === buckets.templates ||
          request.Bucket === buckets.signed ||
          ["ListStackResources", "DescribeStackSet", "ListStackInstances", "DescribeStackInstance"].includes(action))
      )
        throw new SdkError(service === "ec2" ? "UnauthorizedOperation" : "AccessDenied", 403);
    },
  );
  const dir = makeTempDir("warden-retained-");
  writeFileSync(
    join(dir, "answers.json"),
    JSON.stringify({
      v: input.hosting === "ecs" ? 3 : 2,
      region,
      ...(input.hosting === "ecs" ? { hosting: "ecs" } : { cluster: "prod-eks" }),
      zone: "wardensec.example.com",
      whereDnsLives: "elsewhere",
      firstOperatorEmail: "you@example.com",
      stateRetentionDays: "30",
      watchScope: "this-account",
    }),
  );
  const access = new Map<string, KubeObject>();
  if (input.hosting === "eks") {
    const { chart } = release.text;
    const bytes = input.read(chartArchiveName(chart.version));
    if (!bytes) throw new Error("The retained release lacks its chart.");
    const manifest = eksAccessManifest(
      bytes,
      chart.tgz_sha256,
      install,
      network.endpoint.version,
      undefined,
      release.release_sha256,
      undefined,
      undefined,
      undefined,
      undefined,
      { account, nodeGroup: network.resident.NodeGroupName },
    );
    bindBootstrapInstallId(dir, install);
    writeFileSync(join(dir, eksAccessFile(install)), manifest);
    const receipts = accessReceipts(dir, network.endpoint.arn, eksAccessSha256(manifest));
    receipts.offer();
    for (const doc of parseAllDocuments(manifest)) {
      const object = doc.toJS();
      const ref = refOf(object);
      const uid = `uid-${access.size}`;
      receipts.record(ref, uid);
      access.set(chartObjectKey(ref), {
        ...object,
        metadata: { ...object.metadata, uid, generation: 1, resourceVersion: "1" },
        ...(ref.kind === "ValidatingAdmissionPolicy" ? { status: { observedGeneration: 1, typeChecking: {} } } : {}),
      });
    }
  }
  if (signing) {
    // An upgrade adopts a new release without replacing the original setup journal.
    const opened = openJournal(dir, { ...JOURNAL_CONTEXT, account });
    if (!opened.ok) throw Error(opened.reason);
    opened.journal.append(
      {
        act_id: "A01",
        event: "verified",
        release: { release_sha256: "1".repeat(64) },
      },
      new Date(L.t),
    );
  }
  const steps = join(dir, "acts.json");
  writeFileSync(steps, retainedCatalogueText(release.text.release));
  const output: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: region, AWS_PROFILE: "example" },
    stdout: (s) => void output.push(s),
    stderr: (s) => void output.push(s),
    exists: () => false,
    isTTY: true,
    prompt: () => ({ ask: async () => "", close: () => undefined }),
    now: () => L.t,
    sleep: () => Promise.resolve(),
    loader: sdk.loader,
    releaseTrust: { builtInRoot: FIXTURE_ROOT_1, allowTestRoots: true },
    approvedSetupSession: () => admin,
    eksAccessReader: (_, session) => (ref) =>
      session === admin
        ? Promise.resolve(access.get(chartObjectKey(ref)) ?? null)
        : Promise.reject(new Error("Forbidden")),
    gateInvoke:
      ({ credentials }) =>
      async (request) => {
        if (credentials?.accessKeyId !== "ASIAEXAMPLE") throw new SdkError("AccessDenied", 403);
        const result = await input.gate(request);
        // A rule may change between preparing the archives and receiving the final activation draft.
        if (input.missingVerifierRule && result.ok && result.op === "defend.plan" && result.plan.state === "draft")
          network.clusterGroup.IpPermissions = [];
        return result;
      },
    signingCustody: ({ session }) => ({
      account,
      region,
      installId: install,
      aws: runtimeAwsCaller({
        region,
        loader: sdk.loader,
        credentials: session ?? admin,
        allow: [
          ["signer", "StartSigningJob"],
          ["signer", "DescribeSigningJob"],
          ["s3", "PutObject"],
          ["s3", "ListObjectVersions"],
          ["s3", "GetObject"],
          ["cloudformation", "DescribeStackSet"],
          ["cloudformation", "ListStackInstances"],
          ["cloudformation", "DescribeStackInstance"],
        ],
      }),
    }),
    releaseDir: () =>
      ({
        release: { verified: release, read: input.read },
        bytes: { indexes: [{ serial: 1, bytes: Buffer.from("verified index") }] },
      }) as never,
  };
  const argv = [
    "setup",
    "defend",
    "on",
    ...(input.full ? ["--full"] : []),
    "--region",
    region,
    "--journal",
    dir,
    "--steps",
    steps,
  ];
  const code = await setupDispatch(argv, deps);
  const text = output.join("");
  if (code !== 0) throw new Error(text);
  if (signing && !input.preparing && input.hosting === "eks") {
    network.parameters.DeploymentStage = "active";
    network.resident.DefendEnabled = "yes";
    network.resident.VerifierSecurityGroupId = network.source;
    const complete = await setupDispatch(argv, {
      ...deps,
      gateInvoke: () => () => Promise.resolve({ ok: true, op: "defend.plan", plan: { state: "complete" } }),
    });
    if (complete !== 0 || !sdk.calls.some((call) => call.action === "ListStackResources"))
      throw new Error("The active EKS access entry was not verified");
  }
  if (signing && signing.puts.length !== (input.preparing ? 0 : 6))
    throw new Error("Unexpected archive or evidence writes");
  input.onOutput?.(text);
  const link = /(https:\/\/[^\s]+\/warrant\/?#[A-Za-z0-9_-]+)/.exec(text);
  if (!link?.[1]) throw new Error("no CLI signing warrant: " + text);
  return link[1];
}
