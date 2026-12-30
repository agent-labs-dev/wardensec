import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { refusedAdoptionReads } from "../../tools/adoption-asks.js";
import { applierStackPort } from "../applier/cfn-writer.js";
import { sealApproval } from "../applier/closure.js";
import { bindingDeploymentSequence } from "../applier/release.js";
import { applyDeploymentRequest } from "../applier/request.js";
import { applyVerifiedStack } from "../applier/stack.js";
import { readStartingState, startingStateSha256 } from "../applier/starting-state.js";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import { readParamsManifest } from "../authority/kernel/kinds/install-params.js";
import { manifestJson, TRUST_PATH_FILES } from "../authority/kernel/kinds/release-adopt.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../authority/kernel/trust.js";
import type { HttpRequest } from "../awslite/http.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { lambdaClient } from "../awslite/svc/lambda.js";
import { lambdaVersionsClient } from "../awslite/svc/lambda-versions.js";
import { consoleHarness, VIEWER } from "../console/__fixtures__/signing.js";
import { SignOutcomes } from "../console/authority/decide.js";
import { sealWords } from "../console/pages/ledger.js";
import { ecsValuesForRender, valuesForRender } from "../install/__fixtures__/value-env.js";
import {
  type DeploymentIntent,
  deploymentIntentSha256,
  deploymentTemplateLocation,
  HUB_DEPLOYMENT_ARCHIVES,
} from "../install/deployment-intent.js";
import { type DeploymentReview, deploymentReviewKey } from "../install/deployment-review.js";
import { ECS_SERVICES } from "../install/ecs-ready.js";
import { releaseLines } from "../install/param-sources.js";
import { deploymentRulesHold } from "../install/template-parameters.js";
import { lineStdout } from "../obs/line.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { parseTemplateStrict } from "../release/canon.js";
import { installImageRepositoryUri } from "../release/image-source.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import { stockKey } from "../release/stock.js";
import { runtimeInputs, runtimePublication } from "../runtime/ecs-runtime-inputs.js";
import { ECS_WORKLOADS } from "../runtime/ecs-workload-render.js";
import { cloudFormationUpdates, observeUpdate } from "../setup/__fixtures__/observe-update.js";
import { reviewUpgradeDeployments } from "../setup/deployment-review.js";
import { headGateClient } from "../setup/gate-client.js";
import { reviewRuntimeInputs } from "../setup/runtime-review.js";
import { CREDS } from "../testing/__fixtures__/awslite-fake.js";
import { HOUR, iso, keeperId, Ledger, newKey, type Placed, setAway } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { adoptionImage, adoptionRegistry } from "./__fixtures__/adoption-image.js";
import { V010_ECS_TEMPLATE, v010EcsRender } from "./__fixtures__/ecs-v010.js";
import {
  ACCOUNT,
  CONTEXT,
  ENV,
  HeadWorld,
  headRelease,
  INSTALL,
  POOL,
  REGION,
  startingValues,
} from "./__fixtures__/head-world.js";
import { A, B, DAY, T0 } from "./__fixtures__/stocked.js";
import { FACT_PARAMETERS, GATE_STACK_NAMES, type GateResponse } from "./api.js";
import { decideConsent, releaseFacts } from "./apply/consent.js";
import { bindingAdoption } from "./apply/rollback.js";
import { gateAliasProof } from "./code-pin.js";
import { invokeGate } from "./handler.js";
import * as adoption from "./health-rollback.js";
import { type JournalSource, readJournal, readJournalAdoption, readJournalAdoptions } from "./journal.js";
import { PRE_GENESIS_STACKS } from "./mode.js";
import { plannedParams, preGenesisRead } from "./planned-params.js";
import { verifyStocked } from "./release-load.js";
import { WAIT_WORDS } from "./release-return.js";

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

// The gate's code is the release's own: while the v0.1.0 gate is the one installed, plans are held to its render.
const gateRender = vi.hoisted(() => ({ v010: false }));
vi.mock("../runtime/ecs-workload-render.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../runtime/ecs-workload-render.js")>();
  return {
    ...real,
    ecsGeneratedResources: (manifest: string) =>
      gateRender.v010 ? v010EcsRender() : real.ecsGeneratedResources(manifest),
  };
});

beforeEach(() => {
  gateRender.v010 = false;
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});
afterEach(() => vi.restoreAllMocks());

const MIN = 60_000;
const sha = (bytes: string | Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const response = (body: unknown) => ({ status: 200, headers: {}, body: Buffer.from(JSON.stringify(body)) });
const previous = adoptionImage(15, "v1.4.2", true);
const next = adoptionImage(16, "v1.4.3", true);
const runtimeName = "wardensec-ecs";
const gateName = "wardensec-gate";
const taskDefinition = (name: string, revision: number) =>
  `arn:aws:ecs:${REGION}:${ACCOUNT}:task-definition/${name}:${revision}`;

/** The hash of a release's install service package, as the Gate stack names it. */
const zip = (r: HeadWorld["rel"]) => r.m.files["wardensec-gate.zip"]?.sha256 as string;

function world(
  candidate = next,
  bootstrap = false,
  legacyGateArchive = false,
  hosting: "ecs" | "eks" = "ecs",
  fromV010 = false,
) {
  const files = { ...previous.opts.files, ...(fromV010 ? { "wardensec-ecs.yaml": V010_ECS_TEMPLATE } : {}) };
  const w = new HeadWorld(headRelease({ ...previous.opts, files, legacyGateArchive }));
  w.L.t = T0 + 2 * DAY;
  w.stack("base", startingValues("base"), {
    InstallId: INSTALL,
    ImageRepositoryUri: installImageRepositoryUri(ACCOUNT, REGION, INSTALL),
  });
  w.stack("hub", startingValues("hub", { Hosting: hosting, ProxiedRegions: REGION }), {
    SecretsReaderRoleArn: `arn:aws:iam::${ACCOUNT}:role/wardensec-secrets-reader`,
    StateBucketName: `wardensec-state-${ACCOUNT}-${INSTALL}`,
    PushStagedSecretArn: `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:wardensec/${INSTALL}/push-staged-aBcD12`,
    StateRetentionDays: "400",
    LedgerLogGroupArn: `arn:aws:logs:${REGION}:${ACCOUNT}:log-group:/wardensec/ledger/${INSTALL}:*`,
    AuthorityBucketName: ENV.AUTHORITY_BUCKET,
    PagerTopicArn: `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`,
    ProxiedRegions: REGION,
    WorkloadEgressHosts: "",
    VpceIds: "",
  });
  const edge = JSON.stringify(ecsValuesForRender)
    .replaceAll("eu-central-1", REGION)
    .replaceAll("111111111111", ACCOUNT)
    .replaceAll("abcdefgh", INSTALL);
  w.stack("edge", startingValues("edge"), { UserPoolId: POOL, ValuesForRender: edge });
  const version = (r: typeof w.rel) => w.gateCodeVersion(r) as string;
  w.stack(
    "gate",
    startingValues("gate", {
      Hosting: hosting,
      ClusterName: hosting === "ecs" ? "" : (ENV.CLUSTER_ARN.split("/").at(-1) ?? ""),
      ClusterSecurityGroupId: hosting === "ecs" ? "" : "sg-0123456789abcdef0",
      VpcId: hosting === "ecs" ? "" : "vpc-0123456789abcdef0",
      PrivateSubnetIds: hosting === "ecs" ? "" : "subnet-0123456789abcdef0,subnet-0123456789abcdef1",
      GateBootstrap: "no",
      AuthorityBucket: ENV.AUTHORITY_BUCKET,
      GateZipKey: "stock",
      GateZipSha256: zip(w.rel),
      GateZipVersion: version(w.rel),
    }),
  );
  w.stageSignInFoundation();
  const deployed = (r: typeof w.rel, revision: string) => {
    const template = Buffer.from(r.contents.get("wardensec-gate.yaml") as Uint8Array).toString();
    const stack = w.stacks.get(gateName);
    if (stack) stack.template = template;
    w.liveGate = {
      template,
      version: revision,
      digest: Buffer.from(zip(r), "hex").toString("base64"),
    };
  };
  deployed(w.rel, "1");
  // An adopted release changes the gate's code; CloudFormation names the property it modifies.
  w.changesOf.set(gateName, [
    { action: "Modify", id: "GateFunction", type: "AWS::Lambda::Function", replacement: "False", property: "Code" },
  ]);
  const snapshotText = JSON.stringify([{ stack: "gate", name: "Hosting", value_sha256: sha("ecs"), shown: "ecs" }]);
  const snapshotKey = `gate/runtime/${sha(snapshotText)}`;
  w.putBytes(w.release, snapshotKey, Buffer.from(snapshotText));
  const snapshot = JSON.stringify({
    key: snapshotKey,
    version: w.release.latest(snapshotKey)?.versionId,
    sha256: sha(snapshotText),
  });
  const zone = REGION === "us-east-1" ? "use1" : "euw1";
  w.stack(
    "runtime",
    startingValues("runtime", {
      Workload: "on",
      FootprintSize: "small",
      ZoneA: `${zone}-az1`,
      ZoneB: `${zone}-az2`,
      ConfigSha256: sha("previous config"),
      ConfigVersion: "v1",
      LogConfigSha256: sha("previous log config"),
      LogConfigVersion: "v2",
      EgressConfigSha256: sha("previous egress config"),
      EgressConfigSha16: sha("previous egress config").slice(0, 16),
      EgressConfigVersion: "v3",
      FounderEmail: valuesForRender.first_operator,
      ConsoleTargetGroupArn: JSON.parse(edge).tg_console_arn,
      ReleaseSeq: String(w.rel.m.seq),
      ReleaseVersion: w.rel.m.release.replace(/^v/, ""),
      KernelSha256: w.rel.m.files["authority-kernel.js"]?.sha256 as string,
      InstallParams: snapshot,
      ReleaseSha256: w.rel.sha,
      ImageDigest: previous.image.index,
    }),
    { EdgeSubnetCidrs: ecsValuesForRender.edge_subnet_cidrs.join(",") },
  );
  if (bootstrap) {
    w.live("gate").GateBootstrap = "yes";
    const gate = w.stacks.get(gateName);
    if (!gate) throw new Error("missing gate fixture");
    gate.created = new Date(w.L.t).toISOString();
  } else w.genesis({ snapshot: (params) => params.filter((p) => (p as { stack: string }).stack !== "runtime") });

  const calls: string[] = [];
  const archiveShas = new WeakMap<HttpRequest, string>();
  let stageGate = false;
  const claims = new Set<string>();
  const signedRequests: unknown[] = [];
  let corruptGateRead = false;
  let archiveReadDenied = false;
  let runtimeTemplateRead: (() => void) | undefined;
  let seen: ((req: HttpRequest) => void) | undefined;
  let applierAheadS = 0;
  let missingAlias = false;
  let loseAliasAfterPlan = false;
  let wrongAliasAfterPlan = false;
  let dropJournal = false;
  let dropDeploymentReceipt = false;
  let staleRuntime = false;
  let lostRuntimeReply = false;
  let runtimeReceiptUnavailable = false;
  w.evidence.unread = (intent) =>
    dropDeploymentReceipt || (runtimeReceiptUnavailable && intent.target.name === runtimeName);
  let losePlanReply: "before" | "after" | null = null;
  let planSends = 0;
  let stopping = false;
  let desiredCount: number | undefined = 1;
  let unhealthy = false;
  let primaryRevision: number | null = null;
  let runtimeRevision = 1;
  const images = [candidate, previous];
  // The image each task-definition revision names: the installed release's first, then one per runtime update.
  const revisionImages = new Map([[1, previous.image.index]]);
  let scanner: { revision: number; imageDigest: string } | undefined;
  let omitTask = false;
  let omitDigest = false;
  let tasks = ECS_SERVICES.map(() => previous.image.platforms["linux/amd64"].manifest);
  const setDefinitions = (revision: number) => {
    runtimeRevision = revision;
    for (const { id, short } of Object.values(ECS_WORKLOADS)) {
      w.stackResources.set(`${runtimeName}/${id}TaskDefinition`, taskDefinition(`wardensec-${short}`, revision));
    }
  };
  setDefinitions(1);
  const runtimeChanges = [
    ...Object.values(ECS_WORKLOADS).map(({ id }) => ({
      action: "Modify",
      id: `${id}TaskDefinition`,
      type: "AWS::ECS::TaskDefinition",
      replacement: "True",
    })),
    ...["Console", "Egress", "Lane"].map((id) => ({
      action: "Modify",
      id: `${id}Service`,
      type: "AWS::ECS::Service",
      replacement: "False",
    })),
    { action: "Modify", id: "ScannerSchedule", type: "AWS::Scheduler::Schedule", replacement: "False" },
  ];
  w.changesOf.set(runtimeName, runtimeChanges);

  const taskArn = (i: number) => `arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec/${String(i + 1).padStart(32, "0")}`;
  const transport = async (req: HttpRequest): ReturnType<typeof w.transport> => {
    seen?.(req);
    const activeArchive = w.live("gate").GateZipSha256;
    if (activeArchive && req.host.startsWith(`${w.deployment.name}.s3.`)) archiveShas.set(req, activeArchive);
    if (archiveReadDenied && req.method === "GET" && req.host.startsWith(`${w.deployment.name}.s3.`)) {
      w.requests.push(req);
      return { status: 403, headers: {}, body: Buffer.from("<Error><Code>AccessDenied</Code></Error>") };
    }
    if (req.host.startsWith("lambda.") && req.path.endsWith("/wardensec-applier/invocations")) {
      const request = JSON.parse(req.body.toString());
      signedRequests.push(request);
      const intent = JSON.parse(request.intent) as DeploymentIntent;
      if (staleRuntime && intent.target.name === runtimeName) {
        w.evidence.index(request.approval_sha256, request.intent_hashes);
        await sealApproval(
          request.approval_sha256,
          deploymentIntentSha256(intent),
          "APPLIER_STATE_CHANGED",
          request.intent_hashes,
          undefined,
          w.L.t,
          async (key) => w.evidence.objects.get(key) ?? null,
          (key, bytes) => {
            w.evidence.objects.set(key, bytes);
            return Promise.resolve();
          },
        );
        return response({ ok: false, code: "APPLIER_STATE_CHANGED" });
      }
      if (intent.target.name === gateName && !stageGate) return response({ ok: false });
      const manifests = new Map(
        [...w.release.objects]
          .filter(({ key }) => /^sha256\/[0-9a-f]{64}$/.test(key))
          .map(({ key, body }) => [key.slice(7), body] as const),
      );
      // Read again for every authorization, as in src/applier/ledger-reader.ts.
      const ledger = () => ({
        input: w.L.input({
          sts_account_id: ACCOUNT,
          trust: {
            models: [],
            release: {
              release_sha256: w.rel.sha,
              kernel_sha256: "b".repeat(64),
              params_sha256: w.rel.m.params_sha256,
            },
            manifests,
          },
        }),
        now: w.L.now(0, applierAheadS),
      });
      const out = await applyDeploymentRequest(
        {
          account: ACCOUNT,
          installId: INSTALL,
          readLedger: () => Promise.resolve(ledger()),
          returns: {
            async facts(hash) {
              const held = await verifiedRelease(hash);
              return held && releaseFacts(held);
            },
            console: () => Promise.resolve(hosting === "ecs" ? w.stacks.get(runtimeName)?.status : undefined),
            installed: () => Promise.resolve(w.live("gate").GateZipSha256 ?? null),
          },
          // As in src/applier/handler.ts: only the release that the verified adoption history ends at.
          async verifiedRelease(hash) {
            const { input, now } = ledger();
            const state = fold(input, now);
            if (state.degraded !== null || state.trust.adopted?.release_sha256 !== hash) return null;
            const { adoptions } = state.install_records;
            const seq = await bindingDeploymentSequence(stockedObjects, FIXTURE_ROOT_1, adoptions, hash, true);
            return seq === null ? null : verifiedRelease(hash);
          },
          template(file, digest) {
            const key = deploymentTemplateLocation({
              account: ACCOUNT,
              installId: INSTALL,
              storeRegion: REGION,
              stack: file.slice(0, -5),
              sha256: digest,
              version: "",
            }).key;
            const held = w.release.latest(key);
            return Promise.resolve(held ? { bytes: held.body, version: held.versionId } : null);
          },
          accountRole: () => Promise.resolve("standalone"),
          pagerRefusal: async () => null,
          verifiedCode(_intent, _template, release) {
            if (intent.target.name === "wardensec-hub") {
              const codes: Record<string, string> = {};
              for (const name of Object.keys(intent.code)) {
                const file = HUB_DEPLOYMENT_ARCHIVES[name as keyof typeof HUB_DEPLOYMENT_ARCHIVES];
                const digest = release.manifest.files[file]?.sha256;
                if (!digest) return Promise.resolve(null);
                codes[name] = digest;
              }
              return Promise.resolve(codes);
            }
            const file = intent.target.name === gateName ? "wardensec-gate.zip" : undefined;
            const sha = file
              ? release.text.files.find((item) => item.name === file)?.sha256
              : release.text.image.index.slice(7);
            return Promise.resolve(sha ? Object.fromEntries(Object.keys(intent.code).map((key) => [key, sha])) : null);
          },
          async claim(intention, hash, apply) {
            if (claims.has(hash)) return "replay";
            claims.add(hash);
            const current = await readStartingState(cfn, intention);
            if (!current || startingStateSha256(current) !== intention.before_sha256) return "state_changed";
            await apply();
            return "applied";
          },
          async apply(intention, template, stillApproved) {
            const where = deploymentTemplateLocation({
              account: ACCOUNT,
              installId: INSTALL,
              storeRegion: REGION,
              stack: template.file.slice(0, -5),
              sha256: intention.template_sha256,
              version: template.version,
            });
            const verified = await verifiedRelease(intention.release_sha256);
            const file = verified?.text.files.find(({ name }) => name === template.file);
            const digest = verified?.text.canon.find(({ name }) => name === template.file);
            const held = w.release.latest(where.key);
            if (!file || !digest || !held) return "refused";
            const writer = applierStackPort(cfn);
            const expected = verified?.manifest.files["wardensec-gate.zip"]?.sha256;
            return applyVerifiedStack(
              {
                cfn: writer,
                clock: { now: Date.now, sleep: () => Promise.resolve() },
                artifactRegion: REGION,
                async stillApproved() {
                  if (
                    intention.target.name === runtimeName &&
                    (!expected ||
                      (await gateAliasProof(aliases, expected, { hosting: "ecs", hasCluster: false })).kind !==
                        "proven")
                  )
                    return false;
                  return stillApproved();
                },
                async execute(arn) {
                  const description = await cfn.describeChangeSet(arn, null);
                  await cfn.executeChangeSet(arn, description.changeSetName, description.stackId);
                },
              },
              intention,
              { file, canon: digest, bytes: held.body, version: template.version },
              [],
            );
          },
        },
        request,
      ).catch((error: unknown) => ({ ok: false, code: error instanceof Error ? error.message : "failed" }));
      if (out.ok) w.recordDeployment(request.approval_sha256, request.intent);
      else calls.push(`applier refusal for ${intent.target.name}: ${out.code}`);
      return response(out);
    }
    if (req.host.startsWith("ecs.")) calls.push(req.headers["x-amz-target"] ?? "ECS");
    if (req.host.startsWith("lambda.")) calls.push(req.path);
    if (req.host.startsWith("lambda.") && req.path.endsWith("/aliases/live")) {
      const retire = req.path.includes("/wardensec-gate-retire/");
      if (req.path.includes("-kube/") || (retire && missingAlias))
        return { ...response({ message: "function not found" }), status: 404 };
    }
    const image = adoptionRegistry(req, ACCOUNT, images);
    if (image !== undefined) {
      w.requests.push(req);
      return image;
    }
    if (req.host.startsWith("ecs.")) {
      w.requests.push(req);
      const ask = JSON.parse(req.body.toString());
      if (!req.headers["x-amz-target"]?.endsWith(".DescribeTaskDefinition")) expect(ask.cluster).toBe("wardensec");
      switch (req.headers["x-amz-target"]?.split(".").at(-1)) {
        case "DescribeServices":
          return response({
            services: ECS_SERVICES.map((serviceName) => ({
              serviceName,
              status: "ACTIVE",
              desiredCount,
              runningCount: 1,
              pendingCount: 0,
              taskDefinition: taskDefinition(serviceName, runtimeRevision),
              deployments: [
                {
                  status: "PRIMARY",
                  rolloutState: "COMPLETED",
                  taskDefinition: taskDefinition(serviceName, primaryRevision ?? runtimeRevision),
                },
              ],
            })),
          });
        case "DescribeTaskDefinition": {
          const name = String(ask.taskDefinition).split("/").at(-1) as string;
          const [family, revision = String(runtimeRevision)] = name.split(":");
          return response({
            taskDefinition: {
              family,
              revision: Number(revision),
              taskDefinitionArn: taskDefinition(family as string, Number(revision)),
              containerDefinitions: [
                { image: `repository@${revisionImages.get(Number(revision)) ?? next.image.index}` },
              ],
            },
          });
        }
        case "ListTasks":
          return response({
            taskArns:
              ask.desiredStatus === "STOPPED"
                ? stopping
                  ? [taskArn(99), taskArn(0)]
                  : []
                : [...tasks.map((_, i) => taskArn(i)), ...(scanner ? [taskArn(98)] : [])],
          });
        case "DescribeTasks": {
          const running = tasks.slice(0, omitTask ? -1 : undefined).flatMap((imageDigest, i) =>
            ask.tasks.includes(taskArn(i))
              ? [
                  {
                    taskArn: taskArn(i),
                    taskDefinitionArn: taskDefinition(ECS_SERVICES[i] as string, runtimeRevision),
                    lastStatus: "RUNNING",
                    healthStatus: unhealthy ? "UNHEALTHY" : "UNKNOWN",
                    containers:
                      omitDigest && !stopping && i === 0
                        ? [{ imageDigest }, { name: "instruction-shaped fixture" }]
                        : [{ imageDigest }],
                  },
                ]
              : [],
          );
          if (scanner && ask.tasks.includes(taskArn(98)))
            running.push({
              taskArn: taskArn(98),
              taskDefinitionArn: taskDefinition("wardensec-scanner", scanner.revision),
              lastStatus: "RUNNING",
              healthStatus: "UNKNOWN",
              containers: [{ imageDigest: scanner.imageDigest }],
            });
          const draining = {
            taskArn: taskArn(99),
            taskDefinitionArn: taskDefinition("wardensec-console", 1),
            lastStatus: "RUNNING",
            desiredStatus: "STOPPED",
            containers: omitDigest ? [{}] : [{ imageDigest: previous.image.index }],
          };
          expect(new Set(ask.tasks).size).toBe(ask.tasks.length);
          return response({ tasks: ask.tasks.includes(draining.taskArn) ? [...running, draining] : running });
        }
        default:
          throw new Error("unexpected ECS operation");
      }
    }
    if (dropJournal && req.method === "PUT" && req.path.startsWith("/gate/reconcile/"))
      return { status: 403, headers: {}, body: Buffer.from("<Error><Code>AccessDenied</Code></Error>") };
    const form = req.host.startsWith("cloudformation.") ? new URLSearchParams(req.body.toString()) : null;
    const stack = form?.get("StackName");
    const runtimePlan =
      form?.get("Action") === "CreateChangeSet" && (stack === runtimeName || stack === w.stacks.get(runtimeName)?.id);
    if (runtimePlan) {
      planSends++;
      if (losePlanReply === "before") throw new Error("request did not arrive");
    }
    const out = await w.transport(req);
    if (req.method === "GET" && req.path === `/sha256/${w.rel.m.files["wardensec-ecs.yaml"]?.sha256}`) {
      runtimeTemplateRead?.();
      runtimeTemplateRead = undefined;
    }
    if (runtimePlan && losePlanReply === "after") throw new Error("reply lost after creation");
    if (
      corruptGateRead &&
      req.method === "GET" &&
      req.path === `/${legacyGateArchive ? "sha256" : "code"}/${zip(release)}` &&
      req.queryString.includes("versionId")
    ) {
      const body = Buffer.alloc(out.body.length, 17);
      return {
        ...out,
        body,
        headers: { ...out.headers, "x-amz-checksum-sha256": createHash("sha256").update(body).digest("base64") },
      };
    }
    if (runtimePlan && (loseAliasAfterPlan || wrongAliasAfterPlan)) {
      if (wrongAliasAfterPlan && w.liveGate)
        w.liveGate = { ...w.liveGate, digest: Buffer.alloc(32, 17).toString("base64") };
      else missingAlias = true;
    }
    if (
      req.host.startsWith("cloudformation.") &&
      new URLSearchParams(req.body.toString()).get("Action") === "ExecuteChangeSet"
    ) {
      const last = w.executed.at(-1);
      const staged = stockedReleases.find((r) => last?.stack === gateName && last.params.GateZipSha256 === zip(r));
      if (staged) deployed(staged, String(Number(w.liveGate?.version) + 1));
      const running = stockedReleases.find((r) => last?.stack === runtimeName && last.params.ReleaseSha256 === r.sha);
      if (running) {
        setDefinitions(runtimeRevision + 1);
        revisionImages.set(runtimeRevision, running.m.image.index);
        w.changesOf.set(runtimeName, []);
        if (lostRuntimeReply) {
          runtimeReceiptUnavailable = true;
          const accepted = signedRequests.at(-1) as { approval_sha256: string; intent: string } | undefined;
          if (accepted) w.recordDeployment(accepted.approval_sha256, accepted.intent);
          throw new Error("connection lost after runtime execution");
        }
      }
    }
    return out;
  };
  const options = { region: REGION, credentials: () => CREDS, transport };
  const cfn = cloudFormationClient(options);
  const aliases = { aliases: lambdaClient(options), versions: lambdaVersionsClient(options) };
  const stockedObjects = { get: (key: string) => Promise.resolve(w.release.latest(key)?.body ?? null) };
  const verifiedRelease = async (hash: string) => {
    const confirmed = await verifyStocked(stockedObjects, hash, FIXTURE_ROOT_1, true);
    return confirmed.ok ? confirmed.release : null;
  };
  const runtime = w.stacks.get(runtimeName);
  if (!runtime) throw new Error("missing runtime stack");
  runtime.template = Buffer.from(w.rel.contents.get("wardensec-ecs.yaml") ?? []).toString();
  let seed = 0;
  const call = (event: unknown, at = w.L.t + MIN) => {
    gateRender.v010 = fromV010 && w.live("gate").GateZipSha256 === zip(w.rel);
    return invokeGate(
      event,
      CONTEXT,
      { ...ENV, HOSTING: hosting, ...(hosting === "ecs" ? { CLUSTER_ARN: "" } : {}) },
      {
        transport,
        now: () => at,
        builtInRoot: FIXTURE_ROOT_1,
        allowTestRoots: true,
        sleep: () => Promise.resolve(),
        random: (n) => new Uint8Array(n).fill(++seed % 251),
      },
    ) as Promise<GateResponse>;
  };
  const journal = () => {
    const key = w.release.objects
      .filter((o) => o.key.startsWith("gate/reconcile/"))
      .map((o) => o.key)
      .sort()[0];
    const held = key === undefined ? undefined : w.release.latest(key);
    return held === undefined ? null : readJournal(new Uint8Array(held.body));
  };
  const release = w.addRelease({ ...candidate.opts, legacyGateArchive });
  const stockedReleases = [release, w.rel];
  let signedReview: { approval: string; review: DeploymentReview } | undefined;
  // The Console's form names no facts of the release besides its files' hashes, and two approvers wait an hour for it.
  const sign = async (
    target = release,
    from = w.rel,
    waitMs = 3 * DAY + 30 * MIN,
    form: "distribution" | "console" = "distribution",
  ) => {
    const verified = await verifiedRelease(target.sha);
    if (!verified) throw new Error("unverified upgrade fixture");
    const review = await reviewUpgradeDeployments({
      pushStagedArn: async () =>
        `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:wardensec/${INSTALL}/push-staged-aBcD12`,
      hubPlacement: () => Promise.resolve({ kind: "standalone" }),
      // The sign-in stack's logs key, the one the live gate already holds.
      logSettings: () => Promise.resolve({ key: w.live("gate").LogsKeyArn as string, auditor: "" }),
      stockFounder: (key, bytes) => {
        const prior = w.release.latest(key);
        if (prior !== undefined) {
          expect(Buffer.from(prior.body).equals(Buffer.from(bytes))).toBe(true);
          return Promise.resolve(prior.versionId);
        }
        w.putBytes(w.release, key, Buffer.from(bytes));
        return Promise.resolve(w.release.latest(key)?.versionId);
      },
      account: ACCOUNT,
      region: REGION,
      installId: INSTALL,
      release: verified,
      signing: {},
      template: (name) => target.contents.get(name) ?? null,
      current(scope) {
        return [gateName, runtimeName, "wardensec-defend"].includes(scope.target.name) ||
          (scope.target.name === "wardensec-hub" && w.stacks.has("wardensec-defend"))
          ? readStartingState(cfn, scope)
          : Promise.resolve({ stack_id: null, name: scope.target.name, account: ACCOUNT, region: scope.region });
      },
      codeVersion: (digest) =>
        Promise.resolve(
          (legacyGateArchive ? w.release.latest(`sha256/${digest}`) : w.deployment.latest(`code/${digest}`))
            ?.versionId ?? null,
        ),
    });
    expect(review, "the published deployment review must satisfy the ECS workload rules").not.toBeNull();
    if (!review) throw new Error("missing exact deployment review");
    w.putBytes(w.release, deploymentReviewKey(review, w.L.t), Buffer.from(canon(review.intents)));
    for (const intent of review.intents) {
      const bytes = target.contents.get(`${intent.target.name}.yaml`);
      if (!bytes) throw new Error("missing approved template");
      const { key } = deploymentTemplateLocation({
        account: ACCOUNT,
        installId: INSTALL,
        storeRegion: REGION,
        stack: intent.target.name,
        sha256: intent.template_sha256,
        version: "",
      });
      w.putBytes(w.release, key, Buffer.from(bytes));
    }
    const file = (name: string) => target.m.files[name]?.sha256 ?? sha(name);
    const named = {
      version: target.m.release.slice(1),
      release_sha256: target.sha,
      kernel_sha256: target.m.files["authority-kernel.js"]?.sha256 as string,
      guards: target.m.guards as Json,
      trust: trustHashes(ownTrust()) as Json,
      deployment_intents_sha256: review.commitment,
    };
    const facts = () => ({
      seq: target.m.seq,
      root_serial: 2,
      counted_kids: [A.kid, B.kid].sort(),
      capabilities_sha256: target.m.capabilities_sha256,
      capabilities_defend_sha256: target.m.capabilities_defend_sha256,
      detection_sha256: target.m.detection_sha256,
      params_sha256: file("params.json"),
      derived_sha256: w.putAdoptionDerivation(target),
      trust_paths: Object.fromEntries(TRUST_PATH_FILES.map((name) => [name, file(name)])),
      capability_delta: [],
      detection_delta: [],
      source_delta_sha256: sha("source"),
      from: { version: from.m.release.slice(1), seq: from.m.seq, release_sha256: from.sha },
      rollback: target.m.seq < from.m.seq,
      below_floor: false,
    });
    const signed = w.L.put("release.adopt", w.k.keeper, form === "console" ? named : { ...named, ...facts() }, {
      key: w.k,
    });
    w.L.wait(waitMs);
    w.syncLedger();
    signedReview = { approval: signed.body_sha256, review };
    return signed.body_sha256;
  };
  const stage = async (target = release) => {
    stageGate = true;
    const signed = signedReview;
    const gate = signed?.review.intents.find(({ target }) => target.name === gateName);
    if (!signed || !gate) throw new Error("no signed Gate update to stage");
    expect(
      await call({
        op: "deploy",
        request: {
          op: "apply",
          intent: canon(gate),
          approval_sha256: signed.approval,
          intent_hashes: signed.review.intents.map(deploymentIntentSha256),
        },
      }),
    ).toEqual({ ok: true, op: "deploy" });
    expect(w.live("gate")).toMatchObject({ GateZipSha256: zip(target), GateZipVersion: version(target) });
  };
  const bell = async (minutes = 1) => {
    const answer = await call({ op: "reconcile" }, w.L.t + minutes * MIN);
    expect(answer, JSON.stringify(answer)).toMatchObject({ ok: true, op: "reconcile" });
    return journal();
  };
  return {
    w,
    calls,
    archiveSha256At: (request: HttpRequest) => archiveShas.get(request),
    release,
    snapshot,
    corruptGateRead: (value: boolean) => {
      corruptGateRead = value;
    },
    denyArchiveRead: (value: boolean) => {
      archiveReadDenied = value;
    },
    missingStackRelease: () => {
      delete w.live("runtime").ReleaseSha256;
    },
    missingStackImage: () => {
      delete w.live("runtime").ImageDigest;
    },
    missingDefinitions: () => w.stackResources.clear(),
    missingTask: () => {
      omitTask = true;
    },
    missingDigest: (missing = true) => {
      omitDigest = missing;
    },
    call,
    afterRuntimeTemplateRead: (fn: () => void) => {
      runtimeTemplateRead = fn;
    },
    /** Called with every request before it is answered. */
    onRequest: (fn: (req: HttpRequest) => void) => {
      seen = fn;
    },
    /** The applier's own clock runs ahead of AWS time, which its early bound still holds. */
    applierAhead: (seconds: number) => {
      applierAheadS = seconds;
    },
    sign,
    signedRequests,
    stage,
    bell,
    /** Stocks the release after the candidate, and lets the runtime stack change once more. */
    addThird: (image: ReturnType<typeof adoptionImage>) => {
      images.push(image);
      const third = w.addRelease({ ...image.opts, predecessor: release });
      stockedReleases.push(third);
      w.changesOf.set(runtimeName, runtimeChanges);
      return third;
    },
    serviceCount: (value: number | undefined) => {
      desiredCount = value;
    },
    scan: (revision?: number, imageDigest = previous.image.platforms["linux/amd64"].manifest) => {
      scanner = revision === undefined ? undefined : { revision, imageDigest };
    },
    drainingTask: () => {
      stopping = true;
    },
    unhealthyTask: () => {
      unhealthy = true;
    },
    stalePrimary: () => {
      primaryRevision = 1;
    },
    /** The runtime stack has changes again: an update leaves none. */
    changeRuntimeAgain: () => void w.changesOf.set(runtimeName, runtimeChanges),
    matchNewTasks: (running = next) => {
      tasks = tasks.map(() => running.image.platforms["linux/amd64"].manifest);
    },
    returnTasks: () => {
      tasks = tasks.map(() => previous.image.platforms["linux/amd64"].manifest);
    },
    /** The runtime change set a return makes: the upgrade's, the other way. */
    returnChanges: () => w.changesOf.set(runtimeName, runtimeChanges),
    foreignTask: () => {
      tasks[0] = `sha256:${sha("foreign image")}`;
    },
    wrongAliasAfterPlan: (value: boolean) => {
      wrongAliasAfterPlan = value;
    },
    loseDeploymentReceipt: (value: boolean) => {
      dropDeploymentReceipt = value;
    },
    loseJournal: (value: boolean) => {
      dropJournal = value;
    },
    loseAliasAfterPlan: (value = true) => {
      loseAliasAfterPlan = value;
    },
    missingAlias: (missing = true) => {
      missingAlias = missing;
    },
    losePlanReply: (when: typeof losePlanReply) => {
      losePlanReply = when;
    },
    planSends: () => planSends,
    loseRuntimeReply: () => {
      lostRuntimeReply = true;
    },
    staleRuntime: () => {
      staleRuntime = true;
    },
    restoreRuntimeReply: () => {
      lostRuntimeReply = false;
      runtimeReceiptUnavailable = false;
    },
  };
}

async function adopted(form?: "console") {
  const a = world();
  expect(await a.bell()).toMatchObject({ adoption: { release_sha256: a.w.rel.sha, phase: "settled" } });
  const runtime = await a.call({ op: "runtime" });
  expect(runtime, JSON.stringify(a.calls)).toMatchObject({
    running: expect.arrayContaining([expect.objectContaining({ component: "console" })]),
  });
  const signed = await a.sign(undefined, undefined, undefined, form);
  expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: a.release.sha } });
  expect(await a.call({ op: "runtime" })).toMatchObject({
    running: expect.arrayContaining([
      expect.objectContaining({ release: expect.objectContaining({ release_sha256: a.w.rel.sha }) }),
    ]),
    settled_sha256: null,
    health: null,
  });
  await a.stage();
  return { ...a, signed };
}

const afterWatch = adoption.HEALTH_WINDOW_MS / MIN + 10;

async function approvedPublication(w: HeadWorld) {
  const stocked = await verifyStocked(
    { get: (key) => Promise.resolve(w.release.latest(key)?.body ?? null) },
    w.rel.sha,
    FIXTURE_ROOT_1,
    true,
  );
  const bytes = w.rel.contents.get("params.json");
  if (!stocked.ok || !bytes) throw new Error("the runtime fixture has no verified release");
  const sources = PRE_GENESIS_STACKS.flatMap((key) => {
    const name = GATE_STACK_NAMES[key];
    const stack = w.stacks.get(name);
    return stack ? [preGenesisRead(key, name, `${name}.yaml`, stack.params)] : [];
  });
  const planned = plannedParams(readParamsManifest(manifestJson(bytes)), sources);
  if (!planned.ok) throw new Error(planned.notRead);
  const release = stocked.release.text;
  const rendered = runtimeInputs(
    {
      context: { region: REGION, accountId: ACCOUNT, hosting: "ecs" },
      outputs: Object.fromEntries(
        (["base", "hub", "runtime", "edge", "gate"] as const).map((key) => [
          key,
          w.stacks.get(GATE_STACK_NAMES[key])?.outputs,
        ]),
      ),
      estate: {
        "gate.region": { ok: true, value: REGION },
        "network.endpointServices": { ok: true, value: [] },
        "authority.watchAccounts": { ok: true, value: [ACCOUNT] },
      },
      release: releaseLines(release, {}, w.rel.sha),
      keeper: { ownerEmail: ENV.OWNER_EMAIL, gitopsServiceAccount: "", esoServiceAccount: "" },
      docs: {},
      params: planned.params,
    },
    release.image.index,
  );
  if (!rendered.ok) throw new Error(rendered.detail);
  return runtimePublication(planned.params, w.live("runtime"), rendered);
}

describe("ECS release adoption through the installed gate", () => {
  it("rechecks the ECS runtime refusal on each reconcile", async () => {
    const a = await adopted();
    a.staleRuntime();
    const row = (j: Awaited<ReturnType<typeof a.bell>>) => j?.records.find((r) => r.record_sha256 === a.signed);
    const j = await a.bell(2);
    const first = row(j);
    expect(
      first,
      JSON.stringify([
        j?.adoption,
        j?.adoption_progress,
        j?.plans?.slice(-3),
        a.calls.filter((x) => x.includes("refusal")),
      ]),
    ).toMatchObject({ refusal: "GATE_PLAN_STALE" });
    expect(await a.call({ op: "runtime" })).toMatchObject({
      deployment_state_changed: a.release.sha,
      settled_sha256: null,
    });
    a.loseDeploymentReceipt(true);
    expect(await a.call({ op: "runtime" })).not.toHaveProperty("deployment_state_changed");
    const second = await a.bell(3);
    if (!j || !second) throw Error("missing reconcile journal");
    expect(second.seq).toBeGreaterThan(j.seq);
    const stored = a.w.release.latest(`gate/refusals/${a.signed}.json`);
    if (!stored) throw Error("missing persisted refusal");
    expect(JSON.parse(stored.body.toString())).toEqual(first);
    const request = a.signedRequests.find((r) => {
      const req = r as { intent?: string };
      return req.intent && JSON.parse(req.intent).target.name === runtimeName;
    });
    const direct = await a.call({ op: "deploy", request } as Parameters<typeof a.call>[0]);
    expect(direct).toMatchObject({ ok: false, refusals: [{ code: "GATE_EXECUTE_PENDING" }] });
    expect(second?.adoption?.phase).toBe("applying");
    expect(row(second)).toBeUndefined();
    a.loseDeploymentReceipt(false);
    expect(row(await a.bell(4))).toEqual(first);
    expect(first).toMatchObject({ authority: "applier" });
  });
  it("rechecks an unowned runtime refusal without dispatching the closed approval again", async () => {
    const a = await adopted();
    a.staleRuntime();
    const step = adoption.adoptionStep;
    vi.spyOn(adoption, "adoptionStep").mockImplementationOnce((deps, input, observe) =>
      step(
        {
          ...deps,
          runtime: async (sha, previous) => {
            if (!deps.runtime) throw Error("missing ECS runtime");
            const result = await deps.runtime(sha, previous);
            const { decidedBy: _authority, ...unowned } = result;
            return unowned;
          },
        },
        input,
        observe,
      ),
    );
    const pending = await a.bell(2);
    expect(pending?.adoption).toMatchObject({ phase: "applying", code: "GATE_EXECUTE_PENDING" });
    expect(pending?.records.find((row) => row.record_sha256 === a.signed)).toBeUndefined();
    expect(a.w.release.latest(`gate/refusals/${a.signed}.json`)).toBeUndefined();
    const sends = a.signedRequests.length;
    const recovered = await a.bell(3);
    expect(recovered?.records).toContainEqual(
      expect.objectContaining({
        record_sha256: a.signed,
        refusal: "GATE_PLAN_STALE",
        authority: "applier",
      }),
    );
    expect(a.signedRequests).toHaveLength(sends);
  });
  it("settles a signed ECS upgrade without applying the prepared Defend stack", async () => {
    const a = world();
    const { w } = a;
    const hub = w.stacks.get("wardensec-hub");
    if (!hub) throw Error("missing hub");
    hub.template = Buffer.from(w.rel.contents.get("wardensec-hub.yaml") ?? []).toString();
    Object.assign(hub.params, {
      EcsChecksSubnetId: "subnet-0123456789abcdef0",
      EcsEndpointSecurityGroupId: "sg-0123456789abcdef0",
    });
    for (const file of new Set(Object.values(HUB_DEPLOYMENT_ARCHIVES))) {
      const digest = a.release.m.files[file]?.sha256;
      w.putBytes(w.deployment, `code/${digest}`, Buffer.from(a.release.m.release + file));
    }
    w.stack("defend", startingValues("defend", { Hosting: "ecs", DeploymentStage: "prepare" }));
    const stack = w.stacks.get("wardensec-defend");
    if (!stack) throw Error("missing prepared stack");
    stack.template = Buffer.from(w.rel.contents.get("wardensec-defend.yaml") ?? []).toString();
    const held = structuredClone(stack);
    expect(await a.bell()).toMatchObject({ adoption: { phase: "settled" } });
    await a.sign();
    await a.stage();
    const applying = await a.bell(2);
    expect(applying, JSON.stringify([a.calls.slice(-5), applying?.refusals])).toMatchObject({
      adoption: { phase: "watching" },
    });
    a.matchNewTasks();
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "settled", release_sha256: a.release.sha } });
    expect(await a.call({ op: "runtime" }, w.L.t + (afterWatch + 1) * MIN)).toMatchObject({
      settled_sha256: a.release.sha,
      health: "ok",
    });
    expect(w.live("hub")).toMatchObject({ DefendEnabled: "no", ReleaseSha256: a.release.sha });
    expect(w.live("runtime").ReleaseSha256).toBe(a.release.sha);
    expect(w.stacks.get("wardensec-defend")).toEqual(held);
    expect(a.signedRequests.map((row) => JSON.parse((row as { intent: string }).intent).target.name)).not.toContain(
      "wardensec-defend",
    );
  });

  it("does not deliver a signed rollout while an applied stack receipt is unread", async () => {
    const a = await adopted();
    a.loseDeploymentReceipt(true);
    expect(await a.bell()).toMatchObject({
      adoption: { phase: "applying", code: "GATE_DEPLOY_NOT_SETTLED" },
    });
    expect(a.planSends()).toBe(0);
    expect(await a.call({ op: "runtime" })).toMatchObject({ settled_sha256: null, health: null });
    a.loseDeploymentReceipt(false);
    expect(await a.bell(2)).toMatchObject({ adoption: { phase: "watching" } });
  });

  it.each([null, "S3PrefixListId", "ZoneB"] as const)(
    "plans the first ECS workload from the complete approved snapshot, with change %s",
    async (change) => {
      const a = world(next, true);
      // The stopped install's shape: the network is settled, tasks are off, and no runtime document is pinned yet.
      Object.assign(
        a.w.live("runtime"),
        startingValues("runtime", {
          Workload: "off",
          FootprintSize: "standard",
          ZoneA: "use1-az1",
          ZoneB: "use1-az2",
        }),
      );
      Object.assign(a.w.live("hub"), {
        TrailLogGroupInAccount: "false",
        TrailLogGroupName: "aws/wardensec-no-trail",
        StateRetentionDays: "1",
      });
      const publication = await approvedPublication(a.w);
      if (change !== null)
        a.afterRuntimeTemplateRead(() => {
          if (change === "S3PrefixListId") a.w.live("gate").S3PrefixListId = "pl-01234568";
          else a.w.live("runtime").ZoneB = "use1-az3";
        });
      const result = await a.call({
        op: "plan",
        stack: runtimeName,
        preview: true,
        release_sha256: a.w.rel.sha,
        index_chain: [],
        keeper_params: { Workload: "on" },
        runtime_publication: publication,
      });
      if (change !== null) {
        expect(result).toMatchObject({
          ok: false,
          refusals: [
            {
              code: "GATE_PLAN_STALE",
              detail: `Runtime source ${change === "ZoneB" ? "runtime" : "gate"}.${change} differs from the approved plan.`,
            },
          ],
        });
        expect(a.w.requests.filter((r) => r.method === "PUT" && r.path.startsWith("/gate/runtime/"))).toEqual([]);
        return;
      }
      expect(result, JSON.stringify(result)).toMatchObject({ ok: true, op: "plan", plan: { refusals: [] } });
      if (!result.ok || result.op !== "plan") throw new Error("plan was refused");
      const ref = result.plan.params.find((p) => p.name === "InstallParams")?.shown;
      expect(typeof ref).toBe("string");
      const pin = JSON.parse(ref as string);
      const held = a.w.release.latest(pin.key);
      expect(held?.versionId).toBe(pin.version);
      expect(sha(held?.body ?? "")).toBe(pin.sha256);
      expect(held?.body.length).toBeGreaterThan(4096);
      expect(JSON.parse(held?.body.toString() ?? "")).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ stack: "hub", name: "Hosting", shown: "ecs" }),
          expect.objectContaining({ stack: "gate", name: "GateBootstrap", shown: "no" }),
        ]),
      );
      expect(result.plan.change_set_arn).toBeNull();
      expect(a.planSends()).toBe(0);
    },
  );

  it("answers setup's own A11e preview, with every value a fresh install's journal names, through setup's client", async () => {
    const a = world(next, true);
    // The stopped install's shape: the network is settled, tasks are off, and no runtime document is pinned yet.
    Object.assign(
      a.w.live("runtime"),
      startingValues("runtime", { Workload: "off", FootprintSize: "standard", ZoneA: "use1-az1", ZoneB: "use1-az2" }),
    );
    Object.assign(a.w.live("hub"), {
      TrailLogGroupInAccount: "false",
      TrailLogGroupName: "aws/wardensec-no-trail",
      StateRetentionDays: "1",
    });
    const publication = await approvedPublication(a.w);
    const runtime = a.w.live("runtime");
    // A11e's settings by the names a fresh ECS install's journal holds them; the install id is a fact setup leaves out.
    const parameters: Record<string, string> = {
      InstallId: INSTALL,
      Workload: "on",
      ...Object.fromEntries(
        ["FootprintSize", "OrgId", "S3PrefixListId", "SpokeRoleName", "Vpc", "WitnessAccountId", "ZoneA", "ZoneB"].map(
          (name) => [name, runtime[name] ?? ""],
        ),
      ),
    };
    const stocked = await verifyStocked(
      { get: (key) => Promise.resolve(a.w.release.latest(key)?.body ?? null) },
      a.w.rel.sha,
      FIXTURE_ROOT_1,
      true,
    );
    if (!stocked.ok) throw new Error("the runtime fixture has no verified release");
    const release = { release_sha256: a.w.rel.sha, text: stocked.release.text, manifest: a.w.rel.m } as never;
    const template = sha(a.w.rel.contents.get("wardensec-ecs.yaml") ?? "");
    const sent: unknown[] = [];
    const client = headGateClient((request) => {
      sent.push(request);
      return a.call(request);
    });
    const out = await reviewRuntimeInputs(client, release, template, parameters, publication);
    expect(out, JSON.stringify(out)).toMatchObject({ ok: true });
    expect(sent).toHaveLength(1);
    // Every document the publication named (the three rendered settings and the settings snapshot), at its digest.
    const stored = a.w.requests
      .filter((r) => r.method === "PUT" && r.path.startsWith("/gate/runtime/"))
      .map((r) => r.path);
    const documents = Object.entries(publication).filter(([name]) => name.startsWith("document."));
    expect(documents.map(([name]) => name).sort()).toEqual([
      "document.ConfigVersion",
      "document.EgressConfigVersion",
      "document.FounderEmail",
      "document.InstallParams",
      "document.LogConfigVersion",
    ]);
    for (const [, digest] of documents) expect(stored).toContain(`/gate/runtime/${digest}`);
    expect(a.planSends()).toBe(0);
  });

  it("takes the bootstrap close setup plans through it, built as setup builds it, from setup's client", async () => {
    const a = world(next, true);
    // Setup's close outside the whole walk: the live Gate settings, facts left out, with the window closed.
    const keeper = Object.fromEntries(
      Object.entries({ ...a.w.live("gate"), GateBootstrap: "no" }).filter(([key]) => !FACT_PARAMETERS.includes(key)),
    );
    const client = headGateClient((request) => a.call(request));
    const planned = await client.send({
      op: "plan",
      release_sha256: a.w.rel.sha,
      index_chain: [],
      stack: gateName,
      keeper_params: keeper,
      preview: true,
    });
    // Whatever the install service decides, it decides on the request: the request is one it takes.
    expect(planned).not.toMatchObject({ ok: false, code: "GATE_REQUEST_INVALID" });
    expect(planned, JSON.stringify(planned).slice(0, 2000)).toMatchObject({ ok: true, op: "plan" });
  });

  it("refuses another install's runtime before storing any bootstrap documents", async () => {
    const a = world(next, true);
    a.w.live("runtime").InstallId = "bcdefghi";
    const result = await a.call({
      op: "plan",
      stack: runtimeName,
      release_sha256: a.w.rel.sha,
      index_chain: [],
      keeper_params: { Workload: "on" },
      preview: true,
      runtime_publication: { "source.runtime.InstallId": sha(INSTALL) },
    });
    expect(a.w.requests.filter((r) => r.method === "PUT" && r.path.startsWith("/gate/runtime/"))).toHaveLength(0);
    expect(result).toMatchObject({
      ok: false,
      refusals: [
        {
          code: "GATE_PARAM_NOT_READ",
          detail: expect.stringContaining("wardensec-ecs: expected install abcd2345; read InstallId bcdefghi"),
        },
      ],
    });
    expect(a.w.requests.some((r) => r.method === "PUT" && /\/gate\/[0-9a-f]{16}\//.test(r.path))).toBe(false);
  });

  it("does not publish protected runtime documents without the approved source hashes", async () => {
    const a = world(next, true);
    const result = await a.call({
      op: "plan",
      stack: runtimeName,
      preview: true,
      release_sha256: a.w.rel.sha,
      index_chain: [],
      keeper_params: { Workload: "on" },
    });
    expect(result).toMatchObject({
      ok: false,
      refusals: [
        {
          code: "GATE_PLAN_STALE",
          detail: "The protected runtime preview requires the approved source hashes. Run warden setup go again.",
        },
      ],
    });
    expect(a.w.requests.filter((r) => r.method === "PUT" && r.path.startsWith("/gate/runtime/"))).toEqual([]);
  });

  it("does not settle the first ECS adoption without running-task digests", async () => {
    const a = world();
    a.missingDigest();
    expect((await a.bell())?.adoption_progress).toMatchObject({
      phase: "delivered",
      missing_read: "running container image digests",
    });
    expect(a.calls).toContain("AmazonEC2ContainerServiceV20141113.DescribeTasks");
    expect(await a.call({ op: "runtime" })).toMatchObject({ running: [], settled_sha256: null });
    a.missingDigest(false);
    expect((await a.bell(2))?.adoption?.phase).toBe("settled");
    expect(await a.call({ op: "runtime" }, a.w.L.t + 3 * MIN)).toMatchObject({ settled_sha256: a.w.rel.sha });
  });

  it("reports a denied protected Gate archive read as unverifiable during delivery and runtime", async () => {
    const a = world();
    a.denyArchiveRead(true);
    const blocked = await a.bell();
    expect(blocked?.adoption_progress).toMatchObject({ missing_read: "gate package" });
    expect(blocked?.adoption?.phase).not.toBe("settled");
    a.denyArchiveRead(false);
    expect(await a.bell(2)).toMatchObject({ adoption: { phase: "settled", release_sha256: a.w.rel.sha } });
    a.denyArchiveRead(true);
    expect(await a.call({ op: "runtime" }, a.w.L.t + 3 * MIN)).toMatchObject({
      ok: false,
      refusals: [
        {
          code: "GATE_ADOPT_HEALTH_UNPROVEN",
          detail: `Could not verify the active release's install service package for v1.4.2. Retry with \`warden --root-sha256=${BUILT_IN_ROOT_SHA256} upgrade --to v1.4.2\`. If you used a bundle, use the same \`--bundle\` and, if specified, \`--now\` options.`,
        },
      ],
    });
  });

  it("refuses an ECS plan when the signed return lost its binding release facts", async () => {
    const a = world(adoptionImage(18, "v1.4.5", true));
    await a.sign();
    await a.sign(a.w.rel, a.release);
    const plan = () =>
      a.call({
        op: "plan",
        stack: "wardensec-hub",
        keeper_params: {},
        index_chain: [],
        release_sha256: a.w.rel.sha,
      });
    expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: a.w.rel.sha } });
    expect(await plan()).toMatchObject({ ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED" }] });
    a.w.putBytes(a.w.release, stockKey(a.release.sha), Buffer.from("unreadable historical stock manifest"));
    expect(await plan()).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED", detail: expect.stringContaining(a.release.sha) }],
    });
  });

  describe("with adoption history the index no longer allows", () => {
    const planOf = (a: ReturnType<typeof world>, release_sha256: string) =>
      a.call({ op: "plan", stack: "wardensec-hub", keeper_params: {}, index_chain: [], release_sha256 });

    async function settledCandidate() {
      const a = await adopted();
      await a.bell(2);
      a.matchNewTasks();
      expect(await a.bell(afterWatch)).toMatchObject({
        adoption: { phase: "settled", release_sha256: a.release.sha },
      });
      const third = a.addThird(adoptionImage(17, "v1.4.4", true));
      return { a, third, all: [a.w.rel, a.release, third] };
    }

    it.each([
      ["revoked", { revokes: ["v1.4.3"] }, "GATE_RELEASE_REVOKED"],
      ["withdrawn", { withdraws: [16] }, "GATE_RELEASE_REVOKED"],
      ["below the minimum", { minimum: 17 }, "GATE_INDEX_ROLLBACK"],
    ] as const)("plans and delivers the upgrade off an adopted release now %s", async (_, over, code) => {
      const { a, third, all } = await settledCandidate();
      a.w.offerIndex(all, over as never);
      expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: a.release.sha } });
      expect(await planOf(a, a.release.sha)).toMatchObject({ ok: false, refusals: [{ code }] });
      await a.sign(third, a.release);
      const plan = await planOf(a, third.sha);
      expect(plan, JSON.stringify(plan)).toMatchObject({ ok: true, op: "plan" });
      await a.stage(third);
      const row = await a.bell(2);
      expect(row, JSON.stringify([row?.adoption, row?.refusals])).toMatchObject({
        adoption: { release_sha256: third.sha, previous_sha256: a.release.sha, phase: "watching" },
      });
    });

    it.each([
      ["revoked", { revokes: ["v1.4.3"] }],
      ["withdrawn", { withdraws: [16] }],
    ] as const)("plans and delivers the return from an adopted release now %s", async (_, over) => {
      const { a, all } = await settledCandidate();
      a.w.offerIndex(all, over as never);
      await a.sign(a.w.rel, a.release);
      const plan = await planOf(a, a.w.rel.sha);
      expect(plan, JSON.stringify(plan)).toMatchObject({ ok: true, op: "plan" });
      await a.stage(a.w.rel);
      const row = await a.bell(2);
      expect(row, JSON.stringify([row?.adoption, row?.refusals])).toMatchObject({
        adoption: { release_sha256: a.w.rel.sha, previous_sha256: a.release.sha, phase: "watching" },
      });
    });

    it("never plans or delivers a signed target that is revoked", async () => {
      const { a, third, all } = await settledCandidate();
      a.w.offerIndex(all, { revokes: ["v1.4.4"] });
      await a.sign(third, a.release);
      expect(await planOf(a, third.sha)).toMatchObject({ ok: false, refusals: [{ code: "GATE_RELEASE_REVOKED" }] });
      await a.stage(third);
      await a.bell(2);
      expect(a.w.live("runtime").ReleaseSha256).toBe(a.release.sha);
    });
  });

  it.each(["missingDefinitions", "missingTask", "missingDigest", "missingStackRelease", "missingStackImage"] as const)(
    "names missing ECS sweep evidence for %s",
    async (missing) => {
      const a = world();
      expect(await a.call({ op: "sweep" })).toMatchObject({ ok: true, issues: [] });
      a[missing]();
      expect(await a.call({ op: "sweep" })).toMatchObject({
        ok: true,
        issues: expect.arrayContaining([
          expect.objectContaining({
            code: "GATE_PARAM_NOT_READ",
          }),
        ]),
      });
    },
  );

  it("rejects substituted code pins, unrelated unsigned parameters and substituted ZIP bytes", async () => {
    const a = world(next, false, true);
    await a.sign();
    const plan = (keeper_params: Record<string, string>) =>
      a.call({
        op: "plan",
        stack: gateName,
        release_sha256: a.release.sha,
        index_chain: [],
        keeper_params,
      });
    const substitutions: Record<string, string>[] = [{ GateZipSha256: sha("other") }, { GateZipVersion: "v0000" }];
    for (const keeper_params of substitutions) {
      expect(await plan(keeper_params)).toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_PARAM_UNSIGNED" }],
      });
    }
    expect(await plan({ ForeignPin: "unexpected" })).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_REQUEST_INVALID" }],
    });
    const digest = a.release.m.files["wardensec-gate.zip"]?.sha256;
    a.w.putBytes(a.w.release, `sha256/${digest}`, Buffer.from("substituted ZIP"));
    expect(await plan({})).toMatchObject({ ok: false, refusals: [{ code: "GATE_CODE_MISMATCH" }] });
    expect(a.w.executed).toHaveLength(0);
  });

  it("verifies the signed release and staged gate, updates the runtime, and pins only after task readback", async () => {
    const a = await adopted();
    const first = await a.bell(2);
    const updates = cloudFormationUpdates(a.w.requests);
    observeUpdate(
      "Signed upgrade",
      "ecs",
      updates.find((form) => form.get("StackName")?.includes(gateName)),
    );
    observeUpdate(
      "Signed adoption",
      "ecs",
      updates.find((form) => form.get("StackName")?.includes(runtimeName)),
    );
    expect(first, JSON.stringify({ plans: first?.plans, records: first?.records, calls: a.calls })).toMatchObject({
      adoption: {
        release_sha256: a.release.sha,
        previous_sha256: a.w.rel.sha,
        kube_plan_sha256: null,
        phase: "watching",
      },
    });
    expect(first?.drift).not.toContain("gate.GateZipVersion");
    expect(first?.drift).not.toContain("gate.GateZipSha256");
    expect(first?.plans).toContainEqual(expect.objectContaining({ stack: "runtime", executed: true, refusals: [] }));
    const submission = a.signedRequests.find(
      (value) => JSON.parse((value as { intent: string }).intent).target.name === runtimeName,
    );
    expect(submission).toMatchObject({
      op: "apply",
      approval_sha256: a.signed,
      intent_hashes: expect.arrayContaining([first?.plans.find((p) => p.stack === "runtime")?.plan_sha256]),
    });
    expect(a.w.live("runtime")).toMatchObject({
      ReleaseSha256: a.release.sha,
      ImageDigest: next.image.index,
      InstallParams: a.snapshot,
      FootprintSize: "small",
    });
    const bytes = a.release.contents.get("wardensec-ecs.yaml");
    if (bytes === undefined) throw new Error("missing adopted ECS template");
    const template = parseTemplateStrict(bytes);
    const runtime = a.w.live("runtime");
    expect(deploymentRulesHold(template, runtime)).toBe(true);
    expect(deploymentRulesHold(template, { ...runtime, FounderEmail: "" })).toBe(false);
    const founder = JSON.parse(runtime.FounderEmail ?? "") as { key: string; version: string; sha256: string };
    const held = a.w.release.latest(founder.key);
    expect(held?.body.toString()).toBe(valuesForRender.first_operator);
    expect(founder).toEqual({
      key: `stock/ecs-founder/${sha(valuesForRender.first_operator)}`,
      version: held?.versionId,
      sha256: sha(valuesForRender.first_operator),
    });
    a.matchNewTasks();
    expect(await a.call({ op: "runtime" })).toMatchObject({ settled_sha256: null });
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "settled", release_sha256: a.release.sha } });
    expect(await a.call({ op: "runtime" }, a.w.L.t + (afterWatch + 1) * MIN)).toMatchObject({
      ok: true,
      settled_sha256: a.release.sha,
      health: "ok",
    });
    expect(a.w.requests.some((r) => r.host.startsWith("eks."))).toBe(false);
    const aliases = a.calls.filter((path) => path.endsWith("/aliases/live"));
    expect(new Set(aliases)).toEqual(
      new Set([
        "/2015-03-31/functions/wardensec-gate/aliases/live",
        "/2015-03-31/functions/wardensec-gate-retire/aliases/live",
      ]),
    );
  });

  // The adoption's reads, as AWS authorizes them on ECS: each request the head sent, read off its own clients and
  // asked of Wardensec-Gate's policy and boundary as the gate template renders them for ECS (tools/adoption-asks.ts).
  it("submits the signed upgrade and return of an EKS installation service without changing stack tags", async () => {
    const a = world(next, false, false, "eks");
    const previous = a.w.rel;
    await a.sign();
    let start = a.w.requests.length;
    await a.stage();
    observeUpdate("Signed upgrade", "eks", cloudFormationUpdates(a.w.requests.slice(start)).at(0));
    await a.sign(previous, a.release);
    start = a.w.requests.length;
    await a.stage(previous);
    observeUpdate("Signed rollback", "eks", cloudFormationUpdates(a.w.requests.slice(start)).at(0));
  });

  it("submits the signed return of an ECS release without changing stack tags", async () => {
    const a = await adopted();
    await a.bell(2);
    a.matchNewTasks();
    await a.bell(afterWatch);
    const previous = a.w.rel;
    await a.sign(previous, a.release);
    const start = a.w.requests.length;
    await a.stage(previous);
    const updates = cloudFormationUpdates(a.w.requests.slice(start));
    observeUpdate(
      "Signed rollback",
      "ecs",
      updates.find((form) => form.get("StackName")?.includes(gateName)),
    );
  });

  /** A setting signed on the newer release, whose settings file the older one does not hold. */
  function signSessionHours({ w, release }: Pick<Awaited<ReturnType<typeof adopted>>, "w" | "release">) {
    const params = Buffer.from(w.rel.contents.get("params.json") as Uint8Array).toString();
    const { effect } = JSON.parse(params).templates["wardensec-edge.yaml"].SessionHours;
    const change = {
      stack: "edge",
      name: "SessionHours",
      before_sha256: sha(w.live("edge").SessionHours ?? ""),
      after_sha256: sha("6"),
      shown: "6",
      effect,
    };
    const fields = { release_sha256: release.sha, changes: [change], expires: null };
    const record = w.L.put("install.params", w.k.keeper, fields, { key: w.k });
    w.syncLedger();
    return record;
  }

  /** The newer release runs and is confirmed, and an approver has signed the return to the one before it. */
  async function returning(
    before: (a: Awaited<ReturnType<typeof adopted>>) => void = () => undefined,
    form?: "console",
  ) {
    const a = await adopted(form);
    await a.bell(2);
    a.matchNewTasks();
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { release_sha256: a.release.sha, phase: "settled" } });
    before(a);
    const back = await a.sign(a.w.rel, a.release, undefined, form);
    const runtime = a.w.stacks.get(runtimeName);
    if (!runtime) throw new Error("runtime missing");
    const mark = a.signedRequests.length;
    const sent = () =>
      (a.signedRequests.slice(mark) as { approval_sha256: string }[]).filter((r) => r.approval_sha256 === back);
    return { ...a, back, runtime, sent };
  }

  it.each([
    ["UPDATE_IN_PROGRESS", "GATE_STACK_IN_PROGRESS"],
    ["UPDATE_COMPLETE_CLEANUP_IN_PROGRESS", "GATE_STACK_IN_PROGRESS"],
    ["UPDATE_ROLLBACK_COMPLETE", "GATE_STACK_STUCK"],
    ["UPDATE_ROLLBACK_FAILED", "GATE_STACK_STUCK"],
  ])(
    "holds a signed return while the console stack is %s after its wait, and sends it once settled",
    async (at, code) => {
      const a = await returning();
      const gate = { ...a.w.live("gate") };
      a.runtime.status = at;
      const held = await a.bell(2);
      expect(a.sent()).toEqual([]);
      expect(a.w.live("gate")).toEqual(gate);
      expect(held?.refusals[0]).toMatchObject({ code, detail: expect.stringContaining(`wardensec-ecs is ${at}`) });
      expect(held?.adoption).toMatchObject({ record_sha256: a.back, phase: "applying", code });
      // Neither setup's own delivery nor `warden rollback` goes round it, and the approval stays open.
      const review = a.w.release.objects.find(({ key }) => key.startsWith(`stock/deployment-review/${a.w.rel.sha}/`));
      const intents = JSON.parse(Buffer.from(review?.body ?? []).toString()) as DeploymentIntent[];
      for (const intent of intents) {
        const request = {
          op: "apply",
          intent: canon(intent),
          approval_sha256: a.back,
          intent_hashes: intents.map(deploymentIntentSha256),
        };
        expect(await a.call({ op: "deploy", request })).toMatchObject({ ok: false, refusals: [{ code }] });
      }
      for (const phase of ["plan", "apply"])
        expect(await a.call({ op: "rollback", release_sha256: a.w.rel.sha, phase })).toMatchObject({
          ok: false,
          refusals: [{ code }],
        });
      expect(a.sent()).toEqual([]);
      expect(a.w.release.latest(`gate/refusals/${a.back}.json`)).toBeUndefined();

      a.runtime.status = "UPDATE_COMPLETE";
      const on = await a.bell(3);
      expect(a.sent()).not.toEqual([]);
      expect(on?.refusals.map((r) => r.detail).join()).not.toContain("is held");
      expect(a.w.live("gate")).not.toEqual(gate);
    },
  );

  /** A second approver, whom every release now needs. Returns their approval of a record, at a time when one is given. */
  function secondApprover({ L, k }: HeadWorld) {
    const id = keeperId(2);
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const person = { keeper_id: id, email_hmac: "b".repeat(64), display: "CD" };
    const invited = L.put("keeper.invite", k.keeper, { person, expires }, { key: k });
    L.wait(DAY + 10 * MIN);
    const second = newKey(id);
    const accepted = L.enrolling("keeper.accept", id, Ledger.ref(invited), [second]);
    const spki_sha256 = [sha(Buffer.from(second.spki, "base64url"))];
    L.put("keeper.confirm", k.keeper, { ...Ledger.ref(accepted), spki_sha256 }, { key: k });
    L.wait(3 * DAY + 10 * MIN);
    L.put("quorum.set", k.keeper, { quorum: { quiet: 1, access: 1, root: 2, defend: 2 } }, { key: k });
    L.wait(3 * DAY + 10 * MIN);
    const approve = (target: Placed, lm = L.t + MIN) => L.put("approve", id, Ledger.ref(target), { key: second, lm });
    return Object.assign(approve, { key: second });
  }

  // The fold applies a locked decision five minutes after its lock ends, and one without a lock at once.
  it.each([
    [-1, "return"],
    [0, "return"],
    [1, "return"],
    [4, "return"],
    [5, "repair"],
  ] as const)(
    "reads one release in force when a repair is approved %i minutes after a return's lock ends",
    async (offset, last) => {
      const a = await adopted();
      const { L, k } = a.w;
      const approve = secondApprover(a.w);
      const newest = (body_sha256: string) => {
        if (L.head?.body_sha256 !== body_sha256) throw new Error("the adoption is not the newest record");
        return L.head;
      };
      // The Console's form of the return waits an hour with two approvers. The repair names its own release's facts.
      const back = L.put(
        "release.adopt",
        k.keeper,
        {
          version: a.w.rel.m.release.slice(1),
          release_sha256: a.w.rel.sha,
          kernel_sha256: a.w.rel.m.files["authority-kernel.js"]?.sha256 as string,
          guards: a.w.rel.m.guards as Json,
          trust: trustHashes(ownTrust()) as Json,
        },
        { key: k },
      );
      const repair = newest(await a.sign(a.release, a.release, MIN));
      const lockEnds = approve(back).lm + 60 * MIN;
      approve(repair, lockEnds + offset * MIN);
      L.wait(DAY);
      a.w.syncLedger();

      // The derivations the install service stored: the repair is compared with the release it repairs.
      const manifests = new Map(
        a.w.release.objects
          .filter(({ key }) => key.startsWith("gate/derived/"))
          .map(({ body }) => [createHash("sha256").update(body).digest("hex"), body] as const),
      );
      const release = {
        release_sha256: a.w.rel.sha,
        kernel_sha256: "b".repeat(64),
        params_sha256: a.w.rel.m.params_sha256,
      };
      const state = fold(L.input({ sts_account_id: ACCOUNT, trust: { models: [], release, manifests } }), L.now());
      const decision = (placed: Placed) => state.decisions.find((d) => d.body_sha256 === placed.body_sha256);
      expect(state.refused).toEqual([]);
      expect(decision(back)).toMatchObject({ status: "applied", lock_s: 3600, effective_at: lockEnds });
      expect(decision(repair)).toMatchObject({
        status: "applied",
        lock_s: 0,
        effective_at: lockEnds + offset * MIN,
      });
      const [inForce, other] = last === "return" ? [a.w.rel, a.release] : [a.release, a.w.rel];
      expect(state.trust.adopted?.release_sha256).toBe(inForce.sha);
      expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: inForce.sha } });

      const stocked = { get: (key: string) => Promise.resolve(a.w.release.latest(key)?.body ?? null) };
      const loaded = new Map<string, ReturnType<typeof releaseFacts>>();
      for (const { sha: hash } of [a.w.rel, a.release]) {
        const checked = await verifyStocked(stocked, hash, FIXTURE_ROOT_1, true);
        if (!checked.ok) throw new Error("unverified release");
        loaded.set(hash, releaseFacts(checked.release));
      }
      const facts = (hash: string) => loaded.get(hash) ?? null;
      const { adoptions } = state.install_records;
      expect(bindingAdoption(adoptions, (hash) => loaded.has(hash), facts)).toMatchObject({
        ok: true,
        binding: { adoption: { release_sha256: inForce.sha } },
        void: [],
      });
      const applier = (hash: string) => bindingDeploymentSequence(stocked, FIXTURE_ROOT_1, adoptions, hash, true);
      expect(await applier(inForce.sha)).toBe(inForce.m.seq);
      expect(await applier(other.sha)).toBeNull();

      const consent = (hash: string) => {
        const target = facts(hash);
        if (target === null) throw new Error("unread release");
        return decideConsent({
          mode: "signed",
          plan: { kind: "stack", stack: "hub" },
          target,
          adopted: target,
          running: [],
          facts,
          adoptions,
          vouched: (named) => loaded.has(named),
          index_minimum: 1,
          derived: null,
          param_new: [],
          defend_enabled: false,
          defend_licensed: false,
        });
      };
      expect(consent(inForce.sha)).toMatchObject({ ok: true, lane: "adopted", executable: true });
      expect(consent(other.sha)).toMatchObject({ ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED" }] });

      // v0.1.0 lists the applied adoptions where they were signed, and the repair was signed after the return.
      const signedLast = ({ decisions }: typeof state) =>
        decisions.filter((d) => d.kind === "release.adopt" && d.status === "applied").at(-1)?.body_sha256;
      expect(signedLast(state)).toBe(repair.body_sha256);
      const plan = () => a.call({ op: "rollback", release_sha256: a.w.rel.sha, phase: "plan" });
      expect(await plan()).toMatchObject({
        ok: false,
        refusals: [
          {
            code: "GATE_NEEDS_ADOPTION",
            detail: expect.stringContaining(last === "return" ? "in the order they were signed" : "approve this exact"),
          },
        ],
      });
      if (last !== "return") return;
      // As the refusal says: the newer release once more, and then the return.
      let again = repair;
      for (const [target, from] of [
        [a.release, a.w.rel],
        [a.w.rel, a.release],
      ] as const) {
        again = newest(await a.sign(target, from, MIN));
        approve(again);
        L.wait(DAY);
        a.w.syncLedger();
      }
      const signed = fold(L.input({ sts_account_id: ACCOUNT, trust: { models: [], release, manifests } }), L.now());
      expect(signed.trust.adopted?.release_sha256).toBe(a.w.rel.sha);
      expect(signedLast(signed)).toBe(again.body_sha256);
      expect(await plan()).toMatchObject({ ok: true, release: { release_sha256: a.w.rel.sha, seq: a.w.rel.m.seq } });
    },
  );

  it("holds a return that a repair signed after it overtook, then delivers the one approved again", async () => {
    const a = await adopted();
    await a.bell(2);
    a.matchNewTasks();
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "settled" } });
    const { L } = a.w;
    const approve = secondApprover(a.w);
    const waiting = async (target: typeof a.release, from: typeof a.release) => {
      const body_sha256 = await a.sign(target, from, MIN);
      const placed = L.head;
      if (placed?.body_sha256 !== body_sha256) throw new Error("the adoption is not the newest record");
      return placed;
    };
    const overtaken = await waiting(a.w.rel, a.release);
    const repair = await waiting(a.release, a.release);
    const effect = (target: Placed) => {
      approve(target);
      L.wait(2 * DAY);
      a.w.syncLedger();
    };
    effect(repair);
    effect(overtaken);
    expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: a.w.rel.sha } });
    const gate = { ...a.w.live("gate") };
    const mark = a.signedRequests.length;
    // The older release would take the repair for the adoption in force, because it was signed last.
    const early = await a.bell(2);
    const code = "GATE_NEEDS_ADOPTION";
    expect(early?.refusals[0]).toMatchObject({ code });
    expect(early?.adoption).toMatchObject({ record_sha256: overtaken.body_sha256, phase: "applying", code });
    const plan = { op: "rollback", release_sha256: a.w.rel.sha, phase: "plan" };
    expect(await a.call(plan)).toMatchObject({ ok: false, refusals: [{ code }] });
    expect(a.signedRequests.slice(mark)).toEqual([]);

    // The return alone, approved again, is the last in both orders too.
    const back = await waiting(a.w.rel, a.w.rel);
    effect(back);
    expect(await a.call(plan)).toMatchObject({ ok: true, release: { release_sha256: a.w.rel.sha, seq: 15 } });

    const runtime = a.w.stacks.get(runtimeName);
    if (!runtime) throw new Error("runtime missing");
    runtime.status = "UPDATE_ROLLBACK_COMPLETE";
    const held = await a.bell(2);
    expect(held?.refusals[0]).toMatchObject({ code: "GATE_STACK_STUCK" });
    expect(held?.adoption).toMatchObject({
      record_sha256: back.body_sha256,
      release_sha256: a.w.rel.sha,
      phase: "applying",
      code: "GATE_STACK_STUCK",
    });
    expect(a.signedRequests.slice(mark)).toEqual([]);
    expect(a.w.live("gate")).toEqual(gate);

    // The newer release is revoked meanwhile. It is history by now, so the return off it still goes on.
    a.w.offerIndex([a.w.rel, a.release], { revokes: ["v1.4.3"] });
    runtime.status = "UPDATE_COMPLETE";
    a.changeRuntimeAgain();
    await a.bell(3);
    const on = await a.bell(4);
    expect(on?.adoption, JSON.stringify(on?.refusals)).toMatchObject({
      record_sha256: back.body_sha256,
      release_sha256: a.w.rel.sha,
      phase: "watching",
    });
    a.matchNewTasks(previous);
    const done = await a.bell(4 + afterWatch);
    expect(done?.adoption, JSON.stringify(done?.refusals)).toMatchObject({
      record_sha256: back.body_sha256,
      release_sha256: a.w.rel.sha,
      phase: "settled",
    });
    // Nothing went out under the repair or the first return.
    const sent = a.signedRequests.slice(mark) as { approval_sha256: string }[];
    expect(new Set(sent.map((r) => r.approval_sha256))).toEqual(new Set([back.body_sha256]));
  });

  it.each([
    ["console", "withdrawn"],
    ["distribution", "lapsed"],
    ["console", "applied"],
    ["distribution", "applied"],
  ] as const)(
    "holds a return while a %s repair signed before it waits for its second approver, until it is %s",
    async (form, end) => {
      const a = await adopted();
      await a.bell(2);
      a.matchNewTasks();
      expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "settled" } });
      const { L, k } = a.w;
      const approve = secondApprover(a.w);
      const newest = () => {
        if (L.head === null) throw new Error("no record");
        return L.head;
      };
      if (form === "distribution") await a.sign(a.release, a.release, MIN);
      else {
        const named = {
          version: a.release.m.release.slice(1),
          release_sha256: a.release.sha,
          kernel_sha256: a.release.m.files["authority-kernel.js"]?.sha256 as string,
          guards: a.release.m.guards as Json,
          trust: trustHashes(ownTrust()) as Json,
        };
        L.put("release.adopt", k.keeper, named, { key: k });
      }
      const repair = newest();
      await a.sign(a.w.rel, a.release, MIN);
      const back = newest();
      approve(back);
      L.wait(2 * DAY);
      a.w.syncLedger();
      expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: a.w.rel.sha } });

      const gate = { ...a.w.live("gate") };
      const mark = a.signedRequests.length;
      const sent = () =>
        (a.signedRequests.slice(mark) as { approval_sha256: string }[]).filter(
          (r) => r.approval_sha256 === back.body_sha256,
        );
      const code = "GATE_NEEDS_ADOPTION";
      const refusal = { code, detail: expect.stringContaining(WAIT_WORDS.pending) };
      const held = await a.bell(2);
      expect(held?.refusals[0]).toMatchObject(refusal);
      expect(held?.adoption).toMatchObject({ record_sha256: back.body_sha256, phase: "applying", code });
      const plan = { op: "rollback", release_sha256: a.w.rel.sha, phase: "plan" };
      expect(await a.call(plan)).toMatchObject({ ok: false, refusals: [refusal] });
      expect(sent()).toEqual([]);
      expect(a.w.live("gate")).toEqual(gate);

      if (end === "withdrawn") L.put("withdraw", k.keeper, Ledger.ref(repair), { key: k, link: "anchor" });
      if (end === "applied") approve(repair);
      L.wait(end === "lapsed" ? 6 * DAY : 2 * DAY);
      a.w.syncLedger();
      await a.bell(3);
      if (end === "applied") {
        // The newer release is in force again, and the older install service never took over.
        expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: a.release.sha } });
        expect(sent()).toEqual([]);
        expect(a.w.live("gate")).toEqual(gate);
        return;
      }
      expect(await a.call(plan)).toMatchObject({ ok: true, release: { release_sha256: a.w.rel.sha } });
      expect(sent()).not.toEqual([]);
      expect(a.w.live("gate")).not.toEqual(gate);
    },
  );

  /** The newer release, or a third one, runs and is confirmed, and every release needs two approvers from here on. */
  async function paired(image?: ReturnType<typeof adoptionImage>) {
    const a = await adopted();
    await a.bell(2);
    a.matchNewTasks();
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "settled" } });
    let running = a.release;
    if (image !== undefined) {
      running = a.addThird(image);
      await a.sign(running, a.release);
      await a.stage(running);
      await a.bell(2);
      a.matchNewTasks(image);
      expect(await a.bell(afterWatch)).toMatchObject({ adoption: { release_sha256: running.sha, phase: "settled" } });
    }
    const approve = secondApprover(a.w);
    const { L } = a.w;
    const waiting = async (target: typeof a.release, from: typeof a.release, form?: "console") => {
      await a.sign(target, from, MIN, form);
      if (L.head === null) throw new Error("no record");
      return L.head;
    };
    const wait = (ms: number) => {
      L.wait(ms);
      a.w.syncLedger();
    };
    const mark = a.signedRequests.length;
    const sent = () => (a.signedRequests.slice(mark) as { approval_sha256: string }[]).map((r) => r.approval_sha256);
    const gate = { ...a.w.live("gate") };
    /** The return under `back` is held for another adoption, and the older install service was not sent. */
    const expectHeld = async (back: Placed, words: string, minutes = 2) => {
      const refusal = { code: "GATE_NEEDS_ADOPTION", detail: expect.stringContaining(words) };
      const held = await a.bell(minutes);
      expect(held?.refusals[0]).toMatchObject(refusal);
      expect(held?.adoption).toMatchObject({ record_sha256: back.body_sha256, phase: "applying", code: refusal.code });
      const plan = { op: "rollback", release_sha256: a.w.rel.sha, phase: "plan" };
      expect(await a.call(plan, L.t + minutes * MIN)).toMatchObject({ ok: false, refusals: [refusal] });
      expect(sent()).not.toContain(back.body_sha256);
      expect(a.w.live("gate")).toEqual(gate);
    };
    const expectSent = async (back: Placed) => {
      await a.bell(3);
      expect(sent().at(-1)).toBe(back.body_sha256);
      expect(a.w.live("gate").GateZipSha256).toBe(zip(a.w.rel));
    };
    return { ...a, running, approve, waiting, wait, sent, expectHeld, expectSent };
  }

  describe.each(["console", "distribution"] as const)("a %s return that an older one overtook", (form) => {
    it.each([
      ["16", undefined],
      ["17", adoptionImage(17, "v1.4.4", true)],
    ] as const)("is not delivered as an upgrade over sequence %s, which still runs", async (_, image) => {
      const a = await paired(image);
      const as = form === "console" ? form : undefined;
      const oldest = a.w.addRelease({ ...adoptionImage(14, "v1.4.1", true).opts });
      const back = await a.waiting(a.w.rel, a.running, as);
      const further = await a.waiting(oldest, a.running, as);
      a.approve(further);
      a.wait(2 * HOUR);
      await a.bell(1);
      expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: oldest.sha } });
      a.approve(back);
      a.wait(2 * HOUR);
      expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: a.w.rel.sha } });
      await a.expectHeld(back, "in the order they were signed");

      // As the refusal says: the newer release once more, and then the return.
      let again = back;
      for (const [target, from] of [
        [a.running, a.w.rel],
        [a.w.rel, a.running],
      ] as const) {
        again = await a.waiting(target, from, as);
        a.approve(again);
        a.wait(2 * HOUR);
      }
      await a.expectSent(again);
    });

    // The approver can still act until the true time reaches the end, and a clock half a minute ahead is within bounds.
    it.each(["a pending repair", "a reversible veto"] as const)(
      "waits for the end of %s by the earliest true time, not by a clock that runs ahead",
      async (what) => {
        const a = await paired();
        const { key } = a.approve;
        const repair = await a.waiting(a.release, a.release, form === "console" ? form : undefined);
        const back = await a.waiting(a.w.rel, a.release);
        a.approve(back);
        a.wait(2 * DAY);
        const fields = { ...Ledger.ref(repair), reason: "Not now." };
        const pending = what === "a pending repair";
        const ends = pending
          ? repair.lm + 7 * DAY
          : a.w.L.put("veto", key.keeper, fields, { key, link: "anchor" }).lm + DAY;
        a.wait(ends - 15_000 - a.w.L.t);
        a.applierAhead(30);
        const words = pending ? WAIT_WORDS.pending : WAIT_WORDS.vetoed;
        await a.expectHeld(back, words, 0.5);

        // An install service with a clock that is wrong by more sends it. The applier reads the ledger and AWS time.
        const updates = () => a.w.executed.filter(({ stack }) => stack === gateName).length;
        const before = updates();
        await a.bell(5);
        expect(a.sent().length).toBeGreaterThan(0);
        expect(updates()).toBe(before);
        expect(a.w.live("gate").GateZipSha256).not.toBe(zip(a.w.rel));

        a.wait(16_000);
        a.applierAhead(0);
        await a.expectSent(back);
      },
    );
  });

  it("holds a return while two later adoptions are in their wait, and sends it once they are resolved", async () => {
    const a = await paired();
    const { L, k } = a.w;
    const back = await a.waiting(a.w.rel, a.release, "console");
    const repair = await a.waiting(a.release, a.w.rel, "console");
    const again = await a.waiting(a.w.rel, a.release, "console");
    a.approve(back);
    a.wait(2 * HOUR);
    expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: a.w.rel.sha } });
    const { lm } = a.approve(again);
    a.approve(repair, lm + 15 * MIN);
    a.wait(5 * MIN);
    await a.expectHeld(back, WAIT_WORDS.locked);

    L.put("withdraw", k.keeper, Ledger.ref(repair), { key: k, link: "anchor" });
    a.wait(MIN);
    await a.expectHeld(back, WAIT_WORDS.locked);
    a.wait(2 * HOUR);
    await a.expectSent(again);
  });

  it.each(["console", "distribution"] as const)(
    "holds a return while the veto of a %s repair can still be reversed, and sends it after that",
    async (form) => {
      const a = await paired();
      const repair = await a.waiting(a.release, a.release, form === "console" ? form : undefined);
      const back = await a.waiting(a.w.rel, a.release);
      a.approve(back);
      a.wait(2 * DAY);
      const { key } = a.approve;
      const veto = a.w.L.put(
        "veto",
        key.keeper,
        { ...Ledger.ref(repair), reason: "Not now." },
        { key, link: "anchor" },
      );
      a.wait(HOUR);
      await a.expectHeld(back, WAIT_WORDS.vetoed);
      a.wait(veto.lm + DAY - 10 * MIN - a.w.L.t);
      await a.expectHeld(back, WAIT_WORDS.vetoed);
      a.wait(20 * MIN);
      await a.expectSent(back);
    },
  );

  it.each(["without", "with"] as const)(
    "judges a return approved a second time %s a deployment plan by the approval the older release reads",
    async (plan) => {
      const a = await returning();
      const { L, k } = a.w;
      const gate = { ...a.w.live("gate") };
      if (plan === "with") {
        const again = await a.sign(a.w.rel, a.w.rel, undefined, "console");
        const on = await a.bell(2);
        expect(on?.refusals.map((r) => r.detail).join()).not.toContain("is held");
        expect(a.sent()).toEqual([]);
        expect(a.signedRequests.at(-1)).toMatchObject({ approval_sha256: again });
        expect(a.w.live("gate").GateZipSha256).toBe(zip(a.w.rel));
        a.changeRuntimeAgain();
        await a.bell(3);
        a.matchNewTasks(previous);
        expect(await a.bell(4 + afterWatch)).toMatchObject({ adoption: { record_sha256: again, phase: "settled" } });
        return;
      }
      L.put(
        "release.adopt",
        k.keeper,
        {
          version: a.w.rel.m.release.slice(1),
          release_sha256: a.w.rel.sha,
          kernel_sha256: a.w.rel.m.files["authority-kernel.js"]?.sha256 as string,
          guards: a.w.rel.m.guards as Json,
          trust: trustHashes(ownTrust()) as Json,
        },
        { key: k },
      );
      L.wait(4 * DAY);
      a.w.syncLedger();
      const held = await a.bell(2);
      expect(a.sent()).toEqual([]);
      expect(a.w.live("gate")).toEqual(gate);
      expect(held?.refusals[0]).toMatchObject({
        code: "GATE_NEEDS_ADOPTION",
        detail: expect.stringContaining("this plan was approved in another one"),
      });
    },
  );

  const isAction = (req: HttpRequest, action: string, stack: string) => {
    if (!req.host.startsWith("cloudformation.")) return false;
    const form = new URLSearchParams(req.body.toString());
    return form.get("Action") === action && (form.get("StackName") ?? "").includes(stack);
  };

  /** Signs a setting on the newer release when `when` first holds of a request, before that request is answered. */
  function signSettingWhen(a: Awaited<ReturnType<typeof returning>>, when: (req: HttpRequest) => boolean) {
    let signed = false;
    a.onRequest((req) => {
      if (signed || !when(req)) return;
      signed = true;
      signSessionHours(a);
    });
    return () => signed;
  }

  it.each([
    ["reconcile", 1],
    ["reconcile", 2],
    ["reconcile", 3],
    ["deploy", 1],
  ] as const)(
    "holds a return when a setting is signed during a %s, at read %i of the console stack",
    async (op, nth) => {
      const a = await returning(undefined, "console");
      const gate = { ...a.w.live("gate") };
      let reads = 0;
      const signed = signSettingWhen(a, (req) => isAction(req, "DescribeStacks", runtimeName) && ++reads === nth);
      if (op === "deploy") {
        const review = a.w.release.objects.find(({ key }) => key.startsWith(`stock/deployment-review/${a.w.rel.sha}/`));
        const intents = JSON.parse(Buffer.from(review?.body ?? []).toString()) as DeploymentIntent[];
        const intent = intents.find(({ target }) => target.name === gateName);
        if (intent === undefined) throw new Error("no Gate update");
        const intent_hashes = intents.map(deploymentIntentSha256);
        const request = { op: "apply", intent: canon(intent), approval_sha256: a.back, intent_hashes };
        expect(await a.call({ op: "deploy", request })).toMatchObject({
          ok: false,
          refusals: [{ code: "ROLLBACK_SCHEMA" }],
        });
      } else {
        const held = await a.bell(2);
        expect(held?.adoption).toMatchObject({ record_sha256: a.back, phase: "applying", code: "ROLLBACK_SCHEMA" });
      }
      expect(signed()).toBe(true);
      expect(a.sent()).toEqual([]);
      expect(a.w.live("gate")).toEqual(gate);
      expect(a.w.release.latest(`gate/refusals/${a.back}.json`)).toBeUndefined();
    },
  );

  it.each([
    ["when it is asked", (req: HttpRequest) => req.path.endsWith("/wardensec-applier/invocations")],
    ["before it executes the change set", (req: HttpRequest) => isAction(req, "CreateChangeSet", gateName)],
  ] as const)("the applier refuses a return whose setting was signed after the last check, %s", async (_, when) => {
    const a = await returning(undefined, "console");
    const gate = { ...a.w.live("gate") };
    const updates = () => a.w.executed.filter(({ stack }) => stack === gateName).length;
    const before = updates();
    const signed = signSettingWhen(a, when);
    await a.bell(2);
    expect(signed()).toBe(true);
    // Gate had already sent it, and the applier read the ledger again.
    expect(a.sent().length).toBeGreaterThan(0);
    expect(updates()).toBe(before);
    expect(a.w.live("gate")).toEqual(gate);
    // The approval stays open, and the newer install service says from now on why it is held.
    expect(a.w.release.latest(`gate/refusals/${a.back}.json`)).toBeUndefined();
    const held = await a.bell(3);
    expect(held?.adoption).toMatchObject({ record_sha256: a.back, phase: "applying", code: "ROLLBACK_SCHEMA" });
    expect(updates()).toBe(before);
  });

  it("holds an older release never adopted before while the newer one's files are unread", async () => {
    const a = await adopted();
    await a.bell(2);
    a.matchNewTasks();
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "settled" } });
    const older = a.w.addRelease({ ...next.opts, seq: 14, release: "v1.4.1", salt: "older" });
    const back = await a.sign(older, a.release);
    const mark = a.signedRequests.length;
    const { objects } = a.w.release;
    const kept = objects.filter(({ key }) => !key.startsWith("stock/") || !key.includes(a.release.sha));
    expect(kept.length).toBeLessThan(objects.length);
    objects.splice(0, objects.length, ...kept);
    const held = await a.bell(2);
    expect(held?.refusals[0]).toMatchObject({
      code: "GATE_ADOPT_HEALTH_UNPROVEN",
      detail: expect.stringContaining("Could not confirm the release history"),
    });
    expect(held?.adoption).toMatchObject({ record_sha256: back, phase: "applying" });
    expect(a.signedRequests.slice(mark)).toEqual([]);
  });

  it("judges the console stack again before the install service's own update, after the other requests", async () => {
    const a = await returning();
    const gateUpdates = () => a.w.executed.filter(({ stack }) => stack === gateName).length;
    const before = gateUpdates();
    let reads = 0;
    const { status } = a.runtime;
    Object.defineProperty(a.runtime, "status", {
      configurable: true,
      get: () => (++reads === 1 ? status : "UPDATE_ROLLBACK_COMPLETE"),
      set: () => undefined,
    });
    const held = await a.bell(2);
    expect(reads).toBeGreaterThan(1);
    expect(gateUpdates()).toBe(before);
    expect(held?.adoption).toMatchObject({ record_sha256: a.back, code: "GATE_STACK_STUCK" });
  });

  it("holds a return signed outside the console after a setting the older release cannot read", async () => {
    const a = await returning(signSessionHours);
    const held = await a.bell(2);
    expect(a.sent()).toEqual([]);
    expect(held?.refusals[0]).toMatchObject({ code: "ROLLBACK_SCHEMA" });
    expect(held?.adoption).toMatchObject({ record_sha256: a.back, code: "ROLLBACK_SCHEMA" });
  });

  it("holds a return that away mode kept waiting, after a setting signed meanwhile on the newer release", async () => {
    let until = "";
    const a = await returning(({ w }) => {
      until = iso(w.L.t + 20 * DAY);
      setAway(w.L, w.k, until, null);
    });
    const { L } = a.w;
    // The return's own wait is over, and the newer release is still in force.
    expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: a.release.sha } });
    signSessionHours(a);
    setAway(L, a.w.k, null, until);
    L.wait(13 * HOUR);
    a.w.syncLedger();
    expect(await a.call({ op: "status" })).toMatchObject({ adopted: { release_sha256: a.w.rel.sha } });
    const held = await a.bell(2);
    expect(a.sent()).toEqual([]);
    expect(held?.refusals[0]).toMatchObject({ code: "ROLLBACK_SCHEMA" });
    expect(held?.adoption).toMatchObject({ record_sha256: a.back, code: "ROLLBACK_SCHEMA" });
  });

  it("still delivers a newer release while the console stack is rolled back", async () => {
    const a = await adopted();
    const live = a.w.stacks.get(runtimeName);
    if (!live) throw new Error("runtime missing");
    live.status = "UPDATE_ROLLBACK_COMPLETE";
    const j = await a.bell(2);
    expect(j?.adoption, JSON.stringify(j?.refusals)).toMatchObject({
      phase: "watching",
      release_sha256: a.release.sha,
    });
    expect(a.w.live("runtime").ReleaseSha256).toBe(a.release.sha);
  });

  it("settles the upgrade from v0.1.0's ECS template to this one, and the signed return, each held to its own gate's render", async () => {
    const a = world(next, false, false, "ecs", true);
    const v010 = a.w.rel;
    const template = (release: typeof v010) => Buffer.from(release.contents.get("wardensec-ecs.yaml") ?? []).toString();
    expect(template(v010)).toBe(Buffer.from(V010_ECS_TEMPLATE).toString());
    expect(template(a.release)).not.toBe(template(v010));
    const runtimeSubmissions = () =>
      a.signedRequests
        .map((r) => JSON.parse((r as { intent: string }).intent) as DeploymentIntent)
        .filter((intent) => intent.target.name === runtimeName)
        .map((intent) => intent.template_sha256);
    // The hub and gate plans always say here that a person deploys them; the runtime's must say nothing.
    const refused = (j: Awaited<ReturnType<typeof a.bell>>) => [
      ...(j?.refusals ?? []).filter(({ detail }) => !/^(hub|gate) plan: /.test(detail)),
      ...(j?.plans ?? []).filter(({ stack }) => stack !== "hub" && stack !== "gate").flatMap((plan) => plan.refusals),
      ...(j?.records ?? []).flatMap((record) => record.refusal ?? []),
    ];

    expect(await a.bell()).toMatchObject({ adoption: { phase: "settled", release_sha256: v010.sha } });
    await a.sign();
    // The v0.1.0 gate is still the one installed. It waits for its successor and judges nothing it cannot render.
    const waiting = await a.bell(2);
    expect(waiting?.adoption?.phase).not.toBe("settled");
    expect(JSON.stringify(waiting)).not.toContain("GATE_MANIFEST_DISAGREES");
    expect(runtimeSubmissions()).toEqual([]);

    await a.stage();
    const upgraded = await a.bell(3);
    expect(upgraded, JSON.stringify([a.calls.slice(-5), refused(upgraded)])).toMatchObject({
      adoption: { phase: "watching", release_sha256: a.release.sha },
    });
    expect(refused(upgraded)).toEqual([]);
    expect(a.w.live("runtime").ReleaseSha256).toBe(a.release.sha);
    a.matchNewTasks();
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "settled", release_sha256: a.release.sha } });

    a.returnChanges();
    await a.sign(v010, a.release);
    // The way back waits the same way: this gate is still the one installed, and v0.1.0's is not staged yet.
    const leaving = await a.bell(2);
    expect(leaving?.adoption).not.toMatchObject({ phase: "settled", release_sha256: v010.sha });
    expect(JSON.stringify(leaving)).not.toContain("GATE_MANIFEST_DISAGREES");
    expect(runtimeSubmissions()).toEqual([a.release.m.files["wardensec-ecs.yaml"]?.sha256]);

    await a.stage(v010);
    const returned = await a.bell(3);
    expect(returned, JSON.stringify([a.calls.slice(-5), refused(returned)])).toMatchObject({
      adoption: { phase: "watching", release_sha256: v010.sha },
    });
    expect(refused(returned)).toEqual([]);
    expect(a.w.live("runtime")).toMatchObject({ ReleaseSha256: v010.sha, ImageDigest: previous.image.index });
    a.returnTasks();
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "settled", release_sha256: v010.sha } });
    expect(await a.call({ op: "runtime" }, a.w.L.t + (afterWatch + 1) * MIN)).toMatchObject({
      settled_sha256: v010.sha,
      health: "ok",
    });
    expect(runtimeSubmissions()).toEqual(
      [a.release, v010].map((release) => release.m.files["wardensec-ecs.yaml"]?.sha256),
    );
  });

  it("makes only reads the install service's role may make while it adopts a release", async () => {
    const a = await adopted();
    await a.bell(2);
    a.matchNewTasks();
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "settled", release_sha256: a.release.sha } });
    expect(await a.call({ op: "sweep" }, a.w.L.t + (afterWatch + 1) * MIN)).toMatchObject({ ok: true, issues: [] });
    const { asked, refused } = refusedAdoptionReads(
      a.w.requests.filter((req) => req.headers.authorization?.includes(`Credential=${ENV.AWS_ACCESS_KEY_ID}/`)),
      true,
      {
        partition: "aws",
        region: REGION,
        account: ACCOUNT,
        install: INSTALL,
        archiveSha256At: a.archiveSha256At,
      },
    );
    expect(refused).toEqual([]);
    expect(
      asked.some(({ action, resource }) => action === "ecs:DescribeTasks" && resource.includes(":task/wardensec/")),
    ).toBe(true);
    const made = new Set(asked.map((ask) => `${ask.action} ${ask.resource.replace(/[0-9a-f]{64}/, "<sha>")}`));
    const stack =
      "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-gate/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
    const ecs = "arn:<P>:ecs:<REGION>:<HUB_ACCT>";
    for (const read of [
      "ecs:ListTasks *",
      "ecs:DescribeTaskDefinition *",
      "ecr:BatchGetImage arn:<P>:ecr:<REGION>:<HUB_ACCT>:repository/wardensec/<INSTALL_ID>/wardensec",
      "ecr:BatchCheckLayerAvailability arn:<P>:ecr:<REGION>:<HUB_ACCT>:repository/wardensec/<INSTALL_ID>/wardensec",
      ...ECS_SERVICES.map((name) => `ecs:DescribeServices ${ecs}:service/wardensec/${name}`),
      "cloudformation:DescribeStackResources arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-ecs/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0",
      "lambda:GetAlias arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate-retire",
      "lambda:ListVersionsByFunction arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate",
      `cloudformation:DescribeStacks ${stack}`,
      `cloudformation:GetTemplate ${stack}`,
      "s3:GetObjectVersion arn:<P>:s3:::wardensec-templates-<HUB_ACCT>-<REGION>-<INSTALL_ID>/code/<sha>",
    ])
      expect(made, read).toContain(read);
  });

  it("waits for an outgoing scheduled scan without refusing the approved release or reporting drift", async () => {
    const a = await adopted();
    expect(await a.bell(2)).toMatchObject({ adoption: { phase: "watching" } });
    a.matchNewTasks();
    a.scan(1);
    const sweep = await a.call({ op: "sweep" });
    expect(sweep).toMatchObject({ ok: true });
    expect(JSON.stringify(sweep)).not.toContain("GATE_DRIFT");
    expect(await a.bell(3)).toMatchObject({
      adoption_progress: { phase: "watching", code: "GATE_ADOPT_HEALTH_UNPROVEN", previous_sha256: a.w.rel.sha },
      records: [],
    });
    expect(a.w.release.latest(`gate/refusals/${a.signed}.json`)).toBeUndefined();
    expect((await a.bell(4))?.adoption_progress).toMatchObject({ phase: "watching", record_sha256: a.signed });
    a.scan(2, next.image.index);
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "settled", record_sha256: a.signed } });
  });

  it.each([1, 2, 3])("refuses an unverified running scanner on revision %s", async (revision) => {
    const a = await adopted();
    await a.bell(2);
    a.matchNewTasks();
    a.scan(revision, revision === 1 ? `sha256:${sha("unknown")}` : previous.image.index);
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "held", code: "GATE_CODE_MISMATCH" } });
  });

  it("refuses adoption when the completed service revision still runs the previous release's digest", async () => {
    const a = await adopted();
    expect(await a.bell(2)).toMatchObject({ adoption: { phase: "watching" } });
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "held", code: "GATE_CODE_MISMATCH" } });
    expect(await a.call({ op: "runtime" })).toMatchObject({ settled_sha256: null });
  });

  it("refuses adoption when one task runs an image the release does not name", async () => {
    const a = await adopted();
    expect(await a.bell(2)).toMatchObject({ adoption: { phase: "watching" } });
    a.matchNewTasks();
    a.foreignTask();
    expect(await a.bell(afterWatch)).toMatchObject({ adoption: { phase: "held", code: "GATE_CODE_MISMATCH" } });
    expect(await a.call({ op: "runtime" })).toMatchObject({ settled_sha256: null });
  });

  it.each(["drainingTask", "unhealthyTask", "stalePrimary"] as const)(
    "withholds settlement on %s",
    async (condition) => {
      const a = await adopted();
      expect(await a.bell(2)).toMatchObject({ adoption: { phase: "watching" } });
      a.matchNewTasks();
      a[condition]();
      expect(await a.bell(afterWatch)).toMatchObject({
        adoption: {
          phase: "held",
          code: condition === "stalePrimary" ? "GATE_CODE_MISMATCH" : "GATE_ADOPT_HEALTH_UNPROVEN",
        },
      });
      expect(await a.call({ op: "runtime" })).toMatchObject({ settled_sha256: null });
    },
  );

  it("refuses two-alias proof when the installed gate stack names EKS", async () => {
    const a = world();
    await a.bell();
    expect(await a.call({ op: "runtime" })).toMatchObject({ settled_sha256: a.w.rel.sha });
    a.w.live("gate").Hosting = "eks";
    expect(await a.call({ op: "runtime" })).toMatchObject({ settled_sha256: null, health: null });
  });

  it("rechecks the adopted gate after CloudFormation prepares the runtime change set", async () => {
    const a = await adopted();
    a.loseAliasAfterPlan();
    expect(await a.bell(2), a.calls.join("\n")).toMatchObject({
      adoption: { phase: "applying", code: "GATE_ADOPT_HEALTH_UNPROVEN" },
    });
    expect(a.w.executed.filter((change) => change.stack === runtimeName)).toHaveLength(0);
  });

  it("waits to update the runtime when a required ECS gate alias is missing", async () => {
    const a = await adopted();
    a.missingAlias();
    const waiting = await a.bell(2);
    expect(waiting).toMatchObject({ adoption: { phase: "applying", code: "GATE_ADOPT_HEALTH_UNPROVEN" } });
    expect(a.w.executed.filter((change) => change.stack === runtimeName)).toHaveLength(0);
    expect(waiting?.adoption?.record_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(waiting?.refusals).toContainEqual(
      expect.objectContaining({ detail: expect.stringContaining("function alias") }),
    );
    expect(a.w.release.latest(`gate/refusals/${waiting?.adoption?.record_sha256}.json`)).toBeUndefined();
    a.missingAlias(false);
    expect(await a.bell(3)).toMatchObject({ adoption: { phase: "watching", code: null } });
  });

  it("waits on a missing service count and retains a completed count mismatch", async () => {
    const a = await adopted();
    const first = await a.bell(2);
    const signed = first?.adoption?.record_sha256;
    const receipt = () => a.w.release.latest(`gate/refusals/${signed}.json`);
    a.matchNewTasks();
    a.serviceCount(undefined);
    const waiting = await a.bell(afterWatch);
    expect(waiting?.refusals).toContainEqual(
      expect.objectContaining({ detail: expect.stringContaining("ECS service counts") }),
    );
    expect(receipt()).toBeUndefined();
    a.serviceCount(2);
    const observed = await a.bell(afterWatch + 1);
    const row = {
      record_sha256: signed,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_CODE_MISMATCH",
      evidence: { read: "ECS service counts", expected: "1", observed: "2" },
    };
    expect(observed?.records).toContainEqual(row);
    const saved = receipt();
    expect(saved && JSON.parse(saved.body.toString())).toEqual(row);
    a.serviceCount(1);
    expect((await a.bell(afterWatch + 2))?.records).toContainEqual(row);
    expect(a.w.executed.filter((change) => change.stack === runtimeName)).toHaveLength(1);
  });

  it("keeps the signed adoption waiting while the verified predecessor gate awaits staging", async () => {
    const a = world();
    await a.bell();
    await a.sign();
    const waiting = await a.bell(2);
    const signed = waiting?.adoption?.record_sha256;
    expect(signed).toMatch(/^[a-f0-9]{64}$/);
    expect(waiting?.adoption?.phase).toBe("applying");
    expect(a.w.release.latest(`gate/refusals/${signed}.json`)).toBeUndefined();
    expect(a.w.executed.filter((change) => change.stack === runtimeName)).toHaveLength(0);
    await a.stage();
    expect((await a.bell(3))?.adoption).toMatchObject({ record_sha256: signed, phase: "watching" });
  });

  it("retains both gate package digests when a measured function alias mismatch clears", async () => {
    const a = await adopted();
    const healthy = a.w.liveGate;
    if (!healthy) throw new Error("the fixture did not stage a gate");
    const expected = a.release.m.files["wardensec-gate.zip"]?.sha256;
    const observed = sha("other deployed gate package");
    a.w.liveGate = { ...healthy, digest: Buffer.from(observed, "hex").toString("base64") };
    const first = await a.bell(2);
    const signed = first?.adoption?.record_sha256;
    expect(signed).toMatch(/^[a-f0-9]{64}$/);
    const row = {
      record_sha256: signed,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_CODE_MISMATCH",
      evidence: { read: "function alias", expected, observed },
    };
    expect(first?.records).toContainEqual(row);
    const key = `gate/refusals/${signed}.json`;
    const receipt = a.w.release.latest(key);
    expect(receipt && JSON.parse(receipt.body.toString())).toEqual(row);
    a.w.liveGate = healthy;
    expect((await a.bell(3))?.records).toContainEqual(row);
    expect(a.w.executed.filter((change) => change.stack === runtimeName)).toHaveLength(0);
  });

  it.each(["rolled back", "diverged"] as const)("holds a lost execution whose stack has %s", async (state) => {
    const a = await adopted();
    a.loseRuntimeReply();
    expect(await a.bell(2)).toMatchObject({ adoption: { phase: "applying" } });
    a.restoreRuntimeReply();
    const live = a.w.stacks.get(runtimeName);
    if (live === undefined) throw new Error("runtime missing");
    if (state === "rolled back") {
      live.status = "UPDATE_ROLLBACK_COMPLETE";
      live.params.ReleaseSha256 = a.w.rel.sha;
    }
    if (state === "diverged") live.params.FootprintSize = "ha";
    a.w.changesOf.delete(runtimeName);
    const observed = await a.bell(10);
    expect(observed).toMatchObject({
      adoption:
        state === "rolled back"
          ? { phase: "applying", code: "GATE_DEPLOY_NOT_SETTLED" }
          : { phase: "held", code: "GATE_PLAN_STALE" },
    });
    expect(a.w.executed.filter((change) => change.stack === runtimeName)).toHaveLength(1);
  });

  it("resumes after losing the runtime execution reply, keeping the measured baseline", async () => {
    const a = await adopted();
    a.loseRuntimeReply();
    expect(await a.bell(2)).toMatchObject({
      adoption: { phase: "applying", previous_sha256: a.w.rel.sha, previous_proven: true },
    });
    expect(a.w.live("runtime").ReleaseSha256).toBe(a.release.sha);
    a.restoreRuntimeReply();
    a.matchNewTasks();
    expect(await a.bell(10)).toMatchObject({
      adoption: { release_sha256: a.release.sha, previous_sha256: a.w.rel.sha, phase: "watching" },
    });
    expect(await a.bell(afterWatch + 10)).toMatchObject({
      adoption: { phase: "settled", release_sha256: a.release.sha },
    });
    expect(a.w.executed.filter((change) => change.stack === runtimeName)).toHaveLength(1);
  });
});

it.each(["function alias", "gate package", "runtime plan", "running tasks"] as const)(
  "keeps a measured %s mismatch pending across receipt loss and repair",
  async (read) => {
    const a = await adopted();
    const receipt = `gate/refusals/${a.signed}.json`;
    const healthy = a.w.liveGate;
    if (!healthy) throw new Error("the installed gate package is missing");
    if (read === "running tasks") await a.bell(2);
    else if (read === "function alias") a.w.liveGate = { ...healthy, digest: Buffer.alloc(32, 17).toString("base64") };
    else if (read === "runtime plan") a.wrongAliasAfterPlan(true);
    else a.corruptGateRead(true);
    a.w.refusedPuts.add(receipt);
    await a.call({ op: "reconcile" }, a.w.L.t + afterWatch * MIN);
    expect(a.w.release.latest(receipt)).toBeUndefined();
    a.w.refusedPuts.delete(receipt);
    a.w.liveGate = healthy;
    a.corruptGateRead(false);
    a.wrongAliasAfterPlan(false);
    if (read === "running tasks") a.matchNewTasks();
    const before = a.planSends();
    if (read === "runtime plan") expect(before).toBe(1);
    for (const minutes of [afterWatch + 30, afterWatch + 60]) {
      const j = await a.bell(minutes);
      expect((j?.adoption ?? j?.adoption_progress)?.code).toBe("GATE_ATTEMPT_UNKNOWN");
      expect(a.planSends()).toBe(before);
      expect(j?.pending_attempts).toContainEqual({ record_sha256: a.signed });
      expect(a.w.release.latest(receipt)).toBeUndefined();
      expect(a.w.executed.filter((c) => c.stack === runtimeName)).toHaveLength(read === "running tasks" ? 1 : 0);
    }
    const fresh = await a.sign(a.release, a.release);
    await a.bell(2);
    a.matchNewTasks();
    const done = await a.bell(afterWatch);
    expect(done?.records, JSON.stringify(done)).toContainEqual({ record_sha256: fresh, outcome: "applied" });
    expect(a.w.executed.filter((c) => c.stack === runtimeName)).toHaveLength(1);
  },
  // Under load this took 13.3 s. The signed adoption, lost receipt and reconciliation share one history.
  40_000,
);

it.each(["unread", "proven"] as const)(
  "recovers an ECS %s read without repeating the runtime operation",
  async (outcome) => {
    const a = await adopted();
    const receipt = `gate/refusals/${a.signed}.json`;
    if (outcome === "unread") {
      a.loseAliasAfterPlan();
      a.loseJournal(true);
      await a.call({ op: "reconcile" }, a.w.L.t + 2 * MIN);
      a.loseAliasAfterPlan(false);
      a.missingAlias(false);
      a.loseJournal(false);
    } else {
      await a.bell(2);
      a.matchNewTasks();
      a.w.refusedPuts.add(receipt);
      await a.call({ op: "reconcile" }, a.w.L.t + afterWatch * MIN);
      a.w.refusedPuts.delete(receipt);
    }
    expect(a.w.release.latest(receipt)).toBeUndefined();
    const done = await a.bell(afterWatch + 30);
    if (outcome === "unread") {
      expect(done?.pending_attempts).toContainEqual({ record_sha256: a.signed });
      expect(a.w.executed.filter((c) => c.stack === runtimeName)).toHaveLength(0);
    } else {
      expect(done?.records).toContainEqual({ record_sha256: a.signed, outcome: "applied" });
      expect(a.w.executed.filter((c) => c.stack === runtimeName)).toHaveLength(1);
    }
  },
);

it.each(["before", "after"] as const)(
  "reads the original runtime plan when its reply was lost %s creation",
  async (when) => {
    const a = await adopted();
    a.losePlanReply(when);
    const first = await a.bell(2);
    expect(a.planSends()).toBe(1);
    a.losePlanReply(null);
    if (when === "after") a.matchNewTasks();
    const later = await a.bell(32);
    expect(a.planSends()).toBe(1);
    if (when === "before") {
      expect(later?.pending_attempts).toContainEqual({ record_sha256: a.signed });
      expect(a.w.executed.filter((c) => c.stack === runtimeName)).toHaveLength(0);
    } else {
      expect(first?.adoption?.phase, a.calls.join("\n")).toBe("watching");
      expect(later?.adoption?.phase).toBe("settled");
      expect(a.w.executed.filter((c) => c.stack === runtimeName)).toHaveLength(1);
    }
  },
);

it("shows the same interrupted signature on Install and Ledger, including after a fresh approval settles", async () => {
  const a = await adopted();
  const h = await consoleHarness([], { empty: true });
  Object.assign(h.deps.config, { hosting: "ecs" });
  const w = a.w;
  const source: JournalSource = {
    get: (key) => Promise.resolve(w.release.latest(key)?.body ?? null),
    list: (prefix, max) =>
      Promise.resolve(
        [...new Set(w.release.objects.map((o) => o.key))]
          .filter((k) => k.startsWith(prefix))
          .sort()
          .slice(0, max),
      ),
  };
  h.deps.gateAdoption = () => readJournalAdoption(source);
  h.deps.gateAdoptions = () => readJournalAdoptions(source);
  h.deps.authority = {
    fold: () =>
      Promise.resolve(
        fold(
          w.L.input({ trust: { models: [], release: { release_sha256: w.rel.sha, kernel_sha256: "b".repeat(64) } } }),
          w.L.now(),
        ),
      ),
    outcomes: new SignOutcomes(),
    keeperOf: () => null,
    invoke: () => Promise.reject(new Error("unexpected write")),
  };
  const original = w.liveGate;
  if (!original) throw new Error("missing gate");
  w.liveGate = { ...original, digest: Buffer.alloc(32, 17).toString("base64") };
  w.refusedPuts.add(`gate/refusals/${a.signed}.json`);
  await a.bell(2);
  w.liveGate = original;
  await a.bell(32);

  const scope = `Runs on the setup machine with an AWS administrator session. First set WARDEN_ROOT_SHA256 (the root SHA-256 that your CLI prints for version --trust) and WARDEN_RELEASE (the release tag to run, such as v0.1.0). · Install ${h.deps.config.config.instance_id} · Account ${ACCOUNT}`;
  const command = (text: string, identity: string) =>
    `<div class="command-snippet"><details open><summary><span class="terminal-command"><span class="muted">${identity}</span></span></summary>\n<pre class="panel-head"><code class="mono">${text}</code> <button type="button" data-copy>Copy</button></pre></details></div>`;
  const trust = command("warden version --trust", "Runs on your machine with local files. No AWS permissions needed.");
  const upgrade = command(
    `warden --root-sha256=&quot;\${WARDEN_ROOT_SHA256:?Set WARDEN_ROOT_SHA256}&quot; upgrade --to &quot;\${WARDEN_RELEASE:?Set WARDEN_RELEASE}&quot;`,
    scope,
  );
  const retry = `Could not verify delivery now.<p>Read the root SHA-256 on your machine.</p>${trust}<p>Retry the upgrade.</p>${upgrade}`;
  const read = async (path: string) => {
    const response = await h.get(VIEWER, path);
    expect(response.status, path).toBe(200);
    expect(response.body, path).not.toContain("sign again");
    return response.body;
  };
  const versionFromInstall = async () => {
    const install = await read("/install");
    const path = "/install/reference/version";
    expect(install).toContain(`id="version"><a href="${path}">Version</a>`);
    return read(path);
  };
  const delivery = (signature: string, message: string) =>
    `<td data-label="Check words"><span class="mono">${sealWords(signature)}</span></td><td data-label="Status">${message}</td>`;

  expect(await versionFromInstall()).toContain(`data-adoption="applying">${retry}`);
  expect(await read("/ledger")).toContain(delivery(a.signed, retry));

  const fresh = await a.sign(a.release, a.release);
  await a.bell(2);
  a.matchNewTasks();
  await a.bell(afterWatch);
  const settled =
    "The install service confirmed 1.4.3 running by checking ECS service counts, task definitions and running container image digests.";
  expect(await versionFromInstall()).toContain(`data-adoption="settled">${settled}`);
  const ledger = await read("/ledger");
  expect(ledger).toContain(delivery(a.signed, retry));
  expect(ledger).toContain(delivery(fresh, settled));
});

it("reports an unread digest on a still-running task that ECS is stopping", async () => {
  const a = world();
  a.drainingTask();
  a.missingDigest();
  const response = await a.call({ op: "sweep" });
  expect(response.ok).toBe(true);
  expect(JSON.stringify(response)).toContain(
    `every container image digest for running task ${"100".padStart(32, "0")}`,
  );
});
