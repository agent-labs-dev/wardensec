// An installed ECS estate for upgrade tests. It is a shortened copy of the world in
// src/gate/handler.adopt-ecs.test.ts. The gate, the applier's request checks, the change set step, the
// outcome records, the ledger and the deployment review are the real code. AWS is the project's own fake.
//
// Differences from the project's world:
//  - the hub stack is part of the reviewed deployment, as in a real install;
//  - the applier applies the signed Gate update itself, as in a real upgrade;
//  - a refusal that closes the approval in the applier closes it here too;
//  - `rollBackNext(stack)` makes CloudFormation roll back the next update of that stack;
//  - `breakNewRelease()` makes ECS report unhealthy tasks once the new release runs, and `heal()` ends that;
//  - `review`, `publish` and `adopt` do what `warden upgrade` and the approver do, for any loaded release;
//  - `candidate(..., edits)` builds a release with changed templates, and the applier checks its Lambda code for real;
//  - with `edge`, the edge stack is part of the review too, and its signed archive counts as verified;
//  - `offsetMs` is the part of a second that the gate's clock shows past each whole second.
import { createHash, randomBytes } from "node:crypto";
import { expect } from "vitest";
import { paramsJson } from "../../../tools/param-class.js";
import { pinHubTemplate } from "../../../tools/release/tree.js";
import { applierStackPort } from "../../applier/cfn-writer.js";
import { deploymentClaim } from "../../applier/claim.js";
import { type ClosingCode, readClosure, sealApproval } from "../../applier/closure.js";
import { stackCode } from "../../applier/code.js";
import { outcomeBytes, outcomeKey } from "../../applier/outcome.js";
import { bindingDeploymentSequence } from "../../applier/release.js";
import { applyDeploymentRequest } from "../../applier/request.js";
import { applyVerifiedStack } from "../../applier/stack.js";
import { readStartingState, startingStateSha256 } from "../../applier/starting-state.js";
import { closureKey } from "../../applier/submission.js";
import { canon } from "../../authority/kernel/canon.js";
import { fold } from "../../authority/kernel/fold.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../../authority/kernel/trust.js";
import type { HttpRequest } from "../../awslite/http.js";
import { s3Client } from "../../awslite/s3.js";
import { cloudFormationClient } from "../../awslite/svc/cloudformation.js";
import { lambdaClient } from "../../awslite/svc/lambda.js";
import { lambdaVersionsClient } from "../../awslite/svc/lambda-versions.js";
import { ecsValuesForRender, valuesForRender } from "../../install/__fixtures__/value-env.js";
import {
  bindAccountRole,
  type DeploymentIntent,
  deploymentIntentSha256,
  deploymentTemplateLocation,
  HUB_DEPLOYMENT_ARCHIVES,
  intentAccountRole,
} from "../../install/deployment-intent.js";
import { buildDeploymentReview, type DeploymentReview, deploymentReviewKey } from "../../install/deployment-review.js";
import { ECS_SERVICES } from "../../install/ecs-ready.js";
import type { SigningEvidence } from "../../install/signing-evidence.js";
import { FIXTURE_ROOT_1 } from "../../release/__fixtures__/root-1.js";
import { installImageRepositoryUri } from "../../release/image-source.js";
import { ECS_WORKLOADS } from "../../runtime/ecs-workload-render.js";
import {
  includeMemberIntents,
  inUpgradeOrder,
  type RepairTarget,
  reviewUpgradeDeployments,
} from "../../setup/deployment-review.js";
import { CREDS } from "../../testing/__fixtures__/awslite-fake.js";
import type { GateResponse } from "../api.js";
import { releaseFacts } from "../apply/consent.js";
import { gateAliasProof } from "../code-pin.js";
import { invokeGate } from "../handler.js";
import { type HeadHooks, headPorts } from "../head-wiring.js";
import { readJournal } from "../journal.js";
import { readGateConfig } from "../main.js";
import { verifyStocked } from "../release-load.js";
import { adoptionImage, adoptionRegistry } from "./adoption-image.js";
import { ACCOUNT, CONTEXT, ENV, HeadWorld, headRelease, INSTALL, POOL, REGION, startingValues } from "./head-world.js";
import { DAY, T0 } from "./stocked.js";

export const MIN = 60_000;
const sha = (bytes: string | Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const response = (body: unknown) => ({ status: 200, headers: {}, body: Buffer.from(JSON.stringify(body)) });
const hubArchives = [...new Set(Object.values(HUB_DEPLOYMENT_ARCHIVES))];

/** A release with its own image and Lambda archives. `edits` change the text of its templates, by file name. */
export function candidate(seq: number, name: string, edits: Readonly<Record<string, (text: string) => string>> = {}) {
  const built = adoptionImage(seq, name, true);
  const archives = Object.fromEntries(hubArchives.map((file) => [file, Buffer.from(`${file} of ${name}`)]));
  const digests = Object.fromEntries(Object.entries(archives).map(([file, bytes]) => [file, sha(bytes)]));
  const templates = new Map([...headRelease({ ...built.opts }).contents].filter(([file]) => file.endsWith(".yaml")));
  // As the release build does: the hub template names each Lambda archive by its digest.
  templates.set("wardensec-hub.yaml", pinHubTemplate(templates.get("wardensec-hub.yaml") ?? Buffer.of(), digests));
  for (const [file, change] of Object.entries(edits)) {
    const text = Buffer.from(templates.get(file) ?? []).toString();
    const changed = change(text);
    if (text === "" || changed === text) throw new Error(`the edit of ${file} changed nothing`);
    templates.set(file, Buffer.from(changed));
  }
  const params = paramsJson([...templates].map(([file, bytes]) => ({ name: file, bytes })));
  const files = { ...built.opts.files, ...archives, ...Object.fromEntries(templates), "params.json": params };
  return { ...built, opts: { ...built.opts, files } };
}
export const previous = candidate(15, "v1.4.2");
export const next = candidate(16, "v1.4.3");
export const later = candidate(17, "v1.4.4");
export const runtimeName = "wardensec-ecs";
export const gateName = "wardensec-gate";
export const hubName = "wardensec-hub";
export const edgeName = "wardensec-edge";
const taskDefinition = (name: string, revision: number) =>
  `arn:aws:ecs:${REGION}:${ACCOUNT}:task-definition/${name}:${revision}`;

type Release = ReturnType<typeof headRelease>;
type Row = { action: string; id: string; type: string; replacement: string; property?: string };
export type Order = readonly string[];

export function upgradeWorld(upgrade = next, o: { readonly edge?: boolean; readonly offsetMs?: number } = {}) {
  const w = new HeadWorld(headRelease({ ...previous.opts }));
  w.L.t = T0 + 2 * DAY;
  w.stack("base", startingValues("base"), {
    InstallId: INSTALL,
    ImageRepositoryUri: installImageRepositoryUri(ACCOUNT, REGION, INSTALL),
  });
  w.stack(
    "hub",
    startingValues("hub", {
      Hosting: "ecs",
      ProxiedRegions: REGION,
      EcsChecksSubnetId: "subnet-0123456789abcdef0",
      EcsEndpointSecurityGroupId: "sg-0123456789abcdef0",
    }),
    {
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
    },
  );
  const templateOf = (r: Release, name: string) => Buffer.from(r.contents.get(`${name}.yaml`) ?? []).toString();
  const stackNamed = (name: string) => {
    const stack = w.stacks.get(name);
    if (!stack) throw new Error(`missing ${name}`);
    return stack;
  };
  stackNamed(hubName).template = templateOf(w.rel, hubName);
  const edge = JSON.stringify(ecsValuesForRender)
    .replaceAll("eu-central-1", REGION)
    .replaceAll("111111111111", ACCOUNT)
    .replaceAll("abcdefgh", INSTALL);
  w.stack("edge", startingValues("edge"), { UserPoolId: POOL, ValuesForRender: edge });
  if (o.edge) stackNamed(edgeName).template = templateOf(w.rel, edgeName);
  const zip = (r: Release) => r.m.files["wardensec-gate.zip"]?.sha256 as string;
  const version = (r: Release) => w.gateCodeVersion(r) as string;
  w.stack(
    "gate",
    startingValues("gate", {
      Hosting: "ecs",
      ClusterName: "",
      ClusterSecurityGroupId: "",
      VpcId: "",
      PrivateSubnetIds: "",
      GateBootstrap: "no",
      AuthorityBucket: ENV.AUTHORITY_BUCKET,
      GateZipKey: "stock",
      GateZipSha256: zip(w.rel),
      GateZipVersion: version(w.rel),
    }),
  );
  w.stageSignInFoundation();
  let gateRevision = 0;
  const deployed = (r: Release) => {
    const template = templateOf(r, gateName);
    stackNamed(gateName).template = template;
    gateRevision += 1;
    w.liveGate = {
      template,
      version: String(gateRevision),
      digest: Buffer.from(zip(r), "hex").toString("base64"),
    };
  };
  deployed(w.rel);
  /** The rows CloudFormation reports when the template or a value differs. With no difference it reports none. */
  const rows = new Map<string, Row[]>([
    [
      gateName,
      [{ action: "Modify", id: "GateFunction", type: "AWS::Lambda::Function", replacement: "False", property: "Code" }],
    ],
    [
      hubName,
      [
        {
          action: "Modify",
          id: "NotaryFunction",
          type: "AWS::Lambda::Function",
          replacement: "False",
          property: "Code",
        },
      ],
    ],
    [
      runtimeName,
      [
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
      ],
    ],
    [
      edgeName,
      [
        {
          action: "Modify",
          id: "SignerFunction",
          type: "AWS::Lambda::Function",
          replacement: "False",
          property: "Code",
        },
      ],
    ],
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
  stackNamed(runtimeName).template = templateOf(w.rel, runtimeName);
  w.genesis({ snapshot: (params) => params.filter((p) => (p as { stack: string }).stack !== "runtime") });

  /** Every request the gate sent to the applier: which stack, under which approval, and the applier's answer. */
  const sent: { stack: string; approval: string; answer: string }[] = [];
  const failing = new Set<string>();
  let runtimeRevision = 1;
  let unhealthy = false;
  const failingTasks = new Set<number>();
  const release = w.addRelease({ ...upgrade.opts });
  /** The releases in order. The runtime stack's task definitions carry the release's place in this list. */
  const loaded: { rel: Release; built: ReturnType<typeof adoptionImage> }[] = [
    { rel: w.rel, built: previous },
    { rel: release, built: upgrade },
  ];
  const imageOf = (revision: number) => (loaded[revision - 1] as (typeof loaded)[number]).built.image;
  const setDefinitions = (revision: number) => {
    runtimeRevision = revision;
    unhealthy = failingTasks.has(revision);
    for (const { id, short } of Object.values(ECS_WORKLOADS))
      w.stackResources.set(`${runtimeName}/${id}TaskDefinition`, taskDefinition(`wardensec-${short}`, revision));
  };
  setDefinitions(1);
  const taskArn = (i: number) => `arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec/${String(i + 1).padStart(32, "0")}`;

  async function applier(req: HttpRequest) {
    const request = JSON.parse(req.body.toString());
    const intent = JSON.parse(request.intent) as DeploymentIntent;
    let changeless: string | undefined;
    const approval: string = request.approval_sha256;
    const objects = w.evidence.objects;
    /** As in src/applier/handler.ts: some refusals close the whole approval, and it stays closed. */
    const closedCode = () => {
      const bytes = objects.get(closureKey(approval));
      const closure = bytes === undefined ? null : readClosure(bytes, approval);
      return closure === null || closure === "legacy" ? undefined : closure.code;
    };
    const answer = (out: { ok: boolean; code?: string }) => {
      sent.push({
        stack: intent.target.name,
        approval,
        answer: out.ok ? (changeless === undefined ? "sent" : "no change") : String(out.code),
      });
      return response(out);
    };
    w.evidence.index(approval, request.intent_hashes);
    const before = closedCode();
    if (before !== undefined) return answer({ ok: false, code: before });
    const read = (key: string) => Promise.resolve(objects.get(key) ?? null);
    const close = async (refused: DeploymentIntent, code: ClosingCode) => {
      await sealApproval(
        approval,
        deploymentIntentSha256(refused),
        code,
        request.intent_hashes,
        undefined,
        w.L.t + clock * MIN,
        read,
        (key, bytes) => Promise.resolve(void objects.set(key, bytes)),
      );
      return { ok: false as const, code };
    };
    const manifests = new Map(
      [...w.release.objects]
        .filter(({ key }) => /^sha256\/[0-9a-f]{64}$/.test(key))
        .map(({ key, body }) => [key.slice(7), body] as const),
    );
    const ledger = {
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
      now: w.L.now(),
    };
    const out = await applyDeploymentRequest(
      {
        account: ACCOUNT,
        installId: INSTALL,
        readLedger: () => Promise.resolve(ledger),
        returns: {
          async facts(hash) {
            const held = await verifiedRelease(hash);
            return held && releaseFacts(held);
          },
          console: () => Promise.resolve(stackNamed(runtimeName).status),
          installed: () => Promise.resolve(w.live("gate").GateZipSha256 ?? null),
        },
        // As in src/applier/handler.ts: only the release that the verified adoption history ends at.
        async verifiedRelease(hash) {
          const state = fold(ledger.input, ledger.now);
          if (state.degraded !== null || state.trust.adopted?.release_sha256 !== hash) return null;
          const { adoptions } = state.install_records;
          const seq = await bindingDeploymentSequence(stockedObjects, FIXTURE_ROOT_1, adoptions, hash, true);
          return seq === null ? null : verifiedRelease(hash);
        },
        template(file, digest) {
          const { key } = templateAt(file.slice(0, -5), digest);
          const held = w.release.latest(key);
          return Promise.resolve(held ? { bytes: held.body, version: held.versionId } : null);
        },
        closeApproval: close,
        accountRole: () => Promise.resolve("standalone"),
        pagerRefusal: async () => null,
        verifiedCode: (intention, template, verified) =>
          intention.target.name === edgeName
            ? Promise.resolve(intention.code)
            : stackCode(s3Client(options), w.deployment.name, intention, template, verified),
        claim: deploymentClaim({
          s3: {
            putObjectIfAbsent(_bucket, key, bytes) {
              if (objects.has(key)) return Promise.resolve({ ok: false, reason: "exists", date: null });
              objects.set(key, Buffer.from(bytes));
              return Promise.resolve({ ok: true, etag: null, versionId: null, date: null });
            },
          },
          journalBucket: "journal",
          approvalFor: () => approval,
          recovery: { read, legacyBlocks: () => Promise.resolve(false) },
          async startingStateSha256(intention) {
            const current = await readStartingState(cfn, intention);
            return current === null ? null : startingStateSha256(current);
          },
        }),
        async apply(intention, template, stillApproved) {
          const where = templateAt(template.file.slice(0, -5), intention.template_sha256, template.version);
          const verified = await verifiedRelease(intention.release_sha256);
          const file = verified?.text.files.find(({ name }) => name === template.file);
          const digest = verified?.text.canon.find(({ name }) => name === template.file);
          const held = w.release.latest(where.key);
          if (!file || !digest || !held) return "refused";
          const expected = verified?.manifest.files["wardensec-gate.zip"]?.sha256;
          const done = await applyVerifiedStack(
            {
              cfn: applierStackPort(cfn),
              clock: { now: Date.now, sleep: () => Promise.resolve() },
              artifactRegion: REGION,
              // As in src/applier/handler.ts: the runtime stack waits for the new gate behind the live aliases.
              async stillApproved() {
                if (
                  intention.target.name === runtimeName &&
                  (!expected ||
                    (await gateAliasProof(aliases, expected, { hosting: "ecs", hasCluster: false })).kind !== "proven")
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
            neverReplaced(intention.release_sha256, file.name),
          );
          if (done === "undeclared") await close(intention, "APPLIER_CHANGE_SET_REFUSED");
          if (done === "unchanged") changeless = digest.sha256;
          return done;
        },
      },
      request,
    ).catch((error: unknown) => ({ ok: false, code: error instanceof Error ? error.message : "failed" }));
    const after = closedCode();
    if (after !== undefined) return answer({ ok: false, code: after });
    if (out.ok) {
      // As in src/applier/handler.ts: an empty change set is recorded without a CloudFormation token.
      if (changeless === undefined) w.recordDeployment(approval, request.intent);
      else
        objects.set(
          outcomeKey(approval, deploymentIntentSha256(intent)),
          outcomeBytes(approval, intent, 1, stackNamed(intent.target.name).id, null, changeless),
        );
    }
    return answer(out);
  }

  function ecs(req: HttpRequest) {
    const ask = JSON.parse(req.body.toString());
    switch (req.headers["x-amz-target"]?.split(".").at(-1)) {
      case "DescribeServices":
        return response({
          services: ECS_SERVICES.map((serviceName) => ({
            serviceName,
            status: "ACTIVE",
            desiredCount: 1,
            runningCount: unhealthy ? 0 : 1,
            pendingCount: 0,
            taskDefinition: taskDefinition(serviceName, runtimeRevision),
            deployments: [
              {
                status: "PRIMARY",
                rolloutState: unhealthy ? "FAILED" : "COMPLETED",
                taskDefinition: taskDefinition(serviceName, runtimeRevision),
              },
            ],
          })),
        });
      case "DescribeTaskDefinition": {
        const [family, revision = String(runtimeRevision)] =
          String(ask.taskDefinition).split("/").at(-1)?.split(":") ?? [];
        return response({
          taskDefinition: {
            family,
            revision: Number(revision),
            taskDefinitionArn: taskDefinition(String(family), Number(revision)),
            containerDefinitions: [{ image: `repository@${imageOf(Number(revision)).index}` }],
          },
        });
      }
      case "ListTasks":
        return response({ taskArns: ask.desiredStatus === "STOPPED" ? [] : ECS_SERVICES.map((_, i) => taskArn(i)) });
      case "DescribeTasks":
        return response({
          tasks: ECS_SERVICES.flatMap((service, i) =>
            ask.tasks.includes(taskArn(i))
              ? [
                  {
                    taskArn: taskArn(i),
                    taskDefinitionArn: taskDefinition(service, runtimeRevision),
                    lastStatus: "RUNNING",
                    healthStatus: unhealthy ? "UNHEALTHY" : "UNKNOWN",
                    containers: [{ imageDigest: imageOf(runtimeRevision).platforms["linux/amd64"].manifest }],
                  },
                ]
              : [],
          ),
        });
      default:
        throw new Error("unexpected ECS operation");
    }
  }

  const transport = async (req: HttpRequest): ReturnType<typeof w.transport> => {
    if (req.host.startsWith("lambda.") && req.path.endsWith("/wardensec-applier/invocations")) return applier(req);
    if (req.host.startsWith("lambda.") && req.path.endsWith("/aliases/live") && req.path.includes("-kube/"))
      return { ...response({ message: "function not found" }), status: 404 };
    const image = adoptionRegistry(
      req,
      ACCOUNT,
      loaded.map(({ built }) => built),
    );
    if (image !== undefined) return image;
    if (req.host.startsWith("ecs.")) return ecs(req);
    const form = req.host.startsWith("cloudformation.") ? new URLSearchParams(req.body.toString()) : null;
    if (form?.get("Action") === "CreateChangeSet") {
      const name =
        form
          .get("StackName")
          ?.split("/")
          .find((part) => part.startsWith("wardensec-")) ?? "";
      const url = new URL(form.get("TemplateURL") ?? "https://x/");
      const template = w.release.objects.find(
        (o) => o.key === decodeURIComponent(url.pathname.slice(1)) && o.versionId === url.searchParams.get("versionId"),
      )?.body;
      const params: Record<string, string> = {};
      for (let i = 1; form.has(`Parameters.member.${i}.ParameterKey`); i++)
        params[form.get(`Parameters.member.${i}.ParameterKey`) as string] =
          form.get(`Parameters.member.${i}.ParameterValue`) ?? "";
      const live = stackNamed(name);
      const same = canon(params) === canon(live.params) && template?.toString() === live.template;
      w.changesOf.set(name, same ? [] : (rows.get(name) ?? []));
    }
    if (form?.get("Action") !== "ExecuteChangeSet") return w.transport(req);

    const before = new Map([...w.stacks].map(([name, stack]) => [name, structuredClone(stack)]));
    const out = await w.transport(req);
    const last = w.executed.at(-1);
    if (last === undefined) return out;
    const held = before.get(last.stack);
    if (failing.delete(last.stack) && held) {
      // CloudFormation accepted the update, a resource failed, and the stack went back to its earlier state.
      Object.assign(stackNamed(last.stack), {
        params: { ...held.params },
        template: held.template,
        status: "UPDATE_ROLLBACK_COMPLETE",
      });
      return out;
    }
    const gate = loaded.find(({ rel }) => zip(rel) === last.params.GateZipSha256)?.rel;
    if (last.stack === gateName && gate) deployed(gate);
    if (last.stack === runtimeName) {
      const at = loaded.findIndex(({ rel }) => rel.sha === last.params.ReleaseSha256);
      if (at >= 0) setDefinitions(at + 1);
    }
    return out;
  };
  const options = { region: REGION, credentials: () => CREDS, transport };
  const cfn = cloudFormationClient(options);
  const aliases = { aliases: lambdaClient(options), versions: lambdaVersionsClient(options) };
  const templateAt = (stack: string, digest: string, held = "") =>
    deploymentTemplateLocation({
      account: ACCOUNT,
      installId: INSTALL,
      storeRegion: REGION,
      stack,
      sha256: digest,
      version: held,
    });
  const stockedObjects = { get: (key: string) => Promise.resolve(w.release.latest(key)?.body ?? null) };
  const verifiedRelease = async (hash: string) => {
    const confirmed = await verifyStocked(stockedObjects, hash, FIXTURE_ROOT_1, true);
    return confirmed.ok ? confirmed.release : null;
  };
  /** As in src/applier/handler.ts: the release's params.json lists the resources that may never be replaced. */
  const neverReplaced = (releaseSha: string, file: string): string[] => {
    const bytes = loaded.find(({ rel }) => rel.sha === releaseSha)?.rel.contents.get("params.json");
    return JSON.parse(Buffer.from(bytes ?? []).toString()).never_replace[file] ?? [];
  };
  const stockArchives = (r: Release) => {
    for (const file of hubArchives)
      w.putBytes(w.deployment, `code/${r.m.files[file]?.sha256}`, Buffer.from(r.contents.get(file) ?? []));
  };
  for (const { rel } of loaded) stockArchives(rel);
  /** Load one more release above the one being installed. */
  const addLater = () => {
    const rel = w.addRelease({ ...later.opts, predecessor: release });
    loaded.push({ rel, built: later });
    stockArchives(rel);
    return rel;
  };

  let seed = 0;
  /** The Lambda version that answers: a version string, as Lambda gives it to the running function. */
  const env = { ...ENV, HOSTING: "ecs", CLUSTER_ARN: "" };
  const context = () => ({ ...CONTEXT, functionVersion: w.liveGate?.version });
  const hooks = (time: () => number): HeadHooks => ({
    transport,
    now: () => time() + (o.offsetMs ?? 0),
    builtInRoot: FIXTURE_ROOT_1,
    allowTestRoots: true,
    sleep: () => Promise.resolve(),
    random: (n) => new Uint8Array(n).fill(++seed % 251),
  });
  const call = (event: unknown, at = w.L.t + MIN) =>
    invokeGate(
      event,
      context(),
      env,
      hooks(() => at),
    ) as Promise<GateResponse>;
  const journal = () => {
    const key = w.release.objects
      .filter((o) => o.key.startsWith("gate/reconcile/"))
      .map((o) => o.key)
      .sort()[0];
    const held = key === undefined ? undefined : w.release.latest(key);
    return held === undefined ? null : readJournal(new Uint8Array(held.body));
  };

  /** The signed copy of a release's signer archive, as setup reads its evidence. */
  const signerEvidence = (target: Release): Record<string, SigningEvidence> => {
    const file = "wardensec-signer.zip";
    const input = target.m.files[file]?.sha256 as string;
    const signed = sha(`signed ${input}`);
    return {
      [file]: {
        v: 1,
        input_sha256: input,
        profile_arn: `arn:aws:signer:${REGION}:${ACCOUNT}:/signing-profiles/WardenProfile`,
        profile_version: "abcdefghij",
        job_id: "00000000-0000-4000-8000-000000000001",
        signer_output: { key: `signed/wardensec-signer/${input}/job-1`, version: "signed-version" },
        output: { key: `code/${signed}`, version: "signed-version", sha256: signed },
      },
    };
  };

  /** The deployment review that `warden upgrade` publishes: all stacks, or with `repair` as setup asks for it. */
  const review = async (target: Release, repair?: RepairTarget | "all"): Promise<DeploymentReview | null> => {
    const verified = await verifiedRelease(target.sha);
    if (!verified) throw new Error("unverified upgrade fixture");
    const stacks = await reviewUpgradeDeployments({
      pushStagedArn: async () =>
        `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:wardensec/${INSTALL}/push-staged-aBcD12`,
      hubPlacement: () => Promise.resolve({ kind: "standalone" }),
      logSettings: () => Promise.resolve({ key: w.live("gate").LogsKeyArn as string, auditor: "" }),
      stockFounder: (key, bytes) => {
        const prior = w.release.latest(key);
        if (prior !== undefined) return Promise.resolve(prior.versionId);
        w.putBytes(w.release, key, Buffer.from(bytes));
        return Promise.resolve(w.release.latest(key)?.versionId);
      },
      account: ACCOUNT,
      region: REGION,
      installId: INSTALL,
      release: verified,
      signing: o.edge ? signerEvidence(target) : {},
      template: (name) => target.contents.get(name) ?? null,
      current: (scope) =>
        [gateName, runtimeName, hubName, ...(o.edge ? [edgeName] : [])].includes(scope.target.name)
          ? readStartingState(cfn, scope)
          : Promise.resolve({ stack_id: null, name: scope.target.name, account: ACCOUNT, region: scope.region }),
      codeVersion: (digest) => Promise.resolve(w.deployment.latest(`code/${digest}`)?.versionId ?? null),
    });
    if (stacks === null) return null;
    return inUpgradeOrder(includeMemberIntents(stacks, [], repair));
  };

  /** The same plan with other random nonces, until the stacks come in the wanted order. Only the nonces decide it. */
  const reviewInOrder = async (target: Release, order: Order) => {
    const plan = await review(target);
    if (plan === null) throw new Error("no deployment review");
    const role = intentAccountRole(plan.intents[0]);
    for (let i = 0; i < 4000; i++) {
      const drawn = buildDeploymentReview(
        plan.intents.map((intent) => {
          const fresh = { ...intent, nonce: randomBytes(32).toString("hex") };
          return role ? bindAccountRole(fresh, role) : fresh;
        }),
      );
      const names = drawn?.intents.map((intent) => intent.target.name).filter((name) => name !== runtimeName);
      if (drawn && canon(names as string[]) === canon([...order])) return drawn;
    }
    throw new Error("the wanted order never came");
  };

  const publish = (held: DeploymentReview, target: Release, repair = false) => {
    w.putBytes(
      w.release,
      deploymentReviewKey(held, w.L.t, repair),
      Buffer.from(canon(held.intents as unknown as Json)),
    );
    for (const intent of held.intents) {
      const { key } = templateAt(intent.target.name, intent.template_sha256);
      if (w.release.latest(key) === undefined)
        w.putBytes(w.release, key, Buffer.from(target.contents.get(`${intent.target.name}.yaml`) ?? []));
    }
  };

  /**
   * One approver signs release.adopt on Install, Version, and the wait passes. The body has the fields that the
   * console's form gives (src/console/stocked-releases.ts `adoptFields`) and the review's commitment. Null: no plan.
   */
  const adopt = (held: DeploymentReview | null, target = release) => {
    const signed = w.L.put(
      "release.adopt",
      w.k.keeper,
      {
        version: target.m.release.slice(1),
        release_sha256: target.sha,
        kernel_sha256: target.m.files["authority-kernel.js"]?.sha256 as string,
        guards: target.m.guards as Json,
        trust: trustHashes(ownTrust()) as Json,
        ...(held === null ? {} : { deployment_intents_sha256: held.commitment }),
      },
      { key: w.k },
    );
    // With one approver this form always waits 24 hours (floors.json `root.long`).
    w.L.wait(DAY + 30 * MIN);
    w.syncLedger();
    return signed.body_sha256;
  };

  /** Give the reviewed stacks the exact values a finished install of the old release has. */
  const settle = async () => {
    const installed = await review(w.rel);
    if (installed === null) throw new Error("no deployment review of the installed release");
    for (const intent of installed.intents) {
      const stack = stackNamed(intent.target.name);
      Object.assign(stack, {
        params: { ...intent.parameters },
        role: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
        tags: { "wardensec:install": INSTALL },
      });
    }
    await bell();
  };

  let clock = 0;
  const bell = async (minutes = 5) => {
    clock += minutes;
    const answer = await call({ op: "reconcile" }, w.L.t + clock * MIN);
    expect(answer, JSON.stringify(answer)).toMatchObject({ ok: true, op: "reconcile" });
    return journal();
  };
  /** The gate's own timer, some hours of it. Every ring is five minutes after the last one. */
  const ring = async (times: number) => {
    let last = null as Awaited<ReturnType<typeof bell>>;
    for (let i = 0; i < times; i++) last = await bell();
    return last;
  };
  const at = () => w.L.t + clock * MIN;
  /** A gate that stays loaded: every ring goes through the same ports, each as its own invocation. */
  const warm = () => {
    let invocation = context();
    const ports = headPorts(readGateConfig(env), env, () => invocation, hooks(at));
    return async () => {
      clock += 5;
      invocation = context();
      const answer = await ports.reconcile();
      expect(answer, JSON.stringify(answer)).toMatchObject({ ok: true, op: "reconcile" });
      return journal();
    };
  };
  /** Which release each stack runs, read from the live stacks. */
  const running = () => {
    const of = (value: string | undefined, by: (r: Release) => string | undefined) =>
      loaded.find(({ rel }) => by(rel) === value)?.rel.m.release ?? "unknown";
    return {
      [hubName]: of(w.live("hub").ReleaseSha256 || w.rel.sha, (r) => r.sha),
      [gateName]: of(w.live("gate").GateZipSha256, zip),
      [runtimeName]: of(w.live("runtime").ReleaseSha256, (r) => r.sha),
      ...(o.edge ? { [edgeName]: of(w.live("edge").Release, (r) => r.m.release) } : {}),
    };
  };
  return {
    w,
    release,
    sent,
    call,
    at,
    settle,
    addLater,
    bell,
    warm,
    ring,
    journal,
    review,
    reviewInOrder,
    publish,
    adopt,
    running,
    /** One more row in the change set that CloudFormation reports for this stack. */
    reports: (stack: string, row: Row) => void rows.get(stack)?.push(row),
    rollBackNext: (stack: string) => void failing.add(stack),
    /** The new release's console does not work: once it runs, ECS reports unhealthy tasks. */
    breakNewRelease: () => {
      failingTasks.add(2);
      unhealthy = failingTasks.has(runtimeRevision);
    },
    /** The tasks answer again. */
    heal: () => {
      failingTasks.clear();
      unhealthy = false;
    },
  };
}
