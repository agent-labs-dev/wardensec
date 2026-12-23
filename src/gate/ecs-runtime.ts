import type { S3Client } from "../awslite/s3.js";
import type { Stack } from "../awslite/svc/cloudformation.js";
import type { EcsReadClient } from "../awslite/svc/ecs-read.js";
import { STACK_NAMES } from "../install/contract.js";
import { requireWalkObject } from "../install/setup-walk-proof.js";
import type { ValueEnv } from "../install/values.js";
import { ChartArchiveError, requireEcsWorkloads } from "../release/blob.js";
import { canonicalJson, type Json } from "../release/canon.js";
import type { VerifiedRelease } from "../release/verify.js";
import {
  legacyFounderParameter,
  type RuntimePublication,
  runtimeDocKey,
  runtimeDocumentValue,
  runtimeInputs,
  runtimePublication,
  runtimePublicationDifference,
} from "../runtime/ecs-runtime-inputs.js";
import {
  type CfnResource,
  ECS_CLUSTER_NAME,
  ECS_WORKLOADS,
  ecsGeneratedResources,
  ecsLaneStartsWithWorkload,
} from "../runtime/ecs-workload-render.js";
import { type AdoptionProof, mismatch, unread as unreadProof } from "./adoption-proof.js";
import type { GateIssue } from "./api.js";
import type { AdoptionJournal } from "./journal.js";
import { checkOutputStack, outputIssue } from "./stack-outputs.js";

// The install service's plan and readback of the ECS stack, wardensec-ecs (src/install/contract.ts STACK_NAMES.runtime).
// On ECS there is no admission control, so the gate checks what the tasks will run before CloudFormation sees it:
//
//   1. Every plan loads the verified chart and its signed workload manifest (src/release/blob.ts requireEcsWorkloads),
//      renders the manifest (src/runtime/ecs-workload-render.ts) and refuses unless the template holds exactly that
//      render: image, commands, environment, task sizes, roles, services and schedule. A resource the render does not
//      make may only be one of the network's own kinds. The refusal comes before the parameters and before any change
//      set, so a refused plan registers nothing.
//   2. With Workload=on, every value a task runs with is the gate's own, never the request's: the image digest from the
//      verified release, the three documents (config, log config, egress allowlist) rendered from the same sources as
//      the chart's ConfigMaps (src/install/gate-docs.ts gateRuntimeDocs), each written once to gate/runtime/<sha256> in
//      the release bucket and passed as its key, version and sha256; the console's first-sign-in values from the EKS
//      value sources (src/install/values.ts). A request that names another value is refused.
//   3. After an apply, and in every hourly sweep, the readback holds the cluster to the stack: each family's newest
//      revision is the stack's own, each service and each running task runs it, and every image is the release's.

export { RUNTIME_GATE_PARAMS } from "./api.js";

/**
 * The kinds the template may hold beside the manifest's render: the network, its name service and the cluster. None of
 * them runs code or holds an identity, so nothing a task runs, or runs as, can sit outside the render.
 */
const NETWORK_KINDS: ReadonlySet<string> = new Set([
  "AWS::EC2::VPC",
  "AWS::EC2::Subnet",
  "AWS::EC2::InternetGateway",
  "AWS::EC2::VPCGatewayAttachment",
  "AWS::EC2::RouteTable",
  "AWS::EC2::Route",
  "AWS::EC2::SubnetRouteTableAssociation",
  "AWS::EC2::EIP",
  "AWS::EC2::NatGateway",
  "AWS::EC2::VPCEndpoint",
  "AWS::EC2::SecurityGroup",
  "AWS::EC2::SecurityGroupEgress",
  "AWS::EC2::SecurityGroupIngress",
  "AWS::ServiceDiscovery::PrivateDnsNamespace",
  "AWS::ServiceDiscovery::Service",
  "AWS::ECS::Cluster",
]);

const disagrees = (detail: string): GateIssue => ({ code: "GATE_MANIFEST_DISAGREES", detail: detail.slice(0, 1024) });
type Obj = { readonly [k: string]: Json };
const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const same = (a: Json | undefined, b: Json | undefined): boolean =>
  a !== undefined && b !== undefined && canonicalJson(a) === canonicalJson(b);
// A name the template holds, in the gate's words only when it is a plain identifier.
const nameOf = (v: Json | undefined): string =>
  typeof v === "string" && /^[A-Za-z0-9_]{1,64}$/.test(v) ? v : "(a name the install service does not print)";

/** How a task definition the template holds differs from the render, in the four ways an admission check would ask. */
function taskDifferences(have: Obj, want: Obj): string[] {
  const props = (o: Obj): Obj => (isObj(o.Properties) ? o.Properties : {});
  const container = (o: Obj): Obj => {
    const list = props(o).ContainerDefinitions;
    return Array.isArray(list) && list.length === 1 && isObj(list[0]) ? list[0] : {};
  };
  const h = container(have);
  const w = container(want);
  const out: string[] = [];
  if (!same(h.Image, w.Image)) out.push("its image is not the release image by digest");
  if (!same(h.Command, w.Command)) out.push("its command is not the manifest's");
  const env = (c: Obj): Map<string, string> =>
    new Map(
      (Array.isArray(c.Environment) ? c.Environment : [])
        .filter(isObj)
        .map((e) => [nameOf(e.Name), canonicalJson(e.Value ?? null)]),
    );
  const he = env(h);
  const we = env(w);
  for (const n of [...he.keys()].filter((k) => !we.has(k)).sort())
    out.push(`it sets ${n}, which the manifest does not`);
  for (const n of [...we.keys()].filter((k) => !he.has(k)).sort()) out.push(`it lacks ${n}`);
  for (const n of [...we.keys()].filter((k) => he.has(k) && he.get(k) !== we.get(k)).sort())
    out.push(`its ${n} is not the manifest's`);
  if (!same(h.Secrets ?? null, w.Secrets ?? null)) out.push("its secrets are not the manifest's");
  if (!same(props(have).Cpu, props(want).Cpu) || !same(props(have).Memory, props(want).Memory))
    out.push("its task size is not the manifest's");
  if (!same(props(have).TaskRoleArn, props(want).TaskRoleArn)) out.push("its task role is not the manifest's");
  if (!same(props(have).ExecutionRoleArn, props(want).ExecutionRoleArn))
    out.push("its execution role is not the manifest's");
  return out.length > 0 ? out : ["it differs from the manifest's render"];
}

/**
 * What stops a template from running on ECS as the signed manifest says: each resource the render makes, held whole
 * to the template's resource of that id; and every other resource of the template, held to the network's kinds.
 */
export function ecsTemplateRefusals(template: Json, manifestText: string): GateIssue[] {
  let rendered: Record<string, Json>;
  try {
    rendered = ecsGeneratedResources(manifestText) as unknown as Record<string, Json>;
  } catch (e) {
    const why = e instanceof Error ? e.message.replace(/^ECS template: /, "") : "it does not render";
    return [disagrees(`the release's ECS workload manifest does not render: ${why}`)];
  }
  const resources = isObj(template) && isObj(template.Resources) ? template.Resources : null;
  if (resources === null) return [{ code: "GATE_TEMPLATE_SHAPE", detail: "the ECS template holds no Resources map" }];
  // The event lane must start with the workload, in the signed render and in this template alike: a lane
  // that wants no task, or a disabled scanner schedule, is refused by name. A lane resource missing whole
  // is already refused below as lacking the render, so this names only a present-but-stopped lane.
  if (!ecsLaneStartsWithWorkload(rendered as unknown as Record<string, CfnResource>))
    return [disagrees("the signed manifest does not start the event lane with the workload")];
  const out: GateIssue[] = [];
  if (
    resources.LaneTaskDefinition !== undefined &&
    resources.LaneService !== undefined &&
    resources.ScannerSchedule !== undefined &&
    !ecsLaneStartsWithWorkload(resources as unknown as Record<string, CfnResource>)
  )
    out.push(disagrees("the template does not start the event lane with the workload"));
  for (const id of Object.keys(rendered).sort()) {
    const want = rendered[id] as Obj;
    const have = resources[id];
    if (!isObj(have)) {
      out.push(disagrees(`${id}: the template lacks what the signed manifest renders`));
      continue;
    }
    if (same(have, want)) continue;
    const why = want.Type === "AWS::ECS::TaskDefinition" ? taskDifferences(have, want) : ["it is not the render's"];
    out.push(disagrees(`${id}: ${why.join("; ")}`));
  }
  for (const id of Object.keys(resources).sort()) {
    if (Object.hasOwn(rendered, id)) continue;
    const r = resources[id];
    const kind = isObj(r) && typeof r.Type === "string" ? r.Type : "";
    if (!NETWORK_KINDS.has(kind))
      out.push(disagrees(`${nameOf(id)}: a resource the signed manifest does not render, and not part of the network`));
  }
  return out.slice(0, 64);
}

// ---- the plan's own values -----------------------------------------------------------------------------------------

export interface RuntimeEnv extends ValueEnv {
  /** The same DescribeStacks member supplies the runtime's outputs and its first-signature snapshot. */
  readonly runtimeStack?: { readonly partition: string; readonly stack: Stack };
}

export interface RuntimePlanPorts {
  /** The verified release's chart archive, by its signed hash; null when it cannot be read. */
  readonly chart: () => Promise<Uint8Array | null | Exclude<AdoptionProof, { kind: "proven" }>>;
  /** The gate's own reads for the documents and the console's values, with `hosting: "ecs"`. */
  readonly env: () => Promise<RuntimeEnv | GateIssue>;
  /** On adoption, the existing snapshot the console used before the first signature. */
  readonly installParams?: string;
  /** The installer's independently verified render, before the first protected document write. */
  readonly publication?: RuntimePublication;
  readonly publicationBucket?: string;
  /** A write-once put of a document at its key, or the bytes already there; the object version that holds them. */
  readonly putDoc: (key: string, bytes: Uint8Array) => Promise<{ readonly version: string } | GateIssue>;
}

export type RuntimeFacts =
  | { readonly ok: true; readonly values: Readonly<Record<string, string>> }
  | { readonly ok: false; readonly refusals: readonly GateIssue[]; readonly proof?: AdoptionProof };

/** The release bucket key of a document the tasks fetch, by the sha256 of its bytes. */
export { runtimeDocKey } from "../runtime/ecs-runtime-inputs.js";

/**
 * `putDoc` over the release bucket: write-once (If-None-Match), so the version a plan names is the one an apply's
 * re-plan finds. Bytes already at the key must be these; a bucket that gives no version is not read.
 */
export function runtimeDocStore(
  s3: Pick<S3Client, "putObjectIfAbsent" | "getObject">,
  bucket: string,
): RuntimePlanPorts["putDoc"] {
  return async (key, bytes) => {
    const put = await s3.putObjectIfAbsent(bucket, key, bytes, { contentType: "application/octet-stream" });
    const held = put.ok ? null : await s3.getObject(bucket, key, { maxBytes: 1024 * 1024 });
    if (held !== null && !Buffer.from(held.body).equals(Buffer.from(bytes)))
      return { code: "GATE_FOLD_DEGRADED", detail: `${key} holds bytes the install service did not write` };
    const version = put.ok ? put.versionId : (held?.versionId ?? null);
    if (version === null || version === "")
      return { code: "GATE_PARAM_NOT_READ", detail: `not read: the object version of ${key}` };
    return { version };
  };
}

/**
 * A plan of the ECS stack: the manifest check (refused before anything is written), then with Workload=on the values
 * the gate sets itself, the documents written once. Nothing here creates a change set.
 */
export async function runtimeFacts(
  ports: RuntimePlanPorts,
  release: VerifiedRelease,
  template: Json,
  requested: Readonly<Record<string, string>>,
): Promise<RuntimeFacts> {
  const no = (refusals: readonly GateIssue[]): RuntimeFacts => ({ ok: false, refusals });
  const tgz = await ports.chart().catch(() => null);
  if (tgz === null || "kind" in tgz) {
    const proof = tgz ?? unreadProof("chart archive");
    return {
      ok: false,
      proof,
      refusals: [
        {
          code: proof.kind === "unread" ? "GATE_PARAM_NOT_READ" : "GATE_RELEASE_UNSIGNED",
          detail: "The release chart archive could not be verified.",
        },
      ],
    };
  }
  let manifestText: string;
  try {
    manifestText = requireEcsWorkloads(tgz, release).toString("utf8");
  } catch (e) {
    if (e instanceof ChartArchiveError)
      return {
        ok: false,
        proof: unreadProof("chart archive"),
        refusals: [
          { code: "GATE_PARAM_NOT_READ", detail: "Could not read the ECS workload manifest from the chart archive." },
        ],
      };
    return {
      ok: false,
      proof: mismatch("release format", "present", "absent"),
      refusals: [
        {
          code: "GATE_RELEASE_UNSIGNED",
          detail: "the release's ECS workload manifest is missing, or is not the one its signed chart and image give",
        },
      ],
    };
  }
  const refusals = ecsTemplateRefusals(template, manifestText);
  if (refusals.length > 0) return no(refusals);
  if ((requested.Workload ?? "off") !== "on") return { ok: true, values: {} };

  const image = (JSON.parse(manifestText) as { artifacts: { image_index: string } }).artifacts.image_index;
  if (image !== release.text.image.index)
    return no([disagrees("the manifest's image is not the verified release's image")]);
  // The request's image is held first: nothing is written for a plan of another image.
  if (requested.ImageDigest !== undefined && requested.ImageDigest !== image)
    return no([disagrees("ImageDigest: the request names another image than the verified release's")]);

  const read = await ports.env();
  if ("code" in read) return no([read]);
  if (!read.runtimeStack || read.outputs.runtime !== undefined)
    return no([
      {
        code: "GATE_PARAM_NOT_READ",
        detail: "wardensec-ecs: expected outputs from the described install stack; received unbound outputs",
      },
    ]);
  const { partition, stack } = read.runtimeStack;
  try {
    checkOutputStack(
      { items: [stack], next: null },
      STACK_NAMES.runtime,
      {
        partition,
        account: read.context.accountId,
        region: read.context.region,
        install: read.outputs.base?.InstallId ?? "",
      },
      "ecs",
    );
  } catch (e) {
    return no([outputIssue(e)]);
  }
  const env = {
    ...read,
    outputs: { ...read.outputs, runtime: Object.fromEntries(stack.outputs.map((o) => [o.key, o.value ?? ""])) },
  };
  const rendered = runtimeInputs(env, image, ports.installParams, legacyFounderParameter(template));
  if (!rendered.ok) return no([{ code: "GATE_PARAM_NOT_READ", detail: rendered.detail }]);
  const values = { ...rendered.values };
  if (values.ReleaseSha256 !== release.release_sha256)
    return no([disagrees("the console's release is not the verified release the plan names")]);
  if (ports.publication) {
    const network = Object.fromEntries(stack.parameters.map(({ key, value }) => [key, value ?? ""]));
    const changed =
      Object.keys(network).length === stack.parameters.length
        ? runtimePublicationDifference(ports.publication, runtimePublication(env.params ?? [], network, rendered))
        : "source list";
    if (changed !== null)
      return no([
        {
          code: "GATE_PLAN_STALE",
          detail: `Runtime ${changed === "source list" ? changed : `source ${changed}`} differs from the approved plan.`,
        },
      ]);
    const bucket = `wardensec-release-${env.context.accountId}-${env.outputs.base?.InstallId ?? ""}`;
    try {
      for (const doc of rendered.documents) {
        const digest = ports.publication[`document.${doc.versionParameter}`] ?? "";
        requireWalkObject(ports.publicationBucket ?? "", doc.key, doc.sha256, {
          operation: "A11e:document",
          Bucket: bucket,
          Key: runtimeDocKey(digest),
          Sha256: digest,
        });
      }
    } catch (error) {
      return no([
        { code: "GATE_PLAN_STALE", detail: error instanceof Error ? error.message : "Runtime document proof failed." },
      ]);
    }
  }
  for (const doc of rendered.documents) {
    const put = await ports
      .putDoc(doc.key, doc.bytes)
      .catch((): GateIssue => ({ code: "GATE_PARAM_NOT_READ", detail: `not written: the ${doc.label}` }));
    if ("code" in put) return no([put]);
    values[doc.versionParameter] = runtimeDocumentValue(doc, put.version);
  }

  const other = Object.keys(values)
    .filter((n) => requested[n] !== undefined && requested[n] !== values[n])
    .sort();
  if (other.length > 0)
    return no(
      other.map((n) => ({
        code: "GATE_REQUEST_INVALID" as const,
        detail: `${n} is the install service's own value on ECS; the request names another`,
      })),
    );
  return { ok: true, values };
}

// ---- the readback --------------------------------------------------------------------------------------------------

export interface RuntimeReadPorts {
  /** The task definition ARN, revision included, the ECS stack holds for one logical id; null when it holds none. */
  readonly stackTaskDefinition: (logicalId: string) => Promise<string | null>;
  readonly ecs: EcsReadClient;
}

/** A measured return exchanges the incoming and outgoing releases. Ignore unrelated journal entries. */
export function runtimeReadbackReleases(adopted: string, rollout?: AdoptionJournal) {
  if (rollout?.previous_proven) {
    const { phase, release_sha256, previous_sha256, rolled_back_from } = rollout;
    if (phase === "rolling_back" && rolled_back_from && (rolled_back_from === adopted || release_sha256 === adopted))
      return { current: release_sha256, previous: rolled_back_from };
    if (release_sha256 === adopted && (phase === "applying" || phase === "watching"))
      return { current: adopted, previous: previous_sha256 };
  }
  return { current: adopted, previous: null };
}

/** What the cluster must run: the stack's image digest, and every digest the verified release names for it. */
export interface RuntimeExpected {
  readonly imageDigest: string;
  readonly releaseDigests: readonly string[];
  /** The measured outgoing release, index first. Never applies to a current task definition. */
  readonly previousReleaseDigests?: readonly string[];
}

export interface RuntimeReadback {
  /** Each way the cluster is not what the install service applied, in its own words. */
  readonly drift: readonly string[];
  /** What it could not read; an unread readback is never a clean one. */
  readonly notRead: readonly string[];
}

const MAX_TASK_PAGES = 10;
const revisionOf = (arn: string): number => Number(/:([0-9]+)$/.exec(arn)?.[1] ?? Number.NaN);
const familyOf = (arn: string): string => /task-definition\/([A-Za-z0-9_-]+):/.exec(arn)?.[1] ?? "";
const taskId = (arn: string): string => arn.slice(arn.lastIndexOf("/") + 1);
const DEFINITION_ARN = /^arn:aws(?:-[a-z]+)*:ecs:[a-z0-9-]+:[0-9]{12}:task-definition\/[a-zA-Z0-9_-]+:[1-9][0-9]{0,9}$/;

export function runtimeTaskDefinitionMatches(arn: string, family: string): boolean {
  return DEFINITION_ARN.test(arn) && familyOf(arn) === family;
}

export function releaseDigests(release: VerifiedRelease) {
  const { image } = release.text;
  return [image.index, ...Object.values(image.platforms).map((p) => p.manifest)];
}

function earlierRevision(arn: string, current: string) {
  return (
    DEFINITION_ARN.test(arn) &&
    arn.slice(0, arn.lastIndexOf(":")) === current.slice(0, current.lastIndexOf(":")) &&
    revisionOf(arn) < revisionOf(current)
  );
}

/** Scheduled scans can outlive a stack update. Verify the old definition as well as the live container digests. */
export async function outgoingScanner(ecs: EcsReadClient, arn: string, current: string, previousIndex: string) {
  if (familyOf(current) !== "wardensec-scanner" || !earlierRevision(arn, current)) return false;
  const definition = await ecs.describeTaskDefinition(arn);
  return (
    definition.arn === arn &&
    definition.images.length > 0 &&
    definition.images.every((image) => image.endsWith(`@${previousIndex}`))
  );
}

/**
 * The enabled cluster held to the stack's five task definitions, its services and running task images.
 */
export async function runtimeReadback(ports: RuntimeReadPorts, expect: RuntimeExpected): Promise<RuntimeReadback> {
  const drift: string[] = [];
  const notRead: string[] = [];
  const read = async <T>(what: string, f: () => Promise<T>): Promise<T | null> => {
    try {
      const value = await f();
      if (value !== null) return value;
    } catch {
      // Unavailable evidence uses the same wording as a missing result.
    }
    notRead.push(what);
    return null;
  };
  const held = new Map<string, string>();
  for (const w of Object.values(ECS_WORKLOADS)) {
    const logicalId = `${w.id}TaskDefinition`;
    const family = `wardensec-${w.short}`;
    const arn = await read(`the ECS stack's ${logicalId}`, async () => {
      const held = await ports.stackTaskDefinition(logicalId);
      return held !== null && runtimeTaskDefinitionMatches(held, family) ? held : null;
    });
    if (arn !== null) held.set(family, arn);
  }
  if (notRead.length > 0) return { drift, notRead };
  if (!expect.releaseDigests.includes(expect.imageDigest))
    drift.push("the ECS stack's image digest is not the verified release's image");

  for (const w of Object.values(ECS_WORKLOADS)) {
    const family = `wardensec-${w.short}`;
    const arn = held.get(family);
    if (arn === undefined) continue;
    const newest = await read(`task definition ${family}`, () => ports.ecs.describeTaskDefinition(family));
    if (newest !== null && newest.arn !== arn)
      drift.push(
        `${family}: revision ${newest.revision} is registered after the stack's revision ${revisionOf(arn)}, outside the install service`,
      );
    const own = await read(`task definition ${family}:${revisionOf(arn)}`, () => ports.ecs.describeTaskDefinition(arn));
    if (own !== null && (own.images.length === 0 || own.images.some((i) => !i.endsWith(`@${expect.imageDigest}`))))
      drift.push(`${family}:${revisionOf(arn)}: its image is not the stack's image digest`);
  }

  // A rollout the stack started keeps an earlier revision of the same family until it settles; nothing else may run.
  const allowed = new Set(held.values());
  const rolling = new Set<string>();
  const services = Object.values(ECS_WORKLOADS)
    .map((w) => `wardensec-${w.short}`)
    .filter((n) => n !== "wardensec-scanner");
  const described = await read("the ECS services", () => ports.ecs.describeServices(ECS_CLUSTER_NAME, services));
  for (const name of described === null ? [] : services) {
    const s = described?.find((x) => x.name === name);
    const arn = held.get(name) as string;
    if (s === undefined || s.status === "INACTIVE" || s.status === "DRAINING") {
      drift.push(`${name}: the service is gone`);
      continue;
    }
    if (s.taskDefinition !== arn)
      drift.push(
        `${name}: the service runs revision ${revisionOf(s.taskDefinition)}, not the stack's ${revisionOf(arn)}`,
      );
    for (const d of s.deployments) {
      if (d.taskDefinition === arn) continue;
      if (s.taskDefinition === arn && d.status === "ACTIVE" && earlierRevision(d.taskDefinition, arn)) {
        allowed.add(d.taskDefinition);
        rolling.add(d.taskDefinition);
      } else
        drift.push(
          `${name}: a deployment runs revision ${revisionOf(d.taskDefinition)}, not the stack's ${revisionOf(arn)}`,
        );
    }
  }

  const listed = new Set<string>();
  for (const desired of ["RUNNING", "STOPPED"] as const) {
    const seen = new Set<string>();
    let token: string | null = null;
    for (let page = 0; page < MAX_TASK_PAGES; page++) {
      const got: Awaited<ReturnType<EcsReadClient["listTasks"]>> | null = await read("the cluster's tasks", () =>
        ports.ecs.listTasks(ECS_CLUSTER_NAME, token, desired),
      );
      if (!got) break;
      for (const arn of got.items) {
        if (seen.has(arn)) notRead.push("the cluster's complete list of tasks");
        seen.add(arn);
        listed.add(arn);
      }
      token = got.next ?? null;
      if (token === null) break;
      if (page === MAX_TASK_PAGES - 1) notRead.push("the cluster's tasks past ten pages");
    }
  }
  const scanner = held.get("wardensec-scanner");
  const previous = expect.previousReleaseDigests;
  const previousIndex = previous?.[0];
  const arns = [...listed];
  for (let i = 0; i < arns.length; i += 100) {
    const batch = arns.slice(i, i + 100);
    const tasks = await read("the cluster's tasks", () => ports.ecs.describeTasks(ECS_CLUSTER_NAME, batch));
    if (tasks === null) continue;
    const seen = new Set(tasks.map((t) => t.arn));
    if (tasks.length !== batch.length || !batch.every((arn) => seen.has(arn))) {
      notRead.push("every task in the cluster's task list");
    }
    for (const t of tasks) {
      if (t.lastStatus === "STOPPED") continue;
      const definition = t.taskDefinitionArn;
      let draining = false;
      if (scanner && previousIndex && earlierRevision(definition, scanner)) {
        const outgoing = await read("the outgoing scanner task definition", () =>
          outgoingScanner(ports.ecs, definition, scanner, previousIndex),
        );
        if (outgoing === null) continue;
        draining = outgoing;
      }
      if (!allowed.has(definition) && !draining)
        drift.push(
          `task ${taskId(t.arn)} runs ${familyOf(t.taskDefinitionArn) || "a task definition"}:${revisionOf(t.taskDefinitionArn)}, which the stack does not hold`,
        );
      if (t.lastStatus === null) notRead.push(`task ${taskId(t.arn)}'s running status`);
      if (t.lastStatus !== "RUNNING") continue;
      if (t.digests.length === 0 || t.digests.some((d) => d === null))
        notRead.push(`every container image digest for running task ${taskId(t.arn)}`);
      const currentImage = !draining && t.digests.every((d) => d === null || expect.releaseDigests.includes(d));
      const previousImage =
        (draining || rolling.has(definition)) && t.digests.every((d) => d === null || previous?.includes(d));
      if (!currentImage && !previousImage) drift.push(`task ${taskId(t.arn)} runs an image the release does not name`);
    }
  }
  return { drift: [...new Set(drift)].slice(0, 32), notRead: [...new Set(notRead)] };
}

export interface StackReadbackDeps {
  /** The ECS stack's live parameters; null when there is no ECS stack. */
  readonly live: () => Promise<Readonly<Record<string, string>> | null>;
  /** The release a sha names, verified by the gate; null when it cannot be loaded or verified. */
  readonly release: (sha: string) => Promise<VerifiedRelease | null>;
  readonly ports: RuntimeReadPorts;
}

/**
 * The readback of the ECS stack as the sweep reports it. No ECS stack, or one with Workload off, has nothing to read
 * back. The stack's image is held to the verified release it names, which after genesis (`adopted` given) must be the
 * adopted one.
 */
export async function stackReadbackIssues(
  deps: StackReadbackDeps,
  adopted: string | null,
  previous?: VerifiedRelease,
): Promise<GateIssue[]> {
  const issue = (detail: string, drift = false): GateIssue[] =>
    readbackIssues(drift ? { drift: [detail], notRead: [] } : { drift: [], notRead: [detail] });
  let live: Readonly<Record<string, string>> | null;
  try {
    live = await deps.live();
  } catch {
    return issue("the ECS stack");
  }
  if (live === null || live.Workload === "off") return [];
  if (live.Workload !== "on") return issue("whether the ECS stack has workloads enabled");
  const named = live.ReleaseSha256;
  if (named === undefined || !/^[0-9a-f]{64}$/.test(named)) return issue("the ECS stack's release identity");
  if (adopted !== null && named !== adopted)
    return issue("the ECS stack runs another release than the adopted one", true);
  const imageDigest = live.ImageDigest;
  if (imageDigest === undefined || !/^sha256:[0-9a-f]{64}$/.test(imageDigest))
    return issue("the ECS stack's image digest");
  const release = await deps.release(named).catch(() => null);
  if (release === null) return issue("the verified release the ECS stack names");
  return readbackIssues(
    await runtimeReadback(deps.ports, {
      imageDigest,
      releaseDigests: releaseDigests(release),
      ...(previous ? { previousReleaseDigests: releaseDigests(previous) } : {}),
    }),
  );
}

/** The readback as sweep issues: `ECS tasks on runtime: drift: ...`, each in the sweep's own form (apply/sweep.ts). */
export function readbackIssues(r: RuntimeReadback): GateIssue[] {
  return [
    ...r.drift.map((d) => ({
      code: "GATE_DRIFT" as const,
      detail: `ECS tasks on runtime: drift: ${d}`.slice(0, 1024),
    })),
    ...r.notRead.map((d) => ({
      code: "GATE_PARAM_NOT_READ" as const,
      detail: `ECS tasks on runtime: could not check ${d}`.slice(0, 1024),
    })),
  ].slice(0, 64);
}
