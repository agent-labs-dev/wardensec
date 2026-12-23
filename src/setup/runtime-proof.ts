import { z } from "zod";
import { readParamsManifest } from "../authority/kernel/kinds/install-params.js";
import { manifestJson } from "../authority/kernel/kinds/release-adopt.js";
import { type GateStack, RUNTIME_GATE_PARAMS } from "../gate/api.js";
import { PRE_GENESIS_STACKS } from "../gate/mode.js";
import { plannedParams, preGenesisRead } from "../gate/planned-params.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { isPinnedS3Version, SIGN_IN_STACK, STACK_NAMES, stackUuidOf } from "../install/contract.js";
import { deployRoleArnOf } from "../install/deploy-window-fuse.js";
import { releaseLines, type ValueEnv } from "../install/param-sources.js";
import type { EksReaderProof } from "../model/eks-reader-proof.js";
import { GLOBAL_REGION, sha256Hex } from "../model/primitives.js";
import { canonicalJson, canonTemplate, parseTemplateStrict } from "../release/canon.js";
import { ROOT_TRUST_HINT, releaseCommand } from "../release/command.js";
import { fileMatches } from "../release/files.js";
import {
  legacyFounderParameter,
  pinnedRuntimeParameter,
  type RenderedRuntimeInputs,
  type RuntimeDocument,
  type RuntimePublication,
  runtimeDocumentValue,
  runtimeInputs,
  runtimePublication,
} from "../runtime/ecs-runtime-inputs.js";
import { snapshotPin } from "../runtime/ecs-snapshot.js";
import { printable } from "./dispatch-surface.js";
import type { LocalRelease } from "./gate-client.js";
import { describeOneStack } from "./stack-reads.js";

const Template = z.object({ TemplateBody: z.string() });
const ObjectVersion = z.object({
  ContentLength: z.number().int().nonnegative(),
  VersionId: z.string(),
  Body: z.custom<{ transformToByteArray(): Promise<Uint8Array> }>(),
});
const runtimeOutputs = ["base", "hub", "runtime", "edge", "gate"] as const;
type RuntimeStack = (typeof runtimeOutputs)[number] | Exclude<GateStack, "cluster" | "runtime" | "defend">;
type StackValues = Readonly<Record<string, string>>;

export interface RuntimeSource {
  readonly id: string;
  readonly template: string;
  readonly parameters: StackValues;
  readonly outputs: StackValues;
}

function pairs(values: readonly [string | undefined, string | undefined][]): Record<string, string> | null {
  const out: Record<string, string> = Object.create(null);
  for (const [key, value] of values) {
    if (key === undefined || value === undefined || Object.hasOwn(out, key)) return null;
    out[key] = value;
  }
  return out;
}

function unavailable(name: string): never {
  throw new Error(`${name} could not be verified`);
}

export interface RuntimeProofScope {
  readonly account: string;
  readonly region: string;
  readonly partition: string;
  readonly installId: string;
}

function baseBeforeRuntimeRead(bytes: Uint8Array, live: Buffer): boolean {
  const template = parseTemplateStrict(bytes);
  const schema = z
    .object({
      Resources: z
        .object({
          InstallerBoundary: z
            .object({
              Properties: z
                .object({
                  PolicyDocument: z
                    .object({
                      Statement: z.array(
                        z.object({ Action: z.unknown().optional(), Resource: z.unknown().optional() }).passthrough(),
                      ),
                    })
                    .passthrough(),
                })
                .passthrough(),
            })
            .passthrough(),
        })
        .passthrough(),
    })
    .passthrough();
  const parsed = schema.safeParse(template);
  if (!parsed.success) return false;
  const document = parsed.data.Resources.InstallerBoundary.Properties.PolicyDocument;
  const statements = document.Statement.filter((statement) => statement.Action === "s3:GetObjectVersion");
  const statement = statements[0];
  if (statements.length !== 1 || !statement || !Array.isArray(statement.Resource)) return false;
  const permission =
    /^arn:(?:aws|\$\{AWS::Partition\}):s3:::wardensec-release-\$\{AWS::AccountId\}-\$\{InstallId\}\/gate\/runtime\/\*$/;
  const older = statement.Resource.filter((resource: unknown) => {
    const sub = z.object({ "Fn::Sub": z.string() }).safeParse(resource);
    return !sub.success || !permission.test(sub.data["Fn::Sub"]);
  });
  if (older.length + 1 !== statement.Resource.length) return false;
  statement.Resource = older;
  return Buffer.from(canonicalJson(parsed.data as Parameters<typeof canonicalJson>[0])).equals(live);
}

export async function runtimeSource(
  aws: AwsCaller,
  release: LocalRelease,
  scope: RuntimeProofScope,
  stack: string,
  region = scope.region,
  expectedStackId?: string,
  home: AwsCaller = aws,
): Promise<RuntimeSource> {
  const read = await describeOneStack(aws, expectedStackId ?? stack, true, true);
  const id = read?.StackId;
  const parameters = pairs((read?.Parameters ?? []).map((row) => [row.ParameterKey, row.ParameterValue]));
  const outputs = pairs((read?.Outputs ?? []).map((row) => [row.OutputKey, row.OutputValue]));
  const prefix = `arn:${scope.partition}:cloudformation:${region}:${scope.account}:stack/${stack}/`;
  const tags = (read?.Tags ?? []).filter(({ Key }) => Key === "wardensec:install");
  const ownership =
    stack === STACK_NAMES.hubGlobal
      ? tags.length === 1 && tags[0]?.Value === scope.installId
      : parameters?.InstallId === scope.installId;
  if (
    !read ||
    (expectedStackId !== undefined && expectedStackId !== id) ||
    !id?.startsWith(prefix) ||
    !stackUuidOf(id) ||
    !parameters ||
    !ownership ||
    !outputs ||
    !["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(read.StackStatus ?? "")
  )
    unavailable(stack);
  if (stack === SIGN_IN_STACK || stack === STACK_NAMES.base) {
    if (read.RoleARN !== undefined) unavailable(stack);
  } else {
    // Global resources use the installation's home base, even when the target is in another Region.
    const base = await describeOneStack(home, STACK_NAMES.base, true, true);
    const params = pairs((base?.Parameters ?? []).map((row) => [row.ParameterKey, row.ParameterValue]));
    const values = pairs((base?.Outputs ?? []).map((row) => [row.OutputKey, row.OutputValue]));
    const serial = params?.DeployJournalVersion;
    const role = deployRoleArnOf({ ...scope, ...(serial ? { deployRoleSuffix: "V2" as const } : {}) });
    if (
      !base ||
      base.RoleARN !== undefined ||
      params?.InstallId !== scope.installId ||
      (serial && !isPinnedS3Version(serial)) ||
      values?.DeployRoleArn !== role ||
      read.RoleARN !== role
    )
      unavailable(stack);
  }
  const name = `${stack}.yaml`;
  const file = release.verified.text.files.find((row) => row.name === name);
  const bytes = release.read(name);
  if (!file || !bytes || !fileMatches(name, bytes, file)) unavailable(name);
  const definitions = z
    .object({ Parameters: z.record(z.string(), z.unknown()) })
    .parse(parseTemplateStrict(bytes)).Parameters;
  for (const key of new Set([...Object.keys(definitions), ...Object.keys(parameters)])) {
    if (!Object.hasOwn(definitions, key) || !Object.hasOwn(parameters, key)) unavailable(`${stack} ${key}`);
  }
  const raw = await aws.call("cloudformation", "GetTemplate", { StackName: id, TemplateStage: "Original" }, Template);
  const canonical = canonTemplate(Buffer.from(raw.TemplateBody));
  if (
    !canonical.equals(canonTemplate(bytes)) &&
    !(stack === STACK_NAMES.base && baseBeforeRuntimeRead(bytes, canonical))
  )
    unavailable(name);
  return { id, template: file.sha256, parameters, outputs };
}

function differingField(expected: Uint8Array, actual: Uint8Array): string {
  const left = Buffer.from(expected).toString("utf8");
  const right = Buffer.from(actual).toString("utf8");
  try {
    const a = JSON.parse(left) as unknown;
    const b = JSON.parse(right) as unknown;
    function first(x: unknown, y: unknown): string | undefined {
      if (JSON.stringify(x) === JSON.stringify(y)) return undefined;
      if (!x || !y || typeof x !== "object" || typeof y !== "object") return "document";
      for (const key of Object.keys(x)) {
        const l = (x as Record<string, unknown>)[key];
        const r = (y as Record<string, unknown>)[key];
        if (first(l, r) !== undefined) {
          if (Array.isArray(x)) return first(l, r);
          return /^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$/.test(key) ? key : "document";
        }
      }
      return "document";
    }
    return first(a, b) ?? "encoding";
  } catch {
    const a = left.split("\n");
    const b = right.split("\n");
    const at = a.findIndex((line, i) => line !== b[i]);
    return /^\s*([a-zA-Z_][a-zA-Z0-9_-]{0,63}):/.exec(a[at] ?? "")?.[1] ?? "encoding";
  }
}

/** Our own remedy, kept whole when a refusal shortens the read's error around it. */
export const BASE_UPDATE_FIRST = ` — AWS denied access. If the base predates this release, an administrator runs \`${releaseCommand("base-update", undefined, [], "<release>")}\` first (${ROOT_TRUST_HINT})`;

export function runtimeInventoryRefusal(error: unknown, release?: string, plan?: string): string {
  const baseUpdate =
    release === undefined
      ? BASE_UPDATE_FIRST
      : BASE_UPDATE_FIRST.replace(
          releaseCommand("base-update", undefined, [], "<release>"),
          releaseCommand("base-update", undefined, [], release),
        );
  const [read, remedy] = error instanceof Error ? error.message.split(BASE_UPDATE_FIRST) : [];
  const why =
    read === undefined
      ? "the inventory could not be verified"
      : printable(read, 240) + (remedy === undefined ? "" : baseUpdate + printable(remedy, 240));
  return `A11e could not verify the workload update inventory (${why}). Run ${plan ?? releaseCommand("setup", "go", [], release)} to review it again. Nothing was submitted.`;
}

export async function readRuntimeVersion(
  aws: AwsCaller,
  bucket: string,
  document: RuntimeDocument,
  value: string,
  owner: string,
) {
  const version = pinnedRuntimeParameter(document.versionParameter) ? snapshotPin(value)?.version : value;
  if (!isPinnedS3Version(version) || runtimeDocumentValue(document, version) !== value)
    unavailable(document.versionParameter);
  let bytes: Uint8Array;
  try {
    const result = await aws.call(
      "s3",
      "GetObject",
      {
        Bucket: bucket,
        Key: document.key,
        VersionId: version,
        ExpectedBucketOwner: owner,
      },
      ObjectVersion,
    );
    if (result.VersionId !== version || result.ContentLength > 1024 * 1024) unavailable(document.versionParameter);
    bytes = await result.Body.transformToByteArray();
  } catch (error) {
    const baseUpdate = error instanceof AwsCallError && error.code === "AccessDenied" ? BASE_UPDATE_FIRST : "";
    throw new Error(`${document.versionParameter} object ${document.key} could not be read by version${baseUpdate}`);
  }
  if (sha256Hex(bytes) !== document.sha256 || !Buffer.from(bytes).equals(Buffer.from(document.bytes)))
    throw new Error(
      `${document.versionParameter} object ${document.key} differs at ${differingField(document.bytes, bytes)}`,
    );
}

export interface RuntimeProof {
  readonly bucket: string;
  readonly account: string;
  readonly rendered: RenderedRuntimeInputs;
  readonly publication: RuntimePublication;
}

export async function prepareRuntimeProof(input: {
  readonly inRegion: (region: string) => AwsCaller;
  readonly release: LocalRelease;
  readonly scope: RuntimeProofScope;
  readonly founder: string;
  readonly approvedEksReaders?: readonly EksReaderProof[];
  readonly approveSource: (name: string, source: RuntimeSource) => Promise<void>;
}): Promise<RuntimeProof> {
  const { release, scope } = input;
  const names = new Set<RuntimeStack>([...runtimeOutputs, "hubGlobal", "address"]);
  const live = new Map<RuntimeStack, RuntimeSource>();
  for (const key of names) {
    const region = key === "hubGlobal" ? GLOBAL_REGION : scope.region;
    if (!(key in STACK_NAMES)) unavailable(key);
    const name = STACK_NAMES[key as keyof typeof STACK_NAMES];
    const source = await runtimeSource(
      input.inRegion(region),
      release,
      scope,
      name,
      region,
      undefined,
      input.inRegion(scope.region),
    );
    await input.approveSource(name, source);
    live.set(key, source);
  }
  const signed = release.verified;
  const manifestFile = signed.text.files.find((file) => file.name === "params.json");
  const manifestBytes = release.read("params.json");
  if (!manifestFile || !manifestBytes || !fileMatches("params.json", manifestBytes, manifestFile))
    unavailable("params.json");
  const manifest = readParamsManifest(manifestJson(manifestBytes));
  const stacks = PRE_GENESIS_STACKS.filter((key) => key !== "cluster").flatMap((key) => {
    const source = live.get(key as RuntimeStack);
    return source
      ? [
          preGenesisRead(
            key,
            STACK_NAMES[key as keyof typeof STACK_NAMES],
            `${STACK_NAMES[key as keyof typeof STACK_NAMES]}.yaml`,
            source.parameters,
          ),
        ]
      : [];
  });
  const planned = plannedParams(manifest, stacks);
  if (!planned.ok) unavailable("InstallParams");
  const bucket = live.get("base")?.outputs.ReleaseBucketName;
  if (bucket !== `wardensec-release-${scope.account}-${scope.installId}`) unavailable("ReleaseBucketName");
  const digest = live.get("gate")?.outputs.ApprovedEksReadersSha256 ?? "";
  const approvedReaders = input.approvedEksReaders ?? [];
  if (digest !== (approvedReaders.length === 0 ? "" : sha256Hex(JSON.stringify(approvedReaders))))
    unavailable("ApprovedEksReadersSha256");
  const env: ValueEnv = {
    context: { region: scope.region, accountId: scope.account, hosting: "ecs" },
    outputs: Object.fromEntries(runtimeOutputs.map((key) => [key, live.get(key)?.outputs])),
    estate: {
      "gate.region": { ok: true, value: scope.region },
      "network.endpointServices": { ok: true, value: [] },
      "authority.watchAccounts": { ok: true, value: [scope.account] },
    },
    release: releaseLines(signed.text, {}, signed.release_sha256),
    keeper: { ownerEmail: input.founder, gitopsServiceAccount: "", esoServiceAccount: "" },
    docs: {},
    params: planned.params,
    ...(approvedReaders.length === 0 ? {} : { approvedEksReaders: approvedReaders }),
  };
  const runtimeFile = `${STACK_NAMES.runtime}.yaml`;
  const runtimeBytes = release.read(runtimeFile);
  if (!runtimeBytes || sha256Hex(runtimeBytes) !== live.get("runtime")?.template) unavailable(runtimeFile);
  const rendered = runtimeInputs(
    env,
    signed.text.image.index,
    undefined,
    legacyFounderParameter(parseTemplateStrict(runtimeBytes)),
  );
  if (!rendered.ok) throw new Error(rendered.detail);
  const target = live.get("edge")?.outputs.ConsoleTargetGroupArn ?? "";
  const prefix = `arn:${scope.partition}:elasticloadbalancing:${scope.region}:${scope.account}:targetgroup/`;
  if (
    !target.startsWith(prefix) ||
    !/^[A-Za-z0-9-]+\/[0-9a-f]{16}$/.test(target.slice(prefix.length)) ||
    target !== rendered.values.ConsoleTargetGroupArn
  )
    unavailable("ConsoleTargetGroupArn");
  const network = live.get("runtime")?.parameters;
  if (!network) unavailable(STACK_NAMES.runtime);
  return {
    bucket,
    account: scope.account,
    rendered,
    publication: runtimePublication(planned.params, network, rendered),
  };
}

export async function proveRuntimeInputs(
  aws: AwsCaller,
  { rendered, bucket, account }: RuntimeProof,
  candidate: StackValues,
): Promise<Record<string, string>> {
  const values: Record<string, string> = {};
  for (const name of RUNTIME_GATE_PARAMS) {
    const actual = candidate[name];
    if (actual === undefined) unavailable(name);
    const document = rendered.documents.find((doc) => doc.versionParameter === name);
    if (document !== undefined) await readRuntimeVersion(aws, bucket, document, actual, account);
    else if (rendered.values[name] !== actual) unavailable(name);
    values[name] = actual;
  }
  return values;
}
