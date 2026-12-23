import { z } from "zod";
import { MAX_GENERATION, readBody } from "../authority/kernel/body.js";
import { fromLastModified } from "../authority/kernel/clock.js";
import { readGenesis } from "../authority/kernel/genesis.js";
import { foundRoster } from "../authority/kernel/keepers.js";
import { readInstallDecommission } from "../authority/kernel/kinds/install-decommission.js";
import { MAX_GENESIS_RECORD_BYTES, parseEnvelope, recordKey } from "../authority/kernel/record.js";
import type { HubVersion } from "../authority/kernel/walk.js";
import { verifyKeeperAssertion } from "../authority/kernel/webauthn.js";
import { callAllPages } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { type RemovalScope, removalArn } from "../install/removal-target.js";
import { JsonValue, sha256Hex } from "../model/primitives.js";
import { canonicalJson } from "../normalise/canonical.js";
import type { SetupAws } from "./aws.js";

const Key = z.string().regex(/^[A-Za-z0-9_./:@+-]{1,512}$/);
export const sharedKinds = z.enum([
  "delegation",
  "security-group",
  "routes",
  "private-dns",
  "access",
  "namespace",
  "default-account",
  "log-policy",
  "filters",
  "policies",
  "resource-policy",
  "stack-set",
  "delegated-admin",
]);
export type SharedTarget = { kind: z.infer<typeof sharedKinds>; id: string };
const Setting = z.strictObject({ kind: sharedKinds, id: Key, before: JsonValue });
export const SharedSettingsBaseline = z
  .strictObject({
    schemaVersion: z.literal(1),
    installId: z.string().regex(/^[a-z2-7]{8}$/),
    account: z.string().regex(/^\d{12}$/),
    region: Key,
    hosting: z.enum(["ecs", "eks"]),
    capturedAt: z.iso.datetime(),
    settings: z.array(Setting).min(1).max(512),
  })
  .refine((b) => b.settings.every((s, i) => i === 0 || identity(b.settings[i - 1] as SharedTarget) < identity(s)));
export type SharedSettingsBaseline = z.infer<typeof SharedSettingsBaseline>;
export const identity = (s: SharedTarget) => s.kind + ":" + s.id;
export const baselineFile = (install: string) => "shared-" + install + ".json";
export const baselineSha256 = (baseline: SharedSettingsBaseline) => sha256Hex(canonicalJson(baseline));
const Bundle = z.strictObject({ baseline: SharedSettingsBaseline, hub: z.string(), applied: z.array(JsonValue) });
type Bundle = z.infer<typeof Bundle>;
const MAX_BYTES = 4 * 1024 * 1024;
export type Observe = (target: SharedTarget) => Promise<JsonValue>;

export class SharedSessionUnavailable extends Error {
  override readonly name = "SharedSessionUnavailable";
}
export class SharedReadError extends Error {
  override readonly name = "SharedReadError";
  constructor(
    readonly target: SharedTarget,
    cause: unknown,
  ) {
    super("Setup could not read " + identity(target), { cause });
  }
}
// The missing session passes through whole: after installation it lets setup finish without a receipt.
async function read(observe: Observe, target: SharedTarget) {
  try {
    return await observe(target);
  } catch (error) {
    if (error instanceof SharedSessionUnavailable) throw error;
    throw new SharedReadError(target, error);
  }
}

export async function captureSharedBaseline(
  at: Omit<SharedSettingsBaseline, "settings">,
  targets: SharedTarget[],
  observe: Observe,
) {
  const settings = [];
  for (const target of targets) settings.push({ ...target, before: await read(observe, target) });
  settings.sort((a, b) => (identity(a) < identity(b) ? -1 : 1));
  return SharedSettingsBaseline.parse({ ...at, settings });
}

// The baseline saved with an approved plan, or undefined when it is gone, unreadable or not the approved one.
export function approvedBaseline(text: string, installId: string, approved: string | undefined) {
  let baseline: SharedSettingsBaseline;
  try {
    baseline = SharedSettingsBaseline.parse(JSON.parse(text));
  } catch {
    return undefined;
  }
  return baseline.installId === installId && baselineSha256(baseline) === approved ? baseline : undefined;
}

export async function foundingBaseline(baseline: SharedSettingsBaseline, hub: string, observe: Observe) {
  const applied = [];
  for (const target of baseline.settings) applied.push(await read(observe, target));
  const bundle = Bundle.parse({ baseline, hub, applied });
  const text = canonicalJson(bundle);
  if (Buffer.byteLength(text) > MAX_BYTES) throw new Error("Shared settings receipt too large");
  return { text, note: foundingNote(bundle) };
}

function foundingNote(b: Bundle) {
  return (
    PREFIX + baselineSha256(b.baseline) + " applied " + sha256Hex(canonicalJson({ hub: b.hub, applied: b.applied }))
  );
}

export interface BaselineBinding {
  authority: string;
  ref: string;
  hub: string;
  seq: number;
  genesis?: string;
}

const PREFIX = "Shared settings SHA-256 ";
export function reviewBaseline(text: string, baseline: SharedSettingsBaseline, hub: string) {
  if (Buffer.byteLength(text) > MAX_BYTES) throw new Error("Shared settings receipt too large");
  const bundle = Bundle.parse(JSON.parse(text));
  if (
    canonicalJson(bundle) !== text ||
    baselineSha256(bundle.baseline) !== baselineSha256(baseline) ||
    bundle.hub !== hub ||
    bundle.applied.length !== baseline.settings.length
  )
    throw new Error("Wrong baseline");
  return { text, note: foundingNote(bundle) };
}

export function baselineCommitted(records: readonly HubVersion[] | null, seq: number, hash: string | undefined) {
  const bytes = records?.find((row) => row.key === recordKey(seq) && row.bytes && sha256Hex(row.bytes) === hash)?.bytes;
  if (!bytes) throw new Error("The signed removal could not be read");

  const parsed = parseEnvelope(bytes, { source: "hub", key: recordKey(seq) });
  if (!parsed.ok) throw new Error("Unreadable removal record");
  const body = readBody(parsed.record.body_c14n);
  if (!body.ok || body.header.kind !== "install.decommission") throw new Error("Unreadable removal signature");
  return body.header.note.trim().startsWith(PREFIX);
}

export class SharedEvidenceError extends Error {
  constructor(
    message: string,
    readonly kind: "unavailable" | "invalid" | "ordinary" = "invalid",
  ) {
    super(message);
  }
}

const optOut =
  "To continue ordinary signed removal without restoring shared settings or checking them for later edits, run warden uninstall --skip-restoration.";
export function sharedProblem(error: SharedEvidenceError) {
  return error.kind === "unavailable" ? error.message + " " + optOut : error.message;
}

export function sharedGeneration(scope: RemovalScope, bucket: string) {
  const prefix = "wardensec-authority-" + scope.account + "-" + scope.install + "-g";
  const suffix = bucket.slice(prefix.length);
  return bucket.startsWith(prefix) && /^(?:0[1-9]|[1-9][0-9]{1,3})$/.test(suffix) ? Number(suffix) : undefined;
}

export function generationProblem(generation: number | undefined) {
  return generation !== undefined && generation > MAX_GENERATION
    ? `This release reads authority signatures through generation ${MAX_GENERATION}. Use a release supporting generation ${generation} to verify restoration.`
    : null;
}

async function readRecord(aws: SetupAws, scope: RemovalScope, bucket: string, seq: number, retained: boolean) {
  const key = recordKey(seq);
  const pages = await callAllPages(
    aws,
    "s3",
    "ListObjectVersions",
    { Bucket: bucket, Prefix: key, ExpectedBucketOwner: scope.account },
    z.object({
      IsTruncated: z.boolean(),
      Versions: z
        .array(
          z.object({
            Key: z.string(),
            VersionId: z.string().min(1),
            Size: z.number().int().positive().max(MAX_GENESIS_RECORD_BYTES),
            LastModified: z.date(),
          }),
        )
        .optional(),
      DeleteMarkers: z.array(z.object({ Key: z.string() })).optional(),
    }),
  );
  const versions = pages.flatMap((page) => page.Versions ?? []).filter((v) => v.Key === key);
  const version = versions[0];
  if (
    versions.length !== 1 ||
    !version ||
    version.VersionId === "null" ||
    pages.some((page) => page.DeleteMarkers?.some((row) => row.Key === key))
  )
    throw new SharedEvidenceError(
      "The signed record does not have one unambiguous version. Check the versions and delete markers in the signed-records bucket.",
    );
  const got = await aws.call(
    "s3",
    "GetObject",
    { Bucket: bucket, Key: key, VersionId: version.VersionId, ExpectedBucketOwner: scope.account },
    z.object({
      Body: z.unknown(),
      ContentLength: z.literal(version.Size),
      VersionId: z.literal(version.VersionId).optional(),
      ObjectLockMode: z.string().optional(),
      ObjectLockRetainUntilDate: z.date().optional(),
    }),
  );
  const lm = version.LastModified.getTime();
  if (retained || got.ObjectLockMode !== undefined || got.ObjectLockRetainUntilDate !== undefined) {
    if (got.ObjectLockMode === undefined || got.ObjectLockRetainUntilDate === undefined)
      throw new SharedEvidenceError(
        "S3 did not return the retention details for the signed records. Check that the administrator has s3:GetObjectRetention on the retained versions.",
        "unavailable",
      );
    if (got.ObjectLockMode !== "COMPLIANCE" || got.ObjectLockRetainUntilDate.getTime() < lm + 3650 * 86400000)
      throw new SharedEvidenceError("The retained record does not have the required ten-year compliance lock.");
  }
  const body = got.Body as { transformToByteArray?: () => Promise<Uint8Array> } | null;
  const bytes = await body?.transformToByteArray?.();
  if (!(bytes instanceof Uint8Array)) throw new Error("Unreadable authority bytes");
  const parsed = parseEnvelope(bytes, { source: "hub", key });
  if (!parsed.ok || bytes.length !== version.Size)
    throw new SharedEvidenceError("The stored authority record is invalid.");
  return { record: parsed.record, lm, hash: sha256Hex(bytes) };
}

// A valid decommission may be signed by a later keeper. Only the original
// passkey signing the receipt in the founding epoch can authorize restoration.
export async function checkBaseline(aws: SetupAws, scope: RemovalScope, binding: BaselineBinding, text: string | null) {
  const generation = sharedGeneration(scope, binding.authority);
  const invalid = () =>
    new SharedEvidenceError(
      "The shared settings could not be verified against the founder’s removal signature. Check the original receipt and the setup directory for this install.",
    );
  if (
    generation === undefined ||
    !Number.isSafeInteger(binding.seq) ||
    binding.seq <= 0 ||
    !removalArn(binding.hub, STACK_NAMES.hub, scope)
  )
    throw invalid();
  const read = async (position: number) => {
    try {
      return await readRecord(aws, scope, binding.authority, position, binding.genesis === undefined);
    } catch (error) {
      if (error instanceof SharedEvidenceError) throw error;
      throw new SharedEvidenceError(
        "Warden could not read the signed records. Check access to the bucket and retry.",
        "unavailable",
      );
    }
  };
  const zero = await read(0);
  if (binding.genesis !== undefined && zero.hash !== binding.genesis) throw invalid();
  const unsupported = generationProblem(generation);
  if (unsupported) throw new SharedEvidenceError(unsupported);
  const genesis = readGenesis(zero.record.body_c14n);
  if (
    !genesis.ok ||
    genesis.facts.authority_bucket !== binding.authority ||
    genesis.header.instance_id !== scope.install ||
    genesis.header.hub_account_id !== scope.account ||
    genesis.header.generation !== generation
  )
    throw invalid();
  const party = { origin: genesis.facts.signing_origin, rp_id: genesis.facts.signing_rp_id };
  const roster = foundRoster(
    { ...zero.record, seq: 0, lm: fromLastModified(zero.lm), signer: null },
    { party, enrol_min: "synced", models: [] },
  );
  const founder = roster.ok
    ? roster.roster.keepers.find((keeper) => keeper.confirmed_seq === 0 && keeper.accept === null)
    : undefined;
  const { record, lm } = await read(binding.seq);
  const removal = readBody(record.body_c14n);
  const sig = record.sig;
  if (!removal.ok || !founder || !sig || lm < zero.lm || sha256Hex(record.body_c14n) !== binding.ref) throw invalid();
  const h = removal.header;
  if (
    h.kind !== "install.decommission" ||
    h.instance_id !== scope.install ||
    h.hub_account_id !== scope.account ||
    h.generation !== generation ||
    !readInstallDecommission(removal.body)?.stack_targets?.some(
      ([name, region, , arn]) => name === STACK_NAMES.hub && region === scope.region && arn === binding.hub,
    )
  )
    throw invalid();
  if (h.epoch !== 1)
    throw new SharedEvidenceError(
      "The removal was signed after recovery. Only the original founding keys can authorize restoration.",
      "ordinary",
    );
  if (h.epoch_root !== zero.hash) throw invalid();
  if (h.actor !== founder.keeper_id)
    throw new SharedEvidenceError("The removal was signed by a different approver than the founder.", "ordinary");
  const credential = founder.credentials.find((c) => c.credential_id === sig.credential_id);
  if (!credential) throw new SharedEvidenceError("The removal passkey was not enrolled at installation.", "ordinary");
  if (
    !verifyKeeperAssertion({
      sig,
      body_c14n: record.body_c14n,
      last_modified_ms: lm,
      credential,
      mark: credential.mark,
      party,
    }).ok
  )
    throw invalid();
  // The signature covers the untouched body. Only the receipt comparison ignores surrounding spaces.
  const note = h.note.trim();
  if (!note.startsWith(PREFIX))
    throw new SharedEvidenceError("The signed reason does not include a shared settings receipt.", "ordinary");
  if (text === null)
    throw new SharedEvidenceError(
      "The founder signed a shared settings receipt, but " +
        baselineFile(scope.install) +
        " is missing. Restore it from the original setup directory.",
      "unavailable",
    );
  if (Buffer.byteLength(text) > MAX_BYTES) throw invalid();
  let bundle: Bundle;
  try {
    bundle = Bundle.parse(JSON.parse(text));
  } catch {
    throw invalid();
  }
  const b = bundle.baseline;
  if (
    canonicalJson(bundle) !== text ||
    b.installId !== scope.install ||
    b.account !== scope.account ||
    b.region !== scope.region ||
    bundle.hub !== binding.hub ||
    b.settings.length !== bundle.applied.length ||
    Date.parse(b.capturedAt) > zero.lm ||
    note !== foundingNote(bundle)
  )
    throw invalid();
  return bundle;
}

export function verifiedBaseline(aws: SetupAws, scope: RemovalScope, binding: BaselineBinding, text: string) {
  return checkBaseline(aws, scope, binding, text).catch(() => null);
}
