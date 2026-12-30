import { createHash } from "node:crypto";
import { z } from "zod";
import { pairingKey } from "../authority/genesis-pairing.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { isPinnedS3Version, releaseObjectKey } from "../install/contract.js";
import { requireWalkObject, type WalkObjectProof } from "../install/setup-walk-proof.js";
import {
  type CodeEntry,
  codeRecordKey,
  codeRecordText,
  codeVersionOk,
  MAX_STOCK_LINES,
  releaseCodeKey,
  stockKey,
  stockSerialOk,
} from "../release/stock.js";
import type { VerifiedRelease } from "../release/verify.js";
import { acceptSetupRefusals, raiseSetupRefusal } from "./refusal.js";

// Stocking the release's objects into the customer's own release bucket (act A03). An object pre-stocked with SSE-C or
// a cold class cannot pass as stocked. OCI layouts are delivered through the registry.

export const EXIT_TAMPERED = 65;
export const STOCK_PART_TIMEOUT_MS = 600_000;
const MAX_LOAD_MANIFEST_BYTES = 1024 * 1024;

export type StockCode =
  | "RELEASE_FILE_CHANGED"
  | "RELEASE_OBJECT_TAMPERED"
  | "RELEASE_STOCK_INPUT"
  | "GATE_ZIP_VERSION_UNSIGNABLE"
  | "RELEASE_IMAGE_MISSING"
  | "RELEASE_IMAGE_INTEGRITY";

acceptSetupRefusals(
  ["RELEASE_FILE_CHANGED", "RELEASE_OBJECT_TAMPERED", "RELEASE_STOCK_INPUT", "GATE_ZIP_VERSION_UNSIGNABLE"],
  "APPROVED",
);
export type StockedObject = { key: string; what: string; state: "put" | "present"; version?: string };
export type StockResult =
  | {
      ok: true;
      stocked: StockedObject[];
      manifest: { key: string; sha256: string; text: string };
      code: { key: string; entries: readonly CodeEntry[] };
    }
  | { ok: false; code: StockCode; detail: string; exit: typeof EXIT_TAMPERED };

export interface StockDeps {
  aws: AwsCaller;
  /** The account the operator's own session reported (GetCallerIdentity); the bucket must be owned by it. */
  account: string;
  /** The base stack's ReleaseBucketName output. */
  bucket: string;
  /** A release file's bytes, read from the release directory now. */
  read(name: string): Uint8Array | null;
  walk?: WalkStockProof;
}

export interface WalkStockProof {
  readonly bucket: string;
  readonly keys: ReadonlySet<string>;
}

export interface StockInput {
  release: VerifiedRelease;
  releaseText: Uint8Array;
  releaseJson: Uint8Array;
  /** Signature files, each naming the file it signs and the key id. */
  sigs: readonly { file: "release.txt" | "index.txt" | "root"; kid: string; bytes: Uint8Array }[];
  roots: readonly { serial: number; bytes: Uint8Array }[];
  indexes: readonly { serial: number; bytes: Uint8Array }[];
  /** A legacy upgrade can require its keeper form to carry the content-addressed ZIP version. */
  checkGateZipVersion?(version: string | undefined): string | null;
}

const sha256 = (b: Uint8Array | string): Buffer => createHash("sha256").update(b).digest();
const KID = /^[A-Za-z0-9._-]{1,64}$/;
const PutOut = z.object({ VersionId: z.string().optional() });
const HeadOut = z.object({
  VersionId: z.string().optional(),
  ChecksumSHA256: z.string().optional(),
  StorageClass: z.string().optional(),
  ServerSideEncryption: z.string().optional(),
  SSECustomerAlgorithm: z.string().optional(),
  SSEKMSKeyId: z.string().optional(),
});

class Stop extends Error {
  constructor(
    readonly code: StockCode,
    readonly detail: string,
  ) {
    super(`${code} ${detail}`);
  }
}

function putOne(
  deps: Omit<StockDeps, "read">,
  bytes: Uint8Array,
  what: string,
  proof?: (key: string, digest: string) => WalkObjectProof | undefined,
): Promise<StockedObject> {
  const digest = sha256(bytes).toString("hex");
  const held = proof?.(releaseObjectKey(digest), digest);
  return putAt(deps, releaseObjectKey(sha256(bytes).toString("hex")), bytes, what, held);
}

const checksumOf = (bytes: Uint8Array): string => sha256(bytes).toString("base64");
const tampered = (key: string, field: string): Stop =>
  new Stop(raiseSetupRefusal("RELEASE_OBJECT_TAMPERED", "APPROVED"), `${key} ${field}`);

/** What of the object's storage setup would not have written, or null. */
const storageFault = (head: z.infer<typeof HeadOut>): "storage class" | "encryption" | null =>
  head.StorageClass !== undefined && head.StorageClass !== "STANDARD"
    ? "storage class"
    : head.ServerSideEncryption !== "AES256" ||
        head.SSECustomerAlgorithm !== undefined ||
        head.SSEKMSKeyId !== undefined
      ? "encryption"
      : null;

/** Put one object at `key`, add-only, with its checksum; or, on a 412, the head of the object already there. */
async function putOrHead(
  deps: Omit<StockDeps, "read">,
  key: string,
  bytes: Uint8Array,
  what: string,
  proof?: WalkObjectProof,
): Promise<{ put: StockedObject } | { held: z.infer<typeof HeadOut> }> {
  if (proof) requireWalkObject(deps.bucket, key, sha256(bytes).toString("hex"), proof);
  const checksum = checksumOf(bytes);
  try {
    const out = await deps.aws.call(
      "s3",
      "PutObject",
      {
        Bucket: deps.bucket,
        Key: key,
        Body: bytes,
        IfNoneMatch: "*",
        ChecksumSHA256: checksum,
        ExpectedBucketOwner: deps.account,
      },
      PutOut,
      { timeoutMs: STOCK_PART_TIMEOUT_MS },
    );
    return { put: { key, what, state: "put", ...(out.VersionId === undefined ? {} : { version: out.VersionId }) } };
  } catch (e) {
    if (!(e instanceof AwsCallError) || (e.httpStatus !== 412 && e.code !== "PreconditionFailed")) throw e;
  }
  const held = await deps.aws.call(
    "s3",
    "HeadObject",
    { Bucket: deps.bucket, Key: key, ChecksumMode: "ENABLED", ExpectedBucketOwner: deps.account },
    HeadOut,
  );
  return { held };
}

/** Put one object at `key`, add-only, with its checksum; a 412 is reuse only when the object there is the same. */
export async function putAt(
  deps: Omit<StockDeps, "read">,
  key: string,
  bytes: Uint8Array,
  what: string,
  proof?: WalkObjectProof,
): Promise<StockedObject> {
  const at = await putOrHead(deps, key, bytes, what, proof);
  if ("put" in at) return at.put;
  const field = at.held.ChecksumSHA256 !== checksumOf(bytes) ? "checksum" : storageFault(at.held);
  if (field !== null) throw tampered(key, field);
  return { key, what, state: "present", ...(at.held.VersionId === undefined ? {} : { version: at.held.VersionId }) };
}

/**
 * Put a release's load manifest, add-only. A release stocked under an earlier signed index keeps the manifest it has,
 * which names that index: `read` fetches it, and `holds` judges the exact bytes its checksum covers. Any other object
 * there is refused as putAt refuses it. `kept` says that the earlier manifest stands.
 */
export async function putLoadManifest(
  deps: Omit<StockDeps, "read">,
  key: string,
  bytes: Uint8Array,
  read: (key: string) => Promise<Uint8Array | null>,
  holds: (held: Uint8Array) => Promise<boolean>,
): Promise<StockedObject & { kept: boolean }> {
  const what = "load manifest";
  const at = await putOrHead(deps, key, bytes, what);
  if ("put" in at) return { ...at.put, kept: false };
  const { VersionId: version, ChecksumSHA256: checksum } = at.held;
  const field = isPinnedS3Version(version) ? storageFault(at.held) : "version";
  if (field !== null || version === undefined) throw tampered(key, field ?? "version");
  const present = { key, what, state: "present", version } as const;
  if (checksum === checksumOf(bytes)) return { ...present, kept: false };
  const held = await read(key);
  if (held === null || held.length > MAX_LOAD_MANIFEST_BYTES || checksumOf(held) !== checksum || !(await holds(held)))
    throw tampered(key, "checksum");
  return { ...present, kept: true };
}

/** A setup offer is also a checksummed, add-only object in release stock. */
export async function stockPairingOffer(
  deps: Omit<StockDeps, "read">,
  instance: string,
  commitment: string,
  bytes: Uint8Array,
  file: "offer" | "draft" = "offer",
): Promise<void> {
  await putAt(deps, pairingKey(instance, commitment, file), bytes, "first-signature offer");
}

/** Whether a release file is stocked: everything but the image layouts, which only a registry delivers. */
export function isStockedFile(release: VerifiedRelease, name: string): boolean {
  const delivery = release.manifest.files[name]?.delivery ?? [];
  return !(delivery.length > 0 && delivery.every((d) => d === "registry"));
}

/** A zip the release delivers by bucket: the code a template loads by version from `releases/<release>/`. */
export function isCodeZip(release: VerifiedRelease, name: string): boolean {
  return name.endsWith(".zip") && (release.manifest.files[name]?.delivery ?? []).includes("bucket");
}

/** The stock manifest's text: release.json, then one line per signature, root and index; sorted, LF-terminated. */
export function stockManifestText(lines: readonly string[]): string {
  return [...lines]
    .sort()
    .map((l) => `${l}\n`)
    .join("");
}

/** Refuses, before anything is put, a signature or a serial the gate could not read back from the write-once manifest. */
function requireStockable(input: Pick<StockInput, "roots" | "indexes" | "sigs">): void {
  const no = (why: string) => new Stop(raiseSetupRefusal("RELEASE_STOCK_INPUT", "APPROVED"), why);
  if (!input.sigs.every((s) => KID.test(s.kid))) throw no("a signature's key id is not a key id");
  if (!input.roots.every((r) => stockSerialOk(r.serial))) throw no("root serial");
  if (!input.indexes.every((i) => stockSerialOk(i.serial))) throw no("index serial");
}

/**
 * Offer a fresh signed index for a release whose stock manifest is already immutable, with the roots after root 1 that
 * prove its signers: the install service refuses an index under a root it cannot prove.
 */
export async function stockIndexOffer(
  deps: Omit<StockDeps, "read">,
  input: Pick<StockInput, "releaseJson" | "indexes" | "sigs"> & Partial<Pick<StockInput, "roots">>,
): Promise<StockedObject> {
  const roots = input.roots ?? [];
  const sigs = input.sigs.filter((s) => s.file === "index.txt" || (s.file === "root" && roots.length > 0));
  if (
    input.indexes.length === 0 ||
    !sigs.some((s) => s.file === "index.txt") ||
    input.indexes.length + roots.length + sigs.length + 1 > MAX_STOCK_LINES
  )
    throw new Stop(raiseSetupRefusal("RELEASE_STOCK_INPUT", "APPROVED"), "no bounded signed index chain");
  requireStockable({ roots, indexes: input.indexes, sigs });
  const lines = [`json sha256:${sha256(input.releaseJson).toString("hex")}`];
  for (const [kind, list] of [
    ["root", roots],
    ["index", input.indexes],
  ] as const) {
    for (const r of list) {
      const stocked = await putOne(deps, r.bytes, `${kind} ${r.serial}`);
      lines.push(`${kind} ${r.serial} sha256:${stocked.key.slice(7)}`);
    }
  }
  for (const s of sigs) {
    const stocked = await putOne(deps, s.bytes, s.file === "root" ? "root signature" : "index signature");
    lines.push(`sig ${s.file} ${s.kid} sha256:${stocked.key.slice(7)}`);
  }
  const bytes = new TextEncoder().encode(stockManifestText(lines));
  return putAt(deps, `stock/index/${sha256(bytes).toString("hex")}.txt`, bytes, "index offer");
}

export async function stockObjects(deps: StockDeps, input: StockInput): Promise<StockResult> {
  try {
    const { release } = input;
    if (sha256(input.releaseText).toString("hex") !== release.release_sha256) {
      throw new Stop(raiseSetupRefusal("RELEASE_FILE_CHANGED", "APPROVED"), "release.txt");
    }
    requireStockable(input);
    const stocked: StockedObject[] = [];
    const proof = (key: string, digest: string, receipt = false): WalkObjectProof | undefined =>
      deps.walk && {
        operation: receipt ? "A03:receipt" : "A03:stock",
        Bucket: deps.walk.bucket,
        Key: deps.walk.keys.has(key) ? key : "",
        Sha256: digest,
      };
    const putRelease = (bytes: Uint8Array, what: string) => putOne(deps, bytes, what, proof);
    // Every release file but the image layouts, each re-read and held to its signed line before the put.
    for (const line of release.text.files) {
      if (!isStockedFile(release, line.name)) continue;
      const bytes = deps.read(line.name);
      if (bytes === null || bytes.length !== line.bytes || sha256(bytes).toString("hex") !== line.sha256) {
        throw new Stop(raiseSetupRefusal("RELEASE_FILE_CHANGED", "APPROVED"), line.name);
      }
      const object = await putRelease(bytes, line.name);
      if (line.name === "wardensec-gate.zip") {
        const issue = input.checkGateZipVersion?.(object.version);
        if (issue != null) throw new Stop(raiseSetupRefusal("GATE_ZIP_VERSION_UNSIGNABLE", "APPROVED"), issue);
      }
      stocked.push(object);
    }
    stocked.push(await putRelease(input.releaseText, "release.txt"));
    stocked.push(await putRelease(input.releaseJson, "release.json"));

    const lines: string[] = [`json sha256:${sha256(input.releaseJson).toString("hex")}`];
    for (const s of input.sigs) {
      const o = await putRelease(s.bytes, `sig ${s.file} ${s.kid}`);
      stocked.push(o);
      lines.push(`sig ${s.file} ${s.kid} sha256:${o.key.slice(7)}`);
    }
    for (const [kind, list] of [
      ["root", input.roots],
      ["index", input.indexes],
    ] as const) {
      for (const r of list) {
        const o = await putRelease(r.bytes, `${kind} ${r.serial}`);
        stocked.push(o);
        lines.push(`${kind} ${r.serial} sha256:${o.key.slice(7)}`);
      }
    }
    // The zips at releases/<release>/<zip>, each with the version S3 gave it, and the record of those versions.
    const entries: CodeEntry[] = [];
    for (const line of release.text.files) {
      if (!isCodeZip(release, line.name)) continue;
      const bytes = deps.read(line.name);
      if (bytes === null || bytes.length !== line.bytes || sha256(bytes).toString("hex") !== line.sha256) {
        throw new Stop(raiseSetupRefusal("RELEASE_FILE_CHANGED", "APPROVED"), line.name);
      }
      const zip = proof(releaseCodeKey(release.text.release, line.name), line.sha256);
      const o = await putAt(deps, releaseCodeKey(release.text.release, line.name), bytes, `code ${line.name}`, zip);
      // A bucket without versioning answers no version (or "null"): nothing could pin the code, so nothing is recorded.
      if (o.version === undefined || !codeVersionOk(line.name, o.version)) {
        throw new Stop(
          raiseSetupRefusal("RELEASE_STOCK_INPUT", "APPROVED"),
          `${o.key} has no S3 object version a template can pin`,
        );
      }
      stocked.push(o);
      entries.push({ zip: line.name, sha256: line.sha256, version: o.version });
    }
    const codeBytes = new TextEncoder().encode(codeRecordText(entries));
    const record = proof(codeRecordKey(release.release_sha256), sha256(codeBytes).toString("hex"), true);
    const code = await putAt(deps, codeRecordKey(release.release_sha256), codeBytes, "code record", record);
    stocked.push(code);

    const text = stockManifestText(lines);
    const bytes = new TextEncoder().encode(text);
    const loaded = proof(stockKey(release.release_sha256), sha256(bytes).toString("hex"), true);
    const m = await putAt(deps, stockKey(release.release_sha256), bytes, "load manifest", loaded);
    stocked.push(m);
    return {
      ok: true,
      stocked,
      manifest: { key: m.key, sha256: sha256(bytes).toString("hex"), text },
      code: { key: code.key, entries },
    };
  } catch (e) {
    if (e instanceof Stop) return { ok: false, code: e.code, detail: e.detail, exit: EXIT_TAMPERED };
    throw e;
  }
}
