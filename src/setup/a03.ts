import { createHash } from "node:crypto";
import { z } from "zod";
import { isAccessDenied, isNotFound } from "../install/aws.js";
import { AwsCallError, type AwsCaller, callAllListed, failedWith } from "../install/aws-call.js";
import { releaseObjectKey } from "../install/contract.js";
import { releaseCommand } from "../release/command.js";
import { digestOf, ImageIntegrityError } from "../release/image-graph.js";
import { imageRepository, usesInstallImage } from "../release/image-source.js";
import { codeRecordKey, MAX_STOCK_LINES, releaseCodeKey, stockKey } from "../release/stock.js";
import { readTar } from "../release/tar.js";
import type { VerifiedRelease } from "../release/verify.js";
import { STOCK_ROW } from "./act.js";
import type { LocalRelease } from "./gate-client.js";
import { formatSetupRefusal, raiseSetupRefusal } from "./refusal.js";
import { type BlobSource, readStockedImage, stockImage } from "./registry.js";
import type { ReleaseDirBytes } from "./release-dir.js";
import { isCodeZip, isStockedFile, type StockResult, stockObjects } from "./stock.js";
import type { ActResult } from "./verify.js";

// A03: stock the verified release add-only at its content addresses, the manifest at stock/<release_sha256>.txt, and
// each zip at releases/<release>/<zip>, versions in stock/<release_sha256>.code.txt. Only the installer may put.

/** The release directory as A03 reads it: the verified release, its files, and the bytes it was verified from. */
export interface ReleaseDirPort {
  readonly release: LocalRelease;
  readonly bytes: ReleaseDirBytes;
}

const HeadOut = z.object({ ChecksumSHA256: z.string().optional() });

/** R0c, A03's verifier: the stock manifest of this release is in the base's release bucket. */
export async function readStockRow(
  aws: AwsCaller,
  at:
    | {
        bucket: string;
        account: string;
        releaseSha256: string;
        manifestSha256?: string;
        image?: { installId: string; signed: LocalRelease["verified"]["text"]["image"] };
      }
    | { unread: string },
  now: Date,
): Promise<ActResult> {
  const observedAt = now.toISOString();
  if ("unread" in at) {
    return {
      id: STOCK_ROW,
      status: "waiting",
      summary: `${STOCK_ROW} has nothing to read: ${at.unread}.`,
      evidence: [],
      observedAt,
      retryAfterSec: 300,
    };
  }
  const key = stockKey(at.releaseSha256);
  try {
    const head = await aws.call(
      "s3",
      "HeadObject",
      { Bucket: at.bucket, Key: key, ChecksumMode: "ENABLED", ExpectedBucketOwner: at.account },
      HeadOut,
    );
    if (
      at.manifestSha256 !== undefined &&
      head.ChecksumSHA256 !== Buffer.from(at.manifestSha256, "hex").toString("base64")
    ) {
      return {
        id: STOCK_ROW,
        status: "needs_you",
        summary: "The stored release manifest checksum differs from the signed stock prepared by A03.",
        evidence: [],
        observedAt,
      };
    }
    if (at.image !== undefined) {
      try {
        await readStockedImage({ aws, account: at.account, installId: at.image.installId }, at.image.signed);
      } catch {
        return {
          id: STOCK_ROW,
          status: "needs_you",
          summary: formatSetupRefusal(
            "RELEASE_IMAGE_MISSING",
            "APPROVED",
            "the install repository could not be verified. Run A03 again.",
          ),
          evidence: [],
          observedAt,
        };
      }
    }
    return {
      id: STOCK_ROW,
      status: "done",
      summary:
        at.image === undefined
          ? `${key} is loaded in ${at.bucket}.`
          : `${key} is loaded and the signed image is verified in the install repository. Runtime pull is read at R11.`,
      evidence: [],
      observedAt,
    };
  } catch (e) {
    // Without s3:ListBucket a missing key is 403, as is another owner's bucket: either way A03 is next.
    const missing =
      e instanceof AwsCallError && (e.httpStatus === 404 || e.code === "NotFound" || e.code === "NoSuchKey");
    const denied =
      e instanceof AwsCallError && (e.httpStatus === 403 || e.code === "Forbidden" || e.code === "AccessDenied");
    if (missing || denied) {
      return {
        id: STOCK_ROW,
        status: "needs_you",
        summary: `${key} is not in ${at.bucket} yet${denied ? " as far as this session can see" : ""}: A03 puts it.`,
        evidence: [],
        observedAt,
      };
    }
    return {
      id: STOCK_ROW,
      status: "waiting",
      summary: `${STOCK_ROW} could not read ${at.bucket}${e instanceof AwsCallError ? `: ${e.service}:${e.action} ${failedWith(e)}` : ""}. Nothing is claimed.`,
      evidence: [],
      observedAt,
      retryAfterSec: 300,
    };
  }
}

export function a03Lines(out: StockResult, release?: VerifiedRelease): string[] {
  if (!out.ok) {
    return [
      `A03 stopped: ${out.code} ${out.detail}.`,
      ...(out.code === "RELEASE_OBJECT_TAMPERED"
        ? ["An object at that key is not the release's; nothing replaces it. Exit 65."]
        : []),
    ];
  }
  const put = out.stocked.filter((s) => s.state === "put").length;
  const n = out.stocked.length;
  return [
    `A03 is done: ${n} objects, ${put} put and ${n - put} already there and the same.`,
    ...(release === undefined ? [] : [a03Reconciled(n, release)]),
    `The load manifest is ${out.manifest.key}.`,
    `${out.code.entries.length} zip${out.code.entries.length === 1 ? "" : "s"} by S3 object version under releases/, recorded at ${out.code.key}; the hub loads its functions' code from there.`,
  ];
}

// The prompt counts the release's files; the result counts objects. One sentence says how the two numbers meet.
function a03Reconciled(objects: number, release: VerifiedRelease): string {
  const files = release.text.files.length;
  const stocked = release.text.files.filter((line) => isStockedFile(release, line.name)).length;
  const layouts = files - stocked;
  const which =
    layouts === 0
      ? `all ${files} release files`
      : `${stocked} of the ${files} release files (the other ${layouts} are image layout files, which a registry takes, not the bucket)`;
  return `Those ${objects} objects are ${which} and ${objects - stocked} records A03 writes beside them: release.txt and release.json, the signatures, root and index records, each code zip again under releases/ at its own S3 version, the code record and the load manifest.`;
}

/** Why A03 cannot stock this directory, or null: before genesis the gate loads a release only under a stocked index. */
export function a03Unready(dir: ReleaseDirPort): string | null {
  return dir.bytes.indexes.length === 0 || !dir.bytes.sigs.some((s) => s.file === "index.txt")
    ? `the release directory holds no signed index.txt for the install service. Run ${releaseCommand("setup", undefined, [], dir.release.verified.text.release)} to store the index beside the release, then run A03 again`
    : null;
}

/** The newest index the gate stored in the release bucket (`index/<serial>.txt`), or null before any. */
export type StoredIndex = { serial: number; sha256: string | null; root: number | null } | null;

const STORED_KEY = /^index\/(\d{8})\.txt$/;
const Listed = z.object({ Contents: z.array(z.object({ Key: z.string().optional() })).optional() });

/** The root an index names and the hash of the one before it, from its own bytes; null for a line that is not there. */
function linkOf(bytes: Uint8Array): { root: number | null; prev: string | null } {
  const text = Buffer.from(bytes).toString("latin1");
  const root = /^root ([1-9][0-9]{0,8})$/m.exec(text)?.[1];
  return { root: root === undefined ? null : Number(root), prev: /^prev ([0-9a-f]{64})$/m.exec(text)?.[1] ?? null };
}

/** The gate's newest `index/<serial>.txt`, hashed as stored, and its root; null for a fresh install. */
export async function readStoredIndex(
  aws: AwsCaller,
  bucket: string,
  account: string,
): Promise<{ ok: true; stored: StoredIndex } | { ok: false; unread: string }> {
  let keys: string[];
  try {
    const listed = await callAllListed(
      aws,
      "s3",
      "ListObjectsV2",
      { Bucket: bucket, Prefix: "index/", ExpectedBucketOwner: account },
      Listed,
      "Contents",
    );
    keys = (listed.Contents ?? []).flatMap((c) => (c.Key === undefined ? [] : [c.Key]));
  } catch (e) {
    if (isNotFound(e, "NoSuchBucket")) return { ok: true, stored: null };
    return {
      ok: false,
      unread: `listing the indexes the install service stored in ${bucket} ${isAccessDenied(e) ? "was refused" : "failed"}`,
    };
  }
  const serials = keys.flatMap((k) => STORED_KEY.exec(k)?.[1] ?? []).map(Number);
  if (serials.length === 0) return { ok: true, stored: null };
  const serial = Math.max(...serials);
  const key = `index/${String(serial).padStart(8, "0")}.txt`;
  try {
    const got = await aws.call(
      "s3",
      "GetObject",
      { Bucket: bucket, Key: key, ExpectedBucketOwner: account },
      z.object({ Body: z.unknown() }),
    );
    const body = got.Body as { transformToByteArray?: () => Promise<Uint8Array> } | null | undefined;
    const bytes = typeof body?.transformToByteArray === "function" ? await body.transformToByteArray() : null;
    return {
      ok: true,
      stored:
        bytes === null
          ? { serial, sha256: null, root: null }
          : { serial, sha256: createHash("sha256").update(bytes).digest("hex"), root: linkOf(bytes).root },
    };
  } catch (e) {
    // An older base cannot read index/: the serial still finds a gap.
    if (isAccessDenied(e)) return { ok: true, stored: { serial, sha256: null, root: null } };
    return { ok: false, unread: `reading ${bucket}/${key} failed` };
  }
}

const serialOf = (s: StoredIndex) => (s === null ? null : s.serial);
const span = (a: number, b: number) =>
  a === b ? `index ${a}` : b === a + 1 ? `indexes ${a} and ${b}` : `indexes ${a} to ${b}`;

const inWords = (words: readonly string[]) =>
  words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`;

/** Exactly these serials in words: three or more in a row as a range, every other one by its number. */
export function indexNames(serials: readonly number[]): string {
  const runs: number[][] = [];
  for (const n of [...serials].sort((a, b) => a - b)) {
    const last = runs.at(-1);
    if (last?.at(-1) === n - 1) last.push(n);
    else runs.push([n]);
  }
  const parts: string[] = [];
  let singles: number[] = [];
  const name = () => {
    if (singles.length > 0) parts.push(`${singles.length === 1 ? "index" : "indexes"} ${inWords(singles.map(String))}`);
    singles = [];
  };
  for (const run of runs) {
    if (run.length < 3) singles.push(...run);
    else {
      name();
      parts.push(span(run[0] as number, run.at(-1) as number));
    }
  }
  name();
  return inWords(parts);
}

/** The first carried index the gate has not stored, and the reset of its own root that it extends an older index by. */
function firstNew(dir: ReleaseDirPort, stored: number) {
  const next = dir.bytes.indexes.find((i) => i.serial > stored);
  const { root, prev } = next === undefined ? { root: null, prev: null } : linkOf(next.bytes);
  return { next, prev, reset: dir.bytes.resets?.find((r) => r.root === root && r.sha256 === prev) };
}

type Carried = ReleaseDirPort["bytes"]["indexes"][number];
const isTarget = (i: Carried, reset: { serial: number; sha256: string }) =>
  i.serial === reset.serial && createHash("sha256").update(i.bytes).digest("hex") === reset.sha256;

/**
 * The release's own index and the carried ones above `stored`, with their signatures and the roots they name. When the
 * first of them follows a reset past the stored one, the index it goes back to comes too: the gate checks one against
 * the other, and may never have held it.
 */
export function a03Indexes(
  dir: ReleaseDirPort,
  stored: number | null,
): Pick<ReleaseDirBytes, "sigs" | "indexes" | "roots"> {
  const all = dir.bytes.indexes;
  const own = all.at(-1);
  const { reset } = stored === null ? { reset: undefined } : firstNew(dir, stored);
  const keep = all.filter(
    (i) => i === own || (stored !== null && (i.serial > stored || (reset !== undefined && isTarget(i, reset)))),
  );
  const dropped = all.filter((i) => !keep.includes(i)).flatMap((i) => i.sigs ?? []);
  const isDropped = (b: Uint8Array) => dropped.some((d) => Buffer.from(d).equals(b));
  return {
    indexes: keep,
    roots: dir.bytes.roots,
    sigs: dir.bytes.sigs.filter((s) => s.file !== "index.txt" || !isDropped(s.bytes)),
  };
}

/** Why the carried run cannot link `stored` to the release's index, or null. */
export function a03Gap(dir: ReleaseDirPort, stored: StoredIndex): string | null {
  const all = dir.bytes.indexes;
  const own = all.at(-1);
  if (stored === null || own === undefined || stored.serial >= own.serial) return null;
  const { next = own, prev, reset } = firstNew(dir, stored.serial);
  const release = dir.release.verified.text.release;
  const bundle = `Run ${releaseCommand("bundle", "fetch", [], release)} to get the whole index log, then follow the pinned setup command printed by the fetch and run A03`;
  // What `next` extends: the serial before it, or the index a reset under a verified root goes back to.
  const from = reset?.serial ?? next.serial - 1;
  if (from > stored.serial) {
    const oldest = all[0]?.serial ?? own.serial;
    const back = oldest === own.serial ? `index ${own.serial} alone` : `indexes back to ${oldest}`;
    const missing = span(stored.serial + 1, from);
    return `this install stored index ${stored.serial}; the release directory carries ${back}; ${missing} ${from === stored.serial + 1 ? "is" : "are"} missing. ${bundle}`;
  }
  // An install stored at the target itself sets nothing aside, so nothing is spent and it holds the bytes.
  if (reset !== undefined && !(stored.serial === reset.serial && stored.sha256 === reset.sha256)) {
    const back = `the release directory's index ${next.serial} goes back to index ${reset.serial} (${reset.sha256.slice(0, 12)}) by a signed root's reset`;
    if (stored.root === null) {
      return `${back}, and setup could not read the index ${stored.serial} this install stored to tell whether that reset was already used. Update the base, which lets setup read it, then run A03 again`;
    }
    if (stored.root >= reset.root) {
      return `${back}, and this install already stored index ${stored.serial} under root ${stored.root}, which spends that reset, so the install service would refuse it at A06. Do not adopt it; run \`${releaseCommand("verify", undefined, ["<bundle dir or .wdb>"], release)}\` on it and contact support`;
    }
    // The gate checks `next` against the target's own bytes, and may never have held them.
    if (!all.some((i) => isTarget(i, reset))) return `${back}, and the directory does not carry that index. ${bundle}`;
  }
  if (stored.sha256 !== null && prev !== stored.sha256 && reset === undefined) {
    return `the release directory's index ${next.serial} does not follow the index ${stored.serial} this install stored (${stored.sha256.slice(0, 12)}); its history is forked from this install's, so the install service would refuse it at A06. Fetching again gives the same history: do not adopt it; run \`${releaseCommand("verify", undefined, ["<bundle dir or .wdb>"], release)}\` on it and contact support`;
  }
  return null;
}

/**
 * Every object A03 puts, by key, in stockObjects' order, from the verified release directory alone: what `setup show`
 * prints and what an approval by hash binds. Nothing here reads or writes AWS.
 */
export function a03Plan(
  dir: ReleaseDirPort,
  bucket: string,
  stored: StoredIndex = null,
  installId?: string,
):
  | {
      ok: true;
      changes: {
        bucket: string;
        objects: { key: string; what: string }[];
        image?: { repository: string; index: string };
      };
      lines: string[];
    }
  | {
      ok: false;
      unread: string;
    } {
  const unready = a03Unready(dir) ?? a03Gap(dir, stored);
  if (unready !== null) return { ok: false, unread: unready };
  const stocked = a03Indexes(dir, serialOf(stored));
  const manifest = 1 + stocked.sigs.length + dir.bytes.roots.length + stocked.indexes.length;
  if (manifest > MAX_STOCK_LINES) {
    return {
      ok: false,
      unread: `stocking ${stocked.indexes.length} indexes takes a load manifest of ${manifest} lines, past the install service's ${MAX_STOCK_LINES}; adopt an older release first, then this one`,
    };
  }
  const release = dir.release.verified;
  let image: { repository: string; index: string } | undefined;
  if (usesInstallImage(release.text)) {
    if ((installId === undefined || !/^[a-z2-7]{8}$/.test(installId)) && bucket !== "")
      return { ok: false, unread: "the base stack's InstallId is unread" };
    image = {
      repository: installId === undefined ? "wardensec/<InstallId>/wardensec" : imageRepository(installId),
      index: release.text.image.index,
    };
  }
  const bothPlatforms = Object.keys(release.text.image.platforms).length === 2;
  const hex = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
  const objects: { key: string; what: string }[] = [];
  try {
    for (const line of release.text.files) {
      if (isStockedFile(release, line.name)) objects.push({ key: releaseObjectKey(line.sha256), what: line.name });
    }
    objects.push({ key: releaseObjectKey(hex(dir.bytes.text)), what: "release.txt" });
    objects.push({ key: releaseObjectKey(hex(dir.bytes.json)), what: "release.json" });
    for (const s of stocked.sigs) objects.push({ key: releaseObjectKey(hex(s.bytes)), what: `sig ${s.file} ${s.kid}` });
    // The root chain after root 1, add-only like the rest: the gate and the advisories fetch verify the stocked release
    // from the root built into their own code through these (stock.roots, `sig root`), root 1 itself never among them.
    for (const r of dir.bytes.roots) objects.push({ key: releaseObjectKey(hex(r.bytes)), what: `root ${r.serial}` });
    for (const i of stocked.indexes) objects.push({ key: releaseObjectKey(hex(i.bytes)), what: `index ${i.serial}` });
    for (const line of release.text.files) {
      if (isCodeZip(release, line.name)) {
        objects.push({ key: releaseCodeKey(release.text.release, line.name), what: `code ${line.name}` });
      }
    }
    objects.push({ key: codeRecordKey(release.release_sha256), what: "code record" });
    objects.push({ key: stockKey(release.release_sha256), what: "load manifest" });
  } catch (e) {
    return { ok: false, unread: e instanceof Error ? e.message : "the release directory names a key S3 cannot take" };
  }
  return {
    ok: true,
    changes: { bucket, objects, ...(image === undefined ? {} : { image }) },
    lines: [
      ...a03IndexLine(stocked, stored),
      ...(image === undefined
        ? []
        : [
            `A03 verifies ${bothPlatforms ? "both signed OCI layouts" : "the signed image layout"} and imports ${image.repository}@${image.index} into your account before it puts the load manifest.`,
          ]),
      `A03 puts these ${objects.length} objects into ${bucket} with your own session, each add-only with its checksum and`,
      "the bucket's owner checked; an object already at a key is kept only when it is the same object:",
      ...objects.map((o) => `  ${o.key}  ${o.what}`),
    ],
  };
}

function a03IndexLine(stocked: Pick<ReleaseDirBytes, "indexes">, stored: StoredIndex): string[] {
  if (stored === null || stocked.indexes.length === 0) return [];
  // A reset leaves out the serials it sets aside, so the serials are named as selected, never as first to last.
  return [`A03 stocks ${indexNames(stocked.indexes.map((i) => i.serial))} (this install stored ${stored.serial}).`];
}

/** Read the signed index and both layout files again before any registry write. */
export function imageSourceOf(release: LocalRelease): BlobSource {
  function signedFile(name: string): Uint8Array {
    const line = release.verified.text.files.find((f) => f.name === name);
    const bytes = release.read(name);
    if (bytes === null) throw new ImageIntegrityError(`${name}: missing from the verified release directory`);
    if (line === undefined || bytes.length !== line.bytes || digestOf(bytes) !== `sha256:${line.sha256}`) {
      throw new ImageIntegrityError(`${name}: bytes differ from the signed release`);
    }
    return bytes;
  }
  const image = release.verified.text.image;
  const blobs = new Map([[image.index, signedFile("image-index.json")]]);
  for (const [platform, signed] of Object.entries(image.platforms)) {
    const file = `image-${platform.replace("/", "-")}.oci.tar`;
    const bytes = signedFile(file);
    const layout = new Map<string, Uint8Array>();
    for (const entry of readTar(Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength), { view: true })) {
      const match = /^blobs\/sha256\/([0-9a-f]{64})$/.exec(entry.path);
      if (match === null) continue;
      const digest = `sha256:${match[1]}`;
      if (entry.type !== "file" || layout.has(digest)) throw new ImageIntegrityError(`${file}: invalid OCI blob entry`);
      layout.set(digest, entry.data);
    }
    if (!layout.has(signed.manifest)) throw new ImageIntegrityError(`${file}: signed platform manifest is absent`);
    for (const [digest, blob] of layout) blobs.set(digest, blob);
  }
  return { blob: (digest) => blobs.get(digest) ?? null };
}

/** The caller verifies the plan ID or an existing approval before authorizing this step. */
export async function walkA03(d: {
  aws: AwsCaller;
  dir: ReleaseDirPort;
  /** readStoredIndex's answer; null for a fresh install. */
  stored?: StoredIndex;
  bucket: string;
  account: string;
  installId?: string | undefined;
  verifyStock?: boolean;
  checkGateZipVersion?(version: string | undefined): string | null;
  walk?: { readonly bucket: string; readonly keys: ReadonlySet<string> };
  ask(step: "A03"): Promise<string>;
  say(lines: readonly string[]): void;
}): Promise<StockResult | null> {
  const unready = a03Unready(d.dir) ?? a03Gap(d.dir, d.stored ?? null);
  if (unready !== null) {
    d.say([`A03 cannot start: ${unready}. Nothing was put.`]);
    return null;
  }
  const stocked = a03Indexes(d.dir, serialOf(d.stored ?? null));
  const release = d.dir.release.verified;
  const useLocal = usesInstallImage(release.text);
  if (useLocal && (d.installId === undefined || !/^[a-z2-7]{8}$/.test(d.installId))) {
    d.say(["A03 stopped: RELEASE_IMAGE_MISSING. The base stack's InstallId is unread."]);
    return null;
  }
  const files = release.text.files.length;
  const bothPlatforms = Object.keys(release.text.image.platforms).length === 2;
  d.say([
    "",
    `A03 loads ${files} release files, signatures and the load manifest into ${d.bucket}, add-only.`,
    ...a03IndexLine(stocked, d.stored ?? null),
    ...(useLocal
      ? [
          `A03 also imports ${bothPlatforms ? "both verified image platforms" : "the verified image"} into ${imageRepository(d.installId as string)}.`,
        ]
      : []),
  ]);
  if ((await d.ask("A03")) !== "A03") {
    d.say(["Nothing was put. A03 stopped."]);
    return null;
  }
  if (useLocal && d.installId !== undefined) {
    try {
      const source = imageSourceOf(d.dir.release);
      const imported = await stockImage({ aws: d.aws, account: d.account, installId: d.installId, source }, release);
      if (!imported.ok) {
        const out = {
          ok: false,
          code: raiseSetupRefusal("RELEASE_IMAGE_INTEGRITY", "APPROVED"),
          detail: imported.detail,
          exit: 65,
        } as const;
        d.say(a03Lines(out));
        return out;
      }
      d.say([`Verified the signed image in ${imageRepository(d.installId)}. Runtime pull has not been observed.`]);
    } catch (e) {
      const code = e instanceof AwsCallError ? "RELEASE_IMAGE_MISSING" : "RELEASE_IMAGE_INTEGRITY";
      const detail =
        e instanceof AwsCallError
          ? `ECR ${e.action} ${failedWith(e)}; check the install-owned repository and retry A03 with Wardensec-Installer`
          : e instanceof Error
            ? e.message
            : "the OCI layouts could not be read";
      const out = { ok: false, code, detail, exit: 65 } as const;
      d.say(a03Lines(out));
      return out;
    }
  }
  try {
    const out = await stockObjects(
      {
        aws: d.aws,
        account: d.account,
        bucket: d.bucket,
        read: (n) => d.dir.release.read(n),
        ...(d.walk === undefined ? {} : { walk: d.walk }),
      },
      {
        release: d.dir.release.verified,
        releaseText: d.dir.bytes.text,
        releaseJson: d.dir.bytes.json,
        sigs: stocked.sigs,
        roots: d.dir.bytes.roots,
        indexes: stocked.indexes,
        ...(d.checkGateZipVersion === undefined ? {} : { checkGateZipVersion: d.checkGateZipVersion }),
      },
    );
    if (out.ok && d.verifyStock && d.installId !== undefined) {
      const row = await readStockRow(
        d.aws,
        {
          bucket: d.bucket,
          account: d.account,
          releaseSha256: release.release_sha256,
          manifestSha256: out.manifest.sha256,
          image: { installId: d.installId, signed: release.text.image },
        },
        new Date(),
      );
      if (row.status !== "done") {
        d.say([row.summary]);
        return null;
      }
    }
    d.say(a03Lines(out, release));
    return out;
  } catch (e) {
    if (e instanceof AwsCallError && e.code === "AccessDenied") {
      d.say([
        "A03 stopped: S3 refused the put. Only a Wardensec-Installer session may load the release bucket; start setup again with that session.",
      ]);
      return null;
    }
    throw e;
  }
}
