import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import type { Now } from "../authority/kernel/clock.js";
import { fold } from "../authority/kernel/fold.js";
import type { HubSource } from "../authority/kernel/read.js";
import type { S3Client } from "../awslite/s3.js";
import { type ReleaseStore, verifyStocked } from "../gate/release-load.js";
import { releaseObjectKey } from "../install/contract.js";
import { authorityManifests, type authorityReader } from "./apply.js";

const sha256 = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
export function ledgerSource(s3: S3Client, bucket: string): HubSource {
  return {
    async listVersions(after) {
      const [keyMarker, versionIdMarker] = after === null ? [] : (JSON.parse(after) as [string, string]);
      const page = await s3.listObjectVersions(bucket, { keyMarker, versionIdMarker });
      if (page.truncated && page.nextKeyMarker === null) throw new Error("authority listing did not settle");
      return {
        objects: page.entries.map((entry) => ({
          key: entry.key,
          version_id: entry.versionId,
          lm: entry.lastModified.getTime(),
          size: entry.kind === "version" ? entry.size : 0,
          etag: entry.kind === "version" ? entry.etag : "",
          storage_class: entry.kind === "version" ? entry.storageClass : "",
          delete_marker: entry.kind === "delete_marker",
        })),
        next: page.truncated ? JSON.stringify([page.nextKeyMarker, page.nextVersionIdMarker ?? ""]) : null,
      };
    },
    async getObject(key, versionId, maxBytes) {
      const object = await s3.getObject(bucket, key, { versionId, maxBytes });
      return {
        bytes: object.body,
        retention: { mode: object.objectLockMode, retain_until_ms: object.objectLockRetainUntil?.getTime() ?? null },
      };
    },
  };
}

// Cache only hash-checked objects used by signature verification. Each fold independently
// reads its authority manifests, including those required by a carried generation.
export function releaseContent(read: (key: string) => Promise<Buffer | null>) {
  const content = new Map<string, Buffer>();
  let left = 32 * 1024 * 1024;
  return async (key: string) => {
    const found = content.get(key);
    if (found) return found;
    const body = await read(key);
    if (body && body.length <= left && /^sha256\/[0-9a-f]{64}$/.test(key) && releaseObjectKey(sha256(body)) === key) {
      content.set(key, body);
      left -= body.length;
    }
    return body;
  };
}

export function ledgerReader(
  store: Pick<ReleaseStore, "get">,
  root: Uint8Array,
  generations: ReturnType<typeof authorityReader>,
  parameters: () => Promise<Parameters<typeof generations.read>[0]>,
  clock: () => Promise<Now>,
) {
  // The signed history and the founding parameter manifest use the same verified release.
  // This map is local to one invocation and one built-in root. Index decisions are never cached.
  const verifiedStock = new Map<string, Extract<Awaited<ReturnType<typeof verifyStocked>>, { ok: true }>>();
  async function stocked(hash: string) {
    const known = verifiedStock.get(hash);
    if (known) return known;
    const checked = await verifyStocked(store, hash, root);
    if (checked.ok && verifiedStock.size < 256) verifiedStock.set(hash, checked);
    return checked;
  }
  async function loadLedger() {
    const input = await generations.read(await parameters());
    const { release: foundingRelease, hashes } = await authorityManifests(input, async (hash) => {
      const checked = await stocked(hash);
      if (!checked.ok) throw new Error("founding release is unread");
      return checked.release.manifest.params_sha256;
    });
    const manifests = new Map<string, Uint8Array>();
    for (const digest of hashes) {
      const bytes = await store.get(releaseObjectKey(digest));
      if (bytes !== null && sha256(bytes) === digest) manifests.set(digest, bytes);
    }
    const now = await clock();
    const loaded = {
      ...input,
      trust: { ...input.trust, ...(foundingRelease ? { release: foundingRelease } : {}), manifests },
    };
    const ledger = generations.verified(loaded, now);
    let state: ReturnType<typeof fold> | undefined;
    return { ...ledger, folded: () => (state ??= fold(ledger.input, ledger.now)) };
  }

  // Share exactly one fresh observation across the release, quorum and expiry checks of
  // one authorization. No snapshot survives into a later signing or transport check.
  const observation = new AsyncLocalStorage<Awaited<ReturnType<typeof loadLedger>>>();
  const readLedger = () => Promise.resolve(observation.getStore() ?? loadLedger());
  async function verifyOnce(verify: () => Promise<boolean>) {
    const ledger = await loadLedger();
    return (await observation.run(ledger, verify)) ? ledger : null;
  }
  return { readLedger, verifyOnce, stocked };
}
