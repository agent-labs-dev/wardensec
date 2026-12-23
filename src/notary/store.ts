// What the notary reads and the one write it makes (steps 2 and 5).
//
// Every invocation lists the authority bucket afresh. The bytes of each record are kept in memory by key and version
// id, so a warm function fetches only what is new; the cache is a speed-up and never trusted, because the listing that
// decides what exists is always fresh. The mailbox is listed and read the same way (cache by key and ETag), the hub
// role's two commitment tags are read with iam:ListRoleTags, and the newest Witness checkpoint is read when a
// checkpoint location is configured.
//
// A read that fails is not an error here: it is `null` (or "unread" for the tags), which the fold turns into a
// degraded state, so the notary refuses rather than writes on a partial view. Each failed read is also kept as a miss:
// which read, and the AWS error code (or "other"), so the refusal line names it. The record is written with
// If-None-Match: * and a SHA-256 checksum. Position zero also takes the genesis claim and names SSE-S3 explicitly.
//
// Every key, version id and ETag here is text someone else chose. It is carried as data into the kernel and is never
// logged. This file imports only the kernel, src/awslite and node: builtins.

import { type EvidenceGap, evidenceGap, retryEvidence, unreadEvidence } from "../authority/evidence.js";
import type { RunFacts } from "../authority/kernel/caps.js";
import type { FoldInput, FoldTrust } from "../authority/kernel/fold.js";
import type { Commitments } from "../authority/kernel/genesis.js";
import { A17_READBACK_TAG } from "../authority/kernel/genesiscarry.js";
import { readErrorCode } from "../authority/kernel/read.js";
import { MAX_GENESIS_RECORD_BYTES, recordKey, seqOfKey } from "../authority/kernel/record.js";
import { parseStrict } from "../authority/kernel/strictjson.js";
import {
  byLmThenId,
  type HubVersion,
  MAX_HUB_VERSIONS,
  MAX_MAILBOX_OBJECTS,
  type MailboxObject,
} from "../authority/kernel/walk.js";
import type { CounterMark } from "../authority/kernel/webauthn.js";
import type { SignedCheckpoint } from "../authority/kernel/witness.js";
import { RUN_FACTS_PAGE_SIZE, type RunLedgerPort, readRunFactsOrNone } from "../authority/run-facts.js";
import { collectPages } from "../awslite/protocol.js";
import type { DeleteMarker, ListedObject, ObjectVersion, S3Client } from "../awslite/s3.js";
import type { retirementS3 } from "../awslite/s3-retirement.js";
import type { IamClient } from "../awslite/svc/iam.js";
import type { LogsClient } from "../awslite/svc/logs.js";
import { doorRecordOf } from "./door-address.js";
import { claimGenesis } from "./genesis-claim.js";

export const GENESIS_COMMITMENT_TAG = "wardensec:genesis-commitment";
export const RECOVERY_COMMITMENT_TAG = "wardensec:recovery-commitment";

const LIST_PAGE = 1000;
const MULTIPART_ETAG = /-\d+"?$/;
const CHECKPOINT_MAX_BYTES = 64 * 1024;

export const READ_MISSES = Object.freeze([
  "hub_list",
  "hub_get",
  "mailbox_list",
  "mailbox_get",
  "tags",
  "checkpoint",
  "store",
  "release_facts",
  // the record's own write
  "store_put",
] as const);
export type ReadMissRead = (typeof READ_MISSES)[number];

/** One read that failed: which, and its error code (readErrorCode), or "other". */
export interface ReadMiss {
  readonly read: ReadMissRead;
  readonly code: string;
}

export interface LedgerRead {
  readonly hub: readonly HubVersion[] | null;
  readonly mailbox: readonly MailboxObject[] | null;
  readonly commitments: Commitments;
  readonly checkpoint: SignedCheckpoint | null;
  /** The run facts read from the run ledger, as every folder reads them; null or absent when not read. */
  readonly run_facts?: RunFacts | null;
  /** Optional cross-ledger counter floors (e.g. Defend's per-credential maximums). */
  readonly counter_floors?: ReadonlyMap<string, CounterMark>;
  /** The reads that failed, in the order they were made; absent when none did. */
  readonly misses?: readonly ReadMiss[];
  readonly evidence_gaps?: readonly EvidenceGap[];
  readonly checkpoint_key?: string;
}

/** "written": the key was free and now holds the record. "taken": another object got the key first (412 or 409). */
export type PutOutcome = "written" | "taken";

export interface NotaryStore {
  read(): Promise<LedgerRead>;
  /** Throws when S3 answers anything but a write or a lost race. */
  put(key: string, bytes: Uint8Array): Promise<PutOutcome>;
  /**
   * A door address, write-once under `door/` of the release bucket (src/notary/door-address.ts). Absent when the
   * notary is given no door bucket. Throws as `put` does.
   */
  putDoor?(key: string, bytes: Uint8Array): Promise<PutOutcome>;
}

export interface StoreConfig {
  readonly bucket: string;
  /** The mailbox bucket, or null when this install has none. */
  readonly mailbox: string | null;
  /** The hub role whose tags carry the genesis and recovery commitments. */
  readonly hub_role: string;
  /** Where the Witness writes its checkpoints, or null when the notary is not given that read. */
  readonly checkpoint: { readonly bucket: string; readonly prefix: string } | null;
  /** The run ledger's log group the run facts are read from, or null when not given (absent, read as null). */
  readonly ledger_group?: string | null;
  /** The install's instance id, which names the run streams. */
  readonly instance_id?: string;
  /** The release bucket whose `door/` prefix the notary alone writes; null or absent, it stores no address. */
  readonly door_bucket?: string | null;
}

/** The run ledger over the package-free CloudWatch Logs client: streams oldest first, each one's first event. */
export function notaryRunLedger(
  logs: Pick<LogsClient, "describeLogStreams" | "getLogEvents">,
  group: string,
): RunLedgerPort {
  return {
    async streams(prefix, token) {
      const page = await logs.describeLogStreams(
        group,
        { logStreamNamePrefix: prefix, orderBy: "LogStreamName", descending: false, limit: RUN_FACTS_PAGE_SIZE },
        token,
      );
      return { names: page.items.map((x) => x.logStreamName), next: page.next };
    },
    async first(stream) {
      const page = await logs.getLogEvents(group, stream, { startFromHead: true, limit: 1 }, null);
      const ev = page.events[0];
      return ev === undefined ? null : { message: ev.message, ingested_at: ev.ingestionTime };
    },
  };
}

function fetchable(o: { etag: string; storageClass: string; size: number }): boolean {
  return o.storageClass === "STANDARD" && !MULTIPART_ETAG.test(o.etag) && o.size <= MAX_GENESIS_RECORD_BYTES;
}

export function awsStore(
  s3: S3Client,
  iam: Pick<IamClient, "listRoleTags">,
  cfg: StoreConfig,
  logs?: Pick<LogsClient, "describeLogStreams" | "getLogEvents">,
  genesisWriter?: Pick<ReturnType<typeof retirementS3>, "putGenesis">,
): NotaryStore {
  const group = cfg.ledger_group ?? null;
  const doorBucket = cfg.door_bucket ?? null;
  const runs =
    logs === undefined || group === null || cfg.instance_id === undefined
      ? null
      : { port: notaryRunLedger(logs, group), instance_id: cfg.instance_id };
  const hubCache = new Map<string, { readonly version_id: string; readonly bytes: Uint8Array }>();
  const mailCache = new Map<
    string,
    { readonly etag: string; readonly version_id: string; readonly bytes: Uint8Array }
  >();

  type Miss = (read: ReadMissRead, e: unknown) => void;

  async function bytesOf(bucket: string, key: string, onError: (e: unknown) => void, versionId?: string) {
    try {
      const o = await s3.getObject(bucket, key, { versionId, maxBytes: MAX_GENESIS_RECORD_BYTES });
      return { bytes: new Uint8Array(o.body), version_id: o.versionId ?? "null" };
    } catch (e) {
      onError(e);
      return null;
    }
  }

  async function readHub(miss: Miss): Promise<readonly HubVersion[] | null> {
    let entries: readonly (ObjectVersion | DeleteMarker)[];
    try {
      entries = await s3.listAllVersions(cfg.bucket, null, {
        maxPages: Math.ceil((MAX_HUB_VERSIONS + 1) / LIST_PAGE) + 1,
        maxEntries: MAX_HUB_VERSIONS + 1,
      });
    } catch (e) {
      miss("hub_list", e);
      return null;
    }
    // Fetch the same version the fold selects, including ties at S3's timestamp resolution.
    const order = (e: ObjectVersion) => ({ lm: e.lastModified.getTime(), version_id: e.versionId });
    const oldest = new Map<string, ObjectVersion>();
    for (const e of entries) {
      if (e.kind !== "version") continue;
      const prior = oldest.get(e.key);
      if (prior === undefined || byLmThenId(order(e), order(prior)) < 0) oldest.set(e.key, e);
    }
    const out: HubVersion[] = [];
    for (const e of entries) {
      if (e.kind === "delete_marker") {
        out.push({
          key: e.key,
          version_id: e.versionId,
          lm: e.lastModified.getTime(),
          delete_marker: true,
          size: 0,
          etag: "",
          storage_class: "STANDARD",
          bytes: null,
        });
        continue;
      }
      let bytes: Uint8Array | null = null;
      if (oldest.get(e.key) === e && seqOfKey(e.key) !== null && fetchable(e)) {
        const hit = hubCache.get(e.key);
        if (hit !== undefined && hit.version_id === e.versionId) bytes = hit.bytes;
        else {
          const got = await bytesOf(cfg.bucket, e.key, (x) => miss("hub_get", x), e.versionId);
          if (got !== null) {
            bytes = got.bytes;
            hubCache.set(e.key, { version_id: e.versionId, bytes });
          }
        }
      }
      out.push({
        key: e.key,
        version_id: e.versionId,
        lm: e.lastModified.getTime(),
        delete_marker: false,
        size: e.size,
        etag: e.etag,
        storage_class: e.storageClass,
        bytes,
      });
    }
    return out;
  }

  async function listAll(bucket: string, prefix: string | undefined, maxItems: number): Promise<ListedObject[]> {
    return await collectPages(
      async (token) => {
        const page = await retryEvidence(() =>
          s3.listObjects(bucket, {
            prefix,
            continuationToken: token ?? undefined,
            maxKeys: LIST_PAGE,
          }),
        );
        return { items: page.entries, next: page.nextContinuationToken };
      },
      { maxPages: Math.ceil(maxItems / LIST_PAGE) + 1, maxItems },
    );
  }

  async function readMailbox(miss: Miss): Promise<readonly MailboxObject[] | null> {
    if (cfg.mailbox === null) return [];
    const bucket = cfg.mailbox;
    let listed: ListedObject[];
    try {
      listed = await listAll(bucket, undefined, MAX_MAILBOX_OBJECTS + 1);
    } catch (e) {
      miss("mailbox_list", e);
      return null;
    }
    // A flood is the walk's to name; nothing past the cap is fetched.
    if (listed.length > MAX_MAILBOX_OBJECTS) {
      return listed.map((o) => ({ ...mailboxEntry(o, "null"), bytes: null }));
    }
    const out: MailboxObject[] = [];
    for (const o of listed) {
      let bytes: Uint8Array | null = null;
      let versionId = "null";
      if (fetchable(o)) {
        const hit = mailCache.get(o.key);
        if (hit !== undefined && hit.etag === o.etag) ({ bytes, version_id: versionId } = hit);
        else {
          const got = await bytesOf(bucket, o.key, (x) => miss("mailbox_get", x));
          if (got !== null) {
            ({ bytes, version_id: versionId } = got);
            mailCache.set(o.key, { etag: o.etag, version_id: versionId, bytes: got.bytes });
          }
        }
      }
      out.push({ ...mailboxEntry(o, versionId), bytes });
    }
    return out;
  }

  async function readCommitments(miss: Miss): Promise<Commitments> {
    try {
      const tags = await collectPages((token) => iam.listRoleTags(cfg.hub_role, token), {
        maxPages: 5,
        maxItems: 50,
      });
      const value = (k: string): string | null => tags.find((t) => t.key === k)?.value ?? null;
      return {
        genesis: value(GENESIS_COMMITMENT_TAG),
        recovery: value(RECOVERY_COMMITMENT_TAG),
        a17_readback: value(A17_READBACK_TAG),
      };
    } catch (e) {
      miss("tags", e);
      return { genesis: "unread", recovery: "unread", a17_readback: "unread" };
    }
  }

  // The newest checkpoint: the greatest key under the prefix (checkpoint keys are timestamps). Anything that is not a
  // `{body, signature}` pair of strings is no checkpoint; the kernel verifies the signature.
  async function readCheckpoint(
    miss: Miss,
    gaps: EvidenceGap[],
  ): Promise<{ value: SignedCheckpoint | null; key?: string }> {
    if (cfg.checkpoint === null) return { value: null };
    const { bucket, prefix } = cfg.checkpoint;
    let key = prefix;
    try {
      const listed = await listAll(bucket, prefix, 10_000);
      let newest: ListedObject | null = null;
      for (const o of listed) if (newest === null || o.key > newest.key) newest = o;
      if (newest === null) return { value: null };
      key = newest.key;
      if (newest.size > CHECKPOINT_MAX_BYTES) throw new Error("checkpoint exceeded its byte limit");
      const value = await retryEvidence(async () => {
        const o = await s3.getObject(bucket, key, { maxBytes: CHECKPOINT_MAX_BYTES });
        const parsed = parseStrict(new TextDecoder("utf-8", { fatal: true }).decode(o.body));
        if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value))
          throw new Error("unread checkpoint");
        const { body, signature } = parsed.value as { readonly [k: string]: unknown };
        if (typeof body !== "string" || typeof signature !== "string" || Object.keys(parsed.value).length !== 2)
          throw new Error("unread checkpoint");
        return { body, signature };
      });
      return { value, key };
    } catch (e) {
      miss("checkpoint", e);
      gaps.push(evidenceGap("checkpoint", key));
      return { value: null };
    }
  }

  return {
    async read() {
      // The run facts are read beside the ledger and never fail the read (run-facts.ts).
      const facts = runs === null ? null : readRunFactsOrNone(runs.port, runs.instance_id);
      const misses: ReadMiss[] = [];
      const miss: Miss = (read, e) => {
        misses.push({ read, code: readErrorCode(e) });
      };
      const hub = await readHub(miss);
      const mailbox = await readMailbox(miss);
      const commitments = await readCommitments(miss);
      const evidence: EvidenceGap[] = [];
      const invalid = [...(hub ?? []), ...(mailbox ?? [])].find((row) => !Number.isSafeInteger(row.lm) || row.lm < 0);
      if (invalid) evidence.push(evidenceGap("record listing", invalid.key));
      const checkpoint = await readCheckpoint(miss, evidence);
      const run_facts = facts === null ? null : await facts;
      if (facts !== null && run_facts === null && group !== null) evidence.push(evidenceGap("run history", group));
      return {
        hub,
        mailbox,
        commitments,
        checkpoint: checkpoint.value,
        ...(checkpoint.key === undefined ? {} : { checkpoint_key: checkpoint.key }),
        ...(evidence.length === 0 ? {} : { evidence_gaps: evidence }),
        ...(run_facts === null ? {} : { run_facts }),
        ...(misses.length === 0 ? {} : { misses }),
      };
    },
    async put(key, bytes) {
      if (key === recordKey(0)) {
        if (genesisWriter === undefined) throw new Error("the genesis writer is unavailable");
        if ((await claimGenesis(s3, cfg.bucket, "genesis")) !== "genesis") return "taken";
        // The bucket refuses position zero from a previous notary version that did not acquire the claim.
        return genesisWriter.putGenesis(cfg.bucket, key, bytes);
      }
      const r = await s3.putObjectIfAbsent(cfg.bucket, key, bytes, { contentType: "application/json" });
      return r.ok ? "written" : "taken";
    },
    ...(doorBucket === null
      ? {}
      : {
          async putDoor(key: string, bytes: Uint8Array): Promise<PutOutcome> {
            if (doorRecordOf(key) === null) throw new RangeError("a sign-in is written under door/ only");
            const r = await s3.putObjectIfAbsent(doorBucket, key, bytes, { contentType: "application/json" });
            return r.ok ? "written" : "taken";
          },
        }),
  };
}

/** What the notary knows of itself, beside what it read, for the fold. */
export interface FoldFacts {
  readonly bucket: string;
  readonly generation: number;
  /** The account the function runs in, from the ARN Lambda invoked it by. */
  readonly sts_account_id: string;
  readonly trust: FoldTrust;
}

/** The fold's input from one read of the ledger. */
export function foldInputOf(read: LedgerRead, facts: FoldFacts): FoldInput {
  return unreadEvidence(
    {
      hub: read.hub,
      mailbox: read.mailbox,
      trust: facts.trust,
      sts_account_id: facts.sts_account_id,
      commitments: read.commitments,
      bucket: { name: facts.bucket, generation: facts.generation },
      checkpoint: read.checkpoint,
      ...(read.run_facts === undefined || read.run_facts === null ? {} : { run_facts: read.run_facts }),
      ...(read.counter_floors === undefined || read.counter_floors.size === 0
        ? {}
        : { counter_floors: read.counter_floors }),
    },
    read.evidence_gaps ?? [],
  );
}

function mailboxEntry(o: ListedObject, versionId: string): Omit<MailboxObject, "bytes"> {
  return {
    key: o.key,
    version_id: versionId,
    lm: o.lastModified.getTime(),
    size: o.size,
    etag: o.etag,
    storage_class: o.storageClass,
  };
}
