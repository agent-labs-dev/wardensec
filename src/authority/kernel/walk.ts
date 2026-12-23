// The classification step of a fold (steps 3 and 4).
//
// The reader lists every version in the authority bucket and every object in the mailbox, fetches the oldest version
// of each key, and hands both lists here. This file decides, for each object, whether it is a candidate record, a
// stray or evidence of tampering. It reads no clock and judges no signature: what a candidate means is the fold's.
//
//   - A hub key that does not match ^r/\d{12}\.json$, a multipart ETag, a storage class other than STANDARD, a size
//     over the 256 KiB cap, or bytes that are not a v2 envelope at that key: a stray, except for the exact write-once genesis claim. Strays are listed, never walked.
//   - A hub key with more than one version or with a delete marker: tampered. The oldest version is read; every
//     other version and every delete marker is listed.
//   - A conforming hub key whose oldest version could not be fetched: unfetchable, which degrades the fold. An
//     unreadable mailbox object degrades it too: a restraint record nobody can read is not silently lost.
//   - More than 100,000 hub versions or 2,000 mailbox objects: a flood, which degrades the fold before anything is
//     read.
//   - A list the reader could not take at all (null): unread, which degrades the fold.
//
// Interference: the LastModified of every hub stray, every extra version and every delete marker. Only a party that
// controls the hub can create those. Mailbox strays are listed but are not interference: the mailbox lives in the
// Witness account, outside the hub, and a keeper's drop there must not be able to delay every lock.
//
// Every object's key, version id and ETag are attacker-controlled text. They are carried as data in the result for
// the ledger page and are never a label, a code or a format. Nothing here throws for any input a reader can produce.
//
// This file imports only sibling kernel files.

import { GENESIS_CLAIM_KEY, isGenesisClaim } from "./genesis-claim.js";
import {
  type AuthorityRecord,
  MAX_GENESIS_RECORD_BYTES,
  parseEnvelope,
  recordKey,
  type StrayReason,
  seqOfKey,
} from "./record.js";

/** The most versions a fold reads from the authority bucket, and the most objects from the mailbox. */
export const MAX_HUB_VERSIONS = 100_000;
export const MAX_MAILBOX_OBJECTS = 2_000;

/** One entry of `ListObjectVersions` on the authority bucket, with the bytes the reader fetched for it. */
export interface HubVersion {
  readonly key: string;
  readonly version_id: string;
  /** S3 LastModified, epoch milliseconds. */
  readonly lm: number;
  readonly delete_marker: boolean;
  readonly size: number;
  readonly etag: string;
  readonly storage_class: string;
  /** The object's bytes; null when it was not fetched (not the oldest version) or GetObject failed. */
  readonly bytes: Uint8Array | null;
}

/** One object in the mailbox, with its bytes, or null when GetObject failed. */
export interface MailboxObject {
  readonly key: string;
  readonly version_id: string;
  readonly lm: number;
  readonly size: number;
  readonly etag: string;
  readonly storage_class: string;
  readonly bytes: Uint8Array | null;
}

export type WalkStrayReason = StrayReason | "multipart" | "storage_class" | "invalid_claim";

export interface Stray {
  readonly source: "hub" | "mailbox";
  readonly key: string;
  readonly version_id: string;
  readonly lm: number;
  readonly reason: WalkStrayReason;
}

export interface Tampered {
  readonly key: string;
  readonly version_id: string;
  readonly lm: number;
  readonly reason: "extra_version" | "delete_marker";
}

/** A candidate record: a v2 envelope at a conforming key (hub) or in the mailbox, with its raw bytes. */
export interface Candidate {
  readonly source: "hub" | "mailbox";
  /** The position the key names (hub); null for the mailbox. */
  readonly seq: number | null;
  readonly key: string;
  readonly version_id: string;
  readonly lm: number;
  readonly raw: Uint8Array;
  readonly record: AuthorityRecord;
}

export type WalkDegraded = "unread" | "flood" | "unfetchable";

export interface Walk {
  /** Hub candidates by position, lowest first. When the hub walk stops at an unfetchable key, only those before it. */
  readonly hub: readonly Candidate[];
  /** Mailbox candidates by LastModified, then key. */
  readonly mailbox: readonly Candidate[];
  readonly strays: readonly Stray[];
  readonly tampered: readonly Tampered[];
  readonly interference_ms: readonly number[];
  /** Why the fold is degraded, or null. */
  readonly degraded: WalkDegraded | null;
  /** The conforming key whose record could not be fetched, when degraded is "unfetchable". */
  readonly unfetchable_seq: number | null;
}

const MULTIPART_ETAG = /-\d+"?$/;

function isMs(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

export function byLmThenId(a: { lm: number; version_id: string }, b: { lm: number; version_id: string }): number {
  if (a.lm !== b.lm) return a.lm - b.lm;
  return a.version_id < b.version_id ? -1 : a.version_id > b.version_id ? 1 : 0;
}

function emptyWalk(degraded: WalkDegraded): Walk {
  return Object.freeze({
    hub: Object.freeze([]),
    mailbox: Object.freeze([]),
    strays: Object.freeze([]),
    tampered: Object.freeze([]),
    interference_ms: Object.freeze([]),
    degraded,
    unfetchable_seq: null,
  });
}

/** The stray reason an object's listing alone decides, before its bytes are read (the reader skips its fetch). */
export function listingStray(o: { etag: string; storage_class: string; size: number }): WalkStrayReason | null {
  if (MULTIPART_ETAG.test(str(o.etag))) return "multipart";
  if (o.storage_class !== "STANDARD") return "storage_class";
  if (!isMs(o.size) || o.size > MAX_GENESIS_RECORD_BYTES) return "too_large";
  return null;
}

/** Classifies the listed objects. `hub` or `mailbox` is null when that list could not be taken. */
export function walkObjects(
  hub: readonly HubVersion[] | null,
  mailbox: readonly MailboxObject[] | null,
  capped = false,
): Walk {
  if (capped === true) return emptyWalk("flood");
  if (hub === null || mailbox === null || !Array.isArray(hub) || !Array.isArray(mailbox)) return emptyWalk("unread");
  if (hub.length > MAX_HUB_VERSIONS || mailbox.length > MAX_MAILBOX_OBJECTS) return emptyWalk("flood");

  const strays: Stray[] = [];
  const tampered: Tampered[] = [];
  const interference: number[] = [];
  let degraded: WalkDegraded | null = null;

  // Hub: group versions by key.
  const byKey = new Map<string, HubVersion[]>();
  for (const v of hub) {
    if (v === null || typeof v !== "object" || !isMs(v.lm)) return emptyWalk("unread");
    const key = str(v.key);
    const list = byKey.get(key);
    if (list === undefined) byKey.set(key, [v]);
    else list.push(v);
  }
  const hubCandidates: Candidate[] = [];
  let unfetchable: number | null = null;
  for (const [key, versions] of byKey) {
    const sorted = [...versions].sort((a, b) => byLmThenId(a, { lm: b.lm, version_id: str(b.version_id) }));
    const oldest = sorted.find((v) => v.delete_marker !== true);
    const seq = seqOfKey(key);
    const claim = key === GENESIS_CLAIM_KEY;
    const known = seq !== null || claim;
    for (const v of sorted) {
      if (known && v === oldest) continue;
      const at = { key, version_id: str(v.version_id), lm: v.lm };
      if (v.delete_marker === true || known) {
        tampered.push({ ...at, reason: v.delete_marker === true ? "delete_marker" : "extra_version" });
      } else {
        strays.push({ ...at, source: "hub", reason: "bad_key" });
      }
      interference.push(v.lm);
    }
    const v = oldest;
    if (!known || v === undefined) continue;
    const listed = listingStray(v) ?? (claim && !isGenesisClaim(v, byKey.has(recordKey(0))) ? "invalid_claim" : null);
    if (listed !== null) {
      strays.push({ source: "hub", key, version_id: str(v.version_id), lm: v.lm, reason: listed });
      interference.push(v.lm);
      continue;
    }
    if (seq === null) continue; // The claim is never a chain position.
    if (!(v.bytes instanceof Uint8Array)) {
      if (unfetchable === null || seq < unfetchable) unfetchable = seq;
      continue;
    }
    const env = parseEnvelope(v.bytes, { source: "hub", key });
    if (!env.ok) {
      strays.push({ source: "hub", key, version_id: str(v.version_id), lm: v.lm, reason: env.stray });
      interference.push(v.lm);
      continue;
    }
    hubCandidates.push({
      source: "hub",
      seq,
      key,
      version_id: str(v.version_id),
      lm: v.lm,
      raw: v.bytes,
      record: env.record,
    });
  }
  hubCandidates.sort((a, b) => (a.seq as number) - (b.seq as number));
  let hubWalk = hubCandidates;
  if (unfetchable !== null) {
    degraded = "unfetchable";
    const stop = unfetchable;
    hubWalk = hubCandidates.filter((c) => (c.seq as number) < stop);
  }

  // Mailbox.
  const mailboxCandidates: Candidate[] = [];
  for (const o of mailbox) {
    if (o === null || typeof o !== "object" || !isMs(o.lm)) return emptyWalk("unread");
    const key = str(o.key);
    const version_id = str(o.version_id);
    const listed = listingStray(o);
    if (listed !== null) {
      strays.push({ source: "mailbox", key, version_id, lm: o.lm, reason: listed });
      continue;
    }
    if (!(o.bytes instanceof Uint8Array)) {
      degraded = degraded ?? "unfetchable";
      continue;
    }
    const env = parseEnvelope(o.bytes, { source: "mailbox" });
    if (!env.ok) {
      strays.push({ source: "mailbox", key, version_id, lm: o.lm, reason: env.stray });
      continue;
    }
    mailboxCandidates.push({
      source: "mailbox",
      seq: null,
      key,
      version_id,
      lm: o.lm,
      raw: o.bytes,
      record: env.record,
    });
  }
  mailboxCandidates.sort((a, b) => (a.lm !== b.lm ? a.lm - b.lm : a.key < b.key ? -1 : a.key > b.key ? 1 : 0));

  return Object.freeze({
    hub: Object.freeze(hubWalk),
    mailbox: Object.freeze(mailboxCandidates),
    strays: Object.freeze(strays),
    tampered: Object.freeze(tampered),
    interference_ms: Object.freeze(interference),
    degraded,
    unfetchable_seq: unfetchable,
  });
}
