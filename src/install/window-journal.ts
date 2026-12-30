import { randomUUID } from "node:crypto";
import { canon } from "../authority/kernel/canon.js";
import { parseStrict } from "../authority/kernel/strictjson.js";
import { AwsError } from "../awslite/http.js";
import { readStoredVersion, writeStoredVersion } from "../state/stored-version.js";
import {
  type Journal as CloseJournal,
  closeJournalBytes,
  decodeCloseJournal,
  windowCloseDigest,
} from "./window-close-wire.js";
import { iamReservation } from "./window-context.js";

export const WINDOW_JOURNAL_KEY = "deploy-window.json";
export const WINDOW_PROTOCOL = "1";
export const RECOVERY_PAGE = "wardensec:window:journal-recovery-page";
export const SWEEP_PAGE_RECEIPT = "wardensec:window:unconfirmed";
// The gate can run for up to 900 seconds. Allow for clock skew and S3's second-resolution LastModified.
const SWEEP_PAGE_TAKEOVER_MS = (900 + CLOCK_SKEW_SECONDS + 1) * 1000;
const MAX_SWEEP_PAGE_ATTEMPT = 2 ** 30;
const SWEEP_PAGE_MARKER = Buffer.from("v1");

/** The least server-dated distance between the two complete empty reads that release the last marker. */

import {
  CLOCK_SKEW_SECONDS,
  definiteIamRefusal,
  FROZEN_WINDOW,
  LEASE_TTL_SECONDS,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WindowDiagnostic,
  WindowJournalHold,
  WindowSettling,
  WindowUnconfirmed,
} from "./deploy-window.js";

type Write = {
  actor: string;
  action: "attach" | "detach" | "tag" | "untag";
  target: string;
  at: number;
  senderProtocol?: 2;
  tags?: Readonly<Record<string, string>>;
};
type Journal = {
  protocol: 1;
  revision: string;
  frozen: string | null;
  pending: Write | null;
  lastWrite: number;
  emptyAt: number | null;
  serverSample?: true;
  freezeInventory?: string;
};
const uuid = (v: unknown): v is string =>
  typeof v === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
const epoch = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const object = (v: unknown, keys: readonly string[], optional: readonly string[] = []): v is Record<string, unknown> =>
  v !== null &&
  typeof v === "object" &&
  !Array.isArray(v) &&
  Object.keys(v).every((k) => keys.includes(k) || optional.includes(k)) &&
  keys.every((k) => Object.hasOwn(v, k));
function writeRecord(v: unknown): v is Write {
  return (
    object(v, ["actor", "action", "at", "target"], ["senderProtocol", "tags"]) &&
    (v.senderProtocol === undefined || v.senderProtocol === 2) &&
    (v.tags === undefined ||
      (v.action === "tag" &&
        typeof v.target === "string" &&
        object(v.tags, v.target.split(",")) &&
        Object.values(v.tags).every((value) => typeof value === "string" && value.length <= 256))) &&
    typeof v.actor === "string" &&
    v.actor.length > 0 &&
    v.actor.length <= 160 &&
    (v.action === "attach" || v.action === "detach" || v.action === "tag" || v.action === "untag") &&
    typeof v.target === "string" &&
    v.target.length > 0 &&
    v.target.length <= 2048 &&
    epoch(v.at)
  );
}
/** The stale-receipt removal's reservation: an untag of the sweep's receipt alone, by setup's clear. */
export const RECEIPT_CLEAR_ACTOR = "setup-clear-stale-window";
export const isReceiptClear = (p: Write | null | undefined): boolean =>
  p?.actor === RECEIPT_CLEAR_ACTOR && p.action === "untag" && p.target === SWEEP_PAGE_RECEIPT;
/** Until this time the removal may still be sent: no sweep writes the receipt and nothing settles the reservation. */
export const receiptClearDeadline = (p: Pick<Write, "at">) => p.at + (LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS) * 1000;
function journalState(v: unknown): Journal {
  if (
    !object(
      v,
      ["protocol", "revision", "frozen", "pending", "lastWrite", "emptyAt"],
      ["serverSample", "freezeInventory"],
    ) ||
    v.protocol !== 1 ||
    !uuid(v.revision) ||
    (v.frozen !== null && !uuid(v.frozen)) ||
    !epoch(v.lastWrite) ||
    (v.pending !== null && (!writeRecord(v.pending) || v.frozen !== null || v.pending.at > v.lastWrite)) ||
    (v.emptyAt !== null && (!epoch(v.emptyAt) || v.pending !== null)) ||
    ("serverSample" in v && (v.serverSample !== true || v.pending !== null)) ||
    ("freezeInventory" in v &&
      (v.frozen === null || typeof v.freezeInventory !== "string" || !/^[a-f0-9]{64}$/.test(v.freezeInventory)))
  )
    throw new WindowJournalHold("The deployment journal contains conflicting evidence. Its markers were retained.");
  return {
    protocol: 1,
    revision: v.revision,
    frozen: v.frozen,
    pending: v.pending,
    lastWrite: v.lastWrite,
    emptyAt: v.emptyAt,
    ...(v.serverSample === true ? { serverSample: true } : {}),
    ...(typeof v.freezeInventory === "string" ? { freezeInventory: v.freezeInventory } : {}),
  };
}
// Older gates validate the four reservation fields exactly and treat the target as opaque.
// Keep the envelope in that field so their scheduled cleanup can still inspect a pending write.
function decodeState(value: unknown): Journal {
  const state = journalState(value);
  const pending = state.pending;
  if (!pending?.target.startsWith("v2:")) return state;
  const decoded = parseStrict(pending.target.slice(3));
  if (
    !decoded.ok ||
    !object(decoded.value, ["senderProtocol", "target"], ["tags"]) ||
    decoded.value.senderProtocol !== 2
  )
    throw new WindowJournalHold("Unreadable deployment reservation.");
  return journalState({ ...state, pending: { ...pending, ...decoded.value } });
}

function journalBytes(state: Journal) {
  const pending = state.pending;
  if (!pending?.senderProtocol) return Buffer.from(JSON.stringify(state));
  const { senderProtocol, target, tags, ...fields } = pending;
  const encoded = "v2:" + JSON.stringify({ senderProtocol, target, tags });
  const wire = journalState({ ...state, pending: { ...fields, target: encoded } });
  const bytes = Buffer.from(JSON.stringify(wire));
  if (bytes.length > 4096) throw new WindowJournalHold("The deployment reservation exceeds the journal read limit.");
  return bytes;
}
export class WindowJournalConflict extends WindowDiagnostic {}
/** The journal's own server time was too old to decide a write by. Nothing was written, so the step can run again. */
export class WindowClockStale extends WindowJournalHold {
  constructor() {
    super("The serial deployment journal's server time is stale. Run `warden setup recover --window`.");
  }
}
/** The legacy reader saw an explicit serial protocol discriminator. */
export class SerialWindowJournalFound extends WindowJournalHold {}
export class CloseWindowJournalFound extends WindowJournalHold {}
/** What a write's prepare sees of the state its reservation replaced: a closer's settling release, if one stands. */
export type WindowJournalBefore = {
  readonly emptyAt: number | null;
  readonly serverSample?: true;
  /** The revision the reservation replaced. */
  readonly revision: string;
};
type Snapshot = { state: Journal; etag: string; version: string };
type Stored = { versionId: string | null; etag: string | null };
type Written = ({ ok: true } & Stored) | { ok: false };
export interface WindowJournalStore {
  /** A read S3 did not answer because of its own passing fault. */
  retryableRead?(error: unknown): boolean;
  /** Waits before another attempt, after the numbered one failed. */
  pause?(attempt: number): Promise<void>;
  getObject(
    bucket: string,
    key: string,
    opts: { maxBytes: number; versionId?: string },
  ): Promise<(Stored & { body: Buffer; lastModified: Date | null; date?: unknown }) | null>;
  putObjectIfAbsent(bucket: string, key: string, bytes: Uint8Array): Promise<Written>;
  putObjectIfMatch(bucket: string, key: string, bytes: Uint8Array, etag: string): Promise<Written>;
}

const STORE_ATTEMPTS = 4;
/** 200, 400 and 800 ms: one passing S3 fault never costs a lease, and a lasting one stops within two seconds of waits. */
export const storePause = (attempt: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, 200 * 2 ** (attempt - 1)));

/** One object read, tried again only while the store calls the failure S3's own passing fault. */
export async function steadyRead<T>(
  store: Pick<WindowJournalStore, "retryableRead" | "pause">,
  read: () => Promise<T>,
): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await read();
    } catch (error) {
      if (attempt >= STORE_ATTEMPTS || !store.retryableRead?.(error)) throw error;
      await store.pause?.(attempt);
    }
  }
}

/**
 * One conditional write, tried again after a passing S3 fault. The condition is what makes that safe: it names the
 * version this writer read, so a repeat can never replace another writer's object. A faulted attempt may still have
 * landed, and then the repeat's own condition fails: only this writer's exact bytes under the key prove that, and
 * anything else there, or a read that fails, is never reported as written.
 */
export async function steadyWrite(
  store: Pick<WindowJournalStore, "getObject" | "pause">,
  target: { readonly bucket: string; readonly key: string; readonly bytes: Uint8Array },
  transient: (error: unknown) => boolean,
  send: () => Promise<Written>,
): Promise<Written> {
  let fault: { readonly error: unknown } | undefined;
  for (let attempt = 1; ; attempt++) {
    let result: Written;
    try {
      result = await send();
    } catch (error) {
      if (attempt >= STORE_ATTEMPTS || !transient(error)) throw error;
      fault = { error };
      await store.pause?.(attempt);
      continue;
    }
    if (result.ok || fault === undefined) return result;
    const { error } = fault;
    const { bucket, key, bytes } = target;
    // Another writer's object may be longer than ours: it is a conflict, not an unreadable answer.
    const maxBytes = Math.max(bytes.length, CLOSE_BLOB_LIMIT);
    const held = await store.getObject(bucket, key, { maxBytes }).catch(() => {
      throw error;
    });
    return held?.body.equals(bytes) ? { ok: true, etag: held.etag, versionId: held.versionId } : result;
  }
}

const CLOSE_BLOB_LIMIT = 131_072;

/** Use the same expected-owner, versioned release store as the conditional journal. */
export function closeWindowBlobs(store: WindowJournalStore, bucket: string) {
  // Evidence is addressed by its own SHA-256 and never replaced, so bytes this process read back once are the bytes.
  const verified = new Map<string, Buffer>();
  async function get(digest: string) {
    const held = verified.get(digest);
    if (held) return Buffer.from(held);
    if (!/^[0-9a-f]{64}$/.test(digest)) throw new WindowJournalHold("The window evidence address is invalid.");
    const found = await steadyRead(store, () =>
      store.getObject(bucket, `gate/window-receipts/${digest}`, { maxBytes: CLOSE_BLOB_LIMIT }),
    );
    if (
      !found?.etag ||
      !found.versionId ||
      found.versionId === "null" ||
      found.body.length > CLOSE_BLOB_LIMIT ||
      windowCloseDigest(found.body) !== digest
    )
      throw new WindowJournalHold("The immutable deployment window evidence is missing or unreadable.");
    verified.set(digest, Buffer.from(found.body));
    return found.body;
  }
  async function save(bytes: Uint8Array) {
    if (bytes.length === 0 || bytes.length > CLOSE_BLOB_LIMIT)
      throw new WindowJournalHold("The deployment window evidence exceeds its storage bound.");
    const digest = windowCloseDigest(bytes);
    if (verified.has(digest)) return digest;
    const written = await store.putObjectIfAbsent(bucket, `gate/window-receipts/${digest}`, bytes);
    if (written.ok && (!written.etag || !written.versionId || written.versionId === "null"))
      throw new WindowJournalHold("The deployment window evidence did not receive a version.");
    if (!(await get(digest)).equals(bytes))
      throw new WindowJournalHold("The immutable deployment window evidence did not read back.");
    return digest;
  }
  return { get, save };
}

/** A replacement always has a new revision, including when its logical state returns to idle. */
export function windowJournal(store: WindowJournalStore, bucket: string) {
  if (!/^wardensec-release-\d{12}-[a-z2-7]{8}$/.test(bucket))
    throw new WindowDiagnostic("The release bucket identity is invalid.");
  const key = WINDOW_JOURNAL_KEY;
  async function read(): Promise<(Snapshot & { modified: number | null }) | null> {
    const held = await readStoredVersion(
      async () => {
        try {
          const object = await steadyRead(store, () => store.getObject(bucket, key, { maxBytes: 4096 }));
          if (!object) return null;
          if (!object.etag || !object.versionId || object.versionId === "null")
            throw new WindowDiagnostic("The window journal version is unread.");
          return { ...object, etag: object.etag, versionId: object.versionId };
        } catch (error) {
          if (error instanceof AwsError && error.status === 404 && error.code === "NoSuchKey") return null;
          throw error;
        }
      },
      (object) => {
        const decoded = parseStrict(new TextDecoder("utf-8", { fatal: true }).decode(object.body));
        if (!decoded.ok)
          throw new WindowJournalHold("The deployment journal is unreadable. Its markers were retained.");
        const wire = decoded.value;
        if (
          typeof wire === "object" &&
          wire !== null &&
          "protocol" in wire &&
          (wire.protocol === 2 || wire.protocol === 3)
        )
          throw new SerialWindowJournalFound(
            "The deployment journal contains conflicting evidence. Its markers were retained.",
          );
        return {
          modified: object.lastModified?.getTime() ?? null,
          state: decodeState(decoded.value),
          etag: object.etag,
          version: object.versionId,
        };
      },
    );
    return held.etag === null ? null : held.value;
  }
  async function replace(old: Snapshot | null, data: Omit<Journal, "revision" | "protocol">): Promise<Snapshot> {
    const state = journalState({ ...data, protocol: 1, revision: randomUUID() });
    const body = journalBytes(state);
    const result = await writeStoredVersion(
      old?.etag ?? null,
      () => store.putObjectIfAbsent(bucket, key, body),
      (etag) => store.putObjectIfMatch(bucket, key, body, etag),
    );
    if (!result.ok) throw new WindowJournalConflict("The deployment journal changed during its conditional write.");
    if (!result.versionId || result.versionId === "null" || !result.etag)
      throw new WindowDiagnostic(
        "The window journal changed or its write was unconfirmed. Reconcile the recorded intent before continuing.",
      );
    return { state, version: result.versionId, etag: result.etag };
  }
  const idle = { frozen: null, pending: null, lastWrite: 0, emptyAt: null };
  return {
    /** The installation the journal belongs to, from its bucket's name. */
    install: bucket.slice(-8),
    read,
    /** Keep each page attempt and its outcome in write-once release objects. */
    async reserveSweepPage(receipt: string, now: () => number) {
      if (!uuid(receipt) && !/^[a-f0-9]{16}$/.test(receipt))
        throw new WindowDiagnostic("The deployment window page identity is unread.");
      const prefix = `gate/deploy-window-pages/${receipt}/`;
      const attemptKey = (n: number) => `${prefix}attempt-${n}`;
      const failedKey = (n: number) => `${prefix}failed-${n}`;
      const sentKey = `${prefix}sent`;
      const readPage = (key: string) =>
        store.getObject(bucket, key, { maxBytes: 4096 }).catch((error: unknown) => {
          if (error instanceof AwsError && error.status === 404 && error.code === "NoSuchKey") return null;
          throw error;
        });
      if ((await readPage(sentKey)) !== null) return "sent" as const;

      // Attempts have no gaps. Find the first unused number without listing or reading the whole history.
      let last = 0;
      let next = 1;
      let lastModified: Date | null = null;
      for (; next <= MAX_SWEEP_PAGE_ATTEMPT; next *= 2) {
        const found = await readPage(attemptKey(next));
        if (found === null) break;
        last = next;
        lastModified = found.lastModified;
      }
      if (next > MAX_SWEEP_PAGE_ATTEMPT)
        throw new WindowDiagnostic("The deployment window page has too many recorded attempts.");
      while (next - last > 1) {
        const middle = last + Math.floor((next - last) / 2);
        const found = await readPage(attemptKey(middle));
        if (found === null) next = middle;
        else {
          last = middle;
          lastModified = found.lastModified;
        }
      }
      if (last > 0 && (await readPage(failedKey(last))) === null) {
        const started = lastModified?.getTime();
        if (!epoch(started)) throw new WindowDiagnostic("The deployment window page reservation time is unread.");
        if (!(now() >= started + SWEEP_PAGE_TAKEOVER_MS)) return null;
      }
      if (!(await store.putObjectIfAbsent(bucket, attemptKey(next), SWEEP_PAGE_MARKER)).ok) return null;
      // A successful send could have been recorded while this sweep was finding the next attempt.
      if ((await readPage(sentKey)) !== null) return "sent" as const;
      return async (sent: boolean) => {
        const key = sent ? sentKey : failedKey(next);
        const written = await store.putObjectIfAbsent(bucket, key, SWEEP_PAGE_MARKER);
        if (!written.ok && (await readPage(key)) === null)
          throw new WindowJournalConflict("The deployment window page outcome was unconfirmed.");
      };
    },
    async reconcileReservation(
      snapshot: Snapshot,
      verifyExpiry: (serverTime: number) => void,
      clean: (checkFence: () => Promise<void>) => Promise<void>,
      verifyEmpty: () => Promise<void>,
      sleep: (ms: number) => Promise<void>,
      receipt: (first: number, second: number) => void,
    ) {
      if (!snapshot.state.pending || snapshot.state.frozen) throw new WindowUnconfirmed();
      let fence = await replace(snapshot, snapshot.state);
      const verify = async () => {
        const seen = await read();
        if (!seen || seen.version !== fence.version || seen.etag !== fence.etag || !epoch(seen.modified))
          throw new WindowJournalConflict("Another writer changed the recovery fence.");
        return seen.modified;
      };
      verifyExpiry(await verify());
      const checkFence = async () => {
        await verify();
      };
      await iamReservation.run(checkFence, () => clean(checkFence));
      await verifyEmpty();
      fence = await replace(fence, fence.state);
      const first = await verify();
      await sleep(WINDOW_CLOSURE_SETTLEMENT_MS);
      fence = await replace(fence, fence.state);
      const second = await verify();
      if (second - first < WINDOW_CLOSURE_SETTLEMENT_MS)
        throw new WindowJournalHold("The journal cannot confirm a full settlement.");
      await verifyEmpty();
      receipt(first, second);
      // Queue delivery on the existing gate pager. The previous version retains the reservation and the
      // local receipt identifies both samples. A stopped gate cannot silently discard a pending notification.
      await replace(fence, {
        ...fence.state,
        pending: { actor: "journal-recovery", action: "untag", at: fence.state.lastWrite, target: RECOVERY_PAGE },
      });
    },
    /** Releases the receipt removal's reservation: a server-dated fence, its expiry, the role read, then the release. */
    async settleReceiptClear(
      snapshot: Snapshot,
      verifyExpiry: (serverTime: number) => void,
      verifyRole: () => Promise<void>,
    ) {
      if (!isReceiptClear(snapshot.state.pending) || snapshot.state.frozen) throw new WindowUnconfirmed();
      const fence = await replace(snapshot, snapshot.state);
      const seen = await read();
      if (!seen || seen.version !== fence.version || seen.etag !== fence.etag || !epoch(seen.modified))
        throw new WindowJournalConflict("Another writer changed the recovery fence.");
      verifyExpiry(seen.modified);
      await verifyRole();
      await replace(fence, { ...fence.state, pending: null });
    },
    async acknowledgeRecoveryPage(snapshot: Snapshot) {
      const p = snapshot.state.pending;
      if (p?.target !== RECOVERY_PAGE || p.actor !== "journal-recovery" || p.action !== "untag")
        throw new WindowUnconfirmed();
      await replace(snapshot, { ...snapshot.state, pending: null });
    },
    async initialize() {
      const old = await read();
      if (old?.state.frozen || old?.state.pending)
        throw new WindowJournalHold("Removal or an unresolved write holds the deploy window.");
      if (!old) await replace(null, idle);
    },
    async confirmClosedReceipt(actor: string, key: string, verify: () => Promise<boolean>) {
      const old = await read();
      if (!old || old.state.frozen || !/^wardensec:window:proof:[0-9a-f]{16}$/.test(key)) return false;
      const pending = old.state.pending;
      if (pending && (pending.actor !== actor || pending.action !== "tag" || pending.target !== key)) return false;
      if (!(await verify())) return false;
      if (pending) await replace(old, { ...old.state, pending: null });
      return true;
    },
    async confirmedEmpty(
      now: () => number,
      empty: () => Promise<boolean>,
      release: () => Promise<void>,
      actor: string,
      target: string | (() => string | null),
      observation?: {
        firstVersion?: string;
        firstTime?: number;
        secondTime?: number;
      },
      beforeReserve?: () => void,
      releaseDeadline = Infinity,
    ): Promise<void> {
      const old = await read();
      if (!old) throw new WindowJournalHold("The original deploy-window journal is missing. No marker was released.");
      if (old.state.frozen || old.state.pending)
        throw new WindowDiagnostic("The window journal cannot authorize release.");
      if (observation?.firstVersion && observation.firstVersion !== old.version)
        throw new WindowJournalHold("Another deploy window changed the settlement sample. Its marker was retained.");
      const first = old.state.serverSample ? (old.state.emptyAt ?? old.modified) : null;
      if (old.state.serverSample && !epoch(first)) throw new WindowJournalHold("The first server timestamp is unread.");
      // Only S3 dates the reads. The first is dated by a conditional write made after it, the second by one made before
      // it, so the two reads are at least the dated distance apart however long either side pauses. GET must identify
      // the exact conditional PUT before its LastModified counts; a competing writer forces another complete IAM read.
      const stamp = async (base: Snapshot, emptyAt: number | null) => {
        const sample = await replace(base, { ...old.state, serverSample: true, emptyAt });
        const observed = await read();
        if (
          !observed ||
          observed.version !== sample.version ||
          observed.etag !== sample.etag ||
          observed.state.revision !== sample.state.revision ||
          !epoch(observed.modified)
        )
          throw new WindowJournalHold("The server timestamp of the deployment journal write could not be verified.");
        return { ...observed, modified: observed.modified };
      };
      const stillHeld = async (base: Snapshot) => {
        if (base.state.emptyAt !== null || base.state.serverSample)
          await replace(base, { ...idle, lastWrite: old.state.lastWrite });
        throw new WindowDiagnostic("The deploy role still holds a lease or temporary policy.");
      };
      if (first === null || (observation && !observation.firstVersion)) {
        if (!(await empty())) return stillHeld(old);
        const sampled = await stamp(old, null);
        if (observation) {
          observation.firstVersion = sampled.version;
          observation.firstTime = sampled.modified;
        }
        throw new WindowSettling(now() + WINDOW_CLOSURE_SETTLEMENT_MS);
      }
      const before = await stamp(old, first);
      if (!(await empty())) return stillHeld(before);
      if (observation) {
        observation.firstVersion = before.version;
        observation.secondTime = before.modified;
      }
      const remaining = WINDOW_CLOSURE_SETTLEMENT_MS - (before.modified - first);
      if (remaining > 0) throw new WindowSettling(now() + remaining);
      const releaseTarget = typeof target === "string" ? target : target();
      if (releaseTarget === null) {
        // Every candidate marker changed. End this bracket without reserving an IAM send.
        await replace(before, { ...idle, lastWrite: old.state.lastWrite });
        return;
      }
      beforeReserve?.();
      const at = now();
      const held = await replace(before, {
        ...idle,
        pending: {
          actor,
          action: "untag",
          at,
          target: releaseTarget,
          senderProtocol: 2,
        },
        lastWrite: Math.max(at, old.state.lastWrite),
      });
      const checkRelease = async () => {
        const current = await read();
        if (current?.version !== held.version) throw new WindowJournalConflict("The release reservation changed.");
        if (now() >= Math.min(releaseDeadline, at + LEASE_TTL_SECONDS * 1000))
          throw new WindowJournalHold("The release reservation expired before the IAM send.");
      };
      await checkRelease();
      await iamReservation.run(checkRelease, release);
      await replace(held, { ...held.state, pending: null });
    },
    /**
     * S3's time now, for judging lease expiry: the server date of a conditional rewrite of the unchanged journal, read
     * back by its exact version. Null when the journal is frozen and takes no write. A settlement's first date is kept.
     */
    async serverNow(): Promise<number | null> {
      const old = await read();
      if (!old || old.state.frozen) return null;
      // An IAM write in flight must complete against the version it reserved.
      if (old.state.pending) throw new WindowJournalHold("An IAM write is in flight. Lease expiry is judged later.");
      const emptyAt = old.state.serverSample ? (old.state.emptyAt ?? old.modified) : old.state.emptyAt;
      if (old.state.serverSample && !epoch(emptyAt))
        throw new WindowJournalHold("The first server timestamp is unread.");
      const sample = await replace(old, { ...old.state, emptyAt });
      const observed = await read();
      if (
        !observed ||
        observed.version !== sample.version ||
        observed.etag !== sample.etag ||
        !epoch(observed.modified)
      )
        throw new WindowJournalHold("The server timestamp of the deployment journal write could not be verified.");
      return observed.modified;
    },
    async freeze(intent: string, old: Snapshot | null, inventory: string): Promise<string> {
      if (old?.state.frozen === intent) return old.version;
      if (old?.state.pending) throw new WindowUnconfirmed();
      if (old?.state.frozen) throw new WindowJournalHold("Another removal holds the frozen deployment journal.");
      return (await replace(old, { ...(old?.state ?? idle), frozen: intent, freezeInventory: inventory })).version;
    },
    async write<T>(
      write: Write,
      send: () => Promise<T>,
      prepare?: (before: WindowJournalBefore) => Promise<void>,
      now?: () => number,
    ): Promise<T> {
      // Nothing is sent before the reservation, so a reservation that loses a race is read and tried again.
      const reserve = async (attempt: number): Promise<{ old: Snapshot; reserved: Snapshot }> => {
        const old = await read();
        if (!old) throw new WindowJournalHold("The original deploy-window journal is missing. No IAM write was sent.");
        if (old.state.frozen) throw new WindowJournalHold(FROZEN_WINDOW);
        if (old.state.pending)
          throw new WindowJournalHold("An IAM write is unresolved. The deployment window remains held.");
        try {
          const pending = { ...idle, lastWrite: Math.max(write.at, old.state.lastWrite), pending: write };
          return { old, reserved: await replace(old, pending) };
        } catch (error) {
          if (!(error instanceof WindowJournalConflict) || attempt >= 2) throw error;
          return reserve(attempt + 1);
        }
      };
      const reservation = await reserve(0);
      const old = reservation.old;
      let reserved = reservation.reserved;
      try {
        await prepare?.({
          emptyAt: old.state.emptyAt,
          ...(old.state.serverSample === true ? { serverSample: true as const } : {}),
          revision: old.state.revision,
        });
      } catch (error) {
        await replace(reserved, old.state);
        throw error;
      }
      if (prepare && now) {
        const at = now();
        reserved = await replace(reserved, {
          ...reserved.state,
          pending: { ...write, at },
          lastWrite: Math.max(at, reserved.state.lastWrite),
        });
      }
      let result: T;
      try {
        const checkSend = async () => {
          await prepare?.({
            emptyAt: old.state.emptyAt,
            ...(old.state.serverSample ? { serverSample: true as const } : {}),
            revision: old.state.revision,
          });
          const current = await read();
          if (current?.version !== reserved.version) throw new WindowJournalConflict("The IAM reservation changed.");
          const livePending = current?.state.pending;
          if (
            (isReceiptClear(write) && now && now() >= receiptClearDeadline(write)) ||
            (livePending !== null && isReceiptClear(livePending) && now && now() >= receiptClearDeadline(livePending))
          )
            throw new WindowJournalHold("The stale-tag removal reservation expired before the IAM send.");
          if (
            write.tags &&
            now &&
            Object.entries(write.tags).some(
              ([key, value]) =>
                /^wardensec:window:(admin|gate|retire):/.test(key) &&
                /^\d+$/.test(value) &&
                Number(value) * 1000 > write.at &&
                Number(value) * 1000 <= now(),
            )
          )
            throw new WindowJournalHold("The reserved lease expired before the IAM send.");
        };
        if (write.senderProtocol === 2) {
          await checkSend();
          result = await iamReservation.run(checkSend, send);
        } else result = await send();
      } catch (error) {
        if (definiteIamRefusal(error)) await replace(reserved, { ...reserved.state, pending: null });
        throw error;
      }
      await replace(reserved, { ...reserved.state, pending: null });
      return result;
    },
  };
}

// Protocol 2 lives at the same key, with a separate decoder. A protocol 1 reader cannot authorize a v2 send.
const SERIAL_PHASES = [
  "admitted",
  "opening",
  "active",
  "closing",
  "parked",
  "reopening",
  "sample1",
  "sample2",
  "releasing",
  "released",
  "recovery",
  "frozen",
] as const;
const CLAIM_STATES = ["granted", "submitting", "accepted", "unknown", "terminal", "reconciled"] as const;
const WRITE_STATES = ["reserved", "submitting", "unknown"] as const;
const WRITE_ACTIONS = ["tag", "attach", "detach", "untag"] as const;
type SerialPhase = (typeof SERIAL_PHASES)[number];
export type SerialAction = (typeof WRITE_ACTIONS)[number];
type SerialLease = {
  key: string;
  until: number;
  issued: number;
  firstAttach: number | null;
  parkUntil: number | null;
};
type SerialClaim = {
  id: string;
  target: string;
  arn: string | null;
  request: string;
  state: (typeof CLAIM_STATES)[number];
};
type SerialPending = {
  id: string;
  action: SerialAction;
  payload: string;
  at: number;
  state: (typeof WRITE_STATES)[number];
  attempts: number;
  lastSignedAmzDate: number | null;
};
type SerialSample = { id: string; first: number | null; second: number | null };
export interface SerialStackUpdate {
  readonly stackId: string;
  readonly changeSetId: string;
  readonly token: string;
}
export type SerialBaseUpdateRequest = SerialStackUpdate | { readonly repairArn: string };
export type SerialBaseUpdate = { readonly id: string } & SerialBaseUpdateRequest;
export type SerialRecord = {
  protocol: 2;
  revision: string;
  previous: string | null;
  run: string;
  plan: string;
  scope: string;
  role: string;
  owner: string;
  epoch: string | null;
  transition: string;
  phase: SerialPhase;
  lease: SerialLease | null;
  manifest: string | null;
  claims: readonly SerialClaim[];
  pending: SerialPending | null;
  sample: SerialSample | null;
  frozen: { id: string; inventory: string } | null;
  final: string | null;
  baseUpdate?: SerialBaseUpdate;
  initialVersion?: string;
};
export type SerialBinding = Pick<SerialRecord, "run" | "plan" | "scope" | "role" | "owner">;
export const SERIAL_IAM_WINDOW_MS = 300_000;
export const SERIAL_SAMPLE_GAP_MS = WINDOW_CLOSURE_SETTLEMENT_MS + 1000;

const digest = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const either = <T>(check: (v: unknown) => v is T, v: unknown): v is T | null => v === null || check(v);
const oneOf = <T extends string>(values: readonly T[], v: unknown): v is T =>
  typeof v === "string" && values.some((value) => value === v);
const leaseKey = (v: unknown): v is string =>
  typeof v === "string" && /^wardensec:window:(gate|retire|admin):[a-f0-9]{16}$/.test(v);

function serialLease(v: unknown): v is SerialLease {
  return (
    object(v, ["key", "until", "issued", "firstAttach", "parkUntil"]) &&
    leaseKey(v.key) &&
    epoch(v.until) &&
    epoch(v.issued) &&
    v.issued < v.until &&
    either(epoch, v.firstAttach) &&
    either(epoch, v.parkUntil) &&
    (v.parkUntil === null || v.parkUntil <= v.until)
  );
}
function serialClaim(v: unknown): v is SerialClaim {
  return (
    object(v, ["id", "target", "arn", "request", "state"]) &&
    uuid(v.id) &&
    digest(v.target) &&
    either(digest, v.arn) &&
    digest(v.request) &&
    oneOf(CLAIM_STATES, v.state)
  );
}
function serialPending(v: unknown): v is SerialPending {
  return (
    object(v, ["id", "action", "payload", "at", "state", "attempts", "lastSignedAmzDate"]) &&
    uuid(v.id) &&
    oneOf(WRITE_ACTIONS, v.action) &&
    digest(v.payload) &&
    epoch(v.at) &&
    oneOf(WRITE_STATES, v.state) &&
    epoch(v.attempts) &&
    (v.attempts === 0) === (v.lastSignedAmzDate === null) &&
    either(epoch, v.lastSignedAmzDate) &&
    (v.state === "reserved") === (v.lastSignedAmzDate === null)
  );
}
function serialSample(v: unknown): v is SerialSample {
  return (
    object(v, ["id", "first", "second"]) &&
    uuid(v.id) &&
    either(epoch, v.first) &&
    either(epoch, v.second) &&
    (v.second === null || (v.first !== null && v.second - v.first >= SERIAL_SAMPLE_GAP_MS))
  );
}
function serialFreeze(v: unknown): v is NonNullable<SerialRecord["frozen"]> {
  return object(v, ["id", "inventory"]) && uuid(v.id) && digest(v.inventory);
}

export function serialJournalIdle(record: SerialRecord): boolean {
  return (
    (record.phase === "admitted" || record.phase === "released") &&
    record.pending === null &&
    record.lease === null &&
    record.claims.length === 0 &&
    record.frozen === null
  );
}

function serialBaseUpdate(v: unknown): v is SerialBaseUpdate {
  if (object(v, ["id", "repairArn"])) {
    return (
      uuid(v.id) &&
      typeof v.repairArn === "string" &&
      /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:policy\/Wardensec-Deploy(?:-Ecs)?-Fuse$/.test(v.repairArn)
    );
  }
  return (
    object(v, ["id", "stackId", "changeSetId", "token"]) &&
    uuid(v.id) &&
    typeof v.stackId === "string" &&
    /^arn:aws(?:-[a-z]+)*:cloudformation:[a-z0-9-]+:\d{12}:stack\/[a-zA-Z0-9-]+\/[a-zA-Z0-9-]+$/.test(v.stackId) &&
    typeof v.changeSetId === "string" &&
    /^arn:aws(?:-[a-z]+)*:cloudformation:[a-z0-9-]+:\d{12}:changeSet\/[a-zA-Z0-9-]+\/[a-zA-Z0-9-]+$/.test(
      v.changeSetId,
    ) &&
    typeof v.token === "string" &&
    /^[a-zA-Z0-9][-a-zA-Z0-9]{0,99}$/.test(v.token)
  );
}

function decodeSerial(v: unknown): SerialRecord {
  if (typeof v === "object" && v !== null && "protocol" in v && v.protocol === 3)
    throw new CloseWindowJournalFound("A protocol-3 deployment journal requires its verified reader.");
  if (
    !object(
      v,
      [
        "protocol",
        "revision",
        "previous",
        "run",
        "plan",
        "scope",
        "role",
        "owner",
        "epoch",
        "transition",
        "phase",
        "lease",
        "manifest",
        "claims",
        "pending",
        "sample",
        "frozen",
        "final",
      ],
      ["baseUpdate", "initialVersion"],
    ) ||
    v.protocol !== 2 ||
    !uuid(v.revision) ||
    !either(uuid, v.previous) ||
    !uuid(v.run) ||
    !digest(v.plan) ||
    !digest(v.scope) ||
    !digest(v.role) ||
    !uuid(v.owner) ||
    !either(uuid, v.epoch) ||
    !uuid(v.transition) ||
    !oneOf(SERIAL_PHASES, v.phase) ||
    !either(serialLease, v.lease) ||
    !either(digest, v.manifest) ||
    !Array.isArray(v.claims) ||
    v.claims.length > 1 ||
    !v.claims.every(serialClaim) ||
    !either(serialPending, v.pending) ||
    !either(serialSample, v.sample) ||
    !either(serialFreeze, v.frozen) ||
    !either(digest, v.final) ||
    (Object.hasOwn(v, "initialVersion") &&
      (typeof v.initialVersion !== "string" ||
        v.initialVersion === "" ||
        v.initialVersion === "null" ||
        v.initialVersion.length > 1024)) ||
    (Object.hasOwn(v, "baseUpdate") &&
      (!serialBaseUpdate(v.baseUpdate) ||
        !["admitted", "released"].includes(v.phase) ||
        v.pending !== null ||
        v.lease !== null ||
        v.claims.length !== 0 ||
        v.frozen !== null)) ||
    (v.phase === "frozen") !== (v.frozen !== null) ||
    (v.phase === "released" &&
      (v.final === null ||
        v.lease !== null ||
        v.pending !== null ||
        v.claims.length !== 0 ||
        v.sample?.second == null)) ||
    (v.phase === "admitted" &&
      (v.lease !== null ||
        v.epoch !== null ||
        v.manifest !== null ||
        v.pending !== null ||
        v.claims.length !== 0 ||
        v.sample !== null)) ||
    (v.phase === "releasing" && (v.sample?.second == null || v.lease === null)) ||
    (v.phase !== "released" && v.final !== null) ||
    (v.phase === "parked" && (v.pending !== null || v.sample !== null || v.lease?.parkUntil == null)) ||
    (["opening", "active", "closing", "parked", "reopening"].includes(v.phase) &&
      (v.epoch === null || v.lease === null || v.manifest === null))
  )
    throw new WindowJournalHold("The serial deployment journal contains conflicting evidence.");
  return {
    protocol: 2,
    revision: v.revision,
    previous: v.previous,
    run: v.run,
    plan: v.plan,
    scope: v.scope,
    role: v.role,
    owner: v.owner,
    epoch: v.epoch,
    transition: v.transition,
    phase: v.phase,
    lease: v.lease,
    manifest: v.manifest,
    claims: v.claims,
    pending: v.pending,
    sample: v.sample,
    frozen: v.frozen,
    final: v.final,
    ...(typeof v.initialVersion === "string" ? { initialVersion: v.initialVersion } : {}),
    ...(serialBaseUpdate(v.baseUpdate) ? { baseUpdate: v.baseUpdate } : {}),
  };
}

type JournalHead<Record> = {
  readonly state: Record;
  readonly etag: string;
  readonly version: string;
  readonly modified: number;
  readonly observation: { date: number; began: number; ended: number };
};
export type SerialHead = JournalHead<SerialRecord>;
export type CloseHead = JournalHead<CloseJournal>;
const serialBytes = (record: SerialRecord) => {
  const bytes = Buffer.from(canon(decodeSerial(record)));
  if (bytes.length > 4096 || (record.phase === "opening" && !record.pending && bytes.length + 768 > 4096))
    throw new WindowJournalHold("The serial deployment journal has no room to record closure.");
  return bytes;
};
type HeadIdentity = Pick<SerialHead, "version" | "etag"> & { readonly state: { readonly revision: string } };
const sameHead = (first: HeadIdentity, second: HeadIdentity) =>
  first.version === second.version && first.etag === second.etag && first.state.revision === second.state.revision;

type JournalIdentity = Pick<SerialRecord, "revision" | "previous" | "transition"> & { protocol: 2 | 3 };
type Successor<Record> = Omit<Record, keyof JournalIdentity>;

/** Keep conditional server-time and lost-response handling identical for both serial formats. */
function versionedWindowJournal<Record extends JournalIdentity>(
  store: WindowJournalStore,
  bucket: string,
  decode: (value: unknown) => Record,
  encode: (state: Record) => Buffer,
  successor: (data: Successor<Record>, prior: string | null) => Record,
  monotonic: () => number,
) {
  if (!/^wardensec-release-\d{12}-[a-z2-7]{8}$/.test(bucket))
    throw new WindowDiagnostic("The release bucket identity is invalid.");
  const key = WINDOW_JOURNAL_KEY;
  const maxClockDelay = 5000;
  async function readOnce(versionId?: string): Promise<JournalHead<Record> | null> {
    const began = monotonic();
    const found = await store.getObject(bucket, key, {
      maxBytes: 4096,
      ...(versionId === undefined ? {} : { versionId }),
    });
    const ended = monotonic();
    if (!Number.isFinite(ended - began) || ended < began) throw new WindowClockStale();
    if (!found) return null;
    const modified = found.lastModified?.getTime();
    const date = typeof found.date === "string" ? Date.parse(found.date) : NaN;
    if (
      !found.etag ||
      !found.versionId ||
      found.versionId === "null" ||
      (versionId !== undefined && found.versionId !== versionId) ||
      !epoch(modified) ||
      !epoch(date) ||
      new Date(date).toUTCString() !== found.date ||
      found.body.length > 4096
    )
      throw new WindowJournalHold("The version or server time of the serial deployment journal is unread.");
    const parsed = parseStrict(new TextDecoder("utf-8", { fatal: true }).decode(found.body));
    if (!parsed.ok) throw new WindowJournalHold("The serial deployment journal is unreadable.");
    const state = decode(parsed.value);
    if (!encode(state).equals(found.body))
      throw new WindowJournalHold("The serial deployment journal is not canonical.");
    return {
      state,
      version: found.versionId,
      etag: found.etag,
      modified,
      observation: { date, began, ended },
    };
  }
  // S3 never changes the bytes under a VersionId, so one verified read of a pinned version stands for the process.
  // Its clock observation ages like any other: `clock` refuses it once it is old.
  const pinned = new Map<string, JournalHead<Record>>();
  async function readVersion(versionId?: string): Promise<JournalHead<Record> | null> {
    const held = versionId === undefined ? undefined : pinned.get(versionId);
    if (held) return held;
    const head = await observe(versionId);
    if (head && versionId !== undefined) pinned.set(versionId, head);
    return head;
  }
  // A post-idle GET can consume the entire clock budget. Time each new observation independently.
  async function observe(versionId?: string): Promise<JournalHead<Record> | null> {
    let slow: JournalHead<Record> | undefined;
    for (let attempt = 1; attempt <= 3; attempt++) {
      let head: JournalHead<Record> | null;
      try {
        head = await readOnce(versionId);
      } catch (error) {
        if (attempt >= 3 || !store.retryableRead?.(error)) throw error;
        await store.pause?.(attempt);
        continue;
      }
      if (slow && (!head || !sameHead(slow, head)))
        throw new WindowJournalConflict("Another execution changed the serial deployment journal.");
      if (!head) return null;
      const { date, began, ended } = head.observation;
      if (
        slow &&
        (began < slow.observation.ended ||
          date < slow.observation.date ||
          date - slow.observation.date > ended - slow.observation.began + maxClockDelay)
      )
        throw new WindowClockStale();
      if (ended - began <= maxClockDelay) return head;
      slow = head;
    }
    throw new WindowClockStale();
  }
  const read = () => readVersion();
  function clock(head: Pick<JournalHead<Record>, "observation">) {
    const { date, began, ended } = head.observation;
    const age = monotonic() - ended;
    const rtt = ended - began;
    if (!Number.isFinite(age) || !Number.isFinite(rtt) || Math.min(age, rtt) < 0 || Math.max(age, rtt) > maxClockDelay)
      throw new WindowClockStale();
    return { lower: date - 1000, upper: date + 1000 + rtt + age };
  }
  async function current(head: HeadIdentity): Promise<JournalHead<Record>> {
    const found = await read();
    if (!found || !sameHead(found, head))
      throw new WindowJournalConflict("Another execution changed the serial deployment journal.");
    clock(found);
    return found;
  }
  async function replace(old: HeadIdentity | null, data: Successor<Record>): Promise<JournalHead<Record>> {
    const state = successor(data, old?.state.revision ?? null);
    const body = encode(state);
    let result: Written | undefined;
    try {
      result = old
        ? await store.putObjectIfMatch(bucket, key, body, old.etag)
        : await store.putObjectIfAbsent(bucket, key, body);
    } catch {
      // The write may have succeeded. Only our exact proposed successor can prove it.
    }
    if (result?.ok === false)
      throw new WindowJournalConflict("Another execution won the serial deployment journal's conditional write.");
    const seen = await read();
    if (
      !seen ||
      !encode(seen.state).equals(body) ||
      (result?.ok && (seen.version !== result.versionId || seen.etag !== result.etag))
    )
      throw new WindowJournalConflict("The exact serial deployment journal transition could not be verified.");
    clock(seen);
    return seen;
  }
  return { read, readVersion, clock, current, replace };
}

function revision(previous: string | null) {
  return { previous, revision: randomUUID(), transition: randomUUID() };
}

/** Conditional storage for an already bound protocol-2 role. */
export function serialWindowJournal(
  store: WindowJournalStore,
  bucket: string,
  monotonic: () => number = () => performance.now(),
) {
  const journal = versionedWindowJournal<SerialRecord>(
    store,
    bucket,
    decodeSerial,
    serialBytes,
    (data, previous) => ({ ...data, ...revision(previous), protocol: 2 }),
    monotonic,
  );
  return {
    ...journal,
    admit(binding: SerialBinding) {
      return journal.replace(null, {
        ...binding,
        phase: "admitted",
        epoch: null,
        lease: null,
        manifest: null,
        claims: [],
        pending: null,
        sample: null,
        frozen: null,
        final: null,
      });
    },
  };
}

export function closeWindowJournal(
  store: WindowJournalStore,
  bucket: string,
  monotonic: () => number = () => performance.now(),
) {
  return versionedWindowJournal<CloseJournal>(
    store,
    bucket,
    decodeCloseJournal,
    closeJournalBytes,
    (data, previous) => ({ ...data, ...revision(previous), protocol: 3 }),
    monotonic,
  );
}
