// The bell's lease: one reconcile at a time, and no ring dropped.
//
// The gate's prefix of the release bucket is write-once (wardensec-base.yaml NeverOverwrite: every PutObject carries
// If-None-Match) and the head never deletes, so the lease is not one key written and deleted but a numbered series of
// write-once keys. Run k holds `gate/lease/<k>.json`, taken with `IfNoneMatch: "*"`; writing its journal
// `gate/reconcile/<k>.json` releases it; a lease whose journal never came is free 16 minutes after it was taken: the
// head's whole timeout and a minute for clock skew, so its holder is gone. Keys carry k inverted (10^10 - 1 - k, ten
// digits), so a listing of one key, ascending, is the newest: nobody walks the history.
//
// A caller that finds lease k held writes `gate/queued/<k>.json` (`IfNoneMatch` again: a second ring is the same ring)
// and answers GATE_BELL_QUEUED. Before it gives up its run, the holder looks for that key and runs once more under
// lease k+1. A ring that lands after the holder looked and before its journal is written is caught by the ringer: it
// looks for journal k after queueing and, finding it, takes the lease itself. The installer's `refresh` and the hourly
// `sweep` take the same lease when they are wired (log: open items).
//
// Writer lease runs first: one ring waits via `waitForWriter`; the 15-minute schedule covers timeouts.

/** The gate prefix of the release bucket, as the head reaches it. Write-once, never deleted. */
export interface GateStore {
  /** The first `max` keys under `prefix`, ascending, with S3's own last-modified time. */
  list(prefix: string, max: number): Promise<readonly { readonly key: string; readonly modified_ms: number | null }[]>;
  get(key: string): Promise<Uint8Array | null>;
  /** A put with `IfNoneMatch: "*"`. */
  putIfAbsent(key: string, bytes: Uint8Array): Promise<"put" | "exists">;
}

const HEAD_TIMEOUT_MS = 15 * 60_000;
/** How long a lease is held without its journal: the head's own timeout (900 s) plus a clock-skew margin (60 s). */
export const LEASE_MS = HEAD_TIMEOUT_MS + 60_000;
export const LEASE_PREFIX = "gate/lease/";
export const QUEUED_PREFIX = "gate/queued/";
export const JOURNAL_PREFIX = "gate/reconcile/";
const TOP = 9_999_999_999;
const KEY = /^(\d{10})\.json$/;

const inverted = (k: number): string => {
  if (!Number.isSafeInteger(k) || k < 1 || k > TOP) throw new Error("lease: not a run number");
  return String(TOP - k).padStart(10, "0");
};
export const sequenceKey = (prefix: string, k: number) => `${prefix}${inverted(k)}.json`;
export const leaseKey = (k: number): string => sequenceKey(LEASE_PREFIX, k);
export const queuedKey = (k: number): string => `${QUEUED_PREFIX}${inverted(k)}.json`;
export const journalKey = (k: number): string => `${JOURNAL_PREFIX}${inverted(k)}.json`;

/** The run number a key under `prefix` names, or null for any other key. */
export function runOf(prefix: string, key: string): number | null {
  if (!key.startsWith(prefix)) return null;
  const m = KEY.exec(key.slice(prefix.length));
  if (m === null) return null;
  const k = TOP - Number(m[1]);
  return k >= 1 ? k : null;
}

/** The newest run under `prefix`, with S3's time for it, or null when there is none. */
export async function newest(
  store: GateStore,
  prefix: string,
): Promise<{ k: number; modified_ms: number | null } | null> {
  const [first] = await store.list(prefix, 1);
  if (first === undefined) return null;
  const k = runOf(prefix, first.key);
  if (k === null)
    throw new Error("lease: a key under the install service's prefix is not one the install service writes");
  return { k, modified_ms: first.modified_ms };
}

const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));

interface LeaseBody {
  v: 1;
  k: number;
  taken_ms: number;
}

function takenAt(bytes: Uint8Array | null, k: number, modified: number | null): number | null {
  if (bytes !== null) {
    try {
      const b = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as Partial<LeaseBody>;
      if (b.v === 1 && b.k === k && typeof b.taken_ms === "number" && Number.isFinite(b.taken_ms)) {
        // The later of the holder's clock and S3's: a skewed holder cannot shorten its own lease.
        return modified === null ? b.taken_ms : Math.max(b.taken_ms, modified);
      }
    } catch {
      // Unreadable: S3's time stands.
    }
  }
  return modified;
}

export type Take =
  | { readonly held: true; readonly k: number }
  | { readonly held: false; readonly k: number; readonly queued: "put" | "exists" };

/** Whether run k is over: its journal is written, or its lease was taken LEASE_MS ago or earlier. */
async function free(store: GateStore, k: number, modified: number | null, now: number): Promise<boolean> {
  if ((await store.get(journalKey(k))) !== null) return true;
  const at = takenAt(await store.get(leaseKey(k)), k, modified);
  // A lease with no time at all is held until S3 lists one: never free on a guess.
  return at !== null && now - at >= LEASE_MS;
}

/** Puts lease `k`. */
async function put(store: GateStore, k: number, now: number): Promise<boolean> {
  const body: LeaseBody = { v: 1, k, taken_ms: now };
  return (await store.putIfAbsent(leaseKey(k), enc(body))) === "put";
}

/**
 * Takes the lease, or rings: queues a run behind the holder. Up to three attempts when the holder releases while this
 * caller is between its reads; after that the caller is queued, and the holder or the 15-minute schedule runs.
 */
export async function takeLease(store: GateStore, now: () => number): Promise<Take> {
  let queued: { k: number; put: "put" | "exists" } | null = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    const top = await newest(store, LEASE_PREFIX);
    let k = top === null ? 1 : top.k + 1;
    if (top !== null && !(await free(store, top.k, top.modified_ms, now()))) k = top.k;
    else if (await put(store, k, now())) return { held: true, k };
    // Lease k is someone else's: ring, then look whether they released meanwhile.
    queued = { k, put: await store.putIfAbsent(queuedKey(k), enc({ v: 1, k, at_ms: now() })) };
    if ((await store.get(journalKey(k))) === null) break;
  }
  if (queued === null) throw new Error("lease: unreachable");
  return { held: false, k: queued.k, queued: queued.put };
}

// A head can start an Invoke just before its own timeout. Lambda can accept it during the Invoke deadline
// and then run the executor for its full configured 300 seconds, even after the head has gone.
export const HANDS_INVOKE_DEADLINE_MS = 330_000;
const BOOTSTRAP_LEASE_MS = HEAD_TIMEOUT_MS + HANDS_INVOKE_DEADLINE_MS + 300_000;
/** Serialize chart apply and bootstrap close, including a hands invocation that can outlive the head. */
export function takeBootstrapLease(store: GateStore, now: () => number) {
  return takeMutationLease(store, now, "bootstrap", BOOTSTRAP_LEASE_MS);
}

/** Serialize signed writer decisions and their effects across standalone calls and the bell. */
export function takeWriterLease(store: GateStore, now: () => number) {
  return takeMutationLease(store, now, "writer", BOOTSTRAP_LEASE_MS);
}

/** Registers the one ring that waits for writer lease `k`; false when another ring already does. */
export async function waitForWriter(store: GateStore, k: number, now: () => number): Promise<boolean> {
  return (await store.putIfAbsent(sequenceKey("gate/writer/queued/", k), enc({ v: 1, k, at_ms: now() }))) === "put";
}

async function takeMutationLease(
  store: GateStore,
  now: () => number,
  scope: "bootstrap" | "writer",
  ttl: number,
): Promise<{ release: (() => Promise<void>) | null; until: number | null; k: number }> {
  const prefix = `gate/${scope}/lease/`;
  const lease = (k: number) => `${prefix}${inverted(k)}.json`;
  const released = (k: number) => `gate/${scope}/released/${inverted(k)}.json`;
  const top = await newest(store, prefix);
  if (top !== null && (await store.get(released(top.k))) === null) {
    const at = takenAt(await store.get(lease(top.k)), top.k, top.modified_ms);
    const until = at === null ? null : at + ttl;
    if (until === null || now() < until) return { release: null, until, k: top.k };
  }
  const k = (top?.k ?? 0) + 1;
  const body: LeaseBody = { v: 1, k, taken_ms: now() };
  if ((await store.putIfAbsent(lease(k), enc(body))) !== "put") return { release: null, until: null, k };
  const written = await newest(store, prefix);
  const at = Math.max(body.taken_ms, written?.k === k ? (written.modified_ms ?? body.taken_ms) : body.taken_ms);
  return {
    k,
    until: at + ttl,
    release: async () => {
      await store.putIfAbsent(released(k), enc({ v: 1, k }));
    },
  };
}

/** Whether a ring came for run k. */
export async function rungDuring(store: GateStore, k: number): Promise<boolean> {
  return (await store.get(queuedKey(k))) !== null;
}

/** The holder of run k, having written journal k, takes run k+1 for a queued ring; false when another caller did. */
export function takeNext(store: GateStore, k: number, now: () => number): Promise<boolean> {
  return put(store, k + 1, now());
}
