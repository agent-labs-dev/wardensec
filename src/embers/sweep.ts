// The uniform key sweep. The plan is built from the account's key listing alone: it takes no ember input, so it cannot
// single one out.

import { createHash } from "node:crypto";
/** Keys looked up per account per run (design `ember.key_sweep_max`). An image constant: no setting lowers it. */
export const KEY_SWEEP_MAX = 200;
/** Pages read per swept key: one page shows a key was used; every key gets the same. */
export const KEY_SWEEP_PAGES = 1;

const KEY_ID = /^AKIA[A-Z0-9]{16}$/;

/** One key of the account's listing (iam:ListAccessKeys `AccessKeyMetadata`). */
export interface ListedKey {
  readonly AccessKeyId?: string;
  readonly Status?: string;
}

export interface KeySweepPlan {
  /** The keys to look up, in this run's order. */
  readonly order: readonly string[];
  /** Active keys in the listing. */
  readonly active: number;
  /** Active keys left out by the cap: the declared gap. */
  readonly over_cap: number;
  /** @internal every Active key, for coverage. */
  readonly listed: ReadonlySet<string>;
}

function rank(seed: string, id: string): string {
  return createHash("sha256").update(`key-sweep\0${seed}\0`, "utf8").update(id, "utf8").digest("hex");
}

/** The run's sweep: every Active long-term key once, ordered by sha256(seed ‖ key id), the first `max` of them. */
export function planKeySweep(keys: readonly ListedKey[], seed: string, max: number = KEY_SWEEP_MAX): KeySweepPlan {
  if (!Number.isInteger(max) || max < 1 || max > KEY_SWEEP_MAX)
    throw new RangeError("key scheduled check cap out of range");
  if (seed.length === 0) throw new RangeError("key scheduled check needs a per-run seed");
  const listed = new Set<string>();
  for (const k of keys) {
    if (k.Status === "Active" && typeof k.AccessKeyId === "string" && KEY_ID.test(k.AccessKeyId)) {
      listed.add(k.AccessKeyId);
    }
  }
  const ranked = [...listed]
    .map((id) => ({ id, r: rank(seed, id) }))
    .sort((a, b) => (a.r < b.r ? -1 : a.r > b.r ? 1 : a.id < b.id ? -1 : 1))
    .map((x) => x.id);
  const order = Object.freeze(ranked.slice(0, max));
  return Object.freeze({ order, active: listed.size, over_cap: listed.size - order.length, listed });
}

/** The Active keys of one iam:ListAccessKeys page body, as the sweep plan reads them. */
export function listedKeysOf(body: unknown): ListedKey[] {
  if (typeof body !== "object" || body === null) return [];
  const list = (body as { AccessKeyMetadata?: unknown }).AccessKeyMetadata;
  if (!Array.isArray(list)) return [];
  const out: ListedKey[] = [];
  for (const k of list) {
    if (typeof k !== "object" || k === null) continue;
    const { AccessKeyId, Status } = k as Record<string, unknown>;
    if (typeof AccessKeyId === "string" && typeof Status === "string") out.push({ AccessKeyId, Status });
  }
  return out;
}

/** What one swept key's lookup did. */
export interface SweptKey {
  readonly id: string;
  /** Rows the lookup returned, deduplicated ones included: more than zero means the key was used in the window. */
  readonly rows: number;
  /** The lookup answered: drained, or stopped at its page cap with rows in hand. */
  readonly observed: boolean;
  readonly stop?: string;
}
