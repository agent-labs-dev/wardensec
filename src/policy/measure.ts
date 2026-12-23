// What a quieting allowlist or asset change would quiet: the console asks, the next run measures it (run/quiet.ts) and
// lists it on its board. Both sides read the change with the kernel's reader, so they name it by one hash.

import type { FoldState } from "../authority/kernel/fold.js";
import {
  evaluateChange,
  POLICY_DEFAULTS,
  type PolicyChange,
  readChange,
  valueSha256,
} from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";

/** One quieting change to measure. */
export interface QuietAsk {
  readonly change_sha256: string;
  readonly key: string;
  readonly before_sha256: string;
  readonly after: Json;
}

/** A change's identity: sha256 over its canonical form, as the kernel reads it. */
export function measureKey(change: PolicyChange): string {
  return valueSha256(change as unknown as Json);
}

function valueNow(state: FoldState, key: string): Json {
  return Object.hasOwn(state.policy, key) ? (state.policy[key] as Json) : (POLICY_DEFAULTS[key] ?? null);
}

/** A change the kernel reads, on a ceilinged row, that applies now and is quiet; otherwise null. */
export function quietAsk(state: FoldState, raw: unknown): QuietAsk | null {
  const read = readChange(raw);
  if (!read.ok || read.row.ceiling !== true) return null;
  try {
    const v = evaluateChange(read.change, valueNow(state, read.change.key));
    if (!v.ok || v.class !== "quiet") return null;
    return Object.freeze({
      change_sha256: measureKey(v.change),
      key: v.change.key,
      before_sha256: v.before_sha256,
      after: v.after,
    });
  } catch {
    return null;
  }
}
