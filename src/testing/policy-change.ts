// A signed `policy.change` on a test ledger, classified the way the console's form would classify it: the readers'
// acceptance tests sign a key, fold, and check the runtime reader sees the new value.

import { fromLastModified } from "../authority/kernel/clock.js";
import { evaluateChange, POLICY_DEFAULTS, type ScopeFacts } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { DAY, homeRegionParam, iso, type Key, keeperId, Ledger, MIN, newKey, type Placed } from "./authority-ledger.js";
import { testLicense } from "./authority-run.js";

/** A ledger whose genesis carries a license signed with the test key, so a policy write is admitted. */
export function licensedLedger(
  account?: string,
  instance?: string,
  homeRegion?: string,
): { readonly L: Ledger; readonly k: Key } {
  const L = new Ledger(account, instance);
  const k = newKey(keeperId(1));
  L.genesis(
    [k],
    undefined,
    {
      license: testLicense({ hub: L.account, issued: L.t - DAY, expires: L.t + 365 * DAY, features: ["watch"] }),
    },
    homeRegion ? [homeRegionParam(homeRegion)] : [],
  );
  return { L, k };
}

export interface SignPolicyOpts {
  /** The value before the change; the release default when absent. */
  readonly before?: Json;
  /** A quiet change's expiry, epoch milliseconds; 7 days after the record when absent. */
  readonly expires_ms?: number;
  /** The fold is expected to refuse the record. */
  readonly refused?: boolean;
  /** Rule pack bodies by sha256 (PolicyContext.bodies), for a `rules.vendor_pack` change. */
  readonly bodies?: (sha256: string) => Uint8Array | null;
  /** The scope rows' facts (PolicyContext.scope), for a scope change that names the hub. */
  readonly scope?: ScopeFacts;
}

export function signPolicy(L: Ledger, by: Key, change: Readonly<Record<string, Json>>, o: SignPolicyOpts = {}): Placed {
  const key = change.key as string;
  const before = o.before !== undefined ? o.before : ((POLICY_DEFAULTS[key] ?? null) as Json);
  const v = evaluateChange(change, before, {
    at_ms: fromLastModified(L.t + MIN),
    assurance: {
      keepers: [{ confirmed: true, live: ["device_bound"], frozen: [] }],
      floor_authority: "synced",
    },
    ...(o.scope === undefined ? {} : { scope: o.scope }),
    ...(o.bodies === undefined ? {} : { bodies: o.bodies }),
  });
  if (!v.ok) throw new Error(`evaluateChange refused ${key}: ${v.reason}`);
  const quiet = v.class === "quiet";
  return L.put(
    "policy.change",
    by.keeper,
    {
      change: change as Json,
      effect: {
        class: v.class,
        before_sha256: v.before_sha256,
        after_sha256: v.after_sha256,
        ...(quiet ? { basis: { run_id: "run-2026-10-05", report_hash: "e".repeat(64) } } : {}),
      },
      reason: "Test change.",
      ...(quiet ? { expires: iso(o.expires_ms ?? L.t + 7 * DAY) } : {}),
    },
    { key: by, link: v.class === "restraint" ? "anchor" : "prev", ...(o.refused === true ? { refused: true } : {}) },
  );
}
