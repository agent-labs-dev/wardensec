import { type FoldState, fold } from "../../../authority/kernel/fold.js";
import { valueSha256 } from "../../../authority/kernel/policykeys.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import {
  DAY,
  hex,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
} from "../../../testing/authority-ledger.js";

// real ledgers folded by the real kernel, for the Needs you, Pending and Ledger pages.

export const K1 = keeperId(1);
export const K2 = keeperId(2);
export const K3 = keeperId(3);

const person = (keeper: string, display: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display });

export function invite(L: Ledger, by: Key, who: string, display = "CD"): Placed {
  return L.put("keeper.invite", by.keeper, { person: person(who, display), expires: iso(L.t + 6 * DAY) }, { key: by });
}

/** A restraint `policy.change` (applies at once). */
export function restraint(L: Ledger, by: Key, key: string, before: Json, after: Json): Placed {
  return L.put(
    "policy.change",
    by.keeper,
    {
      change: { key, op: "set", value: after },
      effect: { class: "restraint", before_sha256: valueSha256(before), after_sha256: valueSha256(after) },
      reason: "Test change.",
    },
    { key: by, link: "anchor" },
  );
}

/** Genesis with then invited, accepted and confirmed past every lock. */
export function twoKeepers() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const inv = invite(L, a, K2, "Bea");
  L.wait(DAY + 10 * MIN);
  const b = newKey(K2);
  const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
  L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [hex(Buffer.from(b.spki, "base64url"))] }, { key: a });
  L.wait(3 * DAY + 10 * MIN);
  return { L, a, b };
}

export const run = (L: Ledger, offsetMs = 0): FoldState => fold(L.input(), L.now(offsetMs));

/** Every body the ledger holds, by hash: what a production reader hands the pages. */
export function bodiesOf(L: Ledger): (sha: string) => Promise<string | null> {
  return (sha) => {
    for (const v of [...L.hub, ...L.mailbox]) {
      try {
        if (v.bytes === null) continue;
        const env = JSON.parse(Buffer.from(v.bytes).toString("utf8")) as { body_c14n?: unknown };
        if (typeof env.body_c14n === "string" && hex(env.body_c14n) === sha) return Promise.resolve(env.body_c14n);
      } catch {
        // not a record
      }
    }
    return Promise.resolve(null);
  };
}

export { DAY, Ledger, MIN, newKey };
