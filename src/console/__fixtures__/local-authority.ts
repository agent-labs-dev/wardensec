import { canon } from "../../authority/kernel/canon.js";
import type { Now } from "../../authority/kernel/clock.js";
import { fromLastModified } from "../../authority/kernel/clock.js";
import type { FoldInput } from "../../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../../authority/kernel/genesiscarry.js";
import { exceptionHashes, type Severity, type SuppressTarget } from "../../authority/kernel/kinds/exceptions.js";
import { evaluateChange } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { createNotary } from "../../notary/handler.js";
import {
  assertion,
  DAY,
  hex,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  ORIGIN,
  RP_ID,
  S,
} from "../../testing/authority-ledger.js";
import type { ConsoleAuthoritySource } from "../command.js";
import { emailHmac } from "../roles.js";
import { ALICE, BOB, VIEWER } from "./signing.js";

// the local console's authority. Not AWS and never AWS: an in-memory ledger, the real notary handler over it, and a
// people key that exists only in this process. tools/console-local.ts hands `source` to the same wireAuthority the
// deployed console uses (command.ts), so the door, Settings and Defend read a ledger the real kernel folds.
//
// Genesis names alice as the founding keeper and the demo viewer as a reader; alice then invites bob, bob accepts with
// his own passkey and alice confirms him, past every lock. The ledger's clock is the console's: genesis sits five days
// before the console's "now", and the notary writes each new record a minute after it, one second apart, so a record
// is never later than the fold that reads it.

/** The local install's people key. A fixture: it hashes the demo addresses and nothing else. */
export const LOCAL_PEOPLE_KEY = new Uint8Array(32).fill(0x5a);

export interface LocalSuppressionInput {
  readonly finding_id: string;
  readonly rule_id: string;
  readonly fingerprint: string;
  readonly ahash: string;
  readonly severity: Exclude<Severity, "critical">;
  readonly reason: string;
  readonly run_id: string;
  readonly report_hash: string;
}

export interface SignedLocalSuppression {
  readonly finding_id: string;
  readonly seq: number;
  readonly sha256: string;
  readonly signed_at: string;
  readonly expires: string;
  readonly owner: string;
  readonly reason: string;
}

export interface LocalAuthority {
  readonly source: ConsoleAuthoritySource;
  readonly ledger: Ledger;
  /** Each demo keeper's passkey: what the local signer signs with. */
  readonly keys: { readonly alice: Key; readonly bob: Key };
  readonly suppressions: readonly SignedLocalSuppression[];
}

const K_ALICE = keeperId(1);
const K_BOB = keeperId(2);

export interface LocalAuthorityOptions {
  /**
   * a licence for genesis to carry, minted for the ledger's hub account at genesis time. The harness that passes one
   * also makes the key it is signed with trusted in its own process (tools/console-local.ts); nothing else does.
   */
  readonly license?: (hub: string, atMs: number) => string;
  /**
   * the kinds of action Defend may take. Genesis carries the choice, and it is effective once A17's readback record
   * reads it back: the fold this fixture serves carries that record, as A17 writes it. Absent, Defend stays off.
   */
  readonly defend?: readonly ("identity" | "contain" | "exposure")[];
  /** The release genesis adopts (the public demo's, with real-shaped digests); absent, the test ledger's own. */
  readonly release?: {
    readonly version: string;
    readonly release_sha256: string;
    readonly kernel_sha256: string;
    readonly seq: number;
  };
  /** The stack parameters setup snapshotted at genesis (install.params), with the release; absent, none. */
  readonly params?: readonly {
    readonly stack: string;
    readonly name: string;
    readonly value_sha256: string;
    readonly shown: string;
  }[];
  /**
   * Where the install runs: its home region, its cluster's name and its install id (eight base32 letters). Genesis then
   * names the hub (`install.hub`), so the console reads the home region from the ledger as a deployed one does; the
   * ledger's bucket and instance carry the install id. Absent, genesis names no hub.
   */
  readonly hub?: { readonly home_region: string; readonly cluster: string; readonly install_id: string };
  /** Stop after genesis: the founder alone, the state an install is in right after its first signature. */
  readonly founderOnly?: true;
  /** How long before the console's first moment genesis was signed; absent, 40 minutes for the founder alone, else 5 days. */
  readonly foundedAgoMs?: number;
  /** Genesis names no reader: nobody but the founder reads the console. */
  readonly noReader?: true;
  /** No A17 readback: the Defend choice waits. */
  readonly noReadback?: true;
  /** Genesis seals the owner's alert e-mail as the founder's confirmation address, as a live install's does. */
  readonly ownerEmail?: true;
  /** The hub account the ledger names; absent, the test ledger's own. A scan's estate passes its own account. */
  readonly account?: string;
  /** Finding suppressions signed into the local ledger so board rows and Settings reconcile. */
  readonly suppressions?: readonly LocalSuppressionInput[];
}

/** The demo's sensitive buckets: one whose object reads are recorded, two whose are not. */
export const DEMO_SENSITIVE_BUCKETS = ["prod-customer-exports", "prod-invoices", "prod-ledger-archive"] as const;

export function localAuthority(nowMs: () => number, opts: LocalAuthorityOptions = {}): LocalAuthority {
  const L = opts.hub === undefined ? new Ledger(opts.account) : new Ledger(opts.account, opts.hub.install_id);
  L.t = Math.floor((nowMs() - (opts.foundedAgoMs ?? (opts.founderOnly === true ? 40 * MIN : 35 * DAY))) / S) * S;
  const alice = newKey(K_ALICE);
  const g = L.genesis([alice], undefined, {
    keeper: { keeper_id: K_ALICE, email_hmac: emailHmac(LOCAL_PEOPLE_KEY, ALICE), display: "Alice" },
    people:
      opts.noReader === true
        ? []
        : [{ email_hmac: emailHmac(LOCAL_PEOPLE_KEY, VIEWER), display: "Viewer", role: "viewer" }],
    ...(opts.license === undefined ? {} : { license: opts.license(L.account, L.t) }),
    ...(opts.defend === undefined ? {} : defendCarry(L, opts.defend)),
    ...(opts.ownerEmail === true
      ? {
          channels: [
            { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
            { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: K_ALICE },
          ],
        }
      : {}),
    ...(opts.release === undefined
      ? {}
      : {
          install: {
            signing_rp_id: RP_ID,
            signing_origin: ORIGIN,
            console_origin: "https://console.wd.example.test",
            authority_bucket: L.bucket,
            release: { ...opts.release },
            params: (opts.params ?? []).map((p) => ({ ...p })),
            accepted_gaps: [],
            ...(opts.hub === undefined
              ? {}
              : {
                  hub: {
                    account_id: L.account,
                    home_region: opts.hub.home_region,
                    cluster_arn: `arn:aws:eks:${opts.hub.home_region}:${L.account}:cluster/${opts.hub.cluster}`,
                    install_id: opts.hub.install_id,
                  },
                }),
          },
        }),
  });
  const bob = newKey(K_BOB);
  if (opts.founderOnly !== true) {
    inviteBob();
    // The demo estate's buckets of customer data, as Now, the cases and Install name them, signed by the founder.
    let before: Json = [];
    for (const value of DEMO_SENSITIVE_BUCKETS) {
      const change = { key: "assets.sensitive_buckets", op: "add", value };
      const v = evaluateChange(change, before, {
        at_ms: fromLastModified(L.t + MIN),
        assurance: { keepers: [{ confirmed: true, live: ["device_bound"], frozen: [] }], floor_authority: "synced" },
      });
      if (!v.ok) throw new Error(`the demo's sensitive bucket ${value} was refused: ${v.reason}`);
      L.put(
        "policy.change",
        K_ALICE,
        {
          change,
          effect: { class: v.class, before_sha256: v.before_sha256, after_sha256: v.after_sha256 },
          reason: "It holds customer data.",
        },
        { key: alice, link: "prev", header: { note: "It holds customer data." } },
      );
      before = [...(before as string[]), value];
      L.wait(MIN);
    }
  }
  const signedSuppressions: SignedLocalSuppression[] = [];
  if (opts.founderOnly !== true && (opts.suppressions?.length ?? 0) > 0) {
    const suppressAt = Math.max(L.t + MIN, Math.floor((nowMs() - 2 * DAY) / S) * S);
    L.t = suppressAt;
    for (const s of opts.suppressions ?? []) {
      const target: SuppressTarget = {
        rule_id: s.rule_id,
        fingerprint: s.fingerprint,
        ahash: s.ahash,
        max_severity: s.severity,
        finding_id: s.finding_id,
      };
      const expires = iso(L.t + 28 * DAY);
      const signedAt = iso(L.t);
      const rec = L.put(
        "suppress",
        K_ALICE,
        {
          target: target as unknown as Json,
          reason: s.reason,
          expires,
          effect: {
            class: "quiet.narrow",
            ...exceptionHashes(target),
            basis: { run_id: s.run_id, report_hash: s.report_hash },
            quiets: [target.finding_id],
            quiets_total: 1,
            ceiling: 1,
          },
        },
        { key: alice, link: "prev", header: { note: s.reason } },
      );
      if (rec.seq === null) throw new Error(`expected ledger sequence for suppression ${s.finding_id}`);
      signedSuppressions.push({
        finding_id: s.finding_id,
        seq: rec.seq,
        sha256: rec.hash,
        signed_at: signedAt,
        expires,
        owner: ALICE,
        reason: s.reason,
      });
      L.wait(MIN);
    }
  }
  function inviteBob(): void {
    const invite = L.put(
      "keeper.invite",
      K_ALICE,
      {
        person: { keeper_id: K_BOB, email_hmac: emailHmac(LOCAL_PEOPLE_KEY, BOB), display: "Bob" },
        expires: iso(L.t + 6 * DAY),
      },
      { key: alice },
    );
    L.wait(DAY + 10 * MIN);
    const accept = L.enrolling("keeper.accept", K_BOB, Ledger.ref(invite), [bob]);
    L.put(
      "keeper.confirm",
      K_ALICE,
      { ...Ledger.ref(accept), spki_sha256: [hex(Buffer.from(bob.spki, "base64url"))] },
      { key: alice },
    );
    L.wait(3 * DAY + 10 * MIN);
  }

  // The notary's clock: a minute past the console's now, and never earlier than its last write.
  const clock = new Clock(L.t);
  let last = L.t;
  const tick = (): number => {
    last = Math.max(Math.floor((nowMs() + MIN) / S) * S, last + S);
    clock.t = last;
    return last;
  };
  const notary = createNotary(
    notaryDeps(L, clock, { bucket: L.bucket, instance_id: L.instance, hub_account_id: L.account }).deps,
  );
  // A17's readback of the genesis Defend choice, the record that makes it effective.
  const readback = opts.defend === undefined || opts.noReadback === true ? null : a17ReadbackRecord(g.hash);
  const input = (): FoldInput => {
    const base = L.input(running);
    return readback === null ? base : { ...base, commitments: { ...base.commitments, a17_readback: readback } };
  };
  // The console runs the release genesis adopted, so the fold is told so, as a deployed console's reader tells it from
  // its own release.txt: genesis then adopts this console's own trust, and nothing waits to be adopted.
  const running =
    opts.release === undefined
      ? {}
      : {
          trust: {
            ...L.input().trust,
            release: { release_sha256: opts.release.release_sha256, kernel_sha256: opts.release.kernel_sha256 },
          },
        };
  const foldNow = (): Now => {
    const t = Math.max(Math.floor((nowMs() + MIN) / S) * S, last);
    return { early: t, late: t };
  };
  return {
    ledger: L,
    keys: { alice, bob },
    suppressions: signedSuppressions,
    source: {
      read: () => Promise.resolve({ input: input(), now: foldNow() }),
      peopleKey: () => Promise.resolve(LOCAL_PEOPLE_KEY),
      invoke: async (payload) => {
        tick();
        return await notary(payload);
      },
    },
  };
}

// The genesis Defend choice, in the shape setup writes.
function defendCarry(L: Ledger, classes: readonly string[]): Record<string, Json> {
  return {
    defend: {
      classes: [...classes],
      scope: { accounts: [L.account], clusters: [] },
      hold: [{ account_id: L.account, mode: "account" }],
      release_keyset_sha256: "9".repeat(64),
      settings: {
        limits: { live_acts: 12, manual_acts_per_hour: 8, renewal_lifetime_s: 1_209_600 },
        protected_add: [],
      },
    },
  };
}

/** What the local signer posts back for a body: the keeper's assertion over it, as the signing page would make it. */
export function localRecord(key: Key, body: string): string {
  return canon({ v: 2, body_c14n: body, sig: assertion(key, body) });
}
