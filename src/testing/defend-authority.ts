// Test-only: an authority ledger with Defend carried by genesis, folded by the real kernel, and the bridge from a
// ledger key to a key that signs Defend acts.

import { sign } from "node:crypto";
import { canon } from "../authority/kernel/canon.js";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import type { DefendClass, HoldMode } from "../authority/kernel/genesiscarry.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { ActContext } from "../verifier/judge/checks.js";
import type { Roster } from "../verifier/judge/quorum.js";
import { planChallenge } from "../verifier/plan/challenge.js";
import { actBody, request, signAct, type TestKey, withClass } from "../verifier/testing/judge.js";
import {
  ACCOUNT,
  b64u,
  DAY,
  hex,
  INSTANCE,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  ORIGIN,
  RP_ID,
  sha,
  UP,
  UV,
} from "./authority-ledger.js";
import { defendTestLicense } from "./license-keys.js";

export const K1 = keeperId(1);
export const K2 = keeperId(2);
/** The kernel the test ledger's genesis adopts (authority-ledger.ts). */
export const ADOPTED_KERNEL = "b".repeat(64);
export const SIGNED_LIMITS = Object.freeze({ live_acts: 12, manual_acts_per_hour: 8, renewal_lifetime_s: 1_209_600 });
export const PROTECTED = Object.freeze(["AROAEXAMPLEPROTECT01"]);

const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

export interface Estate {
  readonly L: Ledger;
  readonly a: Key;
  readonly b: Key | null;
}

/**
 * Genesis with Defend carried (the identity and contain classes unless `classes` names others), a Defend licence carried
 * with it and a Witness bound (so the choice is effective); a second keeper unless `solo`.
 */
export function estate(
  solo = false,
  settings: Readonly<Record<string, Json>> = {},
  held: readonly HoldMode[] = [],
  o: {
    readonly startedAt?: number;
    readonly witness?: boolean | "extended";
    readonly classes?: readonly DefendClass[];
    readonly clusters?: readonly string[];
    readonly params?: readonly Json[];
  } = {},
): Estate {
  const L = new Ledger();
  if (o.startedAt !== undefined) L.t = o.startedAt;
  const a = newKey(K1);
  L.genesis(
    [a],
    undefined,
    {
      license: defendTestLicense(ACCOUNT, L.t - DAY),
      ...(o.witness === false
        ? {}
        : {
            witness: {
              account_id: ACCOUNT,
              region: "eu-west-1",
              checkpoint_spki: L.witnessSpki(),
              notice_policy_sha256: "d".repeat(64),
              ...(o.witness === "extended" ? L.witnessKeys(ACCOUNT) : {}),
            },
          }),
      defend: {
        classes: [...(o.classes ?? ["identity", "contain"])],
        scope: { accounts: [ACCOUNT, ...held.map((h) => h.account_id)], clusters: [...(o.clusters ?? [])] },
        hold: [{ account_id: ACCOUNT, mode: "account" }, ...held],
        release_keyset_sha256: "9".repeat(64),
        settings: { limits: { ...SIGNED_LIMITS }, protected_add: [...PROTECTED], ...settings },
      },
    },
    o.params,
  );
  if (solo) return { L, a, b: null };
  // The Witness names each record it has mailed: a held record matures only once a checkpoint names it.
  const notices: Json[] = [];
  const noticed = (p: { readonly hash: string; readonly lm: number }) => {
    notices.push({ record_hash: p.hash, sent_at: iso(p.lm + MIN) });
    L.signCheckpoint({ account_id: ACCOUNT, notices: [...notices] });
  };
  const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
  const inv = L.put(
    "keeper.invite",
    K1,
    { person: { keeper_id: K2, email_hmac: "b".repeat(64), display: "CD" }, expires },
    { key: a },
  );
  noticed(inv);
  L.wait(DAY + 10 * MIN);
  const b = newKey(K2);
  const acc = L.enrolling("keeper.accept", K2, Ledger.ref(inv), [b]);
  noticed(acc);
  noticed(
    L.put(
      "keeper.confirm",
      K1,
      { ...Ledger.ref(acc), spki_sha256: [hex(Buffer.from(b.spki, "base64url"))] },
      { key: a },
    ),
  );
  L.wait(3 * DAY + 10 * MIN);
  // Two keepers: root and defend need both (a single signature cannot reach either class).
  const qs = L.put("quorum.set", K1, { quorum: { quiet: 1, access: 1, root: 2, defend: 2 } }, { key: a });
  noticed(qs);
  noticed(L.put("approve", K2, Ledger.ref(qs), { key: b }));
  L.wait(3 * DAY + 10 * MIN);
  L.signCheckpoint({ account_id: ACCOUNT, notices: [...notices] });
  return { L, a, b };
}

/** What approvers sign after the first signature in `offAfterSettings`. */
export const SIGNED_LATER = Object.freeze({
  protected_add: ["AROAEXAMPLESIGNLATER"],
  breakglass: [{ arn: `arn:aws:iam::${ACCOUNT}:role/break-glass`, unique_id: "AROAEXAMPLEBREAKGL01" }],
  deploy_assumers: [{ arn: `arn:aws:iam::${ACCOUNT}:role/release-operator`, unique_id: "AROAEXAMPLEDEPLOYR02" }],
  limits: { ...SIGNED_LIMITS, live_acts: 9 },
}) satisfies Readonly<Record<string, Json>>;

/**
 * One keeper: Defend on from the first signature, settings signed after it, then a signed `defend.disable` in force.
 * `standing` is the fold just before the disable; `body` reads a signed body by hash, as the console does.
 */
export function offAfterSettings(settings: Readonly<Record<string, Json>> = SIGNED_LATER) {
  const { L, a } = estate(true);
  const notices: Json[] = [];
  const bodies = new Map<string, string>();
  const put = (kind: string, fields: Readonly<Record<string, Json>>) => {
    const p = L.put(kind, K1, { ...fields }, { key: a });
    notices.push({ record_hash: p.hash, sent_at: iso(p.lm + MIN) });
    L.signCheckpoint({ account_id: ACCOUNT, notices: [...notices] });
    bodies.set(p.body_sha256, p.body_c14n);
    L.wait(4 * DAY);
    return p;
  };
  const changed = put("defend.settings", settings);
  const standing = foldNow(L);
  const disabled = put("defend.disable", {});
  return { L, a, b: null, put, changed, disabled, standing, bodies, body: async (s: string) => bodies.get(s) ?? null };
}

export function foldNow(L: Ledger, offsetMs = 0): FoldState {
  return fold(L.input(), L.now(offsetMs));
}

/**
 * One keeper, Defend on, and a signed removal (`install.decommission`) of the running release, folded an hour into its
 * time in force (past its 72-hour solo lock, noticed by the Witness). `until_ms` is when it runs out.
 */
export function removalInForceFold(): { readonly L: Ledger; readonly state: FoldState; readonly until_ms: number } {
  const { L, a } = estate(true);
  const release = foldNow(L).trust?.adopted?.release_sha256 as string;
  const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const fields = { release_sha256: release, reason: "retire", not_before: at(L.t), expires: at(L.t + 10 * DAY) };
  const p = L.put("install.decommission", K1, fields, { key: a });
  L.signCheckpoint({ account_id: ACCOUNT, notices: [{ record_hash: p.hash, sent_at: at(p.lm + MIN) }] });
  const state = foldNow(L, 3 * DAY + 60 * MIN);
  const d = state.install_records.decommissions.find((x) => x.body_sha256 === p.body_sha256);
  if (d?.status !== "in_force" || d.until_ms === null) throw new Error("the removal is not in force");
  return { L, state, until_ms: d.until_ms };
}

/**
 * What the signing page posts for a response plan: a webauthn signature by `key` over the plan's hash as the challenge,
 * on this ledger's signing party. `o` bends one thing so a test can present a reply that must not verify.
 */
export function planSig(
  key: Key,
  planHashHex: string,
  o: {
    readonly challenge?: string;
    readonly rpId?: string;
    readonly origin?: string;
    readonly flags?: number;
    /** Bytes after the 37 of authenticator data (extension data). */
    readonly extra?: Buffer;
    /** The signature counter the authenticator data carries (default 0). */
    readonly counter?: number;
  } = {},
): Record<string, Json> {
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(o.counter ?? 0);
  const auth = Buffer.concat([
    sha(o.rpId ?? RP_ID),
    Buffer.from([o.flags ?? UP | UV]),
    counter,
    ...(o.extra === undefined ? [] : [o.extra]),
  ]);
  const client = Buffer.from(
    JSON.stringify({
      type: "webauthn.get",
      challenge: o.challenge ?? planChallenge(planHashHex),
      origin: o.origin ?? ORIGIN,
    }),
  );
  return {
    kind: "webauthn",
    credential_id: key.credential_id,
    authenticator_data: b64u(auth),
    client_data_json: b64u(client),
    signature: b64u(sign("sha256", Buffer.concat([auth, sha(client)]), key.priv)),
  };
}

/** A ledger key as the judge's signer, bound to the adapter's roster entry for it. */
export function actKey(k: Key, roster: Roster): TestKey {
  const cred = roster.keepers.flatMap((x) => x.credentials).find((c) => c.credential_id === k.credential_id);
  if (cred === undefined) throw new Error("the key is not in the roster");
  return { keeper: k.keeper, cred, priv: k.priv, counter: k.counter + 1000 };
}

/** An act body for the ledger's install, created at `at` (whole seconds); a renewal names a live act. */
export function body(at: number, o: { cls?: "standard" | "critical"; intent?: "apply" | "renew" } = {}) {
  const b = withClass(actBody(), o.cls ?? "standard");
  const life = (o.cls ?? "standard") === "critical" ? 50 * MIN : 14 * MIN;
  const out: Record<string, Json> = { ...b, instance_id: INSTANCE, created: iso(at), not_after: iso(at + life) };
  if (o.intent === "renew") {
    out.intent = "renew";
    out.act_ref = "7".repeat(64);
    out.plan = { ...(b.plan as Record<string, Json>), intent: "renew" };
  }
  return out;
}

/** The judge's context for a body signed by `signers`, judged at `at + 1 min`, with the adapter's pieces. */
export function judgeCtx(
  b: Record<string, Json>,
  signers: readonly TestKey[],
  at: number,
  pieces: Pick<ActContext, "roster" | "enablement" | "license" | "fold" | "confirmations" | "live_act">,
): ActContext {
  return {
    stored: request(
      b,
      signers.map((k) => signAct(k, canon(b))),
    ),
    last_modified_ms: at + 30_000,
    now: { early: at + MIN, late: at + MIN + 2000 },
    env: { instance_id: INSTANCE, hub_account_id: ACCOUNT },
    replay: { verdict_exists: () => false, decided: () => false },
    cancelled: false,
    ...pieces,
  };
}
