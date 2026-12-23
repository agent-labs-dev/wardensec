import { createHash, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import { NO_OPERATORS } from "../model/config.js";
import type { RunRequest } from "../model/run-request.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { keeperSigningKeys } from "./keeper-keys.js";
import { runRequestBodyHash, runRequestRefusal } from "./run-requests.js";
import { challengeFor } from "./webauthn.js";

// genesis makes the founder's passkey in the authority roster and nowhere else. The keys that may sign a run
// request or a plan are that roster's confirmed keepers' live keys, none frozen.

const RP = "sign.wardensec.example.com";
const K1 = keeperId(1);

function genesisWith(key: ReturnType<typeof newKey>): FoldState {
  const L = new Ledger();
  L.genesis([key]);
  return fold(L.input(), L.now());
}

function assertion(key: ReturnType<typeof newKey>, hash: string) {
  const client = Buffer.from(
    JSON.stringify({ type: "webauthn.get", challenge: challengeFor(hash), origin: `https://${RP}` }),
  );
  const auth = Buffer.concat([createHash("sha256").update(RP).digest(), Buffer.from([0x05]), Buffer.alloc(4)]);
  const signed = Buffer.concat([auth, createHash("sha256").update(client).digest()]);
  return {
    credential_id: key.credential_id,
    authenticator_data: auth.toString("base64url"),
    client_data_json: client.toString("base64url"),
    signature: sign("sha256", signed, key.priv).toString("base64url"),
  };
}

describe("keeperSigningKeys", () => {
  it("lists the passkey genesis made, in the form the verifier takes", () => {
    const a = newKey(K1);
    const keys = keeperSigningKeys(genesisWith(a));
    expect(keys).toHaveLength(1);
    expect(keys[0]).toMatchObject({ keeper_id: K1, enrolled_seq: 0, credential: { id: a.credential_id, alg: -7 } });
    expect(Buffer.from(keys[0]?.credential.public_key ?? "", "base64").toString("base64url")).toBe(a.spki);
  });

  it("a run request signed by the genesis passkey verifies with no operators file at all", () => {
    const a = newKey(K1);
    const keys = keeperSigningKeys(genesisWith(a)).map((k) => k.credential);
    const body = {
      v: 1 as const,
      kind: "run" as const,
      instance_id: "4i4nsk4g",
      created: "2026-11-06T21:23:00.000Z",
      not_after: "2026-11-06T21:33:00.000Z",
      actor: "founder@example.com",
      nonce: "q2Jk0x9vW3lN8sRt5yUe1A",
      note: "scan now",
    };
    const hash = runRequestBodyHash(body);
    const request = { ...body, sig: assertion(a, hash) } as unknown as RunRequest;
    const c = { instanceId: "4i4nsk4g", operators: NO_OPERATORS, rpId: RP, now: new Date("2026-11-06T21:24:00Z") };
    expect(runRequestRefusal(request, hash, { ...c, keeperKeys: keys })).toBeNull();
    // without the roster, the same request is refused
    expect(runRequestRefusal(request, hash, c)).toBe("not_operator");
    // another key the roster does not hold signs nothing
    const other = newKey(keeperId(2));
    const forged = { ...body, sig: assertion(other, hash) } as unknown as RunRequest;
    expect(runRequestRefusal(forged, hash, { ...c, keeperKeys: keys })).toBe("not_operator");
  });

  it("leaves out frozen, revoked and distrusted keys, keepers not confirmed, and every key of a degraded fold", () => {
    const a = newKey(K1);
    const base = genesisWith(a);
    const keeper = base.roster.keepers[0];
    const cred = keeper?.credentials[0];
    if (keeper === undefined || cred === undefined) throw new Error("no founder");
    const withKeeper = (k: object, over: Partial<FoldState> = {}) =>
      ({ ...base, roster: { ...base.roster, keepers: [{ ...keeper, ...k }] }, ...over }) as FoldState;
    const frozen = { credential_id: cred.credential_id, in_force: true } as FoldState["freezes"][number];
    expect(keeperSigningKeys(withKeeper({}, { freezes: [frozen] }))).toEqual([]);
    expect(keeperSigningKeys(withKeeper({}, { freezes: [{ ...frozen, in_force: false }] }))).toHaveLength(1);
    for (const state of ["revoked", "distrusted"] as const) {
      expect(keeperSigningKeys(withKeeper({ credentials: [{ ...cred, state }] }))).toEqual([]);
    }
    for (const state of ["pending_confirm", "removed"] as const) {
      expect(keeperSigningKeys(withKeeper({ state }))).toEqual([]);
    }
    expect(keeperSigningKeys({ ...base, degraded: {} } as unknown as FoldState)).toEqual([]);
    expect(keeperSigningKeys({ ...base, status: "awaiting_genesis" } as FoldState)).toEqual([]);
  });
});
