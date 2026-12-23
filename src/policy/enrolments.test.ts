import { createHash, sign as cryptoSign, generateKeyPairSync, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { ALB_KID, ALB_PINS, ALB_REGION, albKeyPem, albKeys, albToken } from "../console/__fixtures__/alb.js";
import { albKeySourceFor, HttpAlbKeySource } from "../console/alb.js";
import type { ApprovalQuorum } from "../model/config.js";
import { consoleProvider, type OperatorCredential, OperatorsFile } from "../model/config.js";
import type { EnrolmentBody, EnrolmentRecord } from "../model/enrolment.js";
import { stateKeys } from "../model/manifest.js";
import { sha256Hex } from "../model/primitives.js";
import {
  credentialsOfDevices,
  type FakeRegistrar,
  fakeRegistrar,
  type TestAuthenticator,
  testAuthenticator,
} from "../signer/__fixtures__/browser.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { canonical } from "./canonical.js";
import {
  albPinsOf,
  appendEnrolment,
  type EnrolmentContext,
  enrolmentBodyHash,
  enrolmentRecordHash,
  floorBreached,
  latestEnrolmentAnchor,
  NO_ENROLMENT_ANCHOR,
  readEnrolments,
  resolveOperators,
  spkiFingerprint,
} from "./enrolments.js";

// The credential ledger as the scanner reads it. The operators file says who may sign; this ledger
// says which keys they hold. Every test here is the scanner's own view: a bucket, a chain, and no console anywhere in
// the trust path.

const RP = "sign.wardensec.example.com";
const NOW = new Date("2026-09-12T10:00:00Z");
const CREATED = "2026-09-12T09:00:00Z";
const ALICE = "alice@example.com";
const BOB = "bob@example.com";
const ALICE_SUB = "cognito:7d3b8e2a-1c4f-4a6b-9d8e-2f1a3b4c5d6e";

it("has no enrolment pins or key source without console or console.edge", () => {
  for (const cfg of [undefined, null, {}, { provider: "alb-cognito" as const }]) {
    expect(consoleProvider(cfg)).toBeNull();
    expect(albPinsOf(cfg)).toBeNull();
    expect(albKeySourceFor(albPinsOf(cfg))).toBeNull();
  }
  const { albArn, clientId, userPoolId } = ALB_PINS;
  expect(albPinsOf({ edge: { alb_arn: albArn, client_id: clientId, user_pool_id: userPoolId } })).toEqual(ALB_PINS);
});

function store(): { state: StateStore; bucket: ReturnType<typeof fakeBucket> } {
  const bucket = fakeBucket();
  return {
    bucket,
    state: new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }),
  };
}

function file(operators: { email: string; credentials: readonly OperatorCredential[] }[]): OperatorsFile {
  return OperatorsFile.parse({ viewers: [], operators, approvals: {} });
}

function context(operators: OperatorsFile, over: Partial<EnrolmentContext> = {}): EnrolmentContext {
  return { instanceId: INSTANCE, operators, rpId: RP, now: NOW, edge: ALB_PINS, edgeKeys: albKeys(), ...over };
}

// The load balancer's statement that this person stood at the door, as the console records it: the token, the key id
// and the PEM it verified under, so a scan hours later needs nothing from AWS.
function edgeIdentity(email = ALICE, sub = ALICE_SUB.slice("cognito:".length)) {
  return {
    provider: "alb-cognito" as const,
    token: albToken({ claims: { sub, email, email_verified: "true" } }),
    kid: ALB_KID,
    key_pem: albKeyPem(),
  };
}

interface Enrolment {
  body: EnrolmentBody;
  hash: string;
  entry: Parameters<typeof appendEnrolment>[1];
}

async function enrolment(
  device: FakeRegistrar,
  over: {
    actor?: string;
    actorSub?: string;
    existing?: TestAuthenticator;
    first?: boolean;
    created?: string;
    challenge?: Buffer;
    edge?: ReturnType<typeof edgeIdentity> | null;
  } = {},
): Promise<Enrolment> {
  const actor = over.actor ?? ALICE;
  const first = over.first ?? over.existing === undefined;
  const made = (await device.create({
    publicKey: { challenge: over.challenge ?? randomBytes(32) },
  })) as { rawId: ArrayBuffer; response: { clientDataJSON: ArrayBuffer; attestationObject: ArrayBuffer } };
  const body: EnrolmentBody = {
    v: 1,
    kind: "enroll_credential",
    instance_id: INSTANCE,
    created: over.created ?? CREATED,
    actor,
    actor_sub: over.actorSub ?? ALICE_SUB,
    nonce: randomBytes(18).toString("base64url"),
    note: "Registered on the console's Passkeys page.",
    first,
    credential: {
      id: Buffer.from(made.rawId).toString("base64url"),
      alg: -7,
      public_key: device.spki.toString("base64"),
      added: over.created ?? CREATED,
    },
    attestation: {
      client_data_json: Buffer.from(made.response.clientDataJSON).toString("base64url"),
      attestation_object: Buffer.from(made.response.attestationObject).toString("base64url"),
    },
  };
  const hash = enrolmentBodyHash(body);
  const edge = over.edge === undefined ? (first ? edgeIdentity(actor) : undefined) : (over.edge ?? undefined);
  return {
    body,
    hash,
    entry: {
      body,
      sig: {
        credential: device.sign(hash),
        ...(over.existing === undefined ? {} : { existing: over.existing.sign(hash) }),
      },
      ...(edge === undefined ? {} : { edge_identity: edge }),
    },
  };
}

function revocation(
  target: OperatorCredential,
  signedBy: TestAuthenticator,
  over: { actor?: string; created?: string } = {},
): { body: EnrolmentBody; entry: Parameters<typeof appendEnrolment>[1] } {
  const body: EnrolmentBody = {
    v: 1,
    kind: "revoke_credential",
    instance_id: INSTANCE,
    created: over.created ?? CREATED,
    actor: over.actor ?? ALICE,
    actor_sub: ALICE_SUB,
    nonce: randomBytes(18).toString("base64url"),
    note: "Lost the laptop.",
    credential_id: target.id,
    spki_fingerprint: spkiFingerprint(target.public_key),
    scope: "credential",
  };
  return { body, entry: { body, sig: { existing: signedBy.sign(enrolmentBodyHash(body)) } } };
}

let counter = 0;
const nextId = () => `E-01J9Q7${String(counter++).padStart(20, "0")}`;

// A file that asks for two operators on every kind: what a revocation floor has to answer to.
const PAIR: ApprovalQuorum = { critical_suppress: 2, accept_class: 2, overlay: 2 };

describe("the credential ledger", () => {
  it("accepts a first passkey on the load balancer's signature alone, and nothing else on it", async () => {
    const { state } = store();
    const operators = file([{ email: ALICE, credentials: [] }]);
    const device = fakeRegistrar(-7, RP);
    const one = await enrolment(device);
    await appendEnrolment(state, one.entry, nextId);
    const set = await readEnrolments(state, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
    expect(set.broken).toBeNull();
    expect(set.refused).toEqual([]);
    expect(resolveOperators(operators, set).operators[0]?.credentials).toEqual([one.body.credential]);

    // A token for somebody else, paired with this person's ceremony, is what a compromised console would try. The
    // scanner takes the person from the token's own claims, so the pairing gets nothing.
    const { state: other } = store();
    const swapped = await enrolment(fakeRegistrar(-7, RP), {
      edge: edgeIdentity(BOB, "0a1b2c3d-4e5f-4061-8273-8495a6b7c8d9"),
    });
    await appendEnrolment(other, swapped.entry, nextId);
    const refused = await readEnrolments(other, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
    expect(refused.refused.map((r) => r.why)).toEqual(["edge_identity"]);
    expect(resolveOperators(operators, refused).operators[0]?.credentials).toEqual([]);
  });

  it("refuses a first enrolment where nothing signed for the edge, and under a provider that signs nothing", async () => {
    const { state } = store();
    const operators = file([{ email: ALICE, credentials: [] }]);
    const one = await enrolment(fakeRegistrar(-7, RP), { edge: null });
    await appendEnrolment(state, one.entry, nextId);
    expect((await readEnrolments(state, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR })).refused).toEqual([
      { id: expect.stringMatching(/^E-/), why: "edge_identity", body_hash: one.hash },
    ]);
    // cloudflare-access signs nothing this scanner can re-check, so a first passkey there stays a pull request.
    const { state: cf } = store();
    const proper = await enrolment(fakeRegistrar(-7, RP));
    await appendEnrolment(cf, proper.entry, nextId);
    const set = await readEnrolments(cf, { ...context(operators, { edge: null }), anchor: NO_ENROLMENT_ANCHOR });
    expect(set.refused.map((r) => r.why)).toEqual(["edge_identity"]);
  });

  it("takes the key from the ceremony, not from the body, and refuses a swap", async () => {
    const { state } = store();
    const alice = testAuthenticator(ALICE, RP);
    const operators = file([{ email: ALICE, credentials: [alice.credential] }]);
    const device = fakeRegistrar(-7, RP);
    const mine = fakeRegistrar(-7, RP);
    const one = await enrolment(device, { existing: alice });
    // The body names a key the authenticator never made. Everything else about the record is genuine.
    const body = { ...one.body, credential: { ...one.body.credential, public_key: mine.spki.toString("base64") } };
    await appendEnrolment(state, { ...one.entry, body } as never, nextId);
    const set = await readEnrolments(state, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
    expect(set.refused.map((r) => r.why)).toEqual(["attestation"]);
  });

  it("makes a first enrolment unreachable once a person has ever held a key, and spends each ceremony once", async () => {
    const { state } = store();
    const alice = testAuthenticator(ALICE, RP);
    const operators = file([{ email: ALICE, credentials: [alice.credential] }]);
    const claimed = await enrolment(fakeRegistrar(-7, RP), { first: true });
    await appendEnrolment(state, claimed.entry, nextId);

    const challenge = randomBytes(32);
    const once = await enrolment(fakeRegistrar(-7, RP), { existing: alice, challenge });
    await appendEnrolment(state, once.entry, nextId);
    const twice = await enrolment(fakeRegistrar(-7, RP), { existing: alice, challenge });
    await appendEnrolment(state, twice.entry, nextId);

    const set = await readEnrolments(state, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
    expect(set.refused.map((r) => r.why)).toEqual(["not_first", "challenge_reused"]);
    expect(set.enrolled.map((e) => e.id)).toEqual([set.enrolled[0]?.id]);
  });

  it("does not let a duplicate append take the key it copied away", async () => {
    const { state } = store();
    const alice = testAuthenticator(ALICE, RP);
    const operators = file([{ email: ALICE, credentials: [alice.credential] }]);
    const one = await enrolment(fakeRegistrar(-7, RP), { existing: alice });
    await appendEnrolment(state, one.entry, nextId);
    await appendEnrolment(state, one.entry, nextId);
    const set = await readEnrolments(state, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
    expect(set.refused.map((r) => r.why)).toEqual(["replay"]);

    // The next run carries that refusal forward in its anchor. A replay is refused for where it sits, not for what
    // it says, so remembering its body hash must not cancel the record it copied.
    const next = await readEnrolments(state, {
      ...context(operators),
      anchor: { head: null, count: 0, hash: null, refused: set.refused },
    });
    expect(next.refused.map((r) => r.why)).toEqual(["replay"]);
    expect(resolveOperators(operators, next).operators[0]?.credentials).toHaveLength(2);
  });

  it("refuses a record dated before the one in front of it", async () => {
    const { state } = store();
    const alice = testAuthenticator(ALICE, RP);
    const operators = file([{ email: ALICE, credentials: [alice.credential] }]);
    await appendEnrolment(state, (await enrolment(fakeRegistrar(-7, RP), { existing: alice })).entry, nextId);
    const older = await enrolment(fakeRegistrar(-7, RP), { existing: alice, created: "2026-09-11T09:00:00Z" });
    await appendEnrolment(state, older.entry, nextId);
    const set = await readEnrolments(state, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
    expect(set.refused.map((r) => r.why)).toEqual(["out_of_order"]);
  });

  it("subtracts a revoked key for good, whatever the operators file says afterwards", async () => {
    const { state } = store();
    const alice = testAuthenticator(ALICE, RP);
    const second = fakeRegistrar(-7, RP);
    const operators = file([{ email: ALICE, credentials: [alice.credential] }]);
    const added = await enrolment(second, { existing: alice });
    await appendEnrolment(state, added.entry, nextId);
    await appendEnrolment(state, revocation(alice.credential, second).entry, nextId);

    const set = await readEnrolments(state, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
    expect(set.revoked.map((r) => r.credential_id)).toEqual([alice.credential.id]);
    expect(resolveOperators(operators, set).operators[0]?.credentials.map((c) => c.id)).toEqual([
      added.body.credential?.id,
    ]);
    // A pull request that pastes the same line back does not revive it: the tombstone is the key's fingerprint.
    const readded = file([
      { email: ALICE, credentials: [alice.credential, added.body.credential as OperatorCredential] },
    ]);
    const again = await readEnrolments(state, { ...context(readded), anchor: NO_ENROLMENT_ANCHOR });
    expect(resolveOperators(readded, again).operators[0]?.credentials.map((c) => c.id)).toEqual([
      added.body.credential?.id,
    ]);
  });

  it("refuses a revocation of anybody else's key, and one signed by the key it withdraws", async () => {
    const { state } = store();
    const alice = testAuthenticator(ALICE, RP);
    const bob = testAuthenticator(BOB, RP);
    const operators = file([
      { email: ALICE, credentials: [alice.credential] },
      { email: BOB, credentials: [bob.credential] },
    ]);
    await appendEnrolment(state, revocation(bob.credential, alice, { actor: ALICE }).entry, nextId);
    await appendEnrolment(state, revocation(alice.credential, alice).entry, nextId);
    const set = await readEnrolments(state, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
    expect(set.refused.map((r) => r.why)).toEqual(["not_own_credential", "self_revocation_signature"]);
    // Nobody lost a key: this is the whole answer to one operator locking every other one out of the console.
    expect(resolveOperators(operators, set).operators.map((o) => o.credentials.length)).toEqual([1, 1]);
  });

  it("keeps a floor under any future widening of revocation", () => {
    const alice = testAuthenticator(ALICE, RP);
    const bob = testAuthenticator(BOB, RP);
    const both = file([
      { email: ALICE, credentials: [alice.credential] },
      { email: BOB, credentials: [bob.credential] },
    ]);
    const one = file([
      { email: ALICE, credentials: [alice.credential] },
      { email: BOB, credentials: [] },
    ]);
    // Two operators must be able to sign where the file asks for two, so taking the estate to one is a breach.
    expect(floorBreached({ ...both, approvals: PAIR }, { ...one, approvals: PAIR }, PAIR)).toBe(true);
    // The same subtraction is no breach where the file asks for one signature, which is the product's default.
    expect(floorBreached(both, one, both.approvals)).toBe(false);
    // And a revocation that takes nobody's last key away is never a breach.
    expect(floorBreached({ ...both, approvals: PAIR }, { ...both, approvals: PAIR }, PAIR)).toBe(false);
  });

  it("holds the whole ledger when a record was rewritten, a link does not match, or the head rolled back", async () => {
    const { state, bucket } = store();
    const alice = testAuthenticator(ALICE, RP);
    const operators = file([{ email: ALICE, credentials: [alice.credential] }]);
    const first = await appendEnrolment(
      state,
      (await enrolment(fakeRegistrar(-7, RP), { existing: alice })).entry,
      nextId,
    );
    const second = await appendEnrolment(
      state,
      (await enrolment(fakeRegistrar(-7, RP), { existing: alice })).entry,
      nextId,
    );
    const anchor = { head: second.id, count: 2, hash: second.hash, refused: [] };
    expect((await readEnrolments(state, { ...context(operators), anchor })).broken).toBeNull();

    // A record rewritten in place: its body does not hash to what the chain records.
    const rewritten: EnrolmentRecord = { ...first, body: { ...first.body, note: "Something else entirely." } };
    bucket.objects.set(stateKeys.consoleEnrolment(INSTANCE, first.id), Buffer.from(canonical(rewritten), "utf8"));
    expect((await readEnrolments(state, { ...context(operators), anchor })).broken?.why).toBe("hash");

    // A head pointed back at the first record, with the anchor naming the second: a rollback, not a shorter ledger.
    const { state: rolled } = store();
    const only = await appendEnrolment(
      rolled,
      (await enrolment(fakeRegistrar(-7, RP), { existing: alice })).entry,
      nextId,
    );
    const set = await readEnrolments(rolled, {
      ...context(operators),
      anchor: { head: "E-01J9Q7ZZZZZZZZZZZZZZZZZZZZ", count: 2, hash: only.hash, refused: [] },
    });
    expect(set.broken?.why).toBe("rollback");
    // A broken ledger contributes nothing and takes nothing away: the file's own passkeys still sign.
    expect(resolveOperators(operators, set).operators[0]?.credentials).toEqual([alice.credential]);
  });

  it("verifies nothing without a signing hostname, and holds the ledger rather than refusing every key", async () => {
    const { state } = store();
    const alice = testAuthenticator(ALICE, RP);
    const operators = file([{ email: ALICE, credentials: [alice.credential] }]);
    await appendEnrolment(state, (await enrolment(fakeRegistrar(-7, RP), { existing: alice })).entry, nextId);
    const set = await readEnrolments(state, {
      ...context(operators, { rpId: undefined }),
      anchor: NO_ENROLMENT_ANCHOR,
    });
    expect(set.broken?.why).toBe("no_signing_hostname");
    expect(set.refused).toEqual([]);
    expect(resolveOperators(operators, set).operators[0]?.credentials).toEqual([alice.credential]);
  });

  it("chains and hashes each record the way the decision ledger does", async () => {
    const { state } = store();
    const alice = testAuthenticator(ALICE, RP);
    const one = await enrolment(fakeRegistrar(-7, RP), { existing: alice });
    const record = await appendEnrolment(state, one.entry, nextId);
    expect(record.prev).toBeNull();
    expect(record.prev_hash).toBeNull();
    expect(record.body_hash).toBe(sha256Hex(canonical(record.body)));
    expect(record.hash).toBe(enrolmentRecordHash(record));
    const next = await appendEnrolment(
      state,
      (await enrolment(fakeRegistrar(-7, RP), { existing: alice })).entry,
      nextId,
    );
    expect([next.prev, next.prev_hash]).toEqual([record.id, record.hash]);
    // The edge proof is inside the record hash, so a console cannot swap a first enrolment's token afterwards
    // without breaking the chain.
    const withEdge = await appendEnrolment(state, (await enrolment(fakeRegistrar(-7, RP))).entry, nextId);
    expect(enrolmentRecordHash({ ...withEdge, edge_identity: undefined })).not.toBe(withEdge.hash);
  });

  it("gives a device that signs for another origin nothing", async () => {
    const { state } = store();
    const alice = testAuthenticator(ALICE, RP);
    const operators = file([{ email: ALICE, credentials: [alice.credential] }]);
    // The ceremony happened on some other hostname: rp.id is the signer's and only the signer's.
    const elsewhere = fakeRegistrar(-7, "sign.attacker.example.com");
    const one = await enrolment(elsewhere, { existing: alice });
    await appendEnrolment(state, one.entry, nextId);
    const set = await readEnrolments(state, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
    expect(set.refused.map((r) => r.why)).toEqual(["attestation"]);
    expect(credentialsOfDevices([alice])).toBeTypeOf("function");
  });

  it("refuses a self-signed edge_identity.key_pem and fails closed without a trusted ALB key resolver", async () => {
    const attacker = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const attackerPem = attacker.publicKey.export({ type: "spki", format: "pem" }).toString();
    const operators = file([{ email: ALICE, credentials: [] }]);
    const freshKid = "11111111-2222-4333-8444-555555555555";

    for (const kid of [ALB_KID, freshKid]) {
      const { state } = store();
      const forged = await enrolment(fakeRegistrar(-7, RP), {
        edge: {
          provider: "alb-cognito",
          token: albToken({
            key: attacker.privateKey,
            header: { kid },
            claims: { sub: ALICE_SUB.slice("cognito:".length), email: ALICE, email_verified: "true" },
          }),
          kid,
          key_pem: attackerPem,
        },
      });
      await appendEnrolment(state, forged.entry, nextId);
      const set = await readEnrolments(state, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
      expect(
        set.refused.map((r) => r.why),
        kid,
      ).toEqual(["edge_identity"]);
      expect(resolveOperators(operators, set).operators[0]?.credentials).toEqual([]);
    }

    // Omitting edgeKeys or passing null fails closed even when the S3 record carries a valid embedded PEM.
    const { state: noResolver } = store();
    await appendEnrolment(noResolver, (await enrolment(fakeRegistrar(-7, RP))).entry, nextId);
    for (const edgeKeys of [undefined, null] as const) {
      const set = await readEnrolments(noResolver, {
        ...context(operators, { edgeKeys }),
        anchor: NO_ENROLMENT_ANCHOR,
      });
      expect(
        set.refused.map((r) => r.why),
        String(edgeKeys),
      ).toEqual(["edge_identity"]);
      expect(resolveOperators(operators, set).operators[0]?.credentials).toEqual([]);
    }

    // Production key resolution fetches from AWS ALB's public key endpoint and ignores a tampered key_pem in S3.
    const { state: httpState } = store();
    const fetched: string[] = [];
    const httpKeys = new HttpAlbKeySource(
      ALB_REGION,
      (url) => {
        fetched.push(url);
        return Promise.resolve(new Response(albKeyPem()));
      },
      () => NOW.getTime(),
    );
    const genuine = await enrolment(fakeRegistrar(-7, RP), {
      edge: { ...edgeIdentity(ALICE), key_pem: attackerPem },
    });
    await appendEnrolment(httpState, genuine.entry, nextId);
    const resolved = await readEnrolments(httpState, {
      ...context(operators, { edgeKeys: httpKeys }),
      anchor: NO_ENROLMENT_ANCHOR,
    });
    expect(resolved.refused).toEqual([]);
    expect(fetched).toEqual([`https://public-keys.auth.elb.${ALB_REGION}.amazonaws.com/${ALB_KID}`]);
    expect(resolveOperators(operators, resolved).operators[0]?.credentials).toHaveLength(1);
  });

  it("refuses malformed attestation challenges, expectedChallenge mismatches, and existing-key signCount rollbacks", async () => {
    const operators = file([{ email: ALICE, credentials: [] }]);
    // Short (<32 byte) challenge inside clientDataJSON fails attestation even though it parses as JSON.
    const { state: shortState } = store();
    const shortChallenge = await enrolment(fakeRegistrar(-7, RP), { challenge: Buffer.from("short") });
    await appendEnrolment(shortState, shortChallenge.entry, nextId);
    const shortRes = await readEnrolments(shortState, { ...context(operators), anchor: NO_ENROLMENT_ANCHOR });
    expect(shortRes.refused.map((r) => r.why)).toEqual(["attestation"]);

    // expectedChallenge mismatch fails attestation cleanly.
    const { state: mismatchState } = store();
    const expected = randomBytes(32).toString("base64url");
    const other = randomBytes(32);
    const mismatched = await enrolment(fakeRegistrar(-7, RP), { challenge: other });
    await appendEnrolment(mismatchState, mismatched.entry, nextId);
    const mismatchRes = await readEnrolments(mismatchState, {
      ...context(operators, { expectedChallenge: expected }),
      anchor: NO_ENROLMENT_ANCHOR,
    });
    expect(mismatchRes.refused.map((r) => r.why)).toEqual(["attestation"]);

    // Monotonic signCount on an existing device-bound key: rollback/equal counter after a higher counter is refused.
    const { state: counterState } = store();
    const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const credId = randomBytes(24).toString("base64url");
    const aliceCred: OperatorCredential = {
      id: credId,
      alg: -7,
      public_key: pair.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
      added: CREATED,
    };
    const opsWithAlice = file([{ email: ALICE, credentials: [aliceCred] }]);
    const signExisting = (bodyHash: string, count: number) => {
      const counterBuf = Buffer.alloc(4);
      counterBuf.writeUInt32BE(count, 0);
      const auth = Buffer.concat([createHash("sha256").update(RP).digest(), Buffer.from([0x05]), counterBuf]);
      const client = Buffer.from(
        JSON.stringify({
          type: "webauthn.get",
          challenge: Buffer.from(bodyHash, "hex").toString("base64url"),
          origin: `https://${RP}`,
        }),
      );
      const sig = cryptoSign(
        "sha256",
        Buffer.concat([auth, createHash("sha256").update(client).digest()]),
        pair.privateKey,
      );
      return {
        credential_id: credId,
        authenticator_data: auth.toString("base64url"),
        client_data_json: client.toString("base64url"),
        signature: sig.toString("base64url"),
      };
    };
    const one = await enrolment(fakeRegistrar(-7, RP), { first: false });
    await appendEnrolment(
      counterState,
      { ...one.entry, sig: { ...one.entry.sig, existing: signExisting(one.hash, 5) } },
      nextId,
    );
    const two = await enrolment(fakeRegistrar(-7, RP), { first: false });
    await appendEnrolment(
      counterState,
      { ...two.entry, sig: { ...two.entry.sig, existing: signExisting(two.hash, 3) } },
      nextId,
    );
    const counterRes = await readEnrolments(counterState, {
      ...context(opsWithAlice),
      anchor: NO_ENROLMENT_ANCHOR,
    });
    expect(counterRes.enrolled).toHaveLength(1);
    expect(counterRes.refused.map((r) => r.why)).toEqual(["signature"]);
  });
});

// The anchor the next run pins its walk to comes from the newest manifest that recorded this ledger. It was keyed on
// the decision ledger's head, which no run writes any more, so every walk found no anchor; it is keyed on this
// ledger's own head now.
describe("latestEnrolmentAnchor", () => {
  const ENROLMENT = "E-01J9Q7AAAAAAAAAAAAAAAAAAAA";
  const manifests: Record<string, Record<string, unknown> | null> = {
    r3: { run_id: "r3" },
    r2: {
      run_id: "r2",
      enrolments_head: ENROLMENT,
      enrolments_head_hash: "a".repeat(64),
      enrolments_count: 2,
      enrolments_refused: [],
    },
    r1: { run_id: "r1", enrolments_head: null, enrolments_count: 0, enrolments_head_hash: null },
  };
  const fake = { getManifest: async (id: string) => manifests[id] ?? null } as unknown as StateStore;
  const listing = ["r3", "r2", "r1"].map((run_id) => ({ run_id, manifest: true })) as never;

  it("reads the newest manifest that recorded the credential ledger", async () => {
    expect(await latestEnrolmentAnchor(fake, listing)).toEqual({
      head: ENROLMENT,
      count: 2,
      hash: "a".repeat(64),
      refused: [],
    });
  });

  it("reads none when no manifest recorded it", async () => {
    expect(await latestEnrolmentAnchor(fake, [{ run_id: "r3", manifest: true }] as never)).toEqual(NO_ENROLMENT_ANCHOR);
  });
});
