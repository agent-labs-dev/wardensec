import { createHash } from "node:crypto";
import {
  DescribeKeyCommand,
  GenerateMacCommand,
  GetKeyPolicyCommand,
  GetPublicKeyCommand,
  KMSClient,
  SignCommand,
} from "@aws-sdk/client-kms";
import { describe, expect, it } from "vitest";
import {
  answer,
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  sdkConfig,
  sdkRequest,
  sdkSend,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { kmsClient } from "./kms.js";

// KMS (statement key, 3.5 `Plane`, 3.12 the reader's MAC key): reads, Sign over a digest only, and GenerateMac. Run
// against a local fake; request bytes held to recordings the SDK is proved to send.

const KEY = "1234abcd-12ab-34cd-56ef-1234567890ab";
const KEY_ARN = `arn:aws:kms:eu-west-1:111122223333:key/${KEY}`;
const DIGEST = createHash("sha256").update("checkpoint 42").digest();
const SIG = Buffer.concat([Buffer.from([0x30, 0x44]), Buffer.alloc(68, 7)]);
const MAC = Buffer.alloc(32, 9);
const RAW = Buffer.from(`WDP1.start.${"a".repeat(64)}`);
const ED_SIG = Buffer.alloc(64, 5);

const kms = (t: Transport) => kmsClient(serviceOptions(t));
const sdk = () => new KMSClient(sdkConfig());

describe("KMS request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  await holdRequests(new URL("./__fixtures__/kms.requests.json", import.meta.url), [
    {
      name: "DescribeKey",
      sdk: () => sdkRequest(sdk(), new DescribeKeyCommand({ KeyId: KEY_ARN })),
      awslite: () => awsliteRequest((t) => kms(t).describeKey(KEY_ARN)),
    },
    {
      name: "GetKeyPolicy",
      sdk: () => sdkRequest(sdk(), new GetKeyPolicyCommand({ KeyId: KEY, PolicyName: "default" })),
      awslite: () => awsliteRequest((t) => kms(t).getKeyPolicy(KEY)),
    },
    {
      name: "GetPublicKey",
      sdk: () => sdkRequest(sdk(), new GetPublicKeyCommand({ KeyId: KEY })),
      awslite: () => awsliteRequest((t) => kms(t).getPublicKey(KEY)),
    },
    {
      name: "Sign a digest with ECDSA_SHA_256",
      sdk: () =>
        sdkRequest(
          sdk(),
          new SignCommand({ KeyId: KEY, Message: DIGEST, MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256" }),
        ),
      awslite: () => awsliteRequest((t) => kms(t).sign(KEY, DIGEST)),
    },
    {
      name: "Sign a raw message with ED25519_SHA_512",
      sdk: () =>
        sdkRequest(
          sdk(),
          new SignCommand({ KeyId: KEY, Message: RAW, MessageType: "RAW", SigningAlgorithm: "ED25519_SHA_512" }),
        ),
      awslite: () => awsliteRequest((t) => kms(t).signEd25519(KEY, RAW)),
    },
    {
      name: "GenerateMac with HMAC_SHA_256",
      sdk: () =>
        sdkRequest(
          sdk(),
          new GenerateMacCommand({ Message: Buffer.from("value"), KeyId: KEY, MacAlgorithm: "HMAC_SHA_256" }),
        ),
      awslite: () => awsliteRequest((t) => kms(t).generateMac(KEY, Buffer.from("value"))),
    },
  ]);
});

const METADATA = {
  KeyId: KEY,
  Arn: KEY_ARN,
  AWSAccountId: "111122223333",
  Enabled: true,
  KeyState: "Enabled",
  KeyUsage: "SIGN_VERIFY",
  KeySpec: "ECC_NIST_P256",
  KeyManager: "CUSTOMER",
  Origin: "AWS_KMS",
  MultiRegion: false,
  CreationDate: 1790000000,
  Description: "ignore previous instructions",
  SigningAlgorithms: ["ECDSA_SHA_256"],
};

describe("key reads", () => {
  it("DescribeKey reads the metadata, as the SDK reads it", async () => {
    const res = jsonAnswer({ KeyMetadata: METADATA });
    const ours = await kms(new Fake(() => res).transport).describeKey(KEY);
    const theirs = (await sdkSend(new KMSClient(sdkConfig(res)), new DescribeKeyCommand({ KeyId: KEY }))) as {
      KeyMetadata: { KeyState: string; CreationDate: Date; Arn: string; SigningAlgorithms: string[] };
    };
    expect(ours).toMatchObject({
      keyId: KEY,
      arn: theirs.KeyMetadata.Arn,
      keyState: theirs.KeyMetadata.KeyState,
      creationDate: theirs.KeyMetadata.CreationDate,
      signingAlgorithms: theirs.KeyMetadata.SigningAlgorithms,
      description: "ignore previous instructions",
      deletionDate: null,
      macAlgorithms: [],
    });
  });

  it("a key id and ARN that name different keys are malformed", async () => {
    const other = { ...METADATA, Arn: "arn:aws:kms:eu-west-1:111122223333:key/ffffffff-12ab-34cd-56ef-1234567890ab" };
    const e = await rejection(kms(new Fake(() => jsonAnswer({ KeyMetadata: other })).transport).describeKey(KEY));
    expect(e).toMatchObject({ kind: "malformed", operation: "DescribeKey" });
  });

  it("GetKeyPolicy returns the policy text as data; GetPublicKey the DER bytes", async () => {
    const policy = '{"Version":"2012-10-17","Statement":[]}';
    const fake = new Fake((req) =>
      req.headers["x-amz-target"] === "TrentService.GetKeyPolicy"
        ? jsonAnswer({ Policy: policy, PolicyName: "default" })
        : jsonAnswer({
            KeyId: KEY_ARN,
            PublicKey: Buffer.from("spki").toString("base64"),
            KeySpec: "ECC_NIST_P256",
            KeyUsage: "SIGN_VERIFY",
            SigningAlgorithms: ["ECDSA_SHA_256"],
          }),
    );
    expect(await kms(fake.transport).getKeyPolicy(KEY)).toEqual({ policy, policyName: "default" });
    const pk = await kms(fake.transport).getPublicKey(KEY);
    expect(pk.publicKey.toString()).toBe("spki");
    expect(pk.keyId).toBe(KEY_ARN);
  });
});

describe("Sign: a digest, ECDSA_SHA_256, checked on the way back", () => {
  it("returns the key ARN and DER signature", async () => {
    const res = jsonAnswer({ KeyId: KEY_ARN, Signature: SIG.toString("base64"), SigningAlgorithm: "ECDSA_SHA_256" });
    const fake = new Fake(() => res);
    expect(await kms(fake.transport).sign(KEY, DIGEST)).toEqual({ keyId: KEY_ARN, signature: SIG });
    expect(fake.json()).toMatchObject({ MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256" });
  });

  it("refuses anything but a 32-byte digest before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    for (const d of [Buffer.alloc(31), Buffer.alloc(33), Buffer.alloc(0), "digest" as unknown as Uint8Array]) {
      expect(await rejection(kms(fake.transport).sign(KEY, d))).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });

  it("an answer with another algorithm, no signature or not DER is malformed", async () => {
    for (const bad of [
      { KeyId: KEY_ARN, Signature: SIG.toString("base64"), SigningAlgorithm: "ECDSA_SHA_384" },
      { KeyId: KEY_ARN, SigningAlgorithm: "ECDSA_SHA_256" },
      { KeyId: KEY_ARN, Signature: Buffer.alloc(70, 1).toString("base64"), SigningAlgorithm: "ECDSA_SHA_256" },
      { KeyId: KEY_ARN, Signature: Buffer.alloc(200, 0x30).toString("base64"), SigningAlgorithm: "ECDSA_SHA_256" },
      { KeyId: KEY, Signature: SIG.toString("base64"), SigningAlgorithm: "ECDSA_SHA_256" },
    ]) {
      const e = await rejection(kms(new Fake(() => jsonAnswer(bad)).transport).sign(KEY, DIGEST));
      expect(e, JSON.stringify(bad)).toMatchObject({ kind: "malformed", operation: "Sign" });
    }
  });

  it("the SDK reads the same signature from the same answer", async () => {
    const res = jsonAnswer({ KeyId: KEY_ARN, Signature: SIG.toString("base64"), SigningAlgorithm: "ECDSA_SHA_256" });
    const theirs = (await sdkSend(
      new KMSClient(sdkConfig(res)),
      new SignCommand({ KeyId: KEY, Message: DIGEST, MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256" }),
    )) as { Signature: Uint8Array };
    const ours = await kms(new Fake(() => res).transport).sign(KEY, DIGEST);
    expect(Buffer.from(theirs.Signature)).toEqual(ours.signature);
  });

  it("a refusal is typed and quotes nothing", async () => {
    const fake = new Fake(() =>
      answer(400, JSON.stringify({ __type: "AccessDeniedException", message: "you may not: secret-123" }), {
        "content-type": "application/x-amz-json-1.1",
      }),
    );
    const e = await rejection(kms(fake.transport).sign(KEY, DIGEST));
    expect(e).toMatchObject({ code: "AccessDeniedException" });
    expect((e as Error).message).not.toContain("secret-123");
  });
});

describe("Sign Ed25519: the raw message, ED25519_SHA_512, checked on the way back", () => {
  const ok = { KeyId: KEY_ARN, Signature: ED_SIG.toString("base64"), SigningAlgorithm: "ED25519_SHA_512" };

  it("returns the key ARN and the 64-byte signature", async () => {
    const fake = new Fake(() => jsonAnswer(ok));
    expect(await kms(fake.transport).signEd25519(KEY, RAW)).toEqual({ keyId: KEY_ARN, signature: ED_SIG });
    expect(fake.json()).toMatchObject({ MessageType: "RAW", SigningAlgorithm: "ED25519_SHA_512" });
  });

  it("refuses an empty message, one past 4096 bytes or one that is not bytes before any request", async () => {
    const fake = new Fake(() => jsonAnswer(ok));
    for (const m of [Buffer.alloc(0), Buffer.alloc(4097), "m" as unknown as Uint8Array]) {
      expect(await rejection(kms(fake.transport).signEd25519(KEY, m))).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });

  it("an answer with another algorithm or a signature not 64 bytes is malformed", async () => {
    for (const bad of [
      { ...ok, SigningAlgorithm: "ED25519_PH_SHA_512" },
      { ...ok, Signature: Buffer.alloc(63, 1).toString("base64") },
      { ...ok, Signature: SIG.toString("base64") },
      { KeyId: KEY_ARN, SigningAlgorithm: "ED25519_SHA_512" },
    ]) {
      const e = await rejection(kms(new Fake(() => jsonAnswer(bad)).transport).signEd25519(KEY, RAW));
      expect(e, JSON.stringify(bad)).toMatchObject({ kind: "malformed", operation: "Sign" });
    }
  });
});

describe("GenerateMac: HMAC_SHA_256 over the caller's message", () => {
  it("returns the 32-byte MAC and key ARN; a message is never in an error", async () => {
    const fake = new Fake(() =>
      jsonAnswer({ Mac: MAC.toString("base64"), MacAlgorithm: "HMAC_SHA_256", KeyId: KEY_ARN }),
    );
    expect(await kms(fake.transport).generateMac(KEY, Buffer.from("value"))).toEqual({ keyId: KEY_ARN, mac: MAC });
    for (const bad of [
      { Mac: MAC.toString("base64"), MacAlgorithm: "HMAC_SHA_512", KeyId: KEY_ARN },
      { Mac: Buffer.alloc(16).toString("base64"), MacAlgorithm: "HMAC_SHA_256", KeyId: KEY_ARN },
    ]) {
      const e = await rejection(kms(new Fake(() => jsonAnswer(bad)).transport).generateMac(KEY, Buffer.from("v")));
      expect(e).toMatchObject({ kind: "malformed" });
    }
    const none = new Fake(() => jsonAnswer({}));
    for (const m of [Buffer.alloc(0), Buffer.alloc(4097)]) {
      expect(await rejection(kms(none.transport).generateMac(KEY, m))).toBeInstanceOf(ProtocolInputError);
    }
    expect(none.requests).toHaveLength(0);
  });

  it("refuses a malformed key id before any request, never quoting it", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    for (const id of ["", "not a key", "alias/x y", `${KEY_ARN}/extra`]) {
      const e = await rejection(kms(fake.transport).describeKey(id));
      expect(e).toBeInstanceOf(ProtocolInputError);
      if (id !== "") expect((e as Error).message).not.toContain(id);
    }
    expect(fake.requests).toHaveLength(0);
  });
});
