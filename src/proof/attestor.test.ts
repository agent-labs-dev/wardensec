import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { END, RUN, START, STORE_ID } from "./__fixtures__/anchor-events.js";
import {
  boundaryUnchanged,
  type EstateKeyPort,
  type LakePort,
  type QueryState,
  rawEd25519,
  runAnchorQuery,
  signWithEstateKey,
} from "./attestor.js";
import { canonicalQuery } from "./lake.js";

const h = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");

function ed25519Port(): EstateKeyPort & { spki: Buffer } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  return { spki, publicKey: async () => spki, sign: async (m) => sign(null, m, privateKey) };
}

describe("signing with the estate key", () => {
  it("returns a signature that verifies and the fingerprint of the raw public key", async () => {
    const key = ed25519Port();
    const msg = Buffer.from("WDP1.statement.00");
    const s = await signWithEstateKey(msg, key);
    expect(s.signature.length).toBe(64);
    expect(s.keySha256).toBe(h(rawEd25519(key.spki)));
  });

  it("refuses a signature that does not verify under the key's own public half", async () => {
    const key = ed25519Port();
    const other = ed25519Port();
    await expect(signWithEstateKey(Buffer.from("m"), { ...key, sign: other.sign })).rejects.toThrow(/does not verify/);
    await expect(signWithEstateKey(Buffer.from("m"), { ...key, sign: async () => new Uint8Array(64) })).rejects.toThrow(
      /does not verify/,
    );
  });

  it("refuses a small-order or non-canonical key before it signs anything", async () => {
    const prefix = Buffer.from("302a300506032b6570032100", "hex");
    let signed = 0;
    for (const point of [
      "0100000000000000000000000000000000000000000000000000000000000000",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ]) {
      const spki = Buffer.concat([prefix, Buffer.from(point, "hex")]);
      const port: EstateKeyPort = {
        publicKey: async () => spki,
        sign: () => {
          signed += 1;
          return Promise.resolve(new Uint8Array(64));
        },
      };
      expect(() => rawEd25519(spki)).toThrow(/small-order or non-canonical/);
      await expect(signWithEstateKey(Buffer.from("m"), port)).rejects.toThrow(/small-order or non-canonical/);
    }
    expect(signed).toBe(0);
  });

  it("refuses a key that is not Ed25519 and a message KMS cannot sign raw", async () => {
    const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const ec = publicKey.export({ format: "der", type: "spki" });
    await expect(signWithEstateKey(Buffer.from("m"), { ...ed25519Port(), publicKey: async () => ec })).rejects.toThrow(
      /not an Ed25519 key/,
    );
    await expect(signWithEstateKey(new Uint8Array(4097), ed25519Port())).rejects.toThrow(/1 to 4096/);
    await expect(signWithEstateKey(new Uint8Array(0), ed25519Port())).rejects.toThrow(/1 to 4096/);
  });
});

describe("boundary re-read", () => {
  it("holds only for the exact document the order was signed over", () => {
    const doc = '{"Version":"2012-10-17","Statement":[]}';
    expect(boundaryUnchanged(doc, h(doc))).toBe(true);
    expect(boundaryUnchanged(`${doc} `, h(doc))).toBe(false);
  });
});

describe("anchor query", () => {
  const scope = { run: RUN, eventDataStoreId: STORE_ID, start: START, end: END };
  const r1 = Buffer.from("result one");
  const signFile = (hashes: string[]) =>
    Buffer.from(
      JSON.stringify({
        version: "1.0",
        region: "eu-west-1",
        files: hashes.map((fileHashValue, i) => ({ fileHashValue, fileName: `result_${i + 1}.csv.gz` })),
        hashAlgorithm: "SHA-256",
        signatureAlgorithm: "SHA256withRSA",
        queryCompleteTime: "2026-10-30T18:05:00Z",
        hashSignature: "ab",
        publicKeyFingerprint: "cd",
      }),
    );

  function lake(over: Partial<QueryState> = {}, polls = 2, sign = signFile([h(r1)])): LakePort & { sent: string[] } {
    let n = 0;
    const sent: string[] = [];
    return {
      sent,
      startQuery(sql) {
        sent.push(sql);
        return Promise.resolve("q-1");
      },
      describeQuery() {
        n++;
        return Promise.resolve(
          n < polls
            ? { status: "RUNNING", queryString: sent[0] ?? "", deliveryStatus: null }
            : { status: "FINISHED", queryString: sent[0] ?? "", deliveryStatus: "SUCCESS", ...over },
        );
      },
      delivered() {
        return Promise.resolve({ sign, results: new Map([["result_1.csv.gz", r1]]) });
      },
      wait: () => Promise.resolve(),
    };
  }

  it("sends the canonical query and returns the hashes the statement anchors", async () => {
    const l = lake();
    const a = await runAnchorQuery(l, scope, "s3://proof-records-bucket/lake/");
    expect(l.sent).toEqual([canonicalQuery(scope)]);
    expect(a).toEqual({
      queryId: "q-1",
      signFileSha256: h(signFile([h(r1)])),
      signingString: h(r1),
      resultSha256: { "result_1.csv.gz": h(r1) },
    });
  });

  it("refuses a query AWS reports with other bytes", async () => {
    await expect(runAnchorQuery(lake({ queryString: "SELECT 1" }), scope, "s3://b-b-b/")).rejects.toThrow(/at byte 7/);
  });

  it("refuses an unfinished, failed or undelivered query", async () => {
    await expect(runAnchorQuery(lake({}, 10), scope, "s3://b-b-b/", { maxPolls: 3 })).rejects.toThrow(/did not finish/);
    await expect(runAnchorQuery(lake({ status: "FAILED" }), scope, "s3://b-b-b/")).rejects.toThrow(/ended FAILED/);
    await expect(runAnchorQuery(lake({ deliveryStatus: "FAILED" }), scope, "s3://b-b-b/")).rejects.toThrow(
      /not delivered/,
    );
  });

  it("refuses results that do not match the sign file", async () => {
    await expect(runAnchorQuery(lake({}, 1, signFile([h("other")])), scope, "s3://b-b-b/")).rejects.toThrow(
      /does not match its hash/,
    );
  });

  it("refuses a delivery location that is not an S3 URI", async () => {
    await expect(runAnchorQuery(lake(), scope, "https://example.org/x")).rejects.toThrow(/S3 URI/);
  });
});
