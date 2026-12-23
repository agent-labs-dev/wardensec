import { describe, expect, it } from "vitest";
import { keys, otherKey, signedLake, signedTrail } from "./__fixtures__/signed-trail.js";
import { checkDigests, checkSignFileSignature, digestSigningString, parseDigest } from "./digest.js";

const FROM = "2026-10-30T12:00:00Z";
const TO = "2026-10-30T14:00:00Z";
const COVER = { from: FROM, to: TO, accounts: ["111111111111"], regions: ["us-east-1"] };

describe("CloudTrail digest files", () => {
  it("signs end time, S3 path, content hash and the previous signature, with a chain's first naming null", () => {
    const d = parseDigest(
      JSON.stringify({
        awsAccountId: "111111111111",
        digestStartTime: FROM,
        digestEndTime: TO,
        digestS3Bucket: "b",
        digestS3Object: "AWSLogs/k.json.gz",
        digestPublicKeyFingerprint: "f",
        digestSignatureAlgorithm: "SHA256withRSA",
        previousDigestSignature: null,
        logFiles: [],
      }),
    );
    expect(digestSigningString(d, "ab")).toBe(`${TO}\nb/AWSLogs/k.json.gz\nab\nnull`);
  });

  it("verifies a chain over the window and hands back only the log files it vouches for", () => {
    const t = signedTrail(
      [{ eventID: "e1", recipientAccountId: "111111111111", awsRegion: "us-east-1" }],
      ["111111111111"],
      ["us-east-1"],
      FROM,
      TO,
    );
    const r = checkDigests(t.digests, t.logs, keys, COVER);
    expect(r.problems).toEqual([]);
    expect([...r.logs.keys()]).toEqual([...t.logs.keys()]);
    expect(r.digestsSha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("refuses a digest of another algorithm, and an account in scope with no chain", () => {
    expect(() => parseDigest(JSON.stringify({ digestSignatureAlgorithm: "SHA1withRSA", logFiles: [] }))).toThrow(
      /algorithm/,
    );
    const t = signedTrail([], ["111111111111"], ["us-east-1"], FROM, TO);
    expect(
      checkDigests(t.digests, t.logs, keys, { ...COVER, accounts: ["111111111111", "222222222222"] }).problems,
    ).toEqual([`no digest chain covers 222222222222 us-east-1 from ${FROM} to ${TO}`]);
  });

  it("checks a Lake sign file's signature under AWS's key only", () => {
    expect(checkSignFileSignature(signedLake([]).sign, keys)).toBeNull();
    expect(checkSignFileSignature(signedLake([], otherKey).sign, keys)).toMatch(/does not verify/);
    expect(checkSignFileSignature(signedLake([]).sign, () => null)).toMatch(/no public key/);
  });
});
