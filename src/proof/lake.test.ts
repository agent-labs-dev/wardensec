import { createHash, generateKeyPairSync, sign as rsaSign, verify as rsaVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { END, RUN, START, STORE_ID } from "./__fixtures__/anchor-events.js";
import {
  canonicalQuery,
  checkCanonicalQuery,
  checkResultFiles,
  dataSigningString,
  eventDataStoreName,
  eventDataStoreRequest,
  LAKE_RETENTION_DAYS,
  parseSignFile,
} from "./lake.js";

const scope = { run: RUN, eventDataStoreId: STORE_ID, start: START, end: END };
const golden = readFileSync(new URL("./__fixtures__/canonical-query.v1.sql", import.meta.url), "utf8").replace(
  /\n$/,
  "",
);

describe("canonical query", () => {
  it("is byte-equal to the golden query", () => {
    expect(Buffer.from(canonicalQuery(scope), "utf8").equals(Buffer.from(golden, "utf8"))).toBe(true);
    expect(createHash("sha256").update(canonicalQuery(scope)).digest("hex")).toBe(
      createHash("sha256").update(golden).digest("hex"),
    );
  });

  it("accepts exactly the canonical bytes and names the first byte that differs", () => {
    expect(checkCanonicalQuery(golden, scope)).toEqual({ ok: true });
    expect(checkCanonicalQuery(`${golden} `, scope)).toEqual({
      ok: false,
      reason: `query differs from the canonical query at byte ${Buffer.byteLength(golden)}`,
    });
    expect(checkCanonicalQuery(golden.replace("SELECT", "select"), scope)).toEqual({
      ok: false,
      reason: "query differs from the canonical query at byte 0",
    });
    const widened = golden.replace("wdp-abc123def-%", "wdp-%");
    expect(checkCanonicalQuery(widened, scope).ok).toBe(false);
  });

  it("changes with every field it is rendered from", () => {
    const q = canonicalQuery(scope);
    expect(canonicalQuery({ ...scope, run: "abc123deg" })).not.toBe(q);
    expect(canonicalQuery({ ...scope, eventDataStoreId: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f1" })).not.toBe(q);
    expect(canonicalQuery({ ...scope, start: "2026-10-30T12:00:01Z" })).not.toBe(q);
    expect(canonicalQuery({ ...scope, end: "2026-10-30T18:00:01Z" })).not.toBe(q);
    expect(canonicalQuery({ ...scope, partition: "aws-us-gov" })).toContain(
      "arn:aws-us-gov:iam::%:role/wardensec-proof/%",
    );
  });

  it("refuses inputs that are not what they claim to be", () => {
    expect(() => canonicalQuery({ ...scope, run: "ABC" })).toThrow(/run id/);
    expect(() => canonicalQuery({ ...scope, eventDataStoreId: "x; DROP" })).toThrow(/event data store id/);
    expect(() => canonicalQuery({ ...scope, start: "2026-10-30 12:00:00" })).toThrow(/ISO 8601/);
    expect(() => canonicalQuery({ ...scope, start: END, end: START })).toThrow(/not after/);
    expect(() => canonicalQuery({ ...scope, partition: "aws' OR 1=1" })).toThrow(/partition/);
  });
});

describe("event data store request", () => {
  const req = eventDataStoreRequest({
    run: RUN,
    account: "111122223333",
    regions: ["eu-west-1", "us-east-1", "eu-west-1"],
  });

  it("is deletable the same day, tagged at creation and multi-Region", () => {
    expect(req.TerminationProtectionEnabled).toBe(false);
    expect(req.MultiRegionEnabled).toBe(true);
    expect(req.OrganizationEnabled).toBe(false);
    expect(req.RetentionPeriod).toBe(LAKE_RETENTION_DAYS);
    expect(req.TagsList).toEqual([{ Key: "wardensec-proof", Value: RUN }]);
    expect(req.Name).toBe(eventDataStoreName(RUN));
    expect(req.Name.startsWith(`wdp-${RUN}-`)).toBe(false);
  });

  it("records every management event and data events on flags only", () => {
    expect(req.AdvancedEventSelectors[0]).toEqual({
      Name: "management events",
      FieldSelectors: [{ Field: "eventCategory", Equals: ["Management"] }],
    });
    const data = req.AdvancedEventSelectors.slice(1);
    expect(data.length).toBeGreaterThan(0);
    for (const sel of data) {
      expect(sel.FieldSelectors[0]).toEqual({ Field: "eventCategory", Equals: ["Data"] });
      const arns = sel.FieldSelectors.find((f) => f.Field === "resources.ARN")?.StartsWith ?? [];
      expect(arns.length).toBeGreaterThan(0);
      for (const a of arns) expect(a).toMatch(new RegExp(`(:::|:111122223333:(table/|function:)?)wdp-${RUN}-$`));
    }
    const s3 = data.find((d) => d.FieldSelectors.some((f) => f.Equals?.[0] === "AWS::S3::Object"));
    expect(s3?.FieldSelectors[2]).toEqual({ Field: "resources.ARN", StartsWith: [`arn:aws:s3:::wdp-${RUN}-`] });
    const ddb = data.find((d) => d.FieldSelectors.some((f) => f.Equals?.[0] === "AWS::DynamoDB::Table"));
    expect(ddb?.FieldSelectors[2]?.StartsWith).toEqual([
      `arn:aws:dynamodb:eu-west-1:111122223333:table/wdp-${RUN}-`,
      `arn:aws:dynamodb:us-east-1:111122223333:table/wdp-${RUN}-`,
    ]);
  });

  it("refuses an empty scope or a bad account", () => {
    expect(() => eventDataStoreRequest({ run: RUN, account: "111122223333", regions: [] })).toThrow(/Region/);
    expect(() => eventDataStoreRequest({ run: RUN, account: "1111", regions: ["eu-west-1"] })).toThrow(/account/);
  });
});

describe("sign file hashing", () => {
  const r1 = Buffer.from("gzip bytes of result 1");
  const r2 = Buffer.from("gzip bytes of result 2");
  const h = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const signFile = (files: { fileHashValue: string; fileName: string }[]) => {
    const signing = files.map((f) => f.fileHashValue).join(" ");
    return Buffer.from(
      JSON.stringify({
        version: "1.0",
        region: "eu-west-1",
        files,
        hashAlgorithm: "SHA-256",
        signatureAlgorithm: "SHA256withRSA",
        queryCompleteTime: "2026-10-30T18:05:00Z",
        hashSignature: rsaSign("sha256", Buffer.from(signing, "utf8"), privateKey).toString("hex"),
        publicKeyFingerprint: "67b9fa73676d86966b449dd677850753",
      }),
    );
  };
  const files = [
    { fileHashValue: h(r1), fileName: "result_1.csv.gz" },
    { fileHashValue: h(r2), fileName: "result_2.csv.gz" },
  ];
  const sf = signFile(files);
  const delivered = new Map([
    ["result_1.csv.gz", r1],
    ["result_2.csv.gz", r2],
  ]);

  it("the signing string is the listed hashes in order, one space apart, and CloudTrail's RSA signature is over it", () => {
    const parsed = parseSignFile(sf.toString("utf8"));
    expect(dataSigningString(parsed)).toBe(`${h(r1)} ${h(r2)}`);
    const sig = Buffer.from(parsed.hashSignature, "hex");
    expect(rsaVerify("sha256", Buffer.from(dataSigningString(parsed)), publicKey, sig)).toBe(true);
  });

  it("accepts the delivered files and anchors the sign file's own bytes", () => {
    const c = checkResultFiles(sf, delivered);
    expect(c).toEqual({ ok: true, signingString: `${h(r1)} ${h(r2)}`, signFileSha256: h(sf) });
  });

  it("refuses an altered, missing or extra result file", () => {
    expect(checkResultFiles(sf, new Map([...delivered, ["result_2.csv.gz", Buffer.from("x")]]))).toEqual({
      ok: false,
      reason: "result_2.csv.gz does not match its hash",
    });
    expect(checkResultFiles(sf, new Map([["result_1.csv.gz", r1]]))).toEqual({
      ok: false,
      reason: "result_2.csv.gz is listed but was not delivered",
    });
    expect(checkResultFiles(sf, new Map([...delivered, ["result_3.csv.gz", r1]]))).toEqual({
      ok: false,
      reason: "result_3.csv.gz was delivered but is not in the sign file",
    });
  });

  it("refuses a sign file that is not CloudTrail's shape", () => {
    const bad = (o: Record<string, unknown>) =>
      checkResultFiles(Buffer.from(JSON.stringify({ ...JSON.parse(sf.toString()), ...o })), delivered);
    expect(bad({ hashAlgorithm: "MD5" }).ok).toBe(false);
    expect(bad({ signatureAlgorithm: "none" }).ok).toBe(false);
    expect(bad({ files: [] }).ok).toBe(false);
    expect(bad({ files: [...files, files[0]] }).ok).toBe(false);
    expect(bad({ files: [{ fileHashValue: h(r1), fileName: "../result_1.csv.gz" }] }).ok).toBe(false);
    expect(checkResultFiles(Buffer.from("not json"), delivered)).toEqual({
      ok: false,
      reason: "sign file is not JSON",
    });
  });
});
