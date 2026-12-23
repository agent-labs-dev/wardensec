import { createHash, createHmac, type Hash, type Hmac } from "node:crypto";
import { SignatureV4 } from "@smithy/signature-v4";
import { describe, expect, it } from "vitest";
import type { Credentials } from "../../awslite/sigv4.js";
import {
  CLUSTER_ID_HEADER,
  clusterOfArn,
  eksToken,
  KubeTokenError,
  PRESIGN_EXPIRES_SECONDS,
  stsHost,
  TOKEN_EXPIRY_SKEW_MS,
  TOKEN_PREFIX,
  TOKEN_REUSE_MS,
  TOKEN_UNKNOWN_EXPIRY_REUSE_MS,
  tokenSource,
} from "./token.js";

// The hands' EKS bearer token. The SDK's presigner is a test-time oracle only (as in
// src/awslite/sigv4.differential.test.ts); product code imports no package for this.

type Source = string | ArrayBuffer | ArrayBufferView;
function bytes(data: Source): Buffer {
  if (typeof data === "string") return Buffer.from(data, "utf8");
  if (ArrayBuffer.isView(data)) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  return Buffer.from(data);
}
class NodeSha256 {
  private readonly h: Hash | Hmac;
  constructor(secret?: Source) {
    this.h = secret === undefined ? createHash("sha256") : createHmac("sha256", bytes(secret));
  }
  update(data: Source): void {
    this.h.update(bytes(data));
  }
  digest(): Promise<Uint8Array> {
    return Promise.resolve(new Uint8Array(this.h.digest()));
  }
  reset(): void {
    // The SDK makes a new hash for every digest; nothing to reset.
  }
}

const ARN = "arn:aws:eks:eu-west-1:111122223333:cluster/prod-main";
const CLUSTER = clusterOfArn(ARN);
const AT = new Date("2026-10-20T08:15:30.123Z");
const CREDS: Credentials = {
  accessKeyId: "ASIAEXAMPLEEXAMPLE01",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  sessionToken: "IQoJb3JpZ2luX2VjE+/a=b==",
};

function decode(token: string): URL {
  expect(token.startsWith(TOKEN_PREFIX)).toBe(true);
  const body = token.slice(TOKEN_PREFIX.length);
  expect(body).toMatch(/^[A-Za-z0-9_-]+$/); // base64url, no padding
  return new URL(Buffer.from(body, "base64url").toString("utf8"));
}

async function oracle(creds: Credentials, at: Date): Promise<string> {
  const signer = new SignatureV4({
    credentials: {
      accessKeyId: creds.accessKeyId,
      secretAccessKey: creds.secretAccessKey,
      ...(creds.sessionToken === undefined ? {} : { sessionToken: creds.sessionToken }),
    },
    region: CLUSTER.region,
    service: "sts",
    sha256: NodeSha256,
  });
  const host = stsHost(CLUSTER);
  const presigned = await signer.presign(
    {
      method: "GET",
      protocol: "https:",
      hostname: host,
      path: "/",
      query: { Action: "GetCallerIdentity", Version: "2011-06-15" },
      headers: { host, [CLUSTER_ID_HEADER]: CLUSTER.name },
    },
    { signingDate: at, expiresIn: PRESIGN_EXPIRES_SECONDS },
  );
  return (presigned.query as Record<string, string>)["X-Amz-Signature"] as string;
}

describe("the EKS token", () => {
  it("is k8s-aws-v1. and a presigned regional STS GetCallerIdentity URL that signs the cluster name", () => {
    const { token } = eksToken(CREDS, CLUSTER, AT);
    const url = decode(token);
    expect(url.protocol).toBe("https:");
    expect(url.host).toBe("sts.eu-west-1.amazonaws.com");
    expect(url.pathname).toBe("/");
    const q = url.searchParams;
    expect(q.get("Action")).toBe("GetCallerIdentity");
    expect(q.get("Version")).toBe("2011-06-15");
    expect(q.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(q.get("X-Amz-Credential")).toBe("ASIAEXAMPLEEXAMPLE01/20261020/eu-west-1/sts/aws4_request");
    expect(q.get("X-Amz-Date")).toBe("20261020T081530Z");
    expect(q.get("X-Amz-Expires")).toBe("60");
    expect(q.get("X-Amz-SignedHeaders")).toBe("host;x-k8s-aws-id");
    expect(q.get("X-Amz-Security-Token")).toBe(CREDS.sessionToken);
    expect(q.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
  });

  it("carries the same signature as the SDK's presigner, with and without a session token", async () => {
    for (const creds of [CREDS, { accessKeyId: CREDS.accessKeyId, secretAccessKey: CREDS.secretAccessKey }]) {
      const url = decode(eksToken(creds, CLUSTER, AT).token);
      expect(url.searchParams.get("X-Amz-Signature")).toBe(await oracle(creds, AT));
      expect(url.searchParams.has("X-Amz-Security-Token")).toBe(creds.sessionToken !== undefined);
    }
  });

  it("differs per cluster name, so one cluster's token is not another's", () => {
    const other = clusterOfArn("arn:aws:eks:eu-west-1:111122223333:cluster/prod-other");
    const a = decode(eksToken(CREDS, CLUSTER, AT).token).searchParams.get("X-Amz-Signature");
    const b = decode(eksToken(CREDS, other, AT).token).searchParams.get("X-Amz-Signature");
    expect(a).not.toBe(b);
  });

  it("is reused for 14 minutes when credential expiry is farther away, and capped by expiry minus skew or an unknown-expiry bound", () => {
    const oneHour = new Date(AT.getTime() + 60 * 60_000);
    expect(eksToken({ ...CREDS, expiration: oneHour }, CLUSTER, AT).reuseUntil.getTime() - AT.getTime()).toBe(
      TOKEN_REUSE_MS,
    );
    expect(TOKEN_REUSE_MS).toBeLessThan(15 * 60_000);
    const nineMinutes = new Date(AT.getTime() + 9 * 60_000);
    expect(eksToken({ ...CREDS, expiration: nineMinutes }, CLUSTER, AT).reuseUntil.getTime()).toBe(
      nineMinutes.getTime() - TOKEN_EXPIRY_SKEW_MS,
    );
    expect(eksToken(CREDS, CLUSTER, AT).reuseUntil.getTime() - AT.getTime()).toBe(TOKEN_UNKNOWN_EXPIRY_REUSE_MS);
    expect(TOKEN_UNKNOWN_EXPIRY_REUSE_MS).toBeLessThanOrEqual(60_000);
  });

  it("names the partition's STS domain", () => {
    expect(stsHost(clusterOfArn("arn:aws-cn:eks:cn-north-1:111122223333:cluster/c"))).toBe(
      "sts.cn-north-1.amazonaws.com.cn",
    );
    expect(stsHost(clusterOfArn("arn:aws-us-gov:eks:us-gov-west-1:111122223333:cluster/c"))).toBe(
      "sts.us-gov-west-1.amazonaws.com",
    );
  });

  it("refuses a cluster ARN it cannot use, without quoting it", () => {
    for (const bad of [
      "arn:aws:ecs:eu-west-1:111122223333:cluster/prod",
      "arn:aws:eks:eu-west-1:11112222333:cluster/prod",
      "arn:aws:eks:eu-west-1:111122223333:nodegroup/prod",
      "arn:aws:eks:eu-west-1:111122223333:cluster/prod/x",
      "arn:aws:eks:eu-west-1:111122223333:cluster/-prod",
      "arn:aws:eks:eu-west-1:111122223333:cluster/pr od",
      "arn:aws-iso:eks:us-iso-east-1:111122223333:cluster/prod",
      "arn:aws:eks:EU:111122223333:cluster/prod",
      `${ARN}\n`,
    ]) {
      expect(() => clusterOfArn(bad), bad).toThrow(KubeTokenError);
      try {
        clusterOfArn(bad);
      } catch (e) {
        expect((e as Error).message).not.toContain("prod");
      }
    }
  });

  it("refuses malformed credentials and an invalid clock", () => {
    expect(() => eksToken({ ...CREDS, accessKeyId: "AKIA/../x" }, CLUSTER, AT)).toThrow(KubeTokenError);
    expect(() => eksToken({ ...CREDS, secretAccessKey: "" }, CLUSTER, AT)).toThrow(KubeTokenError);
    expect(() => eksToken({ ...CREDS, sessionToken: "a\nb" }, CLUSTER, AT)).toThrow(KubeTokenError);
    expect(() => eksToken({ ...CREDS, expiration: new Date(Number.NaN) }, CLUSTER, AT)).toThrow(KubeTokenError);
    expect(() => eksToken(CREDS, CLUSTER, new Date(Number.NaN))).toThrow(KubeTokenError);
  });
});

describe("the token source", () => {
  it("mints once, reuses inside the window, and mints again with fresh credentials after it", async () => {
    let t = AT.getTime();
    let fetched = 0;
    const source = tokenSource(
      () => {
        fetched++;
        return Promise.resolve({
          ...CREDS,
          accessKeyId: `ASIAEXAMPLE${fetched}`,
          expiration: new Date(t + 60 * 60_000),
        });
      },
      CLUSTER,
      () => new Date(t),
    );
    const first = await source();
    t += TOKEN_REUSE_MS - 1;
    expect(await source()).toBe(first);
    expect(fetched).toBe(1);
    t += 1;
    const second = await source();
    expect(second).not.toBe(first);
    expect(fetched).toBe(2);
    expect(decode(second).searchParams.get("X-Amz-Credential")).toMatch(/^ASIAEXAMPLE2\//);
  });

  it("never reuses a token past credential expiry minus skew", async () => {
    let t = AT.getTime();
    let fetched = 0;
    const firstExpiry = t + 9 * 60_000;
    const source = tokenSource(
      () => {
        fetched++;
        return Promise.resolve({
          ...CREDS,
          accessKeyId: `ASIAEXPIRE${fetched}`,
          expiration: new Date(fetched === 1 ? firstExpiry : t + 60 * 60_000),
        });
      },
      CLUSTER,
      () => new Date(t),
    );
    const first = await source();
    t = firstExpiry - TOKEN_EXPIRY_SKEW_MS - 1;
    expect(await source()).toBe(first);
    expect(fetched).toBe(1);
    t = firstExpiry - TOKEN_EXPIRY_SKEW_MS;
    const second = await source();
    expect(second).not.toBe(first);
    expect(fetched).toBe(2);
    expect(decode(second).searchParams.get("X-Amz-Credential")).toMatch(/^ASIAEXPIRE2\//);
  });

  it("does not reuse a token minted from credentials already within skew, and bounds reuse when expiry is absent", async () => {
    let t = AT.getTime();
    let fetched = 0;
    const near = tokenSource(
      () => {
        fetched++;
        return Promise.resolve({
          ...CREDS,
          accessKeyId: `ASIANEAR${fetched}`,
          expiration: new Date(t + TOKEN_EXPIRY_SKEW_MS - 1),
        });
      },
      CLUSTER,
      () => new Date(t),
    );
    const a = await near();
    const b = await near();
    expect(b).not.toBe(a);
    expect(fetched).toBe(2);

    let unknownFetched = 0;
    const unknown = tokenSource(
      () => {
        unknownFetched++;
        return Promise.resolve({ ...CREDS, accessKeyId: `ASIAUNKNOWN${unknownFetched}` });
      },
      CLUSTER,
      () => new Date(t),
    );
    const u1 = await unknown();
    t += TOKEN_UNKNOWN_EXPIRY_REUSE_MS - 1;
    expect(await unknown()).toBe(u1);
    expect(unknownFetched).toBe(1);
    t += 1;
    expect(await unknown()).not.toBe(u1);
    expect(unknownFetched).toBe(2);
  });
});
