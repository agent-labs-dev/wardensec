import { describe, expect, it } from "vitest";
import { ALB_ARN, ALB_ISSUER, ALB_KID, ALB_NOW, ALB_SUB, albKeys, albToken } from "../console/__fixtures__/alb.js";
import { OPERATOR, settings } from "./__fixtures__/estate.js";
import { authorize, CLAIMS_HEADER, claimsHeaderValue } from "./auth.js";

const offByOne = (s: string) => `${s.slice(0, -1)}${s.endsWith("a") ? "b" : "a"}`;

describe("claimsHeaderValue", () => {
  it("reads the one signed claims header by name in any case, and nothing else", () => {
    expect(claimsHeaderValue({ headers: { [CLAIMS_HEADER]: "a.b.c" } })).toBe("a.b.c");
    expect(claimsHeaderValue({ headers: { "X-Amzn-Oidc-Data": "a.b.c" } })).toBe("a.b.c");
    expect(claimsHeaderValue({ headers: { authorization: "Bearer a.b.c" } })).toBeUndefined();
    expect(claimsHeaderValue({})).toBeUndefined();
  });

  it("returns a list for a repeated header and for multi-value headers, so the verifier refuses it", () => {
    expect(claimsHeaderValue({ headers: { "x-amzn-oidc-data": "a.b.c", "X-AMZN-OIDC-DATA": "d.e.f" } })).toEqual([
      "a.b.c",
      "d.e.f",
    ]);
    expect(claimsHeaderValue({ multiValueHeaders: { "x-amzn-oidc-data": ["a.b.c"] } })).toEqual(["a.b.c"]);
    expect(claimsHeaderValue({ multiValueHeaders: { "x-amzn-oidc-data": [] } })).toEqual([]);
  });
});

describe("authorize", () => {
  const s = settings();

  it("admits a verified operator listed in SetupOperators, by sub and lower-cased e-mail", async () => {
    const keys = albKeys();
    const verdict = await authorize(
      { headers: { [CLAIMS_HEADER]: albToken({ claims: { email: "Operator@Example.COM" } }) } },
      s,
      keys,
      ALB_NOW,
    );
    expect(verdict).toEqual({ ok: true, sub: ALB_SUB, email: OPERATOR });
    expect(keys.calls).toEqual([ALB_KID]);
  });

  it("refuses a missing header and a list with 401, without asking for a key", async () => {
    const keys = albKeys();
    expect(await authorize({ headers: {} }, s, keys, ALB_NOW)).toEqual({
      ok: false,
      status: 401,
      reason: "missing",
      listed: false,
    });
    expect(await authorize({ multiValueHeaders: { [CLAIMS_HEADER]: [albToken()] } }, s, keys, ALB_NOW)).toEqual({
      ok: false,
      status: 401,
      reason: "malformed",
      listed: true,
    });
    expect(keys.calls).toEqual([]);
  });

  it("refuses a token from another load balancer, app client or user pool with 401 and no key fetch", async () => {
    const cases: [Record<string, unknown>, string][] = [
      [{ signer: offByOne(ALB_ARN) }, "signer"],
      [{ client: "2otherclient0000000000000" }, "client"],
      [{ iss: offByOne(ALB_ISSUER) }, "issuer"],
    ];
    for (const [header, reason] of cases) {
      const keys = albKeys();
      const verdict = await authorize({ headers: { [CLAIMS_HEADER]: albToken({ header }) } }, s, keys, ALB_NOW);
      expect(verdict, reason).toEqual({ ok: false, status: 401, reason, listed: false });
      expect(keys.calls, reason).toEqual([]);
    }
  });

  it("refuses a valid token for an e-mail outside SetupOperators with 403, keeping only the sub", async () => {
    const verdict = await authorize(
      { headers: { [CLAIMS_HEADER]: albToken({ claims: { email: "someone-else@example.com" } }) } },
      s,
      albKeys(),
      ALB_NOW,
    );
    expect(verdict).toEqual({ ok: false, status: 403, reason: "not_listed", sub: ALB_SUB });
  });

  it("answers 503 only when the key service cannot be asked now", async () => {
    const verdict = await authorize(
      { headers: { [CLAIMS_HEADER]: albToken() } },
      s,
      { key: () => Promise.reject(new Error("network")) },
      ALB_NOW,
    );
    expect(verdict).toEqual({ ok: false, status: 503, reason: "keys_unavailable", listed: false });
  });
});
