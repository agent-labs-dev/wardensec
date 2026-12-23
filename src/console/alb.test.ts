import { createHmac, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { Email } from "../model/primitives.js";
import {
  ALB_ARN,
  ALB_CLIENT_ID,
  ALB_EMAIL,
  ALB_ISSUER,
  ALB_KEY_PAIR,
  ALB_KID,
  ALB_NOW,
  ALB_PINS,
  ALB_REGION,
  ALB_SUB,
  albKeyPem,
  albKeys,
  albToken,
} from "./__fixtures__/alb.js";
import {
  ALB_EMAIL_PATTERN,
  ALB_KEY_FETCH_SPACING_MS,
  ALB_KEY_MISSING_TTL_MS,
  ALB_KEY_TTL_MS,
  type AlbFetch,
  type AlbKeySource,
  albKeyHost,
  albKeySourceFor,
  albKeyUrl,
  cognitoIssuerUrl,
  HttpAlbKeySource,
  verifyAlbToken,
} from "./alb.js";

const verify = (token: string | string[] | undefined, keys: AlbKeySource = albKeys()) =>
  verifyAlbToken(token, ALB_PINS, keys, ALB_NOW);
const refused = (reason: string, status = 401) => ({ ok: false, reason, status });
const offByOne = (s: string) => `${s.slice(0, -1)}${s.endsWith("a") ? "b" : "a"}`;
const b64url = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");

// A token whose header and claims segments both carry padding, so "as received" is tested, not assumed.
function paddedToken(claims: Record<string, unknown> = {}): string {
  for (let i = 0; i < 9; i++) {
    const token = albToken({ claims: { ...claims, pad: "x".repeat(i) }, header: { pad: "y".repeat(i % 3) } });
    const [h, p] = token.split(".") as [string, string];
    if (h.endsWith("=") && p.endsWith("=")) return token;
  }
  throw new Error("no padded token");
}

describe("verifyAlbToken: accepted", () => {
  it("accepts padded and unpadded segments, keys the identity by sub and lower-cases the e-mail", async () => {
    for (const padded of [true, false]) {
      const token = albToken({ padded, claims: { email: "Operator@Example.COM" } });
      expect(token.includes("="), `padded=${padded}`).toBe(padded);
      expect(await verify(token)).toEqual({ ok: true, identity: { key: `cognito:${ALB_SUB}`, email: ALB_EMAIL } });
    }
    expect((await verify(paddedToken())).ok).toBe(true);
  });

  it("accepts email_verified as a boolean and exp as a number or a string of 1-12 digits, up to 24 h ahead", async () => {
    expect((await verify(albToken({ claims: { email_verified: true } }))).ok).toBe(true);
    expect((await verify(albToken({ header: { exp: String(ALB_NOW / 1000 + 60) } }))).ok).toBe(true);
    expect((await verify(albToken({ header: { exp: ALB_NOW / 1000 + 24 * 3600 } }))).ok).toBe(true);
  });

  it("verifies the signing input exactly as received: the same token with its padding stripped fails", async () => {
    const token = paddedToken();
    const [h, p, s] = token.split(".") as [string, string, string];
    const stripped = `${h.replace(/=+$/, "")}.${p.replace(/=+$/, "")}.${s}`;
    expect(await verify(stripped)).toEqual(refused("signature"));
  });
});

describe("verifyAlbToken: refused", () => {
  it("names missing and malformed values", async () => {
    const token = albToken();
    const cases: [string | string[] | undefined, string][] = [
      [undefined, "missing"],
      ["", "missing"],
      [[token, token], "malformed"],
      [[token], "malformed"],
      ["x".repeat(8193), "malformed"],
      [`${token}.x`, "malformed"],
      ["a.b", "malformed"],
      [`${b64url({ alg: "ES256" })}.not!b64.sig`, "malformed"],
      [`${b64url({ alg: "ES256" })}.${b64url({})}=.===`, "malformed"],
      [`${Buffer.from("not json").toString("base64url")}.${b64url({})}.abcd`, "malformed"],
      [`${b64url(["ES256"])}.${b64url({})}.abcd`, "malformed"],
      [albToken({ header: { crit: ["exp"] } }), "malformed"],
    ];
    for (const [value, reason] of cases) {
      expect(await verify(value), `${reason}: ${String(value).slice(0, 40)}`).toEqual(refused(reason));
    }
  });

  it("refuses any algorithm but ES256, and a non-UUID key id, before asking for a key", async () => {
    const keys = albKeys();
    for (const alg of ["none", "HS256", "RS256", "ES384", "es256", undefined]) {
      expect(await verify(albToken({ header: { alg } }), keys), String(alg)).toEqual(refused("alg"));
    }
    const h = b64url({ alg: "HS256", kid: ALB_KID, signer: ALB_ARN, iss: ALB_ISSUER, client: ALB_CLIENT_ID });
    const p = b64url({ sub: ALB_SUB, email: ALB_EMAIL, email_verified: "true" });
    const pem = albKeyPem();
    const hs256 = `${h}.${p}.${createHmac("sha256", pem).update(`${h}.${p}`).digest("base64url")}`;
    expect(await verify(hs256, keys)).toEqual(refused("alg"));
    for (const kid of ["not-a-uuid", "../../x", `${ALB_KID}/..`, 42, undefined]) {
      expect(await verify(albToken({ header: { kid } }), keys), String(kid)).toEqual(refused("kid"));
    }
    expect(keys.calls).toEqual([]);
  });

  it("refuses a signer, client or issuer one character off, before asking for a key", async () => {
    const keys = albKeys();
    expect(await verify(albToken({ header: { signer: offByOne(ALB_ARN) } }), keys)).toEqual(refused("signer"));
    expect(await verify(albToken({ header: { signer: undefined } }), keys)).toEqual(refused("signer"));
    expect(await verify(albToken({ header: { client: offByOne(ALB_CLIENT_ID) } }), keys)).toEqual(refused("client"));
    expect(await verify(albToken({ header: { iss: offByOne(ALB_ISSUER) } }), keys)).toEqual(refused("issuer"));
    const otherRegion = ALB_ISSUER.replace(ALB_REGION, "us-east-2");
    expect(await verify(albToken({ header: { iss: otherRegion } }), keys)).toEqual(refused("issuer"));
    expect(keys.calls).toEqual([]);
  });

  it("refuses exp in the past, now, more than 24 h ahead, or not a number", async () => {
    const keys = albKeys();
    const now = ALB_NOW / 1000;
    for (const exp of [
      now - 1,
      now,
      now + 24 * 3600 + 1,
      "soon",
      "12.5",
      "1234567890123",
      "",
      null,
      undefined,
      [now],
    ]) {
      expect(await verify(albToken({ header: { exp } }), keys), String(exp)).toEqual(refused("expired"));
    }
    expect(keys.calls).toEqual([]);
  });

  it("refuses a DER signature, a token signed by another key, and an unknown key id", async () => {
    expect(await verify(albToken({ der: true }))).toEqual(refused("signature"));
    const stranger = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    expect(await verify(albToken({ key: stranger.privateKey }))).toEqual(refused("signature"));
    expect(await verify(albToken(), albKeys({}))).toEqual(refused("kid"));
  });

  it("answers 503 only when the key source cannot answer", async () => {
    const down: AlbKeySource = { key: () => Promise.reject(new Error("network")) };
    expect(await verify(albToken(), down)).toEqual(refused("keys_unavailable", 503));
  });

  it("refuses an unverified e-mail and a malformed identity", async () => {
    for (const email_verified of ["false", false, undefined, "TRUE", 1]) {
      expect(await verify(albToken({ claims: { email_verified } })), String(email_verified)).toEqual(
        refused("email_unverified"),
      );
    }
    for (const claims of [{ sub: "not-a-uuid" }, { sub: undefined }, { email: "not an email" }, { email: undefined }]) {
      expect(await verify(albToken({ claims })), JSON.stringify(claims)).toEqual(refused("identity"));
    }
  });

  it("restates the e-mail shape of src/model/primitives.ts exactly", () => {
    const samples = [
      "operator@example.com",
      "a.b+c%d_e-f@sub.example.co.uk",
      "Operator@example.com",
      "operator@example",
      "operator@@example.com",
      "operator@example.c",
      `${"a".repeat(65)}@example.com`,
      "operator@exa mple.invalid",
    ];
    for (const s of samples) expect(ALB_EMAIL_PATTERN.test(s), s).toBe(Email.safeParse(s).success);
  });
});

interface Served {
  calls: { url: string; init: RequestInit }[];
  fetchFn: AlbFetch;
}

function serve(answer: (kid: string) => Response | Promise<Response>): Served {
  const calls: { url: string; init: RequestInit }[] = [];
  const fetchFn: AlbFetch = (url, init) => {
    calls.push({ url, init });
    return Promise.resolve(answer(url.slice(url.lastIndexOf("/") + 1)));
  };
  return { calls, fetchFn };
}

const OTHER_KID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
const THIRD_KID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6e";

describe("HttpAlbKeySource", () => {
  it("fetches a key once per key id from the configured region, refuses redirects, and refreshes after 24 h", async () => {
    let now = ALB_NOW;
    const served = serve(() => new Response(albKeyPem()));
    const source = new HttpAlbKeySource(ALB_REGION, served.fetchFn, () => now);
    const [a, b] = await Promise.all([source.key(ALB_KID), source.key(ALB_KID)]);
    expect(a).not.toBeNull();
    expect(b).toBe(a);
    expect(served.calls).toHaveLength(1);
    expect(served.calls[0]?.url).toBe(`https://public-keys.auth.elb.${ALB_REGION}.amazonaws.com/${ALB_KID}`);
    expect(served.calls[0]?.init.redirect).toBe("error");
    expect(served.calls[0]?.init.signal).toBeInstanceOf(AbortSignal);
    expect(await verifyAlbToken(albToken(), ALB_PINS, source, now)).toMatchObject({ ok: true });
    expect(served.calls).toHaveLength(1);
    now += ALB_KEY_TTL_MS;
    expect(await source.key(ALB_KID)).not.toBeNull();
    expect(served.calls).toHaveLength(2);
  });

  it("allows a two-key rotation burst, then replenishes one lookup every 10 s and remembers 404s", async () => {
    let now = ALB_NOW;
    const served = serve((kid) => (kid === ALB_KID ? new Response(albKeyPem()) : new Response("", { status: 404 })));
    const source = new HttpAlbKeySource(ALB_REGION, served.fetchFn, () => now);
    expect(await source.key(ALB_KID)).not.toBeNull();
    expect(await source.key(OTHER_KID)).toBeNull();
    now += 1_000;
    await expect(source.key(THIRD_KID)).rejects.toThrow(/lookup limit/);
    expect(await verifyAlbToken(albToken({ header: { kid: THIRD_KID } }), ALB_PINS, source, now)).toEqual(
      refused("keys_unavailable", 503),
    );
    expect(served.calls).toHaveLength(2);
    now = ALB_NOW + ALB_KEY_FETCH_SPACING_MS;
    expect(await source.key(THIRD_KID)).toBeNull();
    expect(await source.key(OTHER_KID)).toBeNull();
    expect(await verifyAlbToken(albToken({ header: { kid: OTHER_KID } }), ALB_PINS, source, now)).toEqual(
      refused("kid"),
    );
    expect(served.calls).toHaveLength(3);
    now = ALB_NOW + ALB_KEY_MISSING_TTL_MS;
    expect(await source.key(OTHER_KID)).toBeNull();
    expect(served.calls).toHaveLength(4);
    expect(await source.key("not-a-uuid")).toBeNull();
    expect(served.calls).toHaveLength(4);
  });

  it.each([404, 503])("stops accepting a cached key after its expiry when refresh returns %s", async (status) => {
    let now = ALB_NOW;
    const served = serve(() => (now === ALB_NOW ? new Response(albKeyPem()) : new Response(null, { status })));
    const source = new HttpAlbKeySource(ALB_REGION, served.fetchFn, () => now);
    expect(await source.key(ALB_KID)).not.toBeNull();
    now += ALB_KEY_TTL_MS;
    const refreshed = source.key(ALB_KID);
    if (status === 404) await expect(refreshed).resolves.toBeNull();
    else await expect(refreshed).rejects.toThrow(/HTTP 503/);
    expect(served.calls).toHaveLength(2);
  });

  it("refuses HTTP 500, a redirect, a P-384 or RSA key, a body over 4 KB and a body that is not a PEM key", async () => {
    const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" }).publicKey;
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
    const answers: [() => Response | Promise<Response>, RegExp][] = [
      [() => new Response("", { status: 500 }), /HTTP 500/],
      [() => Response.redirect("https://public-keys.example.invalid/x", 302), /HTTP 302/],
      [() => Promise.reject(new TypeError("fetch failed: redirect mode is set to error")), /redirect mode/],
      [() => new Response(albKeyPem(p384)), /not an EC P-256 key/],
      [() => new Response(albKeyPem(rsa)), /not an EC P-256 key/],
      [() => new Response(`${albKeyPem()}${"\n".repeat(4097)}`), /more than 4 KB/],
      [() => new Response("x", { headers: { "content-length": "4097" } }), /more than 4 KB/],
      [() => new Response("hello"), /not a PEM public key/],
      [
        () => new Response(ALB_KEY_PAIR.privateKey.export({ type: "pkcs8", format: "pem" }).toString()),
        /not a PEM public key/,
      ],
    ];
    for (const [answer, message] of answers) {
      const source = new HttpAlbKeySource(ALB_REGION, serve(answer).fetchFn, () => ALB_NOW);
      await expect(source.key(ALB_KID), String(message)).rejects.toThrow(message);
      const fresh = new HttpAlbKeySource(ALB_REGION, serve(answer).fetchFn, () => ALB_NOW);
      expect(await verifyAlbToken(albToken(), ALB_PINS, fresh, ALB_NOW)).toEqual(refused("keys_unavailable", 503));
    }
  });

  it("accepts the key however the service ends it: no trailing newline, one, several, or CRLF", async () => {
    const base = albKeyPem();
    const endings: [string, string][] = [
      ["one newline", base],
      ["no trailing newline", base.trimEnd()],
      ["several newlines and spaces", `${base}\n\n  `],
      ["CRLF", base.replace(/\n/g, "\r\n")],
      ["CRLF with no trailing newline", base.replace(/\n/g, "\r\n").trimEnd()],
    ];
    for (const [name, body] of endings) {
      const source = new HttpAlbKeySource(ALB_REGION, serve(() => new Response(body)).fetchFn, () => ALB_NOW);
      const key = await source.key(ALB_KID);
      expect(key, name).not.toBeNull();
      expect(key?.export({ type: "spki", format: "pem" }).toString(), name).toBe(base);
      expect(await verifyAlbToken(albToken(), ALB_PINS, source, ALB_NOW), name).toMatchObject({ ok: true });
    }
  });

  it("builds the key URL only from the configured region and a validated key id", () => {
    expect(albKeyHost(ALB_REGION)).toBe(`public-keys.auth.elb.${ALB_REGION}.amazonaws.com`);
    expect(albKeyUrl(ALB_REGION, ALB_KID)).toBe(`https://public-keys.auth.elb.${ALB_REGION}.amazonaws.com/${ALB_KID}`);
    expect(() => albKeyUrl(ALB_REGION, "../x")).toThrow(/UUID/);
    for (const region of ["", "eu-central-1/../x", "eu-central-1.evil.example", "EU-CENTRAL-1"]) {
      expect(() => new HttpAlbKeySource(region), region).toThrow(/not an AWS region/);
    }
    expect(cognitoIssuerUrl(ALB_REGION, ALB_PINS.userPoolId)).toBe(ALB_ISSUER);
    expect(() => cognitoIssuerUrl(ALB_REGION, "pool/../x")).toThrow(/user pool/);
  });

  it("creates an AWS ALB key resolver for configured pins and returns null when unconfigured", async () => {
    expect(albKeySourceFor(null)).toBeNull();
    const served = serve(() => new Response(albKeyPem()));
    const source = albKeySourceFor(ALB_PINS, served.fetchFn);
    expect(source).not.toBeNull();
    expect(await source?.key(ALB_KID)).not.toBeNull();
    expect(served.calls).toHaveLength(1);
    expect(served.calls[0]?.url).toBe(`https://public-keys.auth.elb.${ALB_REGION}.amazonaws.com/${ALB_KID}`);
  });
});
