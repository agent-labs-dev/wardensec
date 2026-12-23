import { generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import type { AlbKeySource, AlbPins } from "../alb.js";

// Synthetic load balancer sign-in tokens: a P-256 key pair, the pins of one fictional edge, and a builder that signs
// any header and claims the way the load balancer does (ES256, raw r||s, padded base64url segments unless told
// otherwise). Any unit's tests may use it; no value here names a real estate.

export const ALB_REGION = "eu-central-1";
export const ALB_ACCOUNT = "111111111111";
export const ALB_ARN = `arn:aws:elasticloadbalancing:${ALB_REGION}:${ALB_ACCOUNT}:loadbalancer/app/wardensec-abcdefgh-e1/0123456789abcdef`;
export const ALB_CLIENT_ID = "1example23456789abcdefghij";
export const ALB_USER_POOL_ID = `${ALB_REGION}_Example123`;
export const ALB_ISSUER = `https://cognito-idp.${ALB_REGION}.amazonaws.com/${ALB_USER_POOL_ID}`;
export const ALB_KID = "3f1e2d4c-5b6a-4798-8a9b-0c1d2e3f4a5b";
export const ALB_SUB = "7d3b8e2a-1c4f-4a6b-9d8e-2f1a3b4c5d6e";
export const ALB_EMAIL = "operator@example.com";
export const ALB_NOW = Date.parse("2026-09-12T10:00:00Z");

export const ALB_PINS: AlbPins = {
  albArn: ALB_ARN,
  clientId: ALB_CLIENT_ID,
  userPoolId: ALB_USER_POOL_ID,
  region: ALB_REGION,
};

export const ALB_KEY_PAIR: { privateKey: KeyObject; publicKey: KeyObject } = generateKeyPairSync("ec", {
  namedCurve: "prime256v1",
});

export function albKeyPem(key: KeyObject = ALB_KEY_PAIR.publicKey): string {
  return key.export({ type: "spki", format: "pem" }).toString();
}

function segment(bytes: Buffer, padded: boolean): string {
  return padded ? bytes.toString("base64").replace(/\+/g, "-").replace(/\//g, "_") : bytes.toString("base64url");
}

export interface AlbTokenOptions {
  // Merged over the defaults; a key set to undefined is dropped.
  claims?: Record<string, unknown>;
  header?: Record<string, unknown>;
  // The load balancer pads every segment; false builds the unpadded form.
  padded?: boolean;
  // Signs with another private key.
  key?: KeyObject;
  // A DER signature instead of raw r||s.
  der?: boolean;
}

export function albToken(opts: AlbTokenOptions = {}): string {
  const padded = opts.padded ?? true;
  const exp = ALB_NOW / 1000 + 300;
  const header = {
    alg: "ES256",
    kid: ALB_KID,
    signer: ALB_ARN,
    iss: ALB_ISSUER,
    client: ALB_CLIENT_ID,
    exp,
    typ: "JWT",
    ...opts.header,
  };
  const claims = {
    sub: ALB_SUB,
    email_verified: "true",
    email: ALB_EMAIL,
    username: ALB_SUB,
    exp,
    iss: ALB_ISSUER,
    ...opts.claims,
  };
  const h = segment(Buffer.from(JSON.stringify(header), "utf8"), padded);
  const p = segment(Buffer.from(JSON.stringify(claims), "utf8"), padded);
  const privateKey = opts.key ?? ALB_KEY_PAIR.privateKey;
  const input = Buffer.from(`${h}.${p}`, "ascii");
  const signature =
    opts.der === true
      ? sign("sha256", input, privateKey)
      : sign("sha256", input, { key: privateKey, dsaEncoding: "ieee-p1363" });
  return `${h}.${p}.${segment(signature, padded)}`;
}

// A key source over fixed keys that records every key id it is asked for.
export function albKeys(
  keys: Readonly<Record<string, KeyObject>> = { [ALB_KID]: ALB_KEY_PAIR.publicKey },
): AlbKeySource & { readonly calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    key: (kid) => {
      calls.push(kid);
      return Promise.resolve(keys[kid] ?? null);
    },
  };
}
