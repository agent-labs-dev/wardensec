import { createHash, createHmac, type Hash, type Hmac } from "node:crypto";
import { ALWAYS_UNSIGNABLE_HEADERS, SignatureV4 } from "@smithy/signature-v4";
import { describe, expect, it } from "vitest";
import { caseSeedOf, Rand } from "../testing/rng.js";
import { type Credentials, canonicalRequest, type SignableRequest, SigningError, sign, uriEncode } from "./sigv4.js";

// The awslite signer held equal to the AWS SDK's signer (@smithy/signature-v4) over 10,000 generated requests. This is
// the Defend design's SDK-equal signing test, carried into the one client he SDK is a
// test-time oracle only: nothing outside this file imports it, and src/awslite imports no package at all
// (tools/import-boundaries.test.ts).
//
// Equal means: the same Authorization header byte for byte, and the same set of headers sent. Every generated request
// is one both signers accept: methods, host names, paths with dot segments, empty segments, encoded and raw
// characters, queries with repeated and empty names and values in any script, headers with runs of white space,
// bodies as text or bytes, session tokens, S3 and non-S3 rules, any date from 1970 to 9999.
//
// Where the two signers part, it is because the awslite signer refuses what the SDK quietly accepts, and each part
// has its own test below: a header the SDK never signs is refused here rather than sent unsigned; a query name that
// is a presigning parameter is refused rather than dropped from the signature; a date the basic ISO form cannot
// hold is refused. The one difference in what is signed is the Date header, which the SDK drops and this signer
// signs, as AWS's published S3 example does (sigv4.test.ts holds that example).

const RUNS = 10_000;
const SEED = 0x51_94_18;

// A SHA-256 for the SDK built on node:crypto, in the shape the SDK asks for. The canonical form, not the hash, is
// what this test compares.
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

interface Case {
  readonly req: SignableRequest;
  readonly creds: Credentials;
  readonly region: string;
  readonly service: string;
  readonly at: Date;
  readonly s3: boolean;
}

const LOWER_DIGIT = "abcdefghijklmnopqrstuvwxyz0123456789";
const ALNUM = `ABCDEFGHIJKLMNOPQRSTUVWXYZ${LOWER_DIGIT}`;
const TOKEN_EXTRA = "!#$%&'*+.^_`|~-";
const PRINTABLE = Array.from({ length: 0x7f - 0x20 }, (_, i) => String.fromCharCode(0x20 + i)).join("");
// The headers the signer owns, the ones the SDK never signs, the ones the transport owns, and Date (its own test).
const NOT_GENERATED = new Set([
  "authorization",
  "host",
  "x-amz-date",
  "x-amz-security-token",
  "x-amz-content-sha256",
  "content-length",
  "date",
  ...Object.keys(ALWAYS_UNSIGNABLE_HEADERS),
]);
const PRESIGN = /^x-amz-(algorithm|credential|date|signedheaders|expires|signature|security-token)$/i;

function from(rand: Rand, alphabet: string, lo: number, hi: number): string {
  let s = "";
  const n = rand.int(lo, hi);
  for (let i = 0; i < n; i++) s += alphabet[rand.int(0, alphabet.length - 1)];
  return s;
}

// Text in any script: ASCII, Latin, CJK, emoji (a surrogate pair), never a lone surrogate.
function anyText(rand: Rand, lo: number, hi: number): string {
  let s = "";
  const n = rand.int(lo, hi);
  for (let i = 0; i < n; i++) {
    const kind = rand.int(0, 9);
    if (kind < 6) s += PRINTABLE[rand.int(0, PRINTABLE.length - 1)];
    else if (kind === 6) s += String.fromCharCode(rand.int(0xa0, 0x24f));
    else if (kind === 7) s += String.fromCharCode(rand.int(0x4e00, 0x9fff));
    else if (kind === 8) s += String.fromCodePoint(rand.int(0x1f300, 0x1faff));
    else s += rand.pick(["/", "%", "+", "=", "&", "~", "-", "_", ".", " ", "%2F", "%20"]);
  }
  return s;
}

function scopeWord(rand: Rand): string {
  return rand.chance(0.5)
    ? rand.pick(["us-east-1", "eu-west-1", "ap-southeast-2", "s3", "sts", "logs", "service", "execute-api"])
    : from(rand, LOWER_DIGIT, 1, 1) + from(rand, `${LOWER_DIGIT}-`, 0, 20);
}

function hostName(rand: Rand): string {
  if (rand.chance(0.3)) return rand.pick(["example.amazonaws.com", "sts.eu-west-1.amazonaws.com", "localhost"]);
  const labels: string[] = [];
  const n = rand.int(1, 5);
  for (let i = 0; i < n; i++) {
    const middle = from(rand, `${LOWER_DIGIT}-`, 0, 12);
    labels.push(
      rand.chance(0.3)
        ? from(rand, LOWER_DIGIT, 1, 1)
        : `${from(rand, LOWER_DIGIT.slice(0, 26), 1, 1)}${middle}${from(rand, LOWER_DIGIT, 1, 1)}`,
    );
  }
  return labels.join(".");
}

function path(rand: Rand, s3: boolean): string {
  if (s3) {
    // The way the S3 client builds it: the key encoded once, slashes kept.
    if (rand.chance(0.1)) return "/";
    return `/${uriEncode(anyText(rand, 1, 40).replace(/^\/+/, ""), true)}`;
  }
  const segments: string[] = [];
  const n = rand.int(0, 8);
  for (let i = 0; i < n; i++) {
    segments.push(
      rand.pick([
        "",
        ".",
        "..",
        "a",
        from(rand, ALNUM, 1, 8),
        uriEncode(anyText(rand, 1, 8), false),
        // A raw space or non-ASCII character: the signer accepts both (AWS's suite signs them).
        anyText(rand, 1, 6).replace(/[/?#]/g, "x"),
      ]),
    );
  }
  return `/${segments.join("/")}${rand.chance(0.3) ? "/" : ""}`;
}

function query(rand: Rand): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  const n = rand.chance(0.3) ? 0 : rand.int(1, 8);
  const names: string[] = [];
  for (let i = 0; i < n; i++) {
    let name = names.length > 0 && rand.chance(0.25) ? rand.pick(names) : anyText(rand, 0, 12);
    if (PRESIGN.test(name) || name === "__proto__") name = `p${name}`;
    names.push(name);
    out.push([name, rand.chance(0.15) ? "" : anyText(rand, 0, 24)]);
  }
  return out;
}

function headers(rand: Rand): Record<string, string> {
  const out: Record<string, string> = {};
  const used = new Set<string>();
  const n = rand.int(0, 8);
  for (let i = 0; i < n; i++) {
    let name = rand.chance(0.4)
      ? rand.pick(["Content-Type", "x-amz-meta-a", "X-Amz-Target", "content-md5", "if-none-match", "Range"])
      : from(rand, ALNUM, 1, 1) + from(rand, ALNUM + TOKEN_EXTRA, 0, 24);
    if (NOT_GENERATED.has(name.toLowerCase()) || name.toLowerCase().startsWith("proxy-")) name = `x-${name}`;
    if (name.toLowerCase().startsWith("sec-")) name = `x-${name}`;
    if (used.has(name.toLowerCase())) continue;
    used.add(name.toLowerCase());
    // Leading, trailing and inner runs of spaces and tabs, which both signers fold the same way.
    const pad = () => from(rand, " \t", 0, 3);
    const words: string[] = [];
    const w = rand.int(0, 4);
    for (let j = 0; j < w; j++) words.push(from(rand, PRINTABLE.slice(1), 0, 16));
    out[name] = pad() + words.join(from(rand, " \t", 1, 4)) + pad();
  }
  return out;
}

function body(rand: Rand): string | Uint8Array | undefined {
  const kind = rand.int(0, 3);
  if (kind === 0) return undefined;
  if (kind === 1) return anyText(rand, 0, 200);
  const b = new Uint8Array(rand.int(0, 300));
  for (let i = 0; i < b.length; i++) b[i] = rand.int(0, 255);
  return b;
}

function generate(rand: Rand): Case {
  const s3 = rand.chance(0.4);
  const method = rand.chance(0.8)
    ? rand.pick(["GET", "PUT", "POST", "DELETE", "HEAD", "PATCH"])
    : from(rand, "ABCDEFGHIJKLMNOPQRSTUVWXYZ", 1, 16);
  const req: SignableRequest = {
    method,
    host: hostName(rand),
    path: path(rand, s3),
    query: query(rand),
    headers: headers(rand),
    body: body(rand),
  };
  const creds: Credentials = {
    accessKeyId: from(rand, ALNUM, 1, rand.chance(0.7) ? 20 : 128),
    secretAccessKey: rand.chance(0.8) ? from(rand, `${ALNUM}/+`, 1, 40) : anyText(rand, 1, 60).slice(0, 256) || "k",
    sessionToken: rand.chance(0.4) ? from(rand, `${ALNUM}/+=`, 1, 600) : undefined,
  };
  // Any whole or fractional second from 1970 to 9999.
  const at = new Date(rand.int(0, Date.UTC(9999, 11, 31, 23, 59, 59, 999)));
  return { req, creds, region: scopeWord(rand), service: s3 ? "s3" : scopeWord(rand), at, s3 };
}

function sdkQuery(pairs: ReadonlyArray<readonly [string, string]>): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of pairs) {
    const prior = Object.hasOwn(out, k) ? out[k] : undefined;
    out[k] = prior === undefined ? v : Array.isArray(prior) ? [...prior, v] : [prior, v];
  }
  return out;
}

async function sdkSign(c: Case): Promise<Record<string, string>> {
  const signer = new SignatureV4({
    credentials: {
      accessKeyId: c.creds.accessKeyId,
      secretAccessKey: c.creds.secretAccessKey,
      ...(c.creds.sessionToken === undefined ? {} : { sessionToken: c.creds.sessionToken }),
    },
    region: c.region,
    service: c.service,
    sha256: NodeSha256,
    uriEscapePath: !c.s3,
    applyChecksum: c.s3,
  });
  const signed = await signer.sign(
    {
      method: c.req.method,
      protocol: "https:",
      hostname: c.req.host,
      path: c.req.path,
      query: sdkQuery(c.req.query ?? []),
      headers: { host: c.req.host, ...(c.req.headers ?? {}) },
      body: c.req.body,
    },
    { signingDate: c.at },
  );
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(signed.headers)) out[k.toLowerCase()] = String(v);
  return out;
}

function ours(c: Case): Record<string, string> {
  const signed = sign(c.req, c.creds, { region: c.region, service: c.service, at: c.at }, { s3: c.s3 });
  return { ...signed.headers };
}

describe("SigV4: equal to the SDK's signer over generated requests", () => {
  it(`signs ${RUNS.toLocaleString("en")} generated requests exactly as the SDK does`, async () => {
    let s3Cases = 0;
    let withToken = 0;
    let withQuery = 0;
    let withDotSegments = 0;
    for (let i = 0; i < RUNS; i++) {
      const seed = caseSeedOf(SEED, i);
      const c = generate(new Rand(seed));
      const mine = ours(c);
      const theirs = await sdkSign(c);
      if (
        mine.authorization !== theirs.authorization ||
        JSON.stringify(sorted(mine)) !== JSON.stringify(sorted(theirs))
      ) {
        const creq = canonicalRequest(c.req, {
          amzDate: mine["x-amz-date"] ?? "",
          s3: c.s3,
          sessionToken: c.creds.sessionToken,
        });
        throw new Error(
          `case ${i} (case seed ${seed}) differs from the SDK\n` +
            `request: ${JSON.stringify({ ...c.req, body: undefined }, null, 1)}\n` +
            `ours:   ${JSON.stringify(sorted(mine))}\ntheirs: ${JSON.stringify(sorted(theirs))}\n` +
            `our canonical request:\n${creq.text}`,
        );
      }
      if (c.s3) s3Cases++;
      if (c.creds.sessionToken !== undefined) withToken++;
      if ((c.req.query ?? []).length > 0) withQuery++;
      if (/\/\.\.?(\/|$)/.test(c.req.path)) withDotSegments++;
    }
    // The generator reached every region of the input space it claims to.
    expect(s3Cases).toBeGreaterThan(RUNS * 0.3);
    expect(withToken).toBeGreaterThan(RUNS * 0.3);
    expect(withQuery).toBeGreaterThan(RUNS * 0.5);
    expect(withDotSegments).toBeGreaterThan(RUNS * 0.1);
  }, 120_000);
});

function sorted(h: Record<string, string>): Array<[string, string]> {
  return Object.entries(h).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}

const CREDS: Credentials = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };
const SCOPE = { region: "us-east-1", service: "service", at: new Date("2015-08-30T12:36:00Z") };
const BASE: SignableRequest = { method: "GET", host: "example.amazonaws.com", path: "/" };

function refusal(fn: () => unknown): SigningError {
  try {
    fn();
  } catch (e) {
    if (e instanceof SigningError) return e;
    throw e;
  }
  throw new Error("expected a SigningError");
}

describe("where the SDK accepts quietly, the awslite signer refuses", () => {
  it("refuses every header the SDK would send unsigned, rather than send it unsigned", () => {
    const names = [...Object.keys(ALWAYS_UNSIGNABLE_HEADERS), "proxy-authorization", "Proxy-Foo", "sec-fetch-mode"];
    for (const name of names) {
      if (name === "authorization") continue; // The signer's own header; refused as such in sigv4.test.ts.
      for (const spelled of [name, name.toUpperCase()]) {
        const e = refusal(() => sign({ ...BASE, headers: { [spelled]: "SECRET-VALUE" } }, CREDS, SCOPE));
        expect(e.message).not.toContain("SECRET-VALUE");
      }
    }
  });

  it("refuses content-length, which the transport sets from the body it sends", () => {
    refusal(() => sign({ ...BASE, method: "PUT", headers: { "Content-Length": "2" }, body: "{}" }, CREDS, SCOPE));
  });

  it("refuses a query name that is a presigning parameter, which the SDK would drop from the signature", () => {
    for (const name of [
      "X-Amz-Signature",
      "x-amz-signature",
      "X-Amz-Algorithm",
      "X-Amz-Credential",
      "X-Amz-Date",
      "X-Amz-SignedHeaders",
      "X-Amz-Expires",
      "X-Amz-Security-Token",
    ]) {
      const e = refusal(() => sign({ ...BASE, query: [[name, "SECRET-VALUE"]] }, CREDS, SCOPE));
      expect(e.message).not.toContain("SECRET-VALUE");
    }
    // A name that only starts like one is an ordinary parameter.
    expect(() => sign({ ...BASE, query: [["X-Amz-Signatures", "1"]] }, CREDS, SCOPE)).not.toThrow();
  });

  it("refuses a date the basic ISO 8601 form cannot hold", () => {
    refusal(() => sign(BASE, CREDS, { ...SCOPE, at: new Date(Date.UTC(10000, 0, 1)) }));
    refusal(() => sign(BASE, CREDS, { ...SCOPE, at: new Date(Date.UTC(-1, 0, 1)) }));
    refusal(() => sign(BASE, CREDS, { ...SCOPE, at: new Date(Number.NaN) }));
    expect(() => sign(BASE, CREDS, { ...SCOPE, at: new Date(Date.UTC(9999, 11, 31, 23, 59, 59)) })).not.toThrow();
    expect(() => sign(BASE, CREDS, { ...SCOPE, at: new Date(0) })).not.toThrow();
  });

  it("signs the Date header the SDK drops; without it the two signatures are equal", async () => {
    const c: Case = {
      req: { ...BASE, headers: { Date: "Sun, 30 Aug 2015 12:36:00 GMT" } },
      creds: CREDS,
      region: SCOPE.region,
      service: SCOPE.service,
      at: SCOPE.at,
      s3: false,
    };
    const withDate = ours(c);
    expect(withDate.authorization).toContain("SignedHeaders=date;host;x-amz-date,");
    const sdk = await sdkSign(c);
    expect(sdk.authorization).toContain("SignedHeaders=host;x-amz-date,");
    expect(sdk.date).toBeUndefined();
    const withoutDate = ours({ ...c, req: BASE });
    expect(sdk.authorization).toBe(withoutDate.authorization);
  });
});

describe("the signer's refusals (property)", () => {
  it("refuses every request with a control character, an owned header, a lone surrogate or a duplicated name", () => {
    const secret = "SECRETVALUE";
    for (let i = 0; i < 2000; i++) {
      const rand = new Rand(caseSeedOf(SEED + 1, i));
      const kind = rand.int(0, 6);
      const ctrl = String.fromCharCode(rand.pick([0, 9, 10, 13, 0x1b, 0x7f]));
      let req: SignableRequest = BASE;
      let creds: Credentials = CREDS;
      switch (kind) {
        case 0:
          // A tab is the one control character a header value may hold.
          req = { ...BASE, headers: { "x-a": `${secret}${ctrl === "\t" ? "\n" : ctrl}${secret}` } };
          break;
        case 1:
          req = {
            ...BASE,
            headers: { [rand.pick(["Host", "Authorization", "X-Amz-Date", "x-amz-security-token"])]: secret },
          };
          break;
        case 2:
          req = { ...BASE, path: `/${secret}${ctrl}` };
          break;
        case 3:
          req = {
            ...BASE,
            query: [[rand.pick(["a", "\ud800", secret]), `${secret}${rand.pick(["\udc00", "\ud83d"])}`]],
          };
          break;
        case 4:
          req = { ...BASE, headers: { "X-Dup": secret, "x-dup": secret } };
          break;
        case 5:
          creds = { ...CREDS, sessionToken: `${secret}${ctrl === "\t" ? "\r" : ctrl}` };
          break;
        default:
          req = { ...BASE, headers: { [`x-${secret}${rand.pick([" ", ":", "é", "(", "/"])}`]: "v" } };
      }
      const e = refusal(() => sign(req, creds, SCOPE));
      expect(e.message, `case ${i}`).not.toContain(secret);
    }
  });
});
