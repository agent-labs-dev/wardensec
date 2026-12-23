import { describe, expect, it } from "vitest";
import {
  amzDate,
  type Credentials,
  canonicalRequest,
  deriveSigningKey,
  type SignableRequest,
  SigningError,
  sha256Hex,
  sign,
  stringToSign,
  uriEncode,
} from "./sigv4.js";

// Signature Version 4 against examples AWS publishes, not against our own output. Two sets:
//
//  - the SigV4 test suite: credentials AKIDEXAMPLE, region us-east-1, service "service", 2015-08-30T12:36:00Z. Each
//    case is named after its directory in the suite, and the expected value is the suite's published signature;
//  - the S3 header-signing examples from the S3 API reference: credentials AKIAIOSFODNN7EXAMPLE, bucket
//    examplebucket, 2013-05-24T00:00:00Z. S3 differs from every other service in two ways (the path is encoded once
//    and never normalised, and x-amz-content-sha256 is a signed header), so it has its own vectors.
//
// The key-derivation example is the one in the general reference ("Deriving the signing key"). The credentials here
// are AWS's documentation placeholders and sign nothing real.

const SUITE: Credentials = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };
const SUITE_SCOPE = { region: "us-east-1", service: "service", at: new Date("2015-08-30T12:36:00Z") };
const HOST = "example.amazonaws.com";

const S3_DOC: Credentials = {
  accessKeyId: "AKIAIOSFODNN7EXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
};
const S3_SCOPE = { region: "us-east-1", service: "s3", at: new Date("2013-05-24T00:00:00Z") };
const S3_HOST = "examplebucket.s3.amazonaws.com";
const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const SESSION_TOKEN =
  "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";

function authorization(req: SignableRequest, creds = SUITE, scope = SUITE_SCOPE, s3 = false): string {
  const signed = sign(req, creds, scope, { s3 });
  return signed.headers.authorization ?? "";
}

function signatureOf(header: string): string {
  return /Signature=([0-9a-f]{64})$/.exec(header)?.[1] ?? "";
}

describe("the published SigV4 test suite", () => {
  const cases: ReadonlyArray<readonly [string, SignableRequest, string]> = [
    [
      "get-vanilla",
      { method: "GET", host: HOST, path: "/" },
      "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
    ],
    [
      "get-vanilla-query-order-key-case",
      {
        method: "GET",
        host: HOST,
        path: "/",
        query: [
          ["Param2", "value2"],
          ["Param1", "value1"],
        ],
      },
      "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
    ],
    [
      "get-vanilla-empty-query-key",
      { method: "GET", host: HOST, path: "/", query: [["Param1", "value1"]] },
      "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb",
    ],
    [
      "get-vanilla-query-unreserved",
      {
        method: "GET",
        host: HOST,
        path: "/",
        query: [
          [
            "-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
          ],
        ],
      },
      "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197",
    ],
    [
      "get-vanilla-utf8-query",
      { method: "GET", host: HOST, path: "/", query: [["ሴ", "bar"]] },
      "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04",
    ],
    [
      "post-vanilla",
      { method: "POST", host: HOST, path: "/" },
      "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
    ],
    [
      "post-x-www-form-urlencoded",
      {
        method: "POST",
        host: HOST,
        path: "/",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: "Param1=value1",
      },
      "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a",
    ],
    [
      "get-header-value-trim",
      { method: "GET", host: HOST, path: "/", headers: { "My-Header1": " value1", "My-Header2": ' "a   b   c"' } },
      "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736",
    ],
    [
      "get-utf8",
      { method: "GET", host: HOST, path: "/ሴ" },
      "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85",
    ],
    [
      "get-space",
      { method: "GET", host: HOST, path: "/example space/" },
      "652487583200325589f1fba4c7e578f72c47cb61beeca81406b39ddec1366741",
    ],
    [
      "get-unreserved",
      { method: "GET", host: HOST, path: "/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" },
      "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f",
    ],
    // normalize-path: dot segments and repeated slashes are removed for every service but S3.
    [
      "get-slash-dot-slash",
      { method: "GET", host: HOST, path: "/./" },
      "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
    ],
    [
      "get-relative-relative",
      { method: "GET", host: HOST, path: "/example1/example2/../.." },
      "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
    ],
    [
      "get-slashes",
      { method: "GET", host: HOST, path: "//example//" },
      "9a624bd73a37c9a373b5312afbebe7a714a789de108f0bdfe846570885f57e84",
    ],
  ];

  for (const [name, req, expected] of cases) {
    it(name, () => {
      expect(signatureOf(authorization(req))).toBe(expected);
    });
  }

  it("get-vanilla, step by step: the canonical request, the string to sign and the header", () => {
    const creq = canonicalRequest({ method: "GET", host: HOST, path: "/" }, { amzDate: amzDate(SUITE_SCOPE.at) });
    expect(creq.text).toBe(
      ["GET", "/", "", `host:${HOST}`, "x-amz-date:20150830T123600Z", "", "host;x-amz-date", EMPTY_SHA256].join("\n"),
    );
    expect(sha256Hex(creq.text)).toBe("bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63");
    expect(stringToSign(creq.text, "20150830T123600Z", "20150830/us-east-1/service/aws4_request")).toBe(
      [
        "AWS4-HMAC-SHA256",
        "20150830T123600Z",
        "20150830/us-east-1/service/aws4_request",
        "bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63",
      ].join("\n"),
    );
    expect(authorization({ method: "GET", host: HOST, path: "/" })).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
        "SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
    );
  });

  it("post-sts-header-before: a session token is sent and signed", () => {
    const signed = sign(
      { method: "POST", host: HOST, path: "/" },
      { ...SUITE, sessionToken: SESSION_TOKEN },
      SUITE_SCOPE,
    );
    expect(signed.headers["x-amz-security-token"]).toBe(SESSION_TOKEN);
    expect(signed.headers.authorization).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
        "SignedHeaders=host;x-amz-date;x-amz-security-token, " +
        "Signature=85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead",
    );
  });
});

describe("the published S3 header-signing examples", () => {
  it("GET Object with a Range header", () => {
    const signed = sign(
      { method: "GET", host: S3_HOST, path: "/test.txt", headers: { Range: "bytes=0-9" } },
      S3_DOC,
      S3_SCOPE,
      { s3: true },
    );
    expect(signed.headers["x-amz-content-sha256"]).toBe(EMPTY_SHA256);
    expect(signed.headers.authorization).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
        "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " +
        "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
    );
    const creq = canonicalRequest(
      { method: "GET", host: S3_HOST, path: "/test.txt", headers: { Range: "bytes=0-9" } },
      { amzDate: "20130524T000000Z", s3: true },
    );
    expect(sha256Hex(creq.text)).toBe("7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972");
  });

  it("PUT Object: an encoded key, a signed payload, and every header the caller sent is signed", () => {
    const body = "Welcome to Amazon S3.";
    const signed = sign(
      {
        method: "PUT",
        host: S3_HOST,
        path: `/${uriEncode("test$file.text", true)}`,
        headers: { Date: "Fri, 24 May 2013 00:00:00 GMT", "x-amz-storage-class": "REDUCED_REDUNDANCY" },
        body,
      },
      S3_DOC,
      S3_SCOPE,
      { s3: true },
    );
    expect(signed.path).toBe("/test%24file.text");
    expect(signed.headers["x-amz-content-sha256"]).toBe(
      "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
    );
    expect(signed.headers.authorization).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
        "SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, " +
        "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
    );
  });

  it("GET Bucket Lifecycle: a sub-resource with an empty value", () => {
    const signed = sign({ method: "GET", host: S3_HOST, path: "/", query: [["lifecycle", ""]] }, S3_DOC, S3_SCOPE, {
      s3: true,
    });
    expect(signed.queryString).toBe("lifecycle=");
    expect(signatureOf(signed.headers.authorization ?? "")).toBe(
      "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
    );
  });

  it("GET Bucket (list objects): query parameters sorted and encoded", () => {
    const signed = sign(
      {
        method: "GET",
        host: S3_HOST,
        path: "/",
        query: [
          ["prefix", "J"],
          ["max-keys", "2"],
        ],
      },
      S3_DOC,
      S3_SCOPE,
      { s3: true },
    );
    expect(signed.queryString).toBe("max-keys=2&prefix=J");
    expect(signatureOf(signed.headers.authorization ?? "")).toBe(
      "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
    );
  });

  it("does not normalise an S3 path: a key may hold what a path segment may not", () => {
    const a = sign({ method: "GET", host: S3_HOST, path: "//a/./b" }, S3_DOC, S3_SCOPE, { s3: true });
    const b = sign({ method: "GET", host: S3_HOST, path: "/a/b" }, S3_DOC, S3_SCOPE, { s3: true });
    expect(a.headers.authorization).not.toBe(b.headers.authorization);
  });
});

describe("deriving the signing key (the general reference's example)", () => {
  it("matches the published key", () => {
    const key = deriveSigningKey("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20120215", "us-east-1", "iam");
    expect(key.toString("hex")).toBe("f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d");
  });
});

describe("URI encoding", () => {
  it("leaves the unreserved set alone and percent-encodes every other byte of UTF-8 in upper case", () => {
    expect(uriEncode("AZaz09-._~", false)).toBe("AZaz09-._~");
    expect(uriEncode("a b+c*d'e(f)g!h", false)).toBe("a%20b%2Bc%2Ad%27e%28f%29g%21h");
    expect(uriEncode("a/b", false)).toBe("a%2Fb");
    expect(uriEncode("a/b", true)).toBe("a/b");
    expect(uriEncode("é\u{1f525}", false)).toBe("%C3%A9%F0%9F%94%A5");
  });

  it("refuses a lone surrogate rather than signing a replacement character", () => {
    expect(() => uriEncode("a\ud800b", false)).toThrow(SigningError);
  });
});

describe("what the signer refuses", () => {
  const ok: SignableRequest = { method: "GET", host: HOST, path: "/" };

  it("refuses headers the signer owns, so a caller cannot sign one value and send another", () => {
    for (const owned of ["Authorization", "X-Amz-Date", "host", "x-amz-security-token", "X-Amz-Content-Sha256"]) {
      expect(() => sign({ ...ok, headers: { [owned]: "x" } }, SUITE, SUITE_SCOPE), owned).toThrow(SigningError);
    }
  });

  it("refuses a header name twice in different cases", () => {
    expect(() => sign({ ...ok, headers: { "X-Thing": "a", "x-thing": "b" } }, SUITE, SUITE_SCOPE)).toThrow(
      SigningError,
    );
  });

  it("refuses CR, LF or NUL in a header value, and a malformed header name", () => {
    expect(() => sign({ ...ok, headers: { "x-a": "a\r\nx-b: c" } }, SUITE, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign({ ...ok, headers: { "x-a": "a\u0000" } }, SUITE, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign({ ...ok, headers: { "x a": "b" } }, SUITE, SUITE_SCOPE)).toThrow(SigningError);
  });

  it("refuses a malformed method, host, path, region, service, date or credential", () => {
    expect(() => sign({ ...ok, method: "get" }, SUITE, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign({ ...ok, host: "Example.com" }, SUITE, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign({ ...ok, host: "a.example/evil" }, SUITE, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign({ ...ok, path: "relative" }, SUITE, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign({ ...ok, path: "/a?b" }, SUITE, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign(ok, SUITE, { ...SUITE_SCOPE, region: "us east" })).toThrow(SigningError);
    expect(() => sign(ok, SUITE, { ...SUITE_SCOPE, service: "s/3" })).toThrow(SigningError);
    expect(() => sign(ok, SUITE, { ...SUITE_SCOPE, at: new Date(Number.NaN) })).toThrow(SigningError);
    expect(() => sign(ok, { ...SUITE, accessKeyId: "AKID/../x" }, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign(ok, { ...SUITE, secretAccessKey: "" }, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign(ok, { ...SUITE, sessionToken: "a\nb" }, SUITE_SCOPE)).toThrow(SigningError);
  });

  it.each(["", " ", "\t", " \t  "])(
    "omits blank session token %j from both the request and signature",
    (sessionToken) => {
      const signed = sign(ok, { ...SUITE, sessionToken }, SUITE_SCOPE);
      expect(signed.headers).not.toHaveProperty("x-amz-security-token");
      expect(signed).toEqual(sign(ok, SUITE, SUITE_SCOPE));
    },
  );

  it("validates blank token bytes before normalizing and preserves nonblank values", () => {
    expect(() => sign(ok, { ...SUITE, sessionToken: "\n" }, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign(ok, { ...SUITE, sessionToken: " ".repeat(32769) }, SUITE_SCOPE)).toThrow(SigningError);
    expect(sign(ok, { ...SUITE, sessionToken: " value " }, SUITE_SCOPE).headers["x-amz-security-token"]).toBe(
      " value ",
    );
  });

  it("signs a 20 KB session token and refuses one past 32 KiB or one with a control character", () => {
    const signed = sign(ok, { ...SUITE, sessionToken: "T".repeat(20_000) }, SUITE_SCOPE);
    expect(signed.headers["x-amz-security-token"]).toHaveLength(20_000);
    expect(() => sign(ok, { ...SUITE, sessionToken: "T".repeat(32 * 1024) }, SUITE_SCOPE)).not.toThrow();
    expect(() => sign(ok, { ...SUITE, sessionToken: "T".repeat(40_000) }, SUITE_SCOPE)).toThrow(SigningError);
    expect(() => sign(ok, { ...SUITE, sessionToken: `${"T".repeat(20_000)}\n` }, SUITE_SCOPE)).toThrow(SigningError);
    // The raised cap is for the session token only: another header keeps 8192.
    expect(() => sign({ ...ok, headers: { "x-a": "x".repeat(8193) } }, SUITE, SUITE_SCOPE)).toThrow(SigningError);
  });

  it("never puts a secret or a session token into an error message", () => {
    try {
      sign(ok, { ...SUITE, sessionToken: "secret-token\n" }, SUITE_SCOPE);
      expect.unreachable();
    } catch (e) {
      expect(String((e as Error).message)).not.toContain("secret-token");
      expect(String((e as Error).message)).not.toContain(SUITE.secretAccessKey);
    }
  });
});

describe("the signed request", () => {
  it("carries the wire query string it signed, the body bytes it hashed, and lower-case header names", () => {
    const signed = sign(
      {
        method: "POST",
        host: HOST,
        path: "/",
        query: [
          ["b", "2 3"],
          ["a", "1"],
        ],
        headers: { "Content-Type": "application/json" },
        body: '{"a":1}',
      },
      SUITE,
      SUITE_SCOPE,
    );
    expect(signed.queryString).toBe("a=1&b=2%203");
    expect(signed.body.toString("utf8")).toBe('{"a":1}');
    expect(Object.keys(signed.headers).every((k) => k === k.toLowerCase())).toBe(true);
    expect(signed.headers.host).toBe(HOST);
    expect(signed.headers["x-amz-date"]).toBe("20150830T123600Z");
    expect(signed.headers["content-type"]).toBe("application/json");
  });

  it("sorts repeated query keys by value, as the canonical form requires", () => {
    const signed = sign(
      {
        method: "GET",
        host: HOST,
        path: "/",
        query: [
          ["k", "b"],
          ["k", "a"],
        ],
      },
      SUITE,
      SUITE_SCOPE,
    );
    expect(signed.queryString).toBe("k=a&k=b");
  });

  it("formats the request date as the basic ISO 8601 form AWS signs", () => {
    expect(amzDate(new Date("2026-01-02T03:04:05.678Z"))).toBe("20260102T030405Z");
  });
});
