import { createHash, createHmac } from "node:crypto";

// AWS Signature Version 4, header form, on node:crypto alone. This is the one request signer for the code that must not
// reach node_modules: the notary, the gate, the Defend verifier and the Witness.

export interface Credentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string | undefined;
  readonly expiration?: Date | undefined;
}

export interface SignableRequest {
  readonly method: string;
  // Lower-case host name, no port and no scheme.
  readonly host: string;
  // The path exactly as it goes on the request line.
  readonly path: string;
  // Decoded name and value pairs. The signer encodes, sorts and joins them.
  readonly query?: ReadonlyArray<readonly [string, string]> | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly body?: Uint8Array | string | undefined;
}

export interface SigningScope {
  readonly region: string;
  readonly service: string;
  readonly at: Date;
}

export interface SignOptions {
  // S3 rules: the path is neither normalised nor encoded again, and x-amz-content-sha256 is sent and signed.
  readonly s3?: boolean | undefined;
}

export interface SignedRequest {
  readonly method: string;
  readonly host: string;
  readonly path: string;
  // Empty when there is no query; otherwise what follows "?" on the request line.
  readonly queryString: string;
  // Lower-case names. Includes host, x-amz-date, authorization and, when they apply, x-amz-security-token and
  // x-amz-content-sha256.
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Buffer;
}

export class SigningError extends Error {
  override readonly name = "SigningError";
}

export const ALGORITHM = "AWS4-HMAC-SHA256";

// Headers the signer sets itself. A caller passing any of them is refused.
const OWNED_HEADERS: ReadonlySet<string> = new Set([
  "authorization",
  "host",
  "x-amz-date",
  "x-amz-security-token",
  "x-amz-content-sha256",
]);

// Headers a caller may not pass because the SDK's signer never signs them, or because the transport sets them. The list
// is the SDK's ALWAYS_UNSIGNABLE_HEADERS (authorization is owned, above) plus content-length; names that begin proxy-
// or sec- are refused by prefix.
const UNSIGNABLE_HEADERS: ReadonlySet<string> = new Set([
  "cache-control",
  "connection",
  "expect",
  "from",
  "keep-alive",
  "max-forwards",
  "pragma",
  "referer",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "user-agent",
  "x-amzn-trace-id",
  "content-length",
]);
const UNSIGNABLE_PREFIX = /^(proxy|sec)-/;
// The query parameters of a presigned request. This signer signs in headers only.
const PRESIGN_PARAMETER = /^x-amz-(algorithm|credential|date|signedheaders|expires|signature|security-token)$/i;

const METHOD = /^[A-Z]{1,16}$/;
// RFC 7230 token characters.
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$/;
const HOST = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const SCOPE_WORD = /^[a-z0-9][a-z0-9-]{0,62}$/;
// Real ids are twenty characters; the published suite uses an eleven-character one.
const ACCESS_KEY_ID = /^[A-Za-z0-9]{1,128}$/;
// Visible ASCII and spaces and tabs only: no CR, LF, NUL or other control character, nothing outside ASCII.
const HEADER_VALUE = /^[\t\x20-\x7e]*$/;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const MAX_HEADER_VALUE = 8192;
// The session token rides in x-amz-security-token. AWS documents no maximum size for it, and EKS Pod Identity tokens are
// longer than STS ones, so it gets a documented cap of 32 KiB; every other header value keeps MAX_HEADER_VALUE.
export const MAX_SESSION_TOKEN_HEADER_VALUE = 32 * 1024;

// True when the string holds a control character (U+0000 to U+001F) or DEL.
export function hasControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function hmac(key: Uint8Array | string, data: string): Buffer {
  return createHmac("sha256", key).update(data, "utf8").digest();
}

// 20150830T123600Z: the basic ISO 8601 form, whole seconds, UTC. A year the form cannot hold in four digits is refused,
// not written as +010000.
export function amzDate(at: Date): string {
  const t = at.getTime();
  if (!Number.isFinite(t)) throw new SigningError("signing time is not a valid date");
  const out = at
    .toISOString()
    .replace(/\.\d{3}Z$/, "Z")
    .replace(/[-:]/g, "");
  if (!/^\d{8}T\d{6}Z$/.test(out)) throw new SigningError("signing time is outside the years 0000 to 9999");
  return out;
}

// RFC 3986 percent-encoding over the UTF-8 bytes: the unreserved set stays, every other byte becomes %XX in upper case.
export function uriEncode(value: string, keepSlash: boolean): string {
  if (LONE_SURROGATE.test(value)) throw new SigningError("a value to encode holds a lone surrogate");
  let out = "";
  for (const byte of Buffer.from(value, "utf8")) {
    const c = String.fromCharCode(byte);
    if (/[A-Za-z0-9\-._~]/.test(c) || (keepSlash && c === "/")) out += c;
    else out += `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}

// Removes "." and ".." segments and empty segments, keeping a leading and a trailing slash (every service but S3).
function normalisePath(path: string): string {
  const segments: string[] = [];
  for (const segment of path.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") segments.pop();
    else segments.push(segment);
  }
  const trailing = segments.length > 0 && path.endsWith("/") ? "/" : "";
  return `/${segments.join("/")}${trailing}`;
}

function canonicalPath(path: string, s3: boolean): string {
  if (s3) return path;
  return uriEncode(normalisePath(path), true);
}

function encodeQuery(query: ReadonlyArray<readonly [string, string]> | undefined): string {
  if (query === undefined || query.length === 0) return "";
  for (const [k] of query) {
    if (PRESIGN_PARAMETER.test(k)) throw new SigningError("a query name is a presigning parameter");
  }
  const pairs = query.map(([k, v]) => [uriEncode(k, false), uriEncode(v, false)] as const);
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

function checkHeaderValue(value: string, what: string, max = MAX_HEADER_VALUE): void {
  if (value.length > max || !HEADER_VALUE.test(value)) {
    throw new SigningError(`${what} holds a character a header cannot carry, or is too long`);
  }
}

function checkRequest(req: SignableRequest): void {
  if (!METHOD.test(req.method)) throw new SigningError("method is not an upper-case HTTP method");
  if (!HOST.test(req.host)) throw new SigningError("host is not a lower-case host name");
  // A raw space or non-ASCII character is allowed here because the published suite signs them (get-space, get-utf8).
  // The transport refuses both on the wire, so a real caller encodes them first.
  if (!req.path.startsWith("/") || /[?#]/.test(req.path) || hasControlCharacter(req.path)) {
    throw new SigningError("path must start with / and hold no query, fragment or control character");
  }
  if (LONE_SURROGATE.test(req.path)) throw new SigningError("path holds a lone surrogate");
}

function checkScope(scope: SigningScope): void {
  if (!SCOPE_WORD.test(scope.region)) throw new SigningError("region is not a region name");
  if (!SCOPE_WORD.test(scope.service)) throw new SigningError("service is not a signing name");
  amzDate(scope.at);
}

function checkCredentials(creds: Credentials): void {
  if (!ACCESS_KEY_ID.test(creds.accessKeyId)) throw new SigningError("access key id is malformed");
  if (creds.secretAccessKey.length === 0 || creds.secretAccessKey.length > 256) {
    throw new SigningError("secret access key is empty or too long");
  }
  if (creds.sessionToken) checkHeaderValue(creds.sessionToken, "session token", MAX_SESSION_TOKEN_HEADER_VALUE);
}

// The caller's headers, lower-cased, checked, and with the signer's own headers added.
function headerSet(
  req: SignableRequest,
  owned: Readonly<Record<string, string>>,
): ReadonlyArray<readonly [string, string]> {
  const out = new Map<string, string>();
  for (const [name, value] of Object.entries(req.headers ?? {})) {
    if (!HEADER_NAME.test(name)) throw new SigningError("a header name is not an HTTP token");
    const lower = name.toLowerCase();
    if (OWNED_HEADERS.has(lower)) throw new SigningError(`header ${lower} is set by the signer, not the caller`);
    if (UNSIGNABLE_HEADERS.has(lower) || UNSIGNABLE_PREFIX.test(lower)) {
      throw new SigningError(`header ${lower} is never signed, so it is never sent`);
    }
    if (out.has(lower)) throw new SigningError(`header ${lower} is named twice`);
    checkHeaderValue(value, `header ${lower}`);
    out.set(lower, value);
  }
  for (const [name, value] of Object.entries(owned)) out.set(name, value);
  return [...out.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}

export interface CanonicalRequest {
  readonly text: string;
  readonly signedHeaders: string;
  readonly headers: ReadonlyArray<readonly [string, string]>;
  readonly queryString: string;
  readonly payloadHash: string;
  readonly body: Buffer;
}

export interface CanonicalContext {
  readonly amzDate: string;
  readonly s3?: boolean | undefined;
  readonly sessionToken?: string | undefined;
}

export function canonicalRequest(req: SignableRequest, ctx: CanonicalContext): CanonicalRequest {
  checkRequest(req);
  const s3 = ctx.s3 === true;
  const body = typeof req.body === "string" ? Buffer.from(req.body, "utf8") : Buffer.from(req.body ?? new Uint8Array());
  const payloadHash = sha256Hex(body);
  const owned: Record<string, string> = { host: req.host, "x-amz-date": ctx.amzDate };
  if (s3) owned["x-amz-content-sha256"] = payloadHash;
  if (ctx.sessionToken?.trim()) owned["x-amz-security-token"] = ctx.sessionToken;
  const headers = headerSet(req, owned);
  const queryString = encodeQuery(req.query);
  const signedHeaders = headers.map(([n]) => n).join(";");
  const text = [
    req.method,
    canonicalPath(req.path, s3),
    queryString,
    ...headers.map(([n, v]) => `${n}:${v.trim().replace(/\s+/g, " ")}`),
    "",
    signedHeaders,
    payloadHash,
  ].join("\n");
  return { text, signedHeaders, headers, queryString, payloadHash, body };
}

export function stringToSign(canonicalText: string, date: string, credentialScope: string): string {
  return [ALGORITHM, date, credentialScope, sha256Hex(canonicalText)].join("\n");
}

export function deriveSigningKey(secretAccessKey: string, day: string, region: string, service: string): Buffer {
  const kDate = hmac(`AWS4${secretAccessKey}`, day);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, "aws4_request");
}

export function sign(
  req: SignableRequest,
  creds: Credentials,
  scope: SigningScope,
  opts: SignOptions = {},
): SignedRequest {
  checkCredentials(creds);
  checkScope(scope);
  const date = amzDate(scope.at);
  const day = date.slice(0, 8);
  const creq = canonicalRequest(req, { amzDate: date, s3: opts.s3, sessionToken: creds.sessionToken });
  const credentialScope = `${day}/${scope.region}/${scope.service}/aws4_request`;
  const toSign = stringToSign(creq.text, date, credentialScope);
  const signature = createHmac("sha256", deriveSigningKey(creds.secretAccessKey, day, scope.region, scope.service))
    .update(toSign, "utf8")
    .digest("hex");
  const headers: Record<string, string> = {};
  for (const [name, value] of creq.headers) headers[name] = value;
  headers.authorization =
    `${ALGORITHM} Credential=${creds.accessKeyId}/${credentialScope}, ` +
    `SignedHeaders=${creq.signedHeaders}, Signature=${signature}`;
  return {
    method: req.method,
    host: req.host,
    path: req.path,
    queryString: creq.queryString,
    headers: Object.freeze(headers),
    body: creq.body,
  };
}
