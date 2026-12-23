import { readFileSync, writeFileSync } from "node:fs";
import { Readable } from "node:stream";
import { HttpResponse as SdkHttpResponse } from "@smithy/core/protocols";
import { expect, it } from "vitest";
import { type HttpRequest, type HttpResponse, headerObject, type Transport } from "../../awslite/http.js";
import type { Credentials } from "../../awslite/sigv4.js";
import type { ServiceOptions } from "../../awslite/svc/service.js";

// Test-only: the local fake every src/awslite/svc/*.test.ts runs against, and the SDK oracle that proves the recorded request
// bytes are what the AWS SDK sends. Nothing here is built into the product (tsconfig excludes __fixtures__), and it lives outside src/awslite so the
// awslite import boundary, which admits no package, never walks it.
//
// The fake is a Transport. It records every request and answers each from a handler the test gives, so a test can
// play AWS honest, throttled, refusing or hostile. The oracle runs the SDK's own client with a request handler that
// captures the request it would send, or answers it with the same recorded response the fake gives awslite.

export const REGION = "eu-west-1";
export const CREDS: Credentials = {
  accessKeyId: "WDSTEXAMPLEEXAMPLE01",
  secretAccessKey: "secretsecretsecretsecretsecretsecretsecr",
  sessionToken: "sessiontokensessiontoken",
};
export const SDK_CREDS = {
  accessKeyId: CREDS.accessKeyId,
  secretAccessKey: CREDS.secretAccessKey,
  sessionToken: CREDS.sessionToken,
};
export const AT = new Date("2026-10-05T12:00:00Z");
export const SERVER_DATE = "Mon, 05 Oct 2026 12:00:01 GMT";
export const SERVER_TIME = new Date("2026-10-05T12:00:01Z");
export const REQUEST_ID = "c6104cbe-af31-11e0-8154-cbc7ccf896c7";

export function answer(status: number, body: string | Buffer, headers: Record<string, string> = {}): HttpResponse {
  const raw: string[] = ["Date", SERVER_DATE, "x-amzn-RequestId", REQUEST_ID];
  for (const [k, v] of Object.entries(headers)) raw.push(k, v);
  return { status, headers: headerObject(raw), body: Buffer.isBuffer(body) ? body : Buffer.from(body, "utf8") };
}

export function jsonAnswer(body: unknown, status = 200, contentType = "application/x-amz-json-1.1"): HttpResponse {
  return answer(status, JSON.stringify(body), { "content-type": contentType });
}

export function xmlAnswer(body: string, status = 200): HttpResponse {
  return answer(status, body, { "content-type": "text/xml" });
}

export type Handler = (req: HttpRequest, n: number) => HttpResponse | Promise<HttpResponse>;

// A recording transport. `handler` answers each request; the requests are kept in order.
export class Fake {
  readonly requests: HttpRequest[] = [];
  constructor(public handler: Handler) {}

  readonly transport: Transport = (req) => {
    this.requests.push(req);
    try {
      return Promise.resolve(this.handler(req, this.requests.length - 1));
    } catch (e) {
      return Promise.reject(e);
    }
  };

  // The X-Amz-Target or the query Action of each request, in order.
  operations(): string[] {
    return this.requests.map((r) => {
      const target = r.headers["x-amz-target"];
      if (target !== undefined) return target.split(".").pop() ?? "";
      const m = /(?:^|&)Action=([A-Za-z]+)/.exec(r.body.toString("utf8"));
      return m?.[1] ?? `${r.method} ${r.path}`;
    });
  }

  json(n = this.requests.length - 1): Record<string, unknown> {
    return JSON.parse((this.requests[n] as HttpRequest).body.toString("utf8")) as Record<string, unknown>;
  }

  form(n = this.requests.length - 1): URLSearchParams {
    return new URLSearchParams((this.requests[n] as HttpRequest).body.toString("utf8"));
  }
}

export function serviceOptions(transport: Transport, extra: Partial<ServiceOptions> = {}): ServiceOptions {
  return { region: REGION, credentials: () => CREDS, transport, now: () => AT, ...extra };
}

export async function rejection(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (e) {
    return e;
  }
  throw new Error("expected a rejection");
}

// ---------------------------------------------------------------------------------------------------------------
// The wire form both awslite and the SDK are reduced to.
// ---------------------------------------------------------------------------------------------------------------

export interface Wire {
  readonly method: string;
  readonly host: string;
  readonly path: string;
  // Encoded pairs, sorted.
  readonly query: string;
  readonly contentType: string | null;
  readonly target: string | null;
  readonly body: string;
  // Headers other than these and the signing headers, by lower-case name.
  readonly extra: Readonly<Record<string, string>>;
}

const COMMON = new Set([
  "authorization",
  "host",
  "x-amz-date",
  "x-amz-security-token",
  "x-amz-content-sha256",
  "content-type",
  "content-length",
  "x-amz-target",
  "user-agent",
  "x-amz-user-agent",
  "amz-sdk-invocation-id",
  "amz-sdk-request",
  // The SDK's flexible-checksum headers, sent on S3 requests the protocol does not need them on.
  "x-amz-checksum-mode",
  "x-amz-sdk-checksum-algorithm",
  "expect",
]);

function extraHeaders(h: Readonly<Record<string, string>>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    const name = k.toLowerCase();
    if (!COMMON.has(name)) out[name] = v;
  }
  return out;
}

function encode(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function sortedQuery(pairs: ReadonlyArray<readonly [string, string]>): string {
  return pairs
    .map(([k, v]) => [encode(k), encode(v)] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
}

export function awsliteWire(req: HttpRequest): Wire {
  const pairs: [string, string][] = [];
  if (req.queryString !== "") {
    for (const p of req.queryString.split("&")) {
      const i = p.indexOf("=");
      pairs.push([decodeURIComponent(p.slice(0, i)), decodeURIComponent(p.slice(i + 1))]);
    }
  }
  return {
    method: req.method,
    host: req.host,
    path: req.path,
    query: sortedQuery(pairs),
    contentType: req.headers["content-type"] ?? null,
    target: req.headers["x-amz-target"] ?? null,
    body: req.body.toString("utf8"),
    extra: extraHeaders(req.headers),
  };
}

interface SdkRequest {
  readonly method: string;
  readonly hostname: string;
  readonly path: string;
  readonly query: Readonly<Record<string, string | string[] | null>>;
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: unknown;
}

class SdkCaptured extends Error {
  constructor(readonly req: SdkRequest) {
    super("captured");
  }
}

class Captured extends Error {
  constructor(readonly req: HttpRequest) {
    super("captured");
  }
}

function sdkWire(req: SdkRequest): Wire {
  const pairs: [string, string][] = [];
  for (const [k, v] of Object.entries(req.query)) {
    for (const one of Array.isArray(v) ? v : [v ?? ""]) pairs.push([k, one]);
  }
  const b = req.body;
  const body = b === undefined || b === null ? "" : typeof b === "string" ? b : Buffer.from(b as Uint8Array).toString();
  // The SDK puts the bucket in the host and drops "x-id", its own operation marker, from nothing else.
  return {
    method: req.method,
    host: req.hostname,
    path: req.path,
    query: sortedQuery(pairs.filter(([k]) => k !== "x-id")),
    contentType: req.headers["content-type"] ?? null,
    target: req.headers["x-amz-target"] ?? null,
    body,
    extra: extraHeaders(req.headers),
  };
}

// SDK client options with a handler that either captures the request or answers with a recorded response.
export function sdkConfig(answerWith?: HttpResponse) {
  return {
    region: REGION,
    credentials: SDK_CREDS,
    maxAttempts: 1,
    requestHandler: {
      handle: (req: SdkRequest) => {
        if (answerWith === undefined) return Promise.reject(new SdkCaptured(req));
        return Promise.resolve({
          response: new SdkHttpResponse({
            statusCode: answerWith.status,
            headers: { ...answerWith.headers },
            body: Readable.from([answerWith.body]),
          }),
        });
      },
    },
  };
}

export function sdkSend(client: unknown, command: unknown): Promise<unknown> {
  return (client as { send(c: unknown): Promise<unknown> }).send(command);
}

export async function sdkRequest(client: unknown, command: unknown): Promise<Wire> {
  try {
    await sdkSend(client, command);
  } catch (e) {
    if (e instanceof SdkCaptured) return sdkWire(e.req);
    throw e;
  }
  throw new Error("the SDK sent nothing");
}

// A transport that captures the first request and answers nothing.
export const capture: Transport = (req) => Promise.reject(new Captured(req));

export async function awsliteRequest(call: (t: Transport) => Promise<unknown>): Promise<Wire> {
  try {
    await call(capture);
  } catch (e) {
    if (e instanceof Captured) return awsliteWire(e.req);
    throw e;
  }
  throw new Error("awslite sent nothing");
}

// ---------------------------------------------------------------------------------------------------------------
// Recorded request bytes, per service.
// ---------------------------------------------------------------------------------------------------------------

export interface RequestCase {
  readonly name: string;
  // The SDK as oracle. Null for a service whose SDK client is not in this tree: its recording was written from the
  // service's published protocol and is held by awslite alone.
  readonly sdk: (() => Promise<Wire>) | null;
  readonly awslite: () => Promise<Wire>;
}

// Registers one test per case: the SDK still sends the recorded bytes, and awslite sends them too. With
// WD_RECORD_PROTOCOLS=1 the SDK's bytes are written to the recording first; cases without an oracle keep theirs.
export async function holdRequests(file: URL, cases: readonly RequestCase[]): Promise<void> {
  const sdkWires = new Map<string, Wire>();
  for (const c of cases) if (c.sdk !== null) sdkWires.set(c.name, await c.sdk());
  let recorded: Record<string, Wire> = {};
  try {
    recorded = JSON.parse(readFileSync(file, "utf8")) as Record<string, Wire>;
  } catch {
    recorded = {};
  }
  if (process.env.WD_RECORD_PROTOCOLS === "1") {
    const out: Record<string, Wire> = {};
    for (const c of cases) {
      const w = c.sdk === null ? recorded[c.name] : sdkWires.get(c.name);
      if (w !== undefined) out[c.name] = w;
    }
    writeFileSync(file, `${JSON.stringify(out, null, 2)}\n`);
    recorded = out;
  }

  it("records exactly these cases, no more and no fewer", () => {
    expect(Object.keys(recorded).sort()).toEqual(cases.map((c) => c.name).sort());
  });

  for (const c of cases) {
    it(c.name, async () => {
      if (c.sdk !== null) {
        expect(sdkWires.get(c.name), "the SDK no longer sends the recorded bytes").toEqual(recorded[c.name]);
      }
      expect(await c.awslite()).toEqual(recorded[c.name]);
    });
  }
}
