import { lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { s3Client } from "../awslite/s3.js";
import {
  HEARTBEAT_MAX_BYTES,
  type HeartbeatRead,
  heartbeatAgeS,
  heartbeatKey,
  heartbeatWarning,
} from "../verifier/heartbeat.js";
import { handleSignerRequest, pageFor, type SignerConfig, type SignerResponse } from "./server.js";

// The signer as a pinned function. `wardensec-signer` is a Lambda function behind the edge load balancer, in a target
// group of type `lambda`, published as a version from this release's wardensec-signer.zip and invoked through its
// `live` alias. It has no VPC and no permission beyond its own log group. It serves exactly what the pod served: the
// same pages and the same headers (src/signer/server.ts), so whoever controls the image, the chart or the hub cluster
// cannot put script in front of an authenticator at the signing origin.
//
// (item 4): its one read is the verifier's heartbeat object (src/verifier/heartbeat.ts), made for a /warrant page only,
// so a keeper signing a response plan is told when Defend has not checked in for two minutes. The role may read that
// one object and nothing else (wardensec-edge.yaml SignerRole); a failed read is said, never shown as fresh, and never
// stops the page.
//
// It logs nothing and has no metrics listener: its health is AWS/Lambda's Invocations,
// Errors, Duration and Throttles and the edge target group's healthy hosts. A request it cannot answer throws, so
// AWS/Lambda counts the error and the load balancer answers 502 from its own page; no half-built page leaves here.
// This file and everything it imports reach no package (tools/build-lambda.ts refuses one).

/** The function's name in the edge stack, and the prefix the org guard protects. */
export const SIGNER_FUNCTION_NAME = "wardensec-signer";

/** The environment the edge stack sets, and nothing else is read. */
export const SIGNER_ENV = [
  "WARDEN_CONSOLE_HOSTNAME",
  "WARDEN_SIGNING_HOSTNAME",
  "WARDEN_LOGIN_ORIGIN",
  // the hub's InstallId: the instance its pages serve.
  "WARDEN_INSTALL_ID",
  // the state bucket whose heartbeat object the signer reads; empty when Defend's hub is not named.
  "WARDEN_STATE_BUCKET",
] as const;

/** How long the heartbeat read may take before the page is served without it ("could not be read"). */
export const HEARTBEAT_READ_MS = 1_500;
const STATE_BUCKET = /^wardensec-state-[0-9]{12}-[a-z2-7]{8}$/;

// INSTALL_ID_SHAPE (src/install/hub-names.ts), restated so this tree reaches no package.
const INSTALL_ID = /^[a-z2-7]{8}$/;

// A Lambda target can receive either header format from the load balancer.
export interface AlbEvent {
  httpMethod?: string;
  path?: string;
  queryStringParameters?: Readonly<Record<string, string>> | null;
  multiValueQueryStringParameters?: Readonly<Record<string, readonly string[]>> | null;
  headers?: Readonly<Record<string, string>> | null;
  multiValueHeaders?: Readonly<Record<string, readonly string[]>> | null;
  body?: string | null;
  isBase64Encoded?: boolean;
}

export type AlbResult = {
  statusCode: number;
  statusDescription: string;
  body: string;
  isBase64Encoded: false;
} & (
  | { headers: Record<string, string>; multiValueHeaders?: never }
  | { headers?: never; multiValueHeaders: Record<string, readonly string[]> }
);

const HOSTNAME = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
// https://<prefix>.auth.<region>.amazoncognito.com, the only sign-in page the edge stack makes.
const LOGIN_ORIGIN = /^https:\/\/[a-z0-9-]{1,63}\.auth\.[a-z]{2}(-[a-z]+)+-[0-9]\.amazoncognito\.com$/;

export class SignerConfigError extends Error {
  constructor(name: (typeof SIGNER_ENV)[number]) {
    super(`the signer function's ${name} is missing or malformed`);
    this.name = "SignerConfigError";
  }
}

// The same rules `warden signer` held its config to: both hostnames, different, and a sign-in origin for the reply
// whose console session has ended. The edge stack sets all three; a function that cannot read them refuses every request.
export function signerConfigFromEnv(env: Readonly<Record<string, string | undefined>>): SignerConfig {
  const consoleHostname = env.WARDEN_CONSOLE_HOSTNAME ?? "";
  const signingHostname = env.WARDEN_SIGNING_HOSTNAME ?? "";
  const loginOrigin = env.WARDEN_LOGIN_ORIGIN ?? "";
  if (!HOSTNAME.test(consoleHostname)) throw new SignerConfigError("WARDEN_CONSOLE_HOSTNAME");
  if (!HOSTNAME.test(signingHostname) || signingHostname === consoleHostname) {
    throw new SignerConfigError("WARDEN_SIGNING_HOSTNAME");
  }
  if (!LOGIN_ORIGIN.test(loginOrigin)) throw new SignerConfigError("WARDEN_LOGIN_ORIGIN");
  return { consoleHostname, signingHostname, instanceId: signerInstallId(env), loginOrigin };
}

/** The install the signer serves; a function without one refuses every request. */
export function signerInstallId(env: Readonly<Record<string, string | undefined>>): string {
  const id = env.WARDEN_INSTALL_ID ?? "";
  if (!INSTALL_ID.test(id)) throw new SignerConfigError("WARDEN_INSTALL_ID");
  return id;
}

/** The state bucket the heartbeat lives in, or null when the edge stack names none (or one off its shape). */
export function signerStateBucket(env: Readonly<Record<string, string | undefined>>): string | null {
  const b = env.WARDEN_STATE_BUCKET ?? "";
  return STATE_BUCKET.test(b) ? b : null;
}

/** Reads the heartbeat object. Null when it cannot be read: the page then says so. */
export type HeartbeatSource = () => Promise<HeartbeatRead | null>;

export function s3HeartbeatSource(env: Readonly<Record<string, string | undefined>>): HeartbeatSource {
  const bucket = signerStateBucket(env);
  const id = env.WARDEN_INSTALL_ID ?? "";
  return async () => {
    if (bucket === null || !INSTALL_ID.test(id)) return null;
    try {
      const s3 = s3Client({
        region: lambdaRegion(env),
        credentials: lambdaCredentialSource(env),
        deadlineMs: HEARTBEAT_READ_MS,
      });
      const o = await s3.getObject(bucket, heartbeatKey(id), { maxBytes: HEARTBEAT_MAX_BYTES });
      return { body: o.body, lastModified: o.lastModified, date: o.date };
    } catch {
      return null;
    }
  };
}

const STATUS_TEXT: Readonly<Record<number, string>> = {
  200: "200 OK",
  303: "303 See Other",
  404: "404 Not Found",
  421: "421 Misdirected Request",
};

const SIGN_OUT_CLIENT_ID = /^[a-z0-9]{1,128}$/;

function hasAny(o: Readonly<Record<string, unknown>> | null | undefined): boolean {
  return o !== null && o !== undefined && Object.keys(o).length > 0;
}

function signOutQuery(event: AlbEvent): string | null {
  const single = event.queryStringParameters;
  const multi = event.multiValueQueryStringParameters;
  if (hasAny(multi)) {
    const keys = Object.keys(multi ?? {});
    const vals = multi?.client_id;
    if (keys.length !== 1 || keys[0] !== "client_id" || vals?.length !== 1) return null;
    const id = vals[0];
    return typeof id === "string" && SIGN_OUT_CLIENT_ID.test(id) ? id : null;
  }
  if (!hasAny(single)) return null;
  const keys = Object.keys(single ?? {});
  const id = single?.client_id;
  if (keys.length !== 1 || keys[0] !== "client_id") return null;
  return typeof id === "string" && SIGN_OUT_CLIENT_ID.test(id) ? id : null;
}

// The event as the request the pod would have seen. A query string becomes part of the URL and a body becomes a
// content length, so the front's exact-path and no-body rules refuse them as they always did, except /signout's
// validated client_id hop.
export function requestOf(event: AlbEvent): { method: string; url: string; headers: Record<string, string> } {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(event.headers ?? {})) {
    if (typeof v === "string") headers[k.toLowerCase()] = v;
  }
  // Joining duplicates keeps them from matching single-valued host, length or same-site checks.
  for (const [k, values] of Object.entries(event.multiValueHeaders ?? {})) {
    const name = k.toLowerCase();
    const value = values.join(", ");
    headers[name] = headers[name] === undefined ? value : `${headers[name]}, ${value}`;
  }
  const body = typeof event.body === "string" ? event.body : "";
  if (body.length > 0) headers["content-length"] = String(body.length);
  const query = hasAny(event.queryStringParameters) || hasAny(event.multiValueQueryStringParameters);
  const path = typeof event.path === "string" ? event.path : "";
  if (path === "/signout" && query) {
    const clientId = signOutQuery(event);
    if (clientId !== null) return { method: event.httpMethod ?? "", url: `/signout?client_id=${clientId}`, headers };
  }
  return { method: event.httpMethod ?? "", url: query ? `${path}?` : path, headers };
}

// The response for the load balancer. Content-Length is the load balancer's to set from the body it sends.
export function albResultOf(out: SignerResponse, multi = false): AlbResult {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(out.headers)) if (k !== "content-length") headers[k] = v;
  const statusDescription = STATUS_TEXT[out.status];
  if (statusDescription === undefined)
    throw new Error(`the signer answered a status it does not declare: ${out.status}`);
  const result = {
    statusCode: out.status,
    statusDescription,
    body: out.body,
    isBase64Encoded: false as const,
  };
  if (multi) {
    const values: Record<string, readonly string[]> = {};
    for (const [name, value] of Object.entries(headers)) values[name] = [value];
    if (out.setCookie?.length) values["set-cookie"] = out.setCookie;
    return { ...result, multiValueHeaders: values };
  }
  return { ...result, headers };
}

let config: SignerConfig | undefined;
let heartbeat: HeartbeatSource | undefined;

// The runtime awaits what this returns. Only a /warrant page waits, on the heartbeat read, which is bounded and never
// fails the page; any other failure is a rejection: the invocation errors and AWS/Lambda counts it.
export async function handler(event: AlbEvent): Promise<AlbResult> {
  config ??= signerConfigFromEnv(process.env);
  heartbeat ??= s3HeartbeatSource(process.env);
  const req = requestOf(event);
  const host = req.headers.host;
  const warrant =
    typeof host === "string" && host.toLowerCase() === config.signingHostname && pageFor(req) === "warrant";
  const words = warrant ? heartbeatWarning(heartbeatAgeS(await heartbeat().catch(() => null))) : null;
  return albResultOf(handleSignerRequest(req, config, words), event.multiValueHeaders != null);
}

/** For tests: forget the config read at the first invocation, and optionally replace the heartbeat read. */
export function resetSignerConfigForTest(source?: HeartbeatSource): void {
  config = undefined;
  heartbeat = source;
}
