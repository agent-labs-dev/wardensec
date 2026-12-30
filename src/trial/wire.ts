import { z } from "zod";
import { AwsError, type HttpResponse } from "../awslite/http.js";
import { queryError, serializeQuery } from "../awslite/query.js";
import { MAX_SESSION_TOKEN_HEADER_VALUE, uriEncode } from "../awslite/sigv4.js";
import { checkToken } from "../awslite/svc/service.js";
import type { AuthorityTable, ManifestLimits, Operation, Scope, WireField } from "./contract.js";

import { assertFrozenOperation } from "./operations.js";

const providerText = z
  .string()
  .min(1)
  .max(2048)
  .regex(/^[\x20-\x7e]+$/);
const policyName = providerText.max(256);
const classicListeners = z
  .array(
    z.strictObject({
      protocol: providerText.max(16),
      port: z.number().int(),
      certificateId: providerText.nullable(),
      policyNames: z.array(policyName).max(128),
    }),
  )
  .max(65535);

export function classicPolicyNames(input: unknown, limits: ManifestLimits): string[] {
  const listeners = classicListeners.parse(input === null ? [] : input);
  if (Buffer.byteLength(JSON.stringify(listeners)) > limits.frameBytes) throw new Error("FRAME_BYTES_LIMIT");
  return [
    ...new Set(
      listeners
        .filter(({ protocol }) => protocol === "HTTPS" || protocol === "SSL")
        .flatMap(({ policyNames }) => policyNames),
    ),
  ];
}

type WireValues = Readonly<Record<string, Readonly<Record<string, unknown>>>>;
type Authority = AuthorityTable["authorities"][number];

const escapeXml = (value: string) => value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

export function constructRequest(
  operation: Operation,
  authority: Authority,
  scope: Scope,
  values: WireValues,
  page: string | null,
  limits: ManifestLimits,
) {
  const { wire, hostPhase } = assertFrozenOperation(operation);
  if (
    authority.id !== operation.authority ||
    authority.partition !== scope.partition ||
    authority.region !== (operation.scope === "global" ? null : scope.region)
  )
    throw new Error("wrong signing authority");
  if (page !== null && operation.pageAttempts === null) throw new Error("unpaged operation");
  const token = checkToken(page, operation.family === "cloudfront" ? 2048 : 1024);
  function producerField(name: string, input: unknown): string {
    const value = providerText.parse(input);
    if (
      name === "arn" &&
      !value.startsWith(`arn:${scope.partition}:elasticloadbalancing:${scope.region}:${scope.account}:`)
    )
      throw new Error("producer ARN is outside the request scope");
    if (name === "name")
      return z
        .string()
        .regex(/^[A-Za-z0-9-]{1,32}$/)
        .parse(value);
    if (name === "sslPolicy")
      return z
        .string()
        .regex(/^[A-Za-z0-9_.-]{1,256}$/)
        .parse(value);
    if (name === "id" || name.endsWith("Id"))
      return z
        .string()
        .regex(/^[A-Za-z0-9_-]{1,128}$/)
        .parse(value);
    return value;
  }
  function fields(entries: readonly WireField[]): Record<string, string | string[] | undefined> {
    return Object.fromEntries(
      entries.map(({ name, value }) => {
        if ("literal" in value) return [name, value.literal];
        if ("bound" in value) return [name, scope[value.bound]];
        if ("pageToken" in value) return [name, token];
        const field = values[value.handle]?.[value.field];
        if ("list" in value && value.list === "classic-secure-policies") {
          const policies = classicPolicyNames(field, limits);
          if (policies.length > 512) throw new Error("too many derived policy names");
          return [name, policies];
        }
        const string = producerField(value.field, field);
        return [name, "list" in value ? [string] : string];
      }),
    );
  }
  function scalarFields(entries: readonly WireField[]): [string, string][] {
    return Object.entries(fields(entries)).flatMap(([name, value]) => {
      if (value === undefined) return [];
      if (typeof value !== "string") throw new Error("unexpected list binding");
      return [[name, value]];
    });
  }
  if (hostPhase) throw new Error("host-phase data must be supplied by the source resolver");
  const signing = {
    host: authority.tlsName,
    port: authority.port,
    region: authority.signingRegion,
    service: authority.signingService,
  };
  if (wire.protocol === "query") {
    const input = fields(wire.form);
    if (operation.id === "pq.classic.policies" && input.PolicyNames?.length === 0) return null;
    return {
      method: wire.method,
      path: wire.path,
      query: [],
      signing,
      headers: { "content-type": wire.contentType },
      body: boundedBody(serializeQuery("query", wire.action, wire.version, input), limits),
    };
  }
  let path = wire.path;
  for (const [name, value] of scalarFields(wire.pathFields)) path = path.replace(`{${name}}`, uriEncode(value, false));
  if (/[{}]/.test(path)) throw new Error("unbound path field");
  const xml = wire.body;
  const body =
    xml === undefined
      ? ""
      : `<${xml.root} xmlns="${xml.namespace}">${scalarFields(xml.fields)
          .map(([name, value]) => `<${name}>${escapeXml(value)}</${name}>`)
          .join("")}</${xml.root}>`;
  return {
    method: wire.method,
    path,
    query: scalarFields(wire.query),
    signing,
    headers: wire.headers,
    body: boundedBody(body, limits),
  };
}

function boundedBody(text: string, limits: ManifestLimits): Buffer {
  const body = Buffer.from(text);
  if (body.length > limits.wireBytes) throw new Error("WIRE_BYTES_LIMIT");
  return body;
}

export function validateHeaders(
  headers: Readonly<Record<string, string>>,
  limits: ManifestLimits,
  signed: boolean,
): void {
  const entries = Object.entries(headers);
  if (
    entries.length > 64 ||
    entries.some(
      ([name, value]) =>
        !/^[a-z0-9-]{1,64}$/.test(name) ||
        typeof value !== "string" ||
        Buffer.byteLength(value) >
          (signed && name === "x-amz-security-token" ? MAX_SESSION_TOKEN_HEADER_VALUE : 4096) ||
        /[\r\n\0]/.test(value),
    )
  )
    throw new Error("invalid header framing");
  if (
    entries.reduce((total, [name, value]) => total + Buffer.byteLength(name) + Buffer.byteLength(value), 0) >
    limits.frameBytes
  )
    throw new Error("FRAME_BYTES_LIMIT");
}

export function validateResponse(response: HttpResponse, limits: ManifestLimits) {
  if (response.body.length > limits.wireBytes) throw new Error("WIRE_BYTES_LIMIT");
  validateHeaders(response.headers, limits, false);
  if (!Number.isInteger(response.status) || response.status < 200 || response.status > 599) {
    throw new Error("invalid response framing");
  }
  return response;
}

export function classifyResponse(operation: Operation, incoming: HttpResponse, limits: ManifestLimits) {
  const response = validateResponse(incoming, limits);
  if (response.status < 300) return "success";
  if (response.status < 400) return "protocol";
  const { code } = queryError(response.body);
  // AWS refuses a bad session with the status of a denial, on every service. No permission would change that answer.
  if (code && new AwsError(operation.family, operation.id, "client", response.status, code, null).sessionProblem)
    return "expired";
  if (operation.id === "pq.elbv2.ssl-policies" && code === "SSLPolicyNotFound") return "absent";
  if (response.status === 429 || (code && /^(Throttling|ThrottlingException|RequestLimitExceeded)$/.test(code)))
    return "throttled";
  if (
    response.status === 401 ||
    response.status === 403 ||
    (code && /^(AccessDenied|AccessDeniedException)$/.test(code))
  )
    return "denied";
  return response.status >= 500 ? "unavailable" : "protocol";
}
