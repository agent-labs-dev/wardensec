import { AwsError, type HttpResponse } from "./http.js";
import {
  type CallOptions,
  type ClientOptions,
  checkCallName,
  exchange,
  failure,
  malformed,
  ProtocolInputError,
  type Reply,
  reply,
  serviceOf,
} from "./protocol.js";
import { isReadOperation } from "./retry.js";
import { type Infer, ShapeError, type StructShape } from "./shape.js";
import { uriEncode } from "./sigv4.js";
import { childNamed, parseXmlBody, readXml, XML_LIMITS, type XmlElement, XmlError, type XmlLimits } from "./xml.js";

// The AWS query protocol (STS, IAM, SNS, SQS, CloudFormation, Auto Scaling, and EC2 in its own form).

export type QueryFlavor = "query" | "ec2";

export type QueryValue =
  | string
  | number
  | boolean
  | Date
  | readonly QueryValue[]
  | { readonly [name: string]: QueryValue | undefined };

export type QueryInput = { readonly [name: string]: QueryValue | undefined };

const MEMBER_NAME = /^[A-Za-z][A-Za-z0-9_]{0,127}$/;
const VERSION = /^\d{4}-\d{2}-\d{2}$/;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const MAX_INPUT_DEPTH = 16;

// The SDK's form: ISO 8601 in UTC, with milliseconds only when there are some.
function queryTime(d: Date): string {
  if (!Number.isFinite(d.getTime())) throw new ProtocolInputError("a query time is not a valid date");
  const iso = d.toISOString();
  if (!/^\d{4}-/.test(iso)) throw new ProtocolInputError("a query time is outside the years 0000 to 9999");
  return iso.replace(".000Z", "Z");
}

function flatten(
  flavor: QueryFlavor,
  name: string,
  v: QueryValue,
  depth: number,
  out: Array<readonly [string, string]>,
): void {
  if (depth > MAX_INPUT_DEPTH) throw new ProtocolInputError("query input nests deeper than the bound");
  if (typeof v === "string") {
    if (LONE_SURROGATE.test(v)) throw new ProtocolInputError("a query value holds a lone surrogate");
    out.push([name, v]);
    return;
  }
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new ProtocolInputError("a query number is not finite");
    out.push([name, String(v)]);
    return;
  }
  if (typeof v === "boolean") {
    out.push([name, v ? "true" : "false"]);
    return;
  }
  if (v instanceof Date) {
    out.push([name, queryTime(v)]);
    return;
  }
  if (Array.isArray(v)) {
    const items = v as readonly QueryValue[];
    if (items.length === 0) {
      if (flavor === "query") out.push([name, ""]);
      return;
    }
    items.forEach((m, n) => {
      if (m === undefined) throw new ProtocolInputError("a query list holds an undefined member");
      flatten(flavor, flavor === "query" ? `${name}.member.${n + 1}` : `${name}.${n + 1}`, m, depth + 1, out);
    });
    return;
  }
  const proto: unknown = Object.getPrototypeOf(v);
  if (typeof v !== "object" || v === null || (proto !== Object.prototype && proto !== null)) {
    throw new ProtocolInputError("query input holds something that is not plain data");
  }
  members(flavor, name, v as QueryInput, depth + 1, out);
}

function members(
  flavor: QueryFlavor,
  prefix: string | null,
  input: QueryInput,
  depth: number,
  out: Array<readonly [string, string]>,
): void {
  for (const key of Object.keys(input)) {
    if (!MEMBER_NAME.test(key)) throw new ProtocolInputError("a query member name is malformed");
    const m = input[key];
    if (m === undefined) continue;
    flatten(flavor, prefix === null ? key : `${prefix}.${key}`, m, depth, out);
  }
}

// The form body of one call, byte for byte as the SDK writes it.
export function serializeQuery(flavor: QueryFlavor, operation: string, version: string, input: QueryInput): string {
  checkCallName(operation);
  if (!VERSION.test(version)) throw new ProtocolInputError("API version is malformed");
  if (Object.hasOwn(input, "Action") || Object.hasOwn(input, "Version")) {
    throw new ProtocolInputError("Action and Version are set by the protocol, not the caller");
  }
  const pairs: Array<readonly [string, string]> = [
    ["Action", operation],
    ["Version", version],
  ];
  members(flavor, null, input, 0, pairs);
  return pairs.map(([k, v]) => `${uriEncode(k, false)}=${uriEncode(v, false)}`).join("&");
}

// ---------------------------------------------------------------------------------------------------------------
//
// Answers.

function text(el: XmlElement | undefined): string | null {
  return el === undefined || el.children.length > 0 ? null : el.text;
}

// The code and request id of a query or EC2 error envelope, or nulls.
export class StackDoesNotExist extends AwsError {}

export function queryError(
  body: Uint8Array,
  stackName?: string,
): { code: string | null; requestId: string | null; message?: string | null; missingStack?: true } {
  try {
    const root = parseXmlBody(body);
    if (root.name === "ErrorResponse") {
      const error = childNamed(root, "Error", "Error");
      const message = error === undefined ? null : text(childNamed(error, "Message", "Message"));
      return {
        message,
        ...(stackName !== undefined && message === `Stack with id ${stackName} does not exist`
          ? { missingStack: true as const }
          : {}),
        code: error === undefined ? null : text(childNamed(error, "Code", "Code")),
        requestId: text(childNamed(root, "RequestId", "RequestId")),
      };
    }
    if (root.name === "Response") {
      const errors = childNamed(root, "Errors", "Errors");
      const error = errors === undefined ? undefined : childNamed(errors, "Error", "Error");
      return {
        code: error === undefined ? null : text(childNamed(error, "Code", "Code")),
        requestId: text(childNamed(root, "RequestID", "RequestID")),
      };
    }
  } catch {
    // Not an envelope this reader knows. The error is typed by status.
  }
  return { code: null, requestId: null };
}

function readAnswer<S extends StructShape>(
  flavor: QueryFlavor,
  operation: string,
  res: HttpResponse,
  shape: S,
  limits: XmlLimits,
): { value: Infer<S>; requestId: string | null } {
  const root = parseXmlBody(res.body, limits);
  if (root.name !== `${operation}Response`) throw new XmlError("the root element is not this operation's answer");
  if (flavor === "ec2") {
    return { value: readXml(root, shape), requestId: text(childNamed(root, "requestId", "requestId")) };
  }
  const meta = childNamed(root, "ResponseMetadata", "ResponseMetadata");
  const requestId = meta === undefined ? null : text(childNamed(meta, "RequestId", "RequestId"));
  const result = childNamed(root, `${operation}Result`, "result");
  if (result === undefined) {
    // An operation with no output has no result element. One with declared fields must have one.
    if (Object.keys(shape.fields).length === 0) return { value: {} as Infer<S>, requestId };
    throw new XmlError("the answer has no result");
  }
  return { value: readXml(result, shape), requestId };
}

// ---------------------------------------------------------------------------------------------------------------
//
// The client.

export interface QueryClientOptions extends ClientOptions {
  readonly version: string;
  readonly flavor: QueryFlavor;
}

export interface QueryCallOptions extends CallOptions {
  readonly xmlLimits?: XmlLimits | undefined;
  /**
   * A User-Agent CloudTrail records for this call (unsigned, as the SDK leaves it). Plain ASCII words only: it names
   * what Warden is doing for a rule that reads it, and is never built from estate text.
   */
  readonly userAgent?: string | undefined;
}

const USER_AGENT = /^[A-Za-z0-9._/-]{1,256}$/;

export interface QueryClient {
  call<S extends StructShape>(
    operation: string,
    input: QueryInput,
    output: S,
    opts?: QueryCallOptions,
  ): Promise<Reply<Infer<S>>>;
}

export function queryClient(opts: QueryClientOptions): QueryClient {
  if (!VERSION.test(opts.version)) throw new ProtocolInputError("API version is malformed");
  if (opts.flavor !== "query" && opts.flavor !== "ec2") throw new ProtocolInputError("query flavor is query or ec2");
  const service = serviceOf(opts);
  return {
    async call(operation, input, output, o = {}) {
      if (o.userAgent !== undefined && !USER_AGENT.test(o.userAgent)) {
        throw new ProtocolInputError("user agent is not plain words");
      }
      const body = serializeQuery(opts.flavor, operation, opts.version, input);
      const res = await exchange(
        opts,
        {
          method: "POST",
          path: "/",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          ...(o.userAgent === undefined ? {} : { userAgent: o.userAgent }),
          body: Buffer.from(body, "utf8"),
          readErrorCode: isReadOperation(operation) ? (r) => queryError(r.body).code : undefined,
        },
        o,
      );
      const headerId = res.headers["x-amzn-requestid"] ?? null;
      if (res.status < 200 || res.status > 299) {
        const name = service === "cloudformation" && operation === "DescribeStacks" ? input.StackName : undefined;
        const e = queryError(res.body, typeof name === "string" ? name : undefined);
        const failureRead = failure(
          service,
          operation,
          res,
          e.code,
          e.requestId ?? headerId,
          service === "cloudformation" ? e.message : null,
        );
        if (res.status === 400 && e.code === "ValidationError" && e.missingStack)
          throw new StackDoesNotExist(service, operation, failureRead.kind, res.status, e.code, failureRead.requestId);
        throw failureRead;
      }
      let read: { value: Infer<typeof output>; requestId: string | null };
      try {
        read = readAnswer(opts.flavor, operation, res, output, o.xmlLimits ?? XML_LIMITS);
      } catch (e) {
        if (e instanceof XmlError || e instanceof ShapeError) throw malformed(service, operation, res, headerId);
        throw e;
      }
      return reply(res, read.value, read.requestId ?? headerId);
    },
  };
}
