import type { HttpResponse } from "./http.js";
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
import {
  base64Bytes,
  checkAdditionalPageFlag,
  checkCount,
  checkInteger,
  checkNumber,
  checkString,
  emptyMap,
  epochSeconds,
  type Infer,
  isoTime,
  type Shape,
  ShapeError,
  type StructShape,
  type TimestampFormat,
  wireName,
} from "./shape.js";

// The AWS JSON protocols (awsJson 1.0 and 1.1: CloudTrail, Logs, KMS, Organizations, EventBridge, SSM, Secrets Manager,
// CloudWatch and the rest), and the strict JSON reader and writer REST-JSON shares. It is otherwise RFC 8259 exactly:
// no comments, no trailing commas, no leading zeros, no NaN.

export class JsonError extends Error {
  override readonly name = "JsonError";
}

export type JsonValue = null | boolean | number | string | readonly JsonValue[] | JsonObject;
export interface JsonObject {
  readonly [key: string]: JsonValue;
}

export interface JsonLimits {
  // Arrays and objects open at once.
  readonly maxDepth: number;
}

export const JSON_LIMITS: JsonLimits = Object.freeze({ maxDepth: 64 });

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  "\\": "\\",
  "/": "/",
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
};

export function parseJson(text: string, limits: JsonLimits = JSON_LIMITS): JsonValue {
  let i = 0;

  const space = (): void => {
    for (;;) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else return;
    }
  };

  const string = (): string => {
    // text[i] is the opening quote.
    i++;
    let out = "";
    let run = i;
    for (;;) {
      if (i >= text.length) throw new JsonError("an unterminated string");
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        out += text.slice(run, i);
        i++;
        break;
      }
      if (c < 0x20) throw new JsonError("a control character in a string");
      if (c !== 0x5c) {
        i++;
        continue;
      }
      out += text.slice(run, i);
      const e = text[i + 1] ?? "";
      if (e === "u") {
        const hex = text.slice(i + 2, i + 6);
        if (!/^[0-9A-Fa-f]{4}$/.test(hex)) throw new JsonError("a malformed \\u escape");
        out += String.fromCharCode(Number.parseInt(hex, 16));
        i += 6;
      } else {
        const r = Object.hasOwn(ESCAPES, e) ? ESCAPES[e] : undefined;
        if (r === undefined) throw new JsonError("an escape JSON does not have");
        out += r;
        i += 2;
      }
      run = i;
    }
    if (LONE_SURROGATE.test(out)) throw new JsonError("a lone surrogate in a string");
    return out;
  };

  const value = (depth: number): JsonValue => {
    space();
    const c = text[i];
    if (c === "{") {
      if (depth + 1 > limits.maxDepth) throw new JsonError("nesting deeper than the bound");
      i++;
      const obj = Object.create(null) as Record<string, JsonValue>;
      space();
      if (text[i] === "}") {
        i++;
        return obj;
      }
      for (;;) {
        space();
        if (text[i] !== '"') throw new JsonError("an object key that is not a string");
        const key = string();
        if (Object.hasOwn(obj, key)) throw new JsonError("an object names one key twice");
        space();
        if (text[i] !== ":") throw new JsonError("a key without a colon");
        i++;
        obj[key] = value(depth + 1);
        space();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "}") {
          i++;
          return obj;
        }
        throw new JsonError("an object that does not close");
      }
    }
    if (c === "[") {
      if (depth + 1 > limits.maxDepth) throw new JsonError("nesting deeper than the bound");
      i++;
      const arr: JsonValue[] = [];
      space();
      if (text[i] === "]") {
        i++;
        return arr;
      }
      for (;;) {
        arr.push(value(depth + 1));
        space();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "]") {
          i++;
          return arr;
        }
        throw new JsonError("an array that does not close");
      }
    }
    if (c === '"') return string();
    if (text.startsWith("true", i)) {
      i += 4;
      return true;
    }
    if (text.startsWith("false", i)) {
      i += 5;
      return false;
    }
    if (text.startsWith("null", i)) {
      i += 4;
      return null;
    }
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(text);
    if (m === null) throw new JsonError("a value JSON does not have");
    i += m[0].length;
    const n = Number(m[0]);
    if (!Number.isFinite(n)) throw new JsonError("a number too large to be finite");
    return n;
  };

  const out = value(0);
  space();
  if (i !== text.length) throw new JsonError("content after the value");
  return out;
}

export function parseJsonBody(body: Uint8Array, limits: JsonLimits = JSON_LIMITS): JsonValue {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    throw new JsonError("the body is not UTF-8");
  }
  return parseJson(text, limits);
}

export function isObject(v: JsonValue | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// ---------------------------------------------------------------------------------------------------------------
//
// Reading a JSON value through a declared shape.

function readValue(v: JsonValue, shape: Shape, format: TimestampFormat, at: string): unknown {
  switch (shape.type) {
    case "structure": {
      if (!isObject(v)) throw new ShapeError(`${at} is not an object`);
      const out: Record<string, unknown> = {};
      for (const [key, field] of Object.entries(shape.fields)) {
        const name = wireName(key, field);
        const where = `${at}.${key}`;
        const got = Object.hasOwn(v, name) ? v[name] : undefined;
        // A null is read as absent, as the SDK reads it.
        if (got === undefined || got === null) {
          if (field.required) throw new ShapeError(`${where} is missing`);
          out[key] = null;
        } else {
          out[key] = readValue(got, field.shape, format, where);
        }
      }
      return out;
    }
    case "list": {
      if (!Array.isArray(v)) throw new ShapeError(`${at} is not a list`);
      const items = v as readonly JsonValue[];
      checkCount(items.length, shape.maxItems, at);
      return items.map((m, n) => {
        // A hole in a list is not read as a shorter list.
        if (m === null) throw new ShapeError(`${at} holds a null member`);
        return readValue(m, shape.member, format, `${at}[${n}]`);
      });
    }
    case "map": {
      if (!isObject(v)) throw new ShapeError(`${at} is not an object`);
      const keys = Object.keys(v);
      checkCount(keys.length, shape.maxEntries, at);
      const out = emptyMap<unknown>();
      for (const k of keys) {
        const got = v[k];
        if (got === undefined || got === null) throw new ShapeError(`${at} holds a null value`);
        out[k] = readValue(got, shape.value, format, `${at} value`);
      }
      return out;
    }
    case "string":
      if (typeof v !== "string") throw new ShapeError(`${at} is not a string`);
      return checkString(v, shape, at);
    case "integer":
      if (typeof v !== "number") throw new ShapeError(`${at} is not a number`);
      return checkInteger(v, at);
    case "number":
      if (typeof v !== "number") throw new ShapeError(`${at} is not a number`);
      return checkNumber(v, at);
    case "boolean":
      if (typeof v !== "boolean") throw new ShapeError(`${at} is not a boolean`);
      return v;
    case "timestamp":
      if ((shape.format ?? format) === "epoch-seconds") {
        if (typeof v !== "number") throw new ShapeError(`${at} is not a time in seconds`);
        return epochSeconds(v, at);
      }
      if (typeof v !== "string") throw new ShapeError(`${at} is not a time`);
      return isoTime(v, at);
    case "blob":
      if (typeof v !== "string") throw new ShapeError(`${at} is not base64 text`);
      return base64Bytes(v, shape, at);
    case "document":
      // Already read by the strict parser: bounded depth, no key named twice, objects with no prototype.
      return v;
  }
}

// Reads a JSON value through a structure shape. Times are seconds since the epoch unless a field names another form.
export function readJson<S extends StructShape>(
  value: JsonValue,
  shape: S,
  format: TimestampFormat = "epoch-seconds",
): Infer<S> {
  if (isObject(value)) checkAdditionalPageFlag(shape, value.IsTruncated, (name) => value[name]);
  return readValue(value, shape, format, "body") as Infer<S>;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Writing an input.

// What a caller may send: plain data.
export type JsonInput =
  // a document payload (Lambda Invoke) carries JSON null as itself; no AWS shape sends one.
  | null
  | string
  | number
  | boolean
  | Date
  | Uint8Array
  | readonly JsonInput[]
  | { readonly [key: string]: JsonInput | undefined };

export type JsonObjectInput = { readonly [key: string]: JsonInput | undefined };

const MAX_INPUT_DEPTH = 32;

function writeString(s: string): string {
  if (LONE_SURROGATE.test(s)) throw new ProtocolInputError("a JSON string holds a lone surrogate");
  return JSON.stringify(s);
}

function writeValue(v: JsonInput, depth: number): string {
  if (depth > MAX_INPUT_DEPTH) throw new ProtocolInputError("JSON input nests deeper than the bound");
  if (v === null) return "null";
  if (typeof v === "string") return writeString(v);
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new ProtocolInputError("a JSON number is not finite");
    return JSON.stringify(v);
  }
  if (v instanceof Date) {
    const t = v.getTime();
    if (!Number.isFinite(t)) throw new ProtocolInputError("a JSON time is not a valid date");
    return JSON.stringify(t / 1000);
  }
  if (v instanceof Uint8Array)
    return JSON.stringify(Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString("base64"));
  if (Array.isArray(v)) {
    return `[${(v as readonly JsonInput[])
      .map((m) => {
        if (m === undefined) throw new ProtocolInputError("a JSON list holds an undefined member");
        return writeValue(m, depth + 1);
      })
      .join(",")}]`;
  }
  const proto: unknown = Object.getPrototypeOf(v);
  if (typeof v !== "object" || v === null || (proto !== Object.prototype && proto !== null)) {
    throw new ProtocolInputError("JSON input holds something that is not plain data");
  }
  const parts: string[] = [];
  for (const key of Object.keys(v)) {
    const m = (v as Record<string, JsonInput | undefined>)[key];
    if (m === undefined) continue;
    parts.push(`${writeString(key)}:${writeValue(m, depth + 1)}`);
  }
  return `{${parts.join(",")}}`;
}

export function serializeJson(input: JsonObjectInput): string {
  return writeValue(input, 0);
}

// ---------------------------------------------------------------------------------------------------------------
//
// Errors, shared with REST-JSON.

// The SDK's reading: "Code:uri", "a,b" and "namespace#Code" all name Code.
function cleanCode(v: string): string {
  return (v.split(",")[0] ?? "").split(":")[0]?.split("#").pop() ?? "";
}

// AWS's error code for a JSON or REST-JSON error: the X-Amzn-ErrorType header first, then the body's code, then its
// __type, as the SDK reads them. Null when none is there. Never the message.
export function jsonErrorCode(res: HttpResponse): string | null {
  const header = res.headers["x-amzn-errortype"];
  if (header !== undefined) return cleanCode(header);
  let body: JsonValue;
  try {
    body = parseJsonBody(res.body);
  } catch {
    return null;
  }
  if (!isObject(body)) return null;
  for (const key of ["code", "Code", "__type"]) {
    const v = Object.hasOwn(body, key) ? body[key] : undefined;
    if (typeof v === "string") return cleanCode(v);
  }
  return null;
}

export function jsonRequestId(res: HttpResponse): string | null {
  return res.headers["x-amzn-requestid"] ?? res.headers["x-amz-request-id"] ?? null;
}

// Reads a JSON answer's body through the shape. An empty body is accepted only when the shape declares no field.
export function readJsonBody<S extends StructShape>(
  body: Buffer,
  shape: S,
  limits: JsonLimits = JSON_LIMITS,
): Infer<S> {
  if (body.length === 0) {
    if (Object.keys(shape.fields).length === 0) return {} as Infer<S>;
    throw new JsonError("an empty body where fields are declared");
  }
  return readJson(parseJsonBody(body, limits), shape);
}

// ---------------------------------------------------------------------------------------------------------------
//
// The client.

export type JsonVersion = "1.0" | "1.1";

export interface JsonClientOptions extends ClientOptions {
  readonly version: JsonVersion;
  // The service's target prefix, such as "TrentService" or "CloudTrail_20131101".
  readonly targetPrefix: string;
  // A service that moved from the query protocol to JSON and still answers in either mode (CloudWatch).
  readonly queryCompatible?: boolean | undefined;
}

export interface JsonCallOptions extends CallOptions {
  /** Return only an explicitly recognized service response for the private error message. */
  readonly errorMessage?: (body: Buffer) => string | null;
  readonly jsonLimits?: JsonLimits | undefined;
}

export interface JsonClient {
  call<S extends StructShape>(
    operation: string,
    input: JsonObjectInput,
    output: S,
    opts?: JsonCallOptions,
  ): Promise<Reply<Infer<S>>>;
}

const TARGET_PREFIX = /^[A-Za-z][A-Za-z0-9_.]{0,127}$/;

export function jsonClient(opts: JsonClientOptions): JsonClient {
  if (opts.version !== "1.0" && opts.version !== "1.1") throw new ProtocolInputError("JSON version is 1.0 or 1.1");
  if (!TARGET_PREFIX.test(opts.targetPrefix)) throw new ProtocolInputError("target prefix is malformed");
  const service = serviceOf(opts);
  const contentType = `application/x-amz-json-${opts.version}`;
  return {
    async call(operation, input, output, o = {}) {
      checkCallName(operation);
      const body = serializeJson(input);
      const res = await exchange(
        opts,
        {
          method: "POST",
          path: "/",
          headers: {
            "content-type": contentType,
            "x-amz-target": `${opts.targetPrefix}.${operation}`,
            ...(opts.queryCompatible === true ? { "x-amzn-query-mode": "true" } : {}),
          },
          body: Buffer.from(body, "utf8"),
          readErrorCode: isReadOperation(operation) ? jsonErrorCode : undefined,
        },
        o,
      );
      const requestId = jsonRequestId(res);
      if (res.status < 200 || res.status > 299)
        throw failure(service, operation, res, jsonErrorCode(res), requestId, o.errorMessage?.(res.body));
      let value: Infer<typeof output>;
      try {
        value = readJsonBody(res.body, output, o.jsonLimits);
      } catch (e) {
        if (e instanceof JsonError || e instanceof ShapeError) throw malformed(service, operation, res, requestId);
        throw e;
      }
      return reply(res, value, requestId);
    },
  };
}
