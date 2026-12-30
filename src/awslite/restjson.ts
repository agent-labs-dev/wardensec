import {
  JsonError,
  type JsonLimits,
  type JsonObjectInput,
  jsonErrorCode,
  jsonRequestId,
  readJsonBody,
  serializeJson,
} from "./json.js";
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

// The AWS REST-JSON protocol (Lambda, EKS, Scheduler, Account and the rest).

export type RestMethod = "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE";
const METHODS: ReadonlySet<string> = new Set<RestMethod>(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);

export interface RestJsonRequest {
  readonly method: RestMethod;
  // An encoded path, as restPath builds it.
  readonly path: string;
  readonly query?: ReadonlyArray<readonly [string, string]> | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly body?: JsonObjectInput | undefined;
}

const TEMPLATE_LITERAL = /^[A-Za-z0-9\-._~/]*$/;
const PLACEHOLDER = /\{([A-Za-z][A-Za-z0-9_]{0,63})(\+?)\}/g;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

function labelSegment(v: string): string {
  if (v === "" || v === "." || v === "..") {
    throw new ProtocolInputError("a path label is empty or a dot segment");
  }
  if (LONE_SURROGATE.test(v)) throw new ProtocolInputError("a path label holds a lone surrogate");
  return uriEncode(v, false);
}

// Fills a path template such as "/clusters/{name}" or "/{Key+}".
export function restPath(template: string, labels: Readonly<Record<string, string>>): string {
  if (!template.startsWith("/")) throw new ProtocolInputError("a path template must start with /");
  const used = new Set<string>();
  let out = "";
  let last = 0;
  for (const m of template.matchAll(PLACEHOLDER)) {
    const literal = template.slice(last, m.index);
    if (!TEMPLATE_LITERAL.test(literal)) throw new ProtocolInputError("a path template holds a character it cannot");
    out += literal;
    const name = m[1] as string;
    if (!Object.hasOwn(labels, name)) throw new ProtocolInputError("a path placeholder has no label");
    if (used.has(name)) throw new ProtocolInputError("a path placeholder is named twice");
    used.add(name);
    const v = labels[name] as string;
    out += m[2] === "+" ? v.split("/").map(labelSegment).join("/") : labelSegment(v);
    last = (m.index ?? 0) + m[0].length;
  }
  const tail = template.slice(last);
  if (!TEMPLATE_LITERAL.test(tail)) throw new ProtocolInputError("a path template holds a character it cannot");
  out += tail;
  for (const name of Object.keys(labels)) {
    if (!used.has(name)) throw new ProtocolInputError("a path label has no placeholder");
  }
  checkRestPath(out);
  return out;
}

// An encoded path with no empty, "." or ".." segment, so what is signed and what is routed are one path.
function checkRestPath(path: string): void {
  if (path === "/") return;
  // One trailing slash is allowed: AWS Backup's list operations are routed at "/backup-vaults/".
  if (!/^(\/([A-Za-z0-9\-._~]|%[0-9A-F]{2})+)+\/?$/.test(path)) {
    throw new ProtocolInputError("a path is not an encoded path of named segments");
  }
  for (const segment of path.split("/").slice(1)) {
    if (segment === "." || segment === "..") throw new ProtocolInputError("a path holds a dot segment");
  }
}

export interface RestJsonCallOptions extends CallOptions {
  readonly jsonLimits?: JsonLimits | undefined;
}

export interface RestJsonClient {
  call<S extends StructShape>(
    operation: string,
    req: RestJsonRequest,
    output: S,
    opts?: RestJsonCallOptions,
  ): Promise<Reply<Infer<S>>>;
}

export function restJsonClient(opts: ClientOptions): RestJsonClient {
  const service = serviceOf(opts);
  return {
    async call(operation, req, output, o = {}) {
      checkCallName(operation);
      if (!METHODS.has(req.method)) throw new ProtocolInputError("method is not one REST-JSON uses");
      checkRestPath(req.path);
      const headers: Record<string, string> = {};
      for (const [name, value] of Object.entries(req.headers ?? {})) {
        if (name.toLowerCase() === "content-type") {
          throw new ProtocolInputError("content-type is set by the protocol, not the caller");
        }
        headers[name] = value;
      }
      let body: Buffer | undefined;
      if (req.body !== undefined) {
        body = Buffer.from(serializeJson(req.body), "utf8");
        headers["content-type"] = "application/json";
      }
      // Both must say so: a GET whose operation is not named a read, and a POST that is, are sent once.
      const readErrorCode = req.method === "GET" && isReadOperation(operation) ? jsonErrorCode : undefined;
      const res = await exchange(
        opts,
        { method: req.method, path: req.path, query: req.query, headers, body, readErrorCode },
        o,
      );
      const requestId = jsonRequestId(res);
      if (res.status < 200 || res.status > 299) {
        throw failure(service, operation, res, jsonErrorCode(res), requestId);
      }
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
