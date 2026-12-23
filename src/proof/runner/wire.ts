import type { HttpResponse, Transport } from "../../awslite/http.js";
import { type JsonValue as AwsJson, jsonErrorCode, jsonRequestId, parseJsonBody } from "../../awslite/json.js";
import { type ClientOptions, exchange, globalEndpoint, type WireRequest } from "../../awslite/protocol.js";
import { type QueryInput, queryError, serializeQuery } from "../../awslite/query.js";
import { restPath } from "../../awslite/restjson.js";
import { parseXmlBody, type XmlElement } from "../../awslite/xml.js";
import type { JsonValue } from "../../model/primitives.js";
import type { Send, SendResult, WireCall } from "./exec.js";
import { SERVICES } from "./services.js";

// The executor's transport: a structured call sent through src/awslite as AWS takes it, with no per-operation client
// and nothing from the agent but the call's own fields. JSON and query services send any operation (the protocol
// fixes the request's form); REST services send only the operations routed below, and anything else comes back as an
// error without a request. Answers come back as plain JSON for the executor to redact.

/** REST operations the wire can send: `service:Op` -> method and path template over the call's params. */
const ROUTES: Readonly<Record<string, { readonly method: "GET"; readonly path: string }>> = {
  "eks:ListClusters": { method: "GET", path: "/clusters" },
  "eks:DescribeCluster": { method: "GET", path: "/clusters/{name}" },
  "eks:ListNodegroups": { method: "GET", path: "/clusters/{clusterName}/node-groups" },
  "eks:DescribeNodegroup": { method: "GET", path: "/clusters/{clusterName}/node-groups/{nodegroupName}" },
  "eks:ListAccessEntries": { method: "GET", path: "/clusters/{clusterName}/access-entries" },
  "lambda:GetPolicy": { method: "GET", path: "/2015-03-31/functions/{FunctionName}/policy" },
  "lambda:ListFunctionUrlConfigs": { method: "GET", path: "/2021-10-31/functions/{FunctionName}/urls" },
};

const LIST_MEMBER = new Set(["member", "item"]);

/** Any XML answer as plain JSON: leaves are text, `member`/`item` wrappers and repeated names are arrays. */
export function xmlToJson(el: XmlElement): JsonValue {
  if (el.children.length === 0) return el.text;
  if (el.children.every((c) => LIST_MEMBER.has(c.name))) return el.children.map(xmlToJson);
  const out: { [key: string]: JsonValue } = {};
  const counts = new Map<string, number>();
  for (const c of el.children) counts.set(c.name, (counts.get(c.name) ?? 0) + 1);
  for (const c of el.children) {
    const v = xmlToJson(c);
    if ((counts.get(c.name) ?? 0) > 1) {
      const list = (out[c.name] as JsonValue[] | undefined) ?? [];
      list.push(v);
      out[c.name] = list;
    } else {
      out[c.name] = v;
    }
  }
  return out;
}

const child = (el: XmlElement | undefined, name: string): XmlElement | undefined =>
  el?.children.find((c) => c.name === name);

function xmlMessage(body: Buffer): string | null {
  try {
    const root = parseXmlBody(body);
    const error = root.name === "Response" ? child(child(root, "Errors"), "Error") : child(root, "Error");
    return child(error, "Message")?.text ?? null;
  } catch {
    return null;
  }
}

function jsonMessage(body: Buffer): string | null {
  try {
    const v = parseJsonBody(body);
    if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
    const m = (v as Record<string, JsonValue>).message ?? (v as Record<string, JsonValue>).Message;
    return typeof m === "string" ? m : null;
  } catch {
    return null;
  }
}

const isList = (v: AwsJson): v is readonly AwsJson[] => Array.isArray(v);

/** awslite's parse is read-only by type; the executor's redaction builds new values from it. */
function own(v: AwsJson): JsonValue {
  if (v === null || typeof v !== "object") return v;
  if (isList(v)) return v.map(own);
  const out: { [k: string]: JsonValue } = {};
  for (const [k, x] of Object.entries(v)) out[k] = own(x);
  return out;
}

const failed = (code: string, message: string): SendResult => ({
  ok: false,
  status: 0,
  requestId: null,
  code,
  message,
});

function stripNulls(v: JsonValue): JsonValue {
  if (Array.isArray(v)) return v.map(stripNulls);
  if (v === null || typeof v !== "object") return v;
  const out: { [k: string]: JsonValue } = {};
  for (const [k, x] of Object.entries(v)) if (x !== null) out[k] = stripNulls(x);
  return out;
}

function read(w: WireCall, kind: "json" | "query" | "ec2" | "rest", res: HttpResponse): SendResult {
  const xml = kind === "query" || kind === "ec2";
  if (res.status < 200 || res.status > 299) {
    if (xml) {
      const e = queryError(res.body);
      return { ok: false, status: res.status, requestId: e.requestId, code: e.code, message: xmlMessage(res.body) };
    }
    return {
      ok: false,
      status: res.status,
      requestId: jsonRequestId(res),
      code: jsonErrorCode(res),
      message: jsonMessage(res.body),
    };
  }
  if (!xml) {
    const body = res.body.length === 0 ? {} : own(parseJsonBody(res.body));
    return { ok: true, status: res.status, requestId: jsonRequestId(res), body };
  }
  const root = parseXmlBody(res.body);
  if (kind === "ec2") {
    const value = xmlToJson(root);
    const requestId = child(root, "requestId")?.text ?? null;
    if (value !== null && typeof value === "object" && !Array.isArray(value)) delete value.requestId;
    return { ok: true, status: res.status, requestId, body: value };
  }
  const result = child(root, `${w.op}Result`);
  const requestId = child(child(root, "ResponseMetadata"), "RequestId")?.text ?? null;
  return { ok: true, status: res.status, requestId, body: result === undefined ? {} : xmlToJson(result) };
}

export function awsliteSend(o: { readonly transport?: Transport; readonly now?: () => Date } = {}): Send {
  return async (w) => {
    const row = SERVICES[w.service];
    if (row === undefined) return failed("NotRouted", `the executor carries no service ${w.service}`);
    const host = row.globalHost ?? `${row.endpoint}.${w.region}.amazonaws.com`;
    const signingName = row.endpoint.replace(/^api\./, "");
    const opts: ClientOptions = {
      endpoint: globalEndpoint(host, row.globalHost === null ? w.region : "us-east-1", signingName),
      credentials: () => w.credentials,
      transport: o.transport,
      now: o.now,
    };
    const p = row.protocol;
    let req: WireRequest;
    if (p.kind === "json") {
      req = {
        method: "POST",
        path: "/",
        headers: { "content-type": `application/x-amz-json-${p.version}`, "x-amz-target": `${p.target}.${w.op}` },
        body: Buffer.from(JSON.stringify(stripNulls(w.params)), "utf8"),
      };
    } else if (p.kind === "query" || p.kind === "ec2") {
      const form = serializeQuery(p.kind, w.op, p.version, stripNulls(w.params) as QueryInput);
      req = {
        method: "POST",
        path: "/",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: Buffer.from(form, "utf8"),
      };
    } else {
      const route = ROUTES[`${w.service}:${w.op}`];
      if (route === undefined) return failed("NotRouted", `the executor has no route for ${w.service}:${w.op} yet`);
      const labels: Record<string, string> = {};
      for (const [k, v] of Object.entries(w.params)) if (typeof v === "string") labels[k] = v;
      req = { method: route.method, path: restPath(route.path, labels) };
    }
    try {
      return read(w, p.kind, await exchange(opts, req, {}));
    } catch (e) {
      return failed(e instanceof Error ? e.name : "Error", e instanceof Error ? e.message : "the call failed");
    }
  };
}
