import { albToken } from "../../console/__fixtures__/alb.js";
import type { AlbLambdaEvent } from "../handler.js";
import { CONSOLE, TG_INSTALL } from "./estate.js";

// Application Load Balancer events as a Lambda target receives them (single-value headers unless asked), carrying the
// fixture load balancer's signed claims for operator@example.com unless a test says otherwise.

export interface AlbEventOptions {
  method?: string;
  path?: string;
  // null: no claims header at all.
  token?: string | null;
  headers?: Readonly<Record<string, string>>;
  multiValue?: boolean;
}

export function albEvent(opts: AlbEventOptions = {}): AlbLambdaEvent {
  const headers: Record<string, string> = {
    host: CONSOLE,
    accept: "text/html",
    "user-agent": "Mozilla/5.0 (fixture)",
    "x-forwarded-for": "203.0.113.7",
    ...(opts.token === null ? {} : { "x-amzn-oidc-data": opts.token ?? albToken() }),
    ...opts.headers,
  };
  const base: AlbLambdaEvent = {
    requestContext: { elb: { targetGroupArn: TG_INSTALL } },
    httpMethod: opts.method ?? "GET",
    path: opts.path ?? "/install",
    queryStringParameters: {},
    body: "",
    isBase64Encoded: false,
  };
  if (opts.multiValue === true) {
    return {
      ...base,
      multiValueHeaders: Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, [v]])),
      multiValueQueryStringParameters: {},
    };
  }
  return { ...base, headers };
}
