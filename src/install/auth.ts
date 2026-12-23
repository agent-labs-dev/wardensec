import { type AlbFailure, type AlbKeySource, verifyAlbToken } from "../console/alb.js";
import type { ResponderSettings } from "./context.js";

// Who may see the setup page (A16).

export const CLAIMS_HEADER = "x-amzn-oidc-data";

export interface HeaderCarrier {
  headers?: Readonly<Record<string, string | undefined>> | null;
  multiValueHeaders?: Readonly<Record<string, readonly string[] | undefined>> | null;
}

// The claims header's raw value. With multi-value headers on, the load balancer sends every header as a list, and a
// list is refused as malformed rather than guessed at; so is the same header twice.
export function claimsHeaderValue(event: HeaderCarrier): string | string[] | undefined {
  const values: string[] = [];
  let listed = false;
  for (const [name, value] of Object.entries(event.headers ?? {})) {
    if (name.toLowerCase() === CLAIMS_HEADER && typeof value === "string") values.push(value);
  }
  for (const [name, list] of Object.entries(event.multiValueHeaders ?? {})) {
    if (name.toLowerCase() === CLAIMS_HEADER && Array.isArray(list)) {
      listed = true;
      values.push(...list.filter((v): v is string => typeof v === "string"));
    }
  }
  if (!listed && values.length === 0) return undefined;
  if (!listed && values.length === 1) return values[0];
  return values;
}

export type AuthVerdict =
  | { ok: true; sub: string; email: string }
  | { ok: false; status: 401 | 503; reason: AlbFailure; listed: boolean }
  | { ok: false; status: 403; reason: "not_listed"; sub: string };

export async function authorize(
  event: HeaderCarrier,
  settings: ResponderSettings,
  keys: AlbKeySource,
  nowMs: number,
): Promise<AuthVerdict> {
  const value = claimsHeaderValue(event);
  const verdict = await verifyAlbToken(
    value,
    {
      albArn: settings.albArn,
      clientId: settings.clientId,
      userPoolId: settings.userPoolId,
      region: settings.region,
    },
    keys,
    nowMs,
  );
  if (!verdict.ok) return { ok: false, status: verdict.status, reason: verdict.reason, listed: Array.isArray(value) };
  const sub = verdict.identity.key.replace(/^cognito:/, "");
  if (!settings.setupOperators.includes(verdict.identity.email)) {
    return { ok: false, status: 403, reason: "not_listed", sub };
  }
  return { ok: true, sub, email: verdict.identity.email };
}
