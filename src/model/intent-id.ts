import type { EventRecord } from "./event.js";

export const INTENT_ID_RULE = "V-052";
export const INTENT_ID_WINDOW_MS = 5 * 60_000;
export const INTENT_ID_NAME = "intent_id_name";
export const INTENT_ID_SESSION = "intent_id_session";

export function intentPrincipal(e: EventRecord): string {
  return `${e.account}|${e.principal.session_issuer_h ?? e.principal.arn_h}`;
}
