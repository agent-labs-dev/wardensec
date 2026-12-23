// Night watch's creator rule gives observed history precedence over a missing MFA record.
// An IAM user's long-term API key belongs to a program. Its calls cannot establish a human MFA gap.

import type { NightWatchOrder, NightWindow } from "../../authority/kernel/kinds/order.js";
import { own } from "./event-fields.js";

export const CREATOR_SIGNALS = Object.freeze([
  "first_creation_30d",
  "no_creation_before_24h",
  "new_network",
  "human_without_mfa",
  "first_night_activity_30d",
] as const);
export type CreatorSignal = (typeof CREATOR_SIGNALS)[number];

/** A baseline's answer: never seen before (`new`), seen (`seen`), or it cannot say (null). */
export type Seen = "new" | "seen" | null;

/**
 * The sweep's baselines, read for one principal (an IAM ARN: the role behind a session, else the caller) as of the
 * creation's time. Each covers the 30 days before `before_ms`.
 */
export interface CreatorBaselines {
  creations(principal: string, before_ms: number): Seen;
  network(principal: string, network: string, before_ms: number): Seen;
  /** Whether the principal was active inside `window` (in its own time zone) in the 30 days before. */
  nightActivity(principal: string, window: NightWindow, before_ms: number): Seen;
}

export type CreatorVerdict =
  | { readonly unusual: true; readonly signals: readonly CreatorSignal[] }
  | { readonly unusual: false; readonly why: "automation" | "has_history" | "history_unknown" };

export interface Creator {
  /** The principal's ARN as AWS wrote it, or null when the record names none. */
  readonly principal: string | null;
  /** The call's source address when it is an address (not a service name), else null. */
  readonly network: string | null;
  readonly human: boolean;
  /** AWS's `mfaAuthenticated`: true, false, or null when the record carries none. */
  readonly mfa: boolean | null;
}

const ARN = /^arn:aws(?:-[a-z]+)*:(?:iam|sts)::\d{12}:[\x21-\x7e]{1,2000}$/;
const ADDRESS = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]{2,39}(?::\d{1,3}(?:\.\d{1,3}){3})?)$/;
// A person's single sign-on session (IAM Identity Center's reserved roles) or SAML federation.
const SSO_ROLE = /:role\/aws-reserved\/sso\.amazonaws\.com\/(?:[\x21-\x7e]*\/)?AWSReservedSSO_[\x21-\x7e]+$/;

const arnOf = (v: unknown): string | null => (typeof v === "string" && ARN.test(v) ? v : null);

/** The creator, from the fields AWS wrote about the caller of the creating call. */
export function creatorOf(raw: unknown): Creator {
  const u = own(raw, "userIdentity");
  const type = own(u, "type");
  const session = own(u, "sessionContext");
  const issuer = arnOf(own(own(session, "sessionIssuer"), "arn"));
  const principal = type === "AssumedRole" ? issuer : arnOf(own(u, "arn"));
  const ip = own(raw, "sourceIPAddress");
  const network = typeof ip === "string" && ADDRESS.test(ip) ? ip : null;
  const m = own(own(session, "attributes"), "mfaAuthenticated");
  const mfa = m === true || m === "true" ? true : m === false || m === "false" ? false : null;
  // An IAM user's long-term key (AKIA…) is a program's credential; a console or session call has a temporary key
  // (ASIA…), none, or says it came from the console.
  const key = own(u, "accessKeyId");
  const fromConsole = own(raw, "sessionCredentialFromConsole");
  const userSession =
    typeof key !== "string" || key === "" || key.startsWith("ASIA") || fromConsole === true || fromConsole === "true";
  const human =
    (type === "IAMUser" && userSession) ||
    type === "Root" ||
    type === "FederatedUser" ||
    type === "SAMLUser" ||
    (type === "AssumedRole" && issuer !== null && SSO_ROLE.test(issuer));
  return { principal, network, human, mfa };
}

/** Whether the creator looks unusual under the night watch baselines. */
export function judgeCreator(
  raw: unknown,
  order: Pick<NightWatchOrder, "automation" | "window">,
  baselines: CreatorBaselines | null,
  atMs: number,
): CreatorVerdict {
  const c = creatorOf(raw);
  const callerArn = arnOf(own(own(raw, "userIdentity"), "arn"));
  if (order.automation.some((a) => a === c.principal || a === callerArn)) return { unusual: false, why: "automation" };
  const signals: CreatorSignal[] = [];
  let unknown = false;
  const ask = (signal: CreatorSignal, seen: () => Seen) => {
    let s: Seen;
    try {
      s = seen();
    } catch {
      s = null;
    }
    if (s === "new") signals.push(signal);
    else if (s !== "seen") unknown = true;
  };
  if (c.principal === null || baselines === null) unknown = true;
  else {
    const p = c.principal;
    ask("first_creation_30d", () => baselines.creations(p, atMs));
    if (c.network === null) unknown = true;
    else {
      const n = c.network;
      ask("new_network", () => baselines.network(p, n, atMs));
    }
    if (order.window.mode === "nightly")
      ask("first_night_activity_30d", () => baselines.nightActivity(p, order.window, atMs));
  }
  // A creator with history never triggers a freeze: the record's own signal decides only when history is unknown.
  if (signals.length === 0 && !unknown) return { unusual: false, why: "has_history" };
  if (c.human && c.mfa !== true) signals.push("human_without_mfa");
  if (signals.length > 0) {
    return { unusual: true, signals: CREATOR_SIGNALS.filter((s) => signals.includes(s)) };
  }
  return { unusual: false, why: unknown ? "history_unknown" : "has_history" };
}
