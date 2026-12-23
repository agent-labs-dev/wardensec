// The binder rows of managed templates (templates.ts): which action each binder of derive.ts may take inside a
// template, what each binder reaches, and the freshness gate every binder that names a user by name passes through.
//
// The `event.named_*` binders read the user or role name a successful IAM call was made on; the code that reads them is
// they and
// `event.created_login_profile` (AWS's response names that user only by name) never name a target by themselves:
// `selectFresh` turns a name into a target only when the verifier's own intake index proves a CreateUser or CreateRole
// of that exact name, in that account, by the SAME origin (the role behind a session, else the caller), within the
// template's freshness window before the call. Anything else is held (`not_offspring`), never acted on. An existing
// caller is only ever met with a key deactivation or a fence, never a quarantine. Pure and package-free (the
// verifier's import graph).

import { creatorOf } from "../../rules/clauses/creator.js";
import { own } from "../../rules/clauses/event-fields.js";
import {
  ACCOUNT,
  BINDERS,
  type Binder,
  DEACTIVATE,
  type DeriveRefusal,
  derive,
  loginProfileOf,
  type OrderAction,
  ROLE_QUARANTINE,
  type Target,
  USER_ARN,
  USER_NAME,
  USER_QUARANTINE,
} from "./derive.js";

export const ROLE_FENCE = "aws.iam.role.fence";
export const USER_FENCE = "aws.iam.user.fence";
/** What a managed template may pair with a binder: the order actions and the two actions that attach the fixed deny policy. */
export type TemplateAction = OrderAction | typeof ROLE_FENCE | typeof USER_FENCE;

/** The binders that name a user or role by the request's name, for matching fresh offspring only. */
export const NAMED_BINDERS = Object.freeze(["event.named_user", "event.named_role"] as const);
export type NamedBinder = (typeof NAMED_BINDERS)[number];
export type TemplateBinder = Binder | NamedBinder;
export const TEMPLATE_BINDERS: readonly TemplateBinder[] = Object.freeze([...BINDERS, ...NAMED_BINDERS]);

/**
 * The binder → action pairs a managed template may name. An existing caller is only ever met with its key deactivated
 * or its sessions fenced (a quarantine would stop a workload outright); the offspring binders take only the action
 * their kind already has; a name only the quarantine of the fresh offspring `selectFresh` proves.
 */
export const TEMPLATE_BINDER_ACTIONS: Readonly<Record<TemplateBinder, readonly TemplateAction[]>> = Object.freeze({
  "caller.access_key": [DEACTIVATE],
  "caller.user": [USER_FENCE],
  "caller.role": [ROLE_FENCE],
  "event.created_key": [DEACTIVATE],
  "event.created_user": [USER_QUARANTINE],
  "event.created_role": [ROLE_QUARANTINE],
  "event.created_login_profile": [USER_QUARANTINE],
  "event.named_user": [USER_QUARANTINE],
  "event.named_role": [ROLE_QUARANTINE],
});

/**
 * What each binder reaches, read by the template reader (never from the binder's name): `caller`, the existing
 * principal that made the call; `offspring`, an identity or key AWS's response says the call itself made; `fresh`, a
 * user or role named by name, which acts only through `selectFresh`.
 */
export type BinderReach = "caller" | "offspring" | "fresh";
export const BINDER_REACH: Readonly<Record<TemplateBinder, BinderReach>> = Object.freeze({
  "caller.access_key": "caller",
  "caller.user": "caller",
  "caller.role": "caller",
  "event.created_key": "offspring",
  "event.created_user": "offspring",
  "event.created_role": "offspring",
  "event.created_login_profile": "fresh",
  "event.named_user": "fresh",
  "event.named_role": "fresh",
});

/** The longest freshness window a template may name, in seconds: night watch's 15 minutes. */
export const FRESH_MAX_S = 900;

/** Whether a managed template may pair this binder and action. */
export function templateBindingAllowed(binder: string, action: string): boolean {
  if (!Object.hasOwn(TEMPLATE_BINDER_ACTIONS, binder)) return false;
  return (TEMPLATE_BINDER_ACTIONS[binder as TemplateBinder] as readonly string[]).includes(action);
}

function str(v: unknown): string | null {
  return typeof v === "string" && v.length > 0 && v.length <= 2048 ? v : null;
}

// ---- the user or role a call names (deriveNamed) ------------------------------------------------------------------

/** The calls whose request names the user (`userName`) or role (`roleName`) the call was made on. */
const NAMED_USER_EVENTS: ReadonlySet<string> = new Set([
  "CreateLoginProfile",
  "UpdateLoginProfile",
  "EnableMFADevice",
  "AttachUserPolicy",
  "PutUserPolicy",
  "AddUserToGroup",
]);
const NAMED_ROLE_EVENTS: ReadonlySet<string> = new Set(["AttachRolePolicy", "PutRolePolicy", "UpdateAssumeRolePolicy"]);

/** A user or role a successful call was made on, by name: never a target alone (see the header). */
export interface NamedRef {
  readonly kind: "user" | "role";
  readonly account: string;
  readonly name: string;
}

export type Named =
  | { readonly ok: true; readonly named: NamedRef }
  | { readonly ok: false; readonly why: DeriveRefusal };

/**
 * The user or role an IAM call was made on, from its request. CreateLoginProfile and UpdateLoginProfile without a user
 * name act on the caller (an IAM user), so the name is the caller's. Never throws.
 */
export function deriveNamed(binder: NamedBinder, raw: unknown): Named {
  const recipient = str(own(raw, "recipientAccountId"));
  if (recipient === null || !ACCOUNT.test(recipient)) return { ok: false, why: "malformed" };
  const name = own(raw, "eventName");
  const events = binder === "event.named_user" ? NAMED_USER_EVENTS : NAMED_ROLE_EVENTS;
  if (own(raw, "eventSource") !== "iam.amazonaws.com" || typeof name !== "string" || !events.has(name)) {
    return { ok: false, why: "wrong_event" };
  }
  if (own(raw, "errorCode") !== undefined && own(raw, "errorCode") !== null) return { ok: false, why: "event_failed" };
  const request = own(raw, "requestParameters");
  if (binder === "event.named_role") {
    const role = str(own(request, "roleName"));
    if (role === null || !USER_NAME.test(role)) return { ok: false, why: "malformed" };
    return { ok: true, named: { kind: "role", account: recipient, name: role } };
  }
  let user = own(request, "userName");
  if (user === undefined && (name === "CreateLoginProfile" || name === "UpdateLoginProfile")) {
    const identity = own(raw, "userIdentity");
    if (own(identity, "type") !== "IAMUser") return { ok: false, why: "not_iam_user" };
    const m = USER_ARN.exec(str(own(identity, "arn")) ?? "");
    if (m === null || m[1] !== recipient) return { ok: false, why: "malformed" };
    user = m[2];
  }
  const u = str(user);
  if (u === null || !USER_NAME.test(u)) return { ok: false, why: "malformed" };
  return { ok: true, named: { kind: "user", account: recipient, name: u } };
}

// ---- the freshness gate -----------------------------------------------------------------------------------------

/** A user or role a successful CreateUser or CreateRole made, from a record the intake index proves. */
export interface Creation {
  readonly kind: "user" | "role";
  readonly account: string;
  readonly name: string;
  readonly arn: string;
  readonly unique_id: string;
  /** The origin that made it (creatorOf: the role behind a session, else the caller); null when the record names none. */
  readonly origin: string | null;
  readonly at_ms: number;
}

const NAME_OF_ARN = /\/([\w+=,.@-]{1,64})$/;

/** The creation a record proves, from AWS's response (derive.ts); null for any other record. Never throws. */
export function creationOf(raw: unknown): Creation | null {
  const name = own(raw, "eventName");
  const binder = name === "CreateUser" ? "event.created_user" : name === "CreateRole" ? "event.created_role" : null;
  if (binder === null) return null;
  const d = derive(binder, raw);
  if (!d.ok || (d.target.kind !== "user" && d.target.kind !== "role")) return null;
  const at = Date.parse(String(own(raw, "eventTime") ?? ""));
  const m = NAME_OF_ARN.exec(d.target.arn);
  if (Number.isNaN(at) || m === null) return null;
  const { kind, account, arn, unique_id } = d.target;
  return { kind, account, name: m[1] as string, arn, unique_id, origin: creatorOf(raw).principal, at_ms: at };
}

export type FreshBinder = NamedBinder | "event.created_login_profile";

export type Fresh =
  | { readonly ok: true; readonly target: Extract<Target, { kind: "user" | "role" }>; readonly action: OrderAction }
  | { readonly ok: false; readonly why: DeriveRefusal | "not_offspring" };

/**
 * The target a name-reading binder may act on: the one user or role the same origin made, by that exact name in that
 * account, within `fresh_s` up to the call, as `creations` (read only from the verifier's own intake index) prove it.
 * A name with no such creation, with two, from another origin or outside the window is `not_offspring`: held, never
 * acted on. Pure and total.
 */
export function selectFresh(binder: FreshBinder, raw: unknown, creations: readonly Creation[], fresh_s: number): Fresh {
  const d = binder === "event.created_login_profile" ? loginProfileOf(raw) : deriveNamed(binder, raw);
  if (!d.ok) return d;
  const named = "named" in d ? d.named : { kind: "user", account: d.target.account, name: d.target.user_name };
  const origin = creatorOf(raw).principal;
  const at = Date.parse(String(own(raw, "eventTime") ?? ""));
  if (origin === null || Number.isNaN(at) || !Number.isSafeInteger(fresh_s) || fresh_s < 1 || fresh_s > FRESH_MAX_S) {
    return { ok: false, why: "not_offspring" };
  }
  const ids = new Set<string>();
  let hit: Creation | null = null;
  for (const c of creations) {
    if (c.kind !== named.kind || c.account !== named.account || c.name !== named.name) continue;
    if (c.origin !== origin || c.at_ms > at || at - c.at_ms > fresh_s * 1000) continue;
    ids.add(c.unique_id);
    hit = c;
  }
  if (hit === null || ids.size !== 1) return { ok: false, why: "not_offspring" };
  const target = { kind: hit.kind, account: hit.account, arn: hit.arn, unique_id: hit.unique_id };
  return { ok: true, target, action: hit.kind === "user" ? USER_QUARANTINE : ROLE_QUARANTINE };
}
