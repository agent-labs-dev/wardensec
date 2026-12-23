// Binders: how a standing order names its target. A binder reads only fields AWS wrote about who called, or ids AWS
// generated in its response, from the AWS-delivered record; never a request parameter, a user agent or anything the
// scanner said. Each `REWITNESS` row allows a closed set of binder → action pairs; the order record's `derive` and
// `action` must be one of them. Pure and package-free (the verifier's import graph).

import { own } from "../../rules/clauses/event-fields.js";
import {
  V003_CHAIN_TITLE,
  V003_RULE_ID,
  V017A_HOSTILE_TITLE,
  V017A_OFF_HOST_TITLE,
  V017A_RULE_ID,
} from "../../rules/clauses/titles.js";
import { V004_CROSS_USER_TITLE, V004_RULE_ID } from "../../rules/clauses/V-004.js";

export const BINDERS = Object.freeze([
  "caller.access_key",
  "caller.user",
  "caller.role",
  "event.created_key",
  "event.created_user",
  // Night watch's offspring binders. No REWITNESS row allows them to a general order.
  "event.created_role",
  "event.created_login_profile",
] as const);
export type Binder = (typeof BINDERS)[number];

export const DEACTIVATE = "aws.iam.access_key.deactivate";
export const USER_QUARANTINE = "aws.iam.user.quarantine";
export const ROLE_QUARANTINE = "aws.iam.role.quarantine";
export type OrderAction = typeof DEACTIVATE | typeof USER_QUARANTINE | typeof ROLE_QUARANTINE;

/** The action each binder's target kind takes. */
const ACTION_OF: Readonly<Record<Binder, OrderAction>> = {
  "caller.access_key": DEACTIVATE,
  "caller.user": USER_QUARANTINE,
  "caller.role": ROLE_QUARANTINE,
  "event.created_key": DEACTIVATE,
  "event.created_user": USER_QUARANTINE,
  "event.created_role": ROLE_QUARANTINE,
  // A login profile is contained by quarantining its user, and only when selectFresh proves that user fresh offspring
  // of the same origin (template-binders.ts); `derive` itself refuses the binder.
  "event.created_login_profile": USER_QUARANTINE,
};

/** `rule_id::title`, the key an order names. */
export type RuleKey = `${string}::${string}`;
export const ruleKey = (ruleId: string, title: string): RuleKey => `${ruleId}::${title}`;

/**
 * The `REWITNESS` rows live today and the binders each allows. V-045 (ember touched) waits for a verifiable burn
 * notice from the Witness and has no row until then.
 */
export const REWITNESS_BINDERS: Readonly<Record<RuleKey, readonly Binder[]>> = Object.freeze({
  [ruleKey(V004_RULE_ID, V004_CROSS_USER_TITLE)]: [
    "event.created_key",
    "caller.access_key",
    "caller.user",
    "caller.role",
  ],
  [ruleKey(V017A_RULE_ID, V017A_OFF_HOST_TITLE)]: ["caller.role"],
  [ruleKey(V017A_RULE_ID, V017A_HOSTILE_TITLE)]: ["caller.access_key", "caller.role"],
  [ruleKey(V003_RULE_ID, V003_CHAIN_TITLE)]: ["event.created_user", "caller.access_key", "caller.user", "caller.role"],
});

/** Whether an order may pair this rule, binder and action. */
export function bindingAllowed(rule: string, binder: string, action: string): boolean {
  if (!Object.hasOwn(REWITNESS_BINDERS, rule)) return false;
  const allowed = REWITNESS_BINDERS[rule as RuleKey] as readonly string[];
  return allowed.includes(binder) && ACTION_OF[binder as Binder] === action;
}

export type Target =
  | {
      readonly kind: "access_key";
      readonly account: string;
      readonly key_id: string;
      readonly user_name: string;
      /**
       * caller.access_key only: the user the key belongs to, from the fields AWS wrote (userIdentity.arn and
       * principalId), so the workload and may_contain hold applies to its key as it does to the user.
       * event.created_key names a key minted seconds ago, which nothing runs on yet, and carries none.
       */
      readonly owner?: { readonly arn: string; readonly unique_id: string };
    }
  | { readonly kind: "user"; readonly account: string; readonly arn: string; readonly unique_id: string }
  | { readonly kind: "role"; readonly account: string; readonly arn: string; readonly unique_id: string }
  /** event.created_login_profile: AWS's response names the user only by name. */
  | { readonly kind: "login_profile"; readonly account: string; readonly user_name: string };

export type DeriveRefusal =
  | "name_only"
  | "not_iam_user"
  | "not_role_session"
  | "cross_account"
  | "not_long_term_key"
  | "wrong_event"
  | "event_failed"
  | "malformed";

export type Derived =
  | { readonly ok: true; readonly target: Target; readonly action: OrderAction }
  | { readonly ok: false; readonly why: DeriveRefusal };

export const ACCOUNT = /^[0-9]{12}$/;
const LONG_TERM_KEY = /^AKIA[A-Z0-9]{16}$/;
export const USER_ARN = /^arn:aws(?:-[a-z]+)*:iam::([0-9]{12}):user\/(?:[\x21-\x7e]{0,510}\/)?([\w+=,.@-]{1,64})$/;
const ROLE_ARN = /^arn:aws(?:-[a-z]+)*:iam::([0-9]{12}):role\/(?:[\x21-\x7e]{0,510}\/)?([\w+=,.@-]{1,64})$/;
const USER_ID = /^AIDA[A-Z0-9]{12,124}$/;
const ROLE_ID = /^AROA[A-Z0-9]{12,124}$/;
export const USER_NAME = /^[\w+=,.@-]{1,64}$/;

function str(v: unknown): string | null {
  return typeof v === "string" && v.length > 0 && v.length <= 2048 ? v : null;
}

const refuse = (why: DeriveRefusal): Derived => ({ ok: false, why });
const bound = (target: Target, binder: Binder): Derived => ({ ok: true, target, action: ACTION_OF[binder] });

/**
 * Name the target of `binder` from an AWS-delivered record. Never throws. A login profile names its user by name only,
 * which is never a target alone: `event.created_login_profile` is refused here (`name_only`); its user is read with
 * `loginProfileOf` and acted on only through template-binders.ts `selectFresh`.
 */
export function derive(binder: Binder, raw: unknown): Derived {
  const recipient = str(own(raw, "recipientAccountId"));
  if (recipient === null || !ACCOUNT.test(recipient)) return refuse("malformed");
  const identity = own(raw, "userIdentity");
  const type = own(identity, "type");
  switch (binder) {
    case "caller.access_key":
    case "caller.user": {
      if (type !== "IAMUser") return refuse("not_iam_user");
      if (own(identity, "accountId") !== recipient) return refuse("cross_account");
      const arn = str(own(identity, "arn"));
      const m = arn === null ? null : USER_ARN.exec(arn);
      if (arn === null || m === null || m[1] !== recipient) return refuse("malformed");
      const id = str(own(identity, "principalId"));
      if (binder === "caller.user") {
        if (id === null || !USER_ID.test(id)) return refuse("malformed");
        return bound({ kind: "user", account: recipient, arn, unique_id: id }, binder);
      }
      const key = str(own(identity, "accessKeyId"));
      if (key === null || !LONG_TERM_KEY.test(key)) return refuse("not_long_term_key");
      if (id === null || !USER_ID.test(id)) return refuse("malformed");
      const owner = { arn, unique_id: id };
      return bound({ kind: "access_key", account: recipient, key_id: key, user_name: m[2] as string, owner }, binder);
    }
    case "caller.role": {
      const issuer = own(own(identity, "sessionContext"), "sessionIssuer");
      if (type !== "AssumedRole" || own(issuer, "type") !== "Role") return refuse("not_role_session");
      if (own(issuer, "accountId") !== recipient) return refuse("cross_account");
      const arn = str(own(issuer, "arn"));
      const id = str(own(issuer, "principalId"));
      const m = arn === null ? null : ROLE_ARN.exec(arn);
      if (arn === null || m === null || m[1] !== recipient || id === null || !ROLE_ID.test(id)) {
        return refuse("malformed");
      }
      return bound({ kind: "role", account: recipient, arn, unique_id: id }, binder);
    }
    case "event.created_login_profile":
      return refuse("name_only");
    case "event.created_role": {
      if (own(raw, "eventSource") !== "iam.amazonaws.com" || own(raw, "eventName") !== "CreateRole") {
        return refuse("wrong_event");
      }
      if (own(raw, "errorCode") !== undefined && own(raw, "errorCode") !== null) return refuse("event_failed");
      const response = own(raw, "responseElements");
      const role = own(response, "role");
      const arn = str(own(role, "arn"));
      const id = str(own(role, "roleId"));
      const roleName = str(own(role, "roleName"));
      const m = arn === null ? null : ROLE_ARN.exec(arn);
      if (arn === null || m === null || m[1] !== recipient || id === null || !ROLE_ID.test(id)) {
        return refuse("malformed");
      }
      if (roleName === null || roleName !== m[2]) return refuse("malformed");
      return bound({ kind: "role", account: recipient, arn, unique_id: id }, binder);
    }
    case "event.created_key":
    case "event.created_user": {
      const name = binder === "event.created_key" ? "CreateAccessKey" : "CreateUser";
      if (own(raw, "eventSource") !== "iam.amazonaws.com" || own(raw, "eventName") !== name) {
        return refuse("wrong_event");
      }
      if (own(raw, "errorCode") !== undefined && own(raw, "errorCode") !== null) return refuse("event_failed");
      const response = own(raw, "responseElements");
      if (binder === "event.created_key") {
        const key = own(response, "accessKey");
        const id = str(own(key, "accessKeyId"));
        const user = str(own(key, "userName"));
        if (id === null || !LONG_TERM_KEY.test(id) || user === null || !USER_NAME.test(user)) {
          return refuse("malformed");
        }
        return bound({ kind: "access_key", account: recipient, key_id: id, user_name: user }, binder);
      }
      const user = own(response, "user");
      const arn = str(own(user, "arn"));
      const id = str(own(user, "userId"));
      const userName = str(own(user, "userName"));
      const m = arn === null ? null : USER_ARN.exec(arn);
      if (arn === null || m === null || m[1] !== recipient || id === null || !USER_ID.test(id)) {
        return refuse("malformed");
      }
      if (userName === null || userName !== m[2]) return refuse("malformed");
      return bound({ kind: "user", account: recipient, arn, unique_id: id }, binder);
    }
  }
}

export type LoginProfile =
  | { readonly ok: true; readonly target: Extract<Target, { kind: "login_profile" }> }
  | { readonly ok: false; readonly why: DeriveRefusal };

/** The user a successful CreateLoginProfile gave a password, by the name AWS's response names. Never a target alone. */
export function loginProfileOf(raw: unknown): LoginProfile {
  const recipient = str(own(raw, "recipientAccountId"));
  if (recipient === null || !ACCOUNT.test(recipient)) return { ok: false, why: "malformed" };
  if (own(raw, "eventSource") !== "iam.amazonaws.com" || own(raw, "eventName") !== "CreateLoginProfile") {
    return { ok: false, why: "wrong_event" };
  }
  if (own(raw, "errorCode") !== undefined && own(raw, "errorCode") !== null) return { ok: false, why: "event_failed" };
  const user = str(own(own(own(raw, "responseElements"), "loginProfile"), "userName"));
  if (user === null || !USER_NAME.test(user)) return { ok: false, why: "malformed" };
  return { ok: true, target: { kind: "login_profile", account: recipient, user_name: user } };
}
