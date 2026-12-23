// The cluster kinds: how a cluster's inside view, its reader, is trusted.
//
//   cluster.enrol    root. The key and role the hub trusts for one cluster, named by its kube-system UID.
//   cluster.rekey    root. A new signing key for an enrolled cluster.
//   cluster.unenrol  a stand-down (I10): one keeper, no lock, at once. At most two clusters per record, and at most
//                    two per keeper in 24 hours unless a second keeper cosigns. Any other keeper may countermand it
//                    once within 24 hours, which restores the enrolment at once.
//
// The input is attacker-controlled. Nothing here throws, and a refusal is one fixed word. This file imports only
// sibling kernel files.

import { keeperKeyFromSpki } from "../webauthn.js";
import { ACCOUNT, bytesOf, hashList, isInt, isText, type JsonObject, ownFields, REGION, TOKEN } from "./read.js";

export const MAX_CLUSTERS = 64;
export const MAX_UNENROL_PER_RECORD = 2;
/** Clusters one keeper may unenrol in 24 hours without a cosig. */
export const MAX_UNENROL_PER_DAY = 2;
export const UNENROL_WINDOW_MS = 86_400_000;
export const MAX_AGE_MINUTES = Object.freeze({ min: 60, max: 2_880 });
export const MAX_FIELD_POLICIES = 8;

export const CLUSTER_REFUSALS = Object.freeze([
  "cluster_enrolled",
  "cluster_unknown",
  "cluster_limit",
  "unenrol_cap",
] as const);

export interface ClusterEnrolment {
  readonly account: string;
  readonly region: string;
  readonly name: string;
  readonly arn: string;
  readonly uid: string;
  readonly role_arn: string;
  readonly sign_key_arn: string;
  readonly spki: string;
  readonly mac_key_arn: string;
  readonly max_age_minutes: number;
  readonly field_policy_accept: readonly string[];
}

export interface ClusterRekey {
  readonly uid: string;
  readonly sign_key_arn: string;
  readonly spki: string;
}

export interface ClusterUnenrol {
  readonly uid: readonly string[];
  readonly reason: string;
}

const NAME = /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;
const UID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ROLE = /^arn:aws:iam::(\d{12}):role(\/[A-Za-z0-9+=,.@_-]{1,64}){1,8}$/;
const KMS_KEY =
  /^arn:aws:kms:([a-z]{2}(-[a-z]+)+-\d{1,2}):(\d{12}):key\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function isP256Spki(v: unknown): v is string {
  const bytes = bytesOf(v, 128);
  return bytes !== null && keeperKeyFromSpki(-7, bytes) !== null;
}

function isUid(v: unknown): v is string {
  return typeof v === "string" && UID.test(v);
}

function isKmsKey(v: unknown): v is string {
  return typeof v === "string" && KMS_KEY.test(v);
}

/** A `cluster.enrol` body's own fields, or null. The ARN must name exactly this account, region and cluster. */
export function readClusterEnrol(body: JsonObject): ClusterEnrolment | null {
  const fields = [
    "account",
    "region",
    "name",
    "arn",
    "uid",
    "role_arn",
    "sign_key_arn",
    "spki",
    "mac_key_arn",
    "max_age_minutes",
    "field_policy_accept",
  ];
  if (!ownFields(body, fields)) return null;
  const { account, region, name, arn, uid, role_arn, sign_key_arn, spki, mac_key_arn, max_age_minutes } = body;
  if (typeof account !== "string" || !ACCOUNT.test(account)) return null;
  if (typeof region !== "string" || region.length > 32 || !REGION.test(region)) return null;
  if (typeof name !== "string" || !NAME.test(name)) return null;
  if (arn !== `arn:aws:eks:${region}:${account}:cluster/${name}`) return null;
  if (!isUid(uid) || typeof role_arn !== "string" || !ROLE.test(role_arn)) return null;
  if (!isKmsKey(sign_key_arn) || !isKmsKey(mac_key_arn) || !isP256Spki(spki)) return null;
  if (!isInt(max_age_minutes, MAX_AGE_MINUTES.min, MAX_AGE_MINUTES.max)) return null;
  const accept = hashList(body.field_policy_accept, 1, MAX_FIELD_POLICIES);
  if (accept === null) return null;
  return Object.freeze({
    account,
    region,
    name,
    arn,
    uid,
    role_arn,
    sign_key_arn,
    spki,
    mac_key_arn,
    max_age_minutes,
    field_policy_accept: accept,
  });
}

/** A `cluster.rekey` body's own fields, `{uid, sign_key_arn, spki}`, or null. */
export function readClusterRekey(body: JsonObject): ClusterRekey | null {
  if (!ownFields(body, ["uid", "sign_key_arn", "spki"])) return null;
  const { uid, sign_key_arn, spki } = body;
  if (!isUid(uid) || !isKmsKey(sign_key_arn) || !isP256Spki(spki)) return null;
  return Object.freeze({ uid, sign_key_arn, spki });
}

/** A `cluster.unenrol` body's own fields, `{uid: [1 or 2 UIDs], reason: token}`, or null. */
export function readClusterUnenrol(body: JsonObject): ClusterUnenrol | null {
  if (!ownFields(body, ["uid", "reason"])) return null;
  const { uid, reason } = body;
  if (!Array.isArray(uid) || uid.length < 1 || uid.length > MAX_UNENROL_PER_RECORD) return null;
  if (!uid.every(isUid) || new Set(uid).size !== uid.length) return null;
  if (!isText(reason, 32) || !TOKEN.test(reason)) return null;
  return Object.freeze({ uid: Object.freeze([...(uid as string[])].sort()), reason });
}

/** The stand-down's subject: its UIDs, sorted and joined. */
export function unenrolTarget(u: Pick<ClusterUnenrol, "uid">): string {
  return u.uid.join(",");
}

export interface PriorUnenrol {
  readonly author: string;
  readonly lm: number;
  readonly cosigned: boolean;
  readonly count: number;
}

/**
 * At most two clusters per keeper in 24 hours without a cosig (I10). `prior` is every earlier unenrol stand-down;
 * a cosigned one, before or now, is not counted.
 */
export function unenrolCapOk(
  prior: readonly PriorUnenrol[],
  next: { readonly author: string; readonly lm: number; readonly cosigned: boolean; readonly count: number },
): boolean {
  if (next.cosigned) return true;
  let used = 0;
  for (const p of prior) {
    if (p.author === next.author && !p.cosigned && p.lm <= next.lm && p.lm > next.lm - UNENROL_WINDOW_MS) {
      used += p.count;
    }
  }
  return used + next.count <= MAX_UNENROL_PER_DAY;
}
