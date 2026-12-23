// WDP1, the keeper's predicate on a standing order (a profile of WDC1). A JSON tree a keeper signs inside
// `defend.order.predicate`, evaluated by the verifier on the AWS-delivered CloudTrail record.
//
// The profile: WDC1's `P` with the operators that mean something over a raw trail record — all, any, not, eq, ne,
// in, exists, cidr_in, account_in — over the closed WDP1 field table below. Depth ≤ 4, ≤ 64 nodes, ≤ 16 children in
// all/any, ≤ 64 literals in in/account_in, ≤ 32 CIDRs in cidr_in, ≤ 8 KiB of JSON. No regex, no substring, no case
// folding, no arithmetic, no network, no model. Evaluation is pure and total: a missing field, or a field whose value
// is not printable ASCII, makes every atom on it false; `not` inverts the atom, as in WDC1.
//
// Absent on purpose: `known_bad` (third-party lists drift; a list entry must never quarantine production on its own),
// `userAgent`, every `requestParameters.*`, `resources`, `additionalEventData`.
//
// Package-free (the verifier's import graph, tools/verifier-imports.test.ts). The strict reader (src/standing/
// predicate-reader.ts) validates a predicate by hand, never by zod, at build time with the template that carries it.

import type { IpClass } from "../../model/event.js";
import { parseNet } from "../actions/ipset.js";

type FieldType = "text" | "bool" | "account" | "address" | "ip_class";

/** The closed WDP1 field table: the raw record's path (dotted) and its type. */
export const WDP1_FIELDS = Object.freeze({
  eventSource: "text",
  eventName: "text",
  eventType: "text",
  errorCode: "text",
  readOnly: "bool",
  awsRegion: "text",
  recipientAccountId: "account",
  vpcEndpointId: "text",
  "userIdentity.type": "text",
  "userIdentity.accountId": "account",
  "userIdentity.arn": "text",
  "userIdentity.accessKeyId": "text",
  "userIdentity.sessionContext.sessionIssuer.arn": "text",
  "userIdentity.sessionContext.ec2RoleDelivery": "text",
  "userIdentity.sessionContext.attributes.mfaAuthenticated": "bool",
  "userIdentity.invokedBy": "text",
  sourceIPAddress: "address",
  ip_class: "ip_class",
} as const satisfies Record<string, FieldType>);
export type Wdp1Field = keyof typeof WDP1_FIELDS;

/** The verifier's classes (`known_bad` is never a value: the verifier never re-proves one). */
export const WDP1_IP_CLASSES: readonly IpClass[] = ["org_egress", "aws_service", "tor_exit", "aws_cloud", "unknown"];

export type Lit = string | boolean;
export type Wdp1 =
  | { readonly all: readonly Wdp1[] }
  | { readonly any: readonly Wdp1[] }
  | { readonly not: Wdp1 }
  | { readonly eq: readonly [Wdp1Field, Lit] }
  | { readonly ne: readonly [Wdp1Field, Lit] }
  | { readonly in: readonly [Wdp1Field, readonly Lit[]] }
  | { readonly exists: Wdp1Field }
  | { readonly cidr_in: readonly [Wdp1Field, readonly string[]] }
  | { readonly account_in: readonly [Wdp1Field, readonly string[]] };

const PRINTABLE = /^[\x20-\x7e]+$/;

/** What evaluation reads beyond the record: the source's class under the verifier's conservative inventory. */
export interface Wdp1Context {
  readonly ip_class: IpClass | "unavailable";
}

function own(o: unknown, key: string): unknown {
  if (typeof o !== "object" || o === null || Array.isArray(o)) return undefined;
  return Object.hasOwn(o, key) ? (o as Record<string, unknown>)[key] : undefined;
}

/** A field's value as the predicate compares it, or undefined when missing or unreadable. */
export function fieldValue(raw: unknown, f: Wdp1Field, ctx: Wdp1Context): Lit | undefined {
  if (f === "ip_class") {
    return ctx.ip_class === "unavailable" || ctx.ip_class === "known_bad" ? undefined : ctx.ip_class;
  }
  let cur: unknown = raw;
  for (const seg of f.split(".")) cur = own(cur, seg);
  const t = WDP1_FIELDS[f];
  if (t === "bool") {
    if (typeof cur === "boolean") return cur;
    return cur === "true" ? true : cur === "false" ? false : undefined;
  }
  if (typeof cur !== "string" || cur.length === 0 || cur.length > 2048 || !PRINTABLE.test(cur)) return undefined;
  return cur;
}

function inCidrs(value: string, cidrs: readonly string[]): boolean {
  const host = parseNet(value);
  if (host === null || value.includes("/")) return false;
  const max = host.v6 ? 128 : 32;
  return cidrs.some((c) => {
    const net = parseNet(c);
    if (net === null || net.v6 !== host.v6) return false;
    const shift = BigInt(max - net.bits);
    return host.base >> shift === net.base >> shift;
  });
}

/** Evaluate a validated predicate on a raw CloudTrail record. Pure and total. */
export function evaluate(p: Wdp1, raw: unknown, ctx: Wdp1Context): boolean {
  if ("all" in p) return p.all.every((k) => evaluate(k, raw, ctx));
  if ("any" in p) return p.any.some((k) => evaluate(k, raw, ctx));
  if ("not" in p) return !evaluate(p.not, raw, ctx);
  if ("exists" in p) return fieldValue(raw, p.exists, ctx) !== undefined;
  if ("eq" in p) {
    const v = fieldValue(raw, p.eq[0], ctx);
    return v !== undefined && v === p.eq[1];
  }
  if ("ne" in p) {
    const v = fieldValue(raw, p.ne[0], ctx);
    return v !== undefined && v !== p.ne[1];
  }
  if ("in" in p) {
    const v = fieldValue(raw, p.in[0], ctx);
    return v !== undefined && p.in[1].includes(v);
  }
  if ("cidr_in" in p) {
    const v = fieldValue(raw, p.cidr_in[0], ctx);
    return typeof v === "string" && inCidrs(v, p.cidr_in[1]);
  }
  const v = fieldValue(raw, p.account_in[0], ctx);
  return typeof v === "string" && p.account_in[1].includes(v);
}
