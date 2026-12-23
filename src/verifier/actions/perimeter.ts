// The perimeter fence, pure.
//
// `WardensecPerimeter` (named `Wardensec-Defend-Perimeter` so the Defend guard and Hold SCP protect it) is one fixed
// customer-managed policy per Defend account, rendered by the member-defend template under the deploy role: the
// verifier never writes its content, it only attaches it (`iam:PolicyARN` pinned). It refuses a role's credentials
// used outside where they belong, so a stolen copy dies whenever it was minted and the workload keeps working:
//   - an instance credential (`aws:ec2InstanceSourceVPC` present) used from any VPC but its own, or from any address
//     but its instance's private one (`aws:ec2InstanceSourcePrivateIPv4` against `aws:VpcSourceIp`);
//   - any call not from a VPC (`aws:SourceVpc` absent) whose public `aws:SourceIp` is outside the estate's egress set;
// unless an AWS service makes the call for the principal (`aws:ViaAWSService`).
//
// `perimeterDocument(egress)` is the exact document the template renders for an egress set (tools/perimeter-policy.test.ts
// holds them equal). `perimeterCheck` reads the live default version: a document of any other shape is
// `defend_policy_tampered`; one listing another egress set than the inventory's is `perimeter_stale` (the member stack
// update refreshes it), so the act never attaches a perimeter that would cut off the estate's own traffic.

import type { Json } from "../../authority/kernel/strictjson.js";
import { parseUnknown } from "../../json/parse.js";

export const PERIMETER_POLICY_NAME = "Wardensec-Defend-Perimeter";
export const PERIMETER_POLICY_PATH = "/wardensec/";
/** The tag the perimeter act's first step sets, valued with the act's `act12`. */
export const PERIMETER_TAG = "wardensec-perimeter";
/** At most this many egress addresses (the template parameter's value source caps it). */
export const MAX_EGRESS = 50;

export function perimeterPolicyArn(partition: string, account: string): string {
  if (!/^aws(-[a-z]+)*$/.test(partition) || !/^[0-9]{12}$/.test(account)) throw new RangeError("partition or account");
  return `arn:${partition}:iam::${account}:policy/wardensec/${PERIMETER_POLICY_NAME}`;
}

const IPV4_32 = /^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\/32$/;

/** The egress set, checked (single IPv4 hosts) and in its one order; a RangeError otherwise. */
export function normalizeEgress(xs: readonly unknown[]): string[] {
  if (!Array.isArray(xs) || xs.length > MAX_EGRESS) throw new RangeError("egress is at most fifty addresses");
  const out = new Set<string>();
  for (const x of xs) {
    if (typeof x !== "string" || !IPV4_32.test(x)) throw new RangeError("an egress address is one IPv4 /32");
    out.add(x);
  }
  return [...out].sort();
}

const ESTATE_SID = "WardensecEstateEgress";

/** The document the member-defend template renders for this egress set (an empty set leaves the last statement out). */
export function perimeterDocument(egress: readonly string[]): {
  readonly Version: "2012-10-17";
  readonly Statement: readonly Record<string, Json>[];
} {
  return renderPerimeter(normalizeEgress(egress), false, false);
}

// StackSet members can still have the equivalent document with the instance keys on
// the left. Compare both complete shapes, never a mix of individual clauses.
function renderPerimeter(set: string[], legacy: boolean, scalar: boolean): ReturnType<typeof perimeterDocument> {
  const via = { BoolIfExists: { "aws:ViaAWSService": "false" } };
  const instance = (Sid: string, source: string, request: string): Record<string, Json> => ({
    Sid,
    Effect: "Deny",
    Action: "*",
    Resource: "*",
    Condition: {
      Null: { [source]: "false" },
      ...(legacy
        ? { StringNotEquals: { [source]: `\${${request}}` } }
        : { StringNotEqualsIfExists: { [request]: `\${${source}}` } }),
      ...via,
    },
  });
  const Statement = [
    instance("WardensecInstanceVpc", "aws:ec2InstanceSourceVPC", "aws:SourceVpc"),
    instance("WardensecInstanceAddress", "aws:ec2InstanceSourcePrivateIPv4", "aws:VpcSourceIp"),
  ];
  if (set.length)
    Statement.push({
      Sid: ESTATE_SID,
      Effect: "Deny",
      Action: "*",
      Resource: "*",
      Condition: {
        Null: { "aws:SourceVpc": "true" },
        [legacy ? "NotIpAddress" : "NotIpAddressIfExists"]: {
          "aws:SourceIp": scalar && set.length === 1 ? (set[0] as string) : set,
        },
        ...via,
      },
    });
  return { Version: "2012-10-17", Statement };
}

/** Canonical JSON for a compare that ignores key order and whitespace, as IAM returns a document. */
function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (typeof v === "object" && v !== null) {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

export type PerimeterRefusal = "perimeter_stale" | "defend_policy_tampered";

/**
 * Whether the live perimeter may be attached: null when its document is exactly the template's for the inventory's
 * egress set; `defend_policy_tampered` when it is not a perimeter document at all; `perimeter_stale` when it is one for
 * another egress set. `live` is the default version's document, as text or parsed.
 */
export function perimeterCheck(live: Json | string, inventoryEgress: readonly string[]): PerimeterRefusal | null {
  let doc: unknown = live;
  if (typeof live === "string") {
    try {
      doc = parseUnknown(live);
    } catch {
      return "defend_policy_tampered";
    }
  }
  const stmts = (doc as { Statement?: unknown } | null)?.Statement;
  if (!Array.isArray(stmts)) return "defend_policy_tampered";
  const estate = (stmts as { Sid?: unknown; Condition?: Record<string, { "aws:SourceIp"?: unknown }> }[]).find(
    (s) => s?.Sid === ESTATE_SID,
  );
  const listed = (estate?.Condition?.NotIpAddressIfExists ?? estate?.Condition?.NotIpAddress)?.["aws:SourceIp"];
  let theirs: string[];
  try {
    theirs = normalizeEgress(listed === undefined ? [] : Array.isArray(listed) ? listed : [listed]);
  } catch {
    return "defend_policy_tampered";
  }
  const actual = canonical(doc);
  const scalar = typeof listed === "string";
  if (![false, true].some((legacy) => actual === canonical(renderPerimeter(theirs, legacy, scalar))))
    return "defend_policy_tampered";
  let ours: string[];
  try {
    ours = normalizeEgress(inventoryEgress);
  } catch {
    return "perimeter_stale";
  }
  return ours.join(",") === theirs.join(",") ? null : "perimeter_stale";
}

/** Distinct public addresses outside the egress set that used the role in the last 30 days (the critical case). */
export function outsideAddresses(used: readonly string[], egress: readonly string[]): string[] {
  const own = new Set(normalizeEgress(egress).map((e) => e.slice(0, -3)));
  return [...new Set(used.filter((a) => typeof a === "string" && !own.has(a)))].sort();
}
