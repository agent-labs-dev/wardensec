import { jsonClient } from "../json.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { type DocumentValue, doc, list, opt, req, str, struct } from "../shape.js";
import { ARN, checkPattern, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// WAF (wafv2, JSON 1.1): Defend's block sets.

const TARGET = "AWSWAF_20190729";

export const WAF_SCOPES = Object.freeze(["REGIONAL", "CLOUDFRONT"] as const);
export type WafScope = (typeof WAF_SCOPES)[number];

const NAME = /^[\w-]{1,128}$/;
const ID = /^[0-9a-f-]{1,36}$/;
const LOCK = /^[0-9a-f-]{1,36}$/;
const CIDR = /^[0-9A-Fa-f:.]{2,39}\/[0-9]{1,3}$/;
/** WAF's own cap on one IP set's addresses. */
export const MAX_IPSET_ADDRESSES = 10_000;

export interface IpSet {
  readonly arn: string;
  readonly name: string;
  readonly id: string;
  readonly ipVersion: "IPV4" | "IPV6";
  readonly addresses: readonly string[];
  readonly description: string | null;
  readonly lockToken: string;
}

export interface WebAclSummary {
  readonly name: string;
  readonly id: string;
  readonly arn: string;
}

export interface Wafv2Client {
  getIPSet(scope: WafScope, name: string, id: string): Promise<IpSet>;
  /** Replaces the set's addresses; returns the next lock token. */
  updateIPSet(
    scope: WafScope,
    name: string,
    id: string,
    addresses: readonly string[],
    description: string | null,
    lockToken: string,
  ): Promise<{ readonly nextLockToken: string }>;
  listWebACLs(scope: WafScope, token: string | null): Promise<Page<WebAclSummary>>;
  /** The ARNs of the IP sets the web ACL's rules reference, at any depth. */
  webAclIpSetArns(scope: WafScope, name: string, id: string): Promise<readonly string[]>;
}

function scopeIn(s: WafScope): WafScope {
  if (!(WAF_SCOPES as readonly string[]).includes(s)) throw new ProtocolInputError("scope is REGIONAL or CLOUDFRONT");
  return s;
}

function addressesIn(xs: readonly string[]): string[] {
  if (!Array.isArray(xs) || xs.length > MAX_IPSET_ADDRESSES) throw new ProtocolInputError("too many addresses");
  return xs.map((a) => checkPattern(a, CIDR, "address"));
}

/** Every `IPSetReferenceStatement.ARN` in a rule document, however deeply nested; nothing else is read. */
function ipSetArns(v: DocumentValue, out: Set<string>, depth = 0): void {
  if (depth > 32 || v === null || typeof v !== "object") return;
  if (Array.isArray(v)) {
    for (const x of v) ipSetArns(x, out, depth + 1);
    return;
  }
  const o = v as { readonly [k: string]: DocumentValue };
  const ref = o.IPSetReferenceStatement;
  if (ref !== null && typeof ref === "object" && !Array.isArray(ref)) {
    const arn = (ref as { readonly [k: string]: DocumentValue }).ARN;
    if (typeof arn === "string" && ARN.test(arn)) out.add(arn);
  }
  for (const x of Object.values(o)) ipSetArns(x, out, depth + 1);
}

export function wafv2Client(opts: ServiceOptions): Wafv2Client {
  const client = jsonClient({ ...clientOptions("wafv2", opts), version: "1.1", targetPrefix: TARGET });
  const name = (v: string) => checkPattern(v, NAME, "name");
  const id = (v: string) => checkPattern(v, ID, "id");

  return {
    async getIPSet(scope, n, i) {
      const r = await client.call(
        "GetIPSet",
        { Name: name(n), Scope: scopeIn(scope), Id: id(i) },
        struct({
          IPSet: req(
            struct({
              Name: req(str({ pattern: NAME })),
              Id: req(str({ pattern: ID })),
              ARN: req(str({ pattern: ARN })),
              IPAddressVersion: req(str({ pattern: /^IPV[46]$/ })),
              Addresses: req(list(str({ pattern: CIDR }), { maxItems: MAX_IPSET_ADDRESSES })),
              Description: opt(str({ maxLength: 256 })),
            }),
          ),
          LockToken: req(str({ pattern: LOCK })),
        }),
        { maxResponseBytes: 4 * 1024 * 1024 },
      );
      const s = r.value.IPSet;
      return {
        arn: s.ARN,
        name: s.Name,
        id: s.Id,
        ipVersion: s.IPAddressVersion as "IPV4" | "IPV6",
        addresses: [...s.Addresses],
        description: s.Description,
        lockToken: r.value.LockToken,
      };
    },

    async updateIPSet(scope, n, i, addresses, description, lockToken) {
      const r = await client.call(
        "UpdateIPSet",
        {
          Name: name(n),
          Scope: scopeIn(scope),
          Id: id(i),
          Addresses: addressesIn(addresses),
          ...(description === null ? {} : { Description: description }),
          LockToken: checkPattern(lockToken, LOCK, "lock token"),
        },
        struct({ NextLockToken: req(str({ pattern: LOCK })) }),
      );
      return { nextLockToken: r.value.NextLockToken };
    },

    async listWebACLs(scope, token) {
      const r = await client.call(
        "ListWebACLs",
        { Scope: scopeIn(scope), NextMarker: checkToken(token, 256), Limit: 100 },
        struct({
          WebACLs: opt(
            list(
              struct({
                Name: req(str({ pattern: NAME })),
                Id: req(str({ pattern: ID })),
                ARN: req(str({ pattern: ARN })),
              }),
              { maxItems: 100 },
            ),
          ),
          NextMarker: opt(str({ maxLength: 256 })),
        }),
      );
      const items = (r.value.WebACLs ?? []).map((w) => ({ name: w.Name, id: w.Id, arn: w.ARN }));
      // WAF answers a marker on the last page too; an empty page ends the listing.
      return { items, next: items.length === 0 ? null : (r.value.NextMarker ?? null) };
    },

    async webAclIpSetArns(scope, n, i) {
      const r = await client.call(
        "GetWebACL",
        { Name: name(n), Scope: scopeIn(scope), Id: id(i) },
        struct({
          WebACL: req(struct({ ARN: req(str({ pattern: ARN })), Rules: opt(list(doc(), { maxItems: 1000 })) })),
        }),
        { maxResponseBytes: 4 * 1024 * 1024 },
      );
      const out = new Set<string>();
      for (const rule of r.value.WebACL.Rules ?? []) ipSetArns(rule, out);
      return [...out].sort();
    },
  };
}
