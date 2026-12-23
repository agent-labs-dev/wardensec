import type { Page } from "../protocol.js";
import { restJsonClient } from "../restjson.js";
import { bool, int, list, opt, req, str, struct } from "../shape.js";
import { ARN, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// IAM Roles Anywhere (REST-JSON, host rolesanywhere.<region>): the two listings of the identity-center collector
// (collectors/aws/identity-center.ts): which certificate authorities are trusted, and which roles a certificate may
// assume for how long.

const NAME = { maxLength: 255 } as const;
const WORD = /^[A-Z_]{1,64}$/;
const PAGE_SIZE = "50";
const TOKEN = 10_000;

export interface TrustAnchor {
  readonly trustAnchorArn: string;
  readonly name: string | null;
  readonly enabled: boolean | null;
  readonly sourceType: string | null;
}

export interface RolesAnywhereProfile {
  readonly profileArn: string;
  readonly name: string | null;
  readonly enabled: boolean | null;
  readonly roleArns: readonly string[];
  readonly durationSeconds: number | null;
  readonly requireInstanceProperties: boolean | null;
  readonly hasSessionPolicy: boolean;
  readonly managedPolicyArns: readonly string[];
}

export interface RolesAnywhereClient {
  listTrustAnchors(token: string | null): Promise<Page<TrustAnchor>>;
  listProfiles(token: string | null): Promise<Page<RolesAnywhereProfile>>;
}

const Token = opt(str({ maxLength: TOKEN }));
const LIST = { maxResponseBytes: 4 * 1024 * 1024 } as const;

export function rolesAnywhereClient(opts: ServiceOptions): RolesAnywhereClient {
  const client = restJsonClient(clientOptions("rolesanywhere", opts));
  const paging = (token: string | null): Array<readonly [string, string]> => {
    const t = checkToken(token, TOKEN);
    return t === undefined
      ? [["pageSize", PAGE_SIZE]]
      : [
          ["nextToken", t],
          ["pageSize", PAGE_SIZE],
        ];
  };

  return {
    async listTrustAnchors(token) {
      const r = await client.call(
        "ListTrustAnchors",
        { method: "GET", path: "/trustanchors", query: paging(token) },
        struct({
          trustAnchors: opt(
            list(
              struct({
                trustAnchorArn: req(str({ pattern: ARN })),
                name: opt(str(NAME)),
                enabled: opt(bool()),
                source: opt(struct({ sourceType: opt(str({ pattern: WORD })) })),
              }),
              { maxItems: 100 },
            ),
          ),
          nextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.trustAnchors ?? []).map((a) => ({
          trustAnchorArn: a.trustAnchorArn,
          name: a.name,
          enabled: a.enabled,
          sourceType: a.source?.sourceType ?? null,
        })),
        next: r.value.nextToken,
      };
    },

    async listProfiles(token) {
      const r = await client.call(
        "ListProfiles",
        { method: "GET", path: "/profiles", query: paging(token) },
        struct({
          profiles: opt(
            list(
              struct({
                profileArn: req(str({ pattern: ARN })),
                name: opt(str(NAME)),
                enabled: opt(bool()),
                roleArns: opt(list(str({ pattern: ARN }), { maxItems: 250 })),
                durationSeconds: opt(int()),
                requireInstanceProperties: opt(bool()),
                sessionPolicy: opt(str({ maxLength: 100_000 })),
                managedPolicyArns: opt(list(str({ pattern: ARN }), { maxItems: 50 })),
              }),
              { maxItems: 100 },
            ),
          ),
          nextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.profiles ?? []).map((p) => ({
          profileArn: p.profileArn,
          name: p.name,
          enabled: p.enabled,
          roleArns: p.roleArns ?? [],
          durationSeconds: p.durationSeconds,
          requireInstanceProperties: p.requireInstanceProperties,
          hasSessionPolicy: p.sessionPolicy !== null && p.sessionPolicy.trim() !== "",
          managedPolicyArns: p.managedPolicyArns ?? [],
        })),
        next: r.value.nextToken,
      };
    },
  };
}
