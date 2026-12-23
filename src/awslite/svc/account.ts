import { AwsError } from "../http.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { restJsonClient } from "../restjson.js";
import { list, opt, req, str, struct } from "../shape.js";
import { checkPattern, checkToken, clientOptionsAt, partitionEndpoint, type ServiceOptions } from "./service.js";

// Account (REST-JSON): ListRegions, the account-wide list call of the reader role's `Census` statement (R4), so the
// census knows which regions are enabled and must be read.

const REGION = /^[a-z]{2}(-[a-z0-9]+){1,3}-\d{1,2}$/;
const ACCOUNT = /^\d{12}$/;

export type RegionOptStatus = "ENABLED" | "ENABLING" | "DISABLING" | "DISABLED" | "ENABLED_BY_DEFAULT";
const STATUSES: ReadonlySet<string> = new Set<RegionOptStatus>([
  "ENABLED",
  "ENABLING",
  "DISABLING",
  "DISABLED",
  "ENABLED_BY_DEFAULT",
]);

export interface Region {
  readonly regionName: string;
  readonly regionOptStatus: RegionOptStatus;
}

export type AlternateContactType = "BILLING" | "OPERATIONS" | "SECURITY";
const CONTACT_TYPES: ReadonlySet<string> = new Set<AlternateContactType>(["BILLING", "OPERATIONS", "SECURITY"]);

export interface AccountClient {
  // The caller's own account. false: AWS holds no contact of that type (ResourceNotFoundException).
  getAlternateContact(type: AlternateContactType): Promise<boolean>;
  // `accountId` names a member account, read through the organisation; null is the caller's own account.
  listRegions(
    filter: { readonly accountId?: string; readonly statuses?: readonly RegionOptStatus[] },
    token: string | null,
  ): Promise<Page<Region>>;
}

export function accountClient(opts: ServiceOptions): AccountClient {
  const endpoint = partitionEndpoint(
    "account",
    { host: "account.us-east-1.amazonaws.com", signingRegion: "us-east-1" },
    opts,
  );
  const client = restJsonClient(clientOptionsAt(endpoint, opts));

  return {
    async getAlternateContact(type) {
      if (!CONTACT_TYPES.has(type)) throw new ProtocolInputError("alternate contact type is not one Account has");
      try {
        const r = await client.call(
          "GetAlternateContact",
          { method: "POST", path: "/getAlternateContact", body: { AlternateContactType: type } },
          struct({ AlternateContact: opt(struct({ AlternateContactType: opt(str({ maxLength: 16 })) })) }),
        );
        return r.value.AlternateContact !== null;
      } catch (e) {
        if (e instanceof AwsError && e.code === "ResourceNotFoundException") return false;
        throw e;
      }
    },

    async listRegions(filter, token) {
      const statuses = filter.statuses;
      if (statuses !== undefined) {
        if (!Array.isArray(statuses) || statuses.length < 1 || statuses.length > 5) {
          throw new ProtocolInputError("region statuses are 1 to 5");
        }
        for (const s of statuses) {
          if (!STATUSES.has(s)) throw new ProtocolInputError("region status is not one Account has");
        }
      }
      const r = await client.call(
        "ListRegions",
        {
          method: "POST",
          path: "/listRegions",
          body: {
            AccountId:
              filter.accountId === undefined ? undefined : checkPattern(filter.accountId, ACCOUNT, "account id"),
            NextToken: checkToken(token, 1000),
            RegionOptStatusContains: statuses === undefined ? undefined : [...statuses],
          },
        },
        struct({
          Regions: opt(
            list(
              struct({
                RegionName: req(str({ pattern: REGION })),
                RegionOptStatus: req(str({ pattern: /^(ENABLED|ENABLING|DISABLING|DISABLED|ENABLED_BY_DEFAULT)$/ })),
              }),
              { maxItems: 100 },
            ),
          ),
          NextToken: opt(str({ maxLength: 1000 })),
        }),
      );
      return {
        items: (r.value.Regions ?? []).map((x) => ({
          regionName: x.RegionName,
          regionOptStatus: x.RegionOptStatus as RegionOptStatus,
        })),
        next: r.value.NextToken,
      };
    },
  };
}
