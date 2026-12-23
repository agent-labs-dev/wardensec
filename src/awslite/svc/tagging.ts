import { jsonClient } from "../json.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { list, opt, req, str, struct } from "../shape.js";
import { ARN, checkText, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// The Resource Groups Tagging API (JSON 1.1): GetResources, the tag search the install footprint asks once per account
// and region: which resources carry `wardensec:install-id` with this install's value.

const TARGET = "ResourceGroupsTaggingAPI_20170126";

const TAG_KEY = /^[\p{L}\p{Z}\p{N}_.:/=+\-@]{1,128}$/u;
const MAX_PER_PAGE = 100;

export interface TaggedResourceMapping {
  readonly arn: string;
  readonly tags: readonly { readonly key: string; readonly value: string }[];
}

export interface TagFilter {
  readonly key: string;
  /** Every value the key may hold; empty matches any value. */
  readonly values: readonly string[];
}

export interface TaggingClient {
  /** One page of the resources matching every filter; the token for the next, or null. */
  getResources(filters: readonly TagFilter[], token: string | null): Promise<Page<TaggedResourceMapping>>;
}

export function taggingClient(opts: ServiceOptions): TaggingClient {
  const client = jsonClient({ ...clientOptions("tagging", opts), version: "1.1", targetPrefix: TARGET });
  return {
    async getResources(filters, token) {
      if (filters.length < 1 || filters.length > 50) throw new ProtocolInputError("1 to 50 tag filters");
      const r = await client.call(
        "GetResources",
        {
          TagFilters: filters.map((f) => {
            if (typeof f.key !== "string" || !TAG_KEY.test(f.key)) throw new ProtocolInputError("tag key is malformed");
            if (f.values.length > 20) throw new ProtocolInputError("at most 20 values a filter");
            return {
              Key: f.key,
              Values: f.values.length === 0 ? undefined : f.values.map((v) => checkText(v, "tag value", { max: 256 })),
            };
          }),
          ResourcesPerPage: MAX_PER_PAGE,
          PaginationToken: checkToken(token, 2048),
        },
        struct({
          PaginationToken: opt(str({ maxLength: 2048 })),
          ResourceTagMappingList: opt(
            list(
              struct({
                ResourceARN: req(str({ pattern: ARN })),
                Tags: opt(
                  list(struct({ Key: req(str({ maxLength: 128 })), Value: req(str({ maxLength: 256 })) }), {
                    maxItems: 50,
                  }),
                ),
              }),
              { maxItems: 1000 },
            ),
          ),
        }),
      );
      return {
        items: (r.value.ResourceTagMappingList ?? []).map((m) => ({
          arn: m.ResourceARN,
          tags: (m.Tags ?? []).map((t) => ({ key: t.Key, value: t.Value })),
        })),
        // An empty token ends the listing, as AWS's own paginators treat it.
        next: r.value.PaginationToken === null || r.value.PaginationToken === "" ? null : r.value.PaginationToken,
      };
    },
  };
}
