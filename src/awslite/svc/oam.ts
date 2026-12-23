import { restJsonClient } from "../restjson.js";
import { list, opt, req, str, struct } from "../shape.js";
import { checkPattern, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

const identifier = /^[a-zA-Z0-9][a-zA-Z0-9_:.\-/]{0,2047}$/;
const arn = str({ pattern: identifier });
const types = list(str({ maxLength: 128 }), { maxItems: 32 });
const link = struct({ Arn: req(arn), ResourceTypes: req(types) });
const configuration = struct({
  MetricConfiguration: opt(struct({ Filter: opt(str({ maxLength: 2048 })) })),
});

export function oamClient(options: ServiceOptions, ready: () => Promise<void>) {
  const client = restJsonClient(clientOptions("oam", options));
  return {
    async listLinks({ nextToken }: { nextToken?: string }) {
      await ready();
      const { value } = await client.call(
        "ListLinks",
        { method: "POST", path: "/ListLinks", body: { MaxResults: 5, NextToken: checkToken(nextToken ?? null) } },
        struct({ Items: req(list(link, { maxItems: 5 })), NextToken: opt(str({ maxLength: 8192 })) }),
      );
      return { Items: value.Items, NextToken: value.NextToken ?? undefined };
    },
    async getLink({ arn: id }: { arn: string }) {
      await ready();
      const result = await client.call(
        "GetLink",
        {
          method: "POST",
          path: "/GetLink",
          body: { Identifier: checkPattern(id, identifier, "link"), IncludeTags: false },
        },
        struct({ Arn: req(arn), ResourceTypes: req(types), LinkConfiguration: opt(configuration) }),
      );
      if (result.value.Arn !== id || !result.value.ResourceTypes.includes("AWS::CloudWatch::Metric"))
        throw malformedAnswer("oam", "GetLink", result);
      const filter = result.value.LinkConfiguration?.MetricConfiguration?.Filter;
      return {
        ResourceTypes: result.value.ResourceTypes,
        ...(filter == null ? {} : { LinkConfiguration: { MetricConfiguration: { Filter: filter } } }),
      };
    },
  };
}
