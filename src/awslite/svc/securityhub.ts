import type { JsonObjectInput } from "../json.js";
import { ProtocolInputError } from "../protocol.js";
import { restJsonClient } from "../restjson.js";
import { int, list, opt, req, str, struct } from "../shape.js";
import { clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

const BATCH = 100;
const response = struct({
  SuccessCount: req(int()),
  FailedCount: req(int()),
  FailedFindings: opt(
    list(struct({ Id: req(str({ maxLength: 512 })), ErrorCode: req(str({ maxLength: 128 })) }), { maxItems: BATCH }),
  ),
});

export function securityHubClient(options: ServiceOptions) {
  const client = restJsonClient(clientOptions("securityhub", options));
  return {
    async batchImportFindings(findings: readonly (JsonObjectInput & { Id: string })[]) {
      const ids = new Set(findings.map((f) => f.Id));
      if (!ids.size || ids.size > BATCH || ids.size !== findings.length)
        throw new ProtocolInputError("Expected 1 to 100 distinct findings");
      const reply = await client.call(
        "BatchImportFindings",
        { method: "POST", path: "/findings/import", body: { Findings: findings } },
        response,
      );
      const { FailedFindings, FailedCount, SuccessCount } = reply.value;
      const failed = FailedFindings ?? [];
      if (
        FailedCount !== failed.length ||
        SuccessCount !== ids.size - FailedCount ||
        !failed.every(({ Id, ErrorCode }) => ErrorCode && ids.delete(Id))
      )
        throw malformedAnswer("securityhub", "BatchImportFindings", reply);
      return SuccessCount;
    },
  };
}
