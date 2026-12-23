import { jsonClient } from "../json.js";
import { list, map, opt, req, str, struct } from "../shape.js";
import { checkPattern, clientOptions, type ServiceOptions } from "./service.js";

// Cost Explorer (JSON 1.1, us-east-1 global endpoint): GetCostAndUsage scoped to one install's cost allocation tag
// over the last 30 days, grouped by SERVICE and USAGE_TYPE, to reconcile the footprint's list-price estimate.

const TARGET = "AWSInsightsIndexService";
const SERVICE = "ce";
const INSTALL_ID = /^[a-z2-7]{8}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

export interface CostExplorerClient {
  /** Billed unblended USD for this install tag in [start, end). A complete read with no tagged rows is zero. */
  billedForInstall(account: string, installId: string, start: string, end: string): Promise<number>;
}

const MetricValue = struct({ Amount: opt(str({ maxLength: 64 })), Unit: opt(str({ maxLength: 32 })) });
const Group = struct({
  Keys: opt(list(str({ maxLength: 256 }), { maxItems: 8 })),
  Metrics: opt(map(MetricValue, { maxEntries: 16 })),
});
const Period = struct({
  Groups: opt(list(Group, { maxItems: 5000 })),
  Total: opt(map(MetricValue, { maxEntries: 16 })),
});
const Output = struct({
  ResultsByTime: req(list(Period, { maxItems: 64 })),
  NextPageToken: opt(str({ maxLength: 4096 })),
});

export function costExplorerClient(opts: ServiceOptions): CostExplorerClient {
  const client = jsonClient({
    ...clientOptions(SERVICE, { ...opts, region: "us-east-1" }),
    version: "1.1",
    targetPrefix: TARGET,
  });
  return {
    async billedForInstall(account, installId, start, end) {
      checkPattern(account, /^[0-9]{12}$/, "account id");
      checkPattern(installId, INSTALL_ID, "install id");
      checkPattern(start, DAY, "start date");
      checkPattern(end, DAY, "end date");
      let total = 0;
      let token: string | undefined;
      for (let page = 0; page < 20; page++) {
        const res = await client.call(
          "GetCostAndUsage",
          {
            TimePeriod: { Start: start, End: end },
            Granularity: "MONTHLY",
            Metrics: ["UnblendedCost"],
            BillingViewArn: `arn:aws:billing::${account}:billingview/primary`,
            Filter: {
              And: [
                { Dimensions: { Key: "LINKED_ACCOUNT", Values: [account] } },
                { Tags: { Key: "wardensec:install", Values: [installId], MatchOptions: ["EQUALS"] } },
              ],
            },
            GroupBy: [
              { Type: "DIMENSION", Key: "SERVICE" },
              { Type: "DIMENSION", Key: "USAGE_TYPE" },
            ],
            ...(token === undefined ? {} : { NextPageToken: token }),
          },
          Output,
        );
        for (const period of res.value.ResultsByTime) {
          for (const group of period.Groups ?? []) {
            const raw = group.Metrics?.UnblendedCost?.Amount;
            const parsed = raw == null || raw.trim() === "" ? Number.NaN : Number(raw);
            const unit = group.Metrics?.UnblendedCost?.Unit;
            if (!Number.isFinite(parsed) || (unit != null && unit !== "USD"))
              throw new Error("The bill could not be read in full.");
            total += parsed;
          }
        }
        const next = res.value.NextPageToken;
        if (next === null || next === undefined || next === "") {
          if (!Number.isFinite(total) || Math.abs(total) > 1e9) throw new Error("The bill could not be read in full.");
          return Math.round(total * 100) / 100;
        }
        token = next;
      }
      throw new Error("The bill could not be read in full.");
    },
  };
}
