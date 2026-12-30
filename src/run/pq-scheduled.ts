import { cloudFrontInventoryClient } from "../awslite/svc/cloudfront-inventory.js";
import type { AlbListing, AlbReadOutcome } from "../collectors/aws/pq-alb.js";
import type { CloudFrontReads } from "../collectors/aws/pq-cloudfront.js";
import { ReceiptBuilder } from "../collectors/receipt.js";
import type { AccountId, KeyedHash, Region } from "../model/index.js";
import type { CollectorReceipt, ReadObservation } from "../model/receipt.js";
import type { ReadinessItem } from "../rules/posture/readiness.js";
import type { StepContext } from "./lifecycle.js";
import { inventoryReadOptions } from "./pq-alb-reads.js";
import { cloudFrontReadsFrom, collectCloudFrontSurfaces } from "./pq-cloudfront.js";
import type { ScheduledCloudFront } from "./pq-readiness-record.js";
import { failedReadReceipt } from "./scan-read.js";
import type { AccountPlan } from "./scope.js";

export function liveCloudFrontReads(ctx: StepContext, account: AccountId, region: Region): CloudFrontReads | null {
  const scope = ctx.broker.scope(account, region);
  if (!scope) return null;
  const binding = ctx.clients.lite(scope);
  return cloudFrontReadsFrom(cloudFrontInventoryClient(inventoryReadOptions(binding.options(region))), async () => {
    ctx.signal.throwIfAborted();
    if (ctx.deadline.remaining() <= 0) throw new Error("CloudFront collection deadline");
    await binding.ready();
  });
}

type CloudFrontRead = AlbListing<unknown> | { value: unknown } | { outcome: AlbReadOutcome };

// Observe each actual call once. The two TLS surfaces share list failures, and a missed parent
// also leaves some origin references unknown without a failed origin call.
function withReceipts(
  client: CloudFrontReads,
  gap: (api: string, error: unknown, failed: boolean) => void,
): CloudFrontReads {
  async function check<T extends CloudFrontRead>(api: string, read: () => Promise<T>): Promise<T> {
    let result: T;
    try {
      result = await read();
    } catch (error) {
      gap(api, error, true);
      throw error;
    }
    if ("value" in result || ("complete" in result && result.complete)) return result;
    const status = result.outcome?.status;
    const name =
      status === "access-denied" ? "AccessDenied" : status === "partial" ? "PaginationIncomplete" : "ReadFailed";
    const failed =
      api === "cloudfront:ListDistributions" && "items" in result && !result.items.length && status !== "partial";
    gap(api, { name }, failed);
    return result;
  }
  return {
    partition: client.partition,
    listDistributions: () => check("cloudfront:ListDistributions", () => client.listDistributions()),
    listDistributionTenants: () => check("cloudfront:ListDistributionTenants", () => client.listDistributionTenants()),
    listConnectionGroups: () => check("cloudfront:ListConnectionGroups", () => client.listConnectionGroups()),
    getDistribution: (id) => check("cloudfront:GetDistribution", () => client.getDistribution(id)),
    getOriginAccessControl: (id) => check("cloudfront:GetOriginAccessControl", () => client.getOriginAccessControl(id)),
    getVpcOrigin: (id) => check("cloudfront:GetVpcOrigin", () => client.getVpcOrigin(id)),
  };
}

export async function scheduledCloudFront(
  accounts: readonly Pick<AccountPlan, "account" | "status" | "error_code">[],
  timestamp: string,
  keyed: (resource: string) => KeyedHash,
  reads: (account: AccountId) => CloudFrontReads | null,
  roleOf: (account: AccountId) => string | null = () => null,
): Promise<ScheduledCloudFront & { receipts: CollectorReceipt[] }> {
  const items: ReadinessItem[] = [];
  const receipts: CollectorReceipt[] = [];
  let complete = accounts.length > 0;
  for (const { account, status, error_code } of accounts) {
    const scope = { account, region: "global" };
    const receipt = new ReceiptBuilder("cloudfront", scope);
    const observations = new Map<string, ReadObservation>();
    function gap(api: string, error: unknown, failed: boolean) {
      const failure = failedReadReceipt("cloudfront", scope, api, error, { role: roleOf(account) });
      const reason = failure.reason ?? "ReadFailed";
      for (const issue of failure.errors) receipt.error(issue.api, issue.code, issue.cause);
      for (const read of failure.read_observations ?? []) {
        if (!observations.has(read.subject) || reason === "AccessDenied") observations.set(read.subject, read);
      }
      if (reason === "AccessDenied") receipt.deniedAction(api);
      receipt.undrained();
      if (failed) receipt.fail(reason);
      else receipt.partial(reason);
    }
    try {
      const client = status === "OK" ? reads(account) : null;
      if (!client) {
        gap("sts:AssumeRole", { name: error_code ?? "SessionUnavailable" }, true);
        continue;
      }
      const report = await collectCloudFrontSurfaces(account, timestamp, withReceipts(client, gap));
      if (
        report.outcomes.some((o) => !["covered", "not-applicable", "visible-but-algorithm-unknown"].includes(o.status))
      )
        complete = false;
      for (const v of report.cloudFrontViewers) {
        const policy = v.policy && /^(?:SSLv3|TLSv1(?:\.[123])?(?:_\d{4})?)$/.test(v.policy) ? v.policy : null;
        items.push({
          rule: "pq-cloudfront-viewer",
          resource: keyed(JSON.stringify(["cloudfront", account, v.id])),
          status: policy ? "observed" : "unavailable",
          algorithm: policy ?? "unknown",
          detail: `${v.configurationScope}, ${v.certificateSource} certificate`,
          remedy: policy
            ? "Check viewer handshakes for the negotiated key exchange. The policy alone does not establish it."
            : "Verify the effective viewer policy and certificate on the deployed distribution.",
        });
      }
      for (const o of report.cloudFrontOrigins) {
        items.push({
          rule: "pq-cloudfront-origin",
          resource: keyed(JSON.stringify(["cloudfront", account, o.distributionId, o.id])),
          status: o.transport === "unknown" ? "unavailable" : "observed",
          algorithm: [o.transport, ...new Set(o.protocols)].join(", "),
          detail: o.configurationScope,
          remedy:
            o.transport === "TLS"
              ? "Check origin handshakes for the negotiated key exchange. Protocol versions alone do not establish it."
              : "Verify the origin policy and require HTTPS on every route before assessing key exchange.",
        });
      }
    } catch (error) {
      if (!receipt.isFailed) gap("scan:Collect", error, true);
    } finally {
      if (observations.size) {
        complete = false;
        receipts.push({ ...receipt.finish(), read_observations: [...observations.values()] });
      }
    }
  }
  return { items, coverage: complete ? "complete" : "partial", receipts };
}
