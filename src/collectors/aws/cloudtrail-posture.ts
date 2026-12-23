import {
  type CloudTrailClient,
  DescribeTrailsCommand,
  GetEventSelectorsCommand,
  GetTrailStatusCommand,
} from "@aws-sdk/client-cloudtrail";
import { z } from "zod";
import type { ControlResult } from "../../model/control.js";
import type { ApiName, IsoDateTime, Region } from "../../model/primitives.js";
import { type C9Trail, evalC9 } from "../controls.js";
import { ReceiptBuilder } from "../receipt.js";
import { withoutMetadata } from "./json.js";
import { absorbSingle, callOnce, type PageEnvelope, type RequestParams, rawPage } from "./paginate.js";
import { deliveryFault } from "./trail-status.js";
import type { CollectorDeps, CollectorResult, PageSink, ScopeContext } from "./types.js";

// cloudtrail-posture collector (catalog): DescribeTrails, GetTrailStatus, GetEventSelectors per account × region; a
// member account sees organization trails only when shadow trails are included. With them, a multi-region trail is
// listed in every Region, and GetTrailStatus answers for the Region it is called in: delivery times there are that
// Region's own, and a Region with nothing to deliver delivers nothing.

const Trail = z.looseObject({
  Name: z.string().optional(),
  TrailARN: z.string().optional(),
  HomeRegion: z.string().optional(),
  IsMultiRegionTrail: z.boolean().optional(),
  IsOrganizationTrail: z.boolean().optional(),
  IncludeGlobalServiceEvents: z.boolean().optional(),
  LogFileValidationEnabled: z.boolean().optional(),
  CloudWatchLogsLogGroupArn: z.string().optional(),
  KmsKeyId: z.string().optional(),
  S3BucketName: z.string().optional(),
});
type Trail = z.infer<typeof Trail>;
const DescribeTrails = z.looseObject({ trailList: z.array(Trail).optional() });
const TrailStatus = z.looseObject({
  IsLogging: z.boolean().optional(),
  LatestDeliveryTime: z.date().optional(),
  LatestCloudWatchLogsDeliveryTime: z.date().optional(),
  LatestCloudWatchLogsDeliveryError: z.string().optional(),
  StartLoggingTime: z.date().optional(),
});
const EventSelectors = z.looseObject({
  EventSelectors: z.array(z.looseObject({})).optional(),
  AdvancedEventSelectors: z.array(z.looseObject({})).optional(),
});

export interface TrailSummary {
  trail_arn: string;
  home_region: string | null;
  is_multi_region: boolean;
  is_organization_trail: boolean;
  log_file_validation: boolean;
  log_group_arn: string | null;
  kms_key_id: string | null;
  s3_bucket: string | null;
  is_logging: boolean | null;
  latest_delivery_time: IsoDateTime | null;
  latest_cwlogs_delivery_time: IsoDateTime | null;
  cwlogs_error?: boolean;
  logging_since?: IsoDateTime | null;
  has_event_selectors: boolean | null;
  /** This Region's status recorded a delivery or notification error, or a last attempt that did not succeed. */
  delivery_fault?: boolean | null;
  /** Whether this trail's readback covers management reads without service or event-name filters. */
  read_management?: boolean;
  write_management?: boolean;
  object_data?: boolean;
  includes_global_service_events?: boolean;
}

export interface PostureResult extends CollectorResult {
  trails: TrailSummary[];
  c9: ControlResult;
}

export interface PostureOptions {
  now?: IsoDateTime;
}

function iso(d: Date | undefined): IsoDateTime | null {
  return d === undefined ? null : d.toISOString();
}

export async function collectCloudTrailPosture(
  ctx: ScopeContext,
  deps: CollectorDeps,
  sink: PageSink,
  opts: PostureOptions = {},
): Promise<PostureResult> {
  if (ctx.region === "global") throw new RangeError("cloudtrail-posture runs per region, never on the global scope");
  const region: Region = ctx.region;
  const client: CloudTrailClient = deps.clients.cloudtrail(ctx.account, region);
  const receipt = new ReceiptBuilder("cloudtrail-posture", { account: ctx.account, region }, ctx.clock);
  const bucket = `cloudtrail/${ctx.account}/${region}`;
  const now = opts.now ?? new Date(ctx.clock.now()).toISOString();
  const pageNo = new Map<ApiName, number>();
  const emit = async <O>(api: ApiName, request: RequestParams, env: PageEnvelope<O>): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    await sink(rawPage("cloudtrail-posture", ctx, { api, request }, { ...env, page: n }));
  };
  const trails: TrailSummary[] = [];

  const describeRequest: RequestParams = { includeShadowTrails: true };
  const described = await callOnce(ctx, receipt, {
    api: "cloudtrail:DescribeTrails",
    bucket,
    request: describeRequest,
    send: async () => DescribeTrails.parse(await client.send(new DescribeTrailsCommand(describeRequest))),
    items: (o) => o.trailList?.length ?? 0,
  });
  if (!described.ok) {
    absorbSingle(receipt, described, { primary: true, action: "cloudtrail:DescribeTrails" });
    const c9 = evalC9({ account: ctx.account, region, now, trails: [] });
    return { receipt: receipt.finish(), trails, c9 };
  }
  await emit("cloudtrail:DescribeTrails", describeRequest, described.env);

  for (const t of described.env.out.trailList ?? []) {
    if (t.TrailARN === undefined) continue;
    const summary = summaryOf(t);
    trails.push(summary);
    if (ctx.budget.api_calls.remaining === 0) {
      receipt.partial("BudgetExhausted");
      receipt.undrained();
      break;
    }
    const status = await callOnce(ctx, receipt, {
      api: "cloudtrail:GetTrailStatus",
      bucket,
      request: {},
      send: async () => TrailStatus.parse(await client.send(new GetTrailStatusCommand({ Name: t.TrailARN }))),
      body: (o) => ({ ...withoutMetadata(o), TrailARN: t.TrailARN }),
    });
    if (status.ok) {
      summary.is_logging = status.env.out.IsLogging ?? null;
      summary.latest_delivery_time = iso(status.env.out.LatestDeliveryTime);
      summary.latest_cwlogs_delivery_time = iso(status.env.out.LatestCloudWatchLogsDeliveryTime);
      summary.cwlogs_error = !!status.env.out.LatestCloudWatchLogsDeliveryError?.trim();
      summary.logging_since = iso(status.env.out.StartLoggingTime);
      summary.delivery_fault = deliveryFault(status.env.out);
      await emit("cloudtrail:GetTrailStatus", {}, status.env);
    } else {
      absorbSingle(receipt, status, { action: "cloudtrail:GetTrailStatus" });
    }
    const selectors = await callOnce(ctx, receipt, {
      api: "cloudtrail:GetEventSelectors",
      bucket,
      request: {},
      send: async () =>
        EventSelectors.parse(await client.send(new GetEventSelectorsCommand({ TrailName: t.TrailARN }))),
      items: (o) => (o.EventSelectors?.length ?? 0) + (o.AdvancedEventSelectors?.length ?? 0),
      body: (o) => ({ ...withoutMetadata(o), TrailARN: t.TrailARN }),
    });
    if (selectors.ok) {
      summary.has_event_selectors =
        (selectors.env.out.EventSelectors?.length ?? 0) + (selectors.env.out.AdvancedEventSelectors?.length ?? 0) > 0;
      summary.read_management = coversManagement(selectors.env.out, true);
      summary.write_management = coversManagement(selectors.env.out, false);
      summary.object_data = coversObjectData(selectors.env.out);
      await emit("cloudtrail:GetEventSelectors", {}, selectors.env);
    } else {
      absorbSingle(receipt, selectors, { action: "cloudtrail:GetEventSelectors" });
    }
  }

  // delivery within 60 min, else PARTIAL(DeliveryLag). Trails whose status was denied count as undelivered. A copy of a
  // trail homed elsewhere is judged only when its status recorded a fault: its home Region carries the trail's own lag.
  const c9Trails: C9Trail[] = trails.map((t) => ({
    is_logging: t.is_logging === true,
    latest_delivery_time: t.latest_delivery_time,
    home: t.home_region === null || t.home_region === region,
    fault: t.delivery_fault === true,
  }));
  const c9 = evalC9({ account: ctx.account, region, now, trails: c9Trails });
  receipt.control(c9, "DeliveryLag");
  return { receipt: receipt.finish(), trails, c9 };
}

function summaryOf(t: Trail): TrailSummary {
  return {
    trail_arn: t.TrailARN ?? "",
    home_region: t.HomeRegion ?? null,
    is_multi_region: t.IsMultiRegionTrail === true,
    is_organization_trail: t.IsOrganizationTrail === true,
    ...(t.IncludeGlobalServiceEvents === undefined
      ? {}
      : { includes_global_service_events: t.IncludeGlobalServiceEvents }),
    log_file_validation: t.LogFileValidationEnabled === true,
    log_group_arn: t.CloudWatchLogsLogGroupArn ?? null,
    kms_key_id: t.KmsKeyId ?? null,
    s3_bucket: t.S3BucketName ?? null,
    is_logging: null,
    latest_delivery_time: null,
    latest_cwlogs_delivery_time: null,
    has_event_selectors: null,
  };
}

// A bucket prefix, name filter, or read-only selector cannot vouch for the object family.
export function coversObjectData(selectors: z.infer<typeof EventSelectors>): boolean {
  const resource = z.looseObject({ Type: z.literal("AWS::S3::Object"), Values: z.array(z.string()) });
  if (
    selectors.EventSelectors?.some(
      (s) =>
        s.ReadWriteType === "All" &&
        Array.isArray(s.DataResources) &&
        s.DataResources.some((r) => resource.safeParse(r).data?.Values.includes("arn:aws:s3:::")),
    )
  )
    return true;
  const fields = z.array(z.strictObject({ Field: z.string(), Equals: z.array(z.string()) }));
  return (
    selectors.AdvancedEventSelectors?.some((s) => {
      const list = fields.safeParse(s.FieldSelectors).data;
      return (
        list?.length === 2 &&
        list.some((f) => f.Field === "eventCategory" && f.Equals.includes("Data")) &&
        list.some((f) => f.Field === "resources.type" && f.Equals.includes("AWS::S3::Object"))
      );
    }) === true
  );
}

// Count only unambiguous selectors. Narrower or unfamiliar selectors leave the route unproven.
function coversManagement(selectors: z.infer<typeof EventSelectors>, reads: boolean): boolean {
  if (
    selectors.EventSelectors?.some(
      (s) =>
        s.IncludeManagementEvents === true &&
        (s.ReadWriteType === "All" || s.ReadWriteType === (reads ? "ReadOnly" : "WriteOnly")) &&
        (s.ExcludeManagementEventSources === undefined ||
          (Array.isArray(s.ExcludeManagementEventSources) && s.ExcludeManagementEventSources.length === 0)),
    )
  )
    return true;

  const fields = z.array(z.strictObject({ Field: z.string(), Equals: z.array(z.string()) }));
  return (
    selectors.AdvancedEventSelectors?.some((s) => {
      const parsed = fields.safeParse(s.FieldSelectors);
      if (!parsed.success) return false;
      const categories = parsed.data.filter((f) => f.Field === "eventCategory");
      return (
        categories.length === 1 &&
        categories[0]?.Equals.includes("Management") === true &&
        parsed.data.every(
          (f) => f.Field === "eventCategory" || (f.Field === "readOnly" && f.Equals.includes(String(reads))),
        )
      );
    }) === true
  );
}
