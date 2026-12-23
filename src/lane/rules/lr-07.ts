// LR-07 (high): compute burst.

import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";
import { hit, type LaneHit, type LaneRuleContext, MINUTE, principalOf, succeeded, timeOf } from "./lr-shared.js";

export const LR07_SPAN_MS = 10 * MINUTE;
export const LR07_MAX_INSTANCES = 20;
export const LR07_REGIONS = 3;
const INSTANCE_TYPE = /^([a-z]+)(\d+)[a-z-]*\.[a-z0-9-]+$/;
// Accelerated families: NVIDIA and AMD GPUs, Inferentia, Trainium, Gaudi, FPGAs, video transcoders.
const GPU_FAMILIES: ReadonlySet<string> = new Set(["p", "g", "gr", "inf", "trn", "dl", "f", "vt"]);

function accelerated(type: unknown): boolean {
  const family = typeof type === "string" ? INSTANCE_TYPE.exec(type)?.[1] : undefined;
  return family !== undefined && GPU_FAMILIES.has(family);
}

function count(e: TrailEvent): number {
  const launched = e.responseElements?.structure("instancesSet", "items");
  if (Array.isArray(launched) && launched.length > 0) return Math.min(launched.length, 100_000);
  const items = e.requestParameters?.structure("instancesSet", "items");
  if (Array.isArray(items)) {
    let n = 0;
    for (const i of items as readonly unknown[]) {
      const max =
        i !== null && typeof i === "object" && !Array.isArray(i) ? (i as Record<string, unknown>).maxCount : 1;
      n += typeof max === "number" && Number.isSafeInteger(max) && max > 0 ? max : 1;
    }
    return Math.min(Math.max(n, 1), 100_000);
  }
  return 1;
}

export function lr07(e: TrailEvent, w: LaneWindow, ctx: LaneRuleContext): readonly LaneHit[] {
  if (!succeeded(e) || e.eventName !== "RunInstances" || e.eventSource !== "ec2.amazonaws.com") return [];
  const p = principalOf(e);
  const t = timeOf(e, ctx);
  const launched = e.responseElements?.structure("instancesSet", "items");
  const gpu =
    accelerated(e.requestParameters?.structure("instanceType")) ||
    (Array.isArray(launched) &&
      launched.some(
        (i: unknown) => i !== null && typeof i === "object" && "instanceType" in i && accelerated(i.instanceType),
      ));
  if (p === null) return gpu ? [hit("LR-07", "high", e, "gpu_family")] : [];
  w.add(`run:${p}`, e.eventId, t, count(e));
  w.add(`runreg:${p}`, e.awsRegion ?? e.region, t);
  if (gpu) return [hit("LR-07", "high", e, "gpu_family")];
  if (w.burst(`run:${p}`, t, LR07_SPAN_MS) > LR07_MAX_INSTANCES) return [hit("LR-07", "high", e, "instance_count")];
  if (w.burst(`runreg:${p}`, t, LR07_SPAN_MS) >= LR07_REGIONS) return [hit("LR-07", "high", e, "region_spread")];
  return [];
}
