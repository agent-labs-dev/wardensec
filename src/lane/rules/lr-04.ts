// LR-04 (critical): mint fan-out per lineage.

import type { TrailEvent } from "../event.js";
import type { LaneWindow } from "../window.js";
import {
  hit,
  IAM_NAME,
  type LaneHit,
  type LaneRuleContext,
  MINUTE,
  principalOf,
  succeeded,
  timeOf,
} from "./lr-shared.js";

export const LR04_SPAN_MS = 10 * MINUTE;
export const LR04_THRESHOLD = 3;
const KEY_ID = /^(AKIA|ASIA)[A-Z0-9]{16}$/;

const MINTS: ReadonlySet<string> = new Set(["CreateUser", "CreateRole", "CreateAccessKey", "CreateLoginProfile"]);
const ASSUMES: ReadonlySet<string> = new Set(["AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML"]);

/** The lineage root of the caller: through its access key when that key was minted in the window, else its principal. */
export function lineageOf(e: TrailEvent, w: LaneWindow): string | null {
  const k = e.userIdentity.accessKeyId;
  if (k !== null && w.linked(`key:${k}`)) return w.rootOf(`key:${k}`);
  const p = principalOf(e);
  return p === null ? null : w.rootOf(p);
}

function childOf(e: TrailEvent): string | null {
  const rp = e.requestParameters;
  switch (e.eventName) {
    case "CreateUser":
    case "CreateLoginProfile": {
      const n = rp?.shaped(IAM_NAME, "userName") ?? null;
      return n === null ? principalOf(e) : `user:${e.account}:${n}`;
    }
    case "CreateRole": {
      const n = rp?.shaped(IAM_NAME, "roleName") ?? null;
      return n === null ? null : `role:${e.account}:${n}`;
    }
    case "CreateAccessKey": {
      const k = e.responseElements?.shaped(KEY_ID, "accessKey", "accessKeyId") ?? null;
      return k === null ? null : `key:${k}`;
    }
    default: {
      const k = e.responseElements?.shaped(KEY_ID, "credentials", "accessKeyId") ?? null;
      return k === null ? null : `key:${k}`;
    }
  }
}

export function lr04(e: TrailEvent, w: LaneWindow, ctx: LaneRuleContext): readonly LaneHit[] {
  if (!succeeded(e)) return [];
  const mint = e.eventSource === "iam.amazonaws.com" && MINTS.has(e.eventName);
  const assume = e.eventSource === "sts.amazonaws.com" && ASSUMES.has(e.eventName);
  if (!mint && !assume) return [];
  const root = lineageOf(e, w);
  if (root === null) return [];
  const t = timeOf(e, ctx);
  const child = childOf(e);
  if (child !== null) w.link(child, root, t);
  if (!mint) return [];
  const bucket = `mint:${root}`;
  w.add(bucket, e.eventId, t);
  return w.burst(bucket, t, LR04_SPAN_MS) >= LR04_THRESHOLD ? [hit("LR-04", "critical", e, "lineage_fanout")] : [];
}
