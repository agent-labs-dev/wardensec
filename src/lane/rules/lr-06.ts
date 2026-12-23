// LR-06 (high): exposure.

import type { Json } from "../../authority/kernel/strictjson.js";
import type { TrailEvent } from "../event.js";
import { bucketVerdict } from "./lr-policy.js";
import { ACCOUNT, hit, type LaneHit, type LaneReason, type LaneRuleContext, succeeded } from "./lr-shared.js";

type Obj = { readonly [k: string]: Json };
const isObj = (v: Json | undefined): v is Obj =>
  v !== undefined && v !== null && typeof v === "object" && !Array.isArray(v);
const own = (o: Obj, k: string): Json | undefined => (Object.hasOwn(o, k) ? o[k] : undefined);

/** An account-or-group grantee is outside: `all`, or an account not in the estate. Unreadable grantees count. */
function outside(v: Json | undefined, estate: ReadonlySet<string>): boolean {
  if (v === undefined || v === null) return false;
  if (typeof v !== "string") return true;
  if (v.toLowerCase() === "all") return true;
  return !(ACCOUNT.test(v) && estate.has(v));
}

// EC2's `{add: {items: [{userId} | {group}]}}` permission edits.
function ec2Shared(perm: Json | undefined, estate: ReadonlySet<string>): boolean {
  if (!isObj(perm)) return false;
  const add = own(perm, "add");
  if (!isObj(add)) return false;
  const items = own(add, "items");
  if (!Array.isArray(items)) return false;
  return (items as readonly Json[]).some(
    (i) => !isObj(i) || outside(own(i, "userId"), estate) || outside(own(i, "group"), estate),
  );
}

// Shortcut grants live beside the attribute, outside the nested permission edit.
function shortcutShared(e: TrailEvent, snapshot: boolean, estate: ReadonlySet<string>): boolean {
  const rp = e.requestParameters;
  if (!rp?.shaped(/^add$/i, "operationType")) return false;
  const attribute = rp.structure(snapshot ? "attributeType" : "attribute") ?? rp.structure("attribute");
  if (
    typeof attribute !== "string" ||
    attribute.toLowerCase() !== (snapshot ? "createvolumepermission" : "launchpermission")
  )
    return false;
  return ["userIds", snapshot ? "groupNames" : "userGroups"].some((field) => {
    const values = rp.structure(field);
    return Array.isArray(values) ? values.some((v) => outside(v, estate)) : outside(values, estate);
  });
}

const PUBLIC_GROUP = /acs\.amazonaws\.com\/groups\/global\/(AllUsers|AuthenticatedUsers)/;
const PUBLIC_CANNED = /^(public-read|public-read-write|authenticated-read)$/;

// Any string or key in a bounded walk that satisfies `pred`.
function anyString(v: Json | undefined, pred: (s: string) => boolean, budget = { n: 4096 }): boolean {
  if (budget.n-- <= 0 || v === undefined || v === null) return false;
  if (typeof v === "string") return pred(v);
  if (Array.isArray(v)) return (v as readonly Json[]).some((x) => anyString(x, pred, budget));
  if (typeof v === "object") {
    return Object.keys(v).some((k) => pred(k) || anyString((v as Obj)[k], pred, budget));
  }
  return false;
}

// A public access block put with any of its four switches off.
function loosened(cfg: Json | undefined): boolean {
  if (!isObj(cfg)) return true;
  for (const k of ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]) {
    const v = own(cfg, k);
    if (v !== true && v !== "true") return true;
  }
  return false;
}

export function lr06(e: TrailEvent, ctx: LaneRuleContext): readonly LaneHit[] {
  if (!succeeded(e)) return [];
  const rp = e.requestParameters;
  const estate = ctx.estateAccounts;
  const found = (reason: LaneReason<"LR-06">): readonly LaneHit[] => [hit("LR-06", "high", e, reason)];
  const n = e.eventName;
  if (e.eventSource === "s3.amazonaws.com") {
    const verify = () => found("policy_or_block_change_requiring_verification");
    if (n === "DeleteBucketPublicAccessBlock" || n === "DeleteAccountPublicAccessBlock") return verify();
    if (n === "PutBucketPublicAccessBlock" || n === "PutAccountPublicAccessBlock") {
      return loosened(rp?.structure("PublicAccessBlockConfiguration")) ? verify() : [];
    }
    if (n === "PutBucketPolicy") {
      const verdict = bucketVerdict(rp?.structure("bucketPolicy"), estate);
      if (verdict === "inside") return [];
      return verdict === "public" ? found("bucket_opened") : verify();
    }
  }
  if (rp === null) return [];
  switch (e.eventSource) {
    case "ec2.amazonaws.com":
      if (
        n === "ModifySnapshotAttribute" &&
        (ec2Shared(rp.structure("createVolumePermission"), estate) || shortcutShared(e, true, estate))
      ) {
        return found("snapshot_shared");
      }
      if (
        n === "ModifyImageAttribute" &&
        (ec2Shared(rp.structure("launchPermission"), estate) || shortcutShared(e, false, estate))
      ) {
        return found("image_shared");
      }
      return [];
    case "rds.amazonaws.com": {
      if (n !== "ModifyDBSnapshotAttribute" && n !== "ModifyDBClusterSnapshotAttribute") return [];
      if (rp.shaped(/^restore$/i, "attributeName") === null) return [];
      const add = rp.structure("valuesToAdd");
      const values = Array.isArray(add) ? (add as readonly Json[]) : add === undefined ? [] : [add];
      return values.some((v) => outside(v, estate)) ? found("rds_snapshot_shared") : [];
    }
    case "s3.amazonaws.com":
      if (n === "PutBucketAcl" || n === "CreateBucket") {
        const canned = rp.shaped(PUBLIC_CANNED, "x-amz-acl") ?? null;
        const grants = anyString(rp.structure("AccessControlPolicy"), (s) => PUBLIC_GROUP.test(s));
        return canned !== null || grants ? found("bucket_opened") : [];
      }
      return [];
    case "lambda.amazonaws.com":
      if (/^(Create|Update)FunctionUrlConfig/.test(n)) {
        return rp.shaped(/^NONE$/, "authType") !== null ? found("function_url_open") : [];
      }
      if (/^AddPermission/.test(n)) {
        const anyone = rp.shaped(/^\*$/, "principal") !== null;
        const noAuth = rp.shaped(/^NONE$/, "functionUrlAuthType") !== null;
        return anyone && noAuth ? found("function_url_open") : [];
      }
      return [];
    default:
      return [];
  }
}
