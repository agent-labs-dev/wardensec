// Snapshot and image unshare: rows `aws.ec2.snapshot.unshare` and `aws.ec2.image.unshare`, which never re-share by
// themselves.
//
// - **Outside.** A share entry is outside when it names an account outside the estate, the `all` group, or (an image
//   only) an organisation other than the estate's, or a unit of one. Entries naming the estate's own accounts, its own
//   organisation or its units are inside and stay.
// - **Tag first, then remove exactly what was outside.** The hold tag `wardensec-unshared` goes on first; the hand
//   records the live share list and the outside part of it on the first intent, and the one Modify call removes
//   exactly that part. A dry run sends the same call with DryRun (EC2's own `DryRunOperation`).
// - **CloudTrail, exactly.** The request parameters must name the snapshot or image, the one attribute, and a change of
//   exactly the recorded outside entries (`remove` for the unshare, `add` for the re-share), and nothing else.
// - **The box's end never re-shares.** At the end of the time box the act removes only its own tag and leaves the share
//   removed, as the keeper task "Warden removed this share on ‹date›; re-share yourself if it was intended"
//   (the exception to Principle 4's auto-expiry). Re-sharing early is a keeper's signed, critical revert
//   (the judge's early-revert class); no revert Defend starts by itself re-shares (revert.ts, table.ts `signed_only`).
//
// Nothing here reads a name or a description: every value is an account id, a fixed group, an organisation ARN or a
// fixed word.

import type { Json } from "../../authority/kernel/strictjson.js";

type Obj = { readonly [key: string]: Json };

/** One share entry, as EC2 answers it: exactly one member. */
export type ShareEntry =
  | { readonly userId: string }
  | { readonly group: "all" }
  | { readonly organizationArn: string }
  | { readonly organizationalUnitArn: string };

export type ShareKind = "snapshot" | "image";

/** What decides inside from outside: the estate's accounts and, when it has one, its organisation's id. */
export interface ShareEstate {
  readonly accounts: ReadonlySet<string>;
  readonly organization_id: string | null;
}

/** The hold tag every unshare sets first and removes last. */
export const UNSHARE_TAG = "wardensec-unshared";
/** The keeper task the box's end leaves. */
export const RESHARE_TASK = "reshare_yourself";

const ACCOUNT = /^\d{12}$/;
const ORG = /^arn:aws(-[a-z]+)*:organizations::\d{12}:organization\/(o-[a-z0-9]{10,32})$/;
const OU = /^arn:aws(-[a-z]+)*:organizations::\d{12}:ou\/(o-[a-z0-9]{10,32})\/ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}$/;

/** The attribute each kind's share lives in, and the Modify call that changes it. */
export const SHARE_ATTRIBUTE: Readonly<Record<ShareKind, string>> = Object.freeze({
  snapshot: "createVolumePermission",
  image: "launchPermission",
});

/** One entry read back from JSON (a recorded prior, a CloudTrail item); null when it is not exactly one known member. */
export function readShare(v: Json | undefined, kind: ShareKind): ShareEntry | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Obj;
  const keys = Object.keys(o);
  if (keys.length !== 1) return null;
  const x = o[keys[0] as string];
  if (typeof x !== "string") return null;
  switch (keys[0]) {
    case "userId":
      return ACCOUNT.test(x) ? { userId: x } : null;
    case "group":
      return x === "all" ? { group: "all" } : null;
    case "organizationArn":
      return kind === "image" && ORG.test(x) ? { organizationArn: x } : null;
    case "organizationalUnitArn":
      return kind === "image" && OU.test(x) ? { organizationalUnitArn: x } : null;
    default:
      return null;
  }
}

/** A list read back from JSON; null when any entry is not one, or one repeats. */
export function readShares(v: Json | undefined, kind: ShareKind): ShareEntry[] | null {
  if (!Array.isArray(v) || v.length > 1000) return null;
  const out: ShareEntry[] = [];
  for (const x of v) {
    const e = readShare(x, kind);
    if (e === null) return null;
    out.push(e);
  }
  return new Set(out.map(shareKey)).size === out.length ? out : null;
}

/** One entry's comparable key. */
export function shareKey(e: ShareEntry): string {
  if ("userId" in e) return `account:${e.userId}`;
  if ("group" in e) return "group:all";
  if ("organizationArn" in e) return `org:${e.organizationArn}`;
  return `ou:${e.organizationalUnitArn}`;
}

/** Entries in a fixed order, so the same set always has one text. */
export function sortShares(xs: readonly ShareEntry[]): ShareEntry[] {
  return [...xs].sort((a, b) => (shareKey(a) < shareKey(b) ? -1 : shareKey(a) > shareKey(b) ? 1 : 0));
}

/** Whether one entry is outside the estate. */
export function isOutside(e: ShareEntry, estate: ShareEstate): boolean {
  if ("userId" in e) return !estate.accounts.has(e.userId);
  if ("group" in e) return true;
  const arn = "organizationArn" in e ? e.organizationArn : e.organizationalUnitArn;
  const org = ("organizationArn" in e ? ORG : OU).exec(arn)?.[2] ?? null;
  return estate.organization_id === null || org !== estate.organization_id;
}

/** The outside part of a share list, sorted. */
export function outsideOf(shares: readonly ShareEntry[], estate: ShareEstate): ShareEntry[] {
  return sortShares(shares.filter((e) => isOutside(e, estate)));
}

/** Whether any of `removed` is in the live list. */
export function anyPresent(live: readonly ShareEntry[], removed: readonly ShareEntry[]): boolean {
  const have = new Set(live.map(shareKey));
  return removed.some((e) => have.has(shareKey(e)));
}

/** Whether every one of `removed` is in the live list. */
export function allPresent(live: readonly ShareEntry[], removed: readonly ShareEntry[]): boolean {
  const have = new Set(live.map(shareKey));
  return removed.every((e) => have.has(shareKey(e)));
}

/** The kind an op works on, or null for an op that is not an unshare op. */
export function shareKindOf(op: string): ShareKind | null {
  const m = /^(tag|unshare|reshare|untag)_(snapshot|image)$/.exec(op);
  return m === null ? null : (m[2] as ShareKind);
}

const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * Whether one ModifySnapshotAttribute or ModifyImageAttribute event's request parameters are exactly the call: the one
 * target, the one attribute, and a change of exactly the recorded outside entries, `remove` for the unshare and `add`
 * for the re-share, with nothing else changed. A legacy `userId`/`group` list beside the structure is a deviation.
 */
export function shareChangeConforms(
  op: string,
  p: ReadonlyMap<string, Json>,
  resource_arn: string,
  recorded_prior: Json | undefined,
): boolean {
  const kind = shareKindOf(op);
  if (kind === null || !/^(unshare|reshare)_/.test(op)) return false;
  const id = resource_arn.slice(resource_arn.lastIndexOf("/") + 1);
  const idKey = kind === "snapshot" ? "snapshotId" : "imageId";
  const attr = SHARE_ATTRIBUTE[kind];
  const allowed = new Set([idKey, attr, "attributeType", "dryRun"]);
  if (kind === "image") allowed.add("attribute");
  if ([...p.keys()].some((k) => !allowed.has(k))) return false;
  if (p.get(idKey) !== id) return false;
  for (const field of ["attributeType", "attribute"]) {
    const type = p.get(field);
    if (type !== undefined && (typeof type !== "string" || type.toLowerCase().replace(/_/g, "") !== attr.toLowerCase()))
      return false;
  }
  const change = p.get(attr);
  if (!isObj(change)) return false;
  const want = op.startsWith("unshare_") ? "remove" : "add";
  if (Object.keys(change).some((k) => k !== want)) return false;
  const side = change[want];
  const items = isObj(side) ? side.items : undefined;
  const sent = readShares(items, kind);
  const prior = isObj(recorded_prior) ? readShares(recorded_prior.Removed, kind) : null;
  if (sent === null || prior === null || prior.length === 0) return false;
  return (
    sent.length === prior.length &&
    sortShares(sent)
      .map(shareKey)
      .every((k, i) => k === shareKey(sortShares(prior)[i] as ShareEntry))
  );
}

const iso = (ms: number): string =>
  Number.isFinite(ms) ? new Date(ms).toISOString().slice(0, 10) : "the day the action ran";

/** The keeper task the box's end leaves in place of a re-share, in fixed words. */
export function reshareTaskWords(kind: ShareKind, removed_at_ms: number): string {
  const noun = kind === "snapshot" ? "snapshot" : "image";
  return `Warden removed this ${noun}'s outside share on ${iso(removed_at_ms)}; re-share it yourself if it was intended.`;
}
