// The share hands for snapshot and image unshare (actions/unshare.ts).
//
// - **Tag first** (`tag_snapshot`, `tag_image`): `wardensec-unshared=<act12>` on the one snapshot or image. From then
//   the act role's Modify calls on it are admitted only while that tag is there (the session policy pins its value).
// - **Recorded prior** of the unshare: the live share list and its outside part, `{ Shares, Removed }`, read on the
//   first intent with the estate's accounts and organisation (`estate`). Nothing outside means nothing to do.
// - **Unshare** (`unshare_snapshot`, `unshare_image`): one ModifySnapshotAttribute or ModifyImageAttribute removing
//   exactly `Removed`, never another entry; done (`already`) when none of them is still there. **Dry run**: the same
//   call with EC2's DryRun, a pass only as EC2's `DryRunOperation`.
// - **Re-share** (`reshare_snapshot`, `reshare_image`): adds back exactly `Removed`, only from a signed early revert
//   (table.ts `signed_only`; revert.ts never issues it by itself). Done when all of them are there.
// - **Untag**: removes the hold only while it is this act's. A target that is gone is `already` to an inverse.
// - Every call observes first: done is `already` and nothing is written. Errors and read-back are common.ts's.
//
// The verifier is layer 0: the EC2 calls are restated in `ShareApi`; src/awslite/svc/ec2.ts's Ec2Client is assignable
// to it. The act's `act12` reaches the tag only here, replacing the plan's ACT12_MARK.

import type { Json } from "../../authority/kernel/strictjson.js";
import {
  allPresent,
  anyPresent,
  outsideOf,
  readShares,
  type ShareEntry,
  type ShareEstate,
  type ShareKind,
  shareKindOf,
  sortShares,
  UNSHARE_TAG,
} from "../actions/unshare.js";
import { ACT12_MARK } from "../judge/plan.js";
import type { CallAnswer, CallDraft } from "../reconcile.js";
import { Answer, answerOf, type Clock, type Obj, readBackLoop } from "./common.js";

export const SHARE_OPS = Object.freeze([
  "tag_snapshot",
  "unshare_snapshot",
  "reshare_snapshot",
  "untag_snapshot",
  "tag_image",
  "unshare_image",
  "reshare_image",
  "untag_image",
] as const);
type ShareOp = (typeof SHARE_OPS)[number];

const INVERSE: Readonly<Record<string, ShareOp>> = Object.freeze({
  tag_snapshot: "untag_snapshot",
  unshare_snapshot: "reshare_snapshot",
  tag_image: "untag_image",
  unshare_image: "reshare_image",
});

interface Written {
  readonly dryRun: "no" | "passed";
  readonly requestId: string | null;
}
interface Tag {
  readonly key: string;
  readonly value: string;
}

/** The EC2 calls the hand makes (src/awslite/svc/ec2.ts). */
export interface ShareApi {
  describeSnapshotSharing(snapshotId: string): Promise<readonly ShareEntry[]>;
  describeImageSharing(imageId: string): Promise<readonly ShareEntry[]>;
  describeResourceTags(resourceId: string): Promise<readonly Tag[]>;
  modifySnapshotSharing(
    snapshotId: string,
    change: "add" | "remove",
    entries: readonly ShareEntry[],
    o?: { readonly dryRun?: boolean },
  ): Promise<Written>;
  modifyImageSharing(
    imageId: string,
    change: "add" | "remove",
    entries: readonly ShareEntry[],
    o?: { readonly dryRun?: boolean },
  ): Promise<Written>;
  createTags(resourceIds: readonly string[], tags: readonly Tag[]): Promise<Written>;
  deleteTags(
    resourceIds: readonly string[],
    tags: readonly { readonly key: string; readonly value?: string }[],
  ): Promise<Written>;
}

export interface ShareHandPorts extends Clock {
  /** A client in `observe` mode for the call's region. */
  readonly reader: (
    call: Obj,
  ) => Pick<ShareApi, "describeSnapshotSharing" | "describeImageSharing" | "describeResourceTags">;
  /** The client for one call, signed with the credentials of the session its intent recorded. */
  readonly writer: (
    call: Obj,
  ) => Omit<ShareApi, "describeSnapshotSharing" | "describeImageSharing" | "describeResourceTags">;
  /** The estate's accounts and organisation, from the signed scope and the inventory. */
  readonly estate: () => Promise<ShareEstate>;
}

const TARGET = /^arn:aws(?:-[a-z]+)*:ec2:[a-z]{2}(?:-[a-z]+)+-[0-9]::(snapshot|image)\/((?:snap|ami)-[0-9a-f]{8,17})$/;
const GONE = /^(InvalidSnapshot\.NotFound|InvalidAMIID\.(NotFound|Unavailable))$/;

interface Parsed {
  readonly op: ShareOp;
  readonly kind: ShareKind;
  readonly id: string;
}

function parse(call: Obj): Parsed {
  const op = String(call.op);
  const kind = shareKindOf(op);
  if (kind === null || !(SHARE_OPS as readonly string[]).includes(op)) throw new Answer("NotAShareOp");
  const m = TARGET.exec(String(call.resource_arn));
  if (m === null || m[1] !== kind || !(m[2] as string).startsWith(kind === "snapshot" ? "snap-" : "ami-")) {
    throw new Answer("BadResource");
  }
  return { op: op as ShareOp, kind, id: m[2] as string };
}

/** The entries the unshare recorded as outside; null when the intent holds no readable record. */
function removedOf(call: Obj, kind: ShareKind): ShareEntry[] | null {
  const prior = call.recorded_prior;
  if (typeof prior !== "object" || prior === null || Array.isArray(prior)) return null;
  return readShares((prior as Obj).Removed, kind);
}

export interface ShareHand {
  prior(act_hash: string, draft: CallDraft): Promise<Json | undefined>;
  call(act_hash: string, call: Obj): Promise<CallAnswer>;
  /** The unshare's EC2 dry run: `would_succeed`, `already` when nothing outside is left, else AWS's answer code. */
  dryRun(act_hash: string, call: Obj): Promise<"would_succeed" | "already" | { readonly would_fail: string }>;
  observe(act_hash: string, call: Obj): Promise<"effect" | "none">;
  inverse(act_hash: string, forward: Obj): CallDraft | null;
  readBack(act_hash: string, forward: readonly Obj[]): Promise<boolean>;
}

export function shareHand(ports: ShareHandPorts): ShareHand {
  const live = (call: Obj, p: Parsed): Promise<readonly ShareEntry[]> =>
    p.kind === "snapshot"
      ? ports.reader(call).describeSnapshotSharing(p.id)
      : ports.reader(call).describeImageSharing(p.id);

  async function ourTag(call: Obj, p: Parsed, act12: string): Promise<boolean> {
    const tags = await ports.reader(call).describeResourceTags(p.id);
    return tags.some((t) => t.key === UNSHARE_TAG && t.value === act12);
  }

  async function effect(act_hash: string, call: Obj): Promise<boolean> {
    const p = parse(call);
    const act12 = act_hash.slice(0, 12);
    switch (p.op) {
      case "tag_snapshot":
      case "tag_image":
        return ourTag(call, p, act12);
      case "untag_snapshot":
      case "untag_image":
        return !(await ourTag(call, p, act12));
      case "unshare_snapshot":
      case "unshare_image": {
        const removed = removedOf(call, p.kind);
        if (removed === null) throw new Answer("NoRecordedPrior");
        return !anyPresent(await live(call, p), removed);
      }
      default: {
        const removed = removedOf(call, p.kind);
        if (removed === null) throw new Answer("NoRecordedPrior");
        return allPresent(await live(call, p), removed);
      }
    }
  }

  async function modify(
    call: Obj,
    p: Parsed,
    change: "add" | "remove",
    entries: readonly ShareEntry[],
    dryRun: boolean,
  ) {
    const w = ports.writer(call);
    const o = dryRun ? { dryRun: true } : undefined;
    return p.kind === "snapshot"
      ? await w.modifySnapshotSharing(p.id, change, entries, o)
      : await w.modifyImageSharing(p.id, change, entries, o);
  }

  async function run(act_hash: string, call: Obj): Promise<CallAnswer> {
    const p = parse(call);
    const act12 = act_hash.slice(0, 12);
    if (await effect(act_hash, call)) return { outcome: "already" };
    switch (p.op) {
      case "tag_snapshot":
      case "tag_image": {
        const params = (call.params ?? {}) as Obj;
        if (params.Key !== UNSHARE_TAG || params.Value !== ACT12_MARK) return { outcome: "BadParams" };
        const r = await ports.writer(call).createTags([p.id], [{ key: UNSHARE_TAG, value: act12 }]);
        return { outcome: "ok", ...(r.requestId === null ? {} : { aws_request_id: r.requestId }) };
      }
      case "untag_snapshot":
      case "untag_image": {
        const r = await ports.writer(call).deleteTags([p.id], [{ key: UNSHARE_TAG, value: act12 }]);
        return { outcome: "ok", ...(r.requestId === null ? {} : { aws_request_id: r.requestId }) };
      }
      default: {
        const removed = removedOf(call, p.kind) as ShareEntry[];
        if (removed.length === 0) return { outcome: "already" };
        // The Modify call is admitted only while the target carries this act's tag: check it, so a missing tag is an
        // answer rather than a refusal from IAM.
        if (!(await ourTag(call, p, act12))) return { outcome: "HoldTagMissing" };
        const change = p.op.startsWith("unshare_") ? "remove" : "add";
        const r = await modify(call, p, change, removed, false);
        return { outcome: "ok", ...(r.requestId === null ? {} : { aws_request_id: r.requestId }) };
      }
    }
  }

  return Object.freeze({
    async prior(_act_hash: string, draft: CallDraft): Promise<Json | undefined> {
      const op = draft.op;
      if (op !== "unshare_snapshot" && op !== "unshare_image") return undefined;
      const p = parse(draft as unknown as Obj);
      const shares = sortShares(await live(draft as unknown as Obj, p));
      const removed = outsideOf(shares, await ports.estate());
      return { Shares: shares as unknown as Json[], Removed: removed as unknown as Json[] };
    },

    async call(act_hash: string, call: Obj): Promise<CallAnswer> {
      try {
        return await run(act_hash, call);
      } catch (e) {
        const op = String(call.op);
        return answerOf(e, /^(reshare|untag)_/.test(op), (code) => GONE.test(code));
      }
    },

    async dryRun(_act_hash: string, call: Obj) {
      const p = parse(call);
      if (p.op !== "unshare_snapshot" && p.op !== "unshare_image") throw new Answer("NotAnUnshare");
      const removed = removedOf(call, p.kind);
      if (removed === null) throw new Answer("NoRecordedPrior");
      if (removed.length === 0 || !anyPresent(await live(call, p), removed)) return "already" as const;
      try {
        const r = await modify(call, p, "remove", removed, true);
        return r.dryRun === "passed" ? ("would_succeed" as const) : { would_fail: "NotADryRun" };
      } catch (e) {
        const a = answerOf(e, false, () => false);
        return { would_fail: a.outcome };
      }
    },

    async observe(act_hash: string, call: Obj): Promise<"effect" | "none"> {
      return (await effect(act_hash, call)) ? "effect" : "none";
    },

    inverse(_act_hash: string, forward: Obj): CallDraft | null {
      const fop = String(forward.op);
      const op = INVERSE[fop];
      if (op === undefined) throw new RangeError("not a forward share op");
      const prior = forward.recorded_prior;
      return {
        item: forward.item as number,
        step: forward.step as number,
        op,
        account: String(forward.account),
        region: String(forward.region),
        resource_arn: String(forward.resource_arn),
        params: op.startsWith("untag_") ? { Key: UNSHARE_TAG } : {},
        ...(prior === undefined ? {} : { recorded_prior: prior }),
      };
    },

    readBack(act_hash: string, forward: readonly Obj[]): Promise<boolean> {
      return readBackLoop(ports, forward, (c) => effect(act_hash, c));
    },
  });
}
