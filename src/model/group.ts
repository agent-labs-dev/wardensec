import { z } from "zod";
import { EventNeed } from "./event.js";
import { EvidenceKind } from "./evidence.js";
import {
  addIssue,
  Eid,
  FieldPath,
  FindingId,
  Gid,
  Handle,
  IsoDateTime,
  KeyedHash,
  NonNegInt,
  Tid,
  TimeBucket,
  Token,
} from "./primitives.js";

// Correlator keys: deterministic groups on lineage edges over the full 25 h window.
export const GroupKeyKind = z.enum([
  "principal",
  "resource",
  "credential_lineage",
  "session_lineage",
  "source_tuple",
  "network_tuple",
  "post_revocation",
]);
export type GroupKeyKind = z.infer<typeof GroupKeyKind>;

export const ChainLink = z.strictObject({
  tid: Tid,
  order: NonNegInt,
});
export type ChainLink = z.infer<typeof ChainLink>;

export const CandidateGroup = z
  .strictObject({
    gid: Gid,
    key: z.strictObject({ kind: GroupKeyKind, h: KeyedHash }),
    window: z.tuple([IsoDateTime, IsoDateTime]),
    fids: z.array(FindingId),
    tids: z.array(Tid),
    chain: z.array(ChainLink),
  })
  .check((ctx) => {
    const g = ctx.value;
    if (g.window[1] < g.window[0]) addIssue(ctx, ["window"], "window end precedes its start");
    const tids = new Set(g.tids);
    const orders = new Set<number>();
    g.chain.forEach((link, i) => {
      if (!tids.has(link.tid)) addIssue(ctx, ["chain", i, "tid"], "chain links reference the group's tids");
      if (orders.has(link.order)) addIssue(ctx, ["chain", i, "order"], "chain order is unique");
      orders.add(link.order);
    });
  });
export type CandidateGroup = z.infer<typeof CandidateGroup>;

// What the model may see of a record: allowlisted material fields as scalars, handles for anything named.
export const ProjectionKind = z.union([EvidenceKind, EventNeed]);
export type ProjectionKind = z.infer<typeof ProjectionKind>;

export const ProjectionValue = z.union([z.number(), z.boolean(), z.null(), Handle, Token]);
export type ProjectionValue = z.infer<typeof ProjectionValue>;

export const EvidenceProjection = z.strictObject({
  ref: z.union([Eid, Tid]),
  kind: ProjectionKind,
  attrs: z.record(FieldPath, ProjectionValue),
  time_bucket: TimeBucket,
});
export type EvidenceProjection = z.infer<typeof EvidenceProjection>;
