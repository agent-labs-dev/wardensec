import { z } from "zod";
import { addIssue, IsoDateTime, NonNegInt, Sha256Hex, Token } from "./primitives.js";

// What a run matched its software against: the knowledge watermark the advisory store hands back
// (src/advisories/store.ts Watermark), recorded in the run's manifest and its ledger record so every page and report
// can say how old its advisory knowledge was, and so a later run's knowledge is never below this one's.

export const KnowledgeWatermark = z.strictObject({
  feed_seq: NonNegInt,
  head_sha256: Sha256Hex,
  delegation_serial: NonNegInt.nullable(),
  issued: IsoDateTime,
  baseline_release: Token.nullable(),
  source: z.enum(["feed", "baseline"]),
  // From `issued` to the run's clock.
  age_ms: NonNegInt,
});
export type KnowledgeWatermark = z.infer<typeof KnowledgeWatermark>;

export const KNOWLEDGE_NONE_REASONS = ["no_root", "no_source", "no_feed", "rejected", "unread"] as const;

export const KnowledgeRecord = z
  .strictObject({
    source: z.enum(["feed", "baseline", "none"]),
    watermark: KnowledgeWatermark.nullable(),
    none_reason: z.enum(KNOWLEDGE_NONE_REASONS).optional(),
    // Why the feed path was not used, when it was not: the store's file kind and check (closed tokens).
    fallback: z.strictObject({ kind: Token, check: Token }).nullable(),
    // The run's inventory: resources and the feed identities they want (the store keeps only those).
    inventory: z.strictObject({ resources: NonNegInt, identities: NonNegInt }),
    // Advisory records the view held for those identities, and the matches the matcher wrote.
    records: NonNegInt,
    matches: NonNegInt,
    // Changes the diff guard held (ADVISORIES_DIFF_HELD), counted.
    held: NonNegInt,
    // the digest of the matches the run wrote (canonical JSON of the sorted list), so a ledger record vouches for the
    // list the view and the open-matches object were built from. Absent on a run that wrote none.
    matches_sha256: Sha256Hex.optional(),
  })
  .check((ctx) => {
    const r = ctx.value;
    const none = r.source === "none";
    if (none !== (r.watermark === null)) {
      addIssue(ctx, ["watermark"], "a watermark is present unless none");
    }
    if (none !== (r.none_reason !== undefined)) {
      addIssue(ctx, ["none_reason"], "none and its reason come together");
    }
    if (r.watermark !== null && r.watermark.source !== r.source) {
      addIssue(ctx, ["source"], "source is the watermark's");
    }
  });
export type KnowledgeRecord = z.infer<typeof KnowledgeRecord>;
