import { z } from "zod";
import { addIssue, Sha256Hex } from "./primitives.js";

// The run's measurements beside its findings (run/quiet.ts), outside report_hash. Finding ids are bare, as in a basis.

/** As kernel/effect.ts MAX_QUIETS. */
export const BOARD_QUIET_MAX_IDS = 100;
export const BOARD_HELD_MAX = 64;
export const BOARD_MEASURED_MAX = 4;

const BareFindingId = z.string().regex(/^[1-9A-HJ-NP-Za-km-z]{10}$/);
const Count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

export const MeasuredQuiet = z
  .strictObject({
    change_sha256: Sha256Hex,
    before_sha256: Sha256Hex,
    quiets: z.array(BareFindingId).max(BOARD_QUIET_MAX_IDS),
    quiets_total: Count,
  })
  .check((ctx) => {
    if (ctx.value.quiets_total < ctx.value.quiets.length) addIssue(ctx, ["quiets_total"], "fewer than it lists");
  });
export type MeasuredQuiet = z.infer<typeof MeasuredQuiet>;

export const HeldQuiet = z
  .strictObject({
    key: z.string().regex(/^[a-z][a-z0-9_.]{0,127}$/),
    seq: Count,
    carried: z.literal(true).optional(),
    quieted: z.array(BareFindingId).max(BOARD_QUIET_MAX_IDS),
    quieted_total: Count,
  })
  .check((ctx) => {
    if (ctx.value.quieted_total < ctx.value.quieted.length) addIssue(ctx, ["quieted_total"], "fewer than it lists");
    if (ctx.value.carried === true && ctx.value.seq !== 0) addIssue(ctx, ["seq"], "a carried change sits at 0");
  });
export type HeldQuiet = z.infer<typeof HeldQuiet>;
