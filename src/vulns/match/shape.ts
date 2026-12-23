// The shape of one match, apart from the matcher so the rules, which sit in the lowest layer, can read a match without
// reading the matcher.

import { z } from "zod";
import { PACKAGE_REPORTERS, PACKAGE_SOURCES } from "../inventory.js";
import { BASES, CONFIDENCES, MATCH_STATUSES, TARGETS, UNKNOWN_REASONS } from "./confidence.js";

const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);
export const VulnMatch = z.strictObject({
  kind: z.literal("vuln.match"),
  resource: z.string().min(1),
  digest: z.string().optional(),
  advisory: z.string().min(1).max(64),
  identity: z.string().min(1),
  target: z.enum(TARGETS),
  status: z.enum(MATCH_STATUSES),
  reason: z.enum(UNKNOWN_REASONS).optional(),
  confidence: z.enum(CONFIDENCES),
  basis: z.enum(BASES),
  reported_by: z.enum([...PACKAGE_REPORTERS, "tag"]),
  source: z.enum([...PACKAGE_SOURCES, "platform"]),
  installed: z.string().optional(),
  fixed: z.string().optional(),
  citations: z.array(z.strictObject({ file_sha256: Sha256, index: z.number().int().min(0) })).min(1),
  receipt: z.string().min(1),
});
export type VulnMatch = z.infer<typeof VulnMatch>;
