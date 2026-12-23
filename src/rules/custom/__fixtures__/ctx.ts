import { readFileSync } from "node:fs";
import type { EvidenceRecord } from "../../../model/evidence.js";
import { buildRuleCtx, type RuleCtxData, RuleCtxInput } from "../../ctx.js";
import type { RuleCtx } from "../../types.js";
import type { CustomEntry } from "../engine.js";
import type { Wdc1Rule } from "../types.js";
import { NOW } from "./estate.js";

// A full RuleCtx over WDC1 test records: a vendor rule fixture's run, receipts and clusters, with the evidence replaced.

const BASE = JSON.parse(
  readFileSync(new URL("../../../../fixtures/rules/V-004/pos/burst-across-users.json", import.meta.url), "utf8"),
) as { input: Record<string, unknown> & { receipts: unknown[] } };

export function ctxWith(
  evidence: readonly EvidenceRecord[],
  receipts: (r: Record<string, unknown>[]) => Record<string, unknown>[] = (r) => r,
): RuleCtx {
  const input = structuredClone(BASE.input);
  const data: RuleCtxData = RuleCtxInput.parse({
    ...input,
    clock: { now: NOW },
    evidence: [...evidence],
    events: [],
    receipts: receipts(input.receipts as Record<string, unknown>[]),
  });
  return buildRuleCtx(data);
}

export function entry(body: Wdc1Rule, over: Partial<CustomEntry> = {}): CustomEntry {
  return { body, provenance: "custom", enabled_by: "a".repeat(64), severity: body.severity, ...over };
}
