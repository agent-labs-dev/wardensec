// The lane's customer event rule hits, kept for the board.

import { z } from "zod";
import { type Json, parseStrict } from "../authority/kernel/strictjson.js";
import { sha256Hex } from "./primitives.js";

// This module is the lane's and the sweep's shared shape, so it lives outside src/lane: the sweep (and the preview
// package, which reaches the rules) imports nothing of the lane worker (src/preview/job.test.ts).

/** One hit as the lane's customer rules answer it (src/lane/custom.ts CustomHit). */
export interface CustomHitInput {
  readonly rule_id: string;
  readonly rule_version: number;
  readonly severity: string;
  readonly enabled_by: string;
  readonly eventId: string;
  readonly account: string;
  readonly region: string;
}

/** The most hits one rule keeps in one cycle's object; the rest are counted, never dropped silently. */
export const CUSTOM_LANE_HITS_PER_RULE = 200;
/** The largest hits object the sweep reads. */
export const CUSTOM_HITS_MAX_BYTES = 4 * 1024 * 1024;

export interface LaneCustomHit {
  readonly rule_id: string;
  readonly rule_version: number;
  readonly severity: "info" | "low" | "medium" | "high";
  readonly enabled_by: string;
  readonly event_id: string;
  readonly account: string;
  readonly region: string;
}

export interface LaneCustomHits {
  readonly cycle: string;
  readonly hits: readonly LaneCustomHit[];
  readonly noisy: Readonly<Record<string, number>>;
}

const CYCLE_ID = /^\d{8}T\d{6}Z-[0-9a-f]{8}$/;
const RULE = /^CR-\d{3}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const SEVERITIES: ReadonlySet<string> = new Set(["info", "low", "medium", "high"]);

export const CUSTOM_HITS_PREFIX = "lane/custom/";

/** The object's shape, for the lane's contract (obs.contract.ts); parseLaneCustomHits is the reader. */
export const LaneCustomHitsRecord = z.strictObject({
  v: z.literal(1),
  cycle: z.string().regex(CYCLE_ID),
  hits: z.array(
    z.strictObject({
      account: z.string().regex(ACCOUNT),
      enabled_by: z.string().regex(HEX64),
      event_id: z.string().regex(UUID),
      region: z.string().regex(REGION),
      rule_id: z.string().regex(RULE),
      rule_version: z.number().int().min(1),
      severity: z.enum(["info", "low", "medium", "high"]),
    }),
  ),
  noisy: z.record(z.string().regex(RULE), z.number().int().min(1)),
});

/** Event time, account, event and signed rule identities survive a separately queued copy. */
export function customHitEventKey(stamp: string, account: string, eventId: string, record: LaneCustomHits): string {
  if (!CYCLE_ID.test(stamp) || !ACCOUNT.test(account) || !UUID.test(eventId)) throw new Error("not a custom hit event");
  const rules = [...new Set([...record.hits.map((h) => h.rule_id), ...Object.keys(record.noisy)])].sort();
  const digest = sha256Hex(rules.join(",")).slice(0, 16);
  const hour = [stamp.slice(0, 4), stamp.slice(4, 6), stamp.slice(6, 8), stamp.slice(9, 11)].join("/");
  return `${CUSTOM_HITS_PREFIX}${hour}/${stamp.slice(0, 16)}-${account}-${eventId}-${digest}.json`;
}

/** A cycle's hits as the object keeps them: capped per rule, in arrival order, the excess counted by rule. */
export function laneCustomHits(
  cycle: string,
  hits: readonly CustomHitInput[],
  perRule = new Map<string, number>(),
): LaneCustomHits {
  const kept: LaneCustomHit[] = [];
  const noisy: Record<string, number> = {};
  for (const h of hits) {
    const hit = closedHit(h);
    if (hit === null) continue;
    const n = perRule.get(hit.rule_id) ?? 0;
    if (n >= CUSTOM_LANE_HITS_PER_RULE) {
      noisy[hit.rule_id] = (noisy[hit.rule_id] ?? 0) + 1;
      continue;
    }
    perRule.set(hit.rule_id, n + 1);
    kept.push(hit);
  }
  return { cycle, hits: kept, noisy };
}

function closedHit(h: CustomHitInput): LaneCustomHit | null {
  const event_id = h.eventId.toLowerCase();
  const hit = {
    rule_id: h.rule_id,
    rule_version: h.rule_version,
    severity: h.severity as LaneCustomHit["severity"],
    enabled_by: h.enabled_by,
    event_id,
    account: h.account,
    region: h.region,
  };
  return validHit(hit) ? hit : null;
}

function validHit(h: Record<string, unknown>): h is LaneCustomHit & Record<string, unknown> {
  return (
    typeof h.rule_id === "string" &&
    RULE.test(h.rule_id) &&
    typeof h.rule_version === "number" &&
    Number.isSafeInteger(h.rule_version) &&
    h.rule_version >= 1 &&
    typeof h.severity === "string" &&
    SEVERITIES.has(h.severity) &&
    typeof h.enabled_by === "string" &&
    HEX64.test(h.enabled_by) &&
    typeof h.event_id === "string" &&
    UUID.test(h.event_id) &&
    typeof h.account === "string" &&
    ACCOUNT.test(h.account) &&
    typeof h.region === "string" &&
    REGION.test(h.region)
  );
}

const HIT_KEYS = ["account", "enabled_by", "event_id", "region", "rule_id", "rule_version", "severity"];

export function serialiseLaneCustomHits(r: LaneCustomHits): string {
  const noisy: Record<string, number> = {};
  for (const k of Object.keys(r.noisy).sort()) noisy[k] = r.noisy[k] as number;
  const text = JSON.stringify({
    v: 1,
    cycle: r.cycle,
    hits: r.hits.map((h) => Object.fromEntries(HIT_KEYS.map((k) => [k, (h as unknown as Record<string, Json>)[k]]))),
    noisy,
  });
  if (parseLaneCustomHits(text) === null) throw new Error("Invalid custom hit record");
  return text;
}

/** Exactly a hits object, or null: an object that is anything else is not read as hits. */
export function parseLaneCustomHits(text: string): LaneCustomHits | null {
  const r = parseStrict(text);
  if (!r.ok) return null;
  const v: Json = r.value;
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, Json>;
  if (Object.keys(o).sort().join(",") !== "cycle,hits,noisy,v" || o.v !== 1) return null;
  if (typeof o.cycle !== "string" || !CYCLE_ID.test(o.cycle)) return null;
  if (!Array.isArray(o.hits) || o.noisy === null || typeof o.noisy !== "object" || Array.isArray(o.noisy)) return null;
  const hits: LaneCustomHit[] = [];
  for (const h of o.hits) {
    if (h === null || typeof h !== "object" || Array.isArray(h)) return null;
    if (Object.keys(h).sort().join(",") !== HIT_KEYS.join(",")) return null;
    if (!validHit(h as Record<string, unknown>)) return null;
    hits.push(h as unknown as LaneCustomHit);
  }
  const noisy: Record<string, number> = {};
  for (const [k, n] of Object.entries(o.noisy)) {
    if (!RULE.test(k) || typeof n !== "number" || !Number.isSafeInteger(n) || n < 1) return null;
    noisy[k] = n;
  }
  return { cycle: o.cycle, hits, noisy };
}
