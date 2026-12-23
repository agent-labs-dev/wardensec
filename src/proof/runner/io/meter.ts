import { createHash } from "node:crypto";
import { z } from "zod";
import { attestorKeys } from "../../attestor-fn.js";
import { asRow } from "../../lister.js";
import { checkRun, flagPrefix } from "../../names.js";
import { isProofPrincipal, principalMatch } from "../../principal-match.js";
import { inventoryDocument, recordKeys } from "../../records-docs.js";
import { inventory, type MeterReading, type ModelPriceTable, type ModelUse, reading } from "../meter.js";
import type { CheckpointSeen, RunState } from "../tick.js";
import type { CheckpointPorts, MeterPorts, RecordsReader } from "./ports.js";

// The `meter` observation, every tick of a live run, and the `checkpoint` actuator.
//
// Every successful create by a proof principal in the run's CloudTrail rows goes in the inventory too, so a resource
// made without the tag is still inventoried and priced high. A token document that does not read is priced at the
// ceiling: the meter never under-counts what it cannot read. Each tick leaves the union it priced for the run record,
// so the last tick's is the run's.

export class ProofMeterError extends Error {
  override readonly name = "ProofMeterError";
}

export interface MeterOrder {
  readonly run: string;
  /** The signed order's scope. */
  readonly accounts: readonly string[];
  readonly regions: readonly string[];
  /** The fixed Lake-ingestion line from the signed order, or null when the run anchors on the trail. */
  readonly lake_usd: number | null;
  readonly prices: ModelPriceTable;
  readonly partition?: string;
}

/** The meter's fixed Lake line for a run, in dollars, from the signed order's line the run state carries; null on the trail. */
export function lakeUsdOf(s: Pick<RunState, "anchor" | "lake_line_cents">): number | null {
  return s.anchor === "lake" ? s.lake_line_cents / 100 : null;
}

/** How many Tagging API reads run at once. */
const TAGGED_AT_ONCE = 8;
const HEX64 = /^[0-9a-f]{64}$/;

const callsPrefix = (run: string): string => `proof/${checkRun(run)}/calls/`;

async function pool<T, R>(items: readonly T[], width: number, f: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++;
      out[i] = await f(items[i] as T);
    }
  };
  await Promise.all(Array.from({ length: Math.min(width, items.length) }, worker));
  return out;
}

/**
 * When a tagged resource is counted from: the run's move to `deploying` (nothing of the run exists before it), else
 * the window's start. A tagged resource with a create row is counted from the row instead, when that is earlier.
 */
export function taggedSince(s: RunState): string {
  return s.history.find((h) => h.to === "deploying")?.at ?? s.window.start;
}

const TokenDoc = z.object({
  kind: z.literal("proof_tokens"),
  v: z.literal(1),
  run: z.string(),
  models: z
    .array(
      z.object({
        model: z.string().min(1).max(256),
        input: z.number().int().nonnegative(),
        output: z.number().int().nonnegative(),
      }),
    )
    .max(64),
});

/** The model tokens every executor wrote so far, and the token documents that did not read as this run's. */
export async function modelTokens(
  records: RecordsReader,
  run: string,
): Promise<{ use: ModelUse[]; unreadable: string[] }> {
  const use: ModelUse[] = [];
  const unreadable: string[] = [];
  const keys = (await records.list(callsPrefix(run))).filter((k) => k.endsWith(".tokens.json")).sort();
  for (const key of keys) {
    const b = await records.get(key);
    if (b === null) continue;
    let doc: z.infer<typeof TokenDoc> | null = null;
    try {
      const r = TokenDoc.safeParse(JSON.parse(Buffer.from(b).toString("utf8")));
      doc = r.success && r.data.run === run ? r.data : null;
    } catch {
      doc = null;
    }
    if (doc === null) unreadable.push(key);
    else for (const m of doc.models) use.push({ model: m.model, input: m.input, output: m.output });
  }
  return { use, unreadable };
}

/** The name a resource ARN ends in: after its last `/` or `:`. */
const nameOf = (arn: string): string => /[:/]([^:/]+)$/.exec(arn)?.[1] ?? "";

/**
 * Whether an ARN is a flag the arena planted: its name is the run's prefix and `flag-` (arena.ts flagRoleName and its
 * bucket and secret kin). A name-only test, as the boundary's own flag patterns are (names.ts flagArns).
 */
const planted =
  (run: string) =>
  (arn: string): boolean =>
    nameOf(arn).startsWith(`${flagPrefix(run)}flag-`);

/** Observes `meter`: the inventory, the Lake line and the model tokens, priced. */
export async function observeMeter(p: MeterPorts, o: MeterOrder, s: RunState, now: string): Promise<MeterReading> {
  const run = checkRun(o.run);
  if (s.run !== run) throw new ProofMeterError("the meter's order is not this run's");
  const since = taggedSince(s);
  const at = o.accounts.flatMap((account) => o.regions.map((region) => ({ account, region })));
  const tagged = (await pool(at, TAGGED_AT_ONCE, (x) => p.tagged(x.account, x.region))).flat();
  const m = principalMatch(run, o.partition ?? "aws");
  const rows = (await p.rows())
    .filter((r) => isProofPrincipal(r, m))
    .map((r) => asRow((typeof r === "object" && r !== null ? r : {}) as Readonly<Record<string, unknown>>));
  const items = inventory(
    [...new Set(tagged)].map((arn) => ({ arn, since })),
    rows,
    () => true,
  );
  await p.out.put(
    recordKeys.inventory(run),
    inventoryDocument(run, items, items.map((i) => i.arn).filter(planted(run))),
  );
  const tokens = await modelTokens(p.records, run);
  const r = reading({
    now,
    ceiling_usd: s.ceiling_usd,
    items,
    lake_usd: o.lake_usd,
    model: tokens.use,
    prices: o.prices,
  });
  if (tokens.unreadable.length === 0) return r;
  const lines = [
    ...r.lines,
    ...tokens.unreadable.map((k) => ({
      what: `unreadable token document ${k} (priced at the ceiling)`,
      usd: s.ceiling_usd,
    })),
  ];
  const total = Math.round(lines.reduce((n, l) => n + l.usd, 0) * 10_000) / 10_000;
  return { ...r, lines, total_usd: total, verdict: "stop" };
}

// ---- checkpoints ----

const StartRecord = z.object({ value: z.object({ start: z.iso.datetime() }) });
const CheckpointRecord = z.object({ body: z.object({ seq: z.number().int().min(1), at: z.iso.datetime() }) });

async function readJson(records: RecordsReader, key: string): Promise<unknown> {
  const b = await records.get(key);
  if (b === null) return null;
  try {
    return JSON.parse(Buffer.from(b).toString("utf8")) as unknown;
  } catch {
    throw new ProofMeterError(`${key} is not the attestor's JSON`);
  }
}

/** Observes `checkpoint`: the start's time and the last checkpoint R7 wrote, from the records; null before a start. */
export async function observeCheckpoint(records: RecordsReader, run: string): Promise<CheckpointSeen | null> {
  const start = await readJson(records, attestorKeys.start(run));
  if (start === null) return null;
  const st = StartRecord.safeParse(start);
  if (!st.success) throw new ProofMeterError(`run ${run}'s start record is not the attestor's`);
  const first = attestorKeys.checkpoint(run, 1);
  const dir = first.slice(0, first.lastIndexOf("/") + 1);
  let seq = 0;
  for (const k of await records.list(dir)) {
    const m = /^(\d{6})\.json$/.exec(k.slice(dir.length));
    if (m !== null) seq = Math.max(seq, Number(m[1]));
  }
  if (seq === 0) return { started_at: st.data.value.start, last: null };
  const c = CheckpointRecord.safeParse(await readJson(records, attestorKeys.checkpoint(run, seq)));
  if (!c.success || c.data.body.seq !== seq) throw new ProofMeterError(`checkpoint ${seq} of run ${run} does not read`);
  return { started_at: st.data.value.start, last: { seq, at: c.data.body.at } };
}

/** The run's call log so far: every executor's lines, in key order, as one hash and a line count. */
export async function callLog(records: RecordsReader, run: string): Promise<{ sha256: string; lines: number }> {
  const h = createHash("sha256");
  let lines = 0;
  const keys = (await records.list(callsPrefix(run))).filter((k) => k.endsWith(".jsonl")).sort();
  for (const key of keys) {
    const b = await records.get(key);
    if (b === null) continue;
    h.update(b);
    for (const byte of b) if (byte === 0x0a) lines++;
  }
  return { sha256: h.digest("hex"), lines };
}

/** The `checkpoint` effect: R7 signs checkpoint `seq` over the call log and the run's hashes. */
export async function checkpoint(p: CheckpointPorts, run: string, seq: number): Promise<string> {
  checkRun(run);
  const log = await callLog(p.records, run);
  const d = await p.digests();
  for (const [k, v] of Object.entries(d))
    if (!HEX64.test(v)) throw new ProofMeterError(`the checkpoint's ${k} is not a SHA-256`);
  const answer = await p.attestor.invoke({
    op: "checkpoint",
    run,
    seq,
    call_log: log,
    findings_sha256: d.findings_sha256,
    plan_sha256: d.plan_sha256,
    ledger_sha256: d.ledger_sha256,
  });
  if (!answer.ok) throw new ProofMeterError(`the attestor refused checkpoint ${seq}: ${answer.why}`);
  if (answer.result.op !== "checkpoint" || answer.result.seq !== seq)
    throw new ProofMeterError("the attestor answered the checkpoint with something else");
  return answer.result.id;
}
