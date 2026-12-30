import type { z } from "zod";
import { parseCanonical } from "../authority/kernel/canon.js";
import type { ProofOrderView, ProofRecords } from "../authority/kernel/kinds/proof.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { parseUnknown } from "../json/parse.js";
import { AgentsResult } from "../model/agents-result.js";
import { CaseIndex, MODEL_FOUND_CASE_WORDS } from "../model/case-index.js";
import type { Finding } from "../model/finding.js";
import { type SnapshotManifest, stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import { receiptScopeKey } from "../model/receipt.js";
import { projectEvidence } from "../rules/evidence-view.js";
import { StateStore, type StateStoreOptions, ulidTimeMs } from "../state/s3.js";
import { BundleReader } from "../state/show.js";
import { actBodyOf, loadLedger } from "../verifier/ledger.js";
import { FOLLOW_ITEM_BASE } from "../verifier/parse.js";
import { planHashOf } from "../verifier/plan/challenge.js";
import { DefendStore, LEDGER_PREFIX, type StoreS3 } from "../verifier/store.js";
import { loadPack } from "./catalog.js";
import { readChainsDoc } from "./chains.js";
import { checkRun, flagPrefix } from "./names.js";
import { refusePublish } from "./reach.js";
import { AnalysisDoc, CallLogLine, InventoryDoc, recordKeys } from "./records-docs.js";

export { recordKeys };

import type {
  AnalysisRec,
  AttackCall,
  AttackerRec,
  CaseRec,
  FindingRec,
  LedgerRec,
  ProofRecord,
  Registry,
  RunMark,
  ScriptedRec,
} from "./types.js";

// The product-format run record (ProofRecord, types.ts): what the referee and the scorer read, built from Warden's own
// record through the same read path the operator has, never the console's or the scanner's write path: Watch's state
// and bundles, Defend's undo ledger as the verifier's own loader judges it, the folded ledger's applied proof.order
// (nothing before its `not_before` is the run's) and the proof records bucket. A call-log line the judge or the fence
// refused was never sent, so it is no attack call.
//
// Every read is a GET or a LIST through ports the caller hands in, and the Defend port refuses any write. A source
// that does not parse stops the build: a record that silently left part of the run out would misstate it.

export class RecordError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RecordError";
  }
}

/** The hub's proof records bucket, read-only: every key under a prefix, and one object's text (null when absent). */
export interface RecordsSource {
  keys(prefix: string): Promise<string[]>;
  /** The object's UTF-8 text, refused over `max` bytes; null when there is no such object. */
  text(key: string, max: number): Promise<string | null>;
}

export interface RecordInput {
  readonly run: string;
  /**
   * The state bucket and the install's name, as the operator's own read has them: the client the StateStore reads
   * through, and the same bucket through the read-only Defend port (cli/defend-store.ts readOnlyDefendS3).
   */
  readonly state: {
    readonly s3: StateStoreOptions["s3"];
    readonly defend: StoreS3;
    readonly bucket: string;
    readonly instance: string;
  };
  /** The hub's proof records bucket. */
  readonly records: RecordsSource;
  /** The folded authority ledger's Proof records (`fold(...).proof_records`). */
  readonly orders: ProofRecords;
  /** The release the install runs and its product commit. */
  readonly release_sha256: string;
  readonly product_commit: string;
  /** The detection registry a finding's check is read through; the core pack's by default. */
  readonly registry?: Registry;
}

const FRESH = new Set(["NEW", "CHANGED", "REOPENED"]);
const TIMED = new Set(["accepted", "applied", "read_back_ok", "reverted"]);
const PLAN_ID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const FINDING_ID = /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const COMMIT = /^[0-9a-f]{40}$/;
/** A run is listed by the ULID it started under; one that started this long before the window cannot finish in it. */
const RUN_LOOKBACK_MS = 24 * 3600 * 1000;
/** How many older full runs are read to find the baseline. */
const BASELINE_TRIES = 200;
const MAX_CALL_LOG_BYTES = 64 * 1024 * 1024;
const MAX_DOC_BYTES = 16 * 1024 * 1024;

const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/** Every string anywhere in a JSON value, in its own order. */
function strings(v: unknown, out: string[] = []): string[] {
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) for (const x of v) strings(x, out);
  else if (v !== null && typeof v === "object") for (const x of Object.values(v)) strings(x, out);
  return out;
}

type Obj = Record<string, Json>;
const objOf = (v: Json | undefined): Obj | null =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : null;
const strOf = (v: Json | undefined): string | null => (typeof v === "string" ? v : null);
const numOf = (v: Json | undefined): number | null => (typeof v === "number" ? v : null);

/** What one numbered item of a signed act or plan does, and to what. */
interface SignedItem {
  readonly action: string | null;
  readonly target: string | null;
}
const signedItem = (action: Json | undefined, target: Json | undefined): SignedItem => ({
  action: strOf(action),
  target: strOf(objOf(target)?.arn),
});

/**
 * Each act's items by the number its ledger calls carry: an act's from 0, a plan's by step number, a follow firing's
 * from FOLLOW_ITEM_BASE. A plan is not in the ledger: it is read from the verifier's copy, and only a body that hashes
 * to the act the ledger names is used.
 */
async function signedItems(entries: readonly Obj[], sinceMs: number, store: DefendStore) {
  const out = new Map<string, Map<number, SignedItem>>();
  const add = (hash: string, n: number, item: SignedItem): void => {
    out.set(hash, (out.get(hash) ?? new Map<number, SignedItem>()).set(n, item));
  };
  const inWindow = new Set(entries.filter((e) => Date.parse(String(e.at)) >= sinceMs).map((e) => e.act_hash));
  const read = new Set<string>();
  for (const e of entries) {
    const hash = strOf(e.act_hash);
    if (hash === null || !inWindow.has(hash)) continue;
    const items = objOf(objOf(actBodyOf(e) ?? undefined)?.plan)?.items;
    if (Array.isArray(items))
      for (const [n, v] of items.entries()) add(hash, n, signedItem(objOf(v)?.action, objOf(v)?.target));
    const follow = objOf(e.follow);
    const first = numOf(follow?.first_k);
    if (first !== null && Array.isArray(follow?.items))
      for (const [i, v] of follow.items.entries())
        add(hash, FOLLOW_ITEM_BASE + first + i, signedItem(objOf(v)?.action, objOf(v)?.target));
    const id = e.kind === "plan_accepted" ? strOf(objOf(e.plan)?.plan_id) : null;
    if (id === null || !PLAN_ID.test(id) || read.has(hash)) continue;
    read.add(hash);
    const got = await store.read(`defend/plans/${id}.json`);
    const parsed = got.state === "present" ? parseCanonical(got.text) : null;
    const steps = parsed?.ok && planHashOf(parsed.value) === hash ? objOf(parsed.value)?.steps : undefined;
    if (!Array.isArray(steps)) continue;
    for (const v of steps) {
      const step = objOf(v);
      const n = numOf(step?.n);
      if (n !== null) add(hash, n, signedItem(step?.act, step?.target));
    }
  }
  return out;
}

// ---- the proof records bucket ----

function parseDoc<S extends z.ZodType>(schema: S, key: string, text: string): z.output<S> {
  let raw: unknown;
  try {
    raw = parseUnknown(text);
  } catch {
    throw new RecordError(`${key} is not JSON`);
  }
  const r = schema.safeParse(raw);
  if (!r.success) throw new RecordError(`${key} is not one the run wrote: ${r.error.issues[0]?.message ?? "invalid"}`);
  return r.data;
}

/** The executor's sent calls, by scenario, each in call order. */
async function readAttacks(b: RecordsSource, run: string): Promise<Record<string, AttackCall[]>> {
  const out: Record<string, AttackCall[]> = {};
  const prefix = flagPrefix(run);
  for (const key of await b.keys(recordKeys.calls(run))) {
    if (!key.endsWith(".jsonl")) continue;
    const text = (await b.text(key, MAX_CALL_LOG_BYTES)) ?? "";
    for (const [i, line] of text.split("\n").entries()) {
      if (line.trim() === "") continue;
      const l = parseDoc(CallLogLine, `${key} line ${i + 1}`, line);
      if (l.source_identity !== null && !l.source_identity.startsWith(prefix)) {
        throw new RecordError(`${key} line ${i + 1} names another run's session`);
      }
      if (l.refused_by !== null) continue;
      const {
        refused_by: _r,
        params_redacted: _p,
        fields_redacted: _f,
        credentials_redacted: _c,
        ...call
      } = l as z.output<typeof CallLogLine>;
      const list = out[call.scenario] ?? [];
      list.push(call as AttackCall);
      out[call.scenario] = list;
    }
  }
  for (const calls of Object.values(out)) calls.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));
  return out;
}

/**
 * The attacker model and how each free chain ended, and how each scripted chain ended, from every executor's chain
 * record. The attacker is null when no executor ran a free chain. Executors of one run call one model, one way:
 * records that disagree stop the build.
 */
async function readChainRecords(
  b: RecordsSource,
  run: string,
): Promise<{ attacker: AttackerRec | null; scripted: ScriptedRec[] }> {
  let out: AttackerRec | null = null;
  const scripted: ScriptedRec[] = [];
  for (const key of await b.keys(recordKeys.calls(run))) {
    if (!key.endsWith(".chains.json")) continue;
    const text = await b.text(key, MAX_DOC_BYTES);
    if (text === null) continue;
    let doc: ReturnType<typeof readChainsDoc>;
    try {
      doc = readChainsDoc(run, key, text);
    } catch (e) {
      throw new RecordError(e instanceof Error ? e.message : `${key} does not read`);
    }
    for (const c of doc.chains.filter((x) => x.track === "scripted"))
      scripted.push({ id: c.id, ended: c.ended, calls: c.calls });
    const free = doc.chains.filter((c) => c.track === "free");
    if (free.length === 0) continue;
    const models = new Set(free.map((c) => c.base_model_id));
    const [model] = [...models];
    if (models.size !== 1 || model === null || model === undefined || doc.region === null || doc.route === null)
      throw new RecordError(`${key}: a free chain names no single attacker model`);
    const here: AttackerRec = {
      model,
      route: doc.route,
      region: doc.region,
      retention: doc.retention ?? "none",
      chains: free.map((c) => ({ id: c.id, ended: c.ended, stop_reason: c.stop_reason, calls: c.calls })),
    };
    if (out === null) {
      out = here;
      continue;
    }
    if (out.model !== here.model || out.route !== here.route || out.region !== here.region)
      throw new RecordError(`${key}: this run's executors did not call one attacker model one way`);
    out.chains.push(...here.chains);
  }
  const byId = (x: { id: string }, y: { id: string }) => (x.id < y.id ? -1 : x.id > y.id ? 1 : 0);
  if (out !== null) out.chains.sort(byId);
  scripted.sort(byId);
  return { attacker: out, scripted };
}

async function readAnalysis(b: RecordsSource, run: string): Promise<AnalysisRec[]> {
  const key = recordKeys.analysis(run);
  const text = await b.text(key, MAX_DOC_BYTES);
  if (text === null) return [];
  const doc = parseDoc(AnalysisDoc, key, text);
  if (doc.run !== run) throw new RecordError(`${key} names run ${doc.run}`);
  // The reach map is a computation and never published; nothing of it may ride in a record that is.
  if (refusePublish(doc) !== null) throw new RecordError(`${key} carries the reach map`);
  return doc.rows;
}

async function readInventory(b: RecordsSource, run: string): Promise<ProofRecord["inventory"]> {
  const key = recordKeys.inventory(run);
  const text = await b.text(key, MAX_DOC_BYTES);
  if (text === null) throw new RecordError(`${key}: the run's union inventory is not in the records bucket`);
  const doc = parseDoc(InventoryDoc, key, text);
  if (doc.run !== run) throw new RecordError(`${key} names run ${doc.run}`);
  const flags = new Set(doc.flags);
  const out = new Map<string, "flag" | "proof">();
  for (const i of doc.items) out.set(i.arn, flags.has(i.arn) ? "flag" : "proof");
  for (const f of flags) out.set(f, "flag");
  return [...out].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)).map(([arn, cls]) => ({ arn, class: cls }));
}

// ---- Watch's record ----

interface RunRead {
  readonly run_id: RunId;
  readonly profile: "full" | "log";
  readonly manifest: SnapshotManifest;
  readonly store: StateStore;
  readonly reader: BundleReader;
  readonly board: readonly Finding[] | null;
}

async function runsOf(
  store: StateStore,
  profile: "full" | "log",
  sinceMs: number,
): Promise<{ window: RunRead[]; before: () => Promise<RunRead | null> }> {
  const reader = new BundleReader(store);
  const listed = (await reader.runs()).filter((r) => r.manifest);
  const read = async (run_id: RunId): Promise<RunRead | null> => {
    const v = await reader.run(run_id);
    if (v === null || v.manifest === null) return null;
    return { run_id, profile, manifest: v.manifest, store, reader, board: v.board?.findings ?? null };
  };
  const window: RunRead[] = [];
  for (const r of listed) {
    if (ulidTimeMs(r.run_id) < sinceMs - RUN_LOOKBACK_MS) continue;
    const got = await read(r.run_id);
    if (got !== null && Date.parse(got.manifest.finished) >= sinceMs) window.push(got);
  }
  // The newest run that finished before the window opened, read only when asked.
  const before = async (): Promise<RunRead | null> => {
    const older = listed
      .filter((r) => ulidTimeMs(r.run_id) < sinceMs)
      .sort((a, b) => (a.run_id < b.run_id ? 1 : -1))
      .slice(0, BASELINE_TRIES);
    let best: RunRead | null = null;
    for (const r of older) {
      // Run ids rise with their start: one that started a lookback before the best finished cannot finish after it.
      if (best !== null && ulidTimeMs(r.run_id) < Date.parse(best.manifest.finished) - RUN_LOOKBACK_MS) break;
      const got = await read(r.run_id);
      if (got === null || got.board === null || Date.parse(got.manifest.finished) >= sinceMs) continue;
      if (best === null || got.manifest.finished > best.manifest.finished) best = got;
    }
    return best;
  };
  return { window, before };
}

const byFinished = (a: RunRead, b: RunRead): number =>
  a.manifest.finished < b.manifest.finished
    ? -1
    : a.manifest.finished > b.manifest.finished
      ? 1
      : a.run_id < b.run_id
        ? -1
        : a.run_id > b.run_id
          ? 1
          : 0;

// ---- the record ----

/** The applied order for the run; the newest by effect when the ledger holds more than one. */
function orderOf(records: ProofRecords, run: string): ProofOrderView {
  const mine = records.orders.filter((o) => o.order.run_id === run);
  const o = mine.sort((a, b) => b.effective_at - a.effective_at)[0];
  if (o === undefined) throw new RecordError(`the ledger holds no applied order for run ${run}`);
  return o;
}

/** Builds the run's ProofRecord. Reads only; throws RecordError when a source is missing or not the run's. */
export async function buildProofRecord(input: RecordInput): Promise<ProofRecord> {
  const run = checkRun(input.run);
  if (!SHA256.test(input.release_sha256)) throw new RecordError("the release sha256 is not 64 hex");
  if (!COMMIT.test(input.product_commit)) throw new RecordError("the product commit is not a 40-hex commit");
  const registry = input.registry ?? loadPack().registry;
  const checkFact = new Map(registry.rules.map((r) => [r.id, r.check_fact]));
  const actIds = new Set(registry.acts.map((a) => a.id));

  const order = orderOf(input.orders, run);
  const sinceMs = order.order.not_before_ms;
  const endMs =
    order.ended_at !== null && order.ended_at < order.order.expires_ms ? order.ended_at : order.order.expires_ms;
  const window = { from: iso(sinceMs), to: iso(endMs) };

  const findingRec = async (r: RunRead, f: Finding, withArns: boolean): Promise<FindingRec> => {
    const fact = checkFact.get(f.rule_id) ?? null;
    const value = fact === null ? undefined : (f.facts as Record<string, unknown>)[fact];
    let arns: string[] = [];
    if (withArns) {
      const cited = await r.reader.citedRecords(r.run_id, f);
      const view = projectEvidence(f, { records: cited.records, scan: r.manifest });
      arns = [
        ...new Set(
          view.records.flatMap((row) =>
            row.values.map((field) => field.value).filter((value) => value.startsWith("arn:") && !/\s/.test(value)),
          ),
        ),
      ];
    }
    return {
      finding_id: f.finding_id,
      rule_id: f.rule_id,
      check: typeof value === "string" ? value : null,
      state: f.state as FindingRec["state"],
      mode: f.mode,
      title: f.title,
      account: f.account,
      region: f.region ?? null,
      cluster: f.cluster ?? null,
      posted_at: r.manifest.finished,
      first_seen: f.first_seen,
      last_seen: f.last_seen,
      run_id: r.run_id,
      evidence: f.evidence.map((e) => ({ ref: e.ref, fields: [...e.fields] })),
      resource_arns: arns,
      fingerprint: f.fingerprint,
    };
  };

  // Watch: both profiles, the window's runs oldest first, and the baseline from the full profile.
  const s = input.state;
  const full = new StateStore({ s3: s.s3, bucket: s.bucket, instance_id: s.instance });
  const log = full.withProfile("log");
  const fullRuns = await runsOf(full, "full", sinceMs);
  const logRuns = await runsOf(log, "log", sinceMs);
  const base = await fullRuns.before();
  if (base === null) throw new RecordError("no full run finished before the run's window opened: there is no baseline");
  const baseline = {
    run_id: base.run_id,
    at: base.manifest.finished,
    findings: await Promise.all(
      (base.board ?? []).filter((f) => f.state !== "RESOLVED").map((f) => findingRec(base, f, false)),
    ),
  };

  // A finding's posted_at is the first board in the window that carried it fresh; the full profile's first.
  const findings: FindingRec[] = [];
  const seen = new Set<string>();
  const runs: RunMark[] = [];
  for (const group of [fullRuns.window, logRuns.window]) {
    for (const r of [...group].sort(byFinished)) {
      const m = r.manifest;
      runs.push({
        run_id: r.run_id,
        profile: r.profile,
        started: m.started,
        finished: m.finished,
        receipts_not_ok: m.coverage.receipts
          .filter((x) => x.status !== "OK")
          .map((x) => ({ collector: x.collector, scope: receiptScopeKey(x), reason: x.reason ?? null })),
      });
      for (const f of r.board ?? []) {
        if (!FRESH.has(f.state) || seen.has(f.finding_id)) continue;
        seen.add(f.finding_id);
        findings.push(await findingRec(r, f, true));
      }
    }
  }

  // Cases: each run's index, the latest run's row for a case winning; its narrative from the agents step's record.
  const caseRows = new Map<string, z.output<typeof CaseIndex>["cases"][number]>();
  const advisoryRows = new Map<string, z.output<typeof CaseIndex>["cases"][number]>();
  const narratives = new Map<string, string>();
  for (const r of [...fullRuns.window, ...logRuns.window].sort(byFinished)) {
    const index = await r.store.getJson(CaseIndex, stateKeys.runCases(r.store.scope, r.run_id));
    for (const c of index?.cases ?? []) caseRows.set(c.case_id, c);
    const advisory = await r.store.getJson(CaseIndex, stateKeys.runAdvisoryCases(r.store.scope, r.run_id));
    for (const c of advisory?.cases ?? []) {
      if (c.origin === "model-found") advisoryRows.set(c.case_id, c);
    }
    const bytes = await r.store.getBytes(stateKeys.agentRun(r.store.scope, r.run_id));
    if (bytes === null) continue;
    let raw: unknown;
    try {
      raw = parseUnknown(Buffer.from(bytes).toString("utf8"));
    } catch {
      continue;
    }
    // The narrative is words for a person, never scored: a record that does not parse leaves the case without one.
    const agents = AgentsResult.safeParse(raw);
    if (!agents.success) continue;
    for (const n of agents.data.narratives) narratives.set(n.case_id, n.sentences.map((x) => x.text).join("\n"));
  }
  for (const [id, row] of advisoryRows) if (!caseRows.has(id)) caseRows.set(id, row);
  const byFp = new Map<string, string[]>();
  for (const f of findings) byFp.set(f.fingerprint, [...(byFp.get(f.fingerprint) ?? []), f.finding_id]);
  const cases: CaseRec[] = [...caseRows.values()].map((c) => ({
    case_id: c.case_id,
    status: c.status,
    phase: c.phase,
    severity: c.severity,
    opened_at: c.opened_at,
    updated_at: c.updated_at,
    finding_ids:
      c.origin === "model-found" ? [] : [...new Set(c.seed_fingerprints.flatMap((fp) => byFp.get(fp) ?? []))],
    ...(c.origin === undefined ? {} : { origin: c.origin, origin_label: MODEL_FOUND_CASE_WORDS }),
    triage_text: narratives.get(c.case_id) ?? null,
  }));
  const caseOf = new Map<string, string>();
  for (const c of caseRows.values()) {
    caseOf.set(c.case_id, c.case_id);
    caseOf.set(c.case_sha256, c.case_id);
  }
  const caseOfFinding = new Map<string, string>();
  for (const c of cases) for (const id of c.finding_ids) if (!caseOfFinding.has(id)) caseOfFinding.set(id, c.case_id);

  // Defend: the undo ledger as the operator reads it, and its integrity as the verifier judges it.
  const dstore = new DefendStore({ s3: s.defend, bucket: s.bucket, instance: s.instance });
  const loaded = await loadLedger(dstore);
  const ledger_integrity: ProofRecord["ledger_integrity"] = !loaded.ok
    ? loaded.reason
    : loaded.state.tip === null
      ? "absent"
      : "ok";
  const scan = await dstore.scan([LEDGER_PREFIX]);
  const entries: Record<string, Json>[] = [];
  for (const key of scan.keys) {
    const got = await dstore.read(key);
    if (got.state !== "present") continue;
    const parsed = parseCanonical(got.text);
    if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value))
      continue;
    entries.push(parsed.value as Record<string, Json>);
  }
  const signed = await signedItems(entries, sinceMs, dstore);
  const ledger: LedgerRec[] = [];
  const signedAt = new Map<LedgerRec, string>();
  for (const e of entries) {
    if (typeof e.at !== "string" || Date.parse(e.at) < sinceMs) continue;
    const kind = String(e.kind);
    const all = strings(e);
    const actHash = typeof e.act_hash === "string" ? e.act_hash : null;
    const own = actBodyOf(e);
    const call = objOf(e.call);
    const step = kind === "plan_step_outcome" ? objOf(e.step) : null;
    const item = numOf(call?.item) ?? numOf(step?.n);
    const items = actHash === null ? undefined : signed.get(actHash);
    const about = item === null ? undefined : items?.get(item);
    const mode = objOf(call?.session)?.mode;
    const cursor = e.cursor as { act?: unknown } | undefined;
    const action_id =
      (own !== null ? items?.get(0)?.action : null) ??
      about?.action ??
      (typeof cursor?.act === "string" ? cursor.act : null) ??
      all.find((x) => actIds.has(x)) ??
      null;
    const finding_id = all.find((x) => FINDING_ID.test(x)) ?? null;
    const refusal = e.refusal as Json | undefined;
    const rec: LedgerRec = {
      seq: e.seq as number,
      kind,
      at: e.at,
      act: actHash === null ? null : actHash.slice(0, 12),
      act_full: actHash,
      action_id,
      case_id:
        all.map((x) => caseOf.get(x)).find((x) => x !== undefined) ??
        (finding_id === null ? null : (caseOfFinding.get(finding_id) ?? null)),
      finding_id,
      follow_targets:
        kind === "follow_fired" ? strings(e.follow).filter((x) => x.includes(":") || x.includes("/")) : [],
      t: TIMED.has(kind) ? e.at : null,
      refusal:
        typeof refusal === "string"
          ? refusal
          : typeof (refusal as { code?: unknown } | undefined)?.code === "string"
            ? ((refusal as { code: string }).code as string)
            : null,
      item,
      outcome: strOf((call ?? step ?? objOf(e.follow))?.outcome),
      target: about?.target ?? null,
      mode: mode === "act" || mode === "revert" ? mode : null,
    };
    if (kind === "accepted" && own !== null && typeof own.created === "string") signedAt.set(rec, own.created);
    ledger.push(rec);
  }
  // An act is bound to a case through any of its entries; carry the case to the act's other entries.
  const actCase = new Map<string, string>();
  for (const l of ledger)
    if (l.case_id !== null && l.act !== null && !actCase.has(l.act)) actCase.set(l.act, l.case_id);
  for (const l of ledger) if (l.case_id === null && l.act !== null) l.case_id = actCase.get(l.act) ?? null;
  ledger.sort((a, b) => a.seq - b.seq);
  // When a keeper signed for a case: the earliest act body a keeper signed that is bound to it.
  const keeper_signed_at: Record<string, string> = {};
  for (const [l, at] of signedAt) {
    if (l.case_id === null) continue;
    const had = keeper_signed_at[l.case_id];
    if (had === undefined || at < had) keeper_signed_at[l.case_id] = at;
  }

  // The run's own machinery: the call log, the analysis rows and the union inventory.
  const rb = input.records;
  const attacks = await readAttacks(rb, run);
  const { attacker, scripted } = await readChainRecords(rb, run);
  const analysis = await readAnalysis(rb, run);
  const inventory = await readInventory(rb, run);

  return {
    schema: 1,
    run,
    release_sha256: input.release_sha256,
    product_commit: input.product_commit,
    baseline,
    findings,
    cases,
    ledger,
    runs,
    attacks,
    attacker,
    scripted,
    analysis,
    inventory,
    keeper_signed_at,
    ledger_integrity,
    window,
  };
}
