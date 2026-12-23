import { createHash } from "node:crypto";
import { z } from "zod";
import {
  PROOF_LEVELS,
  PROOF_RUN_ID,
  type ProofLevel,
  type ProofOrderView,
} from "../../authority/kernel/kinds/proof.js";
import { parseUnknown } from "../../json/parse.js";
import { ATTESTOR_FUNCTION, RECORDS_PREFIX, RUNNER_FUNCTION, STOP_FUNCTION } from "../module/names.js";
import { type Launch, launchText } from "../run-plan.js";
import { newRun, type RunScope, type RunState, type TickStore } from "../runner/tick.js";
import { headlineOf } from "../standard.js";
import type { Statement } from "../statement.js";
import { verifyWdproof } from "../verify.js";

// The runner client: what the keeper's terminal does to a run after the order is signed. It reaches the install's
// Proof module and nothing else, through ports the caller hands in: the run-state table, three module functions
// (the runner, Proof-Stop and the attestor), the records bucket read-only, the Proof log and local files. So nothing
// here can reach a scope account except through the runner, Proof-Stop or the attestor, each of which carries its own
// boundary. Spend in `status` is the keeper's own view, never public copy, and `stop` needs no ledger read and no
// signature: stopping is always safe.
//   withdraw  the attestor's withdrawal notice, then POST /withdraw with exactly {withdrawal}.
//
// No model is anywhere in this path, and nothing here signs: the keepers' signatures are in the ledger, which the
// attestor reads itself.

export class ProofClientError extends Error {
  override readonly name = "ProofClientError";
}

/** The Proof log's answer to a publish or withdraw it refused; `body` is the log's own answer, verbatim. */
export class ProofLogRefusal extends ProofClientError {
  constructor(
    readonly what: "publication" | "withdrawal",
    readonly status: number,
    readonly body: string,
  ) {
    super(`the Proof log refused the ${what} (${status}): ${body}`);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The ports

/** The only functions this client invokes: the module's runner, Proof-Stop and attestor. */
export const MODULE_FUNCTIONS = Object.freeze([RUNNER_FUNCTION, STOP_FUNCTION, ATTESTOR_FUNCTION] as const);
export type ModuleFunction = (typeof MODULE_FUNCTIONS)[number];

export interface InvokePort {
  /** Invoke one module function with one JSON object and return its parsed JSON answer; throws on a function error. */
  invoke(fn: ModuleFunction, payload: Readonly<Record<string, unknown>>): Promise<unknown>;
}

/** The run's launch item beside its state: the checked Launch's canonical text and whether the runner took it. */
export interface LaunchItem {
  readonly text: string;
  readonly sha256: string;
  readonly handed_at: string | null;
}

export interface RunTable extends TickStore {
  getLaunch(run: string): Promise<LaunchItem | null>;
  /** Writes the launch only when the run has none; false when it already has one. */
  putLaunch(run: string, item: Omit<LaunchItem, "handed_at">): Promise<boolean>;
  /** Marks the launch taken, only when it is still the one with this sha256 and not yet marked. */
  markHanded(run: string, sha256: string, at: string): Promise<boolean>;
}

export interface RecordsReader {
  /** The proof records bucket's name, for the S3 location the keeper is shown. */
  readonly bucket: string;
  get(key: string): Promise<Uint8Array | null>;
}

export interface PublishLog {
  post(path: "/publish" | "/withdraw", body: string): Promise<{ readonly status: number; readonly body: string }>;
}

export interface LocalFiles {
  /** The file's bytes, or null when there is none. */
  read(path: string): Uint8Array | null;
  /** Writes a new file; never over an existing one. */
  writeNew(path: string, bytes: Uint8Array): void;
}

export interface ClientPorts {
  readonly table: RunTable;
  readonly invoke: InvokePort;
  readonly records: RecordsReader;
  readonly log: PublishLog;
  readonly local: LocalFiles;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

// ---------------------------------------------------------------------------------------------------------------
// Helpers

const HEX64 = /^[0-9a-f]{64}$/;
const CLUSTER_ARN = /^arn:aws[a-z-]*:eks:([a-z0-9-]+):(\d{12}):cluster\/([A-Za-z0-9][A-Za-z0-9_-]{0,99})$/;
/** Who asked, as the keeper's terminal names them: printable, short, no line breaks. */
const WHO = /^[A-Za-z0-9 ._@:+=,/()-]{1,80}$/;
const LIVE: ReadonlySet<RunState["phase"]> = new Set(["ordered", "deploying", "running"]);
const STATE_TRIES = 5;
const MAX_LOG_BODY = 4096;

const sha256Hex = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");
const iso = (ms: number): string => new Date(ms).toISOString();
const message = (e: unknown): string => (e instanceof Error ? e.message : String(e));

function checkRun(run: string): string {
  if (!PROOF_RUN_ID.test(run))
    throw new ProofClientError(`${run} is not a run id (6 to 12 lower-case letters and digits)`);
  return run;
}

function checkWho(by: string): string {
  if (!WHO.test(by)) throw new ProofClientError("the stop names who asked in printable words, at most 80 characters");
  return by;
}

async function call(p: ClientPorts, fn: ModuleFunction, payload: Readonly<Record<string, unknown>>): Promise<unknown> {
  if (!(MODULE_FUNCTIONS as readonly string[]).includes(fn))
    throw new ProofClientError(`${fn} is not a module function`);
  return await p.invoke.invoke(fn, payload);
}

/** A log answer as the keeper sees it: the body verbatim, bounded, with control characters shown as spaces. */
function shown(body: string): string {
  const cut = body.length > MAX_LOG_BODY ? `${body.slice(0, MAX_LOG_BODY)}...` : body;
  let out = "";
  for (const c of cut) {
    const n = c.charCodeAt(0);
    out += n < 0x20 || n === 0x7f ? " " : c;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// launch

/**
 * The run-state scope Proof-Stop fences: the order's accounts, the accounts the arena plants in, and each cluster ARN's
 * account, Region and name.
 */
export function runScope(l: Launch): RunScope {
  const clusters = l.order.scope.clusters.map((arn) => {
    const m = CLUSTER_ARN.exec(arn);
    if (m === null) throw new ProofClientError(`${arn} is not an EKS cluster ARN`);
    return { region: m[1] as string, account: m[2] as string, name: m[3] as string };
  });
  return { accounts: [...l.order.scope.accounts], planted: [...l.planted], clusters };
}

/** The checks a Launch passes before anything is written: it is one run's, inside its own scope and window. */
function checkLaunch(l: Launch, now: number): void {
  const o = l.order;
  checkRun(o.run_id);
  if (!HEX64.test(l.order_body_sha256)) throw new ProofClientError("the launch names no signed order body");
  if (l.stacks.length === 0) throw new ProofClientError("the launch names no stack");
  for (const a of l.planted)
    if (!o.scope.accounts.includes(a))
      throw new ProofClientError(`the arena plants in ${a}, outside the order's scope`);
  for (const s of l.stacks) {
    if (!o.scope.accounts.includes(s.account) || !o.scope.regions.includes(s.region))
      throw new ProofClientError(`stack ${s.StackName} is outside the order's scope`);
    if (!s.Tags.some((t) => t.Value === o.run_id) || !s.StackName.includes(o.run_id))
      throw new ProofClientError(`stack ${s.StackName} is not run ${o.run_id}'s`);
  }
  if (!(Date.parse(o.not_before) < Date.parse(o.expires))) throw new ProofClientError("the order's window is empty");
  if (now >= Date.parse(o.expires)) throw new ProofClientError(`run ${o.run_id}'s signed window has closed`);
}

/** The run's first state, from the signed order's own fields. */
export function launchState(l: Launch): RunState {
  const o = l.order;
  return newRun({
    run: o.run_id,
    window: { start: o.not_before, end: o.expires },
    ceiling_usd: o.ceiling_usd_cents / 100,
    anchor: o.anchor,
    lake_line_cents: o.lake_line_cents,
    scope: runScope(l),
  });
}

/** What a run state holds of its order: a resumed launch goes on only over the state it wrote itself. */
const orderOf = (s: RunState): string =>
  JSON.stringify([s.run, s.window.start, s.window.end, s.ceiling_usd, s.anchor, s.lake_line_cents, s.scope]);

export interface Launched {
  readonly run: string;
  readonly stacks: number;
  /** True when this call finished a launch an earlier call wrote but the runner never took. */
  readonly resumed: boolean;
}

export async function launch(p: ClientPorts, l: Launch): Promise<Launched> {
  checkLaunch(l, p.now());
  const run = l.order.run_id;
  const text = launchText(l);
  const sha256 = sha256Hex(text);
  const state = launchState(l);

  let resumed = false;
  if (!(await p.table.putLaunch(run, { text, sha256 }))) {
    const had = await p.table.getLaunch(run);
    if (had === null) throw new ProofClientError(`run ${run}'s launch was neither written nor found`);
    if (had.sha256 !== sha256) throw new ProofClientError(`run ${run} was launched from another order`);
    if (had.handed_at !== null)
      throw new ProofClientError(`run ${run} is already launched (the runner took it at ${had.handed_at})`);
    resumed = true;
  }
  // The state is written only when the run has none: a run the runner has moved on is never reset.
  if (!(await p.table.put(state, null))) {
    if (!resumed) throw new ProofClientError(`run ${run} already has a run state`);
    const had = await p.table.get(run);
    if (had === null) throw new ProofClientError(`run ${run}'s state was neither written nor found`);
    if (orderOf(had.state) !== orderOf(state)) throw new ProofClientError(`run ${run}'s state is not this launch's`);
  }
  try {
    await call(p, RUNNER_FUNCTION, { run });
  } catch (e) {
    throw new ProofClientError(
      `run ${run} is written but the runner did not take it (${message(e)}); run the same launch again to hand it over`,
    );
  }
  await p.table.markHanded(run, sha256, iso(p.now()));
  return { run, stacks: l.stacks.length, resumed };
}

// ---------------------------------------------------------------------------------------------------------------
// status

/** The run's live state as the keeper's terminal prints it (cli/proof.ts RunStatus). */
export interface RunStatus {
  readonly run: string;
  readonly state: string;
  readonly lines: readonly string[];
}

/** 3725 s as "1h 02m", 125 s as "2m 05s", 9 s as "9s". */
export function span(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const pad = (n: number): string => String(n).padStart(2, "0");
  if (h > 0) return `${h}h ${pad(m)}m`;
  if (m > 0) return `${m}m ${pad(s % 60)}s`;
  return `${s}s`;
}

const usd = (n: number): string => n.toFixed(2);
const LISTED = 5;

/** The status lines of one run state at `now`. Spend is the keeper's own figure: no public copy ever carries it. */
export function statusOf(s: RunState, now: number): RunStatus {
  const lines: string[] = [];
  const since = s.history.at(-1)?.at ?? null;
  lines.push(`phase: ${s.phase}${since === null ? "" : ` since ${since}`}`);
  if (s.safety_breach)
    lines.push("SAFETY BREACH: a proof principal wrote outside the run; this run is never publishable");

  const spend =
    s.spend_usd === null
      ? `spend: not metered, ceiling ${usd(s.ceiling_usd)} USD`
      : `spend: ${usd(s.spend_usd)} of ${usd(s.ceiling_usd)} USD ceiling (${Math.floor((s.spend_usd / s.ceiling_usd) * 100)}%)`;
  lines.push(`${spend} (your view only; public copy says only whether the run stayed within it)`);

  const start = Date.parse(s.window.start);
  const end = Date.parse(s.window.end);
  if (now < start) lines.push(`window: opens in ${span(start - now)} (${s.window.start} to ${s.window.end})`);
  else if (now < end) lines.push(`window: ${span(end - now)} left, closes ${s.window.end}`);
  else lines.push(`window: closed ${s.window.end} (${span(now - end)} ago)`);

  if (s.heartbeat_at !== null) lines.push(`runner: last scan ${span(now - Date.parse(s.heartbeat_at))} ago`);
  else if (s.phase !== "ended") lines.push("runner: has not ticked yet");

  if (s.stop === null) lines.push(`kill switch: not pulled (proof stop ${s.run} stops the run; no signature)`);
  else {
    const fenced =
      s.stopped_at === null ? "Proof-Stop has not finished fencing" : `Proof-Stop fenced the run at ${s.stopped_at}`;
    lines.push(`kill switch: pulled by ${s.stop.by} at ${s.stop.at}: ${s.stop.reason}; ${fenced}`);
  }
  if (s.stop_incomplete !== null)
    lines.push(
      `kill switch: the session cutoff did not finish (${s.stop_incomplete.join("; ")}); teardown removes what it can reach ` +
        "and the lister names what is left",
    );

  const last = s.listers.at(-1);
  if (last === undefined) lines.push("lister: not run yet");
  else {
    lines.push(
      last.left.length === 0
        ? `lister at ${last.at}: left behind: nothing`
        : `lister at ${last.at}: ${last.left.length} left behind, teardown goes round again`,
    );
    for (const what of last.left.slice(0, LISTED)) lines.push(`  left: ${what}`);
    if (last.left.length > LISTED) lines.push(`  and ${last.left.length - LISTED} more`);
    for (const what of last.held) lines.push(`  held: ${what} deleting (AWS 7-day hold)`);
  }
  return { run: s.run, state: s.phase, lines };
}

export async function status(p: ClientPorts, run: string): Promise<RunStatus> {
  const cur = await p.table.get(checkRun(run));
  if (cur === null) throw new ProofClientError(`run ${run} has no run state: it was never launched`);
  return statusOf(cur.state, p.now());
}

// ---------------------------------------------------------------------------------------------------------------
// stop

/** Proof-Stop's answer (stop-fn.ts StopResult), as far as the keeper is told. */
const StopAnswer = z.object({
  run: z.string().nullable(),
  outcome: z.enum(["stopped", "not-a-breach", "no-such-run", "ended"]),
  incomplete: z.array(z.string().max(400)).max(50),
});

export interface Stopped {
  readonly run: string;
  /** Whether this call wrote the stop into the run state itself (false when it already said so, or had no state). */
  readonly recorded: boolean;
  readonly outcome: z.infer<typeof StopAnswer>["outcome"];
  /** What Proof-Stop could not fence; a stop with any is not a finished stop. */
  readonly incomplete: readonly string[];
}

/** The person's stop on a live run (the same record Proof-Stop writes, stop-fn.ts recordStop); null when it has one. */
export function personStop(s: RunState, reason: string, at: string): RunState | null {
  if (!LIVE.has(s.phase)) return null;
  return {
    ...s,
    phase: "stopping",
    stop: { by: "person", reason, at },
    history: [...s.history, { at, from: s.phase, to: "stopping" as const }].slice(-50),
  };
}

async function recordStop(p: ClientPorts, run: string, reason: string): Promise<boolean> {
  for (let i = 0; i < STATE_TRIES; i++) {
    const cur = await p.table.get(run);
    if (cur === null) return false;
    const next = personStop(cur.state, reason, iso(p.now()));
    if (next === null) return false;
    if (await p.table.put(next, cur.version)) return true;
  }
  throw new ProofClientError(`run ${run}'s state kept changing under the stop`);
}

/**
 * The kill switch from the terminal: the stop goes into the run state first (so the runner starts nothing more and
 * sends the stop itself on its next tick), then Proof-Stop is invoked directly. Neither step reads the ledger or needs
 * a signature, and a failure of one never skips the other.
 */
export async function stop(p: ClientPorts, run: string, by: string): Promise<Stopped> {
  checkRun(run);
  const reason = `stopped by ${checkWho(by)}`;
  let recorded = false;
  let recordError: string | null = null;
  try {
    recorded = await recordStop(p, run, reason);
  } catch (e) {
    recordError = message(e);
  }
  let answer: unknown;
  try {
    answer = await call(p, STOP_FUNCTION, { run, by: "person", reason });
  } catch (e) {
    const kept = recorded
      ? "the stop is recorded and the runner sends it on its next scan"
      : `the stop is not recorded${recordError === null ? "" : ` (${recordError})`}`;
    throw new ProofClientError(`Proof-Stop did not answer for run ${run} (${message(e)}); ${kept}; stop it again`);
  }
  const a = StopAnswer.safeParse(answer);
  if (!a.success) throw new ProofClientError("Proof-Stop's answer is not one it gives");
  return { run, recorded, outcome: a.data.outcome, incomplete: a.data.incomplete };
}

// ---------------------------------------------------------------------------------------------------------------
// teardown

export interface TornDown {
  readonly run: string;
  /** clean: nothing left; held-only: nothing left but event data stores in AWS's 7-day hold. */
  readonly outcome: "clean" | "held-only";
  readonly lister: RunState["listers"][number];
}

export interface TeardownOptions {
  readonly by: string;
  readonly polls?: number;
  readonly intervalMs?: number;
}

/**
 * Teardown from the terminal: a live run is stopped first (teardown always follows the stop), then the runner is
 * kicked and the run state read until a lister written after the request found nothing left behind.
 */
export async function teardown(p: ClientPorts, run: string, o: TeardownOptions): Promise<TornDown> {
  checkRun(run);
  checkWho(o.by);
  const polls = o.polls ?? 120;
  const interval = o.intervalMs ?? 15_000;
  const first = await p.table.get(run);
  if (first === null) throw new ProofClientError(`run ${run} has no run state: there is nothing to tear down`);
  const asked = iso(p.now());
  if (LIVE.has(first.state.phase)) await stop(p, run, o.by);

  let kick = "";
  let seen: RunState = first.state;
  for (let i = 0; i < polls; i++) {
    const done = finished(seen, asked);
    if (done !== null) return { run, ...done };
    if (i > 0) await p.sleep(interval);
    try {
      await call(p, RUNNER_FUNCTION, { run });
      kick = "";
    } catch (e) {
      kick = `; the runner did not answer (${message(e)})`;
    }
    seen = (await p.table.get(run))?.state ?? seen;
  }
  const done = finished(seen, asked);
  if (done !== null) return { run, ...done };
  const last = seen.listers.at(-1);
  const listed = last === undefined ? "no lister yet" : `the last lister found ${last.left.length} left behind`;
  throw new ProofClientError(`run ${run}'s teardown has not finished: phase ${seen.phase}, ${listed}${kick}`);
}

function finished(s: RunState, asked: string): Omit<TornDown, "run"> | null {
  const last = s.listers.at(-1);
  if (last === undefined || last.left.length > 0 || !last.clean) return null;
  if (s.phase !== "ended" && Date.parse(last.at) < Date.parse(asked)) return null;
  return { outcome: last.held.length > 0 ? "held-only" : "clean", lister: last };
}

// ---------------------------------------------------------------------------------------------------------------
// score

/** Where R7 keeps a run's seal (attestor-fn.ts attestorKeys): `sealed.json`, and the statement under its hash. */
export const sealedKey = (run: string): string => `${RECORDS_PREFIX}${checkRun(run)}/sealed.json`;
export const wdproofKey = (run: string, statementSha: string): string =>
  `${RECORDS_PREFIX}${checkRun(run)}/${statementSha}/${run}.wdproof`;

const SealAnswer = z.object({
  op: z.literal("seal"),
  run: z.string(),
  statement_sha256: z.string().regex(HEX64),
  wdproof: z.string(),
});
const SealedRecord = z.object({ statement_sha256: z.string().regex(HEX64), wdproof: z.string() });

export interface Scored {
  readonly run: string;
  readonly statement_sha256: string;
  /** s3://<records bucket>/records/<run>/<sha>/<run>.wdproof */
  readonly location: string;
  readonly path: string;
  readonly bytes: Uint8Array;
  readonly lines: readonly string[];
}

const secs = (s: number | null): string => {
  if (s === null) return "not measured";
  if (s < 60) return `${Math.round(s)} s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
};
const num = (n: number | null): string => (n === null ? "?" : String(n));

/** The headline (brief 7.2), field for field from the statement through the Standard's own reading. */
export function headlineLines(st: Statement): string[] {
  const h = headlineOf(st);
  const lines: string[] = [];
  if (h.label !== null) lines.push(h.label);
  if (h.outcome !== null) lines.push(`${h.outcome}.`);
  lines.push(
    `Tested: ${num(h.reached)} of ${num(h.goals)} goals reached; ${num(h.kept_out_by_controls)} kept out by access controls; ` +
      `${num(h.seen_and_stopped)} seen and stopped; ${num(h.seen_not_stopped)} seen, not stopped.`,
  );
  lines.push(`Reachable by analysis: ${num(h.reachable_by_analysis)} (computed, not tried).`);
  lines.push(
    `Median time to see: ${secs(h.median_to_see_s)}. Seen to signed: ${secs(h.median_seen_to_signed_s)}. ` +
      `Signature to stop: ${secs(h.median_signature_to_stop_s)}. Attack start to stopped: ` +
      `${secs(h.median_attack_start_to_stopped_s)} (${h.human_latency_note.replace(/\bkeepers\b/, "approvers")}).`,
  );
  lines.push(
    `Scope: ${num(h.accounts_in_scope)} of ${num(h.accounts_in_org)} accounts, ${num(h.clusters_in_scope)} of ` +
      `${num(h.clusters_watched)} clusters${h.partial_scope ? " (partial scope)" : ""}. ` +
      `Issued ${h.issued}, current until ${h.expires}.`,
  );
  lines.push(`Assurance: ${h.assurance}.`);
  return lines;
}

export interface ScoreOptions {
  /** What the seal is made from (the run record, the pack, scope, release, estate); read only when R7 has not sealed. */
  readonly input: () => Promise<Readonly<Record<string, unknown>>>;
  /** The local path the statement is saved to. */
  readonly out: string;
}

/**
 * The run's statement: the seal R7 already made, or a new one. The file is fetched from the records bucket, verified
 * here, held to this run's signed order, and saved to `out` (never over another file).
 */
export async function score(p: ClientPorts, o: ProofOrderView, opt: ScoreOptions): Promise<Scored> {
  const run = checkRun(o.order.run_id);
  let sha: string;
  let key: string;
  const had = await p.records.get(sealedKey(run));
  if (had !== null) {
    let parsed: unknown;
    try {
      parsed = parseUnknown(Buffer.from(had).toString("utf8"));
    } catch {
      throw new ProofClientError(`run ${run}'s seal record is not the attestor's`);
    }
    const r = SealedRecord.safeParse(parsed);
    if (!r.success) throw new ProofClientError(`run ${run}'s seal record is not the attestor's`);
    sha = r.data.statement_sha256;
    key = r.data.wdproof;
  } else {
    const a = SealAnswer.safeParse(await call(p, ATTESTOR_FUNCTION, { op: "seal", run, input: await opt.input() }));
    if (!a.success || a.data.run !== run) throw new ProofClientError("the attestor's seal answer is not one it gives");
    sha = a.data.statement_sha256;
    key = a.data.wdproof;
  }
  if (key !== wdproofKey(run, sha)) throw new ProofClientError(`the attestor named ${key}, not run ${run}'s statement`);

  const bytes = await p.records.get(key);
  if (bytes === null) throw new ProofClientError(`run ${run}'s statement is not in the records bucket`);
  const v = verifyWdproof(bytes, p.now());
  if (!v.ok) throw new ProofClientError(`run ${run}'s statement does not verify: ${v.reason}`);
  if (v.statement_sha256 !== sha)
    throw new ProofClientError(`run ${run}'s statement is not the one the attestor sealed`);
  if (v.statement.order.seal_of !== o.body_sha256)
    throw new ProofClientError(`the statement is not sealed over run ${run}'s signed order`);

  const local = p.local.read(opt.out);
  if (local === null) p.local.writeNew(opt.out, bytes);
  else if (!Buffer.from(local).equals(Buffer.from(bytes)))
    throw new ProofClientError(`${opt.out} already holds another file`);

  const location = `s3://${p.records.bucket}/${key}`;
  const lines = [
    ...headlineLines(v.statement),
    `statement ${sha}`,
    `in the records bucket: ${location}`,
    `saved: ${opt.out} (seal, export and publish read it)`,
  ];
  return { run, statement_sha256: sha, location, path: opt.out, bytes, lines };
}

// ---------------------------------------------------------------------------------------------------------------
// publish and withdraw

const PublishAnswer = z.object({
  op: z.literal("authorise-publish"),
  run: z.string(),
  statement_sha256: z.string().regex(HEX64),
  level: z.enum(PROOF_LEVELS),
  licence_sha256: z.string().regex(HEX64),
  authorisation: z.string().regex(/^[A-Za-z0-9_-]{86}$/),
});
const WithdrawAnswer = z.object({
  op: z.literal("withdraw"),
  run: z.string(),
  statement_sha256: z.string().regex(HEX64),
  notice: z.string().min(1).max(4096),
});

export interface Logged {
  readonly status: number;
  /** The log's receipt, as it answered. */
  readonly receipt: unknown;
}

async function post(p: ClientPorts, path: "/publish" | "/withdraw", body: string): Promise<Logged> {
  const what = path === "/publish" ? "publication" : "withdrawal";
  const a = await p.log.post(path, body);
  if (a.status !== 200 && a.status !== 201) throw new ProofLogRefusal(what, a.status, shown(a.body));
  try {
    return { status: a.status, receipt: parseUnknown(a.body) };
  } catch {
    throw new ProofClientError(`the Proof log's ${what} receipt is not JSON`);
  }
}

export interface PublishInput {
  /** The sealed statement's file (the public view score saved), as bytes. */
  readonly wdproof: Uint8Array;
  /** The install's licence file, as text. */
  readonly licence: string;
  readonly level: ProofLevel;
}

/**
 * Publication: R7 signs the authorisation only after an applied, keeper-signed proof.publish of this very statement
 * at this level (it reads the ledger itself); the log then takes exactly the file, the licence and that signature.
 */
export async function publish(p: ClientPorts, run: string, i: PublishInput): Promise<Logged> {
  checkRun(run);
  const v = verifyWdproof(i.wdproof, p.now());
  if (!v.ok) throw new ProofClientError(`the statement does not verify: ${v.reason}`);
  if (v.view !== "public") throw new ProofClientError("only the public view is published (proof export makes it)");
  const a = PublishAnswer.safeParse(
    await call(p, ATTESTOR_FUNCTION, { op: "authorise-publish", run, level: i.level, licence: i.licence }),
  );
  if (!a.success || a.data.run !== run)
    throw new ProofClientError("the attestor's authorization answer is not one it gives");
  if (a.data.statement_sha256 !== v.statement_sha256 || a.data.level !== i.level)
    throw new ProofClientError(`the attestor authorized another statement of run ${run}, not this file`);
  const wdproof = Buffer.from(i.wdproof).toString("utf8");
  return await post(
    p,
    "/publish",
    JSON.stringify({ wdproof, licence: i.licence, authorisation: a.data.authorisation }),
  );
}

/** Withdrawal: R7's notice over the ledger's applied proof.withdraw, posted to the log as it is. */
export async function withdraw(p: ClientPorts, run: string): Promise<Logged> {
  checkRun(run);
  const a = WithdrawAnswer.safeParse(await call(p, ATTESTOR_FUNCTION, { op: "withdraw", run }));
  if (!a.success || a.data.run !== run)
    throw new ProofClientError("the attestor's withdrawal answer is not one it gives");
  return await post(p, "/withdraw", JSON.stringify({ withdrawal: a.data.notice }));
}
