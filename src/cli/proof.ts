// `warden proof`: a Proof run from the keeper's terminal (brief 4.1). preflight prices and gates a request, plan
// renders what the keeper signs, up hands the runner the stacks of a signed order, status/stop/score follow the run,
// seal/export/verify handle the statement, publish/withdraw send a signed publication or withdrawal to the Proof log,
// reprove/renew draft the next run, and down tears the run down and proves nothing was left. Starting is a signed
// `proof.order`, publishing a signed `proof.publish`, withdrawing a signed `proof.withdraw`; stopping needs no
// signature. This command never signs, and this entry point creates nothing itself: the runner's roles do, inside the
// order's boundary and window. Its live reach is the install's Proof module in the hub (proof-live.ts).

import { createPublicKey, type KeyObject } from "node:crypto";
import { closeSync, openSync, readdirSync, readFileSync, statSync, writeSync } from "node:fs";
import { join, relative, sep } from "node:path";
import type { ProofLevel, ProofOrderView, ProofRecords } from "../authority/kernel/kinds/proof.js";
import { createObsLogger } from "../log.js";
import { UsageError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { ownStdout } from "../obs/stdio-guard.js";
import type { KeySource } from "../proof/digest.js";
import { verifyEvidence } from "../proof/evidence.js";
import { type ListerInput, lister } from "../proof/lister.js";
import {
  type ClientPorts,
  ProofClientError,
  launch as runnerLaunch,
  publish as runnerPublish,
  score as runnerScore,
  status as runnerStatus,
  stop as runnerStop,
  teardown as runnerTeardown,
  withdraw as runnerWithdraw,
  type Stopped,
} from "../proof/live/runner-client.js";
import { ProofRenderError } from "../proof/names.js";
import {
  buildPlan,
  type Launch,
  launchFor,
  launchText,
  type Measured,
  nextRequest,
  PLAN_SCHEMA,
  type ProofPlan,
  type ProofRequest,
  preflight,
} from "../proof/run-plan.js";
import { judgeStandard } from "../proof/standard.js";
import { canonicalJson, publicView } from "../proof/statement.js";
import { MAX_WDPROOF_BYTES, verifyWdproof } from "../proof/verify.js";
import { proofBuildRefusal } from "../release/build-kind.js";
import { foldFor } from "./authority.js";
import type { ProofCommand } from "./proof-args.js";
import { openProofEstate, type ProofEstate } from "./proof-estate.js";
import { hubClientPorts, openHubAws, terminalWho } from "./proof-live.js";
import { PROOF_WORDS } from "./proof-words.js";
import type { CommandResult, ReadContext } from "./types.js";

export type { ProofCommand, ProofVerb } from "./proof-args.js";
export { PROOF_VERBS, parseProof } from "./proof-args.js";

const MAX_INPUT_BYTES = 4 * 1024 * 1024;

/** The run's live state as the runner keeps it. */
export interface RunStatus {
  readonly run: string;
  readonly state: string;
  readonly lines: readonly string[];
}

/** What the command reads and hands on. Tests pass stubs; nothing here reaches a real estate in a test. */
export interface ProofDeps {
  readonly now: () => number;
  readonly read: (path: string) => Buffer;
  readonly writeNew: (path: string, text: string) => void;
  /** Every applied order in the folded ledger (an export with --from), with what ended and sealed it. */
  readonly orders: (from: string | undefined) => Promise<ProofRecords>;
  /** Preflight's live measurements: trail volume, the run estimate, the readiness gates, the cluster canaries. */
  readonly measure: (r: ProofRequest) => Promise<Measured>;
  /** Hands a checked launch to the runner, which creates the stacks under its own run session. */
  readonly launch: (l: Launch) => Promise<void>;
  readonly status: (o: ProofOrderView) => Promise<RunStatus>;
  /** The kill switch (R6): fence every proof principal, stop every executor, start teardown. No signature. */
  readonly stop: (run: string) => Promise<Pick<Stopped, "outcome" | "incomplete">>;
  /** The attestor's seal of the run (made now, or the one it made), verified and saved to `out`; the headline lines. */
  readonly score: (o: ProofOrderView, out: string, plan: ProofPlan | undefined) => Promise<readonly string[]>;
  /** The runner's teardown (R1b), in the brief's order; returns when it has finished. */
  readonly teardown: (o: ProofOrderView) => Promise<void>;
  /** What is still there, read in every account and Region of the order's scope and every cluster. */
  readonly inventory: (o: ProofOrderView) => Promise<Omit<ListerInput, "run">>;
  /** Every file under an evidence pack's directory, by its path relative to it with `/` separators. */
  readonly readDir: (path: string) => ReadonlyMap<string, Uint8Array>;
  /**
   * CloudTrail's public keys for the digest and sign files, by fingerprint, from AWS's own ListPublicKeys in each
   * Region; never a key the evidence carries.
   */
  readonly publicKeys: (regions: readonly string[], from: string, to: string) => Promise<KeySource>;
  /**
   * The attestor's authorisation over the ledger's applied proof.publish, then the Proof log's POST /publish of exactly
   * the file, the licence and that authorisation; the log's receipt as text.
   */
  readonly publish: (
    run: string,
    p: { readonly wdproof: Uint8Array; readonly licence: string; readonly level: ProofLevel },
  ) => Promise<string>;
  /** The attestor's notice over the ledger's applied proof.withdraw, posted to the Proof log; the log's receipt. */
  readonly withdraw: (run: string) => Promise<string>;
  /** Called once when the command is done, whether it worked or not. */
  readonly close?: () => Promise<void> | void;
}

// ---------------------------------------------------------------------------------------------------------------
//
// The verbs

const exit = (code: number): CommandResult => ({ kind: "exit", code });

function json<T>(deps: ProofDeps, path: string, what: string): T {
  const bytes = deps.read(path);
  if (bytes.length > MAX_INPUT_BYTES) throw new ProofRenderError(`${what}: too large`);
  try {
    return JSON.parse(bytes.toString("utf8")) as T;
  } catch {
    throw new ProofRenderError(`${what}: not JSON`);
  }
}

function readPlan(deps: ProofDeps, path: string): ProofPlan {
  const p = json<ProofPlan>(deps, path, "the plan");
  if (p?.schema !== PLAN_SCHEMA) throw new ProofRenderError("the plan: not a Proof plan");
  return p;
}

/** The applied order of a run, newest first if the ledger somehow held two (the fold refuses a repeat). */
function orderOf(records: ProofRecords, run: string): ProofOrderView | null {
  const all = records.orders.filter((o) => o.order.run_id === run);
  return all.length === 0 ? null : (all[all.length - 1] as ProofOrderView);
}

const money = (cents: number): string => `${Math.floor(cents / 100)}.${String(cents % 100).padStart(2, "0")}`;

async function runPreflight(deps: ProofDeps, r: ProofRequest, say: (s: string) => void): Promise<boolean> {
  const pf = preflight(r, await deps.measure(r));
  say(`scope: ${pf.share.in_scope} of ${pf.share.in_org} accounts${pf.share.partial ? " (partial scope)" : ""}`);
  for (const c of pf.clusters) say(`cluster ${c.cluster}: ${c.line}`);
  say(`anchor: ${pf.anchor === "lake" ? "CloudTrail Lake" : PROOF_WORDS.trailAnchor}`);
  say(
    `estimate: ${money(pf.estimate_cents)} USD (Lake line ${money(pf.lake_line_cents)}) against a ceiling of ${money(r.ceiling_usd_cents)}`,
  );
  for (const b of pf.blockers) say(`not ready: ${b}`);
  say(pf.orderable ? "ready: the order can be signed" : "not ready: the order cannot be signed");
  return pf.orderable;
}

async function proofVerb(cmd: ProofCommand, deps: ProofDeps, say: (s: string) => void): Promise<CommandResult> {
  switch (cmd.verb) {
    case "preflight":
      return exit(
        (await runPreflight(deps, json(deps, cmd.file as string, "the request"), say)) ? ExitCode.OK : ExitCode.FAILED,
      );
    case "plan": {
      const r = json<ProofRequest>(deps, cmd.file as string, "the request");
      const plan = buildPlan(r, preflight(r, await deps.measure(r)));
      deps.writeNew(cmd.out as string, `${JSON.stringify(plan, null, 2)}\n`);
      say(`proof.order fields to sign: ${canonicalJson(plan.order)}`);
      for (const c of plan.change_set.creates) say(`creates: ${c}`);
      say(`change set ${plan.change_set_sha256}; ${PROOF_WORDS.signWhere}`);
      return exit(ExitCode.OK);
    }
    case "up": {
      const plan = readPlan(deps, cmd.file as string);
      const o = orderOf(await deps.orders(cmd.from), plan.request.run_id);
      if (o === null) return refused(say, `no signed proof.order for run ${plan.request.run_id}`);
      if (o.ended_at !== null) return refused(say, `the order for run ${o.order.run_id} has ended`);
      const now = deps.now();
      if (!cmd.dry_run && (now < o.order.not_before_ms || now >= o.order.expires_ms))
        return refused(
          say,
          `run ${o.order.run_id} is outside its signed window ${o.order.not_before} to ${o.order.expires}`,
        );
      const l = launchFor(o.order, o.body_sha256, plan);
      if (cmd.dry_run) {
        say(launchText(l));
        return exit(ExitCode.OK);
      }
      await deps.launch(l);
      say(`run ${l.order.run_id}: handed to the runner, ${l.stacks.length} stack(s)`);
      return exit(ExitCode.OK);
    }
    case "status": {
      const o = orderOf(await deps.orders(cmd.from), cmd.run as string);
      if (o === null) return refused(say, `no signed proof.order for run ${cmd.run}`);
      const s = await deps.status(o);
      say(`run ${s.run}: ${s.state}`);
      for (const line of s.lines) say(line);
      return exit(ExitCode.OK);
    }
    case "stop": {
      const r = await deps.stop(cmd.run as string);
      if (r.outcome === "ended") say(`run ${cmd.run}: ${PROOF_WORDS.stopEnded}`);
      else if (r.outcome !== "stopped") return refused(say, `run ${cmd.run}: ${PROOF_WORDS.stopNotStopped(r.outcome)}`);
      else if (r.incomplete.length > 0) {
        say(`run ${cmd.run}: ${PROOF_WORDS.stopIncomplete}`);
        for (const what of r.incomplete) say(`  not fenced: ${what}`);
        return exit(ExitCode.FAILED);
      } else say(`run ${cmd.run}: ${PROOF_WORDS.stopped}`);
      return exit(ExitCode.OK);
    }
    case "score": {
      const o = orderOf(await deps.orders(cmd.from), cmd.run as string);
      if (o === null) return refused(say, `no signed proof.order for run ${cmd.run}`);
      const plan = cmd.plan === undefined ? undefined : readPlan(deps, cmd.plan);
      for (const line of await deps.score(o, cmd.out as string, plan)) say(line);
      return exit(ExitCode.OK);
    }
    case "seal": {
      const o = orderOf(await deps.orders(cmd.from), cmd.run as string);
      if (o === null) return refused(say, `no signed proof.order for run ${cmd.run}`);
      if (o.sealed !== null) return refused(say, `run ${cmd.run} is already sealed (${o.sealed})`);
      const v = verifyWdproof(readBounded(deps, cmd.file as string), deps.now());
      if (!v.ok) return refused(say, `the statement does not verify: ${v.reason}`);
      // The statement must be this run's: its order names the signed body, window, ceiling and scan interval.
      const so = v.statement.order;
      const same =
        so.seal_of === o.body_sha256 &&
        so.not_before === o.order.not_before &&
        so.expires === o.order.expires &&
        so.ceiling_usd_cents === o.order.ceiling_usd_cents &&
        so.scan_interval_s === o.order.scan_interval_s;
      if (!same) return refused(say, `the statement's order is not run ${cmd.run}'s signed order`);
      // The fold binds a seal to an order by its record; the keeper signs these fields as a `proof.seal` body.
      const ref = o.seq === null ? null : { seq: o.seq, body_sha256: o.body_sha256 };
      if (ref === null) return refused(say, `the order for run ${cmd.run} has no sequence yet`);
      say(`proof.seal fields to sign: ${canonicalJson({ ref, statement_sha256: v.statement_sha256 })}`);
      return exit(ExitCode.OK);
    }
    case "export": {
      const bytes = readBounded(deps, cmd.file as string);
      const v = verifyWdproof(bytes, deps.now());
      if (!v.ok) return refused(say, `the statement does not verify: ${v.reason}`);
      const env = JSON.parse(bytes.toString("utf8"));
      deps.writeNew(cmd.out as string, `${canonicalJson(publicView(env))}\n`);
      say(`public view written: ${v.statement_sha256}`);
      return exit(ExitCode.OK);
    }
    case "publish":
      return await runPublish(cmd, deps, say);
    case "withdraw": {
      const run = cmd.run as string;
      const records = await deps.orders(cmd.from);
      const o = orderOf(records, run);
      if (o === null) return refused(say, `no signed proof.order for run ${run}`);
      const taken = records.publishes.filter((p) => p.order === o.body_sha256 && p.withdrawn_at !== null);
      if (taken.length === 0) return refused(say, PROOF_WORDS.noWithdraw(run));
      if (!taken.some((p) => p.withdraw_reason === cmd.reason))
        return refused(
          say,
          PROOF_WORDS.otherReason(run, taken.map((p) => p.withdraw_reason ?? "none").join(", "), cmd.reason as string),
        );
      const receipt = await deps.withdraw(run);
      say(`run ${run}: withdrawn (${cmd.reason}); the Proof log's receipt: ${receipt}`);
      return exit(ExitCode.OK);
    }
    case "verify": {
      const v = verifyWdproof(readBounded(deps, cmd.file as string), cmd.at_ms ?? deps.now());
      if (!v.ok) {
        say(`does not verify: ${v.reason}`);
        return exit(ExitCode.FAILED);
      }
      say(
        `verifies: statement ${v.statement_sha256}, environment key ${v.estate_key_sha256}, ${v.assurance}, ${v.view} view`,
      );
      // The same Standard check the stand-alone and browser verifiers run: a reference run, or a statement short of
      // the Standard, is never printed as a Warden Proof.
      const std = judgeStandard({ statement: v.statement });
      if (std.ok) say(`meets Proof Standard ${std.standard}`);
      else if (std.reason === "reference run") say("reference run: not a Warden Proof");
      else say(`not a Warden Proof: ${std.reason}${std.clause === null ? "" : ` (clause ${std.clause})`}`);
      if (cmd.evidence === undefined) return exit(ExitCode.OK);
      const st = v.statement;
      const files = deps.readDir(cmd.evidence);
      const keys = await deps.publicKeys(st.scope.regions, st.order.not_before, st.validity.issued);
      const deep = verifyEvidence(files, keys, st);
      for (const c of deep.checks)
        say(`deep ${c.name}: ${c.ok ? "ok" : "FAILED"}${c.detail === "" ? "" : `: ${c.detail}`}`);
      say(deep.ok ? PROOF_WORDS.deepBacks : PROOF_WORDS.deepDoesNot);
      return exit(deep.ok ? ExitCode.OK : ExitCode.FAILED);
    }
    case "reprove":
    case "renew": {
      const prev = readPlan(deps, cmd.file as string).request;
      const n = json<Pick<ProofRequest, "run_id" | "not_before" | "expires"> & { add?: ProofRequest["footholds"] }>(
        deps,
        cmd.next as string,
        "the next run",
      );
      if (cmd.verb === "reprove" && (n.add?.length ?? 0) > 0) return refused(say, PROOF_WORDS.reproveSame);
      const r = nextRequest(prev, { run_id: n.run_id, not_before: n.not_before, expires: n.expires }, n.add ?? []);
      deps.writeNew(cmd.out as string, `${JSON.stringify(r, null, 2)}\n`);
      say(`run ${r.run_id}: request written with ${r.footholds.length} foothold(s); ${PROOF_WORDS.nextSteps}`);
      return exit(ExitCode.OK);
    }
    case "down": {
      const o = orderOf(await deps.orders(cmd.from), cmd.run as string);
      if (o === null) return refused(say, `no signed proof.order for run ${cmd.run}`);
      await deps.teardown(o);
      const v = lister({ run: o.order.run_id, ...(await deps.inventory(o)) });
      for (const l of v.left) say(`left behind (${l.why}): ${l.what}`);
      for (const h of v.holds) say(h);
      say(v.record.split("\n")[0] as string);
      return exit(v.left.length === 0 ? ExitCode.OK : ExitCode.FAILED);
    }
  }
}

/**
 * publish: only this run's sealed statement, in its public view, and only when the folded ledger holds an applied,
 * keeper-signed proof.publish of that statement at that level, not withdrawn. The attestor checks the ledger again
 * itself before it signs the authorisation; this check stops a refused publication before anything is sent.
 */
async function runPublish(cmd: ProofCommand, deps: ProofDeps, say: (s: string) => void): Promise<CommandResult> {
  const run = cmd.run as string;
  const level = cmd.level as ProofLevel;
  const records = await deps.orders(cmd.from);
  const o = orderOf(records, run);
  if (o === null) return refused(say, `no signed proof.order for run ${run}`);
  const bytes = readBounded(deps, cmd.file as string);
  const v = verifyWdproof(bytes, deps.now());
  if (!v.ok) return refused(say, `the statement does not verify: ${v.reason}`);
  if (v.statement.order.seal_of !== o.body_sha256)
    return refused(say, `the statement's order is not run ${run}'s signed order`);
  if (o.sealed === null) return refused(say, PROOF_WORDS.notSealed(run));
  if (o.sealed !== v.statement_sha256)
    return refused(say, `the file is not the statement the ledger sealed for run ${run}`);
  if (v.view !== "public") return refused(say, PROOF_WORDS.publicOnly);
  const mine = records.publishes.filter((p) => p.order === o.body_sha256 && p.statement_sha256 === v.statement_sha256);
  const atLevel = mine.filter((p) => p.level === level);
  if (atLevel.length === 0) {
    if (mine.length === 0) return refused(say, PROOF_WORDS.noPublish(run, level));
    return refused(say, PROOF_WORDS.otherLevel([...new Set(mine.map((p) => p.level))].join(", "), level));
  }
  const live = atLevel.find((p) => p.withdrawn_at === null);
  if (live === undefined)
    return refused(say, PROOF_WORDS.publishWithdrawn(level, atLevel[0]?.withdraw_reason ?? "no reason"));
  const licenceBytes = deps.read(cmd.licence as string);
  if (licenceBytes.length > MAX_INPUT_BYTES) return refused(say, "the licence file: too large");
  const receipt = await deps.publish(run, { wdproof: bytes, licence: licenceBytes.toString("utf8"), level });
  say(`run ${run}: published at level ${level}; the Proof log's receipt: ${receipt}`);
  return exit(ExitCode.OK);
}

function readBounded(deps: ProofDeps, path: string): Buffer {
  const b = deps.read(path);
  if (b.length > MAX_WDPROOF_BYTES) throw new ProofRenderError("the statement: too large");
  return b;
}

function refused(say: (s: string) => void, why: string): CommandResult {
  say(`refused: ${why}`);
  return exit(ExitCode.FAILED);
}

// ---------------------------------------------------------------------------------------------------------------
//
// Wiring

function writeNewFile(path: string, text: string): void {
  // `wx`: never over an existing file, so a plan or a statement is never silently replaced.
  const fd = openSync(path, "wx", 0o600);
  try {
    writeSync(fd, text);
  } finally {
    closeSync(fd);
  }
}

/**
 * The members of the live wiring that still reach nothing, by name. None does: measure, inventory and score read the
 * estate through proof-estate.ts, and the rest go through the hub's Proof module (proof-live.ts). While any is owed, no
 * release carries the Proof's files (tools/release/proof.ts), so no release offers a command that cannot run. Building
 * the wiring reaches nothing.
 */
export function owedProofDeps(): string[] {
  const deps = liveProofDeps({ log: createObsLogger({ level: "silent" }) }) as unknown as Record<string, unknown>;
  return Object.keys(deps).filter((k) => typeof deps[k] !== "function");
}

const MAX_PACK_FILES = 20_000;
const MAX_PACK_BYTES = 512 * 1024 * 1024;

/** Every regular file under `root`, by its relative path with `/` separators; bounded in count and bytes. */
function readPackDir(root: string): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  let bytes = 0;
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) {
        bytes += statSync(p).size;
        if (out.size >= MAX_PACK_FILES || bytes > MAX_PACK_BYTES)
          throw new ProofRenderError("the evidence pack: too large");
        out.set(relative(root, p).split(sep).join("/"), readFileSync(p));
      } else throw new ProofRenderError(`the evidence pack: ${e.name} is not a file or a directory`);
    }
  };
  walk(root);
  return out;
}

/** CloudTrail's ListPublicKeys in each Region over [from, to], as a fingerprint lookup. */
async function cloudTrailPublicKeys(regions: readonly string[], from: string, to: string): Promise<KeySource> {
  const { CloudTrailClient, ListPublicKeysCommand } = await import("@aws-sdk/client-cloudtrail");
  const found = new Map<string, KeyObject>();
  for (const region of regions) {
    const client = new CloudTrailClient({ region });
    let token: string | undefined;
    do {
      const r = await client.send(
        new ListPublicKeysCommand({ StartTime: new Date(from), EndTime: new Date(to), NextToken: token }),
      );
      for (const k of r.PublicKeyList ?? [])
        if (k.Fingerprint !== undefined && k.Value !== undefined)
          found.set(k.Fingerprint, createPublicKey({ key: Buffer.from(k.Value), format: "der", type: "pkcs1" }));
      token = r.NextToken;
    } while (token !== undefined);
  }
  return (fp) => found.get(fp) ?? null;
}

/** The hub's ports and who the caller is, opened once per command on first use. */
export interface Hub {
  readonly p: ClientPorts;
  readonly who: string;
}

/** What the verbs reach, as functions: the live wiring opens each on first use, a test stands an estate behind them. */
export interface ProofReach {
  readonly hub: () => Promise<Hub>;
  readonly estate: () => Promise<ProofEstate>;
  readonly orders: ProofDeps["orders"];
  /** Called once when the command is done; closes what `estate` opened. */
  readonly close?: () => Promise<void> | void;
  readonly now?: ProofDeps["now"];
  readonly read?: ProofDeps["read"];
  readonly writeNew?: ProofDeps["writeNew"];
  readonly readDir?: ProofDeps["readDir"];
  readonly publicKeys?: ProofDeps["publicKeys"];
}

/**
 * The verbs over their reach: the ledger, files, the run through the runner client (launch, status, stop, teardown,
 * score, publish and withdraw, all through the hub's Proof module) and the estate reads (measure, inventory, the
 * seal's input).
 */
export function proofDepsOver(r: ProofReach): ProofDeps {
  return {
    now: r.now ?? (() => Date.now()),
    read: r.read ?? ((p) => readFileSync(p)),
    writeNew: r.writeNew ?? writeNewFile,
    orders: r.orders,
    measure: async (req) => await (await r.estate()).measure(req),
    launch: async (l) => {
      await runnerLaunch((await r.hub()).p, l);
    },
    status: async (o) => await runnerStatus((await r.hub()).p, o.order.run_id),
    stop: async (run) => {
      const h = await r.hub();
      return await runnerStop(h.p, run, h.who);
    },
    score: async (o, out, plan) => {
      const input = async (): Promise<Readonly<Record<string, unknown>>> => {
        if (plan === undefined) throw new ProofClientError(PROOF_WORDS.scoreNeedsPlan(o.order.run_id));
        return { ...(await (await r.estate()).sealInput(o, plan)) };
      };
      return (await runnerScore((await r.hub()).p, o, { input, out })).lines;
    },
    teardown: async (o) => {
      const h = await r.hub();
      await runnerTeardown(h.p, o.order.run_id, { by: h.who });
    },
    inventory: async (o) => await (await r.estate()).inventory(o),
    readDir: r.readDir ?? readPackDir,
    publicKeys: r.publicKeys ?? cloudTrailPublicKeys,
    publish: async (run, i) => JSON.stringify((await runnerPublish((await r.hub()).p, run, i)).receipt),
    withdraw: async (run) => JSON.stringify((await runnerWithdraw((await r.hub()).p, run)).receipt),
    ...(r.close === undefined ? {} : { close: r.close }),
  };
}

/** The live wiring: the ledger through the authority read, the hub's Proof module and the estate reads. Nothing is opened until a verb needs it. */
export function liveProofDeps(ctx: ReadContext): ProofDeps {
  let hub: Promise<Hub> | null = null;
  const open = (): Promise<Hub> => {
    hub ??= openHubAws(ctx.env ?? process.env, ctx.log).then((aws) => ({
      p: hubClientPorts(aws),
      who: terminalWho(aws.caller),
    }));
    return hub;
  };
  let est: Promise<ProofEstate> | null = null;
  return proofDepsOver({
    hub: open,
    estate: () => {
      est ??= openProofEstate(ctx, async () => (await open()).p);
      return est;
    },
    orders: async (from) => (await foldFor(ctx, {}, from)).state.proof_records,
    close: async () => {
      if (est !== null) (await est).close();
    },
  });
}

/** The Proof command's context: it is in no command table, so it carries its own command (internal). */
export type ProofContext = ReadContext & { readonly command: ProofCommand };
export type ProofHandler = (ctx: ProofContext) => Promise<CommandResult>;

export function proofCommandWith(make: (ctx: ReadContext) => ProofDeps = liveProofDeps): ProofHandler {
  return async (ctx) => {
    const cmd = ctx.command;
    if (cmd.name !== "proof") throw new UsageError("not a proof command");
    const write = ctx.stdout ?? ownStdout;
    const say = (s: string): void => write(`${s}\n`);
    const why = proofBuildRefusal();
    if (why) return refused(say, why);
    const deps = make(ctx);
    try {
      return await proofVerb(cmd, deps, say);
    } catch (e) {
      if (e instanceof ProofRenderError || e instanceof ProofClientError) return refused(say, e.message);
      throw e;
    } finally {
      if ("close" in deps) await deps.close?.();
    }
  };
}

export const proofCommand: ProofHandler = proofCommandWith();
