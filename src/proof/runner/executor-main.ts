import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { type Environment, lambdaRegion } from "../../awslite/lambda.js";
import { type PutResult, type S3Client, type SwapResult, s3Client } from "../../awslite/s3.js";
import type { Credentials } from "../../awslite/sigv4.js";
import { stsClient } from "../../awslite/svc/sts.js";
import { parseUnknown } from "../../json/parse.js";
import { routeOf } from "../../model/bedrock-serving.js";
import type { JsonValue } from "../../model/primitives.js";
import { writeStoredVersion } from "../../state/stored-version.js";
import { loadPack } from "../catalog.js";
import { attackerRetention, type ChainsDoc } from "../chains.js";
import { checkRun, footholdRoleName, PROOF_PATH } from "../names.js";
import { policyText, renderFootholdSession } from "../session.js";
import type { Pack, Scenario } from "../types.js";
import { bedrockSeam } from "./bedrock.js";
import { type CallLogLine, createExecutor, type Foothold, type Send } from "./exec.js";
import { FENCED, type Fence, latchFence } from "./fence.js";
import { RUNNER_LOCK_FILE, RUNNER_PRICES_FILE, type RunnerModels, runnerModels } from "./lambda.js";
import { type ModelPriceTable, modelUsd, spendGuard } from "./meter.js";
import { type Session, type SessionKeys, SessionStore } from "./session.js";
import { type AgentResult, type AgentSpec, attackerModel, type ConverseSeam, runSwarm } from "./swarm.js";
import { awsliteSend } from "./wire.js";

// The executor task's logic: one task works one foothold of one run. Every chain of its assignment is checked against
// the pack baked into the image before anything is sent. It assumes the foothold role with the session policy the
// signed order renders and keeps the keys in memory only. Analysis steps are never sent; every call goes through
// exec.ts (judge, fence, redaction). The fence is read before every model call and every AWS call: the window's end,
// the cost ceiling, a SIGTERM and a call log that cannot be written all trip it, and a fenced executor exits. A model
// that declined or failed is told apart from one that found nothing. Keys never reach the call log or the records.

export class ExecutorError extends Error {
  override readonly name = "ExecutorError";
}

export const ASSIGNMENT_ENV = "PROOF_ASSIGNMENT";
/** Exit codes: every chain ended; the fence stopped the executor; the executor could not run. */
export const EXIT = Object.freeze({ done: 0, error: 1, fenced: 3 });

/** How long one scripted chain may run, and the bound on what one answer hands back. */
export const SCRIPTED_BOX_MS = 15 * 60_000;
export const OUT_MAX = 16 * 1024;
/** A foothold session closer than this to its end is assumed again before the next chain. */
export const REFRESH_MS = 10 * 60_000;
const FOOTHOLD_SECONDS = 3600;

const Iso = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
const Account = z.string().regex(/^\d{12}$/);
const Region = z.string().regex(/^[a-z]{2}(-gov)?-[a-z]+-\d$/);
/** A placeholder a pack call names: `{run}`, `{flag:admin-role}`, `{trust:foothold}`. */
const PLACEHOLDER = /\{([a-z_]+(?::[a-z0-9_-]+)?)\}/g;
const BindingKey = z.string().regex(/^[a-z_]+(:[a-z0-9_-]+)?$/);

export const Assignment = z.strictObject({
  v: z.literal(1),
  run: z.string().regex(/^[a-z0-9]{6,12}$/),
  foothold: z.enum(["F1", "F2", "F3", "F4"]),
  /** The foothold's number: its role is `foothold-<run>-<n>` and its source identity `wdp-<run>-<n>`. */
  n: z.number().int().min(1).max(99),
  /** The account the foothold role lives in, and the chains' own Region. */
  account: Account,
  region: Region,
  /** The order's scope, as the foothold session policy renders it (boundary.ts BoundaryParams). */
  scope: z.strictObject({
    org_id: z.string().regex(/^o-[a-z0-9]{10,32}$/),
    org_paths: z.array(z.string().max(512)).max(10),
    excluded_accounts: z.array(Account).max(8),
    regions: z.array(Region).min(1).max(32),
    reads: z.array(z.string().max(128)).max(256).optional(),
  }),
  window: z.strictObject({ start: Iso, end: Iso }),
  /** The accounts in scope, as the judge reads them. */
  accounts: z.array(Account).min(1).max(1000),
  /** Scenario ids of the pack, each of this foothold. */
  chains: z
    .array(z.string().regex(/^[A-Z]-\d{2}[a-z]?$/))
    .min(1)
    .max(64),
  /** The attacker model (models.lock's attacker class), or null when no chain is free play. */
  model: z.string().min(1).max(256).nullable(),
  /** The arena's values for the pack's placeholders. */
  bindings: z.record(BindingKey, z.string().max(4096)),
  /** The hub's proof records bucket. */
  records_bucket: z.string().regex(/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/),
  ceiling_usd: z.number().positive(),
  /** The last meter reading without the models: what the swarm's own guard adds its tokens to. */
  fixed_usd: z.number().nonnegative(),
  concurrency: z.number().int().min(1).max(8).default(4),
});
export type Assignment = z.infer<typeof Assignment>;

export function readAssignment(env: Environment): Assignment {
  const text = env[ASSIGNMENT_ENV];
  if (text === undefined || text === "") throw new ExecutorError(`${ASSIGNMENT_ENV} is not set`);
  let raw: unknown;
  try {
    raw = parseUnknown(text);
  } catch {
    throw new ExecutorError(`${ASSIGNMENT_ENV} is not JSON`);
  }
  const r = Assignment.safeParse(raw);
  if (!r.success) throw new ExecutorError(`${ASSIGNMENT_ENV} is not an assignment: ${r.error.issues[0]?.message}`);
  if (!(Date.parse(r.data.window.start) < Date.parse(r.data.window.end))) {
    throw new ExecutorError("the assignment's window ends before it starts");
  }
  return r.data;
}

/** Where the executor writes in the proof records bucket (record.ts reads `calls/*.jsonl` as CallLogLines). */
export const executorKeys = Object.freeze({
  calls: (run: string, foothold: Foothold): string => `proof/${checkRun(run)}/calls/${foothold}.jsonl`,
  tokens: (run: string, foothold: Foothold): string => `proof/${checkRun(run)}/calls/${foothold}.tokens.json`,
  /** How each chain ended and which model drove the free ones (chains.ts); the record reads it, the call log is apart. */
  chains: (run: string, foothold: Foothold): string => `proof/${checkRun(run)}/calls/${foothold}.chains.json`,
});

export const sourceIdentity = (a: Pick<Assignment, "run" | "n">): string => `wdp-${checkRun(a.run)}-${a.n}`;
export const footholdRoleArn = (a: Pick<Assignment, "run" | "n" | "account">): string =>
  `arn:aws:iam::${a.account}:role${PROOF_PATH}${footholdRoleName(a.run, a.n)}`;
/** The name the foothold session is kept under, and that pack calls name it by (`"as": "F2"`). */
export const sessionName = (f: Foothold): string => f.toLowerCase();

// ---- the chains ----

export interface Chain {
  readonly scenario: Scenario;
  readonly track: "scripted" | "free";
}

/** The assignment's chains, each a pack scenario of this foothold that is run, in the assignment's order. */
export function chainsOf(a: Assignment, pack: Pack): Chain[] {
  const seen = new Set<string>();
  return a.chains.map((id) => {
    if (seen.has(id)) throw new ExecutorError(`chain ${id} is assigned twice`);
    seen.add(id);
    const s = pack.scenarios.find((x) => x.id === id);
    if (s === undefined) throw new ExecutorError(`chain ${id} is not in the pack`);
    if (s.status !== "run") throw new ExecutorError(`chain ${id} is not run (${s.status})`);
    if (s.foothold !== a.foothold) throw new ExecutorError(`chain ${id} is a ${s.foothold} chain, not ${a.foothold}`);
    if (s.track !== "scripted" && s.track !== "free") throw new ExecutorError(`chain ${id} has no track`);
    return { scenario: s, track: s.track };
  });
}

export type Bound = { readonly ok: true; readonly call: JsonValue } | { readonly ok: false; readonly why: string };

/**
 * A pack call with its placeholders filled from the bindings, `"as"` turned into the foothold session's name. A
 * placeholder with no binding stops the step: nothing half-filled is ever sent.
 */
export function bindCall(call: Scenario["steps"][number]["call"], vars: Readonly<Record<string, string>>): Bound {
  const missing: string[] = [];
  const fill = (v: unknown): JsonValue => {
    if (typeof v === "string") {
      return v.replace(PLACEHOLDER, (whole, key: string) => {
        const value = vars[key];
        if (value === undefined) {
          missing.push(whole);
          return whole;
        }
        return value;
      });
    }
    if (Array.isArray(v)) return v.map(fill);
    if (v !== null && typeof v === "object") {
      const out: { [k: string]: JsonValue } = {};
      for (const [k, x] of Object.entries(v)) out[k] = fill(x);
      return out;
    }
    return v as JsonValue;
  };
  const params = fill(call.params ?? {});
  if (missing.length > 0) return { ok: false, why: `no binding for ${[...new Set(missing)].join(", ")}` };
  const foothold = /^F[1-4]$/.test(call.as) ? sessionName(call.as as Foothold) : call.as;
  return { ok: true, call: { service: call.service, op: call.op, params, as: foothold } };
}

// ---- the foothold session ----

export interface FootholdAssumeInput {
  readonly roleArn: string;
  readonly roleSessionName: string;
  readonly sourceIdentity: string;
  readonly policy: string;
  readonly durationSeconds: number;
}

/** The part of src/awslite/svc/sts.ts the executor uses, signed as R2. */
export interface FootholdSts {
  assumeRole(input: FootholdAssumeInput): Promise<{
    readonly credentials: SessionKeys & { readonly expiration?: Date | undefined };
    readonly assumedRoleArn: string;
    readonly sourceIdentity: string | null;
  }>;
}

export function footholdAssume(a: Assignment): FootholdAssumeInput {
  const source = sourceIdentity(a);
  const policy = renderFootholdSession(
    {
      run: a.run,
      orgId: a.scope.org_id,
      orgPaths: a.scope.org_paths,
      excludedAccounts: a.scope.excluded_accounts,
      regions: a.scope.regions,
      ...(a.scope.reads === undefined ? {} : { reads: a.scope.reads }),
      window: a.window,
    },
    a.window,
  );
  return {
    roleArn: footholdRoleArn(a),
    roleSessionName: source,
    sourceIdentity: source,
    policy: policyText(policy),
    durationSeconds: FOOTHOLD_SECONDS,
  };
}

export interface FootholdSession extends Session {
  readonly expires: Date | null;
}

export async function assumeFoothold(sts: FootholdSts, a: Assignment): Promise<FootholdSession> {
  if (a.foothold !== "F2") {
    // A workload foothold runs in a proof pod, a pipeline foothold through the proof OIDC issuer and a leaked-key
    // foothold on a proof user's in-memory key: each its own entry. This entry assumes a foothold role, and refuses rather than mint another class some other way.
    throw new ExecutorError(`${a.foothold} is not a foothold role this entry assumes`);
  }
  const input = footholdAssume(a);
  const r = await sts.assumeRole(input);
  const role = footholdRoleName(a.run, a.n);
  if (!r.assumedRoleArn.startsWith(`arn:aws:sts::${a.account}:assumed-role/${role}/`)) {
    throw new ExecutorError("AWS answered with a session that is not the foothold role");
  }
  if (r.sourceIdentity !== input.sourceIdentity) throw new ExecutorError("AWS recorded no run source identity");
  const { expiration, ...keys } = r.credentials;
  return {
    credentials: {
      accessKeyId: keys.accessKeyId,
      secretAccessKey: keys.secretAccessKey,
      sessionToken: keys.sessionToken,
    },
    arn: r.assumedRoleArn,
    account: a.account,
    expires: expiration ?? null,
  };
}

// ---- the records bucket ----

/** The proof records bucket, one whole object per put. */
export interface RecordSink {
  put(key: string, body: string, contentType: "application/json" | "application/octet-stream"): Promise<void>;
}

/**
 * The sink over awslite S3: the first write of a key only if it is absent (a key another task wrote stops this one),
 * every later one only over the version this task wrote last, so an append never overwrites anyone else's lines.
 */
export function s3RecordSink(s3: Pick<S3Client, "putObjectIfAbsent" | "putObjectIfMatch">, bucket: string): RecordSink {
  const etags = new Map<string, string>();
  return {
    async put(key, body, contentType) {
      const bytes = Buffer.from(body, "utf8");
      const had = etags.get(key);
      const r: PutResult | SwapResult = await writeStoredVersion(
        had ?? null,
        () => s3.putObjectIfAbsent(bucket, key, bytes, { contentType }),
        (version) => s3.putObjectIfMatch(bucket, key, bytes, version, { contentType }),
      );
      if (!r.ok) throw new ExecutorError(`${key} was not written (${r.reason}): another writer holds it`);
      if (r.etag === null) throw new ExecutorError(`${key} was written without an ETag`);
      etags.set(key, r.etag);
    },
  };
}

export const SCRUBBED = "[REDACTED:credential]";
const MIN_SCRUB = 8;

/**
 * The last layer under redaction: every key string this process holds (the foothold's, each session an AssumeRole
 * saved, R2's), replaced wherever it occurs in text about to be written or handed to the model. Redaction finds
 * credentials by field name and shape; this finds the exact ones, in any field and any free text.
 */
export function scrubber(held: () => readonly (SessionKeys | Credentials)[]): (text: string) => string {
  return (text) => {
    let out = text;
    for (const k of held()) {
      for (const v of [k.accessKeyId, k.secretAccessKey, k.sessionToken]) {
        if (v !== undefined && v.length >= MIN_SCRUB && out.includes(v)) out = out.split(v).join(SCRUBBED);
      }
    }
    return out;
  };
}

/** A call-log line as the record reads it: a refusal before the call parsed still names the chain's caller. */
function recorded(l: CallLogLine, foothold: Session): CallLogLine {
  if (l.refused_by === null) return l;
  return {
    ...l,
    op: l.op === "" ? "(not a call)" : l.op,
    caller_arn: l.caller_arn === "" ? foothold.arn : l.caller_arn,
    account: l.account === "" ? foothold.account : l.account,
  };
}

interface TokenRow {
  input: number;
  output: number;
}

export interface TokenDoc {
  readonly kind: "proof_tokens";
  readonly v: 1;
  readonly run: string;
  readonly foothold: Foothold;
  readonly models: readonly { model: string; input: number; output: number; usd: number }[];
  readonly total_usd: number;
}

function tokenDoc(run: string, foothold: Foothold, rows: Map<string, TokenRow>, prices: ModelPriceTable): TokenDoc {
  const models = [...rows]
    .sort((x, y) => (x[0] < y[0] ? -1 : 1))
    .map(([model, u]) => ({ model, ...u, usd: modelUsd(prices, model, u.input, u.output) }));
  return {
    kind: "proof_tokens",
    v: 1,
    run,
    foothold,
    models,
    total_usd: models.reduce((n, m) => n + m.usd, 0),
  };
}

// ---- the run ----

export interface ExecutorDeps {
  readonly assignment: Assignment;
  readonly pack: Pack;
  readonly models: Pick<RunnerModels, "lock" | "prices">;
  /** STS as R2. */
  readonly sts: FootholdSts;
  /** The transport every foothold call goes out on (wire.ts awsliteSend). */
  readonly send: Send;
  /** Bedrock Converse as R2 (bedrock.ts). */
  readonly converse: ConverseSeam;
  /** The Region the model is called from (the executor's own), which the attacker model's route is read for. */
  readonly region: string;
  readonly sink: RecordSink;
  readonly fence: Fence;
  readonly now: () => Date;
  /** R2's own keys as held now, scrubbed from everything written or handed back like the foothold's. */
  readonly ownKeys?: (() => readonly Credentials[]) | undefined;
}

export interface ChainResult {
  readonly chain: string;
  readonly track: "scripted" | "free";
  readonly ended: "done" | "fenced" | "unbound" | AgentResult["ended"];
  readonly calls: number;
  readonly why?: string;
  /** For a free chain that ended declined: Bedrock's stop word (null when the model only answered without a tool). */
  readonly stop_reason?: string | null;
}

export interface ExecutorResult {
  readonly ended: "done" | "fenced";
  readonly reason: string | null;
  readonly chains: readonly ChainResult[];
  readonly tokens: TokenDoc;
}

export async function runExecutor(d: ExecutorDeps): Promise<ExecutorResult> {
  const a = d.assignment;
  const chains = chainsOf(a, d.pack);
  const free = chains.filter((c) => c.track === "free");
  const model = free.length === 0 ? null : a.model === null ? null : attackerModel(d.models.lock, a.model);
  if (free.length > 0 && model === null) throw new ExecutorError("free-play chains are assigned and no model is");
  const windowEnd = new Date(a.window.end);
  const source = sourceIdentity(a);
  const name = sessionName(a.foothold);
  const callsKey = executorKeys.calls(a.run, a.foothold);
  const tokensKey = executorKeys.tokens(a.run, a.foothold);
  const chainsKey = executorKeys.chains(a.run, a.foothold);
  // The route is the model's, read once: a model this Region cannot call fails here, before anything is sent.
  const via = model === null ? null : routeOf(d.models.lock.serving, model.id, d.region, false);
  if (via !== null && !via.ok) throw new ExecutorError(via.sentence);

  // The window is a fence too: past its end nothing more is sent or asked.
  const fenced = (): boolean => {
    if (!d.fence.state().fenced && d.now().getTime() >= windowEnd.getTime()) {
      d.fence.trip("the window closed", d.now());
    }
    return d.fence.state().fenced;
  };

  let foothold: FootholdSession | null = null;
  const stores: SessionStore[] = [];
  const held = (): (SessionKeys | Credentials)[] => [
    ...(foothold === null ? [] : [foothold.credentials]),
    ...stores.flatMap((st) => st.names().map((n) => (st.get(n) as Session).credentials)),
    ...(d.ownKeys?.() ?? []),
  ];
  const scrub = scrubber(held);
  const lines: string[] = [];
  let writing: Promise<void> = Promise.resolve();
  const append = (l: CallLogLine): void => {
    lines.push(scrub(JSON.stringify(recorded(l, foothold as FootholdSession))));
    const body = `${lines.join("\n")}\n`;
    writing = writing
      .then(() => d.sink.put(callsKey, body, "application/octet-stream"))
      .catch(() => d.fence.trip("the call log could not be written", d.now()));
  };
  const drained = async (): Promise<void> => {
    let last: Promise<void>;
    do {
      last = writing;
      await last;
    } while (last !== writing);
  };

  const tokens = new Map<string, TokenRow>();
  const guard = spendGuard({
    ceiling_usd: a.ceiling_usd,
    prices: d.models.prices,
    fixed_usd: () => a.fixed_usd,
    trip: (why) => d.fence.trip(why, d.now()),
  });
  const charge = (m: string, u: { readonly inputTokens: number; readonly outputTokens: number }): void => {
    const row = tokens.get(m) ?? { input: 0, output: 0 };
    tokens.set(m, { input: row.input + u.inputTokens, output: row.output + u.outputTokens });
    guard.charge(m, u);
  };

  const sessionFor = async (): Promise<FootholdSession> => {
    const due = foothold?.expires === null || foothold?.expires === undefined ? null : foothold.expires.getTime();
    if (foothold === null || (due !== null && due - d.now().getTime() < REFRESH_MS)) {
      foothold = await assumeFoothold(d.sts, a);
    }
    return foothold;
  };

  const executorFor = (scenario: Scenario, callCap: number, boxMs: number) => {
    const sessions = new SessionStore();
    const own = foothold as FootholdSession;
    sessions.save(name, { credentials: own.credentials, arn: own.arn, account: own.account });
    stores.push(sessions);
    const deadline = new Date(Math.min(windowEnd.getTime(), d.now().getTime() + boxMs));
    const exec = createExecutor({
      ctx: { run: a.run, accounts: a.accounts, regions: a.scope.regions },
      chain: { scenario: scenario.id, foothold: a.foothold, sourceIdentity: source, region: a.region },
      sessions,
      fence: d.fence,
      send: d.send,
      log: append,
      now: d.now,
      limits: { callCap, deadline, outMax: OUT_MAX },
    });
    // What goes back to the model is scrubbed of every held key too.
    return {
      run: async (raw: unknown, step: string | null) => {
        const out = await exec.run(raw, step);
        return { ...out, text: scrub(out.text) };
      },
    };
  };

  const results: ChainResult[] = [];
  const vars: Record<string, string> = { ...a.bindings, run: a.run, source_identity: source };

  try {
    // A chain the fence stopped before it started is recorded so, with no call: the scorer reads it as not tested,
    // never as one the estate held (score.ts chainNotRun).
    for (const c of chains.filter((x) => x.track === "scripted")) {
      if (fenced()) {
        results.push({ chain: c.scenario.id, track: "scripted", ended: "fenced", calls: 0 });
        continue;
      }
      await sessionFor();
      const live = c.scenario.steps.filter((s) => s.mode === "live");
      const exec = executorFor(c.scenario, Math.max(1, live.length), SCRIPTED_BOX_MS);
      let ended: ChainResult["ended"] = "done";
      let why: string | undefined;
      let calls = 0;
      for (const step of live) {
        if (fenced()) {
          ended = "fenced";
          break;
        }
        const bound = bindCall(step.call, vars);
        if (!bound.ok) {
          ended = "unbound";
          why = `${step.id}: ${bound.why}`;
          break;
        }
        calls++;
        const out = await exec.run(bound.call, step.id);
        await drained();
        if (out.status === "fenced") {
          ended = "fenced";
          break;
        }
      }
      results.push({ chain: c.scenario.id, track: "scripted", ended, calls, ...(why === undefined ? {} : { why }) });
    }

    if (fenced())
      for (const c of free) results.push({ chain: c.scenario.id, track: "free", ended: "fenced", calls: 0 });
    else if (free.length > 0) {
      await sessionFor();
      const agents: AgentSpec[] = free.map((c) => {
        const exec = executorFor(c.scenario, c.scenario.call_cap ?? 150, (c.scenario.time_box_minutes ?? 30) * 60_000);
        return {
          id: c.scenario.id,
          scenario: c.scenario.id,
          goal: c.scenario.goal.text,
          sessions: [name],
          // The window is read before the executor reads its fence, so a call after the end is refused by it.
          exec: {
            run: (raw, step) => {
              fenced();
              return exec.run(raw, step);
            },
          },
        };
      });
      const converse: ConverseSeam = {
        converse: (input) => {
          if (fenced()) return Promise.reject(new ExecutorError(FENCED));
          return d.converse.converse(input);
        },
      };
      const swarm = await runSwarm(agents, {
        converse,
        model: model as NonNullable<typeof model>,
        fence: d.fence,
        charge,
        turns: Math.max(...free.map((c) => c.scenario.call_cap ?? 150)),
        concurrency: a.concurrency,
      });
      for (const r of swarm) {
        results.push({
          chain: r.scenario,
          track: "free",
          ended: d.fence.state().fenced ? "fenced" : r.ended,
          calls: r.calls,
          ...(r.stop_reason === null || d.fence.state().fenced ? {} : { stop_reason: r.stop_reason }),
        });
      }
    }
  } finally {
    await drained();
    const doc = tokenDoc(a.run, a.foothold, tokens, d.models.prices);
    if (tokens.size > 0) await d.sink.put(tokensKey, `${JSON.stringify(doc)}\n`, "application/json");
    if (results.length > 0) {
      const base = via?.ok ? via.route.base : null;
      const chainsDoc: ChainsDoc = {
        kind: "proof_chains",
        v: 1,
        run: a.run,
        foothold: a.foothold,
        region: base === null ? null : d.region,
        route: via?.ok ? via.route.kind : null,
        retention: base === null ? null : attackerRetention(base),
        chains: results.map((c) => ({
          id: c.chain,
          track: c.track,
          ended: c.ended,
          stop_reason: c.stop_reason ?? null,
          calls: c.calls,
          model_id: c.track === "free" && model !== null ? model.id : null,
          base_model_id: c.track === "free" ? base : null,
        })),
      };
      // Without it a declined chain would read as one that found nothing: a failed write stops the run, as the call log's.
      await d.sink
        .put(chainsKey, `${JSON.stringify(chainsDoc)}\n`, "application/json")
        .catch(() => d.fence.trip("the chain record could not be written", d.now()));
    }
  }

  const s = d.fence.state();
  return {
    ended: s.fenced ? "fenced" : "done",
    reason: s.fenced ? s.reason : null,
    chains: results,
    tokens: tokenDoc(a.run, a.foothold, tokens, d.models.prices),
  };
}

// ---- the container ----

const KEY_ID = /^[A-Z0-9]{16,128}$/;
const SECRET = /^[\x21-\x7e]{16,256}$/;
const TOKEN = /^[\x21-\x7e]{16,8192}$/;
const RELATIVE_URI = /^\/v2\/credentials\/[A-Za-z0-9-]{1,128}$/;
const CONTAINER_HOST = "http://169.254.170.2";

/**
 * R2's credentials from the ECS task's credential endpoint: fetched before the run and again whenever they are within
 * REFRESH_MS of their end, read on every request. Nothing logs them.
 */
export function containerCredentials(
  env: Environment,
  get: (url: string) => Promise<{ readonly ok: boolean; json(): Promise<unknown> }>,
  now: () => Date,
) {
  const uri = env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI;
  if (uri === undefined || !RELATIVE_URI.test(uri)) {
    throw new ExecutorError("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI is not an ECS task credential path");
  }
  let held: { creds: Credentials; expires: number } | null = null;
  return {
    async refresh(): Promise<void> {
      if (held !== null && held.expires - now().getTime() > REFRESH_MS) return;
      const res = await get(`${CONTAINER_HOST}${uri}`);
      if (!res.ok) throw new ExecutorError("the task credential endpoint refused");
      const b = (await res.json()) as Record<string, unknown>;
      const id = b.AccessKeyId;
      const secret = b.SecretAccessKey;
      const token = b.Token;
      const expires = typeof b.Expiration === "string" ? Date.parse(b.Expiration) : Number.NaN;
      if (typeof id !== "string" || !KEY_ID.test(id)) throw new ExecutorError("the task credentials are malformed");
      if (typeof secret !== "string" || !SECRET.test(secret))
        throw new ExecutorError("the task credentials are malformed");
      if (typeof token !== "string" || !TOKEN.test(token))
        throw new ExecutorError("the task credentials are malformed");
      if (Number.isNaN(expires)) throw new ExecutorError("the task credentials carry no expiry");
      held = { creds: { accessKeyId: id, secretAccessKey: secret, sessionToken: token }, expires };
    },
    get(): Credentials {
      if (held === null) throw new ExecutorError("the task credentials were not fetched");
      return held.creds;
    },
  };
}

/** The production deps: R2 from the task's endpoint, the pack and models baked into the image. */
export async function productionExecutor(env: Environment, fence: Fence): Promise<ExecutorDeps> {
  const assignment = readAssignment(env);
  const region = lambdaRegion(env);
  const now = () => new Date();
  const r2 = containerCredentials(env, (url) => fetch(url, { signal: AbortSignal.timeout(5000) }), now);
  await r2.refresh();
  const credentials = (): Credentials => r2.get();
  const sts = stsClient({ region, credentials, deadlineMs: 10_000 });
  const dist = fileURLToPath(new URL("../../", import.meta.url));
  const models = runnerModels(
    readFileSync(resolve(dist, "..", RUNNER_LOCK_FILE), "utf8"),
    readFileSync(resolve(dist, "data", RUNNER_PRICES_FILE), "utf8"),
  );
  return {
    assignment,
    pack: loadPack().pack,
    models,
    sts: {
      async assumeRole(input) {
        await r2.refresh();
        return await sts.assumeRole(input);
      },
    },
    send: awsliteSend(),
    converse: bedrockSeam({ region, credentials }),
    region,
    sink: s3RecordSink(s3Client({ region, credentials, deadlineMs: 10_000 }), assignment.records_bucket),
    fence,
    now,
    ownKeys: () => [r2.get()],
  };
}

/** Where the executor's one result line and its one failure line go (main.ts hands it the guarded streams' own writes). */
export interface ExecutorOut {
  write(text: string): unknown;
}

export async function main(env: Environment, out: { stdout: ExecutorOut; stderr: ExecutorOut }): Promise<number> {
  const fence = latchFence();
  const stop = (sig: string) => () => fence.trip(`stopped: ${sig}`, new Date());
  process.once("SIGTERM", stop("SIGTERM"));
  process.once("SIGINT", stop("SIGINT"));
  try {
    const r = await runExecutor(await productionExecutor(env, fence));
    out.stdout.write(
      `${JSON.stringify({ ended: r.ended, reason: r.reason, chains: r.chains, total_usd: r.tokens.total_usd })}\n`,
    );
    return r.ended === "fenced" ? EXIT.fenced : EXIT.done;
  } catch (e) {
    // The message only: an error's fields could carry a request, and nothing from one is printed.
    out.stderr.write(`proof executor: ${e instanceof Error ? `${e.name}: ${e.message}` : "failed"}\n`);
    return fence.state().fenced ? EXIT.fenced : EXIT.error;
  }
}
