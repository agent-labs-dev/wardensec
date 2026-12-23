import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { type Environment, lambdaCredentialSource, lambdaRegion } from "../../awslite/lambda.js";
import { dynamoDbClient } from "../../awslite/svc/dynamodb.js";
import { parseUnknown } from "../../json/parse.js";
import { ModelPrices } from "../../llm/spend.js";
import { ModelsLock } from "../../model/config.js";
import { STATE_TABLE_ENV } from "../module/names.js";
import { productionIo } from "./io/index.js";
import type { ModelPriceTable } from "./meter.js";
import { dynamoStore } from "./store.js";
import { type ActOutcome, type Effect, type Observed, type RunState, runTick, type TickStore } from "./tick.js";

// The runner zip's entry (PROOF_FILES.runner): one tick of the run an event names, over the state table. The zip
// carries the release's models.lock and price table beside the bundle, so a models.lock bump reaches the runner only
// through a rebuilt, re-signed zip; at cold start the runner refuses a lock with no attacker class or an attacker model
// the meter cannot price.

export const RUNNER_LOCK_FILE = "models.lock";
export const RUNNER_PRICES_FILE = "model-prices.json";
// The table's name reaches the runner (and Proof-Stop) in this variable; the module template sets it (module/names.ts).
export { STATE_TABLE_ENV };

const RUN = /^[a-z0-9]{6,12}$/;
const TABLE = /^[A-Za-z0-9_.-]{3,255}$/;

export class ProofRunnerError extends Error {
  override readonly name = "ProofRunnerError";
}

export interface RunnerModels {
  readonly lock: ModelsLock;
  readonly prices: ModelPriceTable;
  /** The attacker class's base models, each priced (an order's model is checked by swarm.ts attackerModel). */
  readonly attacker: readonly string[];
}

export function runnerModels(lockText: string, pricesText: string): RunnerModels {
  const lock = ModelsLock.safeParse(parseUnknown(lockText));
  if (!lock.success) throw new ProofRunnerError(`${RUNNER_LOCK_FILE}: not a models.lock this release reads`);
  const prices = ModelPrices.safeParse(parseUnknown(pricesText));
  if (!prices.success) throw new ProofRunnerError(`${RUNNER_PRICES_FILE}: not a price table this release reads`);
  const spec = lock.data.roles.attacker;
  if (spec === undefined) throw new ProofRunnerError(`${RUNNER_LOCK_FILE} has no attacker class; the swarm cannot run`);
  for (const id of spec.allow)
    if (prices.data.models[id] === undefined)
      throw new ProofRunnerError(`${id}: no price row in ${RUNNER_PRICES_FILE}`);
  return { lock: lock.data, prices: prices.data, attacker: [...spec.allow] };
}

export interface RunnerIo {
  observe(s: RunState): Promise<Omit<Observed, "now">>;
  /** One effect of the tick, with the state the tick wrote (the run it is for). */
  act(e: Effect, s: RunState): Promise<ActOutcome>;
}

/**
 * An io that observes the clock alone and refuses every effect by name, so an ordered run never arms, deploys or
 * starts and nothing is made. Kept for tests; no release's runner carries it.
 */
export const RELEASE_IO: RunnerIo = {
  observe: () => Promise.resolve({}),
  act: (e) => Promise.reject(new ProofRunnerError(`${e.kind}: this release's runner carries no actuator for it`)),
};

/**
 * The io this release's runner is built with: every actuator composed (io/index.ts), over the wiring the Lambda
 * environment gives. A port the wiring still owes refuses by name, and the release gate lists it (io/index.ts
 * RUNNER_OWED); the stop is always wired.
 */
export const PRODUCTION_IO: RunnerIo = {
  observe: (s) => production().observe(s),
  act: (e, s) => production().act(e, s),
};
// Made on first use: the io's modules import this one, so it cannot be built while they load.
let built: RunnerIo | null = null;
const production = (): RunnerIo => {
  built ??= productionIo();
  return built;
};
/** Whether this release's runner can act at all: false were it to carry RELEASE_IO. */
export const runnerActuates = (): boolean => PRODUCTION_IO !== RELEASE_IO;

export interface RunnerDeps {
  readonly store: TickStore;
  readonly now: () => Date;
  readonly io: RunnerIo;
  readonly models: RunnerModels;
}

function runOf(event: unknown): string {
  const run = typeof event === "object" && event !== null ? (event as { run?: unknown }).run : undefined;
  if (typeof run !== "string" || !RUN.test(run)) throw new ProofRunnerError("the event names no run");
  return run;
}

export async function tick(
  d: RunnerDeps,
  event: unknown,
): Promise<{ wrote: boolean; version: number | null; effects: Effect[] }> {
  const run = runOf(event);
  return await runTick({
    store: d.store,
    run,
    now: d.now,
    observe: (s) => d.io.observe(s),
    act: (e, s) => d.io.act(e, s),
  });
}

/** The deps from the Lambda environment and the files beside the bundle in `dir`. */
export function productionDeps(env: Environment, dir: string): RunnerDeps {
  const table = env[STATE_TABLE_ENV];
  if (table === undefined || !TABLE.test(table)) throw new ProofRunnerError(`${STATE_TABLE_ENV} is not a table name`);
  const db = dynamoDbClient({
    region: lambdaRegion(env),
    credentials: lambdaCredentialSource(env),
    deadlineMs: 10_000,
  });
  return {
    store: dynamoStore(db, table),
    now: () => new Date(),
    io: PRODUCTION_IO,
    models: runnerModels(
      readFileSync(join(dir, RUNNER_LOCK_FILE), "utf8"),
      readFileSync(join(dir, RUNNER_PRICES_FILE), "utf8"),
    ),
  };
}

let warm: RunnerDeps | null = null;

export async function handler(event: unknown): Promise<{ wrote: boolean; version: number | null; effects: string[] }> {
  warm ??= productionDeps(process.env, fileURLToPath(new URL(".", import.meta.url)));
  const r = await tick(warm, event);
  return { wrote: r.wrote, version: r.version, effects: r.effects.map((e) => e.kind) };
}
