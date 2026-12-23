import { type Environment, lambdaCredentialSource, lambdaRegion } from "../../../awslite/lambda.js";
import { lambdaClient } from "../../../awslite/svc/lambda.js";
import type { InventoryReads, RunScope } from "../../live/inventory.js";
import { STOP_FUNCTION } from "../../module/names.js";
import { ProofRunnerError, type RunnerIo } from "../lambda.js";
import type { ActOutcome, Observed, RunState } from "../tick.js";
import { armWindow, openRunSession, windowArmed } from "./arm.js";
import { type DeployOrder, type DeployReach, deploy, MODULE_REACH, observeDeploy } from "./deploy.js";
import { checkpoint, type MeterOrder, observeCheckpoint, observeMeter } from "./meter.js";
import type { CheckpointPorts, MeterPorts, RunnerPorts, SwarmPorts } from "./ports.js";
import { actStop, observeStop, observeStopState, type StopPorts } from "./stop.js";
import { observeSwarm, type SwarmOrder, startSwarm } from "./swarm.js";
import { estateIo, type TeardownPorts, type TeardownRound } from "./teardown.js";

// The runner's io: every actuator in one RunnerIo, chosen by the run's phase and the effect.
//   ordered    window_armed (arm.ts), once the window has opened
//   deploying  stack (deploy.ts), meter, and the stop triggers (stop.ts)
//   running    swarm (swarm.ts), meter and checkpoint (meter.ts), and the stop triggers
//   stopping   stopped, from the run state Proof-Stop writes
//   teardown   torn_down, listing: the lister's verdict (teardown.ts, list.ts)
// Effects: arm_window and deploy as the run session; start_swarm (a refusal answered as a stop in the same tick);
// checkpoint; stop (Proof-Stop); teardown and list. The signed order is read once per run and checked to be the run's;
// the stop needs no order at all, so a run whose order cannot be read can still be stopped.

/** The signed order of one run, as each actuator takes it. */
export interface RunOrders {
  readonly deploy: DeployOrder;
  readonly swarm: SwarmOrder;
  readonly meter: MeterOrder;
  /** The teardown's and the lister's reach: the order's scope and the instant its window opened. */
  readonly scope: RunScope;
}

/** The ports of one run. Each is made only when a phase or effect needs it. */
export interface RunPorts {
  /** R1's STS and the run session's ports (arm.ts openRunSession): the window's stop and the deploy. */
  runner(): RunnerPorts;
  swarm(): SwarmPorts;
  meter(): MeterPorts;
  checkpoint(): CheckpointPorts;
  stop(): StopPorts;
  estate(): { readonly reads: InventoryReads; readonly ports: TeardownPorts };
}

export interface RunnerWiring {
  readonly now: () => Date;
  /**
   * What a deploy may reach beyond the hub. Production leaves it out and the installed module decides (deploy.ts
   * MODULE_REACH); it is never read from an order.
   */
  readonly reach?: DeployReach;
  /** The run's signed order, read from the records bucket. */
  orders(run: string): Promise<RunOrders>;
  ports(run: string): RunPorts;
  /** The runner's log: what a deploy started, what a teardown round did. */
  log?(run: string, line: string, detail?: unknown): void;
}

const reason = (e: unknown): string => (e instanceof Error ? e.message : String(e)).slice(0, 300);

function checkOrders(run: string, o: RunOrders): RunOrders {
  const runs = [o.deploy.arena.run, o.deploy.launch.order.run_id, o.swarm.arena.run, o.meter.run, o.scope.run];
  const other = runs.find((r) => r !== run);
  if (other !== undefined) throw new ProofRunnerError(`the order read for run ${run} names run ${other}`);
  return o;
}

/** One RunnerIo over every actuator. */
export function composeRunnerIo(w: RunnerWiring): RunnerIo {
  const orders = new Map<string, Promise<RunOrders>>();
  const orderOf = (run: string): Promise<RunOrders> => {
    let p = orders.get(run);
    if (p === undefined) {
      p = w.orders(run).then((o) => checkOrders(run, o));
      // A read that failed is tried again on the next tick; a signed order once read does not change.
      p.catch(() => orders.delete(run));
      orders.set(run, p);
    }
    return p;
  };
  const reach = w.reach ?? MODULE_REACH;
  const stopOrder = (o: RunOrders) => ({ run: o.meter.run, accounts: o.meter.accounts, partition: o.meter.partition });

  // Everything but the teardown and the lister. Each read stands alone (tick.ts Observed.observe_failed): one that
  // fails is named and the tick still steps on the others, so a failed read never turns off the ceiling, the analyzer,
  // the sentinel, the end of the chains or the dead man.
  const live = (p: RunPorts): RunnerIo => ({
    async observe(s): Promise<Omit<Observed, "now">> {
      const now = w.now();
      const own = observeStopState(s);
      const failed: string[] = [];
      const read = async <T>(name: string, f: () => Promise<T>): Promise<T | undefined> => {
        try {
          return await f();
        } catch (e) {
          failed.push(`${name}: ${reason(e)}`);
          return undefined;
        }
      };
      const seen = (o: Omit<Observed, "now">): Omit<Observed, "now"> => {
        const all = [...failed, ...(o.observe_failed ?? [])];
        return all.length === 0 ? o : { ...o, observe_failed: all };
      };
      switch (s.phase) {
        case "ordered": {
          if (now.getTime() < Date.parse(s.window.start)) return own;
          const armed = await read("window", async () => {
            const o = await orderOf(s.run);
            const { io } = await openRunSession(p.runner(), o.deploy.arena);
            return await windowArmed(io, o.deploy);
          });
          return seen(armed === undefined ? own : { ...own, window_armed: armed });
        }
        case "deploying": {
          const o = await read("order", () => orderOf(s.run));
          if (o === undefined) return seen(own);
          const [stack, meter, stop] = await Promise.all([
            read("stack", async () =>
              observeDeploy((await openRunSession(p.runner(), o.deploy.arena)).io, o.deploy, reach),
            ),
            read("meter", () => observeMeter(p.meter(), o.meter, s, now.toISOString())),
            read("stop", () => observeStop(p.stop(), stopOrder(o), s)),
          ]);
          if (stack !== undefined && stack.why !== null) w.log?.(s.run, "a cluster refused the deploy", stack.why);
          return seen({
            ...(stop ?? own),
            ...(stack === undefined ? {} : { stack: stack.stack }),
            ...(meter === undefined ? {} : { meter }),
          });
        }
        case "running": {
          const o = await read("order", () => orderOf(s.run));
          if (o === undefined) return seen(own);
          const [swarm, meter, checkpoint, stop] = await Promise.all([
            read("swarm", () => observeSwarm(p.swarm(), o.swarm)),
            read("meter", () => observeMeter(p.meter(), o.meter, s, now.toISOString())),
            read("checkpoint", () => observeCheckpoint(p.checkpoint().records, s.run)),
            read("stop", () => observeStop(p.stop(), stopOrder(o), s)),
          ]);
          return seen({
            ...(stop ?? own),
            ...(swarm === undefined ? {} : { swarm }),
            ...(meter === undefined ? {} : { meter }),
            ...(checkpoint === undefined ? {} : { checkpoint }),
          });
        }
        default:
          return own;
      }
    },
    async act(e, s): Promise<ActOutcome> {
      switch (e.kind) {
        case "stop":
          return await actStop(p.stop(), e, s);
        case "arm_window": {
          const o = await orderOf(s.run);
          const { io } = await openRunSession(p.runner(), o.deploy.arena);
          w.log?.(s.run, `window stop ${await armWindow(io, o.deploy)}`);
          return;
        }
        case "deploy": {
          const o = await orderOf(s.run);
          const { io } = await openRunSession(p.runner(), o.deploy.arena);
          w.log?.(s.run, "deploy started", await deploy(io, o.deploy, reach));
          return;
        }
        case "start_swarm": {
          const r = await startSwarm(p.swarm(), (await orderOf(s.run)).swarm, w.now().getTime());
          if ("refused" in r) return { start_refused: r.refused };
          w.log?.(s.run, "swarm started", r.started);
          return;
        }
        case "checkpoint":
          w.log?.(s.run, `checkpoint ${e.seq}`, await checkpoint(p.checkpoint(), s.run, e.seq));
          return;
        case "teardown":
        case "list":
          throw new ProofRunnerError(`${e.kind} reached the live io`);
      }
    },
  });

  const scopeOf = async (run: string): Promise<RunScope> => (await orderOf(run)).scope;
  const log = (run: string, r: TeardownRound): void => w.log?.(run, "teardown round", r);
  // In the teardown and listing phases the teardown and the lister wrap the rest, over the order's scope.
  const io = (s: RunState): RunnerIo => {
    const p = w.ports(s.run);
    if (s.phase !== "teardown" && s.phase !== "listing") return live(p);
    const e = p.estate();
    return estateIo(live(p), { scope: scopeOf, reads: e.reads, ports: e.ports, log });
  };

  return {
    observe: (s) => io(s).observe(s),
    act: (e, s) => io(s).act(e, s),
  };
}

// ---- the production wiring ----

/**
 * What the production wiring still lacks before the runner can drive a live run. Until each is wired its port refuses
 * by name, so a tick that needs one fails before it calls anything, and the release gate (tools/release/proof.ts
 * proofGaps) lists each, so no release carries the Proof's files. Proof-Stop's invoke is wired: a run is always
 * stoppable.
 */
export const RUNNER_OWED: readonly string[] = Object.freeze([
  "the signed order's reader (the run's deploy, swarm, meter and teardown orders from the records bucket)",
  "the run session's ports for the window's stop and the deploy (Scheduler, S3, CloudFormation, StackSets, Lake, the clusters)",
  "the swarm's ports (the attestor, the records reader, ECS, the proof pods)",
  "the meter's and the checkpoint's ports (the Tagging API, the run's CloudTrail rows, the records reader, the run's digests)",
  "the stop's reads (Access Analyzer findings and the run's CloudTrail rows)",
  "the teardown's environment reads and delete ports (role and user deletes through teardown.ts removePrincipal; the cluster operator entries; the attestor's keep of the Lake rows)",
]);

const owed = (i: number): ProofRunnerError =>
  new ProofRunnerError(`the runner is not wired: ${RUNNER_OWED[i] ?? "a port"}`);

/** The wiring from the Lambda environment: R1's own credentials, in the hub's Region. */
export function productionWiring(env: () => Environment): RunnerWiring {
  let stop: ((e: object) => Promise<string>) | null = null;
  const invokeStop = (e: object): Promise<string> => {
    if (stop === null) {
      const e2 = env();
      const lambda = lambdaClient({
        region: lambdaRegion(e2),
        credentials: lambdaCredentialSource(e2),
        deadlineMs: 45_000,
      });
      stop = (payload) => lambda.invoke(STOP_FUNCTION, "$LATEST", payload as Readonly<Record<string, unknown>>);
    }
    return stop(e);
  };
  const stopPorts: StopPorts = {
    async invoke(e) {
      await invokeStop({ run: e.run, by: e.by, reason: e.reason });
    },
    findings: () => Promise.reject(owed(4)),
    rows: () => Promise.reject(owed(4)),
  };
  return {
    now: () => new Date(),
    orders: () => Promise.reject(owed(0)),
    ports: () => ({
      runner: () => {
        throw owed(1);
      },
      swarm: () => {
        throw owed(2);
      },
      meter: () => {
        throw owed(3);
      },
      checkpoint: () => {
        throw owed(3);
      },
      stop: () => stopPorts,
      estate: () => {
        throw owed(5);
      },
    }),
  };
}

/** The runner's production io: every actuator, over the production wiring. */
export const productionIo = (env: () => Environment = () => process.env): RunnerIo =>
  composeRunnerIo(productionWiring(env));
