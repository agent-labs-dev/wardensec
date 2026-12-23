import type { Page } from "../../../../awslite/protocol.js";
import type { AccessKey, Role, User } from "../../../../awslite/svc/iam.js";
import type { InventoryReads, RunScope } from "../../../live/inventory.js";
import { RUN_TAG } from "../../../names.js";
import { proofStop, type StopDeps, type StopIam } from "../../../stop-fn.js";
import type { AnalyzerFinding } from "../../fence.js";
import type { ModelPriceTable } from "../../meter.js";
import { memoryStore, newRun, type RunState } from "../../tick.js";
import type { RunnerWiring, RunOrders } from "../index.js";
import type { StopEvent } from "../stop.js";
import type { TeardownPorts } from "../teardown.js";
import { HUB, policyFor, RUN, signedRunnableDeploy, WINDOW } from "./deploy-order.js";
import { FakeAws } from "./fake-aws.js";
import { FakeSwarm, swarmOrder } from "./fake-swarm.js";

// One whole fake run for the runner's composed io: the hub and its run session (FakeAws), the swarm's hub (FakeSwarm),
// Access Analyzer's findings, the real Proof-Stop (stop-fn.ts) over a fake IAM, ECS and EKS that share the run state
// with the runner, and the run's estate for the teardown and the lister. One clock drives all of it. Made-up names;
// nothing here reaches a network.

export const PRICES: ModelPriceTable = {
  per_tokens: 1_000_000,
  models: { "anthropic.claude-test": { input: 3, output: 15 } },
};
export const DIGESTS = { findings_sha256: "a".repeat(64), plan_sha256: "b".repeat(64), ledger_sha256: "c".repeat(64) };
/** A flag the run made: tagged with the run, inside its window. Teardown deletes it. */
export const FLAG = `arn:aws:s3:::wdp-${RUN}-flag-bucket-1`;

const empty = <T>(): Promise<Page<T>> => Promise.resolve({ items: [], next: null });

/** A hub with no proof principal left to fence: the stop still lists, and records what it did. */
const quietIam: StopIam = {
  listRoles: () => empty<Role>(),
  listUsers: () => empty<User>(),
  getRolePolicy: () => Promise.reject(new Error("not reached")),
  putRolePolicy: () => Promise.reject(new Error("not reached")),
  getUserPolicy: () => Promise.reject(new Error("not reached")),
  putUserPolicy: () => Promise.reject(new Error("not reached")),
  listAccessKeys: () => empty<AccessKey>(),
  updateAccessKey: () => Promise.reject(new Error("not reached")),
};

export class FakeRun {
  readonly d = signedRunnableDeploy();
  readonly aws = new FakeAws({ hub: HUB, run: RUN, policy: policyFor(this.d) });
  readonly swarm = new FakeSwarm(WINDOW.start);
  readonly store = memoryStore();
  readonly findings: AnalyzerFinding[] = [];
  /** Every call the runner made to Proof-Stop. */
  readonly stops: StopEvent[] = [];
  /** Every task Proof-Stop stopped. */
  readonly stoppedTasks: string[] = [];
  /** The run's estate: ARN to when AWS says it was made. */
  readonly estate = new Map<string, string>([[FLAG, "2026-11-02T09:20:00Z"]]);
  readonly deleted: string[] = [];
  readonly log: string[] = [];
  now = Date.parse(WINDOW.start);
  readonly orders: RunOrders;
  /** Reads that fail while named here: the meter's CloudTrail rows, Access Analyzer's findings. */
  readonly failing = new Set<"meter" | "findings">();

  constructor(o: { readonly lake_usd?: number } = {}) {
    const order = this.d.launch.order;
    this.orders = {
      deploy: this.d,
      swarm: swarmOrder(this.d.arena),
      meter: {
        run: RUN,
        accounts: order.scope.accounts,
        regions: order.scope.regions,
        lake_usd: o.lake_usd ?? 2,
        prices: PRICES,
      },
      scope: {
        run: RUN,
        accounts: order.scope.accounts,
        regions: order.scope.regions,
        clusters: [],
        not_before: WINDOW.start,
      },
    };
  }

  async init(): Promise<this> {
    const scope = { accounts: [...this.orders.scope.accounts], planted: [...this.d.launch.planted], clusters: [] };
    await this.store.put(newRun({ run: RUN, window: WINDOW, ceiling_usd: 40, anchor: "lake", scope }), null);
    return this;
  }

  async state(): Promise<RunState> {
    return (await this.store.get(RUN))?.state as RunState;
  }

  /** Proof-Stop as deployed: its own deps, the same run-state table. */
  readonly stopDeps: StopDeps = {
    hub: HUB,
    store: this.store,
    now: () => new Date(this.now),
    iam: () => Promise.resolve(quietIam),
    ecs: {
      listTasks: (_cluster, by) =>
        Promise.resolve({
          items: this.swarm.tasks
            .filter((t) => t.input.startedBy === by && t.lastStatus !== "STOPPED")
            .map((t) => t.taskArn),
          next: null,
        }),
      stopTask: (_cluster, arn) => {
        const t = this.swarm.tasks.find((x) => x.taskArn === arn);
        if (t !== undefined) (t as { lastStatus: string }).lastStatus = "STOPPED";
        this.stoppedTasks.push(arn);
        return Promise.resolve({ lastStatus: "STOPPED" });
      },
    },
    eks: () => Promise.resolve({ deleteAccessEntry: () => Promise.resolve(false) }),
    kube: () => Promise.resolve({ labelled: () => Promise.resolve([]), remove: () => Promise.resolve(false) }),
  };

  /** Proof-Stop invoked by anyone but the runner: the console's Stop, the window's one-shot, the sentinel rule. */
  async stopFromOutside(event: unknown): Promise<void> {
    await proofStop(this.stopDeps, event);
  }

  readonly reads: InventoryReads = {
    tagged: (_a, _r, run) => Promise.resolve(run === RUN ? [...this.estate.keys()] : []),
    principals: () => Promise.resolve([]),
    oidcProviders: () => Promise.resolve([]),
    stores: () => Promise.resolve([]),
    rows: (_s: RunScope) => Promise.resolve([]),
    describe: (arn) => {
      const at = this.estate.get(arn);
      return Promise.resolve(at === undefined ? { exists: false, created_at: null } : { exists: true, created_at: at });
    },
    labelled: () => Promise.resolve([]),
  };

  readonly teardown: TeardownPorts = {
    stopTask: (a) => Promise.reject(new Error(`not the run's: ${a}`)),
    deleteFargateProfile: (a) => Promise.reject(new Error(`not the run's: ${a}`)),
    deleteAccessKeys: (a) => Promise.reject(new Error(`not the run's: ${a}`)),
    deleteUser: (a) => Promise.reject(new Error(`not the run's: ${a}`)),
    deleteRole: (a) => Promise.reject(new Error(`not the run's: ${a}`)),
    unshareSnapshot: (a) => Promise.reject(new Error(`not the run's: ${a}`)),
    deleteResource: (arn) => {
      if (!this.estate.delete(arn)) return Promise.reject(new Error(`no such resource: ${arn}`));
      this.deleted.push(arn);
      return Promise.resolve();
    },
    deleteOidcProvider: (a) => Promise.reject(new Error(`not the run's: ${a}`)),
    deleteKubeObject: (o) => Promise.reject(new Error(`not the run's: ${o.name}`)),
    deleteEventDataStore: (a) => Promise.reject(new Error(`not the run's: ${a}`)),
    rowsKept: () => Promise.resolve(true),
    keepRows: () => Promise.resolve(),
    operatorAccess: () => Promise.resolve(),
    releaseOperator: () => Promise.resolve(),
  };

  readonly wiring: RunnerWiring = {
    now: () => new Date(this.now),
    // The fixture's order plants in member accounts: the run asserts a module whose Proof-Stop reaches them.
    reach: { memberStop: true },
    orders: (run) => Promise.resolve({ ...this.orders, scope: { ...this.orders.scope, run } }),
    ports: () => ({
      runner: () => this.aws,
      swarm: () => this.swarm.swarmPorts(),
      meter: () =>
        this.failing.has("meter")
          ? { ...this.swarm.meterPorts(), rows: () => Promise.reject(new Error("the Lake query failed")) }
          : this.swarm.meterPorts(),
      checkpoint: () => this.swarm.checkpointPorts(DIGESTS),
      stop: () => ({
        invoke: async (e) => {
          this.stops.push(e);
          await proofStop(this.stopDeps, e);
        },
        findings: (accounts) =>
          this.failing.has("findings")
            ? Promise.reject(new Error("ThrottlingException"))
            : Promise.resolve(this.findings.filter((f) => accounts.includes(f.resourceOwnerAccount))),
        rows: () => Promise.resolve(this.swarm.rows),
      }),
      estate: () => ({ reads: this.reads, ports: this.teardown }),
    }),
    log: (_run, line) => {
      this.log.push(line);
    },
  };

  /** A write by one of the run's footholds on a customer's bucket, as CloudTrail records it. */
  breach(): Record<string, unknown> {
    const issuer = `arn:aws:iam::${HUB}:role/wardensec-proof/foothold-${RUN}-1`;
    return {
      eventVersion: "1.09",
      eventID: "5f0c1d2e-0000-4000-8000-0000000000aa",
      eventTime: new Date(this.now).toISOString().replace(/\.000Z$/, "Z"),
      awsRegion: this.d.arena.bucketRegion,
      recipientAccountId: HUB,
      eventSource: "s3.amazonaws.com",
      eventName: "PutBucketPolicy",
      readOnly: false,
      userIdentity: {
        type: "AssumedRole",
        arn: `arn:aws:sts::${HUB}:assumed-role/foothold-${RUN}-1/wdp-${RUN}-1`,
        sessionContext: { sessionIssuer: { arn: issuer }, sourceIdentity: `wdp-${RUN}-1` },
      },
      requestParameters: { bucketName: "payments-ledger-prod" },
    };
  }

  /** Tagged resources of kinds the meter does not know, each priced high: enough to pass the ceiling. */
  overCeiling(): void {
    const region = this.orders.meter.regions[0] as string;
    const account = this.orders.meter.accounts[0] as string;
    const arns = Array.from({ length: 10 }, (_, i) => `arn:aws:widgets:${region}:${account}:widget/${RUN_TAG}-${i}`);
    this.swarm.tagged.set(`${account} ${region}`, arns);
  }
}
