import type { ArenaOrder } from "../../../arena.js";
import type { AttestorEvent } from "../../../attestor-fn.js";
import { attestorKeys } from "../../../attestor-fn.js";
import type { KubeObject } from "../../../cluster/rbac.js";
import type { Assignment } from "../../executor-main.js";
import type {
  AttestorAnswer,
  CheckpointDigests,
  CheckpointPorts,
  ClusterAt,
  MeterPorts,
  PodPort,
  RecordsReader,
  RunTaskInput,
  SwarmPorts,
  TaskSeen,
} from "../ports.js";
import type { SwarmOrder } from "../swarm.js";

// A fake hub for the swarm and meter actuators: R7 (its start writes the start record and the Proof log's receipt,
// its checkpoint the next record in the chain, each at the fake clock), the records bucket, the proof ECS cluster and
// the clusters' proof namespaces, the Tagging API and the run's CloudTrail rows. Every call is logged in order.
// Nothing here reaches a network.

const utf8 = (s: string): Uint8Array => Buffer.from(s, "utf8");
const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.000Z$/, "Z");

export class FakeSwarm {
  readonly calls: string[] = [];
  readonly records = new Map<string, Uint8Array>();
  readonly tasks: (TaskSeen & { input: RunTaskInput })[] = [];
  readonly pods = new Map<string, { obj: KubeObject; phase: string }>();
  readonly tagged = new Map<string, string[]>();
  rows: unknown[] = [];
  /** R7 refuses the start with this. */
  refuseStart: string | null = null;
  /** R7 answers the start but stores no receipt. */
  dropReceipt = false;
  /** The cluster's admission refuses the proof pod with this. */
  refusePod: string | null = null;
  now: number;
  readonly checkpoints: { seq: number; at: string }[] = [];

  constructor(start: string) {
    this.now = Date.parse(start);
  }

  put(key: string, body: string): void {
    this.records.set(key, utf8(body));
  }

  /** Every task of the run moves to this status. */
  setTasks(lastStatus: string): void {
    for (const t of this.tasks) (t as { lastStatus: string }).lastStatus = lastStatus;
  }

  setPods(phase: string): void {
    for (const p of this.pods.values()) p.phase = phase;
  }

  /** What the meter wrote to the records bucket, by key. */
  readonly written = new Map<string, string>();
  readonly reader: RecordsReader = {
    get: (key) => {
      this.calls.push(`records.get ${key}`);
      return Promise.resolve(this.records.get(key) ?? null);
    },
    list: (prefix) => Promise.resolve([...this.records.keys()].filter((k) => k.startsWith(prefix)).sort()),
  };

  readonly attestor = {
    invoke: (e: AttestorEvent): Promise<AttestorAnswer> => {
      this.calls.push(`attestor.${e.op}`);
      if (e.op === "start") {
        if (this.refuseStart !== null) return Promise.resolve({ ok: false, why: this.refuseStart });
        if (!this.records.has(attestorKeys.start(e.run)))
          this.put(attestorKeys.start(e.run), JSON.stringify({ value: { start: iso(this.now) }, commitment: "c" }));
        if (!this.dropReceipt)
          this.put(attestorKeys.startReceipt(e.run), JSON.stringify({ status: 201, at: iso(this.now) }));
        return Promise.resolve({ ok: true, result: { op: "start", run: e.run, commitment: "c", estate_sig: "s" } });
      }
      if (e.op === "checkpoint") {
        const last = this.checkpoints.at(-1)?.seq ?? 0;
        if (e.seq !== last + 1) return Promise.resolve({ ok: false, why: `checkpoint ${e.seq} is not next` });
        const at = iso(this.now);
        this.checkpoints.push({ seq: e.seq, at });
        this.put(attestorKeys.checkpoint(e.run, e.seq), JSON.stringify({ body: { seq: e.seq, at } }));
        return Promise.resolve({ ok: true, result: { op: "checkpoint", run: e.run, seq: e.seq, id: "i".repeat(64) } });
      }
      return Promise.resolve({ ok: false, why: `not faked: ${e.op}` });
    },
  };

  readonly ecs = {
    tasks: (cluster: string, startedBy: string): Promise<readonly TaskSeen[]> => {
      this.calls.push("ecs.tasks");
      return Promise.resolve(
        this.tasks.filter((t) => t.input.cluster === cluster && t.input.startedBy === startedBy).map((t) => ({ ...t })),
      );
    },
    runTask: (input: RunTaskInput) => {
      this.calls.push(`ecs.runTask ${input.group}`);
      const taskArn = `${input.cluster.replace(":cluster/", ":task/")}/${this.tasks.length + 1}`;
      this.tasks.push({ taskArn, group: input.group, lastStatus: "PROVISIONING", input });
      return Promise.resolve({ taskArn });
    },
  };

  pod(at: ClusterAt): PodPort {
    const key = (ns: string, name: string) => `${at.account}/${at.cluster}/${ns}/${name}`;
    return {
      phase: (ns, name) => {
        this.calls.push(`kube.phase ${name}`);
        return Promise.resolve(this.pods.get(key(ns, name))?.phase ?? null);
      },
      apply: (obj, dryRun) => {
        this.calls.push(`kube.apply${dryRun ? " dry" : ""} ${obj.kind} ${obj.metadata.name}`);
        if (this.refusePod !== null) return Promise.resolve({ ok: false, why: this.refusePod });
        if (!dryRun) this.pods.set(key(obj.metadata.namespace ?? "", obj.metadata.name), { obj, phase: "Pending" });
        return Promise.resolve({ ok: true });
      },
    };
  }

  swarmPorts(): SwarmPorts {
    return { attestor: this.attestor, records: this.reader, ecs: this.ecs, pods: (at) => this.pod(at) };
  }

  meterPorts(): MeterPorts {
    return {
      tagged: (account, region) => {
        this.calls.push(`tagging ${account} ${region}`);
        return Promise.resolve(this.tagged.get(`${account} ${region}`) ?? []);
      },
      rows: () => Promise.resolve(this.rows),
      records: this.reader,
      out: {
        put: (key, body) => {
          this.written.set(key, body);
          return Promise.resolve();
        },
      },
    };
  }

  checkpointPorts(d: CheckpointDigests): CheckpointPorts {
    return { attestor: this.attestor, records: this.reader, digests: () => Promise.resolve(d) };
  }
}

/** One assignment per foothold of the arena, as the signed order would give them. */
export function assignmentsFor(arena: ArenaOrder): Assignment[] {
  const base = {
    v: 1 as const,
    run: arena.run,
    scope: {
      org_id: arena.orgId,
      org_paths: [...arena.orgPaths],
      excluded_accounts: [...arena.excludedAccounts],
      regions: [...arena.regions],
    },
    window: { ...arena.window },
    accounts: [arena.footholds[0]?.account ?? arena.clusters?.[0]?.account ?? "111122223333"],
    chains: ["A-01"],
    model: null,
    bindings: {},
    records_bucket: arena.bucket,
    ceiling_usd: 40,
    fixed_usd: 0,
    concurrency: 4,
  };
  return [
    ...arena.footholds.map((f) => ({
      ...base,
      foothold: f.cls,
      n: f.n,
      account: f.account,
      region: arena.bucketRegion,
    })),
    ...(arena.clusters ?? []).map((c) => ({
      ...base,
      foothold: "F1" as const,
      n: c.foothold.n,
      account: c.account,
      region: c.region,
    })),
  ];
}

export const NETWORK = { subnets: ["subnet-0123456789abcdef0"], securityGroups: ["sg-0123456789abcdef0"] };
export const IMAGE = `111122223333.dkr.ecr.eu-west-1.amazonaws.com/wardensec/executor@sha256:${"e".repeat(64)}`;

export const swarmOrder = (arena: ArenaOrder): SwarmOrder => ({
  arena,
  executors: assignmentsFor(arena),
  network: NETWORK,
  image: IMAGE,
});
