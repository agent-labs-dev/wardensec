import type { DeleteEntry, QueueMessage, ReceiveOptions } from "../../awslite/svc/sqs.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { type LogTarget, obsLog } from "../../obs/log.js";
import { StateError } from "../../state/errors.js";
import { holderIdentity, LaneLease, type LeaseApi, type LeaseRecord, type LeaseSpec } from "../lease.js";
import { ACCT, context, SCOPE, T0 } from "../rules/__fixtures__/lane.js";
import type { LaneStore, LaneWorkerDeps } from "../run.js";

// The lane worker's test harness (moved here from src/lane/run.test.ts by so src/cli/lane.test.ts drives the same
// cycle): a clock whose timers fire as it moves, the two queues, the store, the lease API and a log recorder, and
// `world`, the worker's dependencies over them.

export const PRIORITY = "https://sqs.us-east-1.amazonaws.com/111122223333/wardensec-lane-priority";
export const LANE = "https://sqs.us-east-1.amazonaws.com/111122223333/wardensec-lane";

// A clock whose interval timers fire as it moves, as setInterval would.
export class Clock {
  private readonly timers = new Set<{ f: () => void; ms: number; next: number }>();
  constructor(public now = T0) {}
  readonly read = (): number => this.now;
  advance(ms: number): void {
    this.now += ms;
    for (const t of this.timers) {
      while (t.next <= this.now) {
        t.next += t.ms;
        t.f();
      }
    }
  }
  every(ms: number, f: () => void): () => void {
    const t = { f, ms, next: this.now + ms };
    this.timers.add(t);
    return () => this.timers.delete(t);
  }
}

export class Queues {
  readonly q = new Map<string, QueueMessage[]>([
    [PRIORITY, []],
    [LANE, []],
  ]);
  readonly inflight = new Map<string, { url: string; m: QueueMessage }>();
  receives = 0;
  private n = 0;
  constructor(private readonly clock: Clock) {}
  send(url: string, body: string): void {
    this.n++;
    (this.q.get(url) as QueueMessage[]).push({
      messageId: `m-${this.n}`,
      receiptHandle: `rh-${this.n}`,
      body,
      md5OfBody: "",
      attributes: { SentTimestamp: String(this.clock.now) },
    });
  }
  async receiveMessage(url: string, o: ReceiveOptions = {}): Promise<readonly QueueMessage[]> {
    this.receives++;
    const start = this.clock.now;
    // Let the other polls of the round start first.
    await Promise.resolve();
    const q = this.q.get(url) as QueueMessage[];
    const out = q.splice(0, o.maxNumberOfMessages ?? 1).map((m) => ({
      ...m,
      attributes: {
        ...m.attributes,
        ApproximateFirstReceiveTimestamp: m.attributes.ApproximateFirstReceiveTimestamp ?? String(this.clock.now),
        ApproximateReceiveCount: String(Number(m.attributes.ApproximateReceiveCount ?? 0) + 1),
      },
    }));
    // Concurrent long polls wait side by side: each ends at its own start plus its wait, not after the others.
    if (out.length === 0) this.clock.advance(Math.max(0, start + (o.waitTimeSeconds ?? 0) * 1000 - this.clock.now));
    for (const m of out) this.inflight.set(m.receiptHandle, { url, m });
    return out;
  }
  deleteMessageBatch(_url: string, entries: readonly DeleteEntry[]) {
    for (const e of entries) this.inflight.delete(e.receiptHandle);
    return Promise.resolve({ deleted: entries.map((e) => e.id), failed: [] });
  }
  /** What was received and never deleted comes back. */
  redeliver(): void {
    for (const { url, m } of this.inflight.values()) (this.q.get(url) as QueueMessage[]).push(m);
    this.inflight.clear();
  }
}

export class Store implements LaneStore {
  readonly objects = new Map<string, Uint8Array>();
  readonly order: string[] = [];
  putIfAbsent(key: string, body: Uint8Array): ReturnType<LaneStore["putIfAbsent"]> {
    if (this.objects.has(key)) return Promise.resolve({ ok: false as const, reason: "exists" as const });
    this.objects.set(key, body);
    this.order.push(key);
    return Promise.resolve({ ok: true as const });
  }
  get(key: string) {
    return Promise.resolve(this.objects.get(key) ?? null);
  }
  getBytes(key: string) {
    return this.get(key);
  }
  async putBytesOnce(key: string, bytes: Uint8Array): Promise<"written" | "idempotent"> {
    await Promise.resolve();
    const old = this.objects.get(key);
    if (old !== undefined) {
      if (Buffer.from(old).equals(bytes)) return "idempotent";
      throw new StateError("STATE_OVERWRITE_REFUSED", "fixture key already holds other bytes", { key });
    }
    this.objects.set(key, bytes);
    this.order.push(key);
    return "written";
  }
}

export class FakeLeaseApi implements LeaseApi {
  rec: (LeaseSpec & { rv: number }) | null = null;
  private view(): LeaseRecord | null {
    const r = this.rec;
    return r === null
      ? null
      : {
          holder: r.holder,
          durationS: r.durationS,
          transitions: r.transitions,
          lastCycle: r.lastCycle,
          resourceVersion: String(r.rv),
        };
  }
  get() {
    return Promise.resolve(this.view());
  }
  create(spec: LeaseSpec) {
    this.rec = { ...spec, rv: 1 };
    return Promise.resolve({ ok: true as const, record: this.view() as LeaseRecord });
  }
  replace(spec: LeaseSpec, rv: string): ReturnType<LeaseApi["replace"]> {
    if (this.rec === null || String(this.rec.rv) !== rv) {
      return Promise.resolve({ ok: false as const, reason: "conflict" as const });
    }
    this.rec = { ...spec, rv: this.rec.rv + 1 };
    return Promise.resolve({ ok: true as const, record: this.view() as LeaseRecord });
  }
}

export function recorder(): { log: ReturnType<typeof obsLog>; lines: { level: string; event: string; f: object }[] } {
  const lines: { level: string; event: string; f: object }[] = [];
  const target = (): LogTarget => {
    const at = (level: string) => (f: object, event: string) => lines.push({ level, event, f });
    return {
      debug: at("debug"),
      info: at("info"),
      warn: at("warn"),
      error: at("error"),
      fatal: at("fatal"),
      child: () => target(),
    };
  };
  return { log: obsLog(target()), lines };
}

let suffixN = 0;
export function world(
  over: Partial<LaneWorkerDeps> = {},
  shared?: { api: FakeLeaseApi; store: Store; clock: Clock; queues?: Queues },
) {
  const clock = shared?.clock ?? new Clock();
  const api = shared?.api ?? new FakeLeaseApi();
  const store = shared?.store ?? new Store();
  const queues = shared?.queues ?? new Queues(clock);
  const { log, lines } = recorder();
  const lease = new LaneLease({ api, identity: holderIdentity("lane", "0000beef"), clock: clock.read });
  // A cycle driven directly renews the way the worker's interval does.
  if (over.timers === undefined) clock.every(20_000, () => void lease.renew());
  const d: LaneWorkerDeps = {
    lease,
    store,
    sqs: queues,
    queues: { priority: PRIORITY, lane: LANE },
    scope: SCOPE,
    fetch: () => Promise.resolve("found"),
    ruleContext: () => context({ now: clock.read }),
    handOff: {
      events: () => ({
        keyed: keyedHasher(),
        handles: new HandleTable({ rng: seededRng(5) }),
        ipClass: IpClassifier.from([], [], [], [], []),
        orgAccounts: new Set([ACCT]),
      }),
      writer: store,
      prefix: "wardensec/wardensec",
      instance_id: "wardensec",
      protectedArns: [],
    },
    clock: clock.read,
    suffix: () => (++suffixN).toString(16).padStart(8, "0"),
    memory: () => 100 * 1_048_576,
    memoryCeilingBytes: 460 * 1_048_576,
    timers: {
      every: (ms, f) => clock.every(ms, f),
      sleep: (ms) => Promise.resolve(clock.advance(ms)),
    },
    healthBeat: () => () => undefined,
    stopping: () => false,
    log,
    budgetMs: 60_000,
    ...over,
  };
  return { d, clock, api, store, queues, lines, lease };
}
