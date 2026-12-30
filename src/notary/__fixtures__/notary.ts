// Test-only: the notary over an in-memory ledger (src/testing/authority-ledger.ts), and capture of what it logs and
// counts. A record is drafted with the ledger's own builder, then taken back out of the bucket so the notary, not the
// ledger, writes it: `stage` returns the envelope a keeper would submit, without a position.

import { recordKey, seqOfKey } from "../../authority/kernel/record.js";
import { type EmfMethod, emfLine } from "../../obs/emf.js";
import { type ObsLine, obsLine } from "../../obs/line.js";
import { ACCOUNT, BUCKET, INSTANCE, type Ledger, type Placed } from "../../testing/authority-ledger.js";
import type { NotaryConfig, NotaryDeps } from "../handler.js";
import type { LedgerRead, NotaryStore, PutOutcome } from "../store.js";

export function notaryConfig(over: Partial<NotaryConfig> = {}): NotaryConfig {
  return {
    bucket: BUCKET,
    mailbox: null,
    hub_role: "Wardensec-Hub-ReadOnly",
    checkpoint: null,
    instance_id: INSTANCE,
    hub_account_id: ACCOUNT,
    generation: 1,
    trust: { models: [] },
    ...over,
  };
}

/** The envelope as a keeper submits it: the stored record without its position. */
export function envelopeOf(p: Placed): string {
  const env = JSON.parse(p.raw.toString("utf8")) as Record<string, unknown>;
  delete env.seq;
  return JSON.stringify(env);
}

/** A clock both the notary and the store read, so S3's LastModified and the notary's time agree. */
export class Clock {
  constructor(public t: number) {}
  readonly now = (): number => this.t;
}

/** Takes a record the ledger just built back out of the bucket, and sets the clock to its LastModified. */
export function stage(L: Ledger, p: Placed, clock: Clock): string {
  if (p.seq !== null) {
    const i = L.hub.findIndex((v) => v.key === recordKey(p.seq as number));
    if (i >= 0) L.hub.splice(i, 1);
  } else {
    const i = L.mailbox.findIndex((o) => o.bytes !== null && Buffer.from(o.bytes).equals(p.raw));
    if (i >= 0) L.mailbox.splice(i, 1);
  }
  clock.t = p.lm;
  return envelopeOf(p);
}

/** The ledger's bucket and mailbox as the notary's store. Writes land with the clock's LastModified. */
export class LedgerStore implements NotaryStore {
  readonly writes: { key: string; bytes: Buffer }[] = [];
  fail: "read" | "write" | null = null;
  constructor(
    readonly L: Ledger,
    readonly clock: Clock,
  ) {}

  read(): Promise<LedgerRead> {
    if (this.fail === "read") return Promise.reject(new Error("unreadable"));
    return Promise.resolve({
      hub: [...this.L.hub],
      mailbox: [...this.L.mailbox],
      commitments: { genesis: this.L.genesisCommitment, recovery: this.L.recovery },
      checkpoint: this.L.checkpoint,
    });
  }

  put(key: string, bytes: Uint8Array, inTime: () => boolean): Promise<PutOutcome> {
    if (this.fail === "write") return Promise.reject(new Error("unwritable"));
    if (!inTime()) return Promise.resolve("late");
    if (this.L.hub.some((v) => v.key === key)) return Promise.resolve("taken");
    const raw = Buffer.from(bytes);
    if (seqOfKey(key) === null) throw new Error("the notary wrote a key that is not a record key");
    this.L.hub.push({
      key,
      version_id: `n-${this.writes.length}`,
      lm: this.clock.t,
      delete_marker: false,
      size: raw.length,
      etag: `"n${this.writes.length}"`,
      storage_class: "STANDARD",
      bytes: new Uint8Array(raw),
    });
    this.writes.push({ key, bytes: raw });
    return Promise.resolve("written");
  }
}

/** A log and a metric writer that keep every line. */
export function capture(clock: Clock): { log: ObsLine; metric: EmfMethod; lines: string[]; metrics: string[] } {
  const lines: string[] = [];
  const metrics: string[] = [];
  return {
    log: obsLine({ component: "notary", write: (s) => lines.push(s), now: clock.now }),
    metric: emfLine({ namespace: "Wardensec/Notary", write: (s) => metrics.push(s), now: clock.now }),
    lines,
    metrics,
  };
}

export function notaryDeps(L: Ledger, clock: Clock, over: Partial<NotaryConfig> = {}) {
  const store = new LedgerStore(L, clock);
  const out = capture(clock);
  const deps: NotaryDeps = {
    config: notaryConfig(over),
    store,
    now: clock.now,
    log: out.log,
    metric: out.metric,
  };
  return { deps, store, ...out };
}
