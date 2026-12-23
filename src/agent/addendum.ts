import { buildEvidenceStore, type EvidenceStore, type EvidenceStoreInput } from "../intel/store.js";
import { EventRecord, EvidenceRecord, type JsonValue } from "../model/index.js";
import { canonicalHash } from "../normalise/canonical.js";

// The evidence addendum. What follow-up reads found, beside the run's sealed evidence and never inside it: the freeze
// seal still covers the findings, policy, graph, baselines and the collected evidence ids, and nothing here can change
// one.

export interface EvidenceAddendum {
  readonly evidence: readonly EvidenceRecord[];
  readonly events: readonly EventRecord[];
  readonly sha256: string;
}

export interface AddResult {
  readonly added: number;
  readonly conflicts: number;
  readonly refused: number;
}

export class AddendumBuilder {
  readonly #evidence = new Map<string, { rec: EvidenceRecord; sha: string }>();
  readonly #events = new Map<string, { rec: EventRecord; sha: string }>();

  constructor(private readonly base: EvidenceStore) {}

  add(batch: { evidence?: readonly unknown[]; events?: readonly unknown[] }): AddResult {
    let added = 0;
    let conflicts = 0;
    let refused = 0;
    const one = <R>(
      raw: unknown,
      parse: (v: unknown) => R | null,
      id: (r: R) => string,
      inBase: (id: string) => R | undefined,
      into: Map<string, { rec: R; sha: string }>,
    ): void => {
      const rec = parse(raw);
      if (rec === null) {
        refused += 1;
        return;
      }
      const k = id(rec);
      const sha = canonicalHash(rec as unknown as JsonValue);
      const prior = inBase(k);
      const have = prior === undefined ? into.get(k)?.sha : canonicalHash(prior as unknown as JsonValue);
      if (have === undefined) {
        into.set(k, { rec, sha });
        added += 1;
      } else if (have !== sha) conflicts += 1;
    };
    for (const raw of batch.evidence ?? []) {
      one(
        raw,
        (v) => {
          const r = EvidenceRecord.safeParse(v);
          return r.success ? r.data : null;
        },
        (r) => r.eid,
        (k) => this.base.evidence.get(k as EvidenceRecord["eid"]),
        this.#evidence,
      );
    }
    for (const raw of batch.events ?? []) {
      one(
        raw,
        (v) => {
          const r = EventRecord.safeParse(v);
          return r.success ? r.data : null;
        },
        (r) => r.tid,
        (k) => this.base.events.get(k as EventRecord["tid"]),
        this.#events,
      );
    }
    return { added, conflicts, refused };
  }

  build(): EvidenceAddendum {
    const sorted = <R>(m: Map<string, { rec: R; sha: string }>) =>
      [...m.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const ev = sorted(this.#evidence);
    const es = sorted(this.#events);
    const sha256 = canonicalHash({
      evidence: ev.map(([k, v]) => [k, v.sha]),
      events: es.map(([k, v]) => [k, v.sha]),
    });
    return Object.freeze({
      evidence: Object.freeze(ev.map(([, v]) => v.rec)),
      events: Object.freeze(es.map(([, v]) => v.rec)),
      sha256,
    });
  }
}

/** `store ∪ addendum`, built by the store's own builder from the run's input and the addendum's records. */
export function unionStore(input: EvidenceStoreInput, addendum: EvidenceAddendum): EvidenceStore {
  return buildEvidenceStore({
    ...input,
    evidence: [...input.evidence, ...addendum.evidence],
    events: [...input.events, ...addendum.events],
  });
}
