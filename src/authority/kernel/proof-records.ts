import type {
  ProofLevel,
  ProofOrder,
  ProofOrderView,
  ProofPublishView,
  ProofRecords,
  ProofWithdrawReason,
} from "./kinds/proof.js";

export interface WithdrawalOrder {
  readonly effective_at?: number | undefined;
  readonly lm: number;
  readonly seq: number | null;
  readonly idx?: number | undefined;
}

/** Selects the oldest applied withdrawal in fold order: earliest effective time (or LastModified), then index/seq. */
export function selectProofWithdrawal<T extends WithdrawalOrder>(matches: readonly T[]): T | null {
  let chosen: T | null = null;
  const pos = (x: WithdrawalOrder) => x.idx ?? x.seq ?? Number.MAX_SAFE_INTEGER;
  for (const item of matches) {
    if (chosen === null) {
      chosen = item;
      continue;
    }
    const delta = (item.effective_at ?? item.lm) - (chosen.effective_at ?? chosen.lm);
    if (delta < 0 || (delta === 0 && pos(item) < pos(chosen))) chosen = item;
  }
  return chosen;
}

export interface ProofDecisionSource extends WithdrawalOrder {
  readonly body_sha256: string;
  readonly author: string;
  readonly status: string;
  readonly payload:
    | { readonly kind: "proof_order"; readonly order: ProofOrder }
    | { readonly kind: "proof_seal"; readonly order: string; readonly statement_sha256: string }
    | {
        readonly kind: "proof_publish";
        readonly order: string;
        readonly statement_sha256: string;
        readonly level: ProofLevel;
      }
    | { readonly kind: "proof_end"; readonly order: string }
    | { readonly kind: "proof_withdraw"; readonly publish: string; readonly reason: ProofWithdrawReason }
    | { readonly kind: string };
}

/** Applied Proof orders and publications in fold order, using the shared oldest-withdrawal selector. */
export function projectProofRecords(decisions: readonly ProofDecisionSource[], active: boolean): ProofRecords {
  if (!active) return Object.freeze({ orders: [], publishes: [] });
  const applied = decisions
    .filter((d) => d.status === "applied")
    .sort((a, b) => (a.effective_at ?? a.lm) - (b.effective_at ?? b.lm) || (a.idx ?? 0) - (b.idx ?? 0));
  const at = (d: ProofDecisionSource) => d.effective_at ?? d.lm;
  const orders: ProofOrderView[] = [];
  const publishes: ProofPublishView[] = [];
  for (const d of applied) {
    if (d.payload.kind === "proof_order" && "order" in d.payload && typeof d.payload.order === "object") {
      const end = applied.find(
        (x) => x.payload.kind === "proof_end" && "order" in x.payload && x.payload.order === d.body_sha256,
      );
      const seal = applied.find(
        (x) => x.payload.kind === "proof_seal" && "order" in x.payload && x.payload.order === d.body_sha256,
      );
      orders.push(
        Object.freeze({
          seq: d.seq,
          body_sha256: d.body_sha256,
          author: d.author,
          effective_at: at(d),
          order: d.payload.order,
          ended_at: end ? at(end) : null,
          sealed: seal && "statement_sha256" in seal.payload ? seal.payload.statement_sha256 : null,
        }),
      );
    } else if (d.payload.kind === "proof_publish" && "level" in d.payload) {
      const w = selectProofWithdrawal(
        applied.filter(
          (x) => x.payload.kind === "proof_withdraw" && "publish" in x.payload && x.payload.publish === d.body_sha256,
        ),
      );
      publishes.push(
        Object.freeze({
          seq: d.seq,
          body_sha256: d.body_sha256,
          effective_at: at(d),
          order: d.payload.order,
          statement_sha256: d.payload.statement_sha256,
          level: d.payload.level,
          withdrawn_at: w ? at(w) : null,
          withdraw_reason: w && "reason" in w.payload ? w.payload.reason : null,
        }),
      );
    }
  }
  return Object.freeze({ orders: Object.freeze(orders), publishes: Object.freeze(publishes) });
}
