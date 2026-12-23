// The Proof module stack an install launches once, beside the hub, before any run, piece by piece: each entry either
// rendered into the template and escape-tested, or owed. Every owed piece is a release gap (proofGaps), and no release
// carries the Proof's files while one is. Without R6's member-account role a stop fences only the hub's principals.

export interface ModulePiece {
  readonly id: string;
  readonly piece: string;
  readonly rendered: boolean;
}

export const MODULE_PIECES: readonly ModulePiece[] = Object.freeze([
  {
    id: "R1",
    piece: "R1 Proof-Runner: role, trust, the runner function, the run-state table and the proof records bucket",
    rendered: true,
  },
  { id: "R1b", piece: "R1b Proof-RunSession: role, trust and identity policy", rendered: true },
  {
    id: "R2",
    piece:
      "R2 Proof-Executor: role, trust and identity policy, the proof ECS cluster, the executor task definition and its log group",
    rendered: true,
  },
  { id: "R6", piece: "R6 Proof-Stop: the stop function, its role, trust and identity policy", rendered: true },
  {
    id: "R6-member",
    piece: "Proof-Stop's own role in each member account, trusting the hub's (the stop's reach beyond the hub)",
    rendered: false,
  },
  { id: "R7-template", piece: "R7 Proof-Attestor key, role and function in the template", rendered: true },
  {
    id: "R7-seal",
    piece: "R7 seal producing the signed statement and evidence pack (NO-SIGNED-STATEMENT-PRODUCER)",
    rendered: true,
  },
  { id: "R8", piece: "R8 Proof-Referee: role, trust and identity policy", rendered: true },
  { id: "R9", piece: "R9 Proof-PodExec: the install-level policy and trust", rendered: true },
]);

/**
 * The launch of the stack itself: a release that carries the template with no act that launches it would let the
 * website say a Proof can run where the hub's module cannot be created.
 */
export const PROOF_MODULE_LAUNCH_OWED: readonly string[] = Object.freeze([
  "the stack's launch (no install act or command creates wardensec-proof-module from the release's template, with the three functions' S3 object versions)",
]);

export const PROOF_MODULE_OWED: readonly string[] = Object.freeze(
  MODULE_PIECES.filter((p) => !p.rendered).map((p) => p.piece),
);
