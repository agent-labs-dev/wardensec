import { evidenceLog, evidenceOf, foldEvidence, unreadEvidence } from "../authority/evidence.js";
import { type FoldInput, type FoldState, fold } from "../authority/kernel/fold.js";
import { type ReleaseObjects, readTrustFacts, releasesNamed } from "../authority/trust-facts.js";
import { foldInputOf, type LedgerRead } from "../notary/store.js";
import { obsLine } from "../obs/line.js";

// One read of the ledger, folded as the adopted release folds it, for the head (head-wiring.ts) and the retire
// functions (retire/wiring.ts). It imports the kernel and the notary's reader only (src/gate/import-graph.test.ts).

const GENERATION = /-g(\d{2})$/;

export interface LedgerFoldInput {
  /** The notary's reader of the authority bucket (src/notary/store.ts awsStore). */
  readonly authority: { read(): Promise<LedgerRead> };
  /** The release bucket, for the adopted release's trust facts. */
  readonly objects: ReleaseObjects;
  readonly authorityBucket: string;
  /** The account the function runs in, from the ARN Lambda invoked it by. */
  readonly account: string;
  readonly now: () => number;
  /** Told each fold's answer with the input it folded, so a degraded fold can name what it read. */
  readonly onRead?: (input: FoldInput, state: FoldState) => void;
}

/** The fold, once per call: the ledger as it stands, then again under the adopted release's trust facts. */
export function ledgerFolder(i: LedgerFoldInput): () => Promise<FoldState> {
  const log = obsLine({ component: "gate" });
  const generation = Number(GENERATION.exec(i.authorityBucket)?.[1] ?? "0");
  const observe = (input: FoldInput, state: FoldState) => {
    const gaps = evidenceOf(state);
    if (gaps.length) log.warn("authority.fold", { degraded: state.degraded, evidence: evidenceLog(gaps) });
    i.onRead?.(unreadEvidence(input, gaps), state);
    return state;
  };
  return async () => {
    const read = await i.authority.read();
    const at = Math.floor(i.now() / 1000) * 1000;
    const t = { early: at, late: at };
    const facts = { bucket: i.authorityBucket, generation, sts_account_id: i.account };
    const input = foldInputOf(read, { ...facts, trust: { models: [] } });
    const first = fold(input, t);
    const adopted = first.trust.adopted;
    if (adopted === null) {
      const state = foldEvidence(input, t, read.evidence_gaps, read.checkpoint_key);
      return observe(input, state);
    }
    // A setting is judged by the release it was signed on, so every release the ledger names is read.
    const trust = await readTrustFacts(
      i.objects,
      { release_sha256: adopted.release_sha256, kernel_sha256: adopted.kernel_sha256 },
      undefined,
      releasesNamed(input),
    );
    const adoptedInput = foldInputOf(read, { ...facts, trust: trust.trust });
    const state = foldEvidence(
      adoptedInput,
      t,
      [...(read.evidence_gaps ?? []), ...(trust.report.gaps ?? [])],
      read.checkpoint_key,
    );
    return observe(adoptedInput, state);
  };
}
