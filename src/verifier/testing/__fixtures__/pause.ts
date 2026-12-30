import { fold } from "../../../authority/kernel/fold.js";
import { ADOPTED_KERNEL, K1 } from "../../../testing/defend-authority.js";
import { INSTALL_ID, type VerifierWorld } from "../../../testing/verifier-world.js";
import { defendAuthority } from "../../authority.js";
import { Ledger, loadLedger } from "../../ledger.js";
import { DefendStore } from "../../store.js";

// A pause and its end: the entry the verifier itself writes after a wrong write, a keeper's signed pause, and the
// keepers' signed resume.

/** Writes the ledger's `paused` entry at `ms`, as trail-confirm.ts does, or the `deviation` it finds under a pause. */
export async function pauseLedger(
  w: VerifierWorld,
  ms: number,
  kind: "paused" | "deviation" = "paused",
): Promise<void> {
  const aws = w.aws();
  const store = new DefendStore({ s3: aws.s3, bucket: w.state.name, instance: INSTALL_ID });
  const loaded = await loadLedger(store);
  if (!loaded.ok) throw new Error("the ledger does not load");
  // The anchor every entry carries: the authority head the verifier folds at that moment.
  const anchor = defendAuthority({
    fold: fold(w.L.input(), w.L.now()),
    lkg: null,
    anchor: null,
    kernel_sha256: ADOPTED_KERNEL,
    defend_marks: new Map(),
    now: w.L.now(),
  }).anchor;
  if (anchor === null) throw new Error("the authority does not fold");
  const ledger = new Ledger({
    store,
    loaded,
    echo: aws.logs,
    verifier_build: "b".repeat(64),
    authority_anchor: {
      head: anchor.head_hash,
      hash: anchor.head_hash,
      count: anchor.mailbox_seen,
      seq: anchor.head_seq,
    },
    now: () => ms,
  });
  w.state.clock = () => ms;
  const act_hash = "c".repeat(64);
  const r = await ledger.append(
    kind === "paused" ? { kind, act_hash, pause: { by: "deviation" } } : { kind, act_hash },
  );
  w.state.clock = null;
  if (!r.ok) throw new Error(`the pause was not written: ${r.reason}`);
}

/** Pauses Defend at `ms`, by the verifier's own ledger entry or by one keeper's signature. */
export async function pauseAs(w: VerifierWorld, whose: "the verifier's own" | "a signed", ms: number): Promise<void> {
  if (whose === "the verifier's own") {
    await pauseLedger(w, ms);
    return;
  }
  const from = w.L.hub.length;
  w.L.t = Math.max(w.L.t, ms);
  w.L.put("defend.pause", K1, { reason: "Hold." }, { key: w.key, link: "anchor", lm: ms });
  publishFrom(w, from);
}

/** Places a signed `defend.resume` at `ms`, with the second keeper's approval when the estate has one. */
export function signResume(w: VerifierWorld, ms: number): void {
  const from = w.L.hub.length;
  w.L.t = Math.max(w.L.t, ms);
  const r = w.L.put("defend.resume", K1, {}, { key: w.key, lm: ms });
  if (w.key2 !== null)
    w.L.put(
      "approve",
      w.key2.keeper,
      { ref: { seq: r.seq, body_sha256: r.body_sha256 }, ref_body_c14n: r.body_c14n },
      { key: w.key2, lm: ms + 1000 },
    );
  publishFrom(w, from);
}

/** Copies the authority records placed since `from` into the world's authority bucket. */
function publishFrom(w: VerifierWorld, from: number): void {
  for (const v of w.L.hub.slice(from)) {
    w.authority.clock = () => v.lm;
    w.authority.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  w.authority.clock = null;
}
