import { createHash } from "node:crypto";
import { type LinkTarget, MAX_SEQ, readBody } from "../authority/kernel/body.js";
import type { DecisionStatus, FoldState } from "../authority/kernel/fold.js";
import { selectProofWithdrawal } from "../authority/kernel/proof-records.js";
import type { Candidate } from "../authority/kernel/walk.js";
import type { Folded, Unread } from "./handler.js";

export interface PublicationReference {
  readonly seq: number;
  readonly body_sha256: string;
}

export interface PublicationState {
  readonly head_start: LinkTarget;
  readonly head_end: LinkTarget;
  readonly mailbox: { readonly count: number; readonly hash: string };
  readonly decision: DecisionStatus;
  readonly signer_active: boolean;
  readonly signed?: string;
  readonly withdrawal?: { readonly signed: string | null; readonly signer_active: boolean };
}

const HASH = /^[0-9a-f]{64}$/;
const digest = (bytes: string | Uint8Array) => createHash("sha256").update(bytes).digest("hex");

function object(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export function publicationReference(value: unknown): PublicationReference | null {
  const ref = object(value);
  if (
    !ref ||
    Object.keys(ref).length !== 2 ||
    typeof ref.seq !== "number" ||
    !Number.isSafeInteger(ref.seq) ||
    ref.seq < 0 ||
    ref.seq > MAX_SEQ ||
    typeof ref.body_sha256 !== "string" ||
    !HASH.test(ref.body_sha256)
  )
    return null;
  return { seq: ref.seq, body_sha256: ref.body_sha256 };
}

function keyActive(state: FoldState, candidate: Candidate): boolean {
  const credential = candidate.record.sig?.credential_id;
  return (
    credential !== undefined &&
    !state.freezes.some((row) => row.in_force && row.credential_id === credential) &&
    state.roster.keepers.some(
      (keeper) =>
        keeper.state === "confirmed" &&
        keeper.credentials.some((key) => key.state === "live" && key.credential_id === credential),
    )
  );
}

const decisionStatuses = {
  pending: true,
  locked: true,
  applied: true,
  vetoed: true,
  withdrawn: true,
  lapsed: true,
  void: true,
  failed: true,
  ended: true,
} satisfies Record<DecisionStatus, true>;

export function isPublicationDecision(value: unknown): value is DecisionStatus {
  return typeof value === "string" && Object.hasOwn(decisionStatuses, value);
}

function signed(candidate: Candidate): string {
  const { v, seq, body_c14n, sig, cosig } = candidate.record;
  return JSON.stringify({ v, seq, body_c14n, sig, cosig });
}

function snapshot(
  first: Folded,
  ref: PublicationReference,
  candidates: readonly Candidate[],
): Omit<PublicationState, "head_start" | "head_end"> | "no_such_publication" {
  const { read, state } = first;
  const publication = state.decisions.find(
    (item) =>
      item.kind === "proof.publish" &&
      item.source === "hub" &&
      item.seq === ref.seq &&
      item.body_sha256 === ref.body_sha256,
  );
  if (!publication) return "no_such_publication";
  const original = candidates.find(
    (item) => item.source === "hub" && item.seq === ref.seq && digest(item.record.body_c14n) === ref.body_sha256,
  );
  if (!original) return "no_such_publication";

  const mailboxRows = (read.mailbox ?? []).map((row) =>
    JSON.stringify([row.key, row.version_id, row.lm, row.etag, row.size, row.bytes ? digest(row.bytes) : null]),
  );
  const mailbox = { count: mailboxRows.length, hash: digest(JSON.stringify(mailboxRows.sort())) };
  const observation = { mailbox, decision: publication.status, signer_active: keyActive(state, original) };

  // The fold supplies the decision. Attach signed evidence only when it names this exact reference.
  const proof = state.proof_records.publishes.find((item) => item.body_sha256 === ref.body_sha256);
  let veto: string | undefined;
  const withdrawals: {
    readonly effective_at?: number;
    readonly lm: number;
    readonly seq: number | null;
    readonly idx: number;
    readonly candidate: Candidate;
  }[] = [];
  for (const candidate of candidates) {
    const parsed = readBody(candidate.record.body_c14n);
    if (!parsed.ok || !candidate.record.sig) continue;
    const named = publicationReference(parsed.body.ref);
    if (!named || !sameReference(named, ref)) continue;
    const hash = digest(candidate.record.body_c14n);
    if (
      veto === undefined &&
      parsed.header.kind === "veto" &&
      publication.status === "vetoed" &&
      state.standdowns.some(
        (item) => item.kind === "veto" && item.body_sha256 === hash && item.countermanded_at === null,
      )
    ) {
      veto = signed(candidate);
    }
    if (proof?.withdrawn_at != null && parsed.header.kind === "proof.withdraw") {
      const idx = state.decisions.findIndex(
        (item) => item.kind === "proof.withdraw" && item.body_sha256 === hash && item.status === "applied",
      );
      if (idx >= 0) {
        const decision = state.decisions[idx];
        if (decision) {
          withdrawals.push({
            effective_at: decision.effective_at,
            lm: decision.lm,
            seq: decision.seq,
            idx,
            candidate,
          });
        }
      }
    }
  }
  const chosenWithdrawal = selectProofWithdrawal(withdrawals);
  const withdrawal =
    proof?.withdrawn_at == null
      ? undefined
      : chosenWithdrawal
        ? { signed: signed(chosenWithdrawal.candidate), signer_active: keyActive(state, chosenWithdrawal.candidate) }
        : { signed: null as string | null, signer_active: false };
  return {
    ...observation,
    ...(veto === undefined ? {} : { signed: veto }),
    ...(withdrawal === undefined ? {} : { withdrawal }),
  };
}

function sameReference(left: PublicationReference, right: PublicationReference): boolean {
  return left.seq === right.seq && left.body_sha256 === right.body_sha256;
}

export function samePublicationState(left: PublicationState, right: PublicationState): boolean {
  return (
    sameHead(left.head_start, right.head_start) &&
    sameHead(left.head_end, right.head_end) &&
    left.mailbox.count === right.mailbox.count &&
    left.mailbox.hash === right.mailbox.hash &&
    left.decision === right.decision &&
    left.signer_active === right.signer_active &&
    left.signed === right.signed &&
    left.withdrawal?.signed === right.withdrawal?.signed &&
    left.withdrawal?.signer_active === right.withdrawal?.signer_active
  );
}

export function sameHead(left: LinkTarget, right: LinkTarget): boolean {
  return left.seq === right.seq && left.hash === right.hash;
}

/** The same read and fold used by admission and drain, without a trial or a write. */
export async function readPublicationState(
  ref: PublicationReference,
  readAndFold: (accepted?: (candidate: Candidate) => void) => Promise<Folded | Unread>,
): Promise<PublicationState | "no_such_publication" | null> {
  try {
    const accepted: Candidate[] = [];
    const first = await readAndFold((candidate) => accepted.push(candidate));
    if ("unread" in first || first.state.degraded !== null || !first.state.head) return null;
    const observed = snapshot(first, ref, accepted);
    if (typeof observed === "string") return observed;
    const last = await readAndFold();
    if ("unread" in last || last.state.degraded !== null || !last.state.head) return null;
    return { head_start: first.state.head, head_end: last.state.head, ...observed };
  } catch {
    return null;
  }
}
