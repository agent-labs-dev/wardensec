import type { DecisionView, FoldState } from "../authority/kernel/fold.js";
import { selectProofWithdrawal } from "../authority/kernel/proof-records.js";
import { type AuthorityRecord, parseEnvelope, recordKey } from "../authority/kernel/record.js";
import type { Folded } from "../authority/snapshot.js";
import { draftAuthority, signLink } from "../console/authority/draft.js";
import { tooLargeForLink, tooLargeSentence } from "../console/authority/limits.js";
import { PROOF_FORM_FIELD, proofForm } from "../console/authority/proof-forms.js";
import { PROOF_FORM_WORDS } from "../console/words/proof.js";
import { PROOF_RECORD_NOTE } from "../proof/wdp2/note.js";
import {
  type StandaloneKey,
  type VerifiedPublicationRecord,
  verifyPublicationRecord,
} from "../proof/wdp2/wdproof-verify.mjs";
import { PublicationRefusal } from "./stop-format.js";
import { PUBLICATION_APPROVAL_WORDS } from "./words.js";

export type Operation = "publish" | "withdraw";

type Ledger = Folded;

const LIVE_DECISION_STATUSES: ReadonlySet<string> = new Set(["pending", "locked", "applied"]);

function recordAt(ledger: Ledger, seq: number) {
  const key = recordKey(seq);
  const records = ledger.input.hub?.filter((record) => record.key === key && !record.delete_marker);
  const raw = records?.length === 1 ? records[0]?.bytes : null;
  if (!raw) return null;
  const parsed = parseEnvelope(raw, { source: "hub", key });
  return parsed.ok ? parsed.record : null;
}

function isWithdrawnPublish(state: FoldState, bodySha256: string): boolean {
  return state.proof_records.publishes.some((entry) => entry.body_sha256 === bodySha256 && entry.withdrawn_at !== null);
}

/**
 * Finds a live approval record (`pending`, `locked`, or `applied`, and not withdrawn). For withdrawals, uses the same
 * oldest-record selector shared by the kernel fold and Notary observer.
 */
export async function findApproval(
  ledger: Ledger,
  operation: Operation,
  file: string,
  target?: string,
  signedBody?: string,
) {
  const kind = operation === "publish" ? "proof.publish" : "proof.withdraw";
  if (operation === "withdraw") {
    const matches: {
      readonly decision: DecisionView;
      readonly record: AuthorityRecord;
      readonly signed: VerifiedPublicationRecord;
      readonly effective_at?: number;
      readonly lm: number;
      readonly seq: number | null;
      readonly idx: number;
    }[] = [];
    for (let idx = 0; idx < ledger.state.decisions.length; idx++) {
      const decision = ledger.state.decisions[idx];
      if (
        !decision ||
        decision.kind !== kind ||
        decision.seq === null ||
        decision.source !== "hub" ||
        !LIVE_DECISION_STATUSES.has(decision.status)
      )
        continue;
      const record = recordAt(ledger, decision.seq);
      if (!record || (signedBody && record.body_c14n !== signedBody)) continue;
      const signed = await verifyPublicationRecord(file, record, kind);
      if (signed && signed.ref.body_sha256 === target) {
        matches.push({
          decision,
          record,
          signed,
          effective_at: decision.effective_at,
          lm: decision.lm,
          seq: decision.seq,
          idx,
        });
      }
    }
    const chosen = selectProofWithdrawal(matches);
    return chosen ? { decision: chosen.decision, record: chosen.record, signed: chosen.signed } : null;
  }
  for (const decision of [...ledger.state.decisions].reverse()) {
    if (
      decision.kind !== kind ||
      decision.seq === null ||
      decision.source !== "hub" ||
      !LIVE_DECISION_STATUSES.has(decision.status)
    )
      continue;
    if (target === undefined && isWithdrawnPublish(ledger.state, decision.body_sha256)) continue;
    const record = recordAt(ledger, decision.seq);
    if (!record || (signedBody && record.body_c14n !== signedBody)) continue;
    const signed = await verifyPublicationRecord(file, record, kind);
    if (signed && (target === undefined || signed.body_sha256 === target)) return { decision, record, signed };
  }
  return null;
}

/** Reports the terminal outcome of the newest ended publication approval for this file (for `submit --publication`). */
export async function endedPublishOutcome(
  ledger: Ledger,
  file: string,
): Promise<"vetoed" | "withdrawn" | "taken_back" | null> {
  for (const decision of [...ledger.state.decisions].reverse()) {
    if (decision.kind !== "proof.publish" || decision.seq === null || decision.source !== "hub") continue;
    const record = recordAt(ledger, decision.seq);
    if (!record) continue;
    const signed = await verifyPublicationRecord(file, record, "proof.publish");
    if (!signed) continue;
    if (decision.status === "vetoed") return "vetoed";
    if (decision.status === "withdrawn") return "withdrawn";
    if (decision.status === "applied" && isWithdrawnPublish(ledger.state, decision.body_sha256)) return "taken_back";
    return null;
  }
  return null;
}

export function keeperChoices(state: FoldState, keys: readonly StandaloneKey[]) {
  const frozen = new Set(state.freezes.filter((entry) => entry.in_force).map((entry) => entry.credential_id));
  return state.roster.keepers.flatMap((keeper) => {
    if (keeper.state !== "confirmed") return [];
    const allowed = keeper.credentials.filter(
      (cred) =>
        cred.state === "live" &&
        !frozen.has(cred.credential_id) &&
        keys.some((key) => key.keeper === keeper.keeper_id && key.credential_id === cred.credential_id),
    );
    return allowed.length ? [{ actor: keeper.keeper_id, allowed: allowed.map((key) => key.credential_id) }] : [];
  });
}

export async function makeSigningLink(
  ledger: Ledger,
  operation: Operation,
  statement: string,
  targetHash: string,
  choice: ReturnType<typeof keeperChoices>[number],
) {
  const { state, now } = ledger;
  const kind = operation === "publish" ? "proof.publish" : "proof.withdraw";
  const targetKind = operation === "publish" ? "proof.seal" : "proof.publish";
  const target = state.decisions.find(
    (d) => d.kind === targetKind && d.body_sha256 === targetHash && d.seq !== null && d.status === "applied",
  );
  if (!target || target.seq === null) throw new PublicationRefusal(PUBLICATION_APPROVAL_WORDS.missingRecord);
  const form = new URLSearchParams({ [PROOF_FORM_FIELD]: "1" });
  if (operation === "publish") {
    form.set("statement_record", String(target.seq));
    form.set("statement", statement);
    form.set("level", "public");
  } else {
    form.set("publication", String(target.seq));
    form.set("reason", "keeper_choice");
  }
  const shape = await proofForm(kind, form, state, now.early, (hash) => {
    const decision = state.decisions.find((d) => d.body_sha256 === hash && d.seq !== null);
    return Promise.resolve(decision?.seq == null ? null : (recordAt(ledger, decision.seq)?.body_c14n ?? null));
  });
  if (!shape.ok) throw new PublicationRefusal(PROOF_FORM_WORDS[shape.refusal]);
  const result = draftAuthority(
    state,
    { kind: shape.kind, cls: shape.cls, fields: shape.fields, note: PROOF_RECORD_NOTE, actor: choice.actor },
    new Date(now.early),
  );
  if (!result.ok) {
    throw new PublicationRefusal(
      result.tooLarge === undefined ? PUBLICATION_APPROVAL_WORDS.draftRefused : tooLargeSentence(result.tooLarge),
    );
  }
  const origin = state.install?.signing_origin;
  if (!origin || !/^https:\/\/[a-z0-9.-]+$/.test(origin))
    throw new PublicationRefusal(PUBLICATION_APPROVAL_WORDS.missingSigningAddress);
  const draft = {
    ...result.draft,
    credentials: result.draft.credentials.filter((key) => choice.allowed.includes(key.id)),
  };
  if (!draft.credentials.length) throw new PublicationRefusal(PUBLICATION_APPROVAL_WORDS.noSigningPasskey);
  const url = signLink(new URL(origin).hostname, draft, null, undefined, undefined, shape);
  const finished = JSON.parse(Buffer.from(url.slice(url.indexOf("#") + 1), "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;
  const finishedTooLarge = tooLargeForLink(draft.text, finished);
  if (finishedTooLarge !== null) throw new PublicationRefusal(tooLargeSentence(finishedTooLarge));
  return { url, body: draft.text };
}

export async function isSignedResponse(raw: Buffer, body: string, file: string, operation: Operation) {
  const parsed = parseEnvelope(raw, { source: "mailbox" });
  const kind = operation === "publish" ? "proof.publish" : "proof.withdraw";
  return (
    parsed.ok &&
    parsed.record.body_c14n === body &&
    (await verifyPublicationRecord(file, { ...parsed.record, seq: 0 }, kind)) !== null
  );
}
