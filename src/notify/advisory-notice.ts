import { z } from "zod";
import type { Case } from "../intel/casefile.js";
import { stateKeys } from "../model/manifest.js";
import { RunId, Sha256Hex } from "../model/primitives.js";
import { isStateError } from "../state/errors.js";
import { objectBytes, type StateStore } from "../state/s3.js";
import { type MailSendDeps, sendMail } from "../witness/courier/run.js";
import { advisoryCaseDigestDraft } from "./digest.js";

const MAX_ROWS = 500;
const MAX_CLAIMED_RUNS = 64;
const MAX_BYTES = 256 * 1024;
const KEEP_MS = 30 * 86_400_000;
const RETRY_MS = 60 * 60_000;
const MAX_TRIES = 3;

export const AdvisoryNoticeOutbox = z.strictObject({
  claimed_runs: z.array(z.strictObject({ run_id: RunId, at: z.number().int() })).max(MAX_CLAIMED_RUNS),
  rows: z
    .array(
      z.strictObject({
        case_id: Sha256Hex,
        created: z.number().int(),
        next: z.number().int(),
        tries: z.number().int().min(0).max(MAX_TRIES),
        state: z.enum(["pending", "attempting", "done"]),
      }),
    )
    .max(MAX_ROWS),
});
type Outbox = z.infer<typeof AdvisoryNoticeOutbox>;
const LegacyOutbox = AdvisoryNoticeOutbox.omit({ claimed_runs: true }).extend({ last_run: RunId.nullable() });

function readOutbox(value: unknown, now: number): Outbox {
  const current = AdvisoryNoticeOutbox.safeParse(value);
  if (current.success) return current.data;
  const legacy = LegacyOutbox.parse(value);
  return {
    claimed_runs: legacy.last_run === null ? [] : [{ run_id: legacy.last_run, at: now }],
    rows: legacy.rows,
  };
}

type NoticeStore = Pick<StateStore, "scope" | "getBytesWithEtag" | "putBytesConditional">;

async function updateOutbox<T>(
  store: NoticeStore,
  now: number,
  update: (current: Outbox) => { value: Outbox; result: T } | null,
): Promise<T | null> {
  const key = stateKeys.advisoryNoticeOutbox(store.scope);
  for (let attempt = 0; attempt < 8; attempt++) {
    const prior = await store.getBytesWithEtag(key, MAX_BYTES);
    const current =
      prior === null
        ? { claimed_runs: [], rows: [] }
        : readOutbox(JSON.parse(Buffer.from(prior.bytes).toString("utf8")), now);
    const next = update(current);
    if (next === null) return null;
    try {
      await store.putBytesConditional(
        key,
        objectBytes(JSON.stringify(AdvisoryNoticeOutbox.parse(next.value))),
        "application/json",
        prior === null ? { ifNoneMatch: true } : { ifMatch: prior.etag },
      );
      return next.result;
    } catch (error) {
      if (!isStateError(error, "STATE_PRECONDITION_FAILED")) throw error;
    }
  }
  throw new Error("ADVISORY_NOTICE_OUTBOX_CONTENDED");
}

/** One notice-topic delivery after the baseline sweep. Claims, retries and dedupe use only the advisory outbox. */
export async function sweepAdvisoryNotices(input: {
  store: NoticeStore;
  run: RunId;
  now: number;
  cases: readonly { readonly case: Pick<Case, "case_id" | "origin" | "status"> }[];
  mail: MailSendDeps;
}): Promise<void> {
  const { store, run, now, mail } = input;
  if (mail.publish === null) return;
  const candidates = input.cases.filter(({ case: c }) => c.origin === "model-found" && c.status !== "closed");
  const claim = await updateOutbox(store, now, (current) => {
    const claimedRuns = current.claimed_runs.filter((claim) => claim.at >= now - KEEP_MS);
    if (claimedRuns.some((claim) => claim.run_id === run)) return null;
    const rows = current.rows.filter((r) => r.created >= now - KEEP_MS);
    // Admit one new case per run so a burst cannot leave a backlog for later runs.
    const candidate = candidates.find(({ case: c }) => !rows.some((r) => r.case_id === c.case_id));
    if (candidate !== undefined && rows.length < MAX_ROWS) {
      rows.push({ case_id: candidate.case.case_id, state: "pending", created: now, next: now, tries: 0 });
    }
    const row = rows.find((r) => r.state === "pending" && r.next <= now);
    if (row === undefined) return null;
    row.state = "attempting";
    row.tries += 1;
    return {
      value: { claimed_runs: [...claimedRuns.slice(-(MAX_CLAIMED_RUNS - 1)), { run_id: run, at: now }], rows },
      result: row,
    };
  });
  if (claim === null) return;
  const result = await sendMail(advisoryCaseDigestDraft(claim.case_id), "notice", null, mail);
  await updateOutbox(store, now, (current) => {
    const row = current.rows.find((r) => r.case_id === claim.case_id && r.state === "attempting");
    if (row === undefined) return null;
    const retry = result.outcome === "failed" && row.tries < MAX_TRIES;
    row.state = retry ? "pending" : "done";
    row.next = now + RETRY_MS;
    return { value: current, result: null };
  });
}
