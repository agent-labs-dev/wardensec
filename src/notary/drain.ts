// The mailbox drain (step 6).
//
// Every five minutes the notary's schedule asks it to drain the mailbox: every floating restraint record a keeper
// dropped there that is not yet in the hub ledger is appended, through the same placement and admission as any
// submission, so the hub ledger stays one readable history. Readers never wait for this: they fold the mailbox
// themselves. The fold judges a drained copy by the mailbox's LastModified and requires the same signatures and a link
// valid at its hub position (fold.ts), so draining late never turns a timely record into a refused one.
//
// A record is pending when it is a floating envelope (an `anchor` link), the fold did not refuse it from the mailbox,
// and no hub record carries its body. So a second drain over the same objects writes nothing: the drain is
// idempotent, and a record that lands between two drains is never written twice.
//
// This file imports only kernel files and node:crypto; the handler's steps come in as arguments.

import { createHash } from "node:crypto";
import { type AuthorityKind, readBody } from "../authority/kernel/body.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { type Candidate, walkObjects } from "../authority/kernel/walk.js";
import type { Checked, NotaryAnswer, NotaryDeps, Outcome, Unread } from "./handler.js";
import type { LedgerRead } from "./store.js";

const sha256Hex = (data: string): string => createHash("sha256").update(data).digest("hex");

/** The mailbox records to append, in mailbox order, each body once. */
export function pendingDrops(read: LedgerRead, state: FoldState): readonly Checked[] {
  const walk = walkObjects(read.hub, read.mailbox);
  const inHub = new Set(walk.hub.map((c) => sha256Hex(c.record.body_c14n)));
  const refused = new Set(state.refused.filter((r) => r.source === "mailbox").map((r) => r.body_sha256));
  const seen = new Set<string>();
  const out: Checked[] = [];
  for (const c of walk.mailbox as readonly Candidate[]) {
    const body = sha256Hex(c.record.body_c14n);
    if (inHub.has(body) || refused.has(body) || seen.has(body)) continue;
    seen.add(body);
    const read = readBody(c.record.body_c14n);
    if (!read.ok || read.header.link === null || !("anchor" in read.header.link)) continue;
    out.push({ record: c.record, header: read.header });
  }
  return out;
}

/** The handler's steps the drain reuses. */
export interface DrainSteps {
  readAndFold(deps: NotaryDeps): Promise<{ read: LedgerRead; state: FoldState } | Unread>;
  land(deps: NotaryDeps, checked: Checked): Promise<Outcome>;
  record(deps: NotaryDeps, kind: AuthorityKind | null, answer: Outcome): void;
}

export async function drainMailbox(deps: NotaryDeps, steps: DrainSteps): Promise<NotaryAnswer> {
  const folded = await steps.readAndFold(deps);
  if ("unread" in folded) {
    const answer: Outcome = {
      status: 503,
      outcome: "refused",
      reason: "unavailable",
      why: { misses: folded.unread },
      ...(folded.evidence ? { evidence: folded.evidence } : {}),
    };
    steps.record(deps, null, answer);
    return {
      status: 503,
      outcome: "refused",
      reason: "unavailable",
      ...(folded.evidence ? { evidence: folded.evidence } : {}),
    };
  }
  let landed = 0;
  let refused = 0;
  for (const checked of pendingDrops(folded.read, folded.state)) {
    const answer = await steps.land(deps, checked);
    steps.record(deps, checked.header.kind, answer);
    if (answer.outcome === "landed") landed += 1;
    else refused += 1;
  }
  return { status: 200, outcome: "drained", landed, refused };
}
