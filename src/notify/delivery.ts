// The push step's delivery book ("Who receives what").

import { createHash } from "node:crypto";
import { z } from "zod";
import { seal } from "../authority/kernel/seal.js";
import {
  LEDGER_DELIVERY_HISTORY_MAX,
  LEDGER_DELIVERY_TARGETS_MAX,
  LedgerChainHead,
  type LedgerDelivery,
  type LedgerDeliveryTarget,
} from "../model/ledger.js";
import { GENESIS_CHAIN_HASH } from "../model/manifest.js";
import { type AccountId, IsoDateTime, Sha256Hex } from "../model/primitives.js";
import type { RunProfile } from "../model/profile.js";
import type { SelfSignal } from "../rules/types.js";
import { type LetterAssurance, type LetterInput, letterDue } from "../witness/courier/letter.js";
import {
  MAIL_LINE_MAX_CHARS,
  MAIL_LINES_MAX,
  MAIL_SUBJECT_MAX_CHARS,
  type MailDraft,
} from "../witness/courier/mail.js";
import {
  DELIVERY_OUTCOMES,
  DELIVERY_REASONS,
  type DeliveryStatement,
  MESSAGE_KINDS,
  type MessageKind,
} from "../witness/courier/run.js";

const HOUR_MS = 3_600_000;
/** A failed delivery is retried on later runs for this long after its first attempt, then given up. */
export const DELIVERY_RETRY_MS = 24 * HOUR_MS;
/** A target that has received nothing for this long raises REPORT_UNDELIVERED. */
export const UNDELIVERED_AFTER_MS = 24 * HOUR_MS;
/** A withheld or given-up report is raised as REPORT_WITHHELD for this long. */
export const WITHHELD_KEEP_MS = 24 * HOUR_MS;
/** The letter's day tally must cover at least this much for its counts to print; less prints "not read". */
export const LETTER_COVER_MS = 23 * HOUR_MS;
export const TARGET_HISTORY_MAX = 8;
export const PENDING_MAX = 32;
export const WITHHELD_MAX = 32;
export const TARGETS_MAX = LEDGER_DELIVERY_TARGETS_MAX;
/** The notice topic, as a target: the push step's one e-mail target. */
export const EMAIL_TARGET = "notice";
/** How a retried delivery goes again: the notice topic, a Slack incoming webhook, or a signed webhook. */
export const DELIVERY_ROUTES = ["email", "slack", "webhook"] as const;
export type DeliveryRoute = (typeof DELIVERY_ROUTES)[number];
/** Why a report was not sent as built: the gate withheld it, the target was refused, or its retries ran out. */
export const WITHHELD_WHYS = ["gate", "target", "given_up"] as const;
export type WithheldWhy = (typeof WITHHELD_WHYS)[number];

const TargetId = z.string().regex(/^[A-Za-z0-9_-]{1,40}$/);
const Count = z.number().int().min(0).max(999_999_999);
const Kind = z.enum(MESSAGE_KINDS);
const HistoryEntry = z.strictObject({
  at: IsoDateTime,
  message: Kind,
  outcome: z.enum(DELIVERY_OUTCOMES),
  reason: z.enum(DELIVERY_REASONS).optional(),
});
const TargetState = z.strictObject({
  kind: z.enum(["email", "webhook"]),
  last_delivered: IsoDateTime.nullable(),
  failing_since: IsoDateTime.nullable(),
  history: z.array(HistoryEntry).max(TARGET_HISTORY_MAX),
});
const Pending = z.strictObject({
  target_id: TargetId,
  route: z.enum(DELIVERY_ROUTES),
  message: Kind,
  subject: z.string().min(1).max(MAIL_SUBJECT_MAX_CHARS),
  lines: z.array(z.string().max(MAIL_LINE_MAX_CHARS)).max(MAIL_LINES_MAX),
  finished: IsoDateTime.nullable(),
  first_at: IsoDateTime,
  tries: Count,
});
export type PendingDelivery = z.infer<typeof Pending>;
const Withheld = z.strictObject({
  at: IsoDateTime,
  message: Kind,
  why: z.enum(WITHHELD_WHYS),
  target_id: TargetId.optional(),
});
const Open = z.strictObject({ open_critical: Count, open_high: Count });
// a chain's newest head as the book keeps it: its count from the chain's first record and its chain_hash, both the same
// with observability or the model on or off.
const ChainHead = LedgerChainHead;
export type ChainHead = LedgerChainHead;
const Tally = z.strictObject({
  since: IsoDateTime,
  full_complete: Count,
  log_complete: Count,
  failed: Count,
  new: Count,
  changed: Count,
  resolved: Count,
  landed: Count,
  keepers: Count,
  kinds: z.array(z.string().regex(/^[a-z][a-z0-9_.-]{0,47}$/)).max(8),
  email_sent: Count,
  webhook_sent: Count,
  webhook_accepted: Count,
  open: z.strictObject({ full: Open.nullable(), log: Open.nullable() }),
  // state, not day counts, so they survive the letter's reset. Optional so a book written before them reads.
  heads: z
    .strictObject({
      full: ChainHead.nullable(),
      log: ChainHead.nullable(),
      walk_failed: z.strictObject({ full: z.boolean(), log: z.boolean() }).optional(),
    })
    .optional(),
  // The scopes each profile's newest run did not read (wanted cells not OK, from the plan and receipts); null: not read.
  unread: z.strictObject({ full: Count.nullable(), log: Count.nullable() }).optional(),
});
export const DeliveryBook = z
  .strictObject({
    v: z.literal(1),
    letter_at: IsoDateTime.nullable(),
    tally: Tally,
    targets: z.record(TargetId, TargetState),
    pending: z.array(Pending).max(PENDING_MAX),
    withheld: z.array(Withheld).max(WITHHELD_MAX),
  })
  .refine((b) => Object.keys(b.targets).length <= TARGETS_MAX, "too many targets");
export type DeliveryBook = z.infer<typeof DeliveryBook>;

const iso = (ms: number): string => new Date(ms).toISOString();
const ms = (s: string): number => Date.parse(s);

function freshTally(now: string): DeliveryBook["tally"] {
  return {
    since: now,
    full_complete: 0,
    log_complete: 0,
    failed: 0,
    new: 0,
    changed: 0,
    resolved: 0,
    landed: 0,
    keepers: 0,
    kinds: [],
    email_sent: 0,
    webhook_sent: 0,
    webhook_accepted: 0,
    open: { full: null, log: null },
  };
}

/** An empty book, seeded with each target's times and the letter's last send from the previous record, if any. */
export function freshBook(nowMs: number, seed: LedgerDelivery | null | undefined): DeliveryBook {
  const now = iso(nowMs);
  const targets: DeliveryBook["targets"] = {};
  for (const t of seed?.targets ?? []) {
    targets[t.target_id] = {
      kind: t.kind,
      last_delivered: t.last_delivered,
      failing_since: t.failing_since,
      history: [...t.history],
    };
  }
  return { v: 1, letter_at: seed?.letter ?? null, tally: freshTally(now), targets, pending: [], withheld: [] };
}

/** The book as stored, or a fresh one seeded from the previous record when it is absent or does not parse. */
export function readBook(
  raw: unknown,
  nowMs: number,
  seed: LedgerDelivery | null | undefined,
): { book: DeliveryBook; read: boolean } {
  const parsed = raw === null || raw === undefined ? null : DeliveryBook.safeParse(raw);
  if (parsed?.success !== true) return { book: freshBook(nowMs, seed), read: false };
  const book = parsed.data;
  // A target's silence is never shorter than the record says: the earlier of the two failing_since stands.
  for (const t of seed?.targets ?? []) {
    const have = book.targets[t.target_id];
    if (have === undefined || t.failing_since === null) continue;
    if (have.failing_since === null || ms(t.failing_since) < ms(have.failing_since))
      have.failing_since = t.failing_since;
  }
  return { book, read: true };
}

/**
 * The book hash to trust: the newest record's (by run id, a ULID) among those that wrote a book, or null when none did.
 */
export function bookVouch(
  records: readonly ({ readonly run_id: string; readonly delivery?: LedgerDelivery | undefined } | null)[],
): string | null {
  let best: { run_id: string; sha: string } | null = null;
  for (const r of records) {
    const sha = r?.delivery?.book_sha256;
    if (r === null || sha === undefined) continue;
    if (best === null || r.run_id > best.run_id) best = { run_id: r.run_id, sha };
  }
  return best?.sha ?? null;
}

/** The hash the run record carries for the book it wrote: SHA-256 of the stored bytes, lower-case hex. */
export function bookSha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** What a later run needs to send a delivery again: its route and its draft. */
export interface RetryDraft {
  readonly route: DeliveryRoute;
  readonly draft: MailDraft;
  readonly finished: string | null;
  /** Set on a retry: when the first attempt was, and how many runs have tried it. */
  readonly first_at?: string;
  readonly tries?: number;
}

/** One run's facts, as the letter's tally counts them. */
export interface RunTally {
  readonly profile: RunProfile;
  readonly state: string;
  /** the scopes this run wanted and did not read; null or absent: not read. */
  readonly unread_scopes?: number | null;
  readonly counts: {
    readonly new: number;
    readonly changed: number;
    readonly resolved: number;
    readonly open_critical: number;
    readonly open_high: number;
  };
  /** Authority records that landed since the previous run: their kind and how many keepers signed each. */
  readonly landed: readonly { readonly kind: string; readonly keepers: number }[];
}

const KIND_WORD = /^[a-z][a-z0-9_.-]{0,47}$/;
const add = (a: number, b: number): number => Math.min(999_999_999, a + Math.max(0, Math.trunc(b)));

/**
 * One round over the book: this run's tally, the retries it takes, every statement it records, the letter, and what the
 * next run reads.
 */
export class DeliveryRound {
  readonly book: DeliveryBook;
  readonly nowMs: number;
  private readonly now: string;
  given_up = 0;
  withheld = 0;

  constructor(
    book: DeliveryBook,
    nowMs: number,
    private readonly onRecord?: (statement: DeliveryStatement) => void,
  ) {
    this.book = structuredClone(book);
    this.nowMs = nowMs;
    this.now = iso(nowMs);
    // What is older than a day is stated already: the next run raises only the last 24 hours.
    this.book.withheld = this.book.withheld.filter((w) => nowMs - ms(w.at) < WITHHELD_KEEP_MS);
  }

  /** Counts this run into the letter's day. */
  tallyRun(r: RunTally): void {
    const t = this.book.tally;
    if (r.state === "COMPLETE") {
      if (r.profile === "full") t.full_complete = add(t.full_complete, 1);
      else t.log_complete = add(t.log_complete, 1);
    } else t.failed = add(t.failed, 1);
    t.new = add(t.new, r.counts.new);
    t.changed = add(t.changed, r.counts.changed);
    t.resolved = add(t.resolved, r.counts.resolved);
    t.open[r.profile] = { open_critical: add(0, r.counts.open_critical), open_high: add(0, r.counts.open_high) };
    const unread = r.unread_scopes ?? null;
    t.unread = { ...(t.unread ?? { full: null, log: null }), [r.profile]: unread === null ? null : add(0, unread) };
    for (const l of r.landed) {
      t.landed = add(t.landed, 1);
      t.keepers = Math.max(t.keepers, add(0, l.keepers));
      if (KIND_WORD.test(l.kind) && !t.kinds.includes(l.kind) && t.kinds.length < 8) t.kinds.push(l.kind);
    }
  }

  /** Takes every pending delivery: those still inside their 24 hours to send again, the rest given up and stated. */
  takeRetries(): PendingDelivery[] {
    const due: PendingDelivery[] = [];
    for (const p of this.book.pending) {
      if (this.nowMs - ms(p.first_at) >= DELIVERY_RETRY_MS) this.giveUp(p, "given_up");
      else due.push(p);
    }
    this.book.pending = [];
    return due;
  }

  /** States that a delivery will not be tried again: its target is gone, or its time ran out. */
  giveUp(p: Pick<PendingDelivery, "message" | "target_id">, why: "given_up" | "target"): void {
    this.given_up++;
    this.noteWithheld(p.message, why, p.target_id);
  }

  /** Puts a taken retry back untouched, for a run that has no way to send it now. */
  keep(p: PendingDelivery): void {
    this.queue(p);
  }

  /** Records one delivery's statement against its target, and queues it again when it failed and may be retried. */
  record(s: DeliveryStatement, retry: RetryDraft | null): void {
    this.onRecord?.(s);
    // No topic is no target: nothing was there to receive the mail, and nothing is owed to anybody.
    if (s.reason === "confirmation_pending" || (s.outcome === "skipped" && s.reason === "no_topic")) return;
    const id = s.target_id ?? EMAIL_TARGET;
    const target = this.target(id, s.channel_kind);
    const reason = s.reason === "proxy_refused" ? "status" : s.reason;
    target.history.push({
      at: this.now,
      message: s.message,
      outcome: s.outcome,
      ...(reason === undefined ? {} : { reason }),
    });
    if (target.history.length > TARGET_HISTORY_MAX)
      target.history.splice(0, target.history.length - TARGET_HISTORY_MAX);
    // The target received something: the report, or the fixed withheld message in its place.
    const received =
      s.outcome === "delivered" || (s.withheld && s.outcome === "refused" && s.reason === "withheld" && s.attempts > 0);
    if (received) {
      target.last_delivered = this.now;
      target.failing_since = null;
    } else target.failing_since ??= this.now;
    const t = this.book.tally;
    if (s.channel_kind === "email") {
      if (received) t.email_sent = add(t.email_sent, 1);
    } else if (s.attempts > 0) {
      t.webhook_sent = add(t.webhook_sent, 1);
      if (s.outcome === "delivered") t.webhook_accepted = add(t.webhook_accepted, 1);
    }
    if (s.withheld) this.noteWithheld(s.message, "gate", s.target_id);
    else if (s.outcome === "refused") this.noteWithheld(s.message, "target", s.target_id);
    if ((s.outcome === "failed" || s.outcome === "skipped") && retry !== null) {
      this.queue({
        target_id: id,
        route: retry.route,
        message: s.message,
        subject: retry.draft.subject,
        lines: [...retry.draft.lines],
        finished: retry.finished,
        first_at: retry.first_at ?? this.now,
        tries: (retry.tries ?? 0) + 1,
      });
    }
  }

  /** Whether this run sends the letter: the first run at or after 07:00 UTC of a day the letter has not gone. */
  letterDue(): boolean {
    const last = this.book.letter_at;
    return letterDue(this.nowMs, last === null ? null : ms(last), 0);
  }

  /** The letter's input from the day's tally. A tally that covers less than a day prints "not read" for its counts. */
  letterInput(
    license: readonly string[],
    assurance: LetterAssurance | null = null,
    pause: readonly string[] = [],
    sealed: readonly HeadRecord[] = [],
  ): LetterInput {
    const t = this.book.tally;
    const covered = ms(t.since) <= this.nowMs - LETTER_COVER_MS;
    const open = [t.open.full, t.open.log].filter((o) => o !== null);
    return {
      runs: covered ? { full_complete: t.full_complete, log_complete: t.log_complete, failed: t.failed } : null,
      findings:
        covered && open.length > 0
          ? {
              new: t.new,
              changed: t.changed,
              resolved: t.resolved,
              open_critical: open.reduce((n, o) => add(n, o.open_critical), 0),
              open_high: open.reduce((n, o) => add(n, o.open_high), 0),
            }
          : null,
      // The sweep's coverage: a full run reads every scope, so its unread count is the one the letter states.
      unread_scopes: t.unread?.full ?? null,
      chain: { full: headWords(t.heads?.full ?? null, sealed), log: headWords(t.heads?.log ?? null, sealed) },
      authority: covered ? { landed: t.landed, kinds: [...t.kinds], keepers: t.keepers } : null,
      license,
      pause,
      delivery: covered
        ? { email_sent: t.email_sent, webhook_accepted: t.webhook_accepted, webhook_sent: t.webhook_sent }
        : null,
      assurance,
    };
  }

  /** The letter went to the round: the day starts again from now. */
  letterSent(): void {
    this.book.letter_at = this.now;
    const { open, heads, unread } = this.book.tally;
    this.book.tally = {
      ...freshTally(this.now),
      open,
      ...(heads === undefined ? {} : { heads }),
      ...(unread === undefined ? {} : { unread }),
    };
  }

  /** The run record's `delivery` block: each target's times and its last few deliveries. */
  block(): LedgerDelivery {
    const targets: LedgerDeliveryTarget[] = Object.entries(this.book.targets)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .slice(0, LEDGER_DELIVERY_TARGETS_MAX)
      .map(([target_id, t]) => ({
        target_id,
        kind: t.kind,
        last_delivered: t.last_delivered,
        failing_since: t.failing_since,
        history: t.history.slice(-LEDGER_DELIVERY_HISTORY_MAX),
      }));
    return {
      v: 1,
      letter: this.book.letter_at,
      pending: this.book.pending.length,
      given_up: this.given_up,
      withheld: this.withheld,
      targets,
      ...(this.book.tally.heads === undefined
        ? {}
        : { heads: { full: this.book.tally.heads.full, log: this.book.tally.heads.log } }),
    };
  }

  private target(id: string, kind: "email" | "webhook"): DeliveryBook["targets"][string] {
    const have = this.book.targets[id];
    if (have !== undefined) return have;
    const fresh = { kind, last_delivered: null, failing_since: null, history: [] };
    // A full book drops the target it heard from longest ago: the one most likely gone from the signed set.
    const ids = Object.keys(this.book.targets);
    if (ids.length >= TARGETS_MAX) {
      const oldest = ids.sort((a, b) => lastHeard(this.book.targets[a]) - lastHeard(this.book.targets[b]))[0];
      if (oldest !== undefined) delete this.book.targets[oldest];
    }
    this.book.targets[id] = fresh;
    return fresh;
  }

  private queue(p: PendingDelivery): void {
    this.book.pending.push(p);
    // Full: the oldest goes first, and is stated as given up.
    while (this.book.pending.length > PENDING_MAX) {
      const dropped = this.book.pending.shift();
      if (dropped !== undefined) this.giveUp(dropped, "given_up");
    }
  }

  private noteWithheld(message: MessageKind, why: WithheldWhy, target_id: string | undefined): void {
    this.withheld += why === "given_up" ? 0 : 1;
    this.book.withheld.push({ at: this.now, message, why, ...(target_id === undefined ? {} : { target_id }) });
    if (this.book.withheld.length > WITHHELD_MAX)
      this.book.withheld.splice(0, this.book.withheld.length - WITHHELD_MAX);
  }
}

// the head's seal words from the ledger record the letter was handed whose chain_hash is the book's head; a head with
// no such record, or a record with no seal, prints "not read".
function headWords(h: ChainHead | null, sealed: readonly HeadRecord[]): { count: number; seal: string } | null {
  if (h === null) return null;
  const rc = sealed.find((r) => r.chain_hash === h.chain_hash)?.rc;
  const s = rc === undefined ? null : seal(rc.hash);
  return s === null ? null : { count: h.count, seal: s.words.join(" ") };
}

/** The ledger record fields a chain head is counted from (and, at letter time, its seal read from). */
export interface HeadRecord {
  readonly prev_chain_hash: string;
  readonly chain_hash: string;
  readonly rc?: { readonly prev: string; readonly hash: string } | undefined;
  /** The heads the book held when the record was written (its own profile's is the record it chains from). */
  readonly delivery?:
    | { readonly heads?: { readonly full: ChainHead | null; readonly log: ChainHead | null } }
    | undefined;
}

/** a profile's newest head, its count carried forward one record at a time by prev_chain_hash. */
export function chainHeadOf(
  prev: ChainHead | null,
  rec: HeadRecord | null,
  carried: ChainHead | null = null,
): ChainHead | null {
  if (rec == null || !Sha256Hex.safeParse(rec.chain_hash).success) return null;
  if (prev !== null && prev.chain_hash === rec.chain_hash) return prev;
  if (rec.prev_chain_hash === GENESIS_CHAIN_HASH) return { count: 1, chain_hash: rec.chain_hash };
  // The book's head, or else the head the record itself carries (the one it chains from, as its run's book held it):
  // either one, when the record chains from it, counts this record one more.
  for (const from of [prev, carried]) {
    if (from !== null && rec.prev_chain_hash === from.chain_hash)
      return { count: Math.min(999_999_999, from.count + 1), chain_hash: rec.chain_hash };
  }
  return null;
}

type Profiles<T> = { readonly full: T; readonly log: T };

/** The head a record carries for its profile, read strictly; null when it carries none. */
function carriedHead(rec: HeadRecord | null, profile: "full" | "log"): ChainHead | null {
  const parsed = ChainHead.safeParse(rec?.delivery?.heads?.[profile]);
  return parsed.success ? parsed.data : null;
}

/**
 * The profiles whose head neither the book nor the record counts, and that this book has not already failed to walk:
 * the scope step counts each once by walking its chain to genesis (state/ledger.ts chainedSince), bounded.
 */
export function headsToWalk(book: DeliveryBook, read: Profiles<HeadRecord | null>): ("full" | "log")[] {
  const was = book.tally.heads;
  return (["full", "log"] as const).filter(
    (p) =>
      read[p] !== null &&
      was?.walk_failed?.[p] !== true &&
      chainHeadOf(was?.[p] ?? null, read[p], carriedHead(read[p], p)) === null,
  );
}

/** the book with both chains' heads as the scope step read them (its own head and the sibling's record). */
export function withHeads(
  book: DeliveryBook,
  read: Profiles<HeadRecord | null>,
  walked: Partial<Profiles<ChainHead | "failed">> = {},
): DeliveryBook {
  const was = book.tally.heads ?? { full: null, log: null };
  const head = (p: "full" | "log"): ChainHead | null => {
    const counted = chainHeadOf(was[p], read[p], carriedHead(read[p], p));
    if (counted !== null) return counted;
    const w = walked[p];
    // A walk counts only the record it walked from.
    return w !== undefined && w !== "failed" && w.chain_hash === read[p]?.chain_hash ? w : null;
  };
  const failed = (p: "full" | "log"): boolean =>
    walked[p] === "failed" || (was.walk_failed?.[p] === true && head(p) === null);
  const walk_failed = { full: failed("full"), log: failed("log") };
  const heads = {
    full: head("full"),
    log: head("log"),
    ...(walk_failed.full || walk_failed.log ? { walk_failed } : {}),
  };
  return { ...book, tally: { ...book.tally, heads } };
}

function lastHeard(t: DeliveryBook["targets"][string] | undefined): number {
  const at = t?.history.at(-1)?.at;
  return at === undefined ? 0 : ms(at);
}

/**
 * The self signals the book holds for this run (the round that wrote it ran last time): REPORT_UNDELIVERED for every
 * target that has received nothing for 24 hours, and REPORT_WITHHELD for each kind and reason withheld in the last 24
 * hours.
 */
export function deliverySignals(book: DeliveryBook, nowMs: number, account: AccountId): SelfSignal[] {
  const out: SelfSignal[] = [];
  for (const id of Object.keys(book.targets).sort()) {
    const t = book.targets[id];
    if (t === undefined || t.failing_since === null) continue;
    const silent = nowMs - ms(t.failing_since);
    if (silent < UNDELIVERED_AFTER_MS) continue;
    out.push({
      code: "REPORT_UNDELIVERED",
      account,
      subject: id,
      facts: { kind: t.kind, hours: Math.min(999_999, Math.floor(silent / HOUR_MS)) },
    });
  }
  const grouped = new Map<string, { message: MessageKind; why: WithheldWhy; count: number }>();
  for (const w of book.withheld) {
    if (nowMs - ms(w.at) >= WITHHELD_KEEP_MS) continue;
    const key = `${w.message}.${w.why}`;
    const g = grouped.get(key) ?? { message: w.message, why: w.why, count: 0 };
    g.count++;
    grouped.set(key, g);
  }
  for (const [key, g] of [...grouped].sort(([a], [b]) => (a < b ? -1 : 1))) {
    out.push({
      code: "REPORT_WITHHELD",
      account,
      subject: key,
      facts: { message: g.message, why: g.why, count: g.count },
    });
  }
  return out;
}

/** The store the book is read from and written to: the run's state store. */
export interface BookStore {
  getBytes(key: string): Promise<Uint8Array | null>;
  putBytes(key: string, bytes: Uint8Array, contentType: string): Promise<void>;
}

/**
 * Reads the book; one that is absent, unreadable, invalid, or whose bytes do not hash to `expect` (the newest run
 * record's `delivery.book_sha256`; null when no record carries one) is a fresh book seeded from the previous record,
 * and `read` says so.
 */
export async function loadBook(
  store: Pick<BookStore, "getBytes">,
  key: string,
  nowMs: number,
  seed: LedgerDelivery | null | undefined,
  expect: string | null,
): Promise<{ book: DeliveryBook; read: boolean }> {
  try {
    const bytes = await store.getBytes(key);
    if (bytes === null || expect === null || bookSha256(bytes) !== expect) {
      return { book: freshBook(nowMs, seed), read: false };
    }
    return readBook(JSON.parse(Buffer.from(bytes).toString("utf8")) as unknown, nowMs, seed);
  } catch {
    return { book: freshBook(nowMs, seed), read: false };
  }
}
