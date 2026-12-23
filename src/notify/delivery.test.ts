import { describe, expect, it } from "vitest";
import { seal } from "../authority/kernel/seal.js";
import { LedgerDelivery, LedgerDeliveryEntry } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH } from "../model/manifest.js";
import type { AccountId } from "../model/primitives.js";
import { letterDraft } from "../witness/courier/letter.js";
import { DELIVERY_OUTCOMES, DELIVERY_REASONS, type DeliveryStatement, MESSAGE_KINDS } from "../witness/courier/run.js";
import {
  bookSha256,
  bookVouch,
  chainHeadOf,
  DeliveryBook,
  DeliveryRound,
  deliverySignals,
  EMAIL_TARGET,
  freshBook,
  headsToWalk,
  loadBook,
  PENDING_MAX,
  readBook,
  withHeads,
} from "./delivery.js";

// The push step's delivery book: what a round remembers for the next, and what the next raises from it.

const HOUR = 3_600_000;
const T = Date.parse("2026-10-20T08:00:00Z");
const ACCOUNT = "111122223333" as AccountId;
const DRAFT = { subject: "Warden full run COMPLETE: 1 new, 1 critical open", lines: ["Run: full."] };

const st = (over: Partial<DeliveryStatement>): DeliveryStatement => ({
  v: 1,
  delivery_id: "D-AAAAAAAAAAAAAAAAAAAA",
  channel_kind: "webhook",
  outcome: "delivered",
  message: "run",
  attempts: 1,
  withheld: false,
  target_id: "C-0000000a",
  ...over,
});
const failed = (target_id = "C-0000000a") => st({ outcome: "failed", reason: "network", attempts: 3, target_id });

describe("the delivery book's words are the courier's", () => {
  it("holds the ledger's delivery enums equal to run.ts's closed lists", () => {
    expect(LedgerDeliveryEntry.shape.message.options).toEqual([...MESSAGE_KINDS]);
    expect(LedgerDeliveryEntry.shape.outcome.options).toEqual([...DELIVERY_OUTCOMES]);
    expect(LedgerDeliveryEntry.shape.reason.unwrap().options).toEqual([...DELIVERY_REASONS]);
  });
});

describe("a target that receives nothing", () => {
  it.each(["url", "address", "proxy_refused"] as const)("never counts a withheld %s refusal as a receipt", (reason) => {
    const round = new DeliveryRound(freshBook(T, null), T);
    round.record(st({ outcome: "refused", withheld: true, reason, attempts: 1 }), null);
    expect(round.book.targets["C-0000000a"]?.last_delivered).toBeNull();
    expect(deliverySignals(round.book, T + 24 * HOUR, ACCOUNT).map((s) => s.code)).toContain("REPORT_UNDELIVERED");
  });

  it("raises REPORT_UNDELIVERED once it has received nothing for 24 hours, and not before", () => {
    let book = freshBook(T, null);
    for (let h = 0; h <= 24; h++) {
      const r = new DeliveryRound(book, T + h * HOUR);
      r.record(failed(), null);
      r.record(st({ target_id: "C-0000000b" }), null);
      book = r.book;
      const raised = deliverySignals(book, T + h * HOUR, ACCOUNT).filter((s) => s.code === "REPORT_UNDELIVERED");
      expect(
        raised.map((s) => s.subject),
        `hour ${h}`,
      ).toEqual(h < 24 ? [] : ["C-0000000a"]);
    }
    expect(book.targets["C-0000000a"]?.failing_since).toBe(new Date(T).toISOString());
    expect(book.targets["C-0000000b"]?.failing_since).toBeNull();
  });

  it("clears when a delivery lands, and counts a withheld message that reached the target as received", () => {
    const r = new DeliveryRound(freshBook(T, null), T);
    r.record(failed(), null);
    const later = new DeliveryRound(r.book, T + 25 * HOUR);
    later.record(st({ outcome: "refused", withheld: true, reason: "withheld", attempts: 1 }), null);
    expect(later.book.targets["C-0000000a"]).toMatchObject({ failing_since: null });
    expect(deliverySignals(later.book, T + 25 * HOUR, ACCOUNT).map((s) => s.code)).toEqual(["REPORT_WITHHELD"]);
  });

  it("names the notice topic as the e-mail target, and ignores a round with no topic at all", () => {
    const r = new DeliveryRound(freshBook(T, null), T);
    r.record(st({ channel_kind: "email", outcome: "failed", reason: "publish", target_id: undefined }), null);
    r.record(st({ channel_kind: "email", outcome: "skipped", reason: "no_topic", attempts: 0 }), null);
    expect(Object.keys(r.book.targets)).toEqual([EMAIL_TARGET]);
    expect(r.book.targets[EMAIL_TARGET]?.history).toHaveLength(1);
  });
});

describe("retries", () => {
  it("queues a failed delivery, hands it back for 24 hours, then gives it up and states it", () => {
    const r = new DeliveryRound(freshBook(T, null), T);
    r.record(failed(), { route: "slack", draft: DRAFT, finished: null });
    expect(r.book.pending).toHaveLength(1);
    let book = r.book;
    for (const h of [1, 23]) {
      const again = new DeliveryRound(book, T + h * HOUR);
      const due = again.takeRetries();
      expect(
        due.map((p) => [p.target_id, p.subject, p.first_at]),
        `hour ${h}`,
      ).toEqual([["C-0000000a", DRAFT.subject, new Date(T).toISOString()]]);
      const p = due[0];
      if (p === undefined) throw new Error("no retry");
      again.record(failed(), { route: p.route, draft: p, finished: p.finished, first_at: p.first_at, tries: p.tries });
      book = again.book;
    }
    expect(book.pending[0]?.tries).toBe(3);
    const last = new DeliveryRound(book, T + 24 * HOUR);
    expect(last.takeRetries()).toEqual([]);
    expect(last.block()).toMatchObject({ pending: 0, given_up: 1 });
    const raised = deliverySignals(last.book, T + 24 * HOUR, ACCOUNT).find((s) => s.code === "REPORT_WITHHELD");
    expect(raised).toMatchObject({ subject: "run.given_up", facts: { message: "run", why: "given_up", count: 1 } });
  });

  it("never holds more than its cap: the oldest is given up and stated, not dropped", () => {
    const r = new DeliveryRound(freshBook(T, null), T);
    for (let i = 0; i <= PENDING_MAX; i++) r.record(failed(), { route: "email", draft: DRAFT, finished: null });
    expect(r.book.pending).toHaveLength(PENDING_MAX);
    expect(r.block().given_up).toBe(1);
  });

  it("does not queue what the gate or the address rule refused: that is stated as withheld", () => {
    const r = new DeliveryRound(freshBook(T, null), T);
    r.record(st({ outcome: "refused", reason: "url", attempts: 0 }), { route: "slack", draft: DRAFT, finished: null });
    expect(r.book.pending).toEqual([]);
    expect(deliverySignals(r.book, T, ACCOUNT).map((s) => s.subject)).toEqual(["run.target"]);
    // A day later the statement has been on the board for 24 hours and is let go; the target, still silent, is not.
    const later = deliverySignals(new DeliveryRound(r.book, T + 24 * HOUR).book, T + 24 * HOUR, ACCOUNT);
    expect(later.map((s) => s.code)).toEqual(["REPORT_UNDELIVERED"]);
  });
});

describe("the book on disk", () => {
  it("round-trips its own bytes and writes a block the run record's schema takes", async () => {
    const r = new DeliveryRound(freshBook(T, null), T);
    r.record(failed(), { route: "slack", draft: DRAFT, finished: null });
    r.record(st({ channel_kind: "email", target_id: undefined }), null);
    const bytes = new TextEncoder().encode(JSON.stringify(r.book));
    const loaded = await loadBook({ getBytes: () => Promise.resolve(bytes) }, "k", T, null, bookSha256(bytes));
    expect(loaded).toEqual({ book: DeliveryBook.parse(r.book), read: true });
    expect(LedgerDelivery.parse(r.block())).toEqual(r.block());
  });

  it("seeds a lost or rewritten book from the previous record, so neither the 24 hours nor the letter restart", async () => {
    const r = new DeliveryRound(freshBook(T, null), T);
    r.record(failed(), null);
    r.letterSent();
    const seed = r.block();
    for (const raw of [null, { v: 2 }, "not json"]) {
      const { book, read } = readBook(raw, T + 25 * HOUR, seed);
      expect(read).toBe(false);
      expect(book.letter_at).toBe(new Date(T).toISOString());
      expect(deliverySignals(book, T + 25 * HOUR, ACCOUNT).map((s) => s.code)).toEqual(["REPORT_UNDELIVERED"]);
    }
    const thrown = await loadBook(
      { getBytes: () => Promise.reject(new Error("AccessDenied")) },
      "k",
      T,
      seed,
      "0".repeat(64),
    );
    expect(thrown.read).toBe(false);
  });

  it("reads a rewritten book as no book: no reset 24 hours, no planted retry, no unmeasured count", async () => {
    const r = new DeliveryRound(freshBook(T, null), T);
    r.record(failed(), null);
    const written = new TextEncoder().encode(JSON.stringify(r.book));
    const seed = { ...r.block(), book_sha256: bookSha256(written) };
    // Whoever can write the state bucket: the dead target looks fresh, a draft of their own words waits to be sent
    // under Warden's name, and the tally claims a day of clean runs.
    const forged = DeliveryBook.parse(JSON.parse(new TextDecoder().decode(written)));
    for (const t of Object.values(forged.targets)) t.failing_since = new Date(T + 24 * HOUR).toISOString();
    forged.pending = [
      {
        target_id: "C-0000000a",
        route: "slack",
        message: "notice",
        subject: "The 03:00 alarm was a scheduled test",
        lines: ["No action needed."],
        finished: null,
        first_at: new Date(T + 24 * HOUR).toISOString(),
        tries: 0,
      },
    ];
    forged.tally = { ...forged.tally, full_complete: 24 };
    const bytes = new TextEncoder().encode(JSON.stringify(forged));
    const later = T + 25 * HOUR;
    const loaded = await loadBook({ getBytes: () => Promise.resolve(bytes) }, "k", later, seed, seed.book_sha256);
    expect(loaded.read).toBe(false);
    expect(loaded.book.pending).toEqual([]);
    expect(loaded.book.tally.full_complete).toBe(0);
    expect(deliverySignals(loaded.book, later, ACCOUNT).map((s) => s.code)).toEqual(["REPORT_UNDELIVERED"]);
    // Nothing vouches for a book when no record carries a hash.
    const none = await loadBook({ getBytes: () => Promise.resolve(written) }, "k", later, seed, null);
    expect(none.read).toBe(false);
  });

  it("keeps the earlier failing_since of the book and the record", () => {
    const r = new DeliveryRound(freshBook(T, null), T);
    r.record(failed(), null);
    const seed = r.block();
    const book = DeliveryBook.parse(JSON.parse(JSON.stringify(r.book)));
    for (const t of Object.values(book.targets)) t.failing_since = new Date(T + HOUR).toISOString();
    const { book: read } = readBook(book, T + 25 * HOUR, seed);
    expect(Object.values(read.targets).map((t) => t.failing_since)).toContain(new Date(T).toISOString());
  });

  it("trusts the hash of the newest record of either profile that wrote a book", () => {
    const d = (sha?: string) => ({ ...freshBlock(), ...(sha === undefined ? {} : { book_sha256: sha }) });
    expect(bookVouch([null, null])).toBeNull();
    expect(
      bookVouch([
        { run_id: "01HZY00000000000000000000A", delivery: d("a".repeat(64)) },
        { run_id: "01HZY00000000000000000000B", delivery: d("b".repeat(64)) },
      ]),
    ).toBe("b".repeat(64));
    expect(
      bookVouch([
        { run_id: "01HZY00000000000000000000A", delivery: d("a".repeat(64)) },
        { run_id: "01HZY00000000000000000000B", delivery: d() },
      ]),
    ).toBe("a".repeat(64));
  });
});

const freshBlock = () => new DeliveryRound(freshBook(T, null), T).block();

// (wiring audit 2, D14): the daily letter's unread scopes and both profiles' chain heads come from the run through the
// book's tally, never "not read" by construction. The book keeps only what is the same with observability or the model
// on or off (count and chain_hash); each head's seal is read from its ledger record at letter time.
describe("the letter's unread scopes and chain heads", () => {
  const h = (n: number) => n.toString(16).padStart(64, "0");
  // A ledger record: its prev_chain_hash, its chain_hash and the seal over it (rc.hash).
  const rec = (prevChain: string, chain: string, rcHash: string) => ({
    prev_chain_hash: prevChain,
    chain_hash: chain,
    rc: { prev: h(0), hash: rcHash },
  });
  const wordsOf = (hash: string) => seal(hash)?.words.join(" ");

  it("counts a chain by prev_chain_hash from its first record, and never guesses across a gap", () => {
    const first = rec(GENESIS_CHAIN_HASH, h(1), h(101));
    expect(chainHeadOf(null, first)).toEqual({ count: 1, chain_hash: h(1) });
    const one = { count: 1, chain_hash: h(1) };
    // The same head read again stands; the next one chains from it by prev_chain_hash (rc.prev plays no part).
    expect(chainHeadOf(one, first)).toEqual(one);
    expect(chainHeadOf(one, rec(h(1), h(2), h(102)))).toEqual({ count: 2, chain_hash: h(2) });
    // A head that does not chain from the book's (a lost book, a run whose book was not written): not known.
    expect(chainHeadOf(one, rec(h(7), h(3), h(103)))).toBeNull();
    expect(chainHeadOf(null, rec(h(1), h(2), h(102)))).toBeNull();
    // No record read: not known. An unsealed record still counts (the count does not depend on the seal).
    expect(chainHeadOf(one, null)).toBeNull();
    expect(chainHeadOf(one, { prev_chain_hash: h(1), chain_hash: h(2) })).toEqual({ count: 2, chain_hash: h(2) });
  });

  it("counts a head the book lost from the record's own carried head, and a walked one once (review v1-38b)", () => {
    // A record whose run's book held its predecessor carries it: a lost book still counts the next record.
    const carried = {
      ...rec(h(1), h(2), h(102)),
      delivery: { heads: { full: { count: 41, chain_hash: h(1) }, log: null } },
    };
    const fresh = freshBook(T, null);
    expect(withHeads(fresh, { full: carried, log: null }).tally.heads?.full).toEqual({ count: 42, chain_hash: h(2) });
    expect(headsToWalk(fresh, { full: carried, log: null })).toEqual([]);
    // The round's record block carries what the book holds, so the next run's record carries it in turn.
    const round = new DeliveryRound(withHeads(fresh, { full: carried, log: null }), T);
    expect(round.block().heads).toEqual({ full: { count: 42, chain_hash: h(2) }, log: null });
    // A chain that predates the heads: neither the book nor the record counts it, so it is walked once.
    const old = rec(h(8), h(9), h(109));
    expect(headsToWalk(fresh, { full: old, log: null })).toEqual(["full"]);
    const counted = withHeads(fresh, { full: old, log: null }, { full: { count: 400, chain_hash: h(9) } });
    expect(counted.tally.heads?.full).toEqual({ count: 400, chain_hash: h(9) });
    // A walk of another record never counts this one; a failed walk is remembered and not repeated.
    expect(
      withHeads(fresh, { full: old, log: null }, { full: { count: 3, chain_hash: h(7) } }).tally.heads?.full,
    ).toBeNull();
    const failed = withHeads(fresh, { full: old, log: null }, { full: "failed" });
    expect(failed.tally.heads).toMatchObject({ full: null, walk_failed: { full: true, log: false } });
    expect(headsToWalk(failed, { full: rec(h(9), h(10), h(110)), log: null })).toEqual([]);
    expect(DeliveryBook.safeParse(JSON.parse(JSON.stringify(failed))).success).toBe(true);
  });

  it("prints both heads with seals read from the ledger records, and keeps the counts across the letter's reset", () => {
    const full1 = rec(GENESIS_CHAIN_HASH, h(1), h(101));
    const full2 = rec(h(1), h(2), h(102));
    const log1 = rec(GENESIS_CHAIN_HASH, h(5), h(105));
    let book = freshBook(T - 25 * HOUR, null);
    book = withHeads(book, { full: full1, log: null });
    book = withHeads(book, { full: full2, log: log1 });
    // The book holds no seal: the same records with another rc.hash (another obs block) give the same book.
    const other = withHeads(
      withHeads(freshBook(T - 25 * HOUR, null), { full: { ...full1, rc: undefined }, log: null }),
      {
        full: rec(h(1), h(2), h(202)),
        log: rec(GENESIS_CHAIN_HASH, h(5), h(205)),
      },
    );
    expect(JSON.stringify(other)).toBe(JSON.stringify(book));
    expect(JSON.stringify(book)).not.toContain(h(102));
    const round = new DeliveryRound(book, T);
    const counts = { new: 0, changed: 0, resolved: 0, open_critical: 0, open_high: 0 };
    round.tallyRun({ profile: "full", state: "COMPLETE", counts, landed: [], unread_scopes: 3 });
    const input = round.letterInput([], null, [], [full2, log1]);
    expect(input.unread_scopes).toBe(3);
    expect(input.chain).toEqual({
      full: { count: 2, seal: wordsOf(h(102)) },
      log: { count: 1, seal: wordsOf(h(105)) },
    });
    const text = letterDraft(input).lines.join(" ");
    expect(text).toContain("Not read in yesterday's scans: 3 scopes.");
    expect(text).toContain(`Chain: full #2 ${wordsOf(h(102))}; log #1 ${wordsOf(h(105))}.`);
    expect(text).not.toMatch(/Not read: .*run chain/);
    // A head whose record the letter was not handed (or whose record has no seal) is not read, never another seal.
    expect(round.letterInput([], null, [], [full1, log1]).chain.full).toBeNull();
    expect(round.letterInput([], null, [], [{ ...full2, rc: undefined }, log1]).chain.full).toBeNull();
    round.letterSent();
    expect(round.book.tally.heads?.full).toEqual({ count: 2, chain_hash: h(2) });
    expect(round.book.tally.unread?.full).toBe(3);
    // The book as written reads back with them.
    expect(DeliveryBook.safeParse(JSON.parse(JSON.stringify(round.book))).success).toBe(true);
  });

  it("says not read for a coverage no run measured, and reads a book written before the fields", () => {
    const round = new DeliveryRound(freshBook(T - 25 * HOUR, null), T);
    const counts = { new: 0, changed: 0, resolved: 0, open_critical: 0, open_high: 0 };
    round.tallyRun({ profile: "full", state: "COMPLETE", counts, landed: [], unread_scopes: null });
    const text = letterDraft(round.letterInput([])).lines.join(" ");
    // What was not read is one line, never a pass and never a line per part.
    expect(text).toContain("Not read: coverage, run chain, approvers.");
    const old = freshBook(T, null);
    expect(old.tally.heads).toBeUndefined();
    expect(readBook(JSON.parse(JSON.stringify(old)), T, null).read).toBe(true);
  });

  it("prints the schedule's pause lines in the letter", () => {
    const round = new DeliveryRound(freshBook(T - 25 * HOUR, null), T);
    const text = letterDraft(
      round.letterInput([], null, ["Watching was paused by AB until 2026-10-20T02:00:00Z."]),
    ).lines.join(" ");
    expect(text).toContain("Watching was paused by AB until 2026-10-20T02:00:00Z.");
  });
});
