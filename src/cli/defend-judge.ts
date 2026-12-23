import { canon, parseCanonical } from "../authority/kernel/canon.js";
import type { FoldState } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { foldSnapshot, type LedgerSnapshot, snapshotAt } from "../authority/snapshot.js";
import { displayWords } from "../defend/display-words.js";
import { ACTION_WORDS, REFUSAL_WORDS } from "../defend/words.js";
import type { DefendActionId, RefusalCode } from "../verifier/actions/table.js";
import { rosterOf } from "../verifier/authority.js";
import { ACT_TAG } from "../verifier/challenge.js";
import { type Roster, verifyDefendSig } from "../verifier/judge/quorum.js";
import { ChainError, type DefendEntry, EMPTY_STATE, fold, type LedgerState, loadLedger } from "../verifier/ledger.js";
import { type DefendStore, LEDGER_PREFIX, seqOfKey } from "../verifier/store.js";
import { DEFEND_VERIFY_WORDS, defendVerifyUnread } from "./words.js";

// The judging half of `warden verify --defend` (.8), package-free so the setup tree's `defend undo --print` judges
// the same way; src/cli/verify-defend.ts is the command over it.

type Obj = { readonly [key: string]: Json };

/** The authority position an entry names, and when the entry was written. */
export interface AnchorAt {
  readonly seq: number;
  readonly hash: string;
  readonly at_ms: number;
}

/** What a signature on an accepted act came to. */
export type SigResult = "verified" | "failed" | "unknown_key" | "stale_anchor" | "no_keeper_set";

export interface ActReport {
  readonly act12: string;
  readonly at: string;
  readonly cls: string;
  readonly intent: string;
  readonly drill: boolean;
  readonly items: readonly { readonly action: string; readonly target: string }[];
  readonly signatures: readonly { readonly keeper: string | null; readonly result: SigResult }[];
  /** Later entries naming the act, oldest first. */
  readonly life: readonly { readonly kind: string; readonly at: string; readonly item: number | null }[];
  readonly expires_at: string | null;
  /** The act still has an item in force at the chain's end. */
  readonly live: boolean;
}

export interface DefendVerification {
  readonly verdict: "verified" | "empty" | "broken" | "tampered" | "unverified" | "unread";
  readonly entries: number;
  readonly broken: { readonly seq: number; readonly fault: string } | null;
  readonly acts: readonly ActReport[];
  readonly unchecked?: { readonly plans: number; readonly standingActions: number };
  readonly refused: readonly { readonly act12: string; readonly at: string; readonly why: string }[];
  readonly unreadReason?: string;
}

const s = (v: Json | undefined): string => (typeof v === "string" ? v : "");

function verifySigs(entry: DefendEntry, judge: AnchorJudge): ActReport["signatures"] {
  const req = entry.request as Obj;
  const body = req.body as Obj;
  const sigs = (req.sigs as readonly Obj[]) ?? [];
  const anchor = entry.authority_anchor as Obj;
  const verdict = judge({ seq: anchor.seq as number, hash: s(anchor.hash), at_ms: Date.parse(s(entry.at)) });
  if (verdict.kind === "split") return sigs.map(() => ({ keeper: null, result: "stale_anchor" as const }));
  if (verdict.kind === "unread") return sigs.map(() => ({ keeper: null, result: "no_keeper_set" as const }));
  const roster = verdict.roster;
  const bodyC14n = canon(body);
  // The marks of the moment are the verifier's; here each key is judged from a clean mark, cryptography only.
  const clean = { ...roster, defend_marks: new Map() };
  return sigs.map((sig) => {
    for (const k of roster.keepers) {
      const cred = k.credentials.find((c) => c.credential_id === sig.credential_id);
      if (cred === undefined) continue;
      const v = verifyDefendSig(
        {
          tag: ACT_TAG,
          body_c14n: bodyC14n,
          created_ms: Date.parse(s(body.created)),
          last_modified_ms: Date.parse(s(entry.at)),
        },
        sig,
        { ...cred, mark: { last_counter: 0, last_counter_at: 0 } },
        clean,
      );
      return { keeper: k.keeper_id, result: v.ok ? ("verified" as const) : ("failed" as const) };
    }
    return { keeper: null, result: "unknown_key" as const };
  });
}

function actOf(entry: DefendEntry, judge: AnchorJudge): ActReport {
  const body = (entry.request as Obj).body as Obj;
  const items = (((body.plan as Obj).items as readonly Obj[]) ?? []).map((it) => ({
    action: s(it.action),
    target: s((it.target as Obj).arn),
  }));
  return {
    act12: s(entry.act),
    at: s(entry.at),
    cls: s(body.class),
    intent: s(body.intent),
    drill: body.drill === true,
    items,
    signatures: verifySigs(entry, judge),
    life: [],
    expires_at: typeof entry.expires_at === "string" ? entry.expires_at : null,
    live: false,
  };
}

/**
 * Walks the entries from seq 0 (their stored texts, in seq order), judging each accepted act's anchor with the same
 * judge the scanner's recompute uses (anchorJudgeFrom).
 */
export function verifyDefendEntries(texts: readonly string[], judge: AnchorJudge): DefendVerification {
  let state: LedgerState = EMPTY_STATE;
  const acts = new Map<string, ActReport & { life: ActReport["life"][number][] }>();
  // The same response plan can be accepted in two tranches, each naming the plan hash.
  const plans = new Set<string>();
  let standingActions = 0;
  const refused: { act12: string; at: string; why: string }[] = [];
  let broken: DefendVerification["broken"] = null;
  let anchorUnread = false;
  const trackedJudge: AnchorJudge = (a) => {
    const res = judge(a);
    if (res.kind === "unread") anchorUnread = true;
    return res;
  };
  for (const [seq, text] of texts.entries()) {
    const parsed = parseCanonical(text);
    if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value)) {
      broken = { seq, fault: "entry" };
      break;
    }
    const entry = parsed.value as DefendEntry;
    try {
      state = fold(state, entry);
    } catch (e) {
      if (!(e instanceof ChainError)) throw e;
      broken = { seq: e.seq, fault: e.fault };
      break;
    }
    const h = typeof entry.act_hash === "string" ? entry.act_hash : null;
    if (entry.kind === "accepted" && h !== null) {
      acts.set(h, { ...actOf(entry, trackedJudge), life: [] });
    } else if (entry.kind === "plan_accepted" && h !== null) {
      plans.add(h);
    } else if (entry.kind === "standing_fired") {
      standingActions++;
    } else if (entry.kind === "refused" && h !== null) {
      refused.push({ act12: h.slice(0, 12), at: s(entry.at), why: s(entry.refusal) });
    } else if (h !== null) {
      const a = acts.get(h);
      const call = entry.call as Obj | undefined;
      if (a !== undefined) {
        a.life.push({ kind: entry.kind, at: s(entry.at), item: typeof call?.item === "number" ? call.item : null });
        if (entry.kind === "renewed" && typeof entry.expires_at === "string") {
          acts.set(h, { ...a, expires_at: entry.expires_at });
        }
      }
    }
  }
  const liveActs = new Set([...state.active.values()].map((x) => x.act12));
  const list = [...acts.values()].map((a) => ({ ...a, live: liveActs.has(a.act12) }));
  const unread =
    anchorUnread ||
    list.some((a) => a.signatures.some((x) => x.result === "no_keeper_set")) ||
    (list.length === 0 && judge({ seq: 0, hash: "", at_ms: 0 }).kind === "unread");
  const unverified = list.some((a) => a.signatures.length === 0 || a.signatures.some((x) => x.result !== "verified"));
  const verdict: DefendVerification["verdict"] =
    broken !== null
      ? "broken"
      : unread
        ? "unread"
        : unverified
          ? "unverified"
          : texts.length === 0
            ? "empty"
            : "verified";
  return {
    verdict,
    entries: texts.length,
    broken,
    acts: list,
    refused,
    ...(plans.size || standingActions ? { unchecked: { plans: plans.size, standingActions } } : {}),
  };
}

// ---- Words.

const LIFE_WORDS: Readonly<Record<string, string>> = Object.freeze({
  drill_passed: "test run passed, nothing changed",
  applied: "step applied",
  step_failed: "a step failed",
  compensated: "put back after a failed step",
  read_back_ok: "read back as planned",
  read_back_failed: "read back did not match",
  confirmed: "confirmed in CloudTrail",
  unconfirmed: "not seen in CloudTrail",
  deviation: "changed by someone else since",
  renewed: "renewed",
  expiring: "ending soon",
  revert_intent: "undoing",
  reverted: "undone",
  revert_failed: DEFEND_VERIFY_WORDS.revert_failed,
  moot: "nothing left to undo",
  undone_externally: "undone outside Warden",
});

export function defendLifeLine(event: ActReport["life"][number]): string | null {
  const text = LIFE_WORDS[event.kind];
  return text === undefined ? null : `${event.at} ${text}${event.item === null ? "" : ` (item ${event.item})`}`;
}

const SIG_WORDS: Readonly<Record<SigResult, string>> = Object.freeze({
  verified: "verified",
  failed: "did not verify",
  unknown_key: "is by a key the approver set did not hold",
  stale_anchor: DEFEND_VERIFY_WORDS.stale_anchor,
  no_keeper_set: DEFEND_VERIFY_WORDS.no_keeper_set,
});

// Only printable ASCII leaves this command; anything else is shown as "?" (the parser admits none, this is a floor).
const safe = (t: string): string => t.replace(/[^\x20-\x7e]/g, "?");

function actionName(id: string): string {
  return Object.hasOwn(ACTION_WORDS, id) ? displayWords(ACTION_WORDS[id as DefendActionId].name) : id;
}

export function renderDefendVerification(v: DefendVerification): string {
  const out: string[] = [`Defend ledger: ${v.entries} entr${v.entries === 1 ? "y" : "ies"} from seq 0.`];
  if (v.verdict === "tampered") {
    out.push("A Defend ledger object has a delete marker or a second version: the ledger was tampered with.");
  }
  for (const a of v.acts) {
    out.push(
      `action ${a.act12} ${a.cls} ${a.intent}${a.drill ? " test run" : ""}, accepted ${a.at}${a.live ? ", in force" : ""}`,
    );
    const ok = a.signatures.filter((x) => x.result === "verified");
    const keepers = [...new Set(ok.map((x) => x.keeper ?? ""))].join(", ");
    out.push(`  signatures: ${ok.length} of ${a.signatures.length} verified${keepers === "" ? "" : ` (${keepers})`}`);
    for (const [n, x] of a.signatures.entries()) {
      if (x.result !== "verified") out.push(`  signature ${n + 1} ${SIG_WORDS[x.result]}`);
    }
    for (const it of a.items) out.push(`  effect: ${actionName(it.action)} on ${it.target}`);
    if (a.drill) out.push("  revert: none needed, a test run changes nothing");
    for (const l of a.life) {
      const line = defendLifeLine(l);
      if (line !== null) out.push(`  ${line}`);
    }
    if (a.live && a.expires_at !== null) out.push(`  revert: ends by itself at ${a.expires_at}`);
  }
  for (const r of v.refused) {
    const why = Object.hasOwn(REFUSAL_WORDS, r.why) ? REFUSAL_WORDS[r.why as RefusalCode] : r.why;
    out.push(`refused ${r.act12} ${r.at}: ${why}`);
  }
  if (v.broken !== null)
    out.push(`The chain breaks at seq ${v.broken.seq} (${v.broken.fault}). Nothing after it is read.`);
  if (v.unchecked !== undefined) {
    const { plans, standingActions } = v.unchecked;
    out.push(DEFEND_VERIFY_WORDS.unchecked(plans, standingActions));
  }
  const verdict = {
    verified: v.unchecked
      ? "Verified: every hash and link holds."
      : "Verified: every hash and link holds and every signature verified against the approvers at its anchor.",
    empty: "Verified: the Defend ledger is empty.",
    broken: "Not verified: the chain does not hold.",
    tampered: "Not verified: the ledger was tampered with.",
    unverified: "Not verified: a signature did not verify against the approvers at its anchor.",
    unread: defendVerifyUnread(v.unreadReason),
  }[v.verdict];
  out.push(verdict);
  return `${out.map(safe).join("\n")}\n`;
}

// ---- Reading.

/** Every ledger entry's text, in seq order; "tampered" or "broken" when the bucket's ledger does not load. */
export async function readDefendTexts(
  store: DefendStore,
): Promise<
  { readonly ok: true; readonly texts: string[] } | { readonly ok: false; readonly reason: "tampered" | "broken" }
> {
  // The verifier's own load first: tamper, gaps, stray keys and a head the chain does not reach.
  const loaded = await loadLedger(store);
  if (!loaded.ok) return { ok: false, reason: loaded.reason === "tampered" ? "tampered" : "broken" };
  const scan = await store.scan([LEDGER_PREFIX]);
  if (scan.tampered.length > 0) return { ok: false, reason: "tampered" };
  const texts: string[] = [];
  for (const [i, key] of scan.keys.entries()) {
    if (seqOfKey(key) !== i) return { ok: false, reason: "broken" };
    const r = await store.read(key);
    if (r.state === "tampered") return { ok: false, reason: "tampered" };
    if (r.state !== "present") return { ok: false, reason: "broken" };
    texts.push(r.text);
  }
  return { ok: true, texts };
}

/**
 * What the scanner's recompute (src/defend/recompute.ts) learns of one entry's anchor: the keeper set to judge it by, a
 * split (the authority input was read and folded, and the anchor is not a head the verifier could have folded for that
 * entry), or unread (no fold to judge it against).
 */
export type AnchorVerdict =
  | { readonly kind: "roster"; readonly roster: Roster }
  | { readonly kind: "split" }
  | { readonly kind: "unread" };
export type AnchorJudge = (a: AnchorAt) => AnchorVerdict;

/**
 * How long before an entry's time its anchor may have been the head: the verifier refolds immediately before every act
 * and writes the entry within its 120 s invocation (wardensec-defend.yaml VerifierFunction Timeout), plus a minute for
 * the verifier's clock against S3's.
 */
export const ANCHOR_LAG_MS = 180_000;
export const ANCHOR_LEAD_MS = 60_000;

/** The anchor judge of an authority snapshot. */
export function anchorJudgeFrom(snap: LedgerSnapshot): AnchorJudge {
  const whole = foldSnapshot(snap).state;
  if (whole.degraded !== null || whole.status !== "folded" || whole.head === null) return () => ({ kind: "unread" });
  const memo = new Map<number, FoldState>();
  const foldAt = (t: number): FoldState => {
    const hit = memo.get(t);
    if (hit !== undefined) return hit;
    const st = foldSnapshot(snapshotAt(snap, t)).state;
    memo.set(t, st);
    return st;
  };
  const writes = [...new Set((snap.input.hub ?? []).map((o) => o.lm))].sort((a, b) => a - b);
  return (a) => {
    if (!Number.isSafeInteger(a.seq) || whole.chain.get(a.seq) !== a.hash) return { kind: "split" };
    if (!Number.isFinite(a.at_ms)) return { kind: "unread" };
    const lo = a.at_ms - ANCHOR_LAG_MS;
    const hi = a.at_ms + ANCHOR_LEAD_MS;
    for (const t of [lo, ...writes.filter((w) => w > lo && w <= hi)]) {
      const st = foldAt(t);
      if (st.degraded !== null) return { kind: "unread" };
      if (st.head !== null && st.head.seq === a.seq && st.head.hash === a.hash) {
        return { kind: "roster", roster: rosterOf(st, new Map()) };
      }
    }
    return { kind: "split" };
  };
}
