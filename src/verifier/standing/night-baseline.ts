// Night watch's creator baselines (src/rules/clauses/creator.ts `CreatorBaselines`), kept by the verifier from its own intake.
//
// The intake keeps every authentic event's index entry and, beside it, the bodies of the IAM mints and STS assumes
// that succeeded (event-index.ts). After each intake run, `foldCreators` folds the index objects of today and
// yesterday it has not folded yet into one digest per day under defend/intake/creators/, which only the verifier role
// may write: per principal (SHA-256 of its ARN, never the ARN), the earliest and the latest successful creation, the
// earliest and the latest call from each network (SHA-256 of the address) and the minutes it was active. Both ends are
// kept because the window starts and ends inside a day: the latest decides the day that holds its start, the
// earliest the day that holds its end. A body counts only when its SHA-256 is
// the index's for that account:id.
//
// What the digests can say, for a creation at `at`, over [at - 30 days, at - LR04_LOOKBACK_MS) (the lineage's own
// burst is never its history):
//   creations      `seen` when a creation is folded; `new` only when every day's digest from the first to today
//                  exists, is complete and has folded every index object of its day; otherwise null.
//   network        `seen` when a call from that network is folded; never `new`, because the intake keeps writes
//                  only and a principal's reads from a network are invisible to it; otherwise null.
//   nightActivity  `seen` when a folded minute lies inside the window; never `new`, for the same reason.
// A null holds the firing (proof or silence). A digest that cannot be read, a day with no digest (the intake did
// not run that day), a capped bodies object or a capped digest all leave `creations` null.

import type { NightWindow } from "../../authority/kernel/kinds/order.js";
import { isObject } from "../../authority/kernel/kinds/read.js";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import { BASELINE_DAYS, DAY_MS, dayName } from "../../rules/clauses/creation-history.js";
import { type CreatorBaselines, creatorOf, type Seen } from "../../rules/clauses/creator.js";
import {
  type DayDigest,
  DIGEST_INDEX_SUFFIX,
  h32,
  MAX_PRINCIPALS,
  parseDigest,
  serialiseDigest,
} from "../../rules/clauses/creator-digest.js";
import { own } from "../../rules/clauses/event-fields.js";
import { LR04_LOOKBACK_MS } from "../../rules/clauses/LR-04.js";
import { bodySha256 } from "../intake/authentic.js";
import {
  bodiesKeyOf,
  INDEX_ROOT,
  INTAKE_ROOT,
  type IntakeStore,
  parseBodies,
  parseIndex,
  refOf,
} from "../intake/event-index.js";
import { windowAt } from "./night-watch.js";

export const CREATORS_ROOT = `${INTAKE_ROOT}creators/`;
const MAX_NETS = 16;
const MAX_MINUTES = 48;
/** Index objects one fold reads; the rest wait for the next run. */
export const FOLD_PER_RUN = 30;
const MINTS = new Set(["CreateUser", "CreateRole", "CreateAccessKey", "CreateLoginProfile"]);

const dayPath = (day: string): string => `${day.slice(0, 4)}/${day.slice(5, 7)}/${day.slice(8, 10)}/`;
export const digestKey = (day: string): string =>
  `${CREATORS_ROOT}${day.slice(0, 4)}/${day.slice(5, 7)}/${day.slice(8, 10)}.json`;

/** Folds one kept body (an envelope) into the day; false when the day is full. */
function foldBody(d: DayDigest, detail: unknown): boolean {
  const c = creatorOf(detail);
  const at = Date.parse(String(own(detail, "eventTime") ?? ""));
  const mint = MINTS.has(String(own(detail, "eventName")));
  if (c.principal === null || Number.isNaN(at)) return !mint;
  const minute = Math.floor(at / 60_000) * 60_000;
  const k = h32(c.principal);
  let e = d.p.get(k);
  if (e === undefined) {
    if (d.p.size >= MAX_PRINCIPALS) return false;
    e = { c: null, l: null, n: {}, m: {}, t: [] };
    d.p.set(k, e);
  }
  if (mint) {
    if (e.c === null || at < e.c) e.c = at;
    if (e.l === null || at > e.l) e.l = at;
  }
  if (c.network !== null) {
    const nk = h32(c.network);
    const prior = e.n[nk];
    if (prior !== undefined) {
      e.n[nk] = Math.min(prior, minute);
      e.m[nk] = Math.max(e.m[nk] ?? prior, minute);
    } else if (Object.keys(e.n).length < MAX_NETS) {
      e.n[nk] = minute;
      e.m[nk] = minute;
    }
  }
  if (!e.t.includes(minute)) e.t = [...e.t, minute].sort((a, b) => a - b).slice(0, MAX_MINUTES);
  return true;
}

/** One index object's kept bodies, each proved against the index; null when unread. */
async function provedBodies(
  store: IntakeStore,
  key: string,
): Promise<{ details: unknown[]; complete: boolean } | null> {
  const bk = bodiesKeyOf(key);
  if (bk === null) return null;
  const [idx, bodies] = await Promise.all([store.get(key), store.get(bk)]);
  const index = idx === null ? null : parseIndex(idx.text);
  if (index === null) return null;
  if (bodies === null)
    return index.events.some((e) => MINTS.has(e.event_name)) ? null : { details: [], complete: true };
  const parsed = parseBodies(bodies.text);
  if (parsed === null || parsed.minute !== index.minute) return null;
  const sha = new Map(index.events.map((e) => [refOf(e), e.sha256]));
  const details: unknown[] = [];
  for (const b of parsed.bodies) {
    const env = parseStrict(b);
    const detail = env.ok && isObject(env.value) ? env.value.detail : undefined;
    const account = own(detail, "recipientAccountId");
    const id = own(detail, "eventID");
    if (typeof account !== "string" || typeof id !== "string") return null;
    if (sha.get(refOf({ account, event_id: id })) !== bodySha256(b)) return null;
    details.push(detail);
  }
  return { details, complete: parsed.complete };
}

export type FoldOutcome = "ok" | "unread" | "conflict";

/**
 * After an intake run: folds the index objects of the last three UTC days not yet in their day's digest, at most
 * FOLD_PER_RUN, and writes each digest by If-Match (If-None-Match for a new one). Today's digest is written even
 * when it folds nothing: that it exists says the intake ran that day.
 */
export async function foldCreators(store: IntakeStore, nowMs: number): Promise<FoldOutcome> {
  let budget = FOLD_PER_RUN;
  let outcome: FoldOutcome = "ok";
  for (const day of [dayName(nowMs - 2 * DAY_MS), dayName(nowMs - DAY_MS), dayName(nowMs)]) {
    try {
      const got = await store.get(digestKey(day));
      const old = got === null ? undefined : parseDigest(got.text, day);
      if (old === null) {
        outcome = "unread";
        continue;
      }
      const d: DayDigest =
        old?.verified === true ? old : { day, verified: true, complete: true, folded: new Set(), p: new Map() };
      const prefix = `${INDEX_ROOT}${dayPath(day)}`;
      const keys = (await store.list(prefix)).filter((k) => DIGEST_INDEX_SUFFIX.test(k.slice(prefix.length))).sort();
      const missing = keys.filter((k) => !d.folded.has(k.slice(prefix.length)));
      if (got === null && keys.length === 0 && day !== dayName(nowMs)) continue;
      if (old?.verified === true && missing.length === 0) continue;
      for (const key of missing.slice(0, Math.max(0, budget))) {
        budget -= 1;
        const r = await provedBodies(store, key);
        if (r === null) {
          outcome = "unread";
          break;
        }
        if (!r.complete) d.complete = false;
        for (const detail of r.details) if (!foldBody(d, detail)) d.complete = false;
        d.folded.add(key.slice(prefix.length));
      }
      const text = serialiseDigest(d);
      const w =
        got === null
          ? await store.putIfAbsent(digestKey(day), text)
          : await store.putIfMatch(digestKey(day), text, got.etag);
      if (w !== "ok") outcome = "conflict";
    } catch {
      outcome = "unread";
    }
  }
  return outcome;
}

/**
 * The baselines for a creation at `atMs`, read at `nowMs`: every day's digest from 30 days before the creation to
 * today, and every day's index listing to prove each digest folded all of it. Each method answers only for `atMs`.
 */
export async function readCreatorBaselines(store: IntakeStore, atMs: number, nowMs: number): Promise<CreatorBaselines> {
  const from = atMs - BASELINE_DAYS * DAY_MS;
  const cutoff = atMs - LR04_LOOKBACK_MS;
  const digests: DayDigest[] = [];
  let full = Number.isSafeInteger(atMs) && nowMs >= atMs;
  // Every day is read even once one is missing: a creation folded on any other day still proves `seen`.
  for (let t = from; Number.isSafeInteger(atMs) && dayName(t) <= dayName(nowMs); t += DAY_MS) {
    const day = dayName(t);
    try {
      const got = await store.get(digestKey(day));
      const d = got === null ? null : parseDigest(got.text, day);
      if (d !== null) digests.push(d);
      const prefix = INDEX_ROOT + dayPath(day);
      full &&=
        d?.complete === true &&
        (await store.list(prefix)).every((key) => {
          const suffix = key.slice(prefix.length);
          return !DIGEST_INDEX_SUFFIX.test(suffix) || d.folded.has(suffix);
        });
    } catch {
      full = false;
    }
  }
  const inRange = (m: number) => m >= from && m < cutoff;
  const entries = (principal: string) =>
    digests.flatMap((d) => {
      const e = d.p.get(h32(principal));
      return e === undefined ? [] : [e];
    });
  const ask = (before: number, f: () => boolean, absent: Seen): Seen => {
    if (before !== atMs) return null;
    if (f()) return "seen";
    return full ? absent : null;
  };
  return {
    // A day's folded creations span [c, l]: the window's start falls inside a day only at `from`, its end only at
    // `cutoff`, and no day holds both, so one end in range proves a creation in range.
    creations: (p, before) =>
      ask(
        before,
        () => entries(p).some((e) => (e.c !== null && inRange(e.c)) || (e.l !== null && inRange(e.l))),
        "new",
      ),
    network: (p, net, before) =>
      ask(
        before,
        () =>
          entries(p).some((e) => {
            const first = e.n[h32(net)];
            const last = e.m[h32(net)];
            return (first !== undefined && inRange(first)) || (last !== undefined && inRange(last));
          }),
        null,
      ),
    nightActivity: (p, window: NightWindow, before) =>
      ask(before, () => entries(p).some((e) => e.t.some((m) => inRange(m) && windowAt(window, m).inside)), null),
  };
}
