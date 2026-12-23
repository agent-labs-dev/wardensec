// The `witness.channels` kind.
//
// Every address that Warden mails or posts to is a sealed channel: the keeper seals it to the Witness's address
// key, and the ledger holds only its fingerprint `fp`, never the address. A `witness.channels` record names the full
// set. Each channel has a role:
//   alarm where the Witness's alarms go. At least one once configured.
//   notice one keeper's notice address. Every confirmed keeper has at least one. The one marked `confirm: true`, or
//           the keeper's first notice channel when none is marked, is that keeper's confirmation address: the only
//           place the four confirmation words are ever sent.
//   report run reports and letters, the old `notify.targets`.
//
// The class follows from the set before it (the effective set: genesis's, or the last applied record's):
//   - `loud` when the new set keeps every channel exactly as it was, keeps each keeper's notice channels in the same
//     order (the first may be the confirmation address), and adds only Pager email.
//     A webhook can open outbound access, even when its address was already staged.
//   - otherwise root with the widening-row lock (root.long: 1 hour with two approvers, 24 hours with one). This
//     covers removing a channel, changing one, and adding a webhook, a report email or a `notice`
//     channel. An added notice channel could read confirmation words. A changed confirmation address is mailed to
//     the old one for the whole wait.
// The Witness, not this kernel, mails the old address. The kernel only makes the wait long enough for that mail.
//
// The input is attacker-controlled. Nothing here throws, and a refusal is one fixed word. This file imports only
// sibling kernel files.

import { canon } from "../canon.js";
import type { Json } from "../strictjson.js";
import { exactly, isObject, isSha256, type JsonObject, KEEPER_ID, ownFields } from "./read.js";

export const MAX_CHANNELS = 32;
export const CHANNEL_ROLES = Object.freeze(["alarm", "notice", "report"] as const);
export type ChannelRole = (typeof CHANNEL_ROLES)[number];
export const CHANNEL_EVENTS = Object.freeze(["run", "alarm", "letter"] as const);
export type ChannelEvent = (typeof CHANNEL_EVENTS)[number];

export interface Channel {
  readonly channel_id: string;
  readonly role: ChannelRole;
  readonly kind: "email" | "webhook";
  /** sha256 of the sealed address, as the keeper's browser or bench computed it. Never the address. */
  readonly fp: string;
  readonly format: "chat" | "json" | null;
  readonly events: readonly ChannelEvent[] | null;
  readonly keeper_id: string | null;
  /** Present, and true, only on the notice channel that is its keeper's confirmation address. */
  readonly confirm?: true;
}

export const CHANNELS_REFUSALS = Object.freeze([
  "channels_no_alarm",
  "channels_notice_missing",
  "channels_unknown_keeper",
] as const);
export type ChannelsRefusal = (typeof CHANNELS_REFUSALS)[number];

const CHANNEL_ID = /^C-[0-9a-f]{8}$/;

function unique<T>(xs: readonly T[]): boolean {
  return new Set(xs).size === xs.length;
}

/** One channel entry, or null. */
export function readChannel(v: Json): Channel | null {
  if (!isObject(v) || !exactly(v, ["channel_id", "role", "kind", "fp"], ["format", "events", "keeper_id", "confirm"])) {
    return null;
  }
  const { channel_id, role, kind, fp } = v;
  if (typeof channel_id !== "string" || !CHANNEL_ID.test(channel_id)) return null;
  if (role !== "alarm" && role !== "notice" && role !== "report") return null;
  if (kind !== "email" && kind !== "webhook") return null;
  if (!isSha256(fp)) return null;
  const format = v.format ?? null;
  if (format !== null && (kind !== "webhook" || (format !== "chat" && format !== "json"))) return null;
  let events: ChannelEvent[] | null = null;
  if (Object.hasOwn(v, "events")) {
    const e = v.events;
    if (!Array.isArray(e) || e.length < 1 || e.length > CHANNEL_EVENTS.length || !unique(e)) return null;
    if (!e.every((x) => (CHANNEL_EVENTS as readonly Json[]).includes(x))) return null;
    events = e as ChannelEvent[];
  }
  const keeper_id = v.keeper_id ?? null;
  if (keeper_id !== null && (typeof keeper_id !== "string" || !KEEPER_ID.test(keeper_id))) return null;
  // A notice channel is one keeper's notice address, so it names the keeper and is an e-mail. Webhooks never take
  // notices: a shared room would hand confirmation words to everyone in it.
  if (role === "notice" && (keeper_id === null || kind !== "email")) return null;
  if (role !== "notice" && keeper_id !== null) return null;
  if (Object.hasOwn(v, "confirm") && (v.confirm !== true || role !== "notice")) return null;
  return Object.freeze({
    channel_id,
    role,
    kind,
    fp,
    format,
    events: events === null ? null : Object.freeze(events),
    keeper_id,
    ...(v.confirm === true ? { confirm: true as const } : {}),
  });
}

/**
 * A set of channels: 1 to 32 entries, ids and fingerprints unique, at most one confirmation address per keeper. The
 * kind's own rules (alarm minimum, a notice per keeper) are judgeChannels's.
 */
export function readChannelList(v: Json | undefined): readonly Channel[] | null {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_CHANNELS) return null;
  const out: Channel[] = [];
  for (const x of v as readonly Json[]) {
    const c = readChannel(x);
    if (c === null) return null;
    out.push(c);
  }
  if (!unique(out.map((c) => c.channel_id)) || !unique(out.map((c) => c.fp))) return null;
  const confirms = out.filter((c) => c.confirm === true).map((c) => c.keeper_id);
  if (!unique(confirms)) return null;
  return Object.freeze(out);
}

export interface ChannelDeployment {
  readonly v: 1;
  readonly release_sha256: string;
  readonly intent_sha256: string;
  readonly before_sha256: string;
  readonly nonce: string;
  readonly placements: readonly { readonly id: string; readonly slot: string }[];
  readonly sealed?: readonly { readonly id: string; readonly token: string }[];
}

/** The ledger commits to the exact deployment without storing an address or an unsalted address hash. */
export function readChannelDeployment(value: Json | undefined, channels: readonly Channel[]): ChannelDeployment | null {
  if (
    !isObject(value) ||
    !exactly(value, ["v", "release_sha256", "intent_sha256", "before_sha256", "nonce", "placements"], ["sealed"]) ||
    value.v !== 1 ||
    !isSha256(value.release_sha256) ||
    !isSha256(value.intent_sha256) ||
    !isSha256(value.before_sha256) ||
    !isSha256(value.nonce) ||
    !Array.isArray(value.placements) ||
    value.placements.length > MAX_CHANNELS
  )
    return null;
  const needed = new Map(
    channels.filter((c) => c.kind === "email" && c.role !== "report").map((c) => [c.channel_id, c.role]),
  );
  const placements: { id: string; slot: string }[] = [];
  for (const row of value.placements) {
    if (!isObject(row) || !exactly(row, ["id", "slot"]) || typeof row.id !== "string" || typeof row.slot !== "string")
      return null;
    const role = needed.get(row.id);
    if (
      role === "alarm"
        ? !/^(a[0-3]|pager)$/.test(row.slot)
        : role === "notice"
          ? !/^(n[0-7]|owner|notice)$/.test(row.slot)
          : true
    )
      return null;
    needed.delete(row.id);
    placements.push({ id: row.id, slot: row.slot });
  }
  const sealed = [];
  if (value.sealed !== undefined) {
    if (!Array.isArray(value.sealed) || value.sealed.length === 0 || value.sealed.length > placements.length)
      return null;
    const slots = new Set(placements.map(({ id }) => id));
    for (const entry of value.sealed) {
      if (
        !isObject(entry) ||
        !exactly(entry, ["id", "token"]) ||
        typeof entry.id !== "string" ||
        !slots.delete(entry.id) ||
        typeof entry.token !== "string" ||
        !/^[A-Za-z0-9_-]{40,800}$/.test(entry.token)
      )
        return null;
      sealed.push({ id: entry.id, token: entry.token });
    }
  }
  return needed.size === 0
    ? {
        v: 1,
        release_sha256: value.release_sha256,
        intent_sha256: value.intent_sha256,
        before_sha256: value.before_sha256,
        nonce: value.nonce,
        placements,
        ...(sealed.length === 0 ? {} : { sealed }),
      }
    : null;
}

/** The complete set of alert routes and any exact deployment committed to in the same record. */
export function readWitnessChannels(body: JsonObject): readonly Channel[] | null {
  if (!ownFields(body, ["channels"], ["channel_deployment"])) return null;
  const channels = readChannelList(body.channels);
  return channels !== null &&
    (body.channel_deployment === undefined || readChannelDeployment(body.channel_deployment, channels) !== null)
    ? channels
    : null;
}

/** A keeper's confirmation address: the notice channel marked `confirm`, else their first notice channel. */
export function confirmationAddress(channels: readonly Channel[], keeper: string): Channel | null {
  const mine = channels.filter((c) => c.role === "notice" && c.keeper_id === keeper);
  return mine.find((c) => c.confirm === true) ?? mine[0] ?? null;
}

function same(a: Channel, b: Channel): boolean {
  return canon(a as unknown as Json) === canon(b as unknown as Json);
}

export type ChannelsJudgement =
  | { readonly ok: true; readonly cls: "loud" | "root" }
  | { readonly ok: false; readonly reason: ChannelsRefusal };

/**
 * The class of replacing `active` with `next`, or why the kernel refuses `next`. `keepers` are the confirmed keepers
 * at the record's position: each needs a notice channel, and a notice channel added now must name one of them.
 */
export function judgeChannels(
  active: readonly Channel[],
  next: readonly Channel[],
  keepers: readonly string[],
): ChannelsJudgement {
  const before = new Map(active.map((c) => [c.channel_id, c]));
  const added = next.filter((c) => !before.has(c.channel_id));
  for (const c of next) {
    if (
      c.role === "notice" &&
      before.get(c.channel_id)?.keeper_id !== c.keeper_id &&
      !keepers.includes(c.keeper_id ?? "")
    )
      return { ok: false, reason: "channels_unknown_keeper" };
  }
  const kept = active.every((c) => {
    const n = next.find((x) => x.channel_id === c.channel_id);
    return n !== undefined && same(c, n);
  });
  const ordered = kept && sameNoticeOrder(active, next);
  // Genesis can leave only the founder's notice. While coverage is incomplete, allow one
  // missing route at a time, without changing any existing channel or confirmation order.
  const hasAlarm = (list: readonly Channel[]) => list.some((c) => c.role === "alarm");
  const first = added[0];
  const repair =
    ordered &&
    added.length === 1 &&
    first !== undefined &&
    ((first.role === "alarm" && !hasAlarm(active)) ||
      (first.role === "notice" && !active.some((c) => c.keeper_id === first.keeper_id)));
  if (!repair && !hasAlarm(next)) return { ok: false, reason: "channels_no_alarm" };
  if (!repair && keepers.some((k) => !next.some((c) => c.keeper_id === k)))
    return { ok: false, reason: "channels_notice_missing" };
  const approved = added.every((c) => c.kind === "email" && c.role === "alarm");
  const louder = ordered && approved;
  return { ok: true, cls: louder ? "loud" : "root" };
}

// Each keeper's notice channels in the same relative order. With none marked `confirm`, the first is the confirmation
// address, so a reorder moves it and takes the root lock.
function sameNoticeOrder(active: readonly Channel[], next: readonly Channel[]): boolean {
  const order = (list: readonly Channel[], k: Channel["keeper_id"]): string =>
    list
      .filter((c) => c.role === "notice" && c.keeper_id === k)
      .map((c) => c.channel_id)
      .join("\n");
  const owners = new Set(active.filter((c) => c.role === "notice").map((c) => c.keeper_id));
  return [...owners].every((k) => order(active, k) === order(next, k));
}
