import { createHash, randomBytes } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { channelFingerprint, genesisChannels, normaliseAddress } from "../../authority/kernel/genesis.js";
import { isObject } from "../../authority/kernel/kinds/read.js";
import type { StagedSecret } from "../../authority/kernel/kinds/secret-stage.js";
import {
  type Channel,
  type ChannelRole,
  type ChannelsRefusal,
  confirmationAddress,
  judgeChannels,
  readChannelList,
} from "../../authority/kernel/kinds/witness-channels.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { type ChannelSeal, proveSeal, sealText } from "../../notary/opening.js";
import { checkSlackWebhookUrl, SLACK_WEBHOOK_HOST } from "../../notify/slack-webhook.js";
import { checkWebhookUrl } from "../../witness/courier/webhook.js";

//  (and 6): the bodies Settings › Alerts drafts. A channel is a `witness.channels` entry recorded
// by its fingerprint. Webhook values use `secret.stage`. The classes are AM1 4.2 and 6.2,
// and they are the kernel's (kinds/witness-channels.ts judgeChannels), never the form's:
//   - adding a Pager email is loud;
//   - adding a webhook or notice, changing a confirmation address and removing any channel are root with the
//     widening-row lock (1 hour with two approvers, 24 hours with one), and the Witness mails the old address and the
//     owner address for the whole wait;
//   - re-staging the address behind an existing channel is a remove plus an add (a new channel id), so it is root too:
//     a channel's address never changes under its id;
//   - staging a webhook address or signing key is `secret.stage`, access with the 1-hour solo lock (at once with two). Staging adds no channel.
//
// What the person typed never reaches a body. An e-mail channel's body holds `fp = channelFingerprint(id, nonce,
// address)`; a webhook address or a staged value is held by its sha256. The address or value travels sealed beside the
// signer link (the door seal, door-seal.ts), and comes back only to be proved against that body (`proveSeal`) before the
// notary stores it for the gate. Nothing here shows a staged value back, and nothing here sends: Send test is a run
// request the push step answers (`sendTestChannel`), so the console never posts to a URL somebody pasted.
//
// The input is a posted form, attacker-controlled. Nothing here throws, and a refusal is one closed word.

export { type ChannelSeal, proveSeal, sealText };

export const CHANNEL_FORM_FIELD = "channel_form";
export const CHANNEL_FORM_OPS = Object.freeze([
  "add_email",
  "add_slack",
  "add_webhook",
  "remove",
  "restage",
  "confirm",
  "stage",
] as const);
export type ChannelFormOp = (typeof CHANNEL_FORM_OPS)[number];

/** The closed words a channel form is refused with; each page sentence is keyed by one. */
export const CHANNEL_FORM_REFUSALS = Object.freeze([
  "bad_form",
  "no_choice",
  "remove_or_replace",
  "confirm_or_replace",
  "no_channels",
  "bad_address",
  "bad_role",
  "bad_keeper",
  "not_staged",
  "no_signing_key",
  "in_use",
  "unknown_channel",
  "owner_fixed",
  "not_notice",
  "bad_value",
  "slack_workflow",
  "full",
  ...(["channels_no_alarm", "channels_notice_missing", "channels_unknown_keeper"] as const satisfies ChannelsRefusal[]),
] as const);
export type ChannelFormRefusal = (typeof CHANNEL_FORM_REFUSALS)[number];

/** How long a drafted change waits before it takes effect, by its class: the solo lock. */
export type ChannelWait = "none" | "1h" | "24h" | "72h";

/** What one form does to one address, for the review to say in open text before anybody signs. */
export interface ChannelChange {
  readonly op: "add" | "replace" | "remove" | "confirm";
  /** The entry as it is signed now, or the one that is added. */
  readonly channel: Pick<Channel, "channel_id" | "role" | "kind" | "format">;
  /** What takes its place: the typed e-mail address, or the end of a staged address's fingerprint. */
  readonly address: string | null;
  /** The approver whose notices it gets. */
  readonly person: string | null;
  /** Defend's confirmation words go to it. */
  readonly confirm: boolean;
  /** The other addresses with the same name, by id: with any, the review says which one this is. */
  readonly namesakes: readonly string[];
  /** The other addresses of its role, by kind, once the change is in effect. */
  readonly left: { readonly email: number; readonly webhook: number };
}

export interface ChannelDraft {
  readonly kind: "witness.channels" | "secret.stage";
  readonly cls: "loud" | "root" | "access";
  /** The kind's own fields, canonical JSON. */
  readonly fields: string;
  readonly wait: ChannelWait;
  /** Root: the Witness mails the old address and the owner address for the whole wait. */
  readonly mails_old_and_owner: boolean;
  /** The host visible at drafting time and whether the initial egress list already carries it. */
  readonly egress: { readonly host: string; readonly missing: boolean } | null;
  readonly seal: ChannelSeal | null;
  /** Null for a staged value: staging changes no address. */
  readonly change: ChannelChange | null;
}

export type ChannelFormOutcome =
  | { readonly ok: true; readonly draft: ChannelDraft }
  | { readonly ok: false; readonly refusal: ChannelFormRefusal };

/** Whether this posted form is a Settings › Alerts channel form. */
export function isChannelForm(kind: string, form: URLSearchParams | null): form is URLSearchParams {
  return form?.has(CHANNEL_FORM_FIELD) === true && (kind === "witness.channels" || kind === "secret.stage");
}

const no = (refusal: ChannelFormRefusal): ChannelFormOutcome => ({ ok: false, refusal });
const sha256 = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");
const KEEPER = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;
const CHANNEL_ID = /^C-[0-9a-f]{8}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
// A signing key as the push step will hold it: printable ASCII, 32 to 256 characters, no space.
const SIGNING_KEY = /^[\x21-\x7e]{32,256}$/;
const MAX_CHANNELS = 32;

export interface ChannelRandom {
  /** 4 random bytes, as 8 lowercase hex characters. */
  readonly channelId: () => string;
  /** 16 random bytes, as 32 lowercase hex characters. */
  readonly nonce: () => string;
  /** The staged value's id. */
  readonly valueId: () => string;
}

export const CHANNEL_RANDOM: ChannelRandom = {
  channelId: () => randomBytes(4).toString("hex"),
  nonce: () => randomBytes(16).toString("hex"),
  valueId: () => `v_${randomBytes(18).toString("base64url")}`,
};

/** One value of a single-valued field, or null when it is absent or repeated. */
function one(form: URLSearchParams, name: string): string | null {
  const all = form.getAll(name);
  return all.length === 1 ? (all[0] as string) : null;
}

function confirmedKeepers(state: FoldState): string[] {
  return state.roster.keepers.filter((k) => k.state === "confirmed").map((k) => k.keeper_id);
}

/** The owner address: the founder's confirmation channel genesis sealed. Shown fixed; changed only by regenesis. */
export function ownerChannel(state: FoldState): Channel | null {
  const sealed = state.genesis == null ? null : genesisChannels(state.genesis);
  if (sealed === null) return null;
  const founder = sealed.find((c) => c.role === "notice")?.keeper_id ?? null;
  return founder === null ? null : confirmationAddress(sealed, founder);
}

/** The effective set, or null when the ledger holds none. */
function active(state: FoldState): readonly Channel[] | null {
  return state.witness_records.channels;
}

// The stage schema has one address kind. Tag new opaque IDs for display only. Older addresses
// remain selectable by fingerprint, and the signed channel still determines delivery.
export function addressFormat(valueId: string): "chat" | "json" | undefined {
  return valueId.startsWith("chat_") ? "chat" : valueId.startsWith("json_") ? "json" : undefined;
}

const MAX_DATED = 100;

/**
 * When each address Warden sends to was added, by its channel id. The ledger never holds the address itself, so the day
 * is what tells two alarm addresses apart. `body` reads a signed record; one it cannot read dates nothing.
 */
export async function channelsAdded(
  state: FoldState,
  body: ((body_sha256: string) => Promise<string | null>) | undefined,
): Promise<ReadonlyMap<string, number>> {
  const out = new Map<string, number>();
  const setup = state.genesis == null ? null : genesisChannels(state.genesis);
  const setupAt = state.install?.genesis_lm;
  if (setupAt !== undefined) for (const c of setup ?? []) out.set(c.channel_id, setupAt);
  const signed = state.decisions.filter((d) => d.kind === "witness.channels" && d.status === "applied");
  for (const d of signed.sort((a, b) => (a.effective_at ?? a.lm) - (b.effective_at ?? b.lm)).slice(0, MAX_DATED)) {
    const text = await body?.(d.body_sha256).catch(() => null);
    const read = text == null ? null : parseStrict(text);
    const list = read?.ok === true && isObject(read.value) ? readChannelList(read.value.channels) : null;
    for (const c of list ?? []) if (!out.has(c.channel_id)) out.set(c.channel_id, d.effective_at ?? d.lm);
  }
  return out;
}

/** How a staged address is named: it is never shown back, only the end of its fingerprint. */
export function fingerprintEnd(fingerprint: string): string {
  return `…${fingerprint.slice(-8)}`;
}

/** Every applied stage of one secret, newest first. */
function stagesOf(state: FoldState, secret: StagedSecret) {
  return state.secret_records.stages.filter((s) => s.secret === secret).reverse();
}

function freshId(set: readonly Channel[], random: ChannelRandom): string | null {
  for (let i = 0; i < 4; i++) {
    const id = `C-${random.channelId()}`;
    if (CHANNEL_ID.test(id) && !set.some((c) => c.channel_id === id)) return id;
  }
  return null;
}

/** The body of a channel as the kernel reads it: absent optional fields stay absent. */
function entry(c: Channel): Record<string, Json> {
  return {
    channel_id: c.channel_id,
    role: c.role,
    kind: c.kind,
    fp: c.fp,
    ...(c.format === null ? {} : { format: c.format }),
    ...(c.events === null ? {} : { events: [...c.events] }),
    ...(c.keeper_id === null ? {} : { keeper_id: c.keeper_id }),
    ...(c.confirm === true ? { confirm: true } : {}),
  };
}

/** The class of replacing the effective set with `next`, from the kernel, with the draft that carries it. */
function channelsDraft(
  state: FoldState,
  before: readonly Channel[],
  next: readonly Record<string, Json>[],
  extra: Pick<ChannelDraft, "egress" | "seal"> & { readonly change: ChannelChange },
): ChannelFormOutcome {
  if (next.length > MAX_CHANNELS) return no("full");
  const read = readChannelList(next as unknown as Json);
  if (read === null) return no("bad_form");
  const j = judgeChannels(before, read, confirmedKeepers(state));
  if (!j.ok) return no(j.reason);
  return {
    ok: true,
    draft: {
      kind: "witness.channels",
      cls: j.cls,
      fields: canon({ channels: next as unknown as Json }),
      wait: j.cls === "root" ? "24h" : "none",
      mails_old_and_owner: j.cls === "root",
      ...extra,
    },
  };
}

/** The other addresses that get what this one gets: the same role, and for notices the same approver. */
const peersOf = (set: readonly Channel[], c: Pick<Channel, "channel_id" | "role" | "keeper_id">) =>
  set.filter((x) => x.channel_id !== c.channel_id && x.role === c.role && x.keeper_id === c.keeper_id);

/** The other addresses that a page calls by the same name as this one, by id. */
export function namesakes(
  set: readonly Channel[],
  c: Pick<Channel, "channel_id" | "role" | "kind" | "format" | "keeper_id">,
): readonly string[] {
  return peersOf(set, c)
    .filter((x) => x.kind === c.kind && x.format === c.format)
    .map((x) => x.channel_id);
}

/** The facts of one change to one entry, counted on the set as it is signed now. */
function changeOf(
  state: FoldState,
  set: readonly Channel[],
  op: ChannelChange["op"],
  channel: ChannelChange["channel"] & Pick<Channel, "keeper_id">,
  address: string | null,
  confirm = false,
): ChannelChange {
  const peers = peersOf(set, channel);
  const count = (kind: Channel["kind"]) => peers.filter((c) => c.kind === kind).length;
  return {
    op,
    channel,
    address,
    person: state.roster.keepers.find((k) => k.keeper_id === channel.keeper_id)?.display ?? channel.keeper_id,
    confirm,
    namesakes: namesakes(set, channel),
    left: { email: count("email"), webhook: count("webhook") },
  };
}

function egressFor(state: FoldState, host: string): ChannelDraft["egress"] {
  return { host, missing: !(state.genesis?.egress ?? []).includes(host) };
}

function roleOf(v: string | null, allowed: readonly ChannelRole[]): ChannelRole | null {
  return v !== null && (allowed as readonly string[]).includes(v) ? (v as ChannelRole) : null;
}

/** A new e-mail channel: alarm, report, or one keeper's notice address (the confirmation one when ticked). */
function addEmail(state: FoldState, set: readonly Channel[], form: URLSearchParams, r: ChannelRandom) {
  const role = roleOf(one(form, "role"), ["alarm", "notice", "report"]);
  if (role === null) return no("bad_role");
  const address = normaliseAddress(one(form, "address"));
  if (address === null) return no("bad_address");
  const id = freshId(set, r);
  if (id === null) return no("full");
  const nonce = r.nonce();
  const fp = channelFingerprint(id, nonce, address);
  if (set.some((c) => c.fp === fp)) return no("in_use");
  let keeper: string | null = null;
  const confirm = one(form, "confirm") === "on";
  // A tick is a thing the person asked for: it is never dropped without a word.
  if (confirm && role !== "notice") return no("not_notice");
  if (role === "notice") {
    keeper = one(form, "keeper");
    if (keeper === null || !KEEPER.test(keeper)) return no("bad_keeper");
  }
  const added: Record<string, Json> = {
    channel_id: id,
    role,
    kind: "email",
    fp,
    ...(keeper === null ? {} : { keeper_id: keeper }),
    ...(confirm ? { confirm: true } : {}),
  };
  // A new confirmation address takes the mark from the keeper's old one.
  const kept = set.map((c) => (confirm && c.keeper_id === keeper ? entry({ ...c, confirm: undefined }) : entry(c)));
  return channelsDraft(state, set, [...kept, added], {
    egress: null,
    seal: { v: 1, openings: [{ channel_id: id, nonce, address }] },
    change: changeOf(
      state,
      set,
      "add",
      { channel_id: id, role, kind: "email", format: null, keeper_id: keeper },
      address,
      confirm,
    ),
  });
}

/**
 * A new webhook channel, from a staged address no channel uses yet. Slack takes `chat`; a signed webhook takes `json`
 * and needs a signing key staged. Webhooks never carry notices (the kernel refuses them): a shared room would read
 * confirmation words.
 */
function addWebhook(
  state: FoldState,
  set: readonly Channel[],
  form: URLSearchParams,
  format: "chat" | "json",
  r: ChannelRandom,
) {
  const role = roleOf(one(form, "role"), ["alarm", "report"]);
  if (role === null) return no("bad_role");
  const fp = one(form, "fp");
  if (fp === null || !SHA256_HEX.test(fp)) return no("bad_form");
  if (!stagesOf(state, "notify_address").some((s) => s.fingerprint === fp)) return no("not_staged");
  if (set.some((c) => c.fp === fp)) return no("in_use");
  if (format === "json" && stagesOf(state, "webhook_signing_key").length === 0) return no("no_signing_key");
  const id = freshId(set, r);
  if (id === null) return no("full");
  const added: Record<string, Json> = { channel_id: id, role, kind: "webhook", fp, format };
  return channelsDraft(state, set, [...set.map(entry), added], {
    egress: format === "chat" ? egressFor(state, SLACK_WEBHOOK_HOST) : null,
    seal: null,
    change: changeOf(
      state,
      set,
      "add",
      { channel_id: id, role, kind: "webhook", format, keeper_id: null },
      fingerprintEnd(fp),
    ),
  });
}

function findChannel(set: readonly Channel[], form: URLSearchParams): Channel | null {
  const id = one(form, "channel_id");
  return id === null ? null : (set.find((c) => c.channel_id === id) ?? null);
}

/**
 * The address behind an existing channel, re-staged: the old channel is removed and a new one, with a new id, takes
 * its place in the list with everything else the same. Root with the widening-row lock, mailed to the old address.
 */
function restage(state: FoldState, set: readonly Channel[], form: URLSearchParams, r: ChannelRandom) {
  const old = findChannel(set, form);
  if (old === null) return no("unknown_channel");
  if (old.channel_id === ownerChannel(state)?.channel_id) return no("owner_fixed");
  const id = freshId(set, r);
  if (id === null) return no("full");
  let fp: string;
  let shown: string;
  let seal: ChannelSeal | null = null;
  if (old.kind === "email") {
    const address = normaliseAddress(one(form, "address"));
    if (address === null) return no("bad_address");
    const nonce = r.nonce();
    fp = channelFingerprint(id, nonce, address);
    shown = address;
    seal = { v: 1, openings: [{ channel_id: id, nonce, address }] };
  } else {
    const staged = one(form, "fp");
    if (staged === null || !SHA256_HEX.test(staged)) return no("bad_form");
    if (!stagesOf(state, "notify_address").some((s) => s.fingerprint === staged)) return no("not_staged");
    fp = staged;
    shown = fingerprintEnd(staged);
  }
  if (set.some((c) => c.fp === fp)) return no("in_use");
  const next = set.map((c) => (c.channel_id === old.channel_id ? entry({ ...c, channel_id: id, fp }) : entry(c)));
  return channelsDraft(state, set, next, { egress: null, seal, change: changeOf(state, set, "replace", old, shown) });
}

/** A new address was typed or chosen beside another choice: the person is asked, and what they typed is never dropped. */
const typedAnother = (form: URLSearchParams): boolean => (one(form, "address") ?? "").trim() !== "";

/** Removing a channel: root with the widening-row lock. The owner address is fixed here. */
function remove(state: FoldState, set: readonly Channel[], form: URLSearchParams) {
  const old = findChannel(set, form);
  if (old === null) return no("unknown_channel");
  if (old.channel_id === ownerChannel(state)?.channel_id) return no("owner_fixed");
  if (typedAnother(form)) return no("remove_or_replace");
  return channelsDraft(state, set, set.filter((c) => c.channel_id !== old.channel_id).map(entry), {
    egress: null,
    seal: null,
    change: changeOf(state, set, "remove", old, null),
  });
}

/** Making one of a keeper's notice addresses their confirmation address: root with the widening-row lock. */
function confirm(state: FoldState, set: readonly Channel[], form: URLSearchParams) {
  const chosen = findChannel(set, form);
  if (chosen === null) return no("unknown_channel");
  if (chosen.role !== "notice") return no("not_notice");
  const keeper = chosen.keeper_id;
  const owner = ownerChannel(state);
  if (owner !== null && keeper === owner.keeper_id && chosen.channel_id !== owner.channel_id) return no("owner_fixed");
  if (typedAnother(form)) return no("confirm_or_replace");
  const next = set.map((c) =>
    c.keeper_id !== keeper || c.role !== "notice"
      ? entry(c)
      : entry({ ...c, confirm: c.channel_id === chosen.channel_id ? true : undefined }),
  );
  return channelsDraft(state, set, next, {
    egress: null,
    seal: null,
    change: changeOf(state, set, "confirm", chosen, null, true),
  });
}

/**
 * Staging the value behind a webhook: a Slack incoming-webhook URL or a signed webhook's URL (`notify_address`), or a
 * signing key. The body holds the value's sha256 and an id; the value travels sealed and is never shown back.
 */
function stage(state: FoldState, form: URLSearchParams, r: ChannelRandom): ChannelFormOutcome {
  const secret = one(form, "secret");
  const value = one(form, "value");
  if (value === null) return no("bad_value");
  let egress: ChannelDraft["egress"] = null;
  if (secret === "notify_address") {
    const slack = one(form, "format") === "chat";
    const check = slack ? checkSlackWebhookUrl(value) : checkWebhookUrl(value);
    if (!check.ok) return no(slack && check.why === "workflow" ? "slack_workflow" : "bad_value");
    egress = egressFor(state, check.url.hostname);
  } else if (secret === "webhook_signing_key") {
    if (!SIGNING_KEY.test(value)) return no("bad_value");
  } else {
    return no("bad_form");
  }
  const prefix = secret === "notify_address" ? (one(form, "format") === "chat" ? "chat_" : "json_") : "";
  const fingerprint = sha256(value);
  if (stagesOf(state, secret).some((s) => s.fingerprint === fingerprint)) return no("in_use");
  return {
    ok: true,
    draft: {
      kind: "secret.stage",
      cls: "access",
      fields: canon({ secret, value_id: prefix + r.valueId(), fingerprint }),
      wait: "1h",
      mails_old_and_owner: false,
      egress,
      seal: { v: 1, value },
      change: null,
    },
  };
}

/** The draft one Settings › Alerts form asks for, or why there is none. */
export function channelForm(
  state: FoldState,
  form: URLSearchParams,
  random: ChannelRandom = CHANNEL_RANDOM,
): ChannelFormOutcome {
  // Nothing is chosen for the person, so an address's form can come with no choice at all.
  if (!form.has("op") && form.has("channel_id")) return no("no_choice");
  const op = one(form, "op");
  if (op === null || !(CHANNEL_FORM_OPS as readonly string[]).includes(op)) return no("bad_form");
  if (op === "stage") return stage(state, form, random);
  const set = active(state);
  if (set === null) return no("no_channels");
  switch (op as Exclude<ChannelFormOp, "stage">) {
    case "add_email":
      return addEmail(state, set, form, random);
    case "add_slack":
      return addWebhook(state, set, form, "chat", random);
    case "add_webhook":
      return addWebhook(state, set, form, "json", random);
    case "remove":
      return remove(state, set, form);
    case "restage":
      return restage(state, set, form, random);
    case "confirm":
      return confirm(state, set, form);
  }
}

// ---- Send test ----

export const SEND_TEST_REFUSALS = Object.freeze([
  "unknown_channel",
  "not_effective",
  "not_sendable",
  "not_staged",
  "no_signing_key",
] as const);
export type SendTestRefusal = (typeof SEND_TEST_REFUSALS)[number];

/** A test names an effective webhook. The push step checks the mounted address and signing key again. */
export function sendTestChannel(
  state: FoldState,
  channel_id: string,
): { readonly ok: true; readonly channel: Channel } | { readonly ok: false; readonly refusal: SendTestRefusal } {
  if (!CHANNEL_ID.test(channel_id)) return { ok: false, refusal: "unknown_channel" };
  const c = active(state)?.find((x) => x.channel_id === channel_id);
  if (c === undefined) return { ok: false, refusal: "not_effective" };
  if (c.kind !== "webhook" || c.role === "notice" || (c.format !== "chat" && c.format !== "json")) {
    return { ok: false, refusal: "not_sendable" };
  }
  if (c.format === "json" && stagesOf(state, "webhook_signing_key").length === 0) {
    return { ok: false, refusal: "no_signing_key" };
  }
  if (!stagesOf(state, "notify_address").some((s) => s.fingerprint === c.fp)) {
    return { ok: false, refusal: "not_staged" };
  }
  return { ok: true, channel: c };
}
