// The mailed confirmation: the second rendering of a critical Defend act by default.
//
// 1. The words. Four words of the seal list from the first 40 bits of HMAC-SHA-256(confirm_key,
//    "wardensec.confirm.v1" 0x00 ‖ act_hash), act_hash as its 32 bytes, 10 bits a word, high bits first. The key is
//    the KMS HMAC_256 key `alias/wardensec-defend-confirm`, which the verifier names by its ARN (WD_CONFIRM_MAC_ARN,
//    kmsConfirmKey) and never by the alias; it calls `kms:GenerateMac` through the `ConfirmKey` port, the material never leaves KMS, and the key policy lets no other principal compute a MAC
//    (infra/cloudformation/wardensec-defend.yaml ConfirmKey). Nothing is stored: the words are recomputed whenever
//    they are needed, so a broad reader of the state bucket or Secrets Manager learns nothing.
// 2. The mail. One CONFIRM message (echo.ts writes it from the canonical bytes the verifier holds) published to the
//    topic `wardensec-defend-confirm`, never to the pager: that topic's only subscribers are each keeper's
//    confirmation address. What this module returns, and every line it writes, carries no word.
// 3. The confirmation. A `defend.confirm` body signed over SHA-256("WDDC" 0x00 ‖ canonical(body)), stored by the console
//    at `console/defend/confirms/<act_hash>/<credential_id>/<confirm_hash>.json` as `{body, sig}`, confirm_hash the
//    body's tagged hash, so a keeper who mistyped can file again with other words (the console stops at
//    CONFIRM_ATTEMPTS filings per credential; the attempt slots below are the bound). It counts only when the assertion
//    verifies with the kernel's check, the signer is a live keeper whose class meets `key_floor.defend_critical`
//    (frozen only for a renewal), the body names this install and a pending act and that act's `not_after`, it was
//    stored by that `not_after`, and its words equal the recomputed words.
// 4. Attempts. A confirmation whose assertion verified and whose words are wrong takes one compare-and-swap slot
//    `defend/confirm/<act_hash>/<n>.json`, n = 0, 1, 2; the slot holds the confirmation object's SHA-256, so the same
//    object judged on a later sweep is the same attempt. The third voids the act (`confirm_failed`) and raises
//    DEFEND_CONFIRM_FAILED. A confirmation nobody could sign (bad signature, a stranger) is refused without spending a
//    slot, so nobody who can only write the console's prefix can void a keeper's act.
// 5. The channel check. `confirmChannelCheck` compares the topic's subscriptions with each live keeper's sealed
//    confirmation address; anything else is CONFIRM_CHANNEL_UNKNOWN (critical). In a single account the administrator
//    who could subscribe is already above Defend.
// 6. Plans. A response plan's held tranche is confirmed the same way over the plan hash
//    (WDR1): `sendPlanConfirm` mails the held steps in the preview's own words with the plan's seal, and the console
//    files the keeper's `defend.confirm` naming the plan hash where an act's would go, which `judgeConfirm` judges
//    unchanged (the plan hash and an act hash never collide: their tags differ).
//
// Attacker-controlled input never throws here, never becomes a key, and never reaches a line.

import { createHash, timingSafeEqual } from "node:crypto";
import { meetsFloor } from "../authority/kernel/assurance.js";
import { canon } from "../authority/kernel/canon.js";
import { type Now, parseUtcSeconds } from "../authority/kernel/clock.js";
import { type Channel, confirmationAddress } from "../authority/kernel/kinds/witness-channels.js";
import { SEAL_WORDS } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { planConfirmMail } from "../defend/plan-words.js";
import { actHash, CONFIRM_TAG } from "./challenge.js";
import { type MailContext, type PagerTopic, pagerMail, type Signer } from "./echo.js";
import { type AcceptedConfirm, floorFor, type Roster, verifyDefendSig } from "./judge/quorum.js";
import { parseStored, readConfirm } from "./parse.js";
import { planHash } from "./plan/challenge.js";
import type { PlanBody } from "./plan/records.js";
import { readSignature } from "./signed-request.js";
import { DEFEND_PREFIX } from "./store.js";

export const CONFIRM_KEY_ALIAS = "alias/wardensec-defend-confirm";
export const CONFIRM_MAC_ALGORITHM = "HMAC_SHA_256";
export const CONFIRM_TOPIC = "wardensec-defend-confirm";
export const CONFIRM_ATTEMPTS = 3;
export const CONFIRM_REQUESTS_PREFIX = "console/defend/confirms/";
export const CONFIRM_SLOTS_PREFIX = `${DEFEND_PREFIX}confirm/`;
const MAC_DOMAIN = Buffer.from("wardensec.confirm.v1\0", "latin1");

/** The codes this module raises, with their bands. Fixed words only. */
export const CONFIRM_ALARMS = Object.freeze({
  DEFEND_CONFIRM_FAILED: "high",
  CONFIRM_CHANNEL_UNKNOWN: "critical",
} as const);
export type ConfirmAlarm = keyof typeof CONFIRM_ALARMS;

/** What DEFEND_CONFIRM_FAILED mails. */
export const CONFIRM_FAILED_WORDS =
  "Three wrong confirmations. If you typed words from a mail that described a different act, your signing page may be lying.";

/** The closed outcomes of the `confirm` line the echo group counts (latency and failures). */
export const CONFIRM_OUTCOMES = Object.freeze([
  "sent",
  "send_failed",
  "accepted",
  "wrong_words",
  "voided",
  "refused",
] as const);
export type ConfirmOutcome = (typeof CONFIRM_OUTCOMES)[number];

const HEX64 = /^[0-9a-f]{64}$/;
const CREDENTIAL = /^[A-Za-z0-9_-]{16,1366}$/;
const TOPIC_ARN = /^(arn:aws(-[a-z]+)*:sns:[a-z0-9-]+:[0-9]{12}:)wardensec-[a-z0-9-]{1,60}$/;

/** KMS GenerateMac under the confirm key (kmsConfirmKey) with CONFIRM_MAC_ALGORITHM: the MAC's bytes. */
export interface ConfirmKey {
  generateMac(message: Uint8Array): Promise<Uint8Array>;
}

/** The one KMS call the confirm key needs, as the KMS client answers it: the MAC and the key ARN that computed it. */
export interface MacService {
  generateMac(keyId: string, message: Uint8Array): Promise<{ readonly keyId: string; readonly mac: Uint8Array }>;
}

/**
 * The confirm key through KMS, named by its ARN (WD_CONFIRM_MAC_ARN), never its alias: an alias can be moved to a key
 * someone else can also compute with. An answer naming any other key is refused, so the words come only from this key.
 */
export function kmsConfirmKey(kms: MacService, keyArn: string): ConfirmKey {
  if (!/^arn:aws(-[a-z]+)*:kms:[a-z0-9-]+:[0-9]{12}:key\/[0-9a-f-]{36}$/.test(keyArn)) {
    throw new RangeError("the confirm key is named by its key ARN");
  }
  return {
    async generateMac(message) {
      const r = await kms.generateMac(keyArn, message);
      if (r.keyId !== keyArn) throw new Error("the MAC came from another key");
      return r.mac;
    },
  };
}

/** The bytes the MAC covers: the domain, a zero byte, then the act hash's 32 bytes. */
export function macMessage(actHash: string): Uint8Array {
  if (!HEX64.test(actHash)) throw new RangeError("not an action hash");
  return new Uint8Array(Buffer.concat([MAC_DOMAIN, Buffer.from(actHash, "hex")]));
}

/** Four seal words from the MAC's first 40 bits, 10 bits each, high bits first. */
export function wordsOfMac(mac: Uint8Array): readonly string[] {
  if (!(mac instanceof Uint8Array) || mac.length !== 32) throw new RangeError("not an HMAC-SHA-256 value");
  let bits = 0;
  for (let i = 0; i < 5; i += 1) bits = bits * 256 + (mac[i] as number);
  return Object.freeze([3, 2, 1, 0].map((i) => SEAL_WORDS[Math.floor(bits / 2 ** (10 * i)) % 1024] as string));
}

/** The act's confirmation words, recomputed through KMS. Throws when KMS does; the caller sends or judges nothing. */
export async function confirmWords(key: ConfirmKey, actHash: string): Promise<readonly string[]> {
  return wordsOfMac(await key.generateMac(macMessage(actHash)));
}

/** The confirm topic beside the pager topic the template names (same partition, region and account). */
export function confirmTopicArn(pagerTopicArn: string): string {
  const m = TOPIC_ARN.exec(pagerTopicArn);
  if (m === null) throw new RangeError("not a Warden topic");
  return `${m[1]}${CONFIRM_TOPIC}`;
}

/** The directory of one credential's confirmations of one act, both checked. */
export function confirmFilingsDir(actHash: string, credentialId: string): string {
  if (!HEX64.test(actHash) || !CREDENTIAL.test(credentialId)) throw new RangeError("not a confirmation key");
  return `${CONFIRM_REQUESTS_PREFIX}${actHash}/${credentialId}/`;
}

/**
 * Where the console files a confirmation: the act's hash, the signing credential and the confirmation body's hash
 * (challenge.ts confirmHash), all checked. One key per typed set of words, so a retyped confirmation is a new filing
 * and the same one filed twice is the same key.
 */
export function confirmRequestKey(actHash: string, credentialId: string, confirmationHash: string): string {
  if (!HEX64.test(confirmationHash)) throw new RangeError("not a confirmation key");
  return `${confirmFilingsDir(actHash, credentialId)}${confirmationHash}.json`;
}

/** The act's three attempt slots. */
export function confirmAttemptKeys(actHash: string): readonly string[] {
  if (!HEX64.test(actHash)) throw new RangeError("not an action hash");
  return Object.freeze(
    Array.from({ length: CONFIRM_ATTEMPTS }, (_, n) => `${CONFIRM_SLOTS_PREFIX}${actHash}/${n}.json`),
  );
}

/** One line for the echo group: the outcome and, for an accepted confirmation, the time from signature to it. */
export function confirmLine(outcome: ConfirmOutcome, latencyMs?: number): string {
  if (!(CONFIRM_OUTCOMES as readonly string[]).includes(outcome)) throw new RangeError("not a confirm outcome");
  if (latencyMs === undefined) return canon({ kind: "confirm", outcome });
  if (!Number.isSafeInteger(latencyMs) || latencyMs < 0) throw new RangeError("a latency is whole milliseconds");
  return canon({ kind: "confirm", outcome, latency_ms: latencyMs });
}

// ---- sending

export interface SendPorts extends MailContext {
  readonly key: ConfirmKey;
  /** The confirm topic (CONFIRM_TOPIC), never the pager. */
  readonly topic: PagerTopic;
}

export interface SendInput {
  /** The act's canonical bytes, as the verifier holds them. */
  readonly body_c14n: string;
  readonly signers: readonly Signer[];
  /** The act's `not_after`, as the mail's "valid until". */
  readonly valid_until: string;
  readonly signed_ms: number;
  readonly sent_ms: number;
}

export interface SendResult {
  readonly outcome: "sent" | "send_failed";
  readonly line: string;
}

/**
 * Derives the words and publishes the CONFIRM mail to the confirm topic. Never throws into the sweep: a KMS or SNS
 * failure, or a body echo.ts cannot word, is `send_failed`, and the act waits for its next sweep or its `not_after`.
 */
export async function sendConfirm(ports: SendPorts, input: SendInput): Promise<SendResult> {
  const failed: SendResult = Object.freeze({ outcome: "send_failed", line: confirmLine("send_failed") });
  try {
    const words = await confirmWords(ports.key, actHash(input.body_c14n));
    const mail = pagerMail(
      {
        kind: "confirm",
        body_c14n: input.body_c14n,
        signers: input.signers,
        words,
        valid_until: input.valid_until,
      },
      ports,
    );
    await ports.topic.publish(mail.subject, mail.text);
    return Object.freeze({ outcome: "sent", line: confirmLine("sent") });
  } catch {
    return failed;
  }
}

// ---- judging

/** A pending act a confirmation may name, as the verifier's own verdicts hold it. */
export interface PendingAct {
  readonly act_hash: string;
  readonly not_after_ms: number;
  /** The act request's S3 LastModified: the start of the confirmation latency. */
  readonly signed_ms: number;
  /** The act renews a live one: a frozen key may confirm it (D11). */
  readonly renew: boolean;
}

/** The attempt slots: write-once puts and reads, by key. */
export interface AttemptStore {
  putIfAbsent(key: string, body: string): Promise<boolean>;
  get(key: string): Promise<string | null>;
}

export interface ConfirmContext {
  /** The confirmation object's bytes, as stored. */
  readonly stored: string;
  /** Its S3 LastModified. */
  readonly last_modified_ms: number;
  readonly now: Now;
  readonly env: { readonly instance_id: string; readonly hub_account_id: string };
  readonly roster: Roster;
  /** The pending act with this hash (pending_quorum or held, not decided, not voided), or null. */
  readonly pending: (actHash: string) => PendingAct | null;
  readonly key: ConfirmKey;
  readonly attempts: AttemptStore;
}

export const CONFIRM_REFUSALS = Object.freeze([
  "schema",
  "unknown_act",
  "expired",
  "not_keeper",
  "frozen",
  "signature",
  "key_class_changed",
  "counter_regression",
] as const);
export type ConfirmRefusal = (typeof CONFIRM_REFUSALS)[number];

export type ConfirmVerdict =
  | {
      readonly outcome: "accepted";
      readonly act_hash: string;
      readonly confirm: AcceptedConfirm;
      readonly counter: number;
      readonly line: string;
    }
  | { readonly outcome: "refused"; readonly why: ConfirmRefusal; readonly line: string }
  | { readonly outcome: "wrong_words"; readonly act_hash: string; readonly attempt: number; readonly line: string }
  | {
      readonly outcome: "voided";
      readonly act_hash: string;
      readonly why: "confirm_failed";
      readonly alarm: "DEFEND_CONFIRM_FAILED";
      readonly line: string;
    }
  /** The attempt store could not be read or written: nothing counted, judged again next sweep. */
  | { readonly outcome: "retry"; readonly act_hash: string; readonly line: null };

type Obj = { readonly [key: string]: Json };

function refused(why: ConfirmRefusal): ConfirmVerdict {
  return Object.freeze({ outcome: "refused", why, line: confirmLine("refused") });
}

function readStoredConfirm(v: Json, path: string): Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new TypeError(path);
  const o = v as Obj;
  const keys = Object.keys(o).sort();
  if (keys.length !== 2 || keys[0] !== "body" || keys[1] !== "sig") throw new TypeError(path);
  readConfirm(o.body, `${path}.body`, SEAL_WORDS);
  const sig = readSignature(o.sig, `${path}.sig`);
  if (sig.kind !== "webauthn") throw new TypeError(`${path}.sig.kind`);
  return o;
}

function sameWords(a: readonly string[], b: readonly string[]): boolean {
  const x = Buffer.from(a.join(" "), "utf8");
  const y = Buffer.from(b.join(" "), "utf8");
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Takes the next attempt slot, or finds the one this same object took on an earlier sweep. */
async function attempt(store: AttemptStore, actHash: string, mark: string): Promise<number | "full" | "failed"> {
  try {
    for (const [n, key] of confirmAttemptKeys(actHash).entries()) {
      if ((await store.putIfAbsent(key, mark)) === true) return n + 1;
      if ((await store.get(key)) === mark) return n + 1;
    }
    return "full";
  } catch {
    return "failed";
  }
}

/** Judges one stored confirmation. Never throws for attacker-controlled input. */
export async function judgeConfirm(c: ConfirmContext): Promise<ConfirmVerdict> {
  let parsed: ReturnType<typeof parseStored>;
  try {
    parsed = parseStored(c.stored, readStoredConfirm, "confirmation");
  } catch {
    return refused("schema");
  }
  if (!parsed.ok) return refused("schema");
  const body = parsed.value.body as Obj;
  const sig = parsed.value.sig as Obj;
  if (body.hub_account !== c.env.hub_account_id || body.instance !== c.env.instance_id) return refused("schema");
  const hash = body.act_hash as string;
  const act = c.pending(hash);
  if (act === null || act.act_hash !== hash) return refused("unknown_act");
  if (parseUtcSeconds(body.not_after as string) !== act.not_after_ms) return refused("schema");
  if (c.last_modified_ms > act.not_after_ms || c.now.early > act.not_after_ms) return refused("expired");

  // The signer: a credential of a confirmed keeper, live (frozen only for a renewal), at the critical floor.
  const floor = floorFor("critical", c.roster.read);
  const placed = c.roster.keepers.flatMap((k) =>
    k.credentials.filter((x) => x.credential_id === sig.credential_id).map((cred) => ({ keeper: k, cred })),
  );
  if (placed.length !== 1) return refused("not_keeper");
  const { keeper, cred } = placed[0] as (typeof placed)[number];
  if (keeper.state !== "confirmed") return refused("not_keeper");
  if (cred.state === "revoked" || cred.state === "distrusted") return refused("not_keeper");
  if (cred.state === "frozen" && !act.renew) return refused("frozen");
  if (!meetsFloor(cred.key_class, floor)) return refused("not_keeper");
  // A confirmation body has no drafting time, so a counter that does not advance is refused as `signature`, never
  // named a clone.
  const v = verifyDefendSig(
    { tag: CONFIRM_TAG, body_c14n: canon(body), created_ms: 0, last_modified_ms: c.last_modified_ms },
    sig,
    cred,
    c.roster,
  );
  if (!v.ok) return refused(v.why);

  let words: readonly string[];
  try {
    words = await confirmWords(c.key, hash);
  } catch {
    return Object.freeze({ outcome: "retry", act_hash: hash, line: null });
  }
  if (sameWords(body.words as readonly string[], words)) {
    const latency = Math.max(0, c.last_modified_ms - act.signed_ms);
    return Object.freeze({
      outcome: "accepted",
      act_hash: hash,
      confirm: Object.freeze({
        keeper_id: keeper.keeper_id,
        credential_id: cred.credential_id,
        at_ms: c.last_modified_ms,
      }),
      counter: v.counter,
      line: confirmLine("accepted", latency),
    });
  }
  const mark = canon({ v: 1, confirmation_sha256: createHash("sha256").update(c.stored, "utf8").digest("hex") });
  const n = await attempt(c.attempts, hash, mark);
  if (n === "failed") return Object.freeze({ outcome: "retry", act_hash: hash, line: null });
  if (n === "full" || n >= CONFIRM_ATTEMPTS) {
    return Object.freeze({
      outcome: "voided",
      act_hash: hash,
      why: "confirm_failed",
      alarm: "DEFEND_CONFIRM_FAILED",
      line: confirmLine("voided"),
    });
  }
  return Object.freeze({ outcome: "wrong_words", act_hash: hash, attempt: n, line: confirmLine("wrong_words") });
}

// ---- the channel check

/** One subscription of the confirm topic, as the Witness reads it: the endpoint only by its sealed fingerprint. */
export interface ConfirmSubscription {
  readonly protocol: string;
  readonly endpoint_fp: string;
  /** `ConfirmationWasAuthenticated`: the subscription can be removed only by an authenticated unsubscribe. */
  readonly authenticated: boolean;
}

/**
 * Every subscription must be an authenticated e-mail subscription to a live keeper's confirmation address (the
 * `confirm: true` notice channel, else that keeper's first). Anything else could read confirmation words.
 */
export function confirmChannelCheck(
  channels: readonly Channel[],
  liveKeepers: readonly string[],
  subscriptions: readonly ConfirmSubscription[],
): { readonly alarm: "CONFIRM_CHANNEL_UNKNOWN" | null; readonly unknown: number } {
  const known = new Set<string>();
  for (const k of liveKeepers) {
    const a = confirmationAddress(channels, k);
    if (a !== null && a.kind === "email") known.add(a.fp);
  }
  const unknown = subscriptions.filter(
    (s) => s.protocol !== "email" || s.authenticated !== true || !known.has(s.endpoint_fp),
  ).length;
  return Object.freeze({ alarm: unknown > 0 ? "CONFIRM_CHANNEL_UNKNOWN" : null, unknown });
}

// ---- a response plan's held tranche

export interface PlanSendInput {
  /** The plan body as the verifier holds it. */
  readonly plan: PlanBody;
  readonly signers: readonly Signer[];
}

/**
 * Derives the words for the plan hash and publishes the CONFIRM mail to the confirm topic. The hash is the verifier's
 * own, from the plan's canonical bytes (WDR1), so the words a keeper types name this plan and no act. Never throws
 * into the sweep.
 */
export async function sendPlanConfirm(ports: SendPorts, input: PlanSendInput): Promise<SendResult> {
  const failed: SendResult = Object.freeze({ outcome: "send_failed", line: confirmLine("send_failed") });
  try {
    const hash = planHash(canon(input.plan));
    const words = await confirmWords(ports.key, hash);
    const mail = planConfirmMail(input.plan, hash, words, input.signers, ports.genesis_hash);
    await ports.topic.publish(mail.subject, mail.text);
    return Object.freeze({ outcome: "sent", line: confirmLine("sent") });
  } catch {
    return failed;
  }
}
