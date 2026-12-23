import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { formatUtcSeconds } from "../authority/kernel/clock.js";
import type { Channel } from "../authority/kernel/kinds/witness-channels.js";
import { SEAL_WORDS } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { actHash } from "./challenge.js";
import {
  type AttemptStore,
  CONFIRM_ALARMS,
  CONFIRM_ATTEMPTS,
  CONFIRM_FAILED_WORDS,
  CONFIRM_KEY_ALIAS,
  CONFIRM_OUTCOMES,
  CONFIRM_TOPIC,
  type ConfirmContext,
  type ConfirmKey,
  confirmAttemptKeys,
  confirmChannelCheck,
  confirmFilingsDir,
  confirmLine,
  confirmRequestKey,
  confirmTopicArn,
  confirmWords,
  judgeConfirm,
  kmsConfirmKey,
  macMessage,
  type PendingAct,
  sendConfirm,
  wordsOfMac,
} from "./confirm.js";
import { inputOf } from "./inputs.js";
import { actBody, HUB, INSTANCE, keeper, passkey, roster, signAct, type TestKey, withClass } from "./testing/judge.js";

// The four confirmation words come from a KMS HMAC key the verifier alone may use; the CONFIRM mail goes only to the
// confirm topic, and nothing the verifier returns or logs carries the words; a confirmation counts only when its
// assertion verifies over the WDDC challenge, its signer is a live keeper at the critical floor, it names a pending
// act, and its words equal the recomputed words. Wrong words are counted in three compare-and-swap slots; the third
// voids the act and raises DEFEND_CONFIRM_FAILED.

const S = 1000;
const MIN = 60 * S;
const LM = Date.UTC(2026, 9, 9, 12, 2, 0);
const NOT_AFTER = Date.UTC(2026, 9, 9, 12, 45, 0);
const SECRET = Buffer.from("a test key that stands in for KMS material only");

/** A stand-in for KMS GenerateMac under the confirm key: HMAC-SHA-256 with a test secret, counting its calls. */
function testKey(): ConfirmKey & { calls: Uint8Array[] } {
  const calls: Uint8Array[] = [];
  return {
    calls,
    generateMac(message: Uint8Array): Promise<Uint8Array> {
      calls.push(message);
      return Promise.resolve(new Uint8Array(createHmac("sha256", SECRET).update(message).digest()));
    },
  };
}

function memoryStore(): AttemptStore & { objects: Map<string, string>; fail: boolean } {
  const objects = new Map<string, string>();
  return {
    objects,
    fail: false,
    putIfAbsent(key, body) {
      if (this.fail) return Promise.reject(new Error("store down"));
      if (objects.has(key)) return Promise.resolve(false);
      objects.set(key, body);
      return Promise.resolve(true);
    },
    get(key) {
      if (this.fail) return Promise.reject(new Error("store down"));
      return Promise.resolve(objects.get(key) ?? null);
    },
  };
}

const ACT = withClass(actBody(), "critical");
const ACT_HASH = actHash(canon(ACT));

function pending(o: Partial<PendingAct> = {}): PendingAct {
  return { act_hash: ACT_HASH, not_after_ms: NOT_AFTER, signed_ms: LM, renew: false, ...o };
}

function confirmBody(words: readonly string[], o: Record<string, Json> = {}): Record<string, Json> {
  return {
    v: 1,
    kind: "defend.confirm",
    hub_account: HUB,
    instance: INSTANCE,
    act_hash: ACT_HASH,
    words: [...words],
    not_after: formatUtcSeconds(NOT_AFTER),
    ...o,
  };
}

function stored(k: TestKey, body: Record<string, Json>, opts: Parameters<typeof signAct>[2] = { tag: "WDDC" }): string {
  return canon({ body, sig: signAct(k, canon(body), opts) });
}

const ALICE = passkey("k_alice");
const BOB = passkey("k_bob");
const ROSTER = roster([keeper("k_alice", [ALICE]), keeper("k_bob", [BOB])]);
const two = () => ({ a: ALICE, b: BOB, r: ROSTER });

function cctx(text: string, o: Partial<ConfirmContext> = {}): ConfirmContext {
  return {
    stored: text,
    last_modified_ms: LM + 3 * MIN,
    now: { early: LM + 3 * MIN, late: LM + 3 * MIN + 2 * S },
    env: { instance_id: INSTANCE, hub_account_id: HUB },
    roster: ROSTER,
    pending: (h) => (h === ACT_HASH ? pending() : null),
    key: testKey(),
    attempts: memoryStore(),
    ...o,
  };
}

function rightWords(): Promise<readonly string[]> {
  return confirmWords(testKey(), ACT_HASH);
}

function otherWords(right: readonly string[]): string[] {
  return right.map((w) => SEAL_WORDS[(SEAL_WORDS.indexOf(w) + 1) % SEAL_WORDS.length] as string);
}

describe("the words (6.2 item 2)", () => {
  it("are four seal words from the first 40 bits of the MAC over the tagged act hash", async () => {
    const key = testKey();
    const words = await confirmWords(key, ACT_HASH);
    expect(key.calls).toHaveLength(1);
    const msg = Buffer.from(key.calls[0] as Uint8Array);
    expect(msg.subarray(0, 21).toString("latin1")).toBe("wardensec.confirm.v1\0");
    expect(msg.subarray(21).toString("hex")).toBe(ACT_HASH);
    expect(Buffer.from(macMessage(ACT_HASH)).equals(msg)).toBe(true);
    const mac = createHmac("sha256", SECRET).update(msg).digest();
    const bits = mac.subarray(0, 5).reduce((n, b) => n * 256 + b, 0);
    const want = [3, 2, 1, 0].map((i) => SEAL_WORDS[Math.floor(bits / 2 ** (10 * i)) % 1024]);
    expect(words).toEqual(want);
    expect(wordsOfMac(new Uint8Array(mac))).toEqual(want);
  });

  it("are recomputed, never stored: the same action gives the same words, another act others", async () => {
    const a = await confirmWords(testKey(), ACT_HASH);
    expect(await confirmWords(testKey(), ACT_HASH)).toEqual(a);
    expect(await confirmWords(testKey(), actHash(canon(actBody())))).not.toEqual(a);
  });

  it("refuses a MAC that is not HMAC-SHA-256's 32 bytes and an action hash that is not one", async () => {
    await expect(confirmWords({ generateMac: async () => new Uint8Array(16) }, ACT_HASH)).rejects.toThrow();
    await expect(confirmWords(testKey(), "not-a-hash")).rejects.toThrow();
    expect(() => wordsOfMac(new Uint8Array(31))).toThrow();
  });

  it("asks KMS by the key's ARN, never the alias, and refuses a MAC another key computed", async () => {
    const arn = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
    const asked: string[] = [];
    const kms = (answer: string) => ({
      generateMac: (keyId: string, message: Uint8Array) => {
        asked.push(keyId);
        return Promise.resolve({
          keyId: answer,
          mac: new Uint8Array(createHmac("sha256", SECRET).update(message).digest()),
        });
      },
    });
    const words = await confirmWords(kmsConfirmKey(kms(arn), arn), ACT_HASH);
    expect(words).toEqual(await confirmWords(testKey(), ACT_HASH));
    expect(asked).toEqual([arn]);
    const moved = "arn:aws:kms:eu-west-1:111122223333:key/ffffffff-12ab-34cd-56ef-1234567890ab";
    await expect(confirmWords(kmsConfirmKey(kms(moved), arn), ACT_HASH)).rejects.toThrow(/another key/);
    expect(() => kmsConfirmKey(kms(arn), CONFIRM_KEY_ALIAS)).toThrow();
    expect(() =>
      kmsConfirmKey(kms(arn), "arn:aws:kms:eu-west-1:111122223333:alias/wardensec-defend-confirm"),
    ).toThrow();
  });

  it("name the key and the topic the template creates", () => {
    expect(CONFIRM_KEY_ALIAS).toBe("alias/wardensec-defend-confirm");
    expect(CONFIRM_TOPIC).toBe("wardensec-defend-confirm");
    expect(confirmTopicArn("arn:aws:sns:eu-west-1:111122223333:wardensec-pager")).toBe(
      "arn:aws:sns:eu-west-1:111122223333:wardensec-defend-confirm",
    );
    expect(() => confirmTopicArn("arn:aws:sqs:eu-west-1:111122223333:wardensec-pager")).toThrow();
  });
});

describe("the CONFIRM mail (6.2 item 3)", () => {
  it("goes to the confirm topic only, act first, the words inside the sentence; nothing returned carries them", async () => {
    const sent: { subject: string; message: string }[] = [];
    const topic = { publish: async (subject: string, message: string) => void sent.push({ subject, message }) };
    const out = await sendConfirm(
      { key: testKey(), topic, console_origin: "https://wd.example.test" },
      {
        body_c14n: canon(ACT),
        signers: [{ keeper: "k_01HZY3M5Q8RKT2V9W4X6Y7Z0AB", key_class: "synced" }],
        valid_until: formatUtcSeconds(NOT_AFTER),
        signed_ms: LM,
        sent_ms: LM + 5 * S,
      },
    );
    const words = await rightWords();
    expect(sent).toHaveLength(1);
    const text = sent[0]?.message ?? "";
    expect(sent[0]?.subject).toMatch(/^Critical action signed \(account ending \d{4}\)$/);
    expect(text.startsWith("CONFIRM\nYou signed: ")).toBe(true);
    expect(text).toContain(`In your console, if you meant this action, type: ${words.join(" ")}.`);
    expect(text).toContain("If you did not sign it just now, open your console and press Cancel.");
    expect(text).not.toContain("http");
    expect(out.outcome).toBe("sent");
    expect(JSON.stringify(out)).not.toContain(words.join(" "));
    for (const w of words) expect(out.line).not.toContain(w);
  });

  it("reports a failed publish as send_failed and never throws into the sweep", async () => {
    const topic = {
      publish: () => Promise.reject(new Error("throttled")),
    };
    const out = await sendConfirm(
      { key: testKey(), topic, console_origin: "https://wd.example.test" },
      { body_c14n: canon(ACT), signers: [], valid_until: formatUtcSeconds(NOT_AFTER), signed_ms: LM, sent_ms: LM },
    );
    expect(out.outcome).toBe("send_failed");
    const failingKey = {
      generateMac: (): Promise<Uint8Array> => Promise.reject(new Error("AccessDenied")),
    };
    const sent: string[] = [];
    const ok = { publish: async (_s: string, m: string) => void sent.push(m) };
    const out2 = await sendConfirm(
      { key: failingKey, topic: ok, console_origin: "https://wd.example.test" },
      { body_c14n: canon(ACT), signers: [], valid_until: formatUtcSeconds(NOT_AFTER), signed_ms: LM, sent_ms: LM },
    );
    expect(out2.outcome).toBe("send_failed");
    expect(sent).toEqual([]);
  });
});

describe("judging a confirmation (6.2 items 4 and 5)", () => {
  it("accepts the right words signed over WDDC by a live approver, as that approver's confirmation of the action", async () => {
    const { b } = two();
    const text = stored(b, confirmBody(await rightWords()));
    const v = await judgeConfirm(cctx(text));
    expect(v).toMatchObject({
      outcome: "accepted",
      act_hash: ACT_HASH,
      confirm: { keeper_id: "k_bob", credential_id: b.cred.credential_id, at_ms: LM + 3 * MIN },
    });
    expect(v.line).toBe(canon({ kind: "confirm", outcome: "accepted", latency_ms: 3 * MIN }));
  });

  it("refuses, without counting an attempt, what no approver signed over WDDC for this install and a pending action", async () => {
    const { a, b } = two();
    const words = await rightWords();
    const stranger = passkey("k_mallory");
    const cases: [string, string][] = [
      [stored(b, confirmBody(words), { tag: "WDD1" }), "signature"],
      [stored(b, confirmBody(words), { origin: "https://evil.example.test" }), "signature"],
      [stored(stranger, confirmBody(words)), "not_keeper"],
      [stored(a, confirmBody(words, { hub_account: "444455556666" })), "schema"],
      [stored(a, confirmBody(words, { instance: "other" })), "schema"],
      [stored(a, confirmBody(words, { act_hash: "0".repeat(64) })), "unknown_act"],
      [stored(a, confirmBody(words, { words: ["not", "seal", "list", "words"] })), "schema"],
      [stored(a, confirmBody(words, { not_after: formatUtcSeconds(NOT_AFTER + MIN) })), "schema"],
      ["{}", "schema"],
    ];
    for (const [text, why] of cases) {
      const store = memoryStore();
      const v = await judgeConfirm(cctx(text, { attempts: store }));
      expect(v, why).toMatchObject({ outcome: "refused", why });
      expect(store.objects.size, why).toBe(0);
    }
  });

  it("refuses a confirmation stored after its act's not_after, and a frozen key unless the action is a renewal", async () => {
    const { b } = two();
    const words = await rightWords();
    const late = await judgeConfirm(
      cctx(stored(b, confirmBody(words)), {
        last_modified_ms: NOT_AFTER + S,
        now: { early: NOT_AFTER + S, late: NOT_AFTER + 2 * S },
      }),
    );
    expect(late).toMatchObject({ outcome: "refused", why: "expired" });
    const frozen = passkey("k_bob", { state: "frozen" });
    const r = roster([keeper("k_alice", [passkey("k_alice")]), keeper("k_bob", [frozen])]);
    const text = stored(frozen, confirmBody(words));
    expect(await judgeConfirm(cctx(text, { roster: r }))).toMatchObject({ outcome: "refused", why: "frozen" });
    const renew = (h: string) => (h === ACT_HASH ? pending({ renew: true }) : null);
    expect(await judgeConfirm(cctx(text, { roster: r, pending: renew }))).toMatchObject({ outcome: "accepted" });
  });

  it("refuses a key below the signed defend_critical floor", async () => {
    const synced = passkey("k_bob", { key_class: "synced" });
    const r = roster([keeper("k_alice", [passkey("k_alice")]), keeper("k_bob", [synced])], {
      "assurance.key_floor.defend_critical": "device_bound",
    });
    const v = await judgeConfirm(cctx(stored(synced, confirmBody(await rightWords())), { roster: r }));
    expect(v).toMatchObject({ outcome: "refused", why: "not_keeper" });
  });

  it("counts wrong words in three slots; the third voids the action with DEFEND_CONFIRM_FAILED", async () => {
    const { a, b } = two();
    const wrong = otherWords(await rightWords());
    const store = memoryStore();
    const keys = confirmAttemptKeys(ACT_HASH);
    expect(keys).toEqual([0, 1, 2].map((n) => `defend/confirm/${ACT_HASH}/${n}.json`));
    expect(CONFIRM_ATTEMPTS).toBe(3);
    const first = stored(b, confirmBody(wrong));
    const v1 = await judgeConfirm(cctx(first, { attempts: store }));
    expect(v1).toMatchObject({ outcome: "wrong_words", attempt: 1 });
    // The same object judged again on the next sweep is the same attempt, not a second one.
    expect(await judgeConfirm(cctx(first, { attempts: store }))).toMatchObject({ outcome: "wrong_words", attempt: 1 });
    expect(store.objects.size).toBe(1);
    const v2 = await judgeConfirm(cctx(stored(a, confirmBody(wrong)), { attempts: store }));
    expect(v2).toMatchObject({ outcome: "wrong_words", attempt: 2 });
    const v3 = await judgeConfirm(cctx(stored(b, confirmBody(wrong)), { attempts: store }));
    expect(v3).toMatchObject({
      outcome: "voided",
      act_hash: ACT_HASH,
      why: "confirm_failed",
      alarm: "DEFEND_CONFIRM_FAILED",
    });
    expect(CONFIRM_ALARMS.DEFEND_CONFIRM_FAILED).toBe("high");
    expect(CONFIRM_FAILED_WORDS).toBe(
      "Three wrong confirmations. If you typed words from a mail that described a different act, your signing page may be lying.",
    );
    // A fourth finds every slot taken by others: still void, never a free attempt.
    const v4 = await judgeConfirm(cctx(stored(a, confirmBody(wrong)), { attempts: store }));
    expect(v4).toMatchObject({ outcome: "voided" });
    for (const body of store.objects.values()) for (const w of wrong) expect(body).not.toContain(w);
    // The lines that feed the failure count carry no words.
    for (const v of [v1, v2, v3]) for (const w of wrong) expect(v.line).not.toContain(w);
  });

  it("an unreadable attempt store neither counts nor skips an attempt", async () => {
    const { b } = two();
    const store = memoryStore();
    store.fail = true;
    const wrong = otherWords(await rightWords());
    const v = await judgeConfirm(cctx(stored(b, confirmBody(wrong)), { attempts: store }));
    expect(v).toMatchObject({ outcome: "retry" });
  });

  it("files a confirmation request under the action's hash, the credential and the body's hash, nothing attacker-written", () => {
    const { b } = two();
    const c = "c".repeat(64);
    expect(confirmRequestKey(ACT_HASH, b.cred.credential_id, c)).toBe(
      `console/defend/confirms/${ACT_HASH}/${b.cred.credential_id}/${c}.json`,
    );
    expect(confirmFilingsDir(ACT_HASH, b.cred.credential_id)).toBe(
      `console/defend/confirms/${ACT_HASH}/${b.cred.credential_id}/`,
    );
    expect(inputOf(confirmRequestKey(ACT_HASH, b.cred.credential_id, c))).toBe("confirmations");
    expect(() => confirmRequestKey("x", b.cred.credential_id, c)).toThrow();
    expect(() => confirmRequestKey(ACT_HASH, "../../x", c)).toThrow();
    expect(() => confirmRequestKey(ACT_HASH, b.cred.credential_id, "../x")).toThrow();
  });

  it("writes one closed line per outcome, for the latency and failure counts", () => {
    expect(CONFIRM_OUTCOMES).toEqual(["sent", "send_failed", "accepted", "wrong_words", "voided", "refused"]);
    expect(confirmLine("accepted", 1234)).toBe('{"kind":"confirm","latency_ms":1234,"outcome":"accepted"}');
    expect(confirmLine("voided")).toBe('{"kind":"confirm","outcome":"voided"}');
    expect(() => confirmLine("accepted", -1)).toThrow();
  });
});

describe("CONFIRM_CHANNEL_UNKNOWN (6.3)", () => {
  const ch = (id: string, keeper: string, fp: string, o: Partial<Channel> = {}): Channel => ({
    channel_id: id,
    role: "notice",
    kind: "email",
    fp,
    format: null,
    events: null,
    keeper_id: keeper,
    ...o,
  });
  const FA = "a".repeat(64);
  const FB = "b".repeat(64);
  const FX = "c".repeat(64);
  const channels = [ch("C-1", "k_alice", FA), ch("C-2", "k_bob", FB), ch("C-3", "k_bob", FX)];

  it("is quiet when every subscription is an authenticated e-mail to an approver's confirmation address", () => {
    const subs = [
      { protocol: "email", endpoint_fp: FA, authenticated: true },
      { protocol: "email", endpoint_fp: FB, authenticated: true },
    ];
    expect(confirmChannelCheck(channels, ["k_alice", "k_bob"], subs)).toEqual({ alarm: null, unknown: 0 });
  });

  it("raises it for any other subscriber: a later notice channel, a stranger, a webhook, an unauthenticated one", () => {
    expect(CONFIRM_ALARMS.CONFIRM_CHANNEL_UNKNOWN).toBe("critical");
    for (const sub of [
      { protocol: "email", endpoint_fp: FX, authenticated: true },
      { protocol: "email", endpoint_fp: "d".repeat(64), authenticated: true },
      { protocol: "https", endpoint_fp: FA, authenticated: true },
      { protocol: "email", endpoint_fp: FA, authenticated: false },
    ]) {
      expect(confirmChannelCheck(channels, ["k_alice", "k_bob"], [sub])).toEqual({
        alarm: "CONFIRM_CHANNEL_UNKNOWN",
        unknown: 1,
      });
    }
    // A removed keeper's address is not a confirmation address.
    const subs = [{ protocol: "email", endpoint_fp: FB, authenticated: true }];
    expect(confirmChannelCheck(channels, ["k_alice"], subs).alarm).toBe("CONFIRM_CHANNEL_UNKNOWN");
    // The marked channel wins over the first one.
    const marked = [ch("C-2", "k_bob", FB), ch("C-3", "k_bob", FX, { confirm: true })];
    expect(confirmChannelCheck(marked, ["k_bob"], subs).alarm).toBe("CONFIRM_CHANNEL_UNKNOWN");
  });
});
