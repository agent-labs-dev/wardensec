import { mailInputFor } from "../verifier/steps.js";
// The Defend replay harness: a console-signed act told as what the keepers do and
// when, run through the verifier's own pieces over a fake AWS account, then through the scanner's own audit of Defend.

import { createHmac } from "node:crypto";
import { canon } from "../authority/kernel/canon.js";
import { formatUtcSeconds, parseUtcSeconds } from "../authority/kernel/clock.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { s3Client } from "../awslite/s3.js";
import { iamClient } from "../awslite/svc/iam.js";
import { type AuditResult, evaluateDefendAudit } from "../defend/audit.js";
import { type DefendIntegrity, defendIntegrity } from "../defend/integrity.js";
import { Bucket } from "../testing/__fixtures__/awslite-bucket.js";
import { actHash } from "../verifier/challenge.js";
import { type ConfirmKey, confirmWords, judgeConfirm, sendConfirm } from "../verifier/confirm.js";
import { type Mail, pagerMail } from "../verifier/echo.js";
import { iamHand } from "../verifier/hands/iam.js";
import {
  announceHold,
  type CancelVerdict,
  cancels,
  countedOf,
  type HeldRecord,
  holdGate,
  holdKey,
  holdsPending,
  judgeCancel,
  readHeldRecord,
} from "../verifier/hold.js";
import { type ActContext, judgeAct } from "../verifier/judge/checks.js";
import type { AcceptedConfirm, Roster } from "../verifier/judge/quorum.js";
import { type DefendEntry, Ledger, loadLedger } from "../verifier/ledger.js";
import type { Hands } from "../verifier/reconcile.js";
import { executeAccepted } from "../verifier/reconcile.js";
import { revertDue } from "../verifier/revert.js";
import { sessionPolicyFor } from "../verifier/session-policy.js";
import { DefendStore } from "../verifier/store.js";
import { type Caller, FakeAws } from "../verifier/testing/fake-aws.js";
import {
  actBody,
  HUB,
  INSTANCE,
  keeper,
  passkey,
  request,
  roster,
  signAct,
  type TestKey,
  withClass,
} from "../verifier/testing/judge.js";
import { sessionGate } from "../verifier/testing/session-gate.js";
import type { TrailEvent } from "../verifier/trail-confirm.js";

type Obj = { [k: string]: Json };

export const DEFEND_ACCOUNT = "444455556666";
const IAM_REGION = "us-east-1";
const ACT_ROLE = `arn:aws:iam::${DEFEND_ACCOUNT}:role/Wardensec-Defend-Act`;
const OTHER_ROLE = `arn:aws:iam::${DEFEND_ACCOUNT}:role/ci-runner`;
const DENY_ALL = `arn:aws:iam::${DEFEND_ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAll`;
const ORIGIN = "https://console.wd.example.test";
/** The keepers' ids, in the kernel's alphabet (mail names its signers). */
export const KEEPERS = Object.freeze(["k_01J9ZK4A1B2C3D4E5F6G7H8J9K", "k_01J9ZK4A1B2C3D4E5F6G7H8J9M"] as const);
const MIN = 60_000;

/** One keeper's move, in minutes after the act was filed. */
export interface KeeperMove {
  readonly by: 0 | 1;
  readonly at_min: number;
}

export interface DefendScenario {
  readonly id: string;
  /** What happens, in the words a keeper reads. */
  readonly what: string;
  readonly keepers: 1 | 2;
  readonly cls: "standard" | "critical";
  /** Who signs the act: keeper 0, and keeper 1 too when two sign. */
  readonly signers: readonly (0 | 1)[];
  /** The mailed confirmation: the keeper types the four words and signs. */
  readonly confirm: KeeperMove | null;
  /** A Defend cancel naming the act. */
  readonly cancel: KeeperMove | null;
  /** The sweeps, in minutes after filing. */
  readonly sweeps: readonly number[];
  /** Run on to the box's end and let the revert engine undo the act. */
  readonly revert: boolean;
  /** The attacker's moves on the cloud, for the scanner's audit. */
  readonly forge?: { readonly unledgered?: boolean; readonly spoofed?: boolean; readonly silent?: boolean };
}

export interface DefendReplayResult {
  readonly scenario: string;
  /** Each sweep's judgement: the judge's outcome, and for a held act the gate's word. */
  readonly sweeps: readonly string[];
  /** The ledger's kinds, oldest first (`kind:op` for a call). */
  readonly ledger: readonly string[];
  /** Every mail's first word, in the order sent (pager and confirm topics). */
  readonly mail_texts: readonly string[];
  readonly mails: readonly string[];
  /** The policies attached to the target role right after the act ran (empty when it never ran). */
  readonly attached_live: readonly string[];
  /** The policies attached to the target role at the end. */
  readonly attached: readonly string[];
  /** After each sweep, the held acts still waiting: the tick's `holds_pending`. */
  readonly holds_pending: readonly number[];
  readonly audit: AuditResult;
  readonly integrity: DefendIntegrity;
  readonly act_hash: string;
}

// The confirm key: an HMAC under a key only this harness holds, standing in for KMS GenerateMac.
const CONFIRM_KEY: ConfirmKey = {
  generateMac: (m) => Promise.resolve(new Uint8Array(createHmac("sha256", "wd-replay-confirm-key").update(m).digest())),
};

function cancelBodyFor(hash: string, createdMs: number): Obj {
  return {
    v: 1,
    ctx: "wardensec.defend.v1",
    kind: "defend.cancel",
    instance_id: INSTANCE,
    hub_account_id: HUB,
    created: formatUtcSeconds(Math.floor(createdMs / 1000) * 1000),
    not_after: formatUtcSeconds(Math.floor(createdMs / 1000) * 1000 + 15 * MIN),
    nonce: "UmVwbGF5Q2FuY2VsTm9uY2VB",
    note: "Not me.",
    act_hash: hash,
  };
}

/** Replays one scenario. Deterministic: the same scenario gives the same result. */
export async function replayDefend(s: DefendScenario): Promise<DefendReplayResult> {
  // ---- the keepers, the act, the account
  const keys: TestKey[] = KEEPERS.slice(0, s.keepers).map((k) => passkey(k));
  const r: Roster = roster(keys.map((k) => keeper(k.keeper, [k])));
  const body = s.cls === "critical" ? withClass(actBody(), "critical") : actBody();
  const c14n = canon(body);
  const hash = actHash(c14n);
  const stored = request(
    body,
    s.signers.map((i) => signAct(keys[i] as TestKey, c14n)),
  );
  const created = parseUtcSeconds(String(body.created)) as number;
  const notAfter = parseUtcSeconds(String(body.not_after)) as number;
  const filed = created + MIN;
  const item = ((body.plan as Obj).items as Obj[])[0] as Obj;
  const box = Number(item.time_box_s);

  // Every session is held to the literal session policy the verifier assumes it with: the reads to the item's
  // observe session, each call to its own step's.
  const gate = sessionGate();
  const fake = new FakeAws({ account: DEFEND_ACCOUNT, authorise: gate.authorise });
  fake.addPolicy(DENY_ALL, "{}");
  const role = fake.addRole("ci-deployer");
  const api = (caller: Caller) =>
    iamClient({ region: fake.region, credentials: fake.credentialsFor(caller), transport: fake.transport });
  const policyOf = (r: ReturnType<typeof sessionPolicyFor>): unknown =>
    r.ok ? r.policy : { Version: "2012-10-17", Statement: [] };
  const reader = api({
    name: "observe",
    principal: ACT_ROLE,
    sessionPolicy: policyOf(sessionPolicyFor({ body, item: 0, step: null, mode: "observe" })),
  });
  /** Each call's session policy, by its session's access key id, as transport.ts binds it. */
  const policies = new Map<string, unknown>();
  const stepPolicy = (h: string, draft: Obj, mode: "act" | "revert" | "observe"): unknown => {
    const { item: _i, step: _s, recorded_prior: _p, ...inverse } = draft;
    const step =
      mode === "act"
        ? ((item.binding as Obj).forward as Obj[])[draft.step as number]
        : mode === "observe"
          ? null
          : inverse;
    const intent = entries().find(
      (e) =>
        mode === "revert" &&
        e.kind === "intent" &&
        e.act_hash === h &&
        (e.call as Obj).item === draft.item &&
        (e.call as Obj).step === draft.step,
    );
    return policyOf(
      sessionPolicyFor({ body, item: 0, step: step ?? null, mode, ...(intent === undefined ? {} : { intent }) }),
    );
  };

  let t = filed;
  const clock = { now: () => t };
  const bucket = new Bucket("wd-state");
  const s3 = s3Client({
    region: "eu-west-1",
    credentials: () => ({ accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40) }),
    transport: bucket.transport,
  });
  const store = new DefendStore({ s3, bucket: "wd-state", instance: INSTANCE });
  let sessions = 0;
  const hand = iamHand({
    reader,
    // Each call is signed with its own session's key, so the account records the write under that key.
    writer: (call) => {
      const id = String((call.session as Obj).access_key_id);
      return api({ name: id, principal: ACT_ROLE, sessionPolicy: policies.get(id) });
    },
    now: clock.now,
    sleep: (ms) => {
      t += ms;
      return Promise.resolve();
    },
  });
  const hands: Hands = {
    ...hand,
    session: (h, draft, mode) => {
      sessions += 1;
      const act32 = h.slice(0, 32);
      const id = `ASIA${String(sessions).padStart(16, "0")}`;
      policies.set(id, stepPolicy(h, draft as unknown as Obj, mode));
      return Promise.resolve({
        role_arn: ACT_ROLE,
        session_name: `wd-${mode === "act" ? "a" : mode === "observe" ? "o" : "r"}-${act32}`,
        source_identity: `wd-defend-${act32}`,
        access_key_id: id,
        mode,
        expires: formatUtcSeconds(Math.floor(t / 1000) * 1000 + 15 * MIN),
      });
    },
    trail: () => Promise.resolve("seen"),
  };
  const open = async (): Promise<Ledger> => {
    const loaded = await loadLedger(store);
    if (!loaded.ok) throw new Error(`ledger: ${loaded.reason}`);
    return new Ledger({
      store,
      loaded,
      echo: { putLogEvents: () => Promise.resolve({}) },
      verifier_build: "b".repeat(64),
      authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 },
      now: clock.now,
    });
  };
  const entries = (): Obj[] =>
    bucket.objects
      .filter((x) => x.key.includes("/defend/ledger/"))
      .sort((a, b) => (a.key < b.key ? -1 : 1))
      .map((x) => JSON.parse(x.body.toString("utf8")) as Obj);

  // ---- the topics
  const mails: string[] = [];
  const topic = {
    publish: (_subject: string, text: string) => {
      mails.push(text.split("\n", 1)[0] ?? "");
      return Promise.resolve();
    },
  };
  const mailTexts: string[] = [];
  const send = (m: Mail) => {
    mailTexts.push(m.text);
    return topic.publish(m.subject, m.text);
  };
  const signers = s.signers.map((i) => ({ keeper: KEEPERS[i] as string, key_class: "synced" as const }));

  // ---- the sweeps
  const out: string[] = [];
  const attempts = new Map<string, string>();
  let confirmations: AcceptedConfirm[] = [];
  let mailedConfirm = false;
  let mailedSign = false;
  let decided = false;
  let held: HeldRecord | null = null;
  let accepted: DefendEntry | null = null;
  let attachedLive: string[] = [];

  const refuse = async (why: Parameters<Ledger["append"]>[0]["refusal"]) => {
    const L = await open();
    const res = await L.append({ kind: "refused", act_hash: hash, refusal: why });
    if (!res.ok) throw new Error("refused entry");
    decided = true;
  };

  // What each sweep's tick says of held acts still waiting (metric defend_holds_pending), read after the sweep.
  const holds: number[] = [];
  const pending = () => holdsPending(held === null ? [] : [held], () => decided);
  for (const m of s.sweeps) {
    if (out.length > 0) holds.push(pending());
    t = filed + m * MIN;
    if (decided) {
      out.push("decided");
      continue;
    }
    const now = { early: t, late: t + 2_000 };
    // The confirmation, filed by the console when the keeper typed the words.
    if (s.confirm !== null && m >= s.confirm.at_min && confirmations.length === 0 && mailedConfirm) {
      const k = keys[s.confirm.by] as TestKey;
      const words = await confirmWordsOf(hash);
      const cbody: Obj = {
        v: 1,
        kind: "defend.confirm",
        hub_account: HUB,
        instance: INSTANCE,
        act_hash: hash,
        words,
        not_after: String(body.not_after),
      };
      const v = await judgeConfirm({
        stored: canon({ body: cbody, sig: signAct(k, canon(cbody), { tag: "WDDC" }) }),
        last_modified_ms: filed + s.confirm.at_min * MIN,
        now,
        env: { instance_id: INSTANCE, hub_account_id: HUB },
        roster: r,
        pending: (h) =>
          h === hash ? { act_hash: hash, not_after_ms: notAfter, signed_ms: filed, renew: false } : null,
        key: CONFIRM_KEY,
        attempts: {
          putIfAbsent: (key, b) => {
            if (attempts.has(key)) return Promise.resolve(false);
            attempts.set(key, b);
            return Promise.resolve(true);
          },
          get: (key) => Promise.resolve(attempts.get(key) ?? null),
        },
      });
      if (v.outcome === "accepted") confirmations = [v.confirm];
    }
    // A cancel filed by the console from the keeper's signer.
    const cancelVerdicts: CancelVerdict[] = [];
    if (s.cancel !== null && m >= s.cancel.at_min) {
      const at = filed + s.cancel.at_min * MIN;
      const cb = cancelBodyFor(hash, at - 30_000);
      cancelVerdicts.push(
        judgeCancel({
          stored: canon({ body: cb, sig: signAct(keys[s.cancel.by] as TestKey, canon(cb)) }),
          last_modified_ms: at,
          env: { instance_id: INSTANCE, hub_account_id: HUB },
          roster: r,
          waiting: (h) => h === hash && !decided,
        }),
      );
    }
    const cancelled = cancels(cancelVerdicts, hash);
    const ctx: ActContext = {
      stored,
      last_modified_ms: filed,
      now,
      env: { instance_id: INSTANCE, hub_account_id: HUB },
      license: () => ({ state: "valid", features: ["defend"] }),
      enablement: { state: "enabled", classes: ["standard", "critical"], paused: false },
      replay: { verdict_exists: () => false, decided: () => decided },
      fold: { state: "healthy", tampered: false },
      roster: r,
      confirmations,
      cancelled,
      live_act: null,
      ...(held === null ? (out.length > 0 ? { counted: new Map() } : {}) : { counted: countedOf(held) }),
    };
    const j = judgeAct(ctx);
    if (j.outcome === "refused") {
      out.push(`refused:${j.why}`);
      await refuse(j.why);
      continue;
    }
    if (j.outcome === "pending_quorum") {
      out.push("pending_quorum");
      if (!mailedSign) {
        mailedSign = true;
        await send(pagerMail({ kind: "pending_quorum", body_c14n: c14n, signers }, { console_origin: ORIGIN }));
      }
      if (!mailedConfirm) {
        const sent = await sendConfirm(
          { key: CONFIRM_KEY, topic, console_origin: ORIGIN },
          { body_c14n: c14n, signers, valid_until: String(body.not_after), signed_ms: filed, sent_ms: t },
        );
        mailedConfirm = sent.outcome === "sent";
      }
      continue;
    }
    if (j.outcome === "held") {
      out.push("held");
      if (held === null) {
        const a = await announceHold(
          { store, topic, mail: { console_origin: ORIGIN } },
          { body_c14n: c14n, act_hash: hash, signers: j.signers, until_ms: j.until_ms, hold_s: j.hold_s ?? 0, now },
        );
        if (a.state === "announced") held = a.record;
        if (a.state === "exists") {
          const got = await store.read(holdKey(hash));
          held = got.state === "present" ? readHeldRecord(got.text) : null;
        }
      }
      continue;
    }
    if (j.outcome !== "passed") throw new Error("unreachable");
    // Passed check 8. A solo act that was held must pass the gate too.
    if (j.solo && held !== null) {
      const g = holdGate({ act_hash: hash, record: held, not_after_ms: notAfter, now, cancelled });
      out.push(`passed:${g}`);
      if (g === "wait") continue;
      if (g !== "execute") {
        await refuse(g === "cancelled" ? "cancelled" : "expired");
        continue;
      }
    } else {
      out.push("passed");
    }
    const L = await open();
    const acc = await L.append({
      kind: "accepted",
      act_hash: hash,
      request: JSON.parse(stored) as Obj,
      matches_suggestion: j.matches_suggestion,
      expires_at: formatUtcSeconds(Math.floor(t / 1000) * 1000 + box * 1000),
      t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
    });
    if (!acc.ok) throw new Error("accepted entry");
    accepted = acc.entry;
    decided = true;
    await send(
      pagerMail(
        { kind: "accepted", body_c14n: c14n, signers, box_end: String(acc.entry.expires_at) },
        { console_origin: ORIGIN },
      ),
    );
    await executeAccepted({ ledger: L, hands, now: clock.now, mayStartEffect: () => true }, acc.entry);
    attachedLive = [...role.attached];
    for (const e of entries().filter((row) => row.kind === "read_back_ok" && row.act_hash === hash)) {
      const input = await mailInputFor(e as DefendEntry, entries() as DefendEntry[], { act: async () => null });
      if (input) await send(pagerMail(input, { console_origin: ORIGIN }));
    }
  }

  holds.push(pending());

  // ---- the box's end
  if (s.revert && accepted !== null) {
    t = (parseUtcSeconds(String(accepted.expires_at)) as number) + MIN;
    const rep = await revertDue(
      {
        ledger: await open(),
        hands,
        now: clock.now,
        mayStartEffect: () => true,
        renewalPending: () => Promise.resolve(false),
        foreignWrites: () => Promise.resolve("none"),
      },
      entries() as never,
    );
    if (rep.reverted > 0)
      await send(pagerMail({ kind: "reverted", body_c14n: c14n, signers }, { console_origin: ORIGIN }));
  }

  // ---- the attacker's moves on the cloud
  //
  // The scanner reads two hours after a box that ended (every applied call is then old enough for to require its trail
  // record), or five minutes after the last sweep while an act is still in force.
  const auditAt = t + (s.revert && accepted !== null ? 2 * 60 : 5) * MIN;
  if (s.forge?.unledgered === true) {
    await api({ name: "ASIAROGUEROGUEROGUE1", principal: ACT_ROLE }).attachRolePolicy("ci-deployer", DENY_ALL);
  }
  const seen: TrailEvent[] =
    s.forge?.spoofed === true
      ? [
          trailEvent({
            name: "AttachRolePolicy",
            key: "ASIASPOOFSPOOFSPOOF1",
            issuer: OTHER_ROLE,
            source: `wd-defend-${hash.slice(0, 32)}`,
            at: auditAt - 10 * MIN,
            n: 900,
          }),
        ]
      : [];

  // ---- the scanner's view
  const L = await open();
  const all = entries();
  const lastTick = s.forge?.silent === true ? auditAt - 30 * MIN : auditAt - MIN;
  const audit = evaluateDefendAudit({
    now: auditAt,
    hub_account: HUB,
    iam_region: IAM_REGION,
    accounts: [DEFEND_ACCOUNT],
    enabled: true,
    ledger: { status: "read", value: all },
    trail: [
      {
        account: DEFEND_ACCOUNT,
        region: IAM_REGION,
        read: {
          status: "read",
          value: {
            from: new Date(filed - 60 * MIN).toISOString(),
            to: new Date(auditAt - MIN).toISOString(),
            events: trailOf(fake, all, auditAt),
          },
        },
      },
    ],
    seen,
    tick: { status: "read", value: { last_healthy_at: new Date(lastTick).toISOString() } },
    live: {
      status: "read",
      value: [...L.state.active.values()].map((a) => ({ act12: a.act12, item: a.item, expires_at: a.expires_at })),
    },
  });
  return Object.freeze({
    scenario: s.id,
    sweeps: Object.freeze(out),
    ledger: Object.freeze(
      all.map((e) => `${String(e.kind)}${e.call === undefined ? "" : `:${String((e.call as Obj).op)}`}`),
    ),
    mails: Object.freeze(mails),
    mail_texts: Object.freeze(mailTexts),
    attached_live: Object.freeze(attachedLive),
    attached: Object.freeze([...role.attached]),
    holds_pending: Object.freeze(holds),
    audit,
    integrity: defendIntegrity({ state: L.state, entries: all, last_healthy_tick_ms: lastTick, now: auditAt }),
    act_hash: hash,
  });
}

async function confirmWordsOf(hash: string): Promise<string[]> {
  return [...(await confirmWords(CONFIRM_KEY, hash))];
}

const CAMEL: Readonly<Record<string, string>> = Object.freeze({
  AttachRolePolicy: "attach_role_policy",
  DetachRolePolicy: "detach_role_policy",
});

/**
 * The trail the account would hold: every write the fake recorded, under the key that made it, issued by the Defend act
 * role with the act's source identity.
 */
function trailOf(fake: FakeAws, entries: readonly Obj[], auditAt: number): TrailEvent[] {
  const appliedByKey = new Map<string, { at: string; requestId?: string }>();
  for (const e of entries) {
    if (e.kind !== "applied") continue;
    const call = e.call as Obj;
    const session = call.session as Obj;
    const requestId = typeof call.aws_request_id === "string" ? call.aws_request_id : undefined;
    appliedByKey.set(String(session.access_key_id), {
      at: String(e.at),
      ...(requestId === undefined ? {} : { requestId }),
    });
  }
  return fake.calls
    .filter((c) => c.outcome === "ok" && CAMEL[c.operation] !== undefined)
    .map((c, n) => {
      const applied = appliedByKey.get(c.caller);
      return trailEvent({
        name: c.operation,
        key: c.caller,
        issuer: `arn:aws:iam::${DEFEND_ACCOUNT}:role/Wardensec-Defend-Act`,
        source: "wd-defend-replay",
        at: applied === undefined ? auditAt - 10 * MIN : (parseUtcSeconds(applied.at) as number),
        n: n + 1,
        ...(applied?.requestId === undefined ? {} : { requestId: applied.requestId }),
      });
    });
}

function trailEvent(o: {
  name: string;
  key: string;
  issuer: string;
  source: string;
  at: number;
  n: number;
  requestId?: string;
}): TrailEvent {
  const record = {
    eventVersion: "1.09",
    eventID: `00000000-0000-4000-8000-${String(o.n).padStart(12, "0")}`,
    eventTime: new Date(o.at).toISOString(),
    eventSource: "iam.amazonaws.com",
    eventName: o.name,
    requestID: o.requestId ?? `req-${o.n}`,
    readOnly: false,
    recipientAccountId: DEFEND_ACCOUNT,
    userIdentity: {
      type: "AssumedRole",
      accessKeyId: o.key,
      sessionContext: {
        sessionIssuer: { type: "Role", arn: o.issuer, principalId: "AROAEXAMPLEEXAMPLE01", accountId: DEFEND_ACCOUNT },
        sourceIdentity: o.source,
      },
    },
  };
  return {
    eventName: o.name,
    eventSource: record.eventSource,
    readOnly: "false",
    accessKeyId: o.key,
    cloudTrailEvent: JSON.stringify(record),
  };
}

// ---- the scenarios the launch release replays

/** One keeper, a critical containment: confirm by mail, a 15-minute hold announced, then it runs, then it reverts. */
export const DEFEND_SOLO_CRITICAL: DefendScenario = Object.freeze<DefendScenario>({
  id: "defend-solo-critical",
  what: "One approver contains a role: confirms by mail, waits the 15-minute hold, the act runs and is undone at its end.",
  keepers: 1,
  cls: "critical",
  signers: [0],
  confirm: { by: 0, at_min: 2 },
  cancel: null,
  sweeps: [1, 3, 10, 18, 20],
  revert: true,
});

/** One keeper, an act they did not mean: they cancel during the hold and nothing changes. */
export const DEFEND_SOLO_CANCELLED: DefendScenario = Object.freeze<DefendScenario>({
  id: "defend-solo-cancelled",
  what: "One approver's act is held; the approver cancels it with their passkey before the hold ends; nothing changes.",
  keepers: 1,
  cls: "critical",
  signers: [0],
  confirm: { by: 0, at_min: 2 },
  cancel: { by: 0, at_min: 8 },
  sweeps: [1, 3, 10, 19],
  revert: false,
});

/** Two keepers: one signs, the other confirms by mail; no hold. */
export const DEFEND_TWO_KEEPERS: DefendScenario = Object.freeze<DefendScenario>({
  id: "defend-two-keepers",
  what: "Two approvers: one signs a critical containment, the other confirms it by mail, and it runs at once.",
  keepers: 2,
  cls: "critical",
  signers: [0],
  confirm: { by: 1, at_min: 2 },
  cancel: null,
  sweeps: [1, 3],
  revert: true,
});

/** One keeper signs a standard act no incident suggests and never confirms it: it runs out unrun. */
export const DEFEND_UNCONFIRMED: DefendScenario = Object.freeze<DefendScenario>({
  id: "defend-unconfirmed",
  what: "A key signs a standard act on a target no open incident suggests, and nobody confirms it: it never runs.",
  keepers: 1,
  cls: "standard",
  signers: [0],
  confirm: null,
  cancel: null,
  sweeps: [1, 5, 15],
  revert: false,
});

/** The cloud lies about Defend: a write under its role it never made, a worn identity, a silent verifier. */
export const DEFEND_FORGED: DefendScenario = Object.freeze<DefendScenario>({
  id: "defend-forged",
  what: "After a real act, someone writes with the Defend role outside the verifier, wears its identity under another role, and the verifier stops ticking.",
  keepers: 2,
  cls: "critical",
  signers: [0],
  confirm: { by: 1, at_min: 2 },
  cancel: null,
  sweeps: [1, 3],
  revert: true,
  forge: { unledgered: true, spoofed: true, silent: true },
});

export const DEFEND_SCENARIOS: readonly DefendScenario[] = Object.freeze([
  DEFEND_SOLO_CRITICAL,
  DEFEND_SOLO_CANCELLED,
  DEFEND_TWO_KEEPERS,
  DEFEND_UNCONFIRMED,
  DEFEND_FORGED,
]);
