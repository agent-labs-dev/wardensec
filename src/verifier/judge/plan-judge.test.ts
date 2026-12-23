import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import companion from "../../authority/kernel/__fixtures__/companion.json" with { type: "json" };
import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import { fold } from "../../authority/kernel/fold.js";
import { recordKey } from "../../authority/kernel/record.js";
import { SEAL_WORDS } from "../../authority/kernel/seal.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { planWords } from "../../defend/plan-words.js";
import { hex, Ledger } from "../../testing/authority-ledger.js";
import { rosterOf } from "../authority.js";
import { RESPONSE_PLAN_TAG, taggedHash } from "../challenge.js";
import { type AttemptStore, type ConfirmKey, confirmWords } from "../confirm.js";
import { type HeldRecord, type HoldPorts, holdKey } from "../hold.js";
import { planHash } from "../plan/challenge.js";
import type { ResponsePlan } from "../plan/records.js";
import {
  actor,
  caseOf,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  roleTarget,
  userTarget,
} from "../testing/case-input.js";
import { HUB, INSTANCE, keeper, passkey, roster, signAct, type TestKey, terminalKey } from "../testing/judge.js";
import { build, indexAll } from "../testing/response-plan.js";
import { DEFAULT_LIMITS } from "./limits.js";
import { decidePlan, type PlanContext, type PlanDecision, type PlanSettlePorts, settlePlanHeld } from "./plan-judge.js";
import { actorTargetIds } from "./response-plan.js";

// One signature over the plan hash runs the now tranche; the held tranche waits a second keeper or the mailed
// confirmation, and with one keeper the solo hold, and can be cancelled while the now tranche stands. Freshness and
// replay are on the plan hash; the words and the tranches are recomputed; a step is now-eligible only when its cited
// events are in the verifier's own index; the exact deny policy is bound.

const S = 1000;
const MIN = 60 * S;
const BUILD = "e".repeat(64);
const LM = Date.parse("2026-10-20T10:26:00Z");
const EXPIRES = Date.parse("2026-10-20T10:40:00Z");
const ALICE = passkey("k_alice");
const BOB = passkey("k_bob");
const ONE = roster([keeper("k_alice", [ALICE])]);
const TWO = roster([keeper("k_alice", [ALICE]), keeper("k_bob", [BOB])]);
const users = { [String(userTarget("ci").unique_id)]: PLAIN_USER };

const KEY = actor(
  "key",
  "access_key",
  { kind: "iam.access_key", target: keyTarget("ci", "k1") },
  {
    role_in_case: "origin",
    last_seen: "2026-10-20T10:00:00Z",
  },
);
const NEAR = actor(
  "near",
  "principal",
  { kind: "iam.role", target: roleTarget("near") },
  {
    entry: "linked",
    keeper_added: true,
  },
);
const CASE = caseOf([KEY, NEAR]);
const PLAN: ResponsePlan = build(CASE, {
  instance_id: INSTANCE,
  inventory: inventory({ users, roles: { [String(roleTarget("near").unique_id)]: NO_CONSUMERS } }),
});
const BASE = { ...PLAN, instance_id: INSTANCE, hub_account_id: HUB };

// The plan for the test roster's install; the words do not name the install, so the preview still matches.
const PLAN_P: ResponsePlan = BASE;
const HASH = planHash(canon(PLAN_P as unknown as Json));

function stored(plan: ResponsePlan, keys: readonly TestKey[], tag: "WDR1" | "WDD1" = "WDR1"): string {
  const c14n = canon(plan as unknown as Json);
  return canon({ plan: plan as unknown as Json, sigs: keys.map((k) => signAct(k, c14n, { tag })) });
}

function ctx(text: string, o: Partial<PlanContext> = {}): PlanContext {
  return {
    stored: text,
    last_modified_ms: LM,
    now: { early: LM + MIN, late: LM + MIN + 2 * S },
    env: { instance_id: INSTANCE, hub_account_id: HUB, verifier_build: BUILD },
    license: () => ({ state: "valid", features: ["defend"] }) as never,
    enablement: { state: "enabled", classes: ["standard", "critical"], paused: false },
    replay: { verdict_exists: () => false, decided: () => false },
    fold: { state: "healthy", tampered: false },
    roster: ONE,
    events: indexAll(CASE, []),
    actor_targets: actorTargetIds(CASE),
    limits: DEFAULT_LIMITS,
    confirmations: [],
    cancelled: false,
    ...o,
  };
}
const accepted = (d: PlanDecision) => {
  if (d.outcome !== "accepted") throw new Error(`refused: ${d.why}`);
  return d;
};
const why = (d: PlanDecision) => (d.outcome === "refused" ? d.why : "accepted");

describe("decidePlan: one signature over the plan", () => {
  it("runs the now tranche on one keeper's signature and holds the rest for a second rendering", () => {
    const d = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]))));
    expect(d.plan_hash).toBe(HASH);
    expect(HASH).toBe(taggedHash(RESPONSE_PLAN_TAG, canon(PLAN_P as unknown as Json)));
    expect(d.now_steps).toEqual([1, 2]);
    expect(d.held_steps).toEqual([3]);
    expect(d.held).toEqual({ state: "pending_quorum", until_ms: EXPIRES });
    expect(d.signers.map((s) => s.keeper_id)).toEqual(["k_alice"]);
    expect(d.counts_toward_day).toBe(true);
    expect(d.apply_ms).toBe(LM + MIN + 2 * S);
  });

  it("refuses a signature over any other tag, and a plan with no signature", () => {
    expect(why(decidePlan(ctx(stored(PLAN_P, [ALICE], "WDD1"))))).toBe("signature");
    expect(why(decidePlan(ctx(canon({ plan: PLAN_P as unknown as Json, sigs: [] }))))).toBe("schema");
  });

  it("judges freshness and replay on the plan hash", () => {
    const s = stored(PLAN_P, [ALICE]);
    expect(why(decidePlan(ctx(s, { replay: { verdict_exists: (h) => h === HASH, decided: () => false } })))).toBe(
      "replay",
    );
    expect(why(decidePlan(ctx(s, { last_modified_ms: EXPIRES + S })))).toBe("expired");
    expect(why(decidePlan(ctx(s, { last_modified_ms: LM - 30 * MIN })))).toBe("future");
    const late = { early: EXPIRES + MIN, late: EXPIRES + MIN };
    expect(why(decidePlan(ctx(s, { now: late })))).toBe("expired");
    // Judged before, past its life: the now tranche does not run.
    const again = accepted(decidePlan(ctx(s, { now: late, counted: new Map() })));
    expect(again.now_steps).toEqual([]);
  });

  it("refuses a plan for another install, from another build, or while Defend is off, paused or unlicensed", () => {
    const s = stored(PLAN_P, [ALICE]);
    expect(why(decidePlan(ctx(s, { env: { instance_id: "other", hub_account_id: HUB, verifier_build: BUILD } })))).toBe(
      "schema",
    );
    expect(
      why(decidePlan(ctx(s, { env: { instance_id: INSTANCE, hub_account_id: HUB, verifier_build: "f".repeat(64) } }))),
    ).toBe("plan_stale");
    expect(why(decidePlan(ctx(s, { enablement: { state: "enabled", classes: ["standard"], paused: false } })))).toBe(
      "class_disabled",
    );
    expect(
      why(decidePlan(ctx(s, { enablement: { state: "enabled", classes: ["standard", "critical"], paused: true } }))),
    ).toBe("paused");
    expect(why(decidePlan(ctx(s, { enablement: { state: "off", classes: [], paused: false } })))).toBe("disabled");
    expect(why(decidePlan(ctx(s, { license: () => ({ state: "expired", features: [] }) as never })))).toBe(
      "unlicensed",
    );
    expect(why(decidePlan(ctx(s, { fold: { state: "healthy", tampered: true } })))).toBe("tampered");
  });

  it("refuses an access-entry action bound to another target before any signature counts", () => {
    const steps = PLAN_P.steps.map((s, i) => (i === 0 ? { ...s, act: "aws.eks.access_entry.suspend" } : s));
    const unbuilt = { ...PLAN_P, steps } as ResponsePlan;
    const d = decidePlan(ctx(stored(unbuilt, [ALICE])));
    expect(why(d)).toBe("not_allowed");
  });

  it("recomputes the words: a preview that differs from planWords is refused", () => {
    const p = { ...PLAN_P, preview: PLAN_P.preview.map((l, i) => (i === 0 ? `${l} ` : l)).map((l) => l.trim()) };
    const tampered = { ...p, preview: [...p.preview.slice(0, -1), "Nothing to see here."] };
    expect(why(decidePlan(ctx(stored(tampered as ResponsePlan, [ALICE]))))).toBe("preview_mismatch");
  });

  it("revokes at apply: a fence writing any fixed time is refused", () => {
    const steps = PLAN_P.steps.map((s) =>
      s.act !== "aws.iam.user.fence"
        ? s
        : {
            ...s,
            binding: {
              ...s.binding,
              forward: s.binding.forward.map((f) =>
                (f as { op: string }).op === "write_user_fence"
                  ? {
                      ...(f as object),
                      params: {
                        ...(f as { params: object }).params,
                        PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess",
                      },
                    }
                  : f,
              ),
            },
          },
    );
    const altered = { ...PLAN_P, steps } as ResponsePlan;
    expect(why(decidePlan(ctx(stored({ ...altered, preview: planWords(altered) }, [ALICE]))))).toBe("plan_mismatch");
  });

  it("refuses a now step whose cited event the verifier's index does not hold, and tranches it does not recompute", () => {
    const s = stored(PLAN_P, [ALICE]);
    expect(why(decidePlan(ctx(s, { events: new Map() })))).toBe("tranche_mismatch");
    expect(why(decidePlan(ctx(s, { limits: { ...DEFAULT_LIMITS, plan_unheld_items: 1 } })))).toBe("tranche_mismatch");
    expect(why(decidePlan(ctx(s, { limits: { ...DEFAULT_LIMITS, plan_steps: 2 } })))).toBe("blast_cap");
  });

  it("refuses a plan whose now step aims at a target no case actor names", () => {
    const s = stored(PLAN_P, [ALICE]);
    // The same signed plan judged against a case whose actors do not name the now steps' targets.
    expect(why(decidePlan(ctx(s, { actor_targets: new Set() })))).toBe("tranche_mismatch");
    const onlyKey = actorTargetIds(caseOf([KEY]));
    expect(why(decidePlan(ctx(s, { actor_targets: onlyKey })))).toBe("accepted");
  });
});

describe("decidePlan: the held tranche", () => {
  const confirm = { keeper_id: "k_alice", credential_id: ALICE.cred.credential_id, at_ms: LM + 2 * MIN };

  it("with one keeper, the mailed confirmation starts the solo hold", () => {
    const d = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]), { confirmations: [confirm] })));
    expect(d.held).toEqual({ state: "held", until_ms: LM + 2 * MIN + 15 * MIN, hold_s: 15 * 60 });
  });

  it("with two keepers, a second keeper's signature over the same plan hash meets it", () => {
    const d = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE, BOB]), { roster: TWO })));
    expect(d.held.state).toBe("met");
    // One keeper's signature alone leaves it waiting.
    expect(accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]), { roster: TWO }))).held.state).toBe("pending_quorum");
  });

  // The signed opt-in `assurance.second_path: terminal` binds the held tranche as it binds a single
  // critical act. Two passkeys alone do not meet it, and one keeper can still meet it with a terminal signature.
  it("under second_path terminal, two keepers' passkeys alone do not meet it; a terminal sshsig does", () => {
    const aliceT = terminalKey("k_alice");
    const r = roster([keeper("k_alice", [ALICE, aliceT]), keeper("k_bob", [BOB])], {
      "assurance.second_path": "terminal",
    });
    const passkeys = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE, BOB]), { roster: r })));
    expect(passkeys.held.state).toBe("pending_quorum");
    expect(passkeys.now_steps).toEqual([1, 2]);
    const withTerminal = accepted(decidePlan(ctx(stored(PLAN_P, [aliceT, BOB]), { roster: r })));
    expect(withTerminal.held).toEqual({ state: "met", keepers: ["k_alice", "k_bob"], solo: false });
    // One keeper's terminal signature is not two keepers.
    expect(accepted(decidePlan(ctx(stored(PLAN_P, [aliceT]), { roster: r }))).held.state).toBe("pending_quorum");
  });

  it("under second_path terminal with one keeper, a terminal sshsig starts the solo hold instead of a refusal", () => {
    const aliceT = terminalKey("k_alice");
    const r = roster([keeper("k_alice", [ALICE, aliceT])], { "assurance.second_path": "terminal" });
    const passkeyOnly = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]), { roster: r, confirmations: [confirm] })));
    expect(passkeyOnly.held.state).toBe("pending_quorum");
    const d = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE, aliceT]), { roster: r })));
    expect(d.held.state).toBe("held");
  });

  it("a cancel stops the held tranche; the now tranche stands", () => {
    const d = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]), { cancelled: true })));
    expect(d.held).toEqual({ state: "cancelled" });
    expect(d.now_steps).toEqual([1, 2]);
  });
});

// ---- settlePlanHeld: the sweep's calls into confirm.ts and hold.ts

const SECRET = Buffer.from("a test key that stands in for KMS material only");
const KEYMAC: ConfirmKey = {
  generateMac: (m) => Promise.resolve(new Uint8Array(createHmac("sha256", SECRET).update(m).digest())),
};

function memory(): AttemptStore {
  const o = new Map<string, string>();
  return {
    putIfAbsent: (k, b) => {
      const fresh = !o.has(k);
      if (fresh) o.set(k, b);
      return Promise.resolve(fresh);
    },
    get: (k) => Promise.resolve(o.get(k) ?? null),
  };
}

function settlePorts() {
  const confirmMail: { subject: string; text: string }[] = [];
  const pager: { subject: string; text: string }[] = [];
  const puts: { key: string; text: string }[] = [];
  const hold: HoldPorts = {
    topic: { publish: (subject, text) => Promise.resolve(void pager.push({ subject, text })) },
    store: {
      read: async () => ({ state: "absent" as const }),
      scan: async () => ({ keys: [], tampered: [] }),
      putOnce: (key, text) => {
        puts.push({ key, text });
        return Promise.resolve("written" as const);
      },
    },
    mail: { console_origin: "https://console.wd.example.test" },
  };
  const ports: PlanSettlePorts = {
    confirm: {
      key: KEYMAC,
      topic: { publish: (subject, text) => Promise.resolve(void confirmMail.push({ subject, text })) },
      console_origin: "https://console.wd.example.test",
    },
    hold,
    attempts: memory(),
  };
  return { ports, confirmMail, pager, puts };
}

function confirmFiling(k: TestKey, words: readonly string[]): { stored: string; last_modified_ms: number } {
  const body = {
    v: 1,
    kind: "defend.confirm",
    hub_account: HUB,
    instance: INSTANCE,
    act_hash: HASH,
    words: [...words],
    not_after: formatUtcSeconds(EXPIRES),
  };
  return { stored: canon({ body, sig: signAct(k, canon(body), { tag: "WDDC" }) }), last_modified_ms: LM + 2 * MIN };
}

function settleInput(
  d: Extract<PlanDecision, { outcome: "accepted" }>,
  o: Partial<Parameters<typeof settlePlanHeld>[1]> = {},
) {
  return {
    decision: d,
    signed_ms: LM,
    confirm_sent: false,
    filings: [],
    cancels: [],
    record: null as HeldRecord | null,
    now: { early: LM + 3 * MIN, late: LM + 3 * MIN + 2 * S },
    env: { instance_id: INSTANCE, hub_account_id: HUB },
    roster: ONE,
    ...o,
  };
}

describe("settlePlanHeld", () => {
  it("mails one CONFIRM naming the plan, with the held steps in the preview's own words", async () => {
    const d = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]))));
    const { ports, confirmMail, pager } = settlePorts();
    const r = await settlePlanHeld(ports, settleInput(d));
    expect(r.gate).toBe("wait");
    expect(r.sent).toBe(true);
    expect(pager).toEqual([]);
    expect(confirmMail).toHaveLength(1);
    expect(confirmMail[0]?.subject).toBe(`Response plan signed (account ending ${HUB.slice(-4)})`);
    const words = await confirmWords(KEYMAC, HASH);
    expect(confirmMail[0]?.text).toContain(words.join(" "));
    const heldLine = PLAN_P.preview.find((l) => l.startsWith("3. ")) as string;
    expect(confirmMail[0]?.text).toContain(heldLine);
    expect(r.lines.join("\n")).not.toContain(words[0] as string);
    // Sent once: a later sweep does not mail again.
    const again = await settlePlanHeld(ports, settleInput(d, { confirm_sent: true }));
    expect(again.sent).toBe(false);
    expect(confirmMail).toHaveLength(1);
  });

  it("accepts the right words, then announces the solo hold once and runs the held steps after it", async () => {
    const d = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]))));
    const { ports, pager, puts } = settlePorts();
    const words = await confirmWords(KEYMAC, HASH);
    const r = await settlePlanHeld(
      ports,
      settleInput(d, { confirm_sent: true, filings: [confirmFiling(ALICE, words)] }),
    );
    expect(r.confirmations.map((c) => c.keeper_id)).toEqual(["k_alice"]);

    const held = accepted(
      decidePlan(ctx(stored(PLAN_P, [ALICE]), { confirmations: r.confirmations, counted: new Map() })),
    );
    expect(held.held.state).toBe("held");
    const h = await settlePlanHeld(ports, settleInput(held, { confirm_sent: true }));
    expect(h.gate).toBe("wait");
    expect(pager).toHaveLength(1);
    expect(pager[0]?.subject).toBe(`Warden HOLD p-${HASH.slice(0, 12)}`);
    expect(pager[0]?.text).toContain("Once they apply, each step ends by itself at the end of its time box.");
    expect(puts.map((p) => p.key).filter((k) => k.startsWith("defend/holds/"))).toEqual([holdKey(HASH)]);
    const later = { early: LM + 20 * MIN, late: LM + 20 * MIN + 2 * S };
    const run = await settlePlanHeld(ports, settleInput(held, { confirm_sent: true, record: h.announced, now: later }));
    expect(run.gate).toBe("execute");
    expect(pager).toHaveLength(1);
  });

  // The solo hold ends past the plan's span; the held tranche is judged from its HOLD record then.
  it("judges a solo held tranche from its hold record past expires_at, and runs it within one sweep window only", async () => {
    const d = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]))));
    const { ports } = settlePorts();
    const words = await confirmWords(KEYMAC, HASH);
    const r = await settlePlanHeld(
      ports,
      settleInput(d, { confirm_sent: true, filings: [confirmFiling(ALICE, words)] }),
    );
    const held = accepted(
      decidePlan(ctx(stored(PLAN_P, [ALICE]), { confirmations: r.confirmations, counted: new Map() })),
    );
    const h = await settlePlanHeld(ports, settleInput(held, { confirm_sent: true }));
    const record = h.announced as HeldRecord;
    const until = Date.parse(record.hold_until);
    const expires = Date.parse(PLAN_P.expires_at);
    const at = (ms: number) => ({ early: ms, late: ms + 2 * S });
    const past = at(Math.max(expires, until) + 2 * MIN);
    // Past expires_at the confirmation is not judged: without the record the held tranche is refused.
    const without = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]), { now: past, counted: new Map() })));
    expect(without.held.state).toBe("refused");
    const judged = accepted(
      decidePlan(ctx(stored(PLAN_P, [ALICE]), { now: past, counted: new Map(), held_record: record })),
    );
    expect(judged.held).toEqual({ state: "held", until_ms: until, hold_s: record.hold_s });
    expect(judged.now_steps).toEqual([]);
    const run = await settlePlanHeld(ports, settleInput(judged, { confirm_sent: true, record, now: past }));
    expect(run.gate).toBe("execute");
    // Past one sweep window of the hold's end it is never started.
    const late = at(Math.max(expires, until) + 10 * MIN);
    const stale = accepted(
      decidePlan(ctx(stored(PLAN_P, [ALICE]), { now: late, counted: new Map(), held_record: record })),
    );
    expect((await settlePlanHeld(ports, settleInput(stale, { confirm_sent: true, record, now: late }))).gate).toBe(
      "expired",
    );
  });

  it("stops the held tranche on a keeper's cancel", async () => {
    const d = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]))));
    const { ports } = settlePorts();
    const body = {
      v: 1,
      ctx: "wardensec.defend.v1",
      kind: "defend.cancel",
      instance_id: INSTANCE,
      hub_account_id: HUB,
      created: formatUtcSeconds(LM + MIN),
      not_after: formatUtcSeconds(LM + 20 * MIN),
      nonce: "Q2FuY2VsTm9uY2VBQUFBQUFB",
      note: "Not me.",
      act_hash: HASH,
    };
    const cancel = { stored: canon({ body, sig: signAct(ALICE, canon(body)) }), last_modified_ms: LM + 2 * MIN };
    const r = await settlePlanHeld(ports, settleInput(d, { confirm_sent: true, cancels: [cancel] }));
    expect(r.cancelled).toBe(true);
    expect(r.gate).toBe("cancelled");
  });

  it("voids the held tranche on the third wrong set of words and raises DEFEND_CONFIRM_FAILED", async () => {
    const d = accepted(decidePlan(ctx(stored(PLAN_P, [ALICE]))));
    const { ports } = settlePorts();
    const right = await confirmWords(KEYMAC, HASH);
    const next = (w: string) => SEAL_WORDS[(SEAL_WORDS.indexOf(w) + 1) % SEAL_WORDS.length] as string;
    const wrong = (n: number) => right.map((w, i) => (i === n ? next(w) : w));
    const filings = [0, 1, 2].map((n) => confirmFiling(ALICE, wrong(n)));
    const r = await settlePlanHeld(ports, settleInput(d, { confirm_sent: true, filings }));
    expect(r.alarms).toEqual(["DEFEND_CONFIRM_FAILED"]);
    expect(r.gate).toBe("refused");
  });
});

it("requires a matched pair from every response plan signer after adoption", () => {
  const l = new Ledger();
  l.genesisCommitment = companion.commitment;
  for (const [seq, { raw, lm }] of companion.chain.slice(0, 4).entries()) {
    l.hub.push({
      key: recordKey(seq),
      lm,
      size: Buffer.byteLength(raw),
      bytes: Buffer.from(raw),
      etag: `"${hex(raw).slice(0, 32)}"`,
      version_id: `v-${seq}`,
      storage_class: "STANDARD",
      delete_marker: false,
    });
  }
  l.t = LM;
  const roster = rosterOf(fold(l.input(), l.now()), new Map());
  const check = (sigs: unknown[]) => why(decidePlan(ctx(canon({ plan: PLAN_P, sigs }), { roster })));
  const [first, second] = companion.signers;
  if (!first || !second) throw new Error("Missing plan signer");
  expect(check([first, second])).toBe("accepted");
  const { ml_dsa_87_v1, ...classical } = second;
  expect(check([first, classical])).toBe("signature");
  expect(check([first, { ...second, ml_dsa_87_v1: first.ml_dsa_87_v1 }])).toBe("signature");
  expect(check([{ ...first, ml_dsa_87_v1: ml_dsa_87_v1.slice(1) }])).toBe("schema");
  expect(check([companion.badClassical])).toBe("signature");
});
