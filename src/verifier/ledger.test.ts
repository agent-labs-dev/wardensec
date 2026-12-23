import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { s3Client } from "../awslite/s3.js";
import { Bucket } from "../testing/__fixtures__/awslite-bucket.js";
import { DEFEND_ENTRY_KINDS } from "./actions/table.js";
import { actHash } from "./challenge.js";
import {
  type AuthorityAnchor,
  checkEntry,
  type DefendEntry,
  decidedIndexSha256,
  ECHO_GROUP,
  ECHO_STREAM,
  EMPTY_STATE,
  type EntryDraft,
  EntryError,
  echoLine,
  entryHash,
  fold,
  followDecisionSha256,
  GENESIS_PREV,
  headOf,
  Ledger,
  type LedgerState,
  loadLedger,
  orderActs,
  sealEntry,
} from "./ledger.js";
import { MAX_ACTIVE, MAX_ORDER_ACTIVE, MAX_PEOPLE_ACTIVE } from "./parse.js";
import { parseActRequest, readSignature } from "./signed-request.js";
import { DefendStore, HEAD_KEY, ledgerKey } from "./store.js";

// The undo ledger: entries sealed onto a hash chain and checked by the strict reader before they are written; append is
// write-once and stops on a lost race; the head is swapped after every append and carries the live items, the pause and
// the decided index's digest; each entry is one echo line; every entry keeps `verifier_build`, drills are labelled in
// every entry, and the timings ride only on the four timed kinds.

type Obj = { [k: string]: Json };
const BUILD = "b".repeat(64);
const ANCHOR: AuthorityAnchor = { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 };
const CTX = { verifier_build: BUILD, at: "2026-10-19T12:00:00Z", authority_anchor: ANCHOR };
const ROOT = "wardensec/prod/";
const CREDS = { accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40), sessionToken: "t" };

const vector = JSON.parse(readFileSync(join(import.meta.dirname, "__vectors__", "records", "00.json"), "utf8")) as {
  text: string;
  expect: { hash: string };
};
const REQUEST = JSON.parse(vector.text) as Obj;
const BODY = REQUEST.body as Obj;
const ACT = vector.expect.hash;

/** A variant of the recorded request (its hash recomputed; the ledger reads shape, the judge reads signatures). */
function variant(change: (body: Obj) => void): { request: Obj; act_hash: string } {
  const body = structuredClone(BODY);
  change(body);
  return { request: { body, sigs: REQUEST.sigs as Json }, act_hash: actHash(canon(body)) };
}
const TWO = variant((b) => {
  const items = (b.plan as Obj).items as Obj[];
  const second = structuredClone(items[0] as Obj);
  (second.target as Obj).arn = "arn:aws:iam::444455556666:role/other";
  (second.target as Obj).unique_id = "AROAEXAMPLEEXAMPLE99";
  items.push(second);
});
const DRILL = variant((b) => {
  b.drill = true;
});

const SESSION = {
  role_arn: "arn:aws:iam::444455556666:role/Wardensec-Defend-Act",
  session_name: `wd-a-${ACT.slice(0, 32)}`,
  source_identity: `wd-defend-${ACT.slice(0, 32)}`,
  access_key_id: "ASIAEXAMPLEEXAMPLE02",
  mode: "act",
  expires: "2026-10-19T12:15:00Z",
};
function call(item: number, extra: Obj = {}): Obj {
  return {
    item,
    step: 0,
    op: "attach_role_policy",
    account: "444455556666",
    region: "global",
    resource_arn: "arn:aws:iam::444455556666:role/ci-deployer",
    params: { PolicyArn: "arn:aws:iam::444455556666:policy/wardensec/DenyAll" },
    session: SESSION,
    ...extra,
  };
}

const accepted = (over: Partial<EntryDraft> = {}): EntryDraft => ({
  kind: "accepted",
  act_hash: ACT,
  request: REQUEST,
  matches_suggestion: false,
  expires_at: "2026-10-19T13:00:00Z",
  t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
  ...over,
});

it("retains companion bytes in an act and binds them in the ledger hash", () => {
  const sig = (REQUEST.sigs as Obj[])[0] as Obj;
  const paired = { ...sig, ml_dsa_87_v1: "A".repeat(6170) };
  const request = { ...REQUEST, sigs: [paired] };
  const parsed = parseActRequest(canon(request));
  if (!parsed.ok) throw new Error(parsed.path);
  expect(parsed.value.sigs).toEqual([paired]);
  expect(parsed.value.body_c14n).toBe(canon(BODY));
  expect(readSignature(paired)).toEqual(paired);
  const sealed = sealEntry(accepted({ request }), null, CTX);
  expect(checkEntry(sealed)).toBeNull();
  expect(checkEntry({ ...sealed, request: REQUEST })).toBe("entry.hash");
  for (const invalid of [
    { ...paired, ml_dsa_87_v1: "A".repeat(6169) },
    { ...paired, ml_dsa_87_v1: "A".repeat(6169) + "B" },
    { ...paired, ml_dsa_87_v1: null },
    { ...paired, signature: "x" },
    { ...paired, unexpected: true },
  ]) {
    const malformed = { ...request, sigs: [invalid] };
    expect(() => readSignature(invalid)).toThrow();
    expect(parseActRequest(canon(malformed)).ok).toBe(false);
    expect(() => sealEntry(accepted({ request: malformed }), null, CTX)).toThrow(EntryError);
  }
  expect(parseActRequest(canon({ ...request, sigs: [paired, paired] })).ok).toBe(false);
  expect(parseActRequest(canon(request) + " ").ok).toBe(false);
});

function chain(drafts: readonly EntryDraft[]): DefendEntry[] {
  const out: DefendEntry[] = [];
  for (const d of drafts) out.push(sealEntry(d, out.at(-1) ?? null, CTX));
  return out;
}

function foldAll(entries: readonly DefendEntry[], from: LedgerState = EMPTY_STATE): LedgerState {
  return entries.reduce(fold, from);
}

function setup() {
  const bucket = new Bucket("wd-state");
  const s3 = s3Client({ region: "eu-west-1", credentials: () => CREDS, transport: bucket.transport });
  const store = new DefendStore({ s3, bucket: "wd-state", instance: "prod" });
  const lines: { group: string; stream: string; message: string; timestamp: number }[] = [];
  const echo = {
    fail: false,
    putLogEvents(group: string, stream: string, events: readonly { timestamp: number; message: string }[]) {
      if (echo.fail) return Promise.reject(new Error("throttled"));
      for (const e of events) lines.push({ group, stream, ...e });
      return Promise.resolve({});
    },
  };
  let t = Date.parse("2026-10-19T12:00:00.750Z");
  const open = async () => {
    const loaded = await loadLedger(store);
    if (!loaded.ok) throw new Error(loaded.reason);
    return new Ledger({
      store,
      loaded,
      echo,
      verifier_build: BUILD,
      authority_anchor: ANCHOR,
      now: () => {
        t += 1000;
        return t;
      },
    });
  };
  return { bucket, store, lines, echo, open };
}

/** A follow firing held while its clause was paused, sealed by its own decision hash. */
const FOLLOW_HELD_REST = {
  outcome: "follow_held",
  event: {
    account: "444455556666",
    region: "eu-west-1",
    event_id: "0f0e0d0c-0b0a-4908-8706-050403020101",
    event_name: "CreateUser",
    event_time: "2026-10-19T11:59:00Z",
    sha256: "e".repeat(64),
    identity: { access_key_id: null, arn: null, issuer_arn: null },
  },
};
const FOLLOW_HELD = { ...FOLLOW_HELD_REST, decision_sha256: followDecisionSha256(FOLLOW_HELD_REST) };

describe("sealing an entry", () => {
  it("links the chain, keeps verifier_build, labels the drill, and hashes the canonical entry without its hash", () => {
    const [a, b] = chain([{ kind: "plan" }, accepted()]);
    expect(a).toMatchObject({ v: 1, seq: 0, prev_hash: GENESIS_PREV, verifier_build: BUILD, drill: false });
    expect(b).toMatchObject({
      seq: 1,
      prev_hash: a?.hash,
      verifier_build: BUILD,
      act: ACT.slice(0, 12),
      act_hash: ACT,
    });
    const { hash, ...rest } = b as DefendEntry;
    expect(hash).toBe(createHash("sha256").update(canon(rest)).digest("hex"));
    expect(entryHash(b as DefendEntry)).toBe(hash);
    expect(checkEntry(b as DefendEntry)).toBeNull();
  });

  it("seals a follow record in IAM's own shapes, and a held stand-in only with its page and count (review v1-38b)", () => {
    const seal = (rest: Obj) =>
      sealEntry(
        { kind: "follow_fired", act_hash: ACT, follow: { ...rest, decision_sha256: followDecisionSha256(rest) } },
        null,
        CTX,
      );
    const comma = {
      ...FOLLOW_HELD_REST,
      event: {
        ...FOLLOW_HELD_REST.event,
        identity: {
          access_key_id: null,
          arn: "arn:aws:sts::444455556666:assumed-role/app/a,b",
          issuer_arn: `arn:aws:iam::444455556666:role/${"p".repeat(500)}/app`,
        },
      },
    };
    expect(() => seal(comma)).not.toThrow();
    expect(() => seal({ ...FOLLOW_HELD_REST, held: 2, page: true })).not.toThrow();
    expect(() => seal({ ...FOLLOW_HELD_REST, page: true })).toThrow(EntryError);
    expect(() => seal({ ...FOLLOW_HELD_REST, held: 2 })).toThrow(EntryError);
    expect(() => seal({ ...FOLLOW_HELD_REST, held: 2, page: false })).toThrow(EntryError);
  });

  it("refuses to seal what the strict reader would refuse", () => {
    const refuse = (d: EntryDraft, path: string) => {
      expect(() => sealEntry(d, null, CTX)).toThrow(EntryError);
      try {
        sealEntry(d, null, CTX);
      } catch (e) {
        expect((e as EntryError).path).toBe(path);
      }
    };
    // A refusal says why, and nothing else does.
    refuse({ kind: "refused", act_hash: ACT }, "entry.refusal");
    refuse({ kind: "applied", act_hash: ACT, refusal: "schema", call: call(0) }, "entry.refusal");
    // Only `accepted` carries the request, and it must be the act the entry names.
    refuse({ kind: "accepted", act_hash: ACT }, "entry.request");
    refuse(accepted({ act_hash: TWO.act_hash }), "entry.act_hash");
    refuse({ kind: "plan", request: REQUEST }, "entry.request");
    // A decided kind names its act.
    refuse({ kind: "drill_passed" }, "entry.act_hash");
    // A step written ahead carries its call; a firing carries its event.
    refuse({ kind: "intent", act_hash: ACT }, "entry.call");
    refuse({ kind: "standing_fired" }, "entry.event");
    refuse({ kind: "paused" }, "entry.pause");
    refuse({ kind: "resumed", pause: { by: "keeper" } }, "entry.pause");
    // A bridge mark is a true-only fact about a renewal. An accepted undo records both hashes.
    refuse({ kind: "reverted", act_hash: ACT, bridge: true }, "entry.bridge");
    refuse({ kind: "renewed", act_hash: ACT, bridge: false as never }, "entry.bridge");
    refuse({ kind: "revert_accepted", act_hash: ACT }, "entry.request_hash");
    // An unknown kind, or a free-text outcome.
    refuse({ kind: "executed" as never }, "entry.kind");
    refuse({ kind: "applied", act_hash: ACT, call: call(0, { outcome: "ok because %s" }) }, "entry.call.outcome");
    refuse({ kind: "applied", act_hash: ACT, call: call(0, { recorded_prior: {} }) }, "entry.call.recorded_prior");
  });

  // The verifier's own `matches_suggestion` rides on every accepted act entry, so the next run and every keeper's mail
  // can list each act with it; no other kind carries it.
  it("carries matches_suggestion on every accepted entry, and on no other kind", () => {
    for (const m of [false, true]) {
      const e = sealEntry(accepted({ matches_suggestion: m }), null, CTX);
      expect(e.matches_suggestion).toBe(m);
      expect(checkEntry(e)).toBeNull();
    }
    const refuse = (d: EntryDraft) => {
      try {
        sealEntry(d, null, CTX);
        expect.unreachable("sealed");
      } catch (e) {
        expect((e as EntryError).path).toBe("entry.matches_suggestion");
      }
    };
    const { matches_suggestion: _m, ...without } = accepted();
    refuse(without);
    refuse(accepted({ matches_suggestion: "yes" as never }));
    refuse({ kind: "refused", act_hash: ACT, refusal: "second_keeper_missing", matches_suggestion: false });
  });

  it("carries the timings only on accepted, applied, read_back_ok and reverted", () => {
    const t = { judge_ms: 12, hands_ms: 300, read_back_ms: 900 };
    for (const kind of DEFEND_ENTRY_KINDS) {
      const draft: EntryDraft = {
        kind,
        // A `standing_fired` names an act only with the firing body that act is (parse.ts `readFiringBody`).
        act_hash: kind === "standing_fired" ? undefined : ACT,
        t,
        ...(kind === "accepted"
          ? { request: REQUEST, matches_suggestion: false, expires_at: "2026-10-19T13:00:00Z" }
          : {}),
        ...(kind === "refused" ? { refusal: "replay" as const } : {}),
        ...(kind === "revert_accepted" ? { request_hash: "f".repeat(64) } : {}),
        ...(kind === "intent" || kind === "revert_intent" ? { call: call(0) } : {}),
        ...(kind === "paused" ? { pause: { by: "keeper" as const } } : {}),
        // The plan kinds each carry their own field.
        ...(kind === "plan_accepted"
          ? {
              expires_at: "2026-10-19T12:15:00Z",
              plan: {
                plan_id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
                case_id: "c".repeat(64),
                tranche: "now",
                steps: [1, 2],
                apply_at: "2026-10-19T12:00:00Z",
              },
            }
          : {}),
        ...(kind === "plan_cursor"
          ? {
              expires_at: "2026-10-19T13:00:00Z",
              cursor: {
                tranche: "now",
                n: 1,
                act: "aws.iam.role.quarantine",
                target_sha256: "f".repeat(64),
                class: "standard",
                forward: [
                  {
                    i: 0,
                    op: "attach_role_policy",
                    account: "444455556666",
                    region: "global",
                    resource_arn: "arn:aws:iam::444455556666:role/ci-deployer",
                    params: {},
                  },
                ],
              },
            }
          : {}),
        ...(kind === "plan_step_outcome" ? { step: { n: 1, outcome: "applied" } } : {}),
        // A follow firing's record and a keeper task each carry their own field.
        ...(kind === "follow_fired" ? { follow: FOLLOW_HELD } : {}),
        ...(kind === "keeper_task"
          ? {
              task: {
                code: "reshare_yourself",
                item: 0,
                op: "reshare_snapshot",
                account: "444455556666",
                region: "eu-west-1",
                resource_arn: "arn:aws:ec2:eu-west-1::snapshot/snap-0123456789abcdef0",
                since: "2026-10-19T12:00:00Z",
              },
            }
          : {}),
        ...(kind === "plan_done" ? { done: { tranche: "now", state: "complete", contained: 1, steps: 1 } } : {}),
        ...(["standing_fired", "held_firing", "rehearsal_match"].includes(kind)
          ? {
              event: {
                account: "444455556666",
                region: "eu-west-1",
                event_id: "0f0e0d0c-0b0a-4908-8706-050403020100",
                event_time: "2026-10-19T11:59:00Z",
                sha256: "e".repeat(64),
              },
            }
          : {}),
      };
      const timed = ["accepted", "applied", "read_back_ok", "reverted"].includes(kind);
      if (timed) expect(sealEntry(draft, null, CTX).t).toEqual(t);
      else expect(() => sealEntry(draft, null, CTX), kind).toThrow(EntryError);
      const { t: _t, ...untimed } = draft;
      expect(sealEntry(untimed, null, CTX).verifier_build, kind).toBe(BUILD);
    }
    expect(() => sealEntry(accepted({ t: { judge_ms: -1, hands_ms: 0, read_back_ms: null } }), null, CTX)).toThrow(
      EntryError,
    );
  });

  it("labels drills in every entry, and an accepted entry's label is its body's", () => {
    const [d] = chain([{ kind: "drill_passed", act_hash: DRILL.act_hash, drill: true }]);
    expect(d?.drill).toBe(true);
    expect(sealEntry({ kind: "paused", pause: { by: "tamper" } }, null, CTX).drill).toBe(false);
    expect(() => sealEntry(accepted({ request: DRILL.request, act_hash: DRILL.act_hash }), null, CTX)).toThrow(
      EntryError,
    );
    expect(
      sealEntry(accepted({ request: DRILL.request, act_hash: DRILL.act_hash, drill: true }), null, CTX).drill,
    ).toBe(true);
    expect(() => sealEntry(accepted({ drill: true }), null, CTX)).toThrow(EntryError);
  });

  it("writes the echo line as the entry's own canonical bytes, one line", () => {
    const [e] = chain([{ kind: "applied", act_hash: ACT, call: call(0, { aws_request_id: "r-1", outcome: "ok" }) }]);
    const line = echoLine(e as DefendEntry);
    expect(line).not.toMatch(/[\r\n]/);
    expect(line).toBe(canon(e));
    expect(JSON.parse(line)).toEqual(e);
  });
});

describe("the fold", () => {
  it("refuses an entry that does not extend the chain", () => {
    const [a, b] = chain([{ kind: "plan" }, { kind: "plan" }]);
    expect(() => fold(EMPTY_STATE, b as DefendEntry)).toThrow(/entry.seq/);
    const s = fold(EMPTY_STATE, a as DefendEntry);
    expect(() => fold(s, { ...(b as DefendEntry), prev_hash: "f".repeat(64) })).toThrow(/entry/);
    expect(() => fold(s, { ...(b as DefendEntry), at: "2026-10-19T12:00:01Z" })).toThrow(/entry.hash/);
  });

  it("indexes every decided act and digests the sorted index", () => {
    const entries = chain([
      accepted(),
      { kind: "refused", act_hash: TWO.act_hash, refusal: "signature" },
      { kind: "drill_passed", act_hash: DRILL.act_hash, drill: true },
      { kind: "pending_quorum", act_hash: "9".repeat(64) },
    ]);
    const s = foldAll(entries);
    expect([...s.decided].sort()).toEqual([ACT, TWO.act_hash, DRILL.act_hash].sort());
    const sorted = [ACT, TWO.act_hash, DRILL.act_hash].sort();
    expect(headOf(s)?.decided_index_sha256).toBe(createHash("sha256").update(canon(sorted)).digest("hex"));
    expect(decidedIndexSha256(new Set(sorted.reverse()))).toBe(headOf(s)?.decided_index_sha256);
  });

  it("tracks live items from accepted to their end, and the pause", () => {
    const two = TWO.act_hash;
    const a12 = two.slice(0, 12);
    let s = foldAll(chain([accepted({ request: TWO.request, act_hash: two })]));
    expect([...s.active.keys()]).toEqual([`${a12}.0`, `${a12}.1`]);
    const target = ((BODY.plan as Obj).items as Obj[])[0]?.target;
    expect(s.active.get(`${a12}.0`)).toEqual({
      act12: a12,
      item: 0,
      action: "aws.iam.role.quarantine",
      target_sha256: createHash("sha256").update(canon(target)).digest("hex"),
      class: "standard",
      expires_at: "2026-10-19T13:00:00Z",
    });
    const more = (d: EntryDraft[]) => {
      const out: DefendEntry[] = [];
      for (const x of d) out.push(sealEntry(x, out.at(-1) ?? s.tip, CTX));
      s = foldAll(out, s);
    };
    more([{ kind: "renewed", act_hash: two, expires_at: "2026-10-19T14:00:00Z" }]);
    expect([...s.active.values()].map((a) => a.expires_at)).toEqual(["2026-10-19T14:00:00Z", "2026-10-19T14:00:00Z"]);
    more([{ kind: "reverted", act_hash: two, call: call(1) }]);
    expect([...s.active.keys()]).toEqual([`${a12}.0`]);
    more([{ kind: "paused", pause: { by: "keeper", until: "2026-10-20T00:00:00Z" } }]);
    expect(headOf(s)?.paused).toEqual({ by: "keeper", until: "2026-10-20T00:00:00Z" });
    more([{ kind: "moot", act_hash: two }, { kind: "resumed" }]);
    expect(s.active.size).toBe(0);
    expect(headOf(s)?.paused).toBeNull();
    // A drill and a renewal are never live items.
    const d = foldAll(chain([accepted({ request: DRILL.request, act_hash: DRILL.act_hash, drill: true })]));
    expect(d.active.size).toBe(0);
  });
});

describe("appending", () => {
  it("writes each entry once under its seq, echoes it, and swaps the head", async () => {
    const { bucket, lines, open } = setup();
    const ledger = await open();
    const r1 = await ledger.append({ kind: "plan" });
    const r2 = await ledger.append(accepted());
    expect(r1).toMatchObject({ ok: true, echo: "ok", head: "written" });
    expect(r2).toMatchObject({ ok: true, echo: "ok", head: "written" });
    if (!r2.ok) throw new Error("unreachable");
    expect(r2.entry).toMatchObject({ seq: 1, at: "2026-10-19T12:00:02Z", verifier_build: BUILD });
    const stored = bucket.latest(`${ROOT}${ledgerKey(1)}`)?.body.toString();
    expect(stored).toBe(canon(r2.entry));
    expect(lines.map((l) => [l.group, l.stream])).toEqual([
      [ECHO_GROUP, ECHO_STREAM],
      [ECHO_GROUP, ECHO_STREAM],
    ]);
    expect(lines[1]?.message).toBe(stored);
    expect(bucket.latest(`${ROOT}${HEAD_KEY}`)?.body.toString()).toBe(canon(headOf(ledger.state)));
    expect(await loadLedger(setupStore(bucket))).toMatchObject({ ok: true, headLags: false });
  });

  it("stops when another writer holds the slot, and never overwrites it", async () => {
    const { bucket, open } = setup();
    const ledger = await open();
    const rival = await open();
    expect(await rival.append({ kind: "plan" })).toMatchObject({ ok: true });
    const before = bucket.latest(`${ROOT}${ledgerKey(0)}`)?.body.toString();
    expect(await ledger.append({ kind: "plan" })).toEqual({ ok: false, reason: "lost_race" });
    expect(ledger.stopped).toBe(true);
    expect(await ledger.append({ kind: "plan" })).toEqual({ ok: false, reason: "stopped" });
    expect(bucket.latest(`${ROOT}${ledgerKey(0)}`)?.body.toString()).toBe(before);
  });

  it("answers unwritten when the write's answer is lost, so the caller makes no call", async () => {
    const { bucket, open } = setup();
    const ledger = await open();
    bucket.override = (req) => (req.method === "PUT" ? { status: 500, headers: {}, body: Buffer.alloc(0) } : null);
    expect(
      await ledger.append({ kind: "intent", act_hash: ACT, call: call(0, { recorded_prior: { groups: [] } }) }),
    ).toEqual({ ok: false, reason: "unwritten" });
    expect(ledger.stopped).toBe(true);
  });

  it("refuses an invalid draft without writing", async () => {
    const { bucket, open } = setup();
    const ledger = await open();
    expect(await ledger.append({ kind: "refused", act_hash: ACT })).toMatchObject({ ok: false, reason: "invalid" });
    expect(bucket.objects).toEqual([]);
  });

  it("keeps the stored entry when the echo fails", async () => {
    const { bucket, echo, open } = setup();
    const ledger = await open();
    echo.fail = true;
    expect(await ledger.append({ kind: "plan" })).toMatchObject({ ok: true, echo: "failed", head: "written" });
    expect(bucket.latest(`${ROOT}${ledgerKey(0)}`)).toBeDefined();
  });
});

function setupStore(bucket: Bucket): DefendStore {
  const s3 = s3Client({ region: "eu-west-1", credentials: () => CREDS, transport: bucket.transport });
  return new DefendStore({ s3, bucket: "wd-state", instance: "prod" });
}

describe("loading", () => {
  async function written(n: number) {
    const ctx = setup();
    const ledger = await ctx.open();
    await ledger.append(accepted());
    for (let i = 1; i < n; i++) await ledger.append({ kind: "plan" });
    return { ...ctx, ledger };
  }

  it("folds the stored chain to the state the writer holds", async () => {
    const { store, ledger } = await written(3);
    const loaded = await loadLedger(store);
    expect(loaded.ok).toBe(true);
    if (!loaded.ok) return;
    expect(loaded.state.tip).toEqual(ledger.state.tip);
    expect([...loaded.state.decided]).toEqual([ACT]);
    expect(canon(headOf(loaded.state))).toBe(canon(headOf(ledger.state)));
  });

  it("resumes from a state folded earlier, re-anchored on the stored tip", async () => {
    const { store, ledger } = await written(2);
    const earlier = ledger.state;
    await ledger.append({ kind: "plan" });
    const loaded = await loadLedger(store, earlier);
    expect(loaded).toMatchObject({ ok: true, state: { tip: ledger.state.tip } });
    const forged = { ...earlier, tip: { seq: 1, hash: "f".repeat(64) } };
    expect(await loadLedger(store, forged)).toEqual({ ok: false, reason: "ledger_broken" });
  });

  it("calls a second version or a delete marker on an entry tampered", async () => {
    const { bucket, store } = await written(2);
    bucket.put(`${ROOT}${ledgerKey(1)}`, "{}");
    expect(await loadLedger(store)).toEqual({ ok: false, reason: "tampered" });
    const other = await written(2);
    other.bucket.put(`${ROOT}${ledgerKey(1)}`, "", { deleteMarker: true });
    expect(await loadLedger(other.store)).toEqual({ ok: false, reason: "tampered" });
  });

  it("calls a gap, a stray key, a forged entry or a head the chain does not reach broken", async () => {
    const gap = await written(1);
    gap.bucket.put(`${ROOT}${ledgerKey(2)}`, "{}");
    expect(await loadLedger(gap.store)).toEqual({ ok: false, reason: "ledger_broken" });
    const stray = await written(1);
    stray.bucket.put(`${ROOT}defend/ledger/latest.json`, "{}");
    expect(await loadLedger(stray.store)).toEqual({ ok: false, reason: "ledger_broken" });
    // An entry written by someone else into the next slot: well formed, but not on the chain.
    const forged = await written(1);
    const [fake] = chain([{ kind: "plan" }, { kind: "resumed" }]).slice(1);
    forged.bucket.put(`${ROOT}${ledgerKey(1)}`, canon(fake));
    expect(await loadLedger(forged.store)).toEqual({ ok: false, reason: "ledger_broken" });
    // A head that claims more than the chain holds, or other live items.
    const ahead = await written(1);
    const head = JSON.parse(ahead.bucket.latest(`${ROOT}${HEAD_KEY}`)?.body.toString() ?? "") as Obj;
    ahead.bucket.put(`${ROOT}${HEAD_KEY}`, canon({ ...head, seq: 5 }));
    expect(await loadLedger(ahead.store)).toEqual({ ok: false, reason: "ledger_broken" });
    const emptied = await written(1);
    emptied.bucket.put(`${ROOT}${HEAD_KEY}`, canon({ ...head, active: [] }));
    expect(await loadLedger(emptied.store)).toEqual({ ok: false, reason: "ledger_broken" });
  });

  it("reports a head that trails the chain, and the next writer repairs it", async () => {
    const { bucket, store, open } = await written(1);
    // A sweep ended between an append and its head swap.
    const tip = JSON.parse(bucket.latest(`${ROOT}${ledgerKey(0)}`)?.body.toString() ?? "") as DefendEntry;
    const next = sealEntry({ kind: "plan" }, tip, CTX);
    bucket.put(`${ROOT}${ledgerKey(1)}`, canon(next));
    const loaded = await loadLedger(store);
    expect(loaded).toMatchObject({ ok: true, headLags: true });
    const ledger = await open();
    expect(await ledger.repairHead()).toBe("written");
    expect(await loadLedger(store)).toMatchObject({ ok: true, headLags: false });
    expect(await ledger.repairHead()).toBe("current");
  });

  it("resumes a warm fold past a head whose swap failed", async () => {
    const { store, ledger } = await written(2);
    vi.spyOn(store, "swapHead").mockRejectedValueOnce(new Error("503"));
    expect(await ledger.append({ kind: "plan" })).toMatchObject({ ok: true, head: "failed" });
    const warm = await loadLedger(store, ledger.state);
    expect(warm).toMatchObject({ ok: true, headLags: true, state: { tip: ledger.state.tip } });
    if (!warm.ok) return;
    expect(canon(headOf(warm.state))).toBe(canon(headOf(ledger.state)));
    expect(await ledger.repairHead()).toBe("written");
    expect(await loadLedger(store, ledger.state)).toMatchObject({ ok: true, headLags: false });
  });

  it("calls a deleted head tampered", async () => {
    const { bucket, store } = await written(1);
    bucket.put(`${ROOT}${HEAD_KEY}`, "", { deleteMarker: true });
    expect(await loadLedger(store)).toEqual({ ok: false, reason: "tampered" });
  });

  it("calls a head delete marker buried below the first listing page tampered", async () => {
    const { bucket, store } = await written(1);
    const headBody = bucket.latest(`${ROOT}${HEAD_KEY}`)?.body.toString() ?? "{}";
    bucket.put(`${ROOT}${HEAD_KEY}`, "", { deleteMarker: true });
    for (let i = 0; i < 1005; i++) bucket.put(`${ROOT}${HEAD_KEY}`, headBody);
    expect(await loadLedger(store)).toEqual({ ok: false, reason: "tampered" });
  });
});

describe("the two live pools", () => {
  it("names a standing order's acts by their standing_fired entries, and nothing a person signed", () => {
    const entries = [
      { kind: "standing_fired", act_hash: "1".repeat(64) },
      { kind: "accepted", act_hash: "2".repeat(64) },
      { kind: "plan_cursor", act_hash: "3".repeat(64) },
      { kind: "standing_fired", act_hash: "4".repeat(64) },
    ];
    expect([...orderActs(entries)].sort()).toEqual(["1".repeat(12), "4".repeat(12)]);
  });

  it("holds room for both: the people's fifty, the orders' hundred, and the ledger's whole capacity for both", () => {
    expect(MAX_ACTIVE).toBe(MAX_PEOPLE_ACTIVE + MAX_ORDER_ACTIVE);
    expect(MAX_PEOPLE_ACTIVE).toBe(50);
  });

  it("keeps every people's live view off the orders' pool: the plan, single-act and follow views drop order acts", () => {
    // Each view the people's live caps read (liveItemsHit, liveCapHit) skips an act a standing_fired entry wrote, so
    // a swarm that fills the orders' pool never refuses a person's plan, single act or follow clause.
    for (const [file, fn] of [
      ["steps-plan-acts.ts", "function live(s: ActSweep)"],
      ["steps-acts.ts", "function liveViews(s: ActSweep)"],
      ["follow/step.ts", "function liveOf(s: FollowSweep)"],
    ] as const) {
      const text = readFileSync(join(import.meta.dirname, file), "utf8");
      const body = text.slice(text.indexOf(fn), text.indexOf("\n  }\n", text.indexOf(fn)));
      expect(body, file).toMatch(/orderActs\(/);
      expect(body, file).toMatch(/orders\.has\(a\.act12\)/);
    }
  });
});
