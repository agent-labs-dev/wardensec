import { describe, expect, it } from "vitest";
import { ACCOUNT, event, finding, RUN_ID } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../model/finding.js";
import type { Tid } from "../model/primitives.js";
import { actorsOf } from "./actor.js";
import type { CaseStatement } from "./casefile.js";
import { buildCaseSeeds } from "./cases.js";
import { lockstepPartners } from "./check/coord/lockstep.js";
import { callsOf } from "./check/coord/pace.js";
import { originOf } from "./check/coord/replicates.js";
import { checkFollowedByTamper } from "./check/followed_by_tamper.js";
import { checkMinted } from "./check/minted.js";
import { checkSeenActive } from "./check/seen_active.js";
import { lineageTree } from "./lineage.js";
import { factsOf, signalsOf } from "./status.js";
import { buildEvidenceStore, judgedCall, judgedRef } from "./store.js";
import { coordinationCandidates } from "./swarm.js";

// A case is made of judged things only: a call made before the install first watched, or one proven the install's own
// deployment, never joins, grows, anchors or signals a case. Only a judged act on a resolved target is an attack signal.

const tid = (n: number): Tid => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (n: number): string => n.toString(16).padStart(32, "0");
const WATCH = "2026-09-08T06:00:00.000Z";
const T = (min: number): string => new Date(Date.parse(WATCH) + min * 60_000).toISOString();

// A call `min` minutes after the watch start (negative: before it) by key `key`.
function call(n: number, min: number, key: string, over: Partial<EventRecord> = {}): EventRecord {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time: T(min),
      event_name: "ListUsers",
      read_only: true,
      request: {},
      response_ref: undefined,
      resources: [],
      ...over,
      principal: { ...base.principal, arn_h: h(1000 + n), handle: `user-${n}`, access_key_h: key, ...over.principal },
    }),
  ) as EventRecord;
}

function fnd(
  n: number,
  rule: string,
  refs: readonly string[],
  facts: Finding["facts"] = {},
  over: Partial<Finding> = {},
) {
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`judged-${n}`]);
  return {
    ...finding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule,
    mode: "log",
    state: "NEW",
    severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
    first_seen: T(60),
    last_seen: T(60),
    evidence: refs.map((ref) => ({ ref, fields: ["event_name"], ahash_at_eval: "a".repeat(64) })),
    facts,
    ...over,
  } as Finding;
}

function storeOf(
  events: EventRecord[],
  findings: Finding[] = [],
  deployment: Tid[] = [],
  watch: string | null = WATCH,
  now: string = T(120),
) {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "log",
    aws_now: now,
    horizon: now,
    evidence: [],
    events,
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["us-east-1"] }, clusters: [] },
    ...(watch === null ? {} : { watching_since: watch }),
    deployment,
  });
}

describe("the evidence store says once whether a call is judged", () => {
  const before = call(1, -1, h(1));
  const at = call(2, 0, h(1));
  const own = call(3, 5, h(1));
  const after = call(4, 5, h(1));
  const store = storeOf([before, at, own, after], [], [own.tid]);

  it("judges a call made at or after the watch start that is not the install's own deployment", () => {
    expect(judgedCall(store, before)).toBe(false);
    expect(judgedCall(store, at)).toBe(true);
    expect(judgedCall(store, own)).toBe(false);
    expect(judgedCall(store, after)).toBe(true);
  });

  it("reads a held call by its ref; an inventory record or a call the store does not hold is not history", () => {
    expect(judgedRef(store, before.tid)).toBe(false);
    expect(judgedRef(store, after.tid)).toBe(true);
    expect(judgedRef(store, "e/abcdefgh")).toBe(true);
    expect(judgedRef(store, tid(99))).toBe(true);
  });

  it("with no watch start recorded, judges every call but the install's own deployment", () => {
    const open = storeOf([before, own], [], [own.tid], null);
    expect(judgedCall(open, before)).toBe(true);
    expect(judgedCall(open, own)).toBe(false);
  });
});

describe("a case is made of judged things only", () => {
  it("a seed's refs and lineage keys leave out history and the install's own deployment", () => {
    const old = call(1, -30, h(7), { event_name: "CreateRole", read_only: false });
    const own = call(2, 10, h(8), { event_name: "AttachRolePolicy", read_only: false });
    const now = call(3, 30, h(9), { event_name: "CreateAccessKey", read_only: false });
    const f = fnd(1, "V-004", [old.tid, own.tid, now.tid], { calls: 3 });
    const { cases } = buildCaseSeeds(storeOf([old, own, now], [f], [own.tid]), []);
    expect(cases).toHaveLength(1);
    expect(cases[0]?.seed_refs).toEqual([now.tid]);
    expect(cases[0]?.lineage_keys).toEqual([`credential_lineage:${h(9)}`]);
  });

  it("two judged findings are not joined by a key only a history call shares", () => {
    const old1 = call(1, -30, h(7));
    const now1 = call(2, 30, h(8));
    const old2 = call(3, -20, h(7));
    const now2 = call(4, 40, h(9));
    const a = fnd(1, "V-004", [old1.tid, now1.tid]);
    const b = fnd(2, "V-004", [old2.tid, now2.tid]);
    const { cases } = buildCaseSeeds(storeOf([old1, now1, old2, now2], [a, b]), []);
    expect(cases).toHaveLength(2);
  });

  it("a tamper call made before the watch start does not follow an anchor", () => {
    const key = h(5);
    const anchor = call(1, -40, key, { event_name: "CreateAccessKey", read_only: false });
    const stop = call(2, -10, key, {
      event_name: "StopLogging",
      event_source: "cloudtrail.amazonaws.com",
      read_only: false,
    });
    const judged = storeOf([anchor, stop]);
    const claim = { t: "followed_by_tamper" as const, anchor: anchor.tid, within_minutes: 60 };
    expect(checkFollowedByTamper(claim, judged).status).not.toBe("confirmed");
    const later = storeOf([anchor, stop], [], [], T(-60));
    expect(checkFollowedByTamper(claim, later).status).toBe("confirmed");
  });

  it("the lineage tree grows only by judged records", () => {
    const key = h(5);
    const child = h(6);
    const origin = call(1, 10, key);
    const mintOld = call(2, -5, key, {
      event_name: "CreateAccessKey",
      read_only: false,
      response_ref: { access_key_h: child },
    } as Partial<EventRecord>);
    const mintNew = call(3, 20, key, {
      event_name: "CreateAccessKey",
      read_only: false,
      response_ref: { access_key_h: child },
    } as Partial<EventRecord>);
    const ofOld = lineageTree(origin.tid, storeOf([origin, mintOld]));
    expect(ofOld?.members).toEqual([origin.tid]);
    const ofNew = lineageTree(origin.tid, storeOf([origin, mintNew]));
    expect(ofNew?.members).toEqual([origin.tid, mintNew.tid]);
    expect(lineageTree(mintOld.tid, storeOf([origin, mintOld]))).toBeUndefined();
  });
});

describe("only a judged act on a resolved target is an attack signal", () => {
  const stop = (n: number, min: number) =>
    call(n, min, h(5), { event_name: "StopLogging", event_source: "cloudtrail.amazonaws.com", read_only: false });
  const tamper = (n: number, refs: readonly string[], facts: Finding["facts"], over: Partial<Finding> = {}) =>
    fnd(n, "V-002", refs, { check: "ev_trail_stop", keyed_by: "event", target: "trail", ...facts }, over);

  it("a judged call against a resolved trail is a tamper signal", () => {
    const e = stop(1, 10);
    const f = tamper(1, [e.tid], {});
    expect(signalsOf([f], storeOf([e], [f])).map((s) => s.kind)).toEqual(["tamper"]);
  });

  it("an unresolved target is no signal, in any state", () => {
    const e = stop(1, 10);
    for (const state of ["NEW", "UNOBSERVED", "PERSISTING"] as const) {
      const f = tamper(1, [e.tid], { check: "ev_bucket_unresolved", target: "unresolved" }, { state });
      expect(signalsOf([f], storeOf([e], [f]))).toEqual([]);
    }
  });

  it("a V-002 posture row (no call) is no signal", () => {
    const record = finding().evidence.map((c) => c.ref);
    const f = fnd(1, "V-002", record, { check: "detector_absent", keyed_by: "record" }, { state: "BASELINE" });
    expect(signalsOf([f], storeOf([], [f]))).toEqual([]);
  });

  it("a tamper whose held calls are all history or the install's own deployment is no signal", () => {
    const old = stop(1, -10);
    const own = stop(2, 10);
    const f = tamper(1, [old.tid, own.tid], {});
    expect(signalsOf([f], storeOf([old, own], [f], [own.tid]))).toEqual([]);
    const mixed = stop(3, 30);
    const g = tamper(2, [old.tid, mixed.tid], {});
    const [s] = signalsOf([g], storeOf([old, mixed], [g]));
    expect(s?.kind).toBe("tamper");
    expect(s?.at).toBe(T(60));
  });

  it("an alert cut made before the watch start is no signal; the same cut after it is", () => {
    const cut = (n: number, min: number) =>
      call(n, min, h(5), { event_name: "DeleteAlarms", event_source: "monitoring.amazonaws.com", read_only: false });
    const old = cut(1, -10);
    const f = fnd(1, "V-024", [old.tid], { check: "ALERT_CUT_EVENT" });
    expect(signalsOf([f], storeOf([old], [f]))).toEqual([]);
    const late = cut(2, 10);
    const g = fnd(2, "V-024", [late.tid], { check: "ALERT_CUT_EVENT" });
    expect(signalsOf([g], storeOf([late], [g])).map((s) => s.kind)).toEqual(["alert_cut"]);
  });
});

describe("every anchor reads judged records only", () => {
  // One principal, one key: a call before the watch start and one after it.
  const P = { arn_h: h(2000), handle: "user-900" };
  const K = h(21);
  const by = (n: number, min: number, over: Partial<EventRecord> = {}, key = K) =>
    call(n, min, key, { ...over, principal: { ...P, ...over.principal } } as Partial<EventRecord>);
  const mint = (n: number, min: number, child: string) =>
    by(n, min, {
      event_name: "CreateAccessKey",
      read_only: false,
      response_ref: { access_key_h: child },
    } as Partial<EventRecord>);
  const confirmed = (t: string, refs: readonly string[]) =>
    ({
      claim: { t },
      status: "confirmed",
      proposed_by: "code",
      cites: refs.map((ref) => ({ ref, fields: ["event_name"] })),
    }) as unknown as CaseStatement;

  it("a history call of a lineage key makes no actor", () => {
    const old = by(1, -30);
    const now = by(2, 30, { event_name: "CreateAccessKey", read_only: false });
    const f = fnd(1, "V-004", [now.tid]);
    const store = storeOf([old, now], [f]);
    const [seed] = buildCaseSeeds(store, []).cases;
    if (seed === undefined) throw new Error("no seed");
    const evidence = actorsOf(seed, [], store).actors.flatMap((a) => a.evidence);
    expect(evidence).toContain(now.tid);
    expect(evidence).not.toContain(old.tid);
  });

  it("a history call is no sighting of its key", () => {
    const old = by(1, -10);
    const store = storeOf([old], [], [], WATCH, T(60));
    expect(checkSeenActive({ t: "seen_active", subject: old.tid }, store).status).not.toBe("confirmed");
    const later = by(2, 10);
    const seen = checkSeenActive({ t: "seen_active", subject: old.tid }, storeOf([old, later], [], [], WATCH, T(60)));
    expect(seen.status).toBe("confirmed");
  });

  it("a principal's lineage starts at its earliest judged call, never at its history", () => {
    const old = by(1, -10);
    const now = by(2, 10);
    const o = originOf(P.handle, storeOf([old, now]));
    expect(o.ok && o.v.tid).toBe(now.tid);
  });

  it("a history call of another principal from the same network is no coordination candidate", () => {
    const src = { ip_class: "unknown", ip_h: h(30), net_h: h(31) };
    const origin = by(1, 10, { src } as Partial<EventRecord>);
    const old = call(2, -10, h(22), { src } as Partial<EventRecord>);
    const now = call(3, 20, h(23), { src } as Partial<EventRecord>);
    expect(coordinationCandidates(origin, storeOf([origin, old]))).toEqual([]);
    expect(coordinationCandidates(origin, storeOf([origin, old, now]))).toEqual([now.tid]);
  });

  it("a statement that cites only history is no fact; an anchor's qualifier is one only when every call it cites is judged", () => {
    const old = mint(1, -10, h(24));
    const use = call(2, 10, h(24));
    const store = storeOf([old, use]);
    expect(factsOf([confirmed("did", [old.tid])], [], store)).toEqual([]);
    expect(factsOf([confirmed("did", [old.tid, use.tid])], [], store).map((f) => f.kind)).toEqual(["statement"]);
    expect(factsOf([confirmed("minted", [old.tid, use.tid])], [], store)).toEqual([]);
    const fresh = mint(3, 5, h(24));
    expect(factsOf([confirmed("minted", [fresh.tid, use.tid])], [], storeOf([fresh, use])).map((f) => f.kind)).toEqual([
      "minted",
    ]);
  });

  it("a key minted before the watch start is no mint of the parent", () => {
    const child = h(25);
    const use = call(2, 10, child);
    const claim = { t: "minted" as const, parent: P.handle, child: use.tid };
    expect(checkMinted(claim, storeOf([mint(1, -10, child), use])).status).not.toBe("confirmed");
    expect(checkMinted(claim, storeOf([mint(3, 5, child), use])).status).toBe("confirmed");
  });

  it("a key minted before the watch start does not carry the anchor to a tamper", () => {
    const child = h(26);
    const anchor = by(1, 10);
    const stop = call(3, 20, child, {
      event_name: "StopLogging",
      event_source: "cloudtrail.amazonaws.com",
      read_only: false,
    });
    const claim = { t: "followed_by_tamper" as const, anchor: anchor.tid, within_minutes: 60 };
    expect(checkFollowedByTamper(claim, storeOf([mint(2, -5, child), anchor, stop])).status).not.toBe("confirmed");
    expect(checkFollowedByTamper(claim, storeOf([mint(2, 15, child), anchor, stop])).status).toBe("confirmed");
  });

  it("a seed counts only judged mints of its keys", () => {
    const old = mint(1, -10, h(27));
    const now = by(2, 30);
    const f = fnd(1, "V-004", [now.tid]);
    const [seed] = buildCaseSeeds(storeOf([old, now], [f]), []).cases;
    expect(seed?.shape.mint_events).toBe(0);
    const late = mint(3, 40, h(27));
    const [again] = buildCaseSeeds(storeOf([old, now, late], [f]), []).cases;
    expect(again?.shape.mint_events).toBe(1);
  });

  it("an actor's calls for pace and step are its judged calls, by its key on any principal and by its handle", () => {
    const old = by(1, -10);
    const now = by(2, 10);
    const other = call(3, -5, K);
    const store = storeOf([old, now, other]);
    const ofEvent = callsOf(now.tid, store);
    expect(ofEvent.ok && ofEvent.v.map((e) => e.tid)).toEqual([now.tid]);
    const ofHandle = callsOf(P.handle, store);
    expect(ofHandle.ok && ofHandle.v.map((e) => e.tid)).toEqual([now.tid]);
  });

  it("calls proven the install's own deployment move in step with nobody", () => {
    const anchors = [0, 1, 2, 3, 4].map((i) => by(10 + i, 10 + i));
    const own = [0, 1, 2, 3, 4].map((i) =>
      call(20 + i, 10 + i, h(28), { principal: { arn_h: h(3000) } } as Partial<EventRecord>),
    );
    const first = anchors[0] as EventRecord;
    const events = [...anchors, ...own];
    expect(
      lockstepPartners(
        first.tid,
        storeOf(
          events,
          [],
          own.map((e) => e.tid),
        ),
      ),
    ).toEqual([]);
    expect(lockstepPartners(first.tid, storeOf(events))).toEqual([own[0]?.tid]);
  });
});
