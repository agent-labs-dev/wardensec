import { describe, expect, it } from "vitest";
import { EVENT_FAMILIES, EventFamily, LOOKUP_FAMILY_ORDER } from "../model/event.js";
import { isSelfCode, selfCodeArea, selfCodeSpec } from "../rules/selfcodes/index.js";
import type { SelfSignal } from "../rules/types.js";
import type { TrailEvent } from "../verifier/trail-confirm.js";
import {
  type AuditInputs,
  type AuditLedgerEntry,
  DEFEND_AUDIT_CODES,
  DEFEND_ISSUER_ROLES,
  evaluateDefendAudit,
  owedCalls,
  recognise,
} from "./audit.js";

// (self-recognition by issuer), 3.16 (DefendFootprint), 3.17 (DefendLiveness).

const A = "222222222222";
const B = "333333333333";
const OUT = "444444444444";
const ACT_ROLE = `arn:aws:iam::${A}:role/Wardensec-Defend-Act`;
const K8S_ROLE = `arn:aws:iam::${A}:role/Wardensec-Defend-K8s`;
const NOW = Date.parse("2026-10-20T12:00:00Z");
const MIN = 60_000;
const iso = (ms: number) => new Date(ms).toISOString();
const ACT32 = "ab".repeat(16);
const KEY1 = "ASIAAAAAAAAAAAAAAAA1";
const KEY2 = "ASIAAAAAAAAAAAAAAAA2";
const ROGUE = "ASIAAAAAAAAAAAAAAAA9";

let n = 0;
function event(o: {
  key?: string;
  issuer?: string | null;
  issuerType?: string;
  source?: string | null;
  readOnly?: boolean;
  errorCode?: string;
  request?: string;
  at?: number;
  name?: string;
}): TrailEvent {
  n++;
  const issuer = o.issuer === undefined ? ACT_ROLE : o.issuer;
  const key = o.key ?? KEY1;
  const record = {
    eventVersion: "1.09",
    eventID: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
    eventTime: iso(o.at ?? NOW - 90 * MIN),
    eventSource: "iam.amazonaws.com",
    eventName: o.name ?? "AttachRolePolicy",
    requestID: o.request ?? `req-${n}`,
    readOnly: o.readOnly ?? false,
    recipientAccountId: A,
    ...(o.errorCode === undefined ? {} : { errorCode: o.errorCode }),
    userIdentity: {
      type: "AssumedRole",
      accessKeyId: key,
      sessionContext: {
        ...(issuer === null
          ? {}
          : {
              sessionIssuer: {
                type: o.issuerType ?? "Role",
                arn: issuer,
                principalId: "AROAEXAMPLEEXAMPLE01",
                accountId: issuer.split(":")[4],
              },
            }),
        ...(o.source === null ? {} : { sourceIdentity: o.source ?? `wd-defend-${ACT32}` }),
      },
    },
  };
  return {
    eventName: record.eventName,
    eventSource: record.eventSource,
    readOnly: String(record.readOnly),
    accessKeyId: key,
    cloudTrailEvent: JSON.stringify(record),
  };
}

function applied(o: {
  key?: string;
  kind?: "applied" | "step_failed" | "intent";
  at?: number;
  op?: string;
  outcome?: string;
  request?: string;
  mode?: string;
  drill?: boolean;
  region?: string;
  account?: string;
}): AuditLedgerEntry {
  const kind = o.kind ?? "applied";
  return {
    kind,
    at: iso(o.at ?? NOW - 90 * MIN),
    drill: o.drill ?? false,
    call: {
      op: o.op ?? "attach_role_policy",
      account: o.account ?? A,
      region: o.region ?? "global",
      session: { access_key_id: o.key ?? KEY1, mode: o.mode ?? "act" },
      ...(kind === "intent" ? {} : { outcome: o.outcome ?? "ok" }),
      ...(o.request === undefined ? {} : { aws_request_id: o.request }),
    },
  };
}

const read = <T>(value: T) => ({ status: "read" as const, value });
const refused = { status: "refused" as const, reason: "AccessDenied" };

function inputs(o: Partial<AuditInputs> & { events?: TrailEvent[]; entries?: AuditLedgerEntry[] } = {}): AuditInputs {
  return {
    now: NOW,
    hub_account: "111111111111",
    iam_region: "us-east-1",
    accounts: [A, B],
    enabled: true,
    ledger: read(o.entries ?? []),
    trail: [
      {
        account: A,
        region: "us-east-1",
        read: read({ from: iso(NOW - 4 * 60 * MIN), to: iso(NOW - 1 * MIN), events: o.events ?? [] }),
      },
      {
        account: B,
        region: "us-east-1",
        read: read({ from: iso(NOW - 4 * 60 * MIN), to: iso(NOW - MIN), events: [] }),
      },
    ],
    seen: [],
    tick: read({ last_healthy_at: iso(NOW - 2 * MIN) }),
    live: read([]),
    ...o,
  };
}

const codes = (r: ReturnType<typeof evaluateDefendAudit>) => r.signals.map((s) => s.code);

describe("the defend event family", () => {
  it("is a declared family read by issuer, never by name, and never by LookupEvents", () => {
    expect(EventFamily.options).toContain("defend");
    expect(EVENT_FAMILIES.defend).toEqual([]);
    expect(LOOKUP_FAMILY_ORDER).not.toContain("defend");
  });
});

describe("self-recognition by issuer (3.14)", () => {
  it("is own only for a Defend role issuer in scope wearing wd-defend-*", () => {
    const scope = [A, B];
    expect(recognise(event({}), scope)).toBe("own");
    expect(recognise(event({ issuer: K8S_ROLE }), scope)).toBe("own");
    expect(DEFEND_ISSUER_ROLES).toEqual(["Wardensec-Defend-Act", "Wardensec-Defend-K8s"]);
  });

  it("calls the string worn by any other issuer spoofed, case ignored", () => {
    const scope = [A, B];
    expect(recognise(event({ issuer: `arn:aws:iam::${A}:role/Admin` }), scope)).toBe("spoofed");
    expect(recognise(event({ issuer: `arn:aws:iam::${A}:role/Admin`, source: "WD-DEFEND-0000" }), scope)).toBe(
      "spoofed",
    );
    // The Defend role name in an account outside scope, a role path, an issuer that is not a role, no issuer at all.
    expect(recognise(event({ issuer: `arn:aws:iam::${OUT}:role/Wardensec-Defend-Act` }), scope)).toBe("spoofed");
    expect(recognise(event({ issuer: `arn:aws:iam::${A}:role/x/Wardensec-Defend-Act` }), scope)).toBe("spoofed");
    expect(recognise(event({ issuerType: "User" }), scope)).toBe("spoofed");
    expect(recognise(event({ issuer: null }), scope)).toBe("spoofed");
  });

  it("is a Defend-role event (not own) when the issuer is ours but the identity is not", () => {
    expect(recognise(event({ source: null }), [A])).toBe("defend_role");
    expect(recognise(event({ source: "someone" }), [A])).toBe("defend_role");
  });

  it("is other when neither the issuer nor the identity is Defend's, and for an unreadable record", () => {
    expect(recognise(event({ issuer: `arn:aws:iam::${A}:role/Admin`, source: null }), [A])).toBe("other");
    expect(recognise({ ...event({}), cloudTrailEvent: "{not json" }, [A])).toBe("other");
  });

  it("raises DEFEND_IDENTITY_SPOOFED (critical) for every spoofed event the run saw, once per event", () => {
    const spoof = event({ issuer: `arn:aws:iam::${A}:role/Admin` });
    const r = evaluateDefendAudit(inputs({ seen: [spoof, spoof, event({ source: null, issuer: null })] }));
    expect(codes(r)).toEqual(["DEFEND_IDENTITY_SPOOFED"]);
    const s = r.signals[0];
    expect(s?.account).toBe(A);
    // Subjects and facts carry only AWS-written ids and fixed words: never the role name or the worn string.
    expect(JSON.stringify(s)).not.toContain("Admin");
    expect(JSON.stringify(s)).not.toContain("wd-defend");
  });
});

describe("C10 DefendFootprint (3.16)", () => {
  it("passes when every Defend-role write maps to an applied entry and every old applied entry to an event", () => {
    const r = evaluateDefendAudit(
      inputs({ events: [event({ request: "r1" })], entries: [applied({ request: "r1" })] }),
    );
    expect(r.signals).toEqual([]);
    expect(r.c10.status).toBe("PASS");
    expect(r.c10.writes).toBe(1);
    expect(r.c10.matched).toBe(1);
  });

  it("maps a write by its access key to the call's single-use credential (a multi-write call is one entry)", () => {
    const evs = [event({ name: "CreateTags" }), event({ name: "ModifyNetworkInterfaceAttribute" })];
    const r = evaluateDefendAudit(
      inputs({ events: evs, entries: [applied({ op: "isolate_enis", region: "us-east-1" })] }),
    );
    expect(r.c10.status).toBe("PASS");
    expect(r.c10.matched).toBe(2);
  });

  it("raises DEFEND_UNLEDGERED_WRITE for a Defend-role write whose key no entry holds", () => {
    const r = evaluateDefendAudit(inputs({ events: [event({ key: ROGUE })], entries: [] }));
    expect(codes(r)).toEqual(["DEFEND_UNLEDGERED_WRITE"]);
    expect(r.c10.status).toBe("FAIL");
    expect(r.signals[0]?.subject).toBe(`access_key:${ROGUE}`);
  });

  it("catches a Defend-role write with no source identity (a planted write)", () => {
    const r = evaluateDefendAudit(inputs({ events: [event({ key: ROGUE, source: null })] }));
    expect(codes(r)).toEqual(["DEFEND_UNLEDGERED_WRITE"]);
  });

  it("a clean write needs an applied entry; a step_failed entry covers only the error it answered", () => {
    const failed = applied({ kind: "step_failed", outcome: "AccessDenied" });
    expect(codes(evaluateDefendAudit(inputs({ events: [event({})], entries: [failed] })))).toEqual([
      "DEFEND_UNLEDGERED_WRITE",
    ]);
    expect(
      codes(evaluateDefendAudit(inputs({ events: [event({ errorCode: "AccessDenied" })], entries: [failed] }))),
    ).toEqual([]);
  });

  it("gives an in-flight call (intent written, outcome not yet) an hour before its write is unledgered", () => {
    const intent = applied({ kind: "intent" });
    const young = evaluateDefendAudit(inputs({ events: [event({ at: NOW - 20 * MIN })], entries: [intent] }));
    expect(young.signals).toEqual([]);
    expect(young.c10.pending).toBe(1);
    const old = evaluateDefendAudit(inputs({ events: [event({ at: NOW - 70 * MIN })], entries: [intent] }));
    expect(codes(old)).toEqual(["DEFEND_UNLEDGERED_WRITE"]);
  });

  it("ignores read events and counts dry-run events separately, never as writes", () => {
    const evs = [
      event({ readOnly: true, key: ROGUE }),
      event({ errorCode: "Client.DryRunOperation", key: KEY2 }),
      event({ errorCode: "Client.DryRunOperation", key: ROGUE }),
    ];
    const r = evaluateDefendAudit(
      inputs({ events: evs, entries: [applied({ key: KEY2, mode: "dryrun", drill: true })] }),
    );
    expect(r.signals).toEqual([]);
    expect(r.c10.writes).toBe(0);
    expect(r.c10.read_only).toBe(1);
    expect(r.c10.dry_runs).toEqual({ ledgered: 1, unledgered: 1 });
  });

  it("raises DEFEND_UNCONFIRMED for an applied entry older than an hour with no event in a window that covers it", () => {
    const r = evaluateDefendAudit(inputs({ events: [], entries: [applied({ request: "r1" })] }));
    expect(codes(r)).toEqual(["DEFEND_UNCONFIRMED"]);
    expect(r.c10.missing).toBe(1);
    expect(r.c10.status).toBe("FAIL");
  });

  it("wants the recorded request id among the key's events", () => {
    const r = evaluateDefendAudit(
      inputs({ events: [event({ request: "other" })], entries: [applied({ request: "r1" })] }),
    );
    expect(codes(r)).toEqual(["DEFEND_UNCONFIRMED"]);
  });

  it("expects no event for a young entry, a k8s call, a dry run, a drill, an `already` call or one outside the window", () => {
    const entries = [
      applied({ key: "ASIAAAAAAAAAAAAAAAB1", at: NOW - 30 * MIN }),
      applied({ key: "ASIAAAAAAAAAAAAAAAB2", op: "label_pod" }),
      applied({ key: "ASIAAAAAAAAAAAAAAAB3", mode: "dryrun" }),
      applied({ key: "ASIAAAAAAAAAAAAAAAB4", drill: true }),
      applied({ key: "ASIAAAAAAAAAAAAAAAB5", outcome: "already" }),
      applied({ key: "ASIAAAAAAAAAAAAAAAB6", at: NOW - 6 * 60 * MIN }),
    ];
    const r = evaluateDefendAudit(inputs({ entries }));
    expect(r.signals).toEqual([]);
    expect(r.c10.status).toBe("PASS");
  });

  it("never reads a refused trail or ledger as absence: a gap, PARTIAL, and no finding it cannot prove", () => {
    const noTrail = evaluateDefendAudit(
      inputs({ entries: [applied({})], trail: [{ account: A, region: "us-east-1", read: refused }] }),
    );
    expect(noTrail.signals).toEqual([]);
    expect(noTrail.c10.status).toBe("PARTIAL");
    expect(noTrail.gaps).toContainEqual({
      control: "C10",
      account: A,
      region: "us-east-1",
      read: "trail",
      reason: "AccessDenied",
    });

    const unread = evaluateDefendAudit(inputs({ entries: [applied({ account: B, region: "eu-west-1" })] }));
    expect(unread.signals).toEqual([]);
    expect(unread.gaps).toContainEqual({
      control: "C10",
      account: B,
      region: "eu-west-1",
      read: "trail",
      reason: "not_read",
    });
    const none = evaluateDefendAudit(inputs({ accounts: [A, B, OUT] }));
    expect(none.c10.status).toBe("PARTIAL");
    expect(none.gaps).toContainEqual({
      control: "C10",
      account: OUT,
      region: "us-east-1",
      read: "trail",
      reason: "not_read",
    });

    const noLedger = evaluateDefendAudit(inputs({ events: [event({ key: ROGUE })], ledger: refused }));
    expect(noLedger.signals).toEqual([]);
    expect(noLedger.c10.status).toBe("PARTIAL");
  });

  it("files only Defend-role events under C10, and still runs with Defend off (a leftover role's write)", () => {
    const others = event({ issuer: `arn:aws:iam::${A}:role/Admin`, source: null, key: ROGUE });
    expect(evaluateDefendAudit(inputs({ events: [others] })).c10.writes).toBe(0);
    const off = evaluateDefendAudit(inputs({ enabled: false, events: [event({ key: ROGUE })] }));
    expect(codes(off)).toEqual(["DEFEND_UNLEDGERED_WRITE"]);
    expect(off.c11.status).toBe("NA");
  });

  it("treats an unreadable event record as a write it cannot map", () => {
    const bad = { ...event({ key: ROGUE }), cloudTrailEvent: "{" };
    const r = evaluateDefendAudit(inputs({ events: [bad] }));
    expect(codes(r)).toEqual(["DEFEND_UNLEDGERED_WRITE"]);
  });
});

describe("C11 DefendLiveness (3.17)", () => {
  it("passes with a fresh healthy tick and no live act past its box", () => {
    const r = evaluateDefendAudit(inputs({ live: read([{ act12: "abcdefabcdef", item: 0, expires_at: iso(NOW) }]) }));
    expect(r.c11.status).toBe("PASS");
  });

  it("raises DEFEND_VERIFIER_SILENT when the last healthy tick is older than ten minutes, or there is none", () => {
    expect(codes(evaluateDefendAudit(inputs({ tick: read({ last_healthy_at: iso(NOW - 11 * MIN) }) })))).toEqual([
      "DEFEND_VERIFIER_SILENT",
    ]);
    expect(codes(evaluateDefendAudit(inputs({ tick: read({ last_healthy_at: null }) })))).toEqual([
      "DEFEND_VERIFIER_SILENT",
    ]);
    expect(codes(evaluateDefendAudit(inputs({ tick: read({ last_healthy_at: iso(NOW - 9 * MIN) }) })))).toEqual([]);
  });

  it("raises DEFEND_REVERT_OVERDUE for a live act more than ten minutes past its expiry", () => {
    const live = read([
      { act12: "abcdefabcdef", item: 0, expires_at: iso(NOW - 11 * MIN) },
      { act12: "abcdefabcdef", item: 1, expires_at: iso(NOW - 9 * MIN) },
    ]);
    const r = evaluateDefendAudit(inputs({ live }));
    expect(codes(r)).toEqual(["DEFEND_REVERT_OVERDUE"]);
    expect(r.signals[0]?.subject).toBe("act:abcdefabcdef.0");
    expect(r.c11.status).toBe("FAIL");
  });

  it("is not a pass when the tick or the live items cannot be read", () => {
    const r = evaluateDefendAudit(inputs({ tick: refused, live: refused }));
    expect(r.signals).toEqual([]);
    expect(r.c11.status).toBe("PARTIAL");
    expect(r.gaps.filter((g) => g.control === "C11").map((g) => g.read)).toEqual(["tick", "live"]);
  });

  it("is not applicable while Defend is off", () => {
    const r = evaluateDefendAudit(inputs({ enabled: false, tick: read({ last_healthy_at: null }) }));
    expect(r.signals).toEqual([]);
    expect(r.c11.status).toBe("NA");
  });
});

describe("the closed codes", () => {
  it("raises only declared codes", () => {
    expect([...DEFEND_AUDIT_CODES].sort()).toEqual([
      "DEFEND_IDENTITY_SPOOFED",
      "DEFEND_REVERT_OVERDUE",
      "DEFEND_UNCONFIRMED",
      "DEFEND_UNLEDGERED_WRITE",
      "DEFEND_VERIFIER_SILENT",
    ]);
  });
});

// the audit's codes are registered self codes, so its signals join the run's self signals as they are; a silent
// verifier pages.
describe("the audit's codes are routed", () => {
  it("registers every audit code in the defend area with a runbook and a channel", () => {
    for (const code of DEFEND_AUDIT_CODES) {
      expect(isSelfCode(code), code).toBe(true);
      expect(selfCodeArea(code), code).toBe("defend");
      expect(selfCodeSpec(code).runbook, code).toBe("R-defend-audit");
    }
    expect(selfCodeSpec("DEFEND_VERIFIER_SILENT")).toMatchObject({ band: ["critical", "critical"], channel: "pager" });
  });

  it("raises DEFEND_VERIFIER_SILENT as a self signal of the hub when no healthy tick was read", () => {
    const r = evaluateDefendAudit(inputs({ tick: read({ last_healthy_at: null }) }));
    const silent: SelfSignal[] = r.signals.filter((s) => s.code === "DEFEND_VERIFIER_SILENT");
    expect(silent).toEqual([{ code: "DEFEND_VERIFIER_SILENT", account: "111111111111", subject: "defend.tick" }]);
  });
});

describe("Defend audit from the ledger, by lookup and the lane together", () => {
  const lookup = (key: string, events: TrailEvent[], from = NOW - 4 * 60 * MIN) => ({
    account: A,
    region: "us-east-1",
    key,
    read: read({ from: iso(from), to: iso(NOW), events }),
  });
  const laneRefused: AuditInputs["trail"] = [
    { account: A, region: "us-east-1", read: refused },
    { account: B, region: "us-east-1", read: read({ from: iso(NOW - 4 * 60 * MIN), to: iso(NOW), events: [] }) },
  ];

  it("a write the lane missed but the lookup by its key shows is confirmed, and the direction is whole", () => {
    const r = evaluateDefendAudit(
      inputs({
        entries: [applied({ request: "r-1" })],
        confirm: [lookup(KEY1, [event({ request: "r-1" })])],
      }),
    );
    expect(codes(r)).toEqual([]);
    expect(r.c10.whole).toEqual({ trail: true, from_trail: true, from_ledger: true });
  });

  it("a lookup that read the key's window and holds no write proves DEFEND_UNCONFIRMED even with the lane refused", () => {
    const r = evaluateDefendAudit(
      inputs({ entries: [applied({ request: "r-1" })], trail: laneRefused, confirm: [lookup(KEY1, [])] }),
    );
    expect(codes(r)).toEqual(["DEFEND_UNCONFIRMED"]);
    // The lane's refusal leaves the trail's half unproven; the ledger's half was decided by the lookup.
    expect(r.c10.whole).toEqual({ trail: false, from_trail: false, from_ledger: true });
  });

  it("a refused lookup with a refused lane is undecided: no finding, and the direction is not whole", () => {
    const r = evaluateDefendAudit(
      inputs({ entries: [applied({})], trail: laneRefused, confirm: [{ ...lookup(KEY1, []), read: refused }] }),
    );
    expect(codes(r)).toEqual([]);
    expect(r.c10.whole.from_ledger).toBe(false);
  });

  it("a lookup's read-only or dry-run events never confirm a write", () => {
    const r = evaluateDefendAudit(
      inputs({
        entries: [applied({})],
        trail: laneRefused,
        confirm: [lookup(KEY1, [event({ readOnly: true }), event({ errorCode: "Client.DryRunOperation" })])],
      }),
    );
    expect(codes(r)).toEqual(["DEFEND_UNCONFIRMED"]);
  });

  it("a fence op the writer performs is never owed a trail: the act role's only call is a Lambda data event", () => {
    const entries = [applied({ op: "write_role_fence" }), applied({ op: "remove_user_fence", key: KEY2 })];
    expect(owedCalls(entries, NOW, NOW - 6 * 60 * MIN, "us-east-1")).toEqual([]);
    expect(codes(evaluateDefendAudit(inputs({ entries })))).toEqual([]);
  });

  it("owes one lookup per account, region and key, inside the window, an hour after the call", () => {
    const entries = [
      applied({ at: NOW - 3 * 60 * MIN }),
      applied({ at: NOW - 2 * 60 * MIN }),
      applied({ key: KEY2, region: "eu-west-1", at: NOW - 90 * MIN }),
      applied({ key: ROGUE, at: NOW - 30 * MIN }), // too young
      applied({ key: "ASIAAAAAAAAAAAAAAAA7", at: NOW - 9 * 60 * MIN }), // before the window
    ];
    expect(owedCalls(entries, NOW, NOW - 6 * 60 * MIN, "us-east-1")).toEqual([
      { account: A, region: "us-east-1", key: KEY1, at: NOW - 3 * 60 * MIN },
      { account: A, region: "eu-west-1", key: KEY2, at: NOW - 90 * MIN },
    ]);
  });
});
