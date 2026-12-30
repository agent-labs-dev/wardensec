import { describe, expect, it } from "vitest";
import { type EventRecord, type Finding, type KeyedHash, sha256Hex } from "../model/index.js";
import { ACCOUNT, baseInput, event, healthyReceipts, REGION, receipt } from "../rules/__fixtures__/estate.js";
import { V017A } from "../rules/core/V-017a.js";
import { V018 } from "../rules/core/V-018.js";
import { V026 } from "../rules/core/V-026.js";
import { V043 } from "../rules/core/V-043.js";
import { V005 } from "../rules/crypto/V-005.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { type LearnOutput, learn } from "./learn.js";

// A whole warm-up, day by day: the rules judge the day against the days before it, then the learn step teaches the day
// less what the rules accused. What a routine does every day is quiet once the learning period ends, whatever its
// sessions are called; what it never did still fires.

const h = (s: string): KeyedHash => sha256Hex(s).slice(0, 32);
const OFFICE = h("203.0.113.0/24");
const ELSEWHERE = h("198.51.100.0/24");
const KEY = h("key/signing");
const ROLE = h("arn:aws:iam::123456789012:role/worker");
const DAY = 86_400_000;
const START = Date.parse("2026-08-01T00:00:00Z");
const RULES = [V005, V017A, V018, V026, V043];
const FAMILIES = ["sign", "ember_probe", "secret_recon", "compute", "identity", "write_sample"] as const;

type Routine = (day: number, at: (minute: number) => string) => EventRecord[];

function simulate(days: number, routine: Routine): { byDay: Finding[][]; last: LearnOutput } {
  let last: LearnOutput | undefined;
  const byDay: Finding[][] = [];
  for (let day = 1; day <= days; day++) {
    const midnight = START + (day - 1) * DAY;
    const iso = (ms: number): string => new Date(ms).toISOString();
    const date = iso(midnight).slice(0, 10);
    const now = iso(midnight + 23 * 3_600_000);
    const events = routine(day, (minute) => iso(midnight + 10 * 3_600_000 + minute * 60_000));
    const aggregates = last?.roll.aggregates ?? null;
    const history = last?.roll.scoped_history;
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          clock: { now },
          receipts: healthyReceipts(),
          aggregates,
          ...(history === undefined ? {} : { scoped_history: history }),
          events,
        }),
      ),
    );
    const out = runEngine(RULES, ctx, "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    byDay.push(out.findings);
    last = learn({
      previous: aggregates,
      ...(history === undefined ? {} : { previousHistory: history }),
      date,
      events,
      receipts: [receipt("cloudtrail-events")],
      scopes: [
        {
          account: ACCOUNT,
          region: REGION,
          from: iso(midnight),
          to: now,
          families: FAMILIES.map((family) => ({ family, status: "OK" as const, names: [] })),
        },
      ],
      fingerprintKeyId: "0123456789abcdef",
      run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
      now_ms: Date.parse(now),
      findings: out.findings,
      prior_index: null,
      accepts: [],
      hash_tid: (t) => h(`tid:${t}`),
    });
  }
  return { byDay, last: last as LearnOutput };
}

const loud = (findings: readonly Finding[]): string[] =>
  findings
    .filter((f) => f.state !== "LEARNING" && ["high", "critical"].includes(f.severity.assigned))
    .map((f) => `${f.rule_id} ${f.facts.code ?? f.facts.check}`)
    .sort();
const codes = (findings: readonly Finding[]): unknown[] => findings.map((f) => f.facts.code ?? f.facts.check);

interface Caller {
  arn: KeyedHash;
  key: KeyedHash;
  issuer?: KeyedHash;
}
const user: Caller = { arn: h("arn:signer-user"), key: h("AKIA-signer") };
const session = (day: number): Caller => ({ arn: h(`arn:worker/pod-${day}`), key: h(`ASIA-${day}`), issuer: ROLE });

function call(who: Caller, source: string, name: string, time: string, over: Partial<EventRecord> = {}): EventRecord {
  const e = event({
    principal_h: who.arn,
    access_key_h: who.key,
    ...(who.issuer === undefined ? {} : { type: "AssumedRole" as const, session_issuer_h: who.issuer }),
    source,
    name,
    time,
    ip_class: "unknown",
    net_h: OFFICE,
    read_only: true,
  });
  return { ...e, ...over };
}
const sign = (who: Caller, time: string, over: Partial<EventRecord> = {}): EventRecord =>
  call(who, "kms.amazonaws.com", "Sign", time, {
    resources: [{ type: "AWS::KMS::Key", arn_h: KEY, handle: "res-5" }],
    ...over,
  });
const from = (e: EventRecord, net: KeyedHash): EventRecord => ({ ...e, src: { ...e.src, net_h: net } });

describe("the learning period learns", () => {
  it("a signer that signs every day is learning for a week and quiet after it", () => {
    const { byDay } = simulate(10, (_day, at) => [sign(user, at(0)), sign(user, at(20)), sign(user, at(40))]);
    expect(codes(byDay[0] as Finding[])).toEqual(["SIGN_PAIR_NEW"]);
    expect(byDay[0]?.[0]?.state).toBe("LEARNING");
    expect(byDay.slice(1).flat()).toEqual([]);
  });

  it("and the same signer's key from another network is still seen on day 11", () => {
    const { byDay } = simulate(11, (day, at) => [day === 11 ? from(sign(user, at(0)), ELSEWHERE) : sign(user, at(0))]);
    expect(codes(byDay[10] as Finding[])).toEqual(["PRINCIPAL_NEW_NETWORK"]);
  });

  it("a role whose session name changes every day is one principal: quiet after warm-up on every baseline", () => {
    const { byDay } = simulate(12, (day, at) => [
      sign(session(day), at(0)),
      call(session(day), "ec2.amazonaws.com", "CreateFleet", at(5), { read_only: false }),
      call(session(day), "ssm.amazonaws.com", "GetParametersByPath", at(10), { request: { withDecryption: true } }),
    ]);
    expect(codes(byDay[0] as Finding[]).sort()).toEqual([
      "FLEET_REQUEST_NEW",
      "PARAMETER_PATH_DECRYPT",
      "SIGN_PAIR_NEW",
    ]);
    expect(byDay.slice(1).map(loud)).toEqual(byDay.slice(1).map(() => []));
    for (const code of ["SIGN_PAIR_NEW", "PARAMETER_PATH_DECRYPT", "FLEET_REQUEST_NEW"]) {
      expect(codes(byDay.slice(1).flat()), code).not.toContain(code);
    }
  });

  it("a call past a row's last citation teaches nothing: what a stolen role did on day 9 is still new on day 10", () => {
    const OTHER = h("key/other");
    const other = (who: Caller, time: string) =>
      sign(who, time, { resources: [{ type: "AWS::KMS::Key", arn_h: OTHER, handle: "res-6" }] });
    const thief = (name: string): Caller => ({ arn: h(`arn:worker/${name}`), key: h(`ASIA-${name}`), issuer: ROLE });
    const { byDay } = simulate(10, (day, at) => {
      const routine = call(session(day), "ec2.amazonaws.com", "DescribeInstances", at(0));
      if (day === 9) {
        const many = Array.from({ length: 25 }, (_, i) => sign(thief("a"), at(1 + i)));
        return [routine, ...many, other(thief("b"), at(40))];
      }
      return day === 10 ? [routine, other(thief("c"), at(0))] : [routine];
    });
    const pair = (day: number) => byDay[day - 1]?.find((f) => f.facts.code === "SIGN_PAIR_NEW");
    expect(pair(9)?.facts).toMatchObject({ principal_h: ROLE, calls: 26 });
    expect(pair(9)?.evidence).toHaveLength(25);
    expect(pair(10)).toMatchObject({ state: "NEW", severity: { assigned: "high" }, facts: { principal_h: ROLE } });
  });

  it("and that role's credentials under a fresh session name from another network are seen on day 11", () => {
    const { byDay } = simulate(11, (day, at) => {
      const e = sign(session(day), at(0));
      return [day === 11 ? from(e, ELSEWHERE) : e];
    });
    expect(byDay.slice(1, 10).flat()).toEqual([]);
    const [row] = byDay[10] as Finding[];
    expect(row?.facts).toMatchObject({ code: "PRINCIPAL_NEW_NETWORK", principal_h: ROLE, networks_known: 1 });
    expect(row?.state).not.toBe("LEARNING");
  });

  it("an Identity Center person is not their colleague: a new person on a known permission set is new", () => {
    const person = (name: string): Caller => ({ arn: h(`arn:sso/${name}`), key: h(`ASIA-${name}`), issuer: ROLE });
    const signed = (name: string, time: string): EventRecord => {
      const e = sign(person(name), time);
      return { ...e, principal: { ...e.principal, sso: true } };
    };
    const { byDay } = simulate(10, (day, at) => [signed(day === 10 ? "mallory" : "ann", at(0))]);
    expect(byDay.slice(1, 9).flat()).toEqual([]);
    expect(codes(byDay[9] as Finding[])).toEqual(["SIGN_PAIR_NEW"]);
    expect(byDay[9]?.[0]?.state).not.toBe("LEARNING");
  });

  it.each([
    ["outside the organization", { principal: { in_org: false, account: "222222222222" } }],
    ["the root user", { principal: { type: "Root" as const } }],
    ["a listed address", { src: { ip_class: "known_bad" as const } }],
  ])("a caller that is %s teaches nothing while the baseline is learning", (_who, over) => {
    const { byDay, last } = simulate(9, (_day, at) => {
      const e = sign(user, at(0));
      return [
        {
          ...e,
          principal: { ...e.principal, ...("principal" in over ? over.principal : {}) },
          src: { ...e.src, ...("src" in over ? over.src : {}) },
        } as EventRecord,
      ];
    });
    for (const findings of byDay) expect(codes(findings)).toContain("SIGN_PAIR_NEW");
    for (const day of Object.values(last.roll.aggregates.daily)) expect(day.key_signer).toEqual({});
  });
});
