import { expect, it } from "vitest";
import type { EventRecord } from "../../model/index.js";
import { OTHER_ACCOUNT } from "../__fixtures__/estate.js";
import { gradeCases } from "../__fixtures__/grade-cases.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { isMetaRule, type Rule, type RuleCtx } from "../types.js";

// Every grade whose outside-principal flag comes from the callers in the events, found from what the rules do: each
// grade case runs as written, then with every caller outside the organisation, with every caller the root user
// inside it, and with every caller an ordinary member inside it. A site is a grading call, told apart by the rule's
// own frames; a caller site is one whose outside-principal fact the events supplied. Outside callers must raise its
// flag; a root caller inside the organisation must leave it as an ordinary member does (a site may also raise it from
// what the events act on, such as a share to an outside account).
type Caller = "as written" | "outside" | "root inside" | "member inside";

function callers(events: readonly EventRecord[] | undefined, who: Caller): EventRecord[] | undefined {
  if (who === "as written" || events === undefined) return events as EventRecord[] | undefined;
  return events.map((e) => {
    const { org_membership_unknown: _, ...principal } = e.principal;
    return {
      ...e,
      principal:
        who === "outside"
          ? {
              ...principal,
              type: principal.type === "Root" ? "AssumedRole" : principal.type,
              in_org: false,
              account: OTHER_ACCOUNT,
            }
          : who === "root inside"
            ? { ...principal, type: "Root", in_org: true, account: e.account }
            : {
                ...principal,
                type: principal.type === "Root" ? "AssumedRole" : principal.type,
                in_org: true,
                account: e.account,
              },
    };
  });
}

interface Seen {
  site: string;
  flag: boolean;
}

function observe(rule: Rule, input: () => RuleCtxInput, who: Caller): Seen[] {
  const data = input();
  const ctx = buildRuleCtx(RuleCtxInput.parse({ ...data, events: callers(data.events, who) }));
  const facts = ctx.facts as { -readonly [K in keyof RuleCtx["facts"]]: RuleCtx["facts"][K] };
  const grade = facts.grade;
  const seen: Seen[] = [];
  facts.grade = (spec) => {
    const out = grade(spec);
    if (spec.externalPrincipal?.provenance.kind === "event") {
      const site = (new Error().stack ?? "")
        .split("\n")
        .flatMap((l) => (l.includes(`/${rule.id}.ts:`) ? [/\.ts:(\d+)/.exec(l)?.[1] ?? ""] : []))
        .join("<");
      seen.push({ site, flag: out.exposure.external_principal });
    }
    return out;
  };
  const result = runEngine([rule], ctx, isMetaRule(rule) ? "meta" : "detect");
  expect(result.errors).toEqual([]);
  return seen;
}

const byRule = new Map<
  string,
  { rule: Rule; sites: Set<string>; rows: { name: string; input: () => RuleCtxInput }[] }
>();
for (const row of gradeCases) {
  const sites = new Set(observe(row.rule, row.input, "as written").map((s) => s.site));
  if (sites.size === 0) continue;
  const entry = byRule.get(row.rule.id) ?? { rule: row.rule, sites: new Set<string>(), rows: [] };
  for (const site of sites) entry.sites.add(site);
  entry.rows.push(row);
  byRule.set(row.rule.id, entry);
}

it("finds the rules whose outside-principal flag comes from the callers", () => {
  expect([...byRule.keys()]).toEqual(expect.arrayContaining(["V-008", "V-016", "V-024", "V-043"]));
});

const flagsBySite = (seen: Seen[]): Map<string, boolean[]> => {
  const out = new Map<string, boolean[]>();
  for (const { site, flag } of seen) out.set(site, [...(out.get(site) ?? []), flag]);
  return out;
};

it.each([...byRule.values()].map((e) => [e.rule.id, e] as const))(
  "%s raises the outside-principal flag for outside callers, and grades root inside as a member, at every caller site",
  (_, { rule, sites, rows }) => {
    const reached = new Set<string>();
    for (const row of rows) {
      const outside = flagsBySite(observe(rule, row.input, "outside"));
      const root = flagsBySite(observe(rule, row.input, "root inside"));
      const member = flagsBySite(observe(rule, row.input, "member inside"));
      for (const [site, flags] of outside) {
        expect(flags.every(Boolean), `${rule.id} ${row.name} outside at ${site}`).toBe(true);
        reached.add(site);
      }
      // Root inside raises the flag only where an ordinary member does; a site only root reaches never raises it.
      for (const [site, flags] of root) {
        expect(flags.some(Boolean), `${rule.id} ${row.name} root inside at ${site}`).toBe(
          member.get(site)?.some(Boolean) ?? false,
        );
        reached.add(site);
      }
    }
    for (const site of sites) expect(reached.has(site), `${rule.id} site ${site}`).toBe(true);
  },
);

// Which caller a site reads: for each principal in a grade case's events, only that principal outside the
// organisation (every other an ordinary member), then the mirror. A finding whose flag the callers decide (off with
// every caller a member, on with every caller outside) raises it exactly when the principal it names is outside.
function findingsWith(rule: Rule, input: () => RuleCtxInput, outside: (e: EventRecord) => boolean) {
  const data = input();
  const events = data.events?.map((e) => {
    const { org_membership_unknown: _, ...principal } = e.principal;
    const out = outside(e);
    return {
      ...e,
      principal: {
        ...principal,
        type: principal.type === "Root" ? "AssumedRole" : principal.type,
        in_org: !out,
        account: out ? OTHER_ACCOUNT : e.account,
      },
    };
  });
  const result = runEngine(
    [rule],
    buildRuleCtx(RuleCtxInput.parse({ ...data, events })),
    isMetaRule(rule) ? "meta" : "detect",
  );
  expect(result.errors).toEqual([]);
  return result.findings.filter((f) => typeof f.facts.principal_h === "string");
}

it.each([...byRule.values()].map((e) => [e.rule.id, e] as const))(
  "%s follows the caller each finding names, and no other",
  (_, { rule, rows }) => {
    for (const row of rows) {
      const callers = [...new Set((row.input().events ?? []).map((e) => e.principal.arn_h))];
      if (callers.length < 2) continue;
      const flags = (outside: (e: EventRecord) => boolean) =>
        new Map(findingsWith(rule, row.input, outside).map((f) => [f.fingerprint, f.exposure.external_principal]));
      const members = flags(() => false);
      const everyone = flags(() => true);
      // Only a finding whose flag the callers decide: off with every caller a member, on with every caller outside.
      const decided = (fingerprint: string) => members.get(fingerprint) === false && everyone.get(fingerprint) === true;
      for (const q of callers) {
        for (const [mirror, outside] of [
          [false, (e: EventRecord) => e.principal.arn_h === q],
          [true, (e: EventRecord) => e.principal.arn_h !== q],
        ] as const) {
          for (const f of findingsWith(rule, row.input, outside)) {
            if (!decided(f.fingerprint)) continue;
            const expected = (f.facts.principal_h === q) !== mirror;
            expect(f.exposure.external_principal, `${rule.id} ${row.name} ${mirror ? "all but" : "only"} ${q}`).toBe(
              expected,
            );
          }
        }
      }
    }
  },
);
