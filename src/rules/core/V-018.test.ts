import { describe, expect, it } from "vitest";
import { EVENT_WINDOW_HOURS, EVENT_WINDOW_LAG_MINUTES } from "../../collectors/aws/cloudtrail-events.js";
import {
  EVENT_FAMILIES,
  type EventRecord,
  Finding as FindingSchema,
  familyOf,
  findingIdFor,
  fingerprintFor,
  ruleMajor,
} from "../../model/index.js";
import { keyedHasher } from "../../normalise/__fixtures__/ctx.js";
import { keyedOwnRoles, secretReaderArn } from "../../run/self.js";
import {
  ACCOUNT,
  regionalInput as baseInput,
  healthyReceipts,
  NOW,
  OTHER_ACCOUNT,
  REGION,
  receipt,
} from "../__fixtures__/estate.js";
import {
  APP_H,
  burst,
  call,
  harvestEstate,
  LISTER_H,
  learningEstate,
  minutesAgo,
  OUTSIDER_H,
  STOLEN_H,
  secretH,
  sweepEstate,
  v018Fixtures,
  warmStores,
} from "../__fixtures__/V-018.js";
import { catalogEntry, catalogMismatches, eventWatchGaps, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { densestHour } from "../shared/windows.js";
import {
  BURST_MINUTES,
  BURST_SECRETS,
  baselineOf,
  CHECKS,
  CODES,
  DECRYPT_SPIKE_FLOOR,
  LOOKUP_LAG_MINUTES,
  LOOKUP_WINDOW_HOURS,
  TITLES,
  V018,
  WARM_DAYS,
} from "./V-018.js";

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput(input)));
  const out = runEngine([V018], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

const byCode = <T extends { facts: Record<string, unknown> }>(fs: readonly T[], code: string): T | undefined =>
  fs.find((f) => f.facts.code === code);

describe("V-018 Secret-store reconnaissance", () => {
  it("satisfies the rule contract, is registered, introduced here, and matches its catalog row", () => {
    expect(ruleContractViolations(V018)).toEqual([]);
    expect(RULES).toContain(V018);
    expect(RULES_INTRODUCED_HERE).toContain("V-018");
    expect(catalogMismatches(V018, catalogEntry(loadCatalog(), "V-018"))).toEqual([]);
    expect(CHECKS.map((c) => c.id)).toEqual(CODES);
    expect(CHECKS.flatMap((c) => c.titles ?? [])).toEqual(Object.values(TITLES));
  });

  it("watches only names of the families it owns, and every name is filed under its own service", () => {
    expect(eventWatchGaps([V018]).extra).toEqual([]);
    expect(familyOf("secretsmanager.amazonaws.com", "ListSecrets")).toBe("secret_recon");
    expect(familyOf("ssm.amazonaws.com", "DescribeParameters")).toBe("secret_recon");
    expect(familyOf("ec2.amazonaws.com", "GetPasswordData")).toBe("secret_recon");
    expect(familyOf("ssm.amazonaws.com", "GetParametersByPath")).toBe("ember_probe");
    expect(familyOf("kms.amazonaws.com", "Decrypt")).toBe("sign");
    for (const n of EVENT_FAMILIES.secret_recon) expect(V018.eventWatch).toContain(n);
  });

  it("a key refused twelve times in an hour is HIGH; the app's own single refusal is silent", () => {
    const out = run(sweepEstate());
    const refused = byCode(out.findings, "SECRET_READS_REFUSED");
    expect(FindingSchema.safeParse(refused).success).toBe(true);
    expect(refused).toMatchObject({
      mode: "log",
      state: "NEW",
      severity: { floor: "high" },
      facts: { principal_h: STOLEN_H, calls: 12, denied: 12 },
      attack: { sources: ["aws SC-01"] },
    });
    expect(refused?.facts.learning).toBeUndefined();
    expect(out.findings.some((f) => f.facts.principal_h === APP_H)).toBe(false);
  });

  it("refusals below the hourly threshold, or spread over more than an hour, are not a sweep", () => {
    const spread = burst(12, 0, (i, _t) =>
      call("secretsmanager", "GetSecretValue", { time: minutesAgo(i * 10), error_code: "ResourceNotFoundException" }),
    );
    expect(run({ aggregates: warmStores(10), events: spread }).findings).toEqual([]);
  });

  it("an outside principal reading six secrets it never read is CRITICAL; known pairs and failures do not count", () => {
    const out = run(sweepEstate());
    const sweep = byCode(out.findings, "SECRET_SWEEP_NEW");
    expect(sweep).toMatchObject({
      mode: "behavioral",
      severity: { floor: "critical" },
      facts: { principal_h: OUTSIDER_H, calls: 6, distinct: 6, outside_org: true, baseline_days: 10, learning: false },
    });
    // Four of them are not a sweep: the fifth new secret is the one over the line.
    const four = run({
      aggregates: warmStores(10),
      events: burst(4, 30, (i, time) => call("secretsmanager", "GetSecretValue", { time, resource_h: secretH(i) })),
    });
    expect(four.findings).toEqual([]);
    const refusedOnly = run({
      aggregates: warmStores(10),
      events: burst(8, 30, (i, time) =>
        call("secretsmanager", "GetSecretValue", { time, resource_h: secretH(i), error_code: "AccessDenied" }),
      ),
    });
    expect(refusedOnly.findings).toEqual([]);
  });

  it("keeps an unfamiliar reader visible without treating an unread directory as external", () => {
    const unread = sweepEstate().events.map((e) =>
      e.principal.arn_h === OUTSIDER_H
        ? { ...e, principal: { ...e.principal, org_membership_unknown: true as const } }
        : e,
    );
    const { findings } = run({ ...sweepEstate(), events: unread });
    const sweep = byCode(findings, "SECRET_SWEEP_NEW");
    expect(sweep?.severity).toMatchObject({ floor: "high" });
    expect(sweep?.facts.outside_org).toBe(false);
    expect(sweep?.exposure.external_principal).toBe(false);
    // Not known neither raises nor lowers: the grade is exactly the one a caller inside the organization gets.
    const inside = sweepEstate().events.map((e) =>
      e.principal.arn_h === OUTSIDER_H ? { ...e, principal: { ...e.principal, account: ACCOUNT, in_org: true } } : e,
    );
    const member = byCode(run({ ...sweepEstate(), events: inside }).findings, "SECRET_SWEEP_NEW");
    expect(member?.facts.outside_org).toBe(false);
    expect(sweep?.severity).toEqual(member?.severity);
  });

  it("counts every new resource one call names: four GetParameters calls of ten new names each are a sweep", () => {
    const many = (n: number, time: string) => {
      const e = call("ssm", "GetParameters", { time, resource_h: secretH(100 * n) });
      const [first] = e.resources;
      if (first === undefined) throw new Error("the call names no resource");
      return { ...e, resources: Array.from({ length: 10 }, (_, i) => ({ ...first, arn_h: secretH(100 * n + i) })) };
    };
    const out = run({ aggregates: warmStores(10), events: burst(4, 30, (i, time) => many(i, time)) });
    expect(byCode(out.findings, "SECRET_SWEEP_NEW")?.facts).toMatchObject({ distinct: 40 });
  });

  it("parameters count with secrets, and the same secret read again is one", () => {
    const out = run({
      aggregates: warmStores(10),
      events: [
        ...burst(3, 30, (i, time) => call("ssm", "GetParameter", { time, resource_h: secretH(i) })),
        ...burst(3, 20, (i, time) => call("ssm", "GetParameters", { time, resource_h: secretH(10 + i) })),
        ...burst(4, 10, (_, time) => call("ssm", "GetParameter", { time, resource_h: secretH(0) })),
      ],
    });
    expect(byCode(out.findings, "SECRET_SWEEP_NEW")?.facts).toMatchObject({ distinct: 6 });
  });

  it("listing, a decrypting path walk and instance data are found for a principal that never did them", () => {
    const out = run(harvestEstate());
    expect(out.findings.map((f) => f.facts.code).sort()).toEqual([
      "INSTANCE_SECRET_HARVEST",
      "PARAMETER_PATH_DECRYPT",
      "STORE_LISTING_NEW",
    ]);
    for (const f of out.findings) expect(f.facts.principal_h).toBe(STOLEN_H);
    expect(byCode(out.findings, "INSTANCE_SECRET_HARVEST")?.mode).toBe("log");
    expect(byCode(out.findings, "STORE_LISTING_NEW")?.attack.attck).toContain("T1580");
    // The inventory job, which has listed and walked paths for weeks, is silent.
    expect(out.findings.some((f) => f.facts.principal_h === LISTER_H)).toBe(false);
  });

  it("a path read without decryption is configuration loading, not a harvest", () => {
    const out = run(learningEstate());
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]?.facts.calls).toBe(1);
  });

  it("below WARM_DAYS of history a behavioral finding is LEARNING, a log finding never is", () => {
    const out = run(learningEstate());
    expect(out.findings[0]).toMatchObject({
      state: "LEARNING",
      facts: { code: "PARAMETER_PATH_DECRYPT", baseline_days: 2, learning: true },
    });
    const harvest = run({ aggregates: warmStores(2), events: harvestEstate().events });
    expect(byCode(harvest.findings, "INSTANCE_SECRET_HARVEST")?.state).toBe("NEW");
    expect(byCode(harvest.findings, "STORE_LISTING_NEW")?.state).toBe("LEARNING");
  });

  describe("key decryption volume", () => {
    const decrypts = (n: number, principal = STOLEN_H, extra = {}) =>
      Array.from({ length: n }, (_, i) =>
        call("kms", "Decrypt", { principal_h: principal, time: minutesAgo(50 - i * (40 / n)), ...extra }),
      );

    it("an hour past the floor from a principal with no history is found; one below it is not", () => {
      const spike = run({ aggregates: warmStores(10), events: decrypts(DECRYPT_SPIKE_FLOOR) });
      expect(byCode(spike.findings, "KMS_DECRYPT_SPIKE")).toMatchObject({
        mode: "behavioral",
        severity: { floor: "high" },
        facts: { calls: DECRYPT_SPIKE_FLOOR, baseline_daily_max: 0, learning: false },
        attack: { sources: ["aws SC-03"] },
      });
      expect(run({ aggregates: warmStores(10), events: decrypts(DECRYPT_SPIKE_FLOOR - 1) }).findings).toEqual([]);
    });

    it("five times the principal's busiest day is the bar, when that is higher than the floor", () => {
      // The app decrypts 30 times a day: five times is 150, below the floor of 200, so the floor holds.
      expect(run({ aggregates: warmStores(10), events: decrypts(DECRYPT_SPIKE_FLOOR - 1, APP_H) }).findings).toEqual(
        [],
      );
      const aggs = warmStores(10);
      for (const day of Object.values(aggs.daily)) day.principal_event[`${APP_H}|Decrypt`] = 100;
      expect(run({ aggregates: aggs, events: decrypts(DECRYPT_SPIKE_FLOOR + 50, APP_H) }).findings).toEqual([]);
      const busy = run({ aggregates: aggs, events: decrypts(500, APP_H) });
      expect(byCode(busy.findings, "KMS_DECRYPT_SPIKE")?.facts).toMatchObject({ baseline_daily_max: 100 });
    });

    describe("by a role's sessions", () => {
      const named = keyedHasher();
      const ROLE_H = named("role/worker");
      const session = (name: string) => ({
        type: "AssumedRole" as const,
        session_issuer_h: ROLE_H,
        principal_h: named(name),
      });
      const spread = (n: number, over: object) =>
        Array.from({ length: n }, (_, i) =>
          call("kms", "Decrypt", { ...over, time: minutesAgo(1380 - i * (1300 / n)) }),
        );
      const spikeOf = (aggregates: ReturnType<typeof warmStores>, events: EventRecord[]) =>
        byCode(run({ aggregates, events }).findings, "KMS_DECRYPT_SPIKE");

      it("finds the session that spikes however many calls a quiet session made", () => {
        const routine = spread(250, session("job"));
        const stolen = decrypts(210, named("thief"), { ...session("thief"), ip_class: "tor_exit" });
        expect(spikeOf(warmStores(10), routine)).toBeUndefined();
        const row = spikeOf(warmStores(10), [...routine, ...stolen]);
        expect(row).toMatchObject({ severity: { floor: "critical" }, facts: { principal_h: ROLE_H, calls: 210 } });
        const cited = new Set(row?.evidence.map((c) => c.ref));
        expect(stolen.filter((e) => cited.has(e.tid)).length).toBe(cited.size);
      });

      it("holds calls from a listed address to the floor whatever the role's own volume", () => {
        const history = warmStores(10);
        for (const day of Object.values(history.daily)) day.principal_event[`${ROLE_H}|Decrypt`] = 1000;
        const thief = (ip_class: "tor_exit" | "unknown") =>
          decrypts(900, named("thief"), { ...session("thief"), ip_class });
        expect(spikeOf(history, thief("unknown"))).toBeUndefined();
        expect(spikeOf(history, thief("tor_exit"))?.severity.floor).toBe("critical");
      });
    });

    it("calls a service made for the principal (invokedBy) and AWS services' own calls are not its spike", () => {
      expect(
        run({ aggregates: warmStores(10), events: decrypts(300, STOLEN_H, { invoked_by: "s3.amazonaws.com" }) })
          .findings,
      ).toEqual([]);
      expect(
        run({ aggregates: warmStores(10), events: decrypts(300, STOLEN_H, { type: "AWSService" }) }).findings,
      ).toEqual([]);
    });

    it("the sign family unread holds the check UNOBSERVED while the others still run", () => {
      const read = (family: "ember_probe" | "secret_recon" | "sign") => ({
        family,
        status: "OK" as const,
        names: EVENT_FAMILIES[family].map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
      });
      const events = [...sweepEstate().events, ...decrypts(300)];
      const withoutSign = run({
        ...sweepEstate(),
        events,
        // The lookup read of the region is judged family by family; the trail-stream receipt would vouch for it whole.
        receipts: healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
        event_families: [{ account: ACCOUNT, region: REGION, families: [read("ember_probe"), read("secret_recon")] }],
      });
      expect(withoutSign.findings.some((f) => f.facts.code === "KMS_DECRYPT_SPIKE")).toBe(false);
      expect(withoutSign.findings.some((f) => f.facts.code === "SECRET_SWEEP_NEW")).toBe(true);
      expect(withoutSign.unobserved.some((u) => u.rule_id === "V-018")).toBe(true);
      const withSign = run({
        ...sweepEstate(),
        events,
        receipts: healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
        event_families: [
          {
            account: ACCOUNT,
            region: REGION,
            families: [read("ember_probe"), read("secret_recon"), read("sign")],
          },
        ],
      });
      expect(withSign.findings.some((f) => f.facts.code === "KMS_DECRYPT_SPIKE")).toBe(true);
    });
  });

  describe("a burst of secret reads on an install with no history", () => {
    const INSTALL_ROLE_H = secretH(9001);
    const SYNC_ROLE_H = secretH(9002);
    const identityEvidence = { role_instance_h: secretH(9900), role_issuer_handle: "user-100" };
    // `n` successful reads twenty seconds apart, the last `endMinutes` before now.
    const reads = (n: number, endMinutes: number, opts: (i: number) => Parameters<typeof call>[2] = () => ({})) =>
      Array.from({ length: n }, (_, i) =>
        call("secretsmanager", "GetSecretValue", {
          time: new Date(Date.parse(minutesAgo(endMinutes)) - (n - 1 - i) * 20_000).toISOString(),
          resource_h: secretH(i),
          ...opts(i),
        }),
      );
    const day0 = (events: ReturnType<typeof reads>, input: Partial<Input> = {}) =>
      run({ events, run: { run_id: "01J9Q0AAAAAAAAAAAAAAAAAAAA", hub_account: ACCOUNT }, ...input });

    it("twelve distinct secrets in five minutes by one principal is filed as a log finding, never LEARNING", () => {
      const events = reads(12, 10);
      const out = day0(events);
      const burstFinding = byCode(out.findings, "SECRET_BURST");
      expect(FindingSchema.safeParse(burstFinding).success).toBe(true);
      expect(burstFinding).toMatchObject({
        mode: "log",
        state: "NEW",
        title: TITLES.SECRET_BURST,
        severity: { floor: "high" },
        facts: { principal_h: STOLEN_H, calls: 12, distinct: 12, window_minutes: BURST_MINUTES },
        attack: { attck: ["T1555.006"], sources: ["aws SC-01"] },
      });
      expect(burstFinding?.facts.learning).toBeUndefined();
      expect(burstFinding?.evidence.map((e) => e.ref)).toEqual(events.map((e) => e.tid));
    });

    it("the same burst on a warm install is filed too, and once per principal", () => {
      const out = run({ aggregates: warmStores(10), events: reads(12, 10) });
      expect(out.findings.filter((f) => f.facts.code === "SECRET_BURST")).toHaveLength(1);
    });

    it("a rotation job reading one secret thirty times in five minutes is not a burst", () => {
      const out = day0(reads(30, 10, () => ({ resource_h: secretH(7) })));
      expect(byCode(out.findings, "SECRET_BURST")).toBeUndefined();
    });

    it("one fewer distinct secret than the bar, or the bar spread wider than the window, is not a burst", () => {
      expect(byCode(day0(reads(BURST_SECRETS - 1, 10)).findings, "SECRET_BURST")).toBeUndefined();
      // One read every two minutes: never the bar within any one window.
      const spread = Array.from({ length: BURST_SECRETS + 2 }, (_, i) =>
        call("secretsmanager", "GetSecretValue", { time: minutesAgo(40 - i * 2), resource_h: secretH(i) }),
      );
      expect(byCode(day0(spread).findings, "SECRET_BURST")).toBeUndefined();
      expect(byCode(day0(reads(BURST_SECRETS, 10)).findings, "SECRET_BURST")?.facts.distinct).toBe(BURST_SECRETS);
    });

    it("one role's sessions are one reader: twelve secrets over three session names is a burst, filed once", () => {
      const ROLE_H = secretH(9005);
      const events = reads(12, 10, (i) => ({
        principal_h: secretH(9010 + Math.floor(i / 4)),
        session_issuer_h: ROLE_H,
        request: identityEvidence,
      }));
      const found = day0(events).findings.filter((f) => f.facts.code === "SECRET_BURST");
      expect(found).toHaveLength(1);
      expect(found[0]?.facts).toMatchObject({ principal_h: ROLE_H, distinct: 12 });
    });

    it("keeps a cited legacy identity across boards and declines to merge an ambiguous ARN", () => {
      const arn = secretH(9007);
      const events = reads(12, 10, () => ({ session_issuer_h: arn, request: identityEvidence }));
      const canonical = byCode(day0(events).findings, "SECRET_BURST");
      if (canonical === undefined) throw new Error("expected a role finding");
      const fingerprint = fingerprintFor(V018.id, ruleMajor(V018.version), [
        "SECRET_BURST",
        `p:${arn}`,
        `acct:${ACCOUNT}`,
      ]);
      const { role_instance_h: _id, sync_identity_h: _key, ...facts } = canonical.facts;
      const legacy = { ...canonical, facts, fingerprint, finding_id: findingIdFor(fingerprint) };
      const migrated = byCode(day0(events, { sync_predecessors: [legacy] }).findings, "SECRET_BURST");
      expect(migrated?.finding_id).toBe(legacy.finding_id);
      if (migrated === undefined) throw new Error("expected a migrated row");
      const next = byCode(day0(events, { sync_predecessors: [migrated] }).findings, "SECRET_BURST");
      expect(next?.finding_id).toBe(legacy.finding_id);

      const recreated = reads(12, 8, () => ({
        principal_h: secretH(9820),
        session_issuer_h: arn,
        request: { ...identityEvidence, role_instance_h: secretH(9901) },
      }));
      const ambiguous = day0([...events, ...recreated], { sync_predecessors: [legacy] }).findings.filter(
        (f) => f.facts.code === "SECRET_BURST",
      );
      expect(ambiguous).toHaveLength(2);
      expect(ambiguous.map((f) => f.finding_id)).not.toContain(legacy.finding_id);
    });

    it("a sync role re-reading its secrets in two hours of day 0, under new session names, is one finding", () => {
      const ROLE_H = secretH(9006);
      const hour = (end: number, session: number) =>
        reads(12, end, (i) => ({
          principal_h: secretH(session),
          session_issuer_h: ROLE_H,
          resource_h: secretH(i),
          request: identityEvidence,
        }));
      const found = day0([...hour(70, 9020), ...hour(10, 9021)]).findings.filter(
        (f) => f.facts.code === "SECRET_BURST",
      );
      expect(found).toHaveLength(1);
    });

    it("keeps a burst made before watching began at info; a new read after it is live", () => {
      const watched = minutesAgo(10);
      const input = { run: { ...baseInput().run, watching_since: watched } };
      expect(byCode(day0(reads(12, 12), input).findings, "SECRET_BURST")).toMatchObject({
        severity: { assigned: "info" },
        facts: { before_install: true, distinct: 12 },
      });
      const calls = [
        ...reads(12, 12),
        call("secretsmanager", "GetSecretValue", { time: minutesAgo(9), resource_h: secretH(40) }),
      ];
      expect(byCode(day0(calls, input).findings, "SECRET_BURST")).toMatchObject({
        severity: { assigned: "high" },
        facts: { before_install: false },
      });
    });

    it("the window holds exactly five minutes, not a millisecond more", () => {
      const span = (ms: number) =>
        Array.from({ length: BURST_SECRETS }, (_, i) =>
          call("secretsmanager", "GetSecretValue", {
            time: new Date(Date.parse(minutesAgo(30)) + (i === BURST_SECRETS - 1 ? ms : i)).toISOString(),
            resource_h: secretH(i),
          }),
        );
      expect(byCode(day0(span(BURST_MINUTES * 60_000)).findings, "SECRET_BURST")).toBeDefined();
      expect(byCode(day0(span(BURST_MINUTES * 60_000 + 1)).findings, "SECRET_BURST")).toBeUndefined();
    });

    it("a batch read counts through the per-secret reads CloudTrail records for it, once each", () => {
      const batch = call("secretsmanager", "BatchGetSecretValue", { time: minutesAgo(11) });
      const out = day0([batch, ...reads(12, 10)]);
      expect(byCode(out.findings, "SECRET_BURST")?.facts).toMatchObject({ distinct: 12, calls: 12 });
    });

    it("refused reads and parameter reads do not count toward it", () => {
      expect(
        byCode(day0(reads(12, 10, () => ({ error_code: "AccessDenied" }))).findings, "SECRET_BURST"),
      ).toBeUndefined();
      const params = Array.from({ length: 12 }, (_, i) =>
        call("ssm", "GetParameter", { time: minutesAgo(10), resource_h: secretH(i) }),
      );
      expect(byCode(day0(params).findings, "SECRET_BURST")).toBeUndefined();
    });

    it("a read that names its secret only by id counts by that id, and no baseline vouches for it", () => {
      const byId = reads(12, 10).map((e, i) => ({ ...e, resources: [], request: { secretId: `res-${i}` } }));
      expect(byCode(day0(byId).findings, "SECRET_BURST")?.facts.distinct).toBe(12);
      const aggs = warmStores(10);
      for (const day of Object.values(aggs.daily))
        for (let i = 0; i < 12; i++) day.principal_secret_pairs[`${STOLEN_H}|res-${i}`] = 1;
      expect(byCode(run({ aggregates: aggs, events: byId }).findings, "SECRET_BURST")).toBeDefined();
    });

    it("the install's secret reader, by session issuer or by ARN, never trips it", () => {
      const self = { run_id: "01J9Q0AAAAAAAAAAAAAAAAAAAA", hub_account: ACCOUNT, self_secret_reader_h: INSTALL_ROLE_H };
      const bySession = reads(12, 10, () => ({ session_issuer_h: INSTALL_ROLE_H }));
      expect(byCode(day0(bySession, { run: self }).findings, "SECRET_BURST")).toBeUndefined();
      const byArn = reads(12, 10, () => ({ principal_h: INSTALL_ROLE_H }));
      expect(byCode(day0(byArn, { run: self }).findings, "SECRET_BURST")).toBeUndefined();
      // A run-shaped source identity is anyone's to set: on a stranger's role it exempts nothing.
      const byRun = reads(12, 10).map((e) => ({ ...e, principal: { ...e.principal, wd_run: true as const } }));
      expect(byCode(day0(byRun).findings, "SECRET_BURST")).toBeDefined();
      // The install's other roles never read secret values: their reads are judged like anyone's.
      const other = { ...self, self_principals_h: [secretH(9004)], self_secret_reader_h: INSTALL_ROLE_H };
      const byNode = reads(12, 10, () => ({ session_issuer_h: secretH(9004) }));
      expect(byCode(day0(byNode, { run: other }).findings, "SECRET_BURST")).toBeDefined();
      // The same reads from a role that is not the install's are filed.
      expect(byCode(day0(bySession).findings, "SECRET_BURST")).toBeDefined();
    });

    describe("a schedule in the day of history the first run reads", () => {
      const SYNC_H = secretH(9100);
      // The sync role's refresh `h` hours before now: its secrets `from`..`from+n-1`, within forty seconds, on a new session.
      const refresh = (h: number, from = 0, n = 12) =>
        Array.from({ length: n }, (_, i) =>
          call("secretsmanager", "GetSecretValue", {
            time: new Date(Date.parse(minutesAgo(h * 60 + 20)) + i * 3_000).toISOString(),
            principal_h: secretH(9200 + h),
            session_issuer_h: SYNC_H,
            request: identityEvidence,
            resource_h: secretH(from + i),
          }),
        );
      const hourly = (hours: number) => Array.from({ length: hours }, (_, h) => refresh(h)).flat();
      const bursts = (events: ReturnType<typeof refresh>) =>
        day0(events).findings.filter((f) => f.facts.code === "SECRET_BURST");

      it("reads the history the collector reads", () => {
        expect(LOOKUP_WINDOW_HOURS).toBe(EVENT_WINDOW_HOURS);
        expect(LOOKUP_LAG_MINUTES).toBe(EVENT_WINDOW_LAG_MINUTES);
      });

      it("a role re-reading the same secrets every hour for a day is a schedule, oldest refresh included", () => {
        expect(bursts(hourly(25))).toEqual([]);
      });

      it("the same role reading ten secrets it never read before is filed, counting only the new ones", () => {
        const found = bursts([...hourly(25), ...refresh(0, 100, 10)]);
        expect(found).toHaveLength(1);
        expect(found[0]?.facts).toMatchObject({ principal_h: SYNC_H, distinct: 10 });
      });

      it("a role whose burst is its first read of these secrets in the history is filed, though it repeats later", () => {
        // Twice, an hour apart, in the middle of the day: the history saw the hours before the first, with no read.
        expect(bursts([...refresh(6), ...refresh(5)])).toHaveLength(1);
        expect(bursts(refresh(6))).toHaveLength(1);
      });

      it("a controller younger than one refresh is filed once: its only read is its first", () => {
        expect(bursts(refresh(0))).toHaveLength(1);
      });

      it("a repeat within the burst's own window is not an earlier refresh", () => {
        const twice = [
          ...refresh(0),
          ...refresh(0).map((e) => ({ ...e, time: new Date(Date.parse(e.time) + 60_000).toISOString() })),
        ];
        expect(bursts(twice)).toHaveLength(1);
      });
    });

    describe("the customer's two refresh cases, replayed from their masked evidence shape", () => {
      // Two roles of the watched account, each through a web-identity session of the cluster's sync workload, read the
      // same secrets every minute: production 40, dev 26. The install watched from 14:00:50; the first scan runs at
      // 14:45 and its newest-first read of the trail was capped, so the oldest read it holds is from 13:12.
      const watched = new Date(Date.parse(minutesAgo(45)) + 50_000).toISOString();
      const PROD = { issuer: secretH(9500), id: secretH(9501), first: 0, n: 40 };
      const DEV = { issuer: secretH(9510), id: secretH(9511), first: 500, n: 26 };
      type Opts = Parameters<typeof call>[2];
      const everyMinute = (role: typeof PROD, from: number, to: number, opts: (m: number) => Opts = () => ({})) =>
        Array.from({ length: from - to + 1 }, (_, k) => from - k).flatMap((m) =>
          Array.from({ length: role.n }, (_, i) =>
            call("secretsmanager", "GetSecretValue", {
              time: new Date(Date.parse(minutesAgo(m)) + i * 1_000).toISOString(),
              principal_h: secretH(role.issuer.length + Math.floor(m / 60)),
              session_issuer_h: role.issuer,
              request: { role_instance_h: role.id, role_issuer_handle: "user-100" },
              resource_h: secretH(role.first + i),
              ua_class: "aws_sdk_go",
              in_org: false,
              ...opts(m),
            }),
          ),
        );
      const customer = (from = 93, to = 0) => [...everyMinute(PROD, from, to), ...everyMinute(DEV, from, to)];
      const capped = {
        event_families: [
          {
            account: ACCOUNT,
            region: REGION,
            families: [
              {
                family: "ember_probe" as const,
                status: "PARTIAL" as const,
                reason: "PaginationIncomplete" as const,
                names: EVENT_FAMILIES.ember_probe.map((name) =>
                  name === "GetSecretValue"
                    ? { name, pages: 50, rows: 5_000, exhausted: false, stop: "PageBudget" as const }
                    : { name, pages: 1, rows: 0, exhausted: true },
                ),
              },
            ],
          },
        ],
      };
      const scan = (events: readonly EventRecord[], input: Partial<Input> = {}) =>
        day0(events as ReturnType<typeof reads>, {
          run: { ...baseInput().run, watching_since: watched },
          ...input,
        }).findings.filter((f) => f.facts.code === "SECRET_BURST");
      const notKnown = (events: readonly EventRecord[]) =>
        events.map((e) => ({ ...e, principal: { ...e.principal, org_membership_unknown: true as const } }));
      const raised = (found: ReturnType<typeof scan>) => found.filter((f) => f.severity.assigned !== "info");

      it("the routine refreshes raise nothing above info", () => {
        for (const [events, input] of [
          [notKnown(customer()), {}],
          [customer(), {}],
          [customer(), capped],
        ] as const) {
          const found = scan(events, input);
          expect(raised(found)).toEqual([]);
          expect(found.some((f) => f.facts.outside_org === true)).toBe(false);
        }
      });

      it("the same shape read for the first time is filed: critical from outside the organization, high inside", () => {
        // The production role's shape, its 40 secrets all ones the history never saw it read.
        const novel = (opts: Opts) =>
          everyMinute(PROD, 20, 16, () => opts).map((e, i) => ({
            ...e,
            resources: e.resources.map((r) => ({ ...r, arn_h: secretH(2000 + (i % 40)) })),
          }));
        const outside = scan([...customer(), ...novel({ principal_account: "999988887777" })]);
        expect(raised(outside).map((f) => [f.severity.assigned, f.facts.outside_org, f.facts.distinct])).toEqual([
          ["critical", true, 40],
        ]);
        const inside = scan([...customer(), ...novel({ in_org: true })]);
        expect(raised(inside).map((f) => f.severity)).toEqual([
          { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
        ]);
        // Membership not read: the grade inside gets, never lowered and never raised as an outsider.
        const unread = scan([...customer(), ...notKnown(novel({ principal_account: "999988887777" }))]);
        expect(raised(unread).map((f) => [f.severity.assigned, f.facts.outside_org])).toEqual([["high", false]]);
      });

      it("history cannot vouch for another client, a recreated role, or a read history that is missing", () => {
        const routine = everyMinute(PROD, 93, 30);
        expect(raised(scan([...routine, ...everyMinute(PROD, 10, 6)]))).toEqual([]);
        // The role's own credentials from a command-line client: the refreshes were the SDK's.
        const cli = scan([...routine, ...everyMinute(PROD, 10, 6, () => ({ ua_class: "aws_cli" }))]);
        expect(raised(cli).map((f) => f.severity.assigned)).toEqual(["high"]);
        // A new role under the same name and session: its immutable id differs.
        const recreated = { request: { role_instance_h: secretH(9599), role_issuer_handle: "user-100" } };
        expect(raised(scan([...routine, ...everyMinute(PROD, 10, 6, () => recreated)])).length).toBe(1);
        // No readable history: filed, its routine marked not known, at the grade it would have anyway.
        const blind = raised(scan(everyMinute(PROD, 10, 10)));
        expect(blind.map((f) => [f.severity.assigned, f.facts.sync_context])).toEqual([["high", "unknown"]]);
      });

      it("a capped read with no pre-watch history cannot establish a routine", () => {
        const found = raised(scan(customer(40, 0), capped));
        expect(found.map((f) => [f.severity.assigned, f.facts.sync_context])).toEqual([
          ["high", "unknown"],
          ["high", "unknown"],
        ]);
      });

      it("the routine vouches only for its source and only up to the observed rate", () => {
        const routine = everyMinute(PROD, 93, 30);
        const later = everyMinute(PROD, 10, 6);
        const otherSource = everyMinute(PROD, 10, 6, () => ({ ip_h: secretH(9598) }));
        expect(raised(scan([...routine, ...otherSource])).map((f) => f.facts.distinct)).toEqual([40]);
        const faster = later.map((e, i) => ({
          ...e,
          tid: call("secretsmanager", "GetSecretValue", { resource_h: secretH(10_000 + i) }).tid,
          time: new Date(Date.parse(e.time) + 1_000).toISOString(),
        }));
        expect(raised(scan([...routine, ...later, ...faster])).map((f) => f.facts.distinct)).toEqual([40]);
      });

      it("the routine through the estate's endpoint does not vouch for its address copied behind another's", () => {
        const through = (events: readonly EventRecord[], ip_class: "org_egress" | "unknown", net: number) =>
          events.map((e) => ({
            ...e,
            vpc_endpoint: true as const,
            src: { ...e.src, ip_class, net_h: secretH(net) },
          }));
        const routine = through(everyMinute(PROD, 93, 30), "org_egress", 9700);
        const later = everyMinute(PROD, 10, 6);
        expect(raised(scan([...routine, ...through(later, "org_egress", 9700)]))).toEqual([]);
        expect(
          raised(scan([...routine, ...through(later, "unknown", 9701)])).map((f) => [
            f.severity.assigned,
            f.facts.distinct,
          ]),
        ).toEqual([["high", 40]]);
      });

      it("a burst that only forms across the moment watching began is live, not history", () => {
        const straddle = [
          ...reads(6, 47, (i) => ({ resource_h: secretH(3000 + i) })),
          ...reads(6, 43, (i) => ({ resource_h: secretH(3100 + i) })),
        ];
        expect(raised(scan(straddle)).map((f) => [f.severity.assigned, f.facts.before_install])).toEqual([
          ["high", false],
        ]);
      });
    });

    it("uses observed routine reads for the exact role and secrets", () => {
      const aggs = warmStores(1);
      for (const day of Object.values(aggs.daily))
        for (let i = 0; i < 27; i++) day.role_secret_pairs[`${SYNC_ROLE_H}|${secretH(i)}`] = 1;
      const resync = reads(30, 10, (i) => ({
        principal_h: secretH(9003),
        session_issuer_h: SYNC_ROLE_H,
        resource_h: secretH(i % 27),
      }));
      const again = run({ aggregates: aggs, events: resync });
      expect(byCode(again.findings, "SECRET_BURST")).toBeUndefined();
      // The warm sweep check knows the role's secrets the same way.
      expect(byCode(again.findings, "SECRET_SWEEP_NEW")).toBeUndefined();
      // Twelve secrets the role never read are.
      const fresh = reads(12, 10, (i) => ({
        principal_h: secretH(9003),
        session_issuer_h: SYNC_ROLE_H,
        resource_h: secretH(100 + i),
      }));
      expect(byCode(run({ aggregates: aggs, events: fresh }).findings, "SECRET_BURST")?.facts.distinct).toBe(12);
    });
  });

  it("an AWS service's own reads are never judged, whatever the volume", () => {
    const out = run({
      aggregates: warmStores(10),
      events: burst(40, 30, (i, time) =>
        call("secretsmanager", "GetSecretValue", { time, type: "AWSService", resource_h: secretH(i) }),
      ),
    });
    expect(out.findings).toEqual([]);
  });

  it("root, or a Tor exit, raise a read to CRITICAL; no name, secret or address reaches a finding (I5)", () => {
    const out = run({
      aggregates: warmStores(10),
      events: burst(5, 30, (_, time) => call("ec2", "GetPasswordData", { time, type: "Root", ip_class: "tor_exit" })),
    });
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({
      severity: { floor: "critical" },
      facts: { by_root: true, hostile_source: true },
    });
    const serialised = JSON.stringify(sweepEstate().events.length > 0 ? run(sweepEstate()).findings : []);
    expect(serialised).not.toMatch(/arn:|secret:|AKIA/);
  });

  it("counts only days on which that family was read in that account as baseline", () => {
    const aggs = warmStores(WARM_DAYS + 3);
    expect(baselineOf(aggs, NOW, ACCOUNT, REGION, "secret_recon").days).toBe(WARM_DAYS + 3);
    expect(baselineOf(aggs, NOW, OTHER_ACCOUNT, REGION, "secret_recon").days).toBe(0);
    for (const day of Object.values(aggs.daily)) day.drained = {};
    expect(baselineOf(aggs, NOW, ACCOUNT, REGION, "ember_probe").days).toBe(0);
  });

  it("densestHour finds the busiest hour by distinct keys and none below the minimum", () => {
    const es = burst(10, 0, (i) => call("ec2", "GetPasswordData", { time: minutesAgo(i * 7) }));
    expect(
      densestHour(
        es.sort((a, b) => (a.time < b.time ? -1 : 1)),
        (e) => e.tid,
        5,
      )?.length,
    ).toBeGreaterThanOrEqual(5);
    expect(densestHour([], (e) => e.tid, 1)).toBeNull();
  });

  it("an events collector that FAILED holds the rule UNOBSERVED", () => {
    const out = run({
      ...sweepEstate(),
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
        receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(out.findings).toEqual([]);
    expect(out.unobserved.some((u) => u.rule_id === "V-018")).toBe(true);
  });

  describe("the install's own roles", () => {
    const OWN_ROLE_H = secretH(9100);
    const LOOKALIKE_H = secretH(9101);
    const READER_H = secretH(9102);
    const SETUP_H = secretH(9103);
    // Every check's shape, by one role's sessions: asks for secrets not made yet, a listing run, a path decrypt, a
    // harvest, a burst of value reads.
    const work = (issuer: string, refusal = "ResourceNotFoundException") =>
      [
        ...burst(12, 50, (_, time) => call("secretsmanager", "GetSecretValue", { time, error_code: refusal })),
        ...burst(6, 40, (_, time) => call("secretsmanager", "ListSecrets", { time })),
        call("ssm", "GetParametersByPath", { request: { withDecryption: true } }),
        ...burst(5, 20, (_, time) => call("ec2", "GetPasswordData", { time })),
        ...Array.from({ length: 12 }, (_, i) =>
          call("secretsmanager", "GetSecretValue", { time: minutesAgo(10 - i / 4), resource_h: secretH(i) }),
        ),
      ].map((e) => ({ ...e, principal: { ...e.principal, session_issuer_h: issuer as never } }));
    const own = {
      run_id: "01J9Q0AAAAAAAAAAAAAAAAAAAA",
      hub_account: ACCOUNT,
      self_principals_h: [OWN_ROLE_H, READER_H],
      self_setup_h: [SETUP_H],
      self_secret_reader_h: READER_H,
    };
    const found = (issuer: string, refusal?: string) => run({ events: work(issuer, refusal), run: own }).findings;
    const codes = (issuer: string, refusal?: string) => new Set(found(issuer, refusal).map((f) => f.facts.code));
    const VALUE_READS = ["SECRET_SWEEP_NEW", "SECRET_BURST", "PARAMETER_PATH_DECRYPT", "INSTANCE_SECRET_HARVEST"];

    it("listing the stores and asking for secrets not made yet open nothing; reading values is the reader's alone", () => {
      expect(codes(OWN_ROLE_H)).toEqual(new Set(VALUE_READS));
      expect(codes(READER_H)).toEqual(new Set());
    });

    it("judges a role with the reader's name on ECS, where the install has no such role", () => {
      const keyed = keyedHasher();
      const reader = keyed(secretReaderArn("aws", ACCOUNT));
      const on = (hosting: "eks" | "ecs") => {
        const names = {
          partition: "aws",
          hub_account: ACCOUNT,
          accounts: [ACCOUNT],
          state_bucket: `wardensec-state-${ACCOUNT}-abcdefgh`,
          spoke_role_name: "Wardensec-Spoke-ReadOnly",
          deployRoleGeneration: "1",
          hosting,
        } as const;
        const self = { run_id: own.run_id, hub_account: ACCOUNT, ...keyedOwnRoles(names, keyed) };
        return new Set(run({ events: work(reader), run: self }).findings.map((f) => f.facts.code));
      };
      expect(on("eks")).toEqual(new Set());
      expect(on("ecs")).toEqual(new Set(CODES.filter((c) => c !== "KMS_DECRYPT_SPIKE")));
    });

    it("a refused read is never the install's work: AccessDenied is judged for every role, the reader's included", () => {
      expect(codes(OWN_ROLE_H, "AccessDenied")).toEqual(new Set([...VALUE_READS, "SECRET_READS_REFUSED"]));
      expect(codes(READER_H, "AccessDenied")).toEqual(new Set(["SECRET_READS_REFUSED"]));
    });

    it("setup's roles are a person's: their listing and asks are shown at INFO, everything else judged", () => {
      const fs = found(SETUP_H);
      const info = fs.filter((f) => f.severity.assigned === "info").map((f) => f.facts.code);
      expect(new Set(info)).toEqual(new Set(["STORE_LISTING_NEW", "SECRET_READS_REFUSED"]));
      expect(
        fs
          .filter((f) => f.facts.setup_role === true)
          .map((f) => f.facts.code)
          .sort(),
      ).toEqual(info.sort());
      expect(new Set(fs.filter((f) => f.severity.assigned !== "info").map((f) => f.facts.code))).toEqual(
        new Set(VALUE_READS),
      );
      const denied = found(SETUP_H, "AccessDenied").find((f) => f.facts.code === "SECRET_READS_REFUSED");
      expect(denied?.severity.assigned).toBe("high");
    });

    it("a role that is not one of this install's is still judged by every check, whatever its name", () => {
      expect(codes(LOOKALIKE_H)).toEqual(new Set(CODES.filter((c) => c !== "KMS_DECRYPT_SPIKE")));
      expect(found(LOOKALIKE_H).every((f) => f.severity.assigned !== "info")).toBe(true);
    });
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V018.fixtures.positive, ...V018.fixtures.negative, ...V018.fixtures.empty].sort();
    const files = v018Fixtures();
    expect(files.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of files) {
      expect(runFixture(V018, RuleFixture.parse(fixture)).failures, path).toEqual([]);
      expect(runFixture(V018, loadRuleFixture(path)).failures, path).toEqual([]);
    }
  });
});
