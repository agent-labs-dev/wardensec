import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { EVENT_FAMILIES } from "../../model/index.js";
import { type EventContext, installContextOf, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { ACCOUNT, NOW } from "../__fixtures__/estate.js";
import { expectBurstBounded, expectRepeatFiledNew } from "../__fixtures__/repeat.js";
import {
  alertCutDay,
  automationRule,
  batchUpdateFindings,
  CUSTOMER_ALARM_H,
  call,
  DEPLOYER_H,
  deleteAlarms,
  deleteConfigRuleBySlr,
  deployerCall,
  disableRule,
  FLOODER_H,
  floodSignal,
  gdFilter,
  h,
  INSTALL_ROLE_H,
  inspectorFilter,
  minutesAgo,
  OPERATOR_H,
  OUTSIDER_H,
  OWN,
  quietDay,
  retention,
  SLR_H,
  selfCutDay,
  selfInput,
  stopRecorder,
  unsubscribe,
  V024_FIXTURES,
} from "../__fixtures__/V-024.js";
import { catalogEntry, catalogMismatches, eventWatchGaps, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V024 } from "./V-024.js";

function run(input: Input): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(input));
  const out = runEngine([V024], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}
const runEvents = (events: Input["events"]): Finding[] => run(selfInput(events ?? []));
const byCheck = (fs: readonly Finding[], check: string): Finding[] => fs.filter((f) => f.facts.check === check);

describe("V-024 ALERT_CUT_EVENT", () => {
  it("one HIGH finding per alert-cut call of a person, with the service calls it caused", () => {
    const fs = byCheck(runEvents(alertCutDay()), "ALERT_CUT_EVENT");
    expect(fs).toHaveLength(3);
    for (const f of fs) {
      expect(f.title).toBe(TITLES.ALERT_CUT_EVENT);
      expect(f.severity.floor).toBe("high");
      expect(f.facts).toMatchObject({ principal_h: OPERATOR_H, per_call: true });
    }
    expect(fs.map((f) => f.facts.calls).sort()).toEqual([1, 1, 2]);
    expect(fs.find((f) => f.facts.calls === 2)?.facts).toMatchObject({ attributed: 1, services: 2 });
  });

  it("keys a person's call with the service calls it caused on that call, which it cites first", () => {
    const cause = call("ec2.amazonaws.com", "RunInstances", minutesAgo(10));
    const [f] = byCheck(runEvents([deleteConfigRuleBySlr(minutesAgo(10), cause.tid), cause]), "ALERT_CUT_EVENT");
    expect(f?.facts).toMatchObject({ principal_h: OPERATOR_H, per_call: true, calls: 1 });
    expect(f?.evidence[0]?.ref).toBe(cause.tid);
    expect(V024.fingerprint(f as Finding)).toBe(f?.fingerprint);
  });

  it("a burst of alarm cuts by one person is ten findings and one gathering the rest", () => {
    const calls = Array.from({ length: 1000 }, (_, n) =>
      stopRecorder(new Date(Date.parse(NOW) - (1000 - n) * 1000).toISOString()),
    );
    expectBurstBounded((events) => byCheck(runEvents(events), "ALERT_CUT_EVENT"), calls);
    for (const f of byCheck(runEvents(calls), "ALERT_CUT_EVENT")) expect(V024.fingerprint(f)).toBe(f.fingerprint);
  });

  it("a cut by the same person while the first is held is a new finding citing only that call", () => {
    expectRepeatFiledNew(
      (events) => byCheck(runEvents(events), "ALERT_CUT_EVENT"),
      stopRecorder(minutesAgo(50)),
      stopRecorder(minutesAgo(10)),
      NOW,
    );
    expectRepeatFiledNew(
      (events) => byCheck(runEvents(events), "SUPPRESSION_RULE_ADDED"),
      automationRule(minutesAgo(50), { "rule.suppress": true }),
      automationRule(minutesAgo(10), { "rule.suppress": true }),
      NOW,
    );
    expectRepeatFiledNew(
      (events) => byCheck(runEvents(events), "SELF_ALARM_PATH_CUT"),
      unsubscribe(minutesAgo(50), OWN.topic),
      unsubscribe(minutesAgo(10), OWN.topic),
      NOW,
    );
    // A deployment identity's repeats stay one finding.
    const dep = { principal_h: DEPLOYER_H, is_deployer: true, deployer_via: "direct" as const };
    const grouped = byCheck(
      runEvents([stopRecorder(minutesAgo(50), dep), stopRecorder(minutesAgo(10), dep)]),
      "ALERT_CUT_EVENT",
    );
    expect(grouped.map((f) => [f.facts.calls, f.facts.per_call])).toEqual([[2, undefined]]);
    // So do an AWS service's own calls that no person caused: one info row.
    const service = runEvents([deleteConfigRuleBySlr(minutesAgo(50)), deleteConfigRuleBySlr(minutesAgo(10))]);
    expect(service.map((f) => [f.title, f.facts.calls, f.facts.per_call])).toEqual([
      [TITLES.ALERT_CUT_SERVICE, 2, undefined],
    ]);
  });

  it("exempts only `iac`: a direct or tainted deployer session is judged", () => {
    const dep = { principal_h: DEPLOYER_H, is_deployer: true } as const;
    expect(
      runEvents([
        stopRecorder(minutesAgo(5), { ...dep, deployer_via: "iac", invoked_by: "cloudformation.amazonaws.com" }),
      ]),
    ).toEqual([]);
    const tainted = byCheck(
      runEvents([stopRecorder(minutesAgo(5), { ...dep, deployer_via: "iac_tainted" })]),
      "ALERT_CUT_EVENT",
    );
    expect(tainted[0]?.facts.tainted).toBe(1);
    const direct = runEvents([stopRecorder(minutesAgo(5), { ...dep, deployer_via: "direct" })]);
    expect(byCheck(direct, "ALERT_CUT_EVENT")).toHaveLength(1);
    expect(byCheck(direct, "DEPLOY_ROLE_DIRECT_USE")).toHaveLength(1);
    // The legacy deployer flag alone (no deployer_via) never exempts.
    expect(byCheck(runEvents([stopRecorder(minutesAgo(5), dep)]), "ALERT_CUT_EVENT")).toHaveLength(1);
  });

  it("judges an attributed service-linked event as the person's, and leaves an unattributed one an info row", () => {
    const cause = call("securityhub.amazonaws.com", "UpdateStandardsControl", minutesAgo(10));
    const fs = runEvents([cause, deleteConfigRuleBySlr(minutesAgo(9), cause.tid)]);
    expect(fs).toHaveLength(1);
    expect(fs[0]?.facts).toMatchObject({ principal_h: OPERATOR_H, calls: 2, attributed: 1 });
    const alone = runEvents([deleteConfigRuleBySlr(minutesAgo(9))]);
    expect(alone).toHaveLength(1);
    expect(alone[0]?.title).toBe(TITLES.ALERT_CUT_SERVICE);
    expect(alone[0]?.severity.floor).toBe("info");
    expect(alone[0]?.facts.principal_h).toBe(SLR_H);
  });

  it("a principal outside the organization or the root user is CRITICAL", () => {
    const out = runEvents([stopRecorder(minutesAgo(5), { principal_h: OUTSIDER_H, in_org: false })]);
    expect(out[0]?.severity.floor).toBe("critical");
    expect(out[0]?.exposure.external_principal).toBe(true);
    expect(runEvents([stopRecorder(minutesAgo(5), { type: "Root" })])[0]?.severity.floor).toBe("critical");
  });

  it("counts a finding update only when it suppresses or lowers, an analyzer update only when it archives", () => {
    expect(runEvents([batchUpdateFindings(minutesAgo(5), { "workflow.status": "SUPPRESSED" })])).toHaveLength(1);
    expect(runEvents([batchUpdateFindings(minutesAgo(5), { "severity.label": "INFORMATIONAL" })])).toHaveLength(1);
    expect(runEvents([batchUpdateFindings(minutesAgo(5), { "severity.label": "CRITICAL" })])).toEqual([]);
    const archive = call("access-analyzer.amazonaws.com", "UpdateFindings", minutesAgo(5), {
      request: { status: "ARCHIVED" },
    });
    expect(byCheck(runEvents([archive]), "ALERT_CUT_EVENT")).toHaveLength(1);
  });

  it("a recorder rewritten to record less is a cut; one turned on to record everything is not", () => {
    const put = (request: Record<string, string | number | boolean>) =>
      call("config.amazonaws.com", "PutConfigurationRecorder", minutesAgo(5), { request });
    expect(runEvents([put({})])).toEqual([]);
    expect(
      runEvents([put({ "recorder.allSupported": true, "recorder.useOnly": "ALL_SUPPORTED_RESOURCE_TYPES" })]),
    ).toEqual([]);
    const outsider = { principal_h: OUTSIDER_H, in_org: false, principal_account: "999988887777" };
    const narrowed: Record<string, string | number | boolean>[] = [
      { "recorder.allSupported": false },
      { "recorder.excluded.count": 3 },
      { "recorder.useOnly": "INCLUSION_BY_RESOURCE_TYPES" },
    ];
    for (const request of narrowed) {
      // Each narrowed form is filed as the cut it is: today's title, rating and technique.
      const [f, ...rest] = runEvents([put(request)]);
      expect({ request, rest, f }).toMatchObject({
        request,
        rest: [],
        f: {
          title: TITLES.ALERT_CUT_EVENT,
          severity: { floor: "high", assigned: "high" },
          facts: { direction: "cut" },
          attack: { attck: ["T1562.001"] },
        },
      });
      const [o] = runEvents([
        call("config.amazonaws.com", "PutConfigurationRecorder", minutesAgo(5), { request, ...outsider }),
      ]);
      expect({ request, o }).toMatchObject({
        request,
        o: { title: TITLES.ALERT_CUT_EVENT, severity: { floor: "critical" }, attack: { attck: ["T1562.001"] } },
      });
    }
  });

  it("refused calls and the quiet day raise nothing", () => {
    expect(runEvents(quietDay())).toEqual([]);
  });
});

describe("V-024 SUPPRESSION_RULE_ADDED", () => {
  it("any author, the pipeline included: archive filter, Inspector suppression, archive rule, automation rule", () => {
    const fs = byCheck(runEvents(alertCutDay()), "SUPPRESSION_RULE_ADDED");
    const by = new Map(fs.map((f) => [f.facts.principal_h, f]));
    expect(by.get(OUTSIDER_H)?.severity.floor).toBe("critical");
    expect(by.get(DEPLOYER_H)?.facts.by_deployer).toBe(1);
    expect(by.get(DEPLOYER_H)?.severity.floor).toBe("high");
    expect(by.get(OPERATOR_H)?.title).toBe(TITLES.SUPPRESSION_RULE_ADDED);
  });

  it("a non-suppressing filter or automation rule is not a suppressor", () => {
    expect(runEvents([gdFilter(minutesAgo(5), "NOOP"), inspectorFilter(minutesAgo(4), "NONE")])).toEqual([]);
    const note = runEvents([automationRule(minutesAgo(5), {})]);
    expect(byCheck(note, "SUPPRESSION_RULE_ADDED")).toEqual([]);
    expect(byCheck(note, "ALERT_CUT_EVENT")).toHaveLength(1);
    expect(
      byCheck(runEvents([automationRule(minutesAgo(5), { "rule.severity.count": 1 })]), "SUPPRESSION_RULE_ADDED"),
    ).toHaveLength(1);
  });
});

describe("V-024 SELF_ALARM_PATH_CUT", () => {
  it("is CRITICAL when any target of the call is Warden's own, whoever the author", () => {
    const fs = byCheck(runEvents(selfCutDay()), "SELF_ALARM_PATH_CUT");
    expect(fs).toHaveLength(2);
    for (const f of fs) expect(f.severity.floor).toBe("critical");
    expect(fs.map((f) => [f.facts.calls, f.facts.alarms, f.facts.topics])).toEqual(
      expect.arrayContaining([
        [1, 1, 0],
        [1, 0, 1],
      ]),
    );
    const dep = { principal_h: DEPLOYER_H, is_deployer: true, deployer_via: "iac" as const };
    const byPipeline = runEvents([
      disableRule(minutesAgo(5), OWN.rule, { ...dep, invoked_by: "cloudformation.amazonaws.com" }),
      retention(minutesAgo(4), OWN.log_group, dep),
    ]);
    expect(byCheck(byPipeline, "SELF_ALARM_PATH_CUT")[0]?.facts).toMatchObject({ rules: 1, log_groups: 1 });
  });

  it("leaves customers' resources and the install's own upgrade through CloudFormation alone", () => {
    expect(runEvents([deleteAlarms(minutesAgo(5), [CUSTOMER_ALARM_H])])).toEqual([]);
    const upgrade = disableRule(minutesAgo(5), OWN.rule, {
      session_issuer_h: INSTALL_ROLE_H,
      invoked_by: "cloudformation.amazonaws.com",
      wd_own: true,
    });
    expect(runEvents([upgrade])).toEqual([]);
    // The install's role by hand is not an upgrade.
    const byHand = disableRule(minutesAgo(5), OWN.rule, { session_issuer_h: INSTALL_ROLE_H });
    expect(byCheck(runEvents([byHand]), "SELF_ALARM_PATH_CUT")).toHaveLength(1);
  });

  it("judges a new policy or key on Warden's own topic, and no other attribute, topic or author", () => {
    const set = (attributeName: string, topic = OWN.topic, opts: Parameters<typeof call>[3] = {}) =>
      call("sns.amazonaws.com", "SetTopicAttributes", minutesAgo(30), {
        request: { attributeName, "topicArn.topic_h": topic },
        ...opts,
      });
    const cuts = (...events: ReturnType<typeof set>[]) => byCheck(runEvents(events), "SELF_ALARM_PATH_CUT");
    for (const name of ["Policy", "KmsMasterKeyId"]) {
      expect(cuts(set(name)), name).toMatchObject([
        { severity: { floor: "critical" }, facts: { targets: 1, topics: 1, calls: 1 } },
      ]);
      expect(cuts(set(name, h("customer-topic"))), name).toEqual([]);
      expect(cuts(set(name, OWN.topic, { wd_own: true })), name).toEqual([]);
      expect(cuts(set(name, OWN.topic, { error_code: "AuthorizationError" })), name).toEqual([]);
    }
    for (const name of ["DisplayName", "DeliveryPolicy", "TracingConfig"]) expect(cuts(set(name)), name).toEqual([]);
  });

  it("does not hold the rest of the alarm path on the read of topic attributes", () => {
    expect(V024.checks?.find((c) => c.id === "SELF_ALARM_PATH_CUT")).toMatchObject({
      needs: ["ev:alarm_path"],
      optional: ["ev:exposure/SetTopicAttributes"],
    });
  });

  it("leaves the deploy role's own alarm path writes alone and still judges any silencing by the same session", () => {
    const own = { principal_h: INSTALL_ROLE_H, type: "AssumedRole", wd_own: true } as const;
    const cfn = { ...own, invoked_by: "cloudformation.amazonaws.com" };
    const genesis = [
      call("monitoring.amazonaws.com", "PutMetricAlarm", minutesAgo(50), {
        ...cfn,
        request: { alarmName_h: OWN.alarm },
      }),
      disableRule(minutesAgo(20), OWN.rule, cfn),
    ];
    expect(runEvents(genesis)).toEqual([]);
    const stranger = genesis.map(({ principal: { wd_own: _, ...principal }, ...e }) => ({ ...e, principal }));
    expect(byCheck(runEvents(stranger), "SELF_ALARM_PATH_CUT")).toHaveLength(2);
    // The install never stops a recorder: the own mark exempts nothing outside its alarm path.
    expect(byCheck(runEvents([stopRecorder(minutesAgo(10), cfn)]), "ALERT_CUT_EVENT")).toHaveLength(1);
  });

  it("raises nothing for a genesis day read through the normaliser, and still judges a stranger's same write", () => {
    const ctx: EventContext = {
      keyed: (v) => h(v),
      handles: new HandleTable(),
      ipClass: new IpClassifier([]),
      orgAccounts: new Set([ACCOUNT]),
      deployerPrincipals: [],
      ...installContextOf("aws", ACCOUNT, [], "1"),
    };
    let n = 0;
    const record = (role: string, source: string, name: string, params: Record<string, unknown>, cfn = false) => {
      n += 1;
      const r = normaliseCloudTrailRecord(
        {
          eventVersion: "1.08",
          eventID: `00007182-1234-4abc-8def-${String(n).padStart(12, "0")}`,
          eventTime: minutesAgo(60 - n),
          eventSource: source,
          eventName: name,
          awsRegion: "us-east-1",
          readOnly: false,
          sourceIPAddress: cfn ? "cloudformation.amazonaws.com" : "10.0.0.7",
          recipientAccountId: ACCOUNT,
          userIdentity: {
            type: "AssumedRole",
            principalId: "AROAEXAMPLE0000000182:s",
            arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${role}/s`,
            accountId: ACCOUNT,
            ...(cfn ? { invokedBy: "cloudformation.amazonaws.com" } : {}),
            sessionContext: {
              sessionIssuer: {
                type: "Role",
                principalId: "AROAEXAMPLE0000000182",
                arn: `arn:aws:iam::${ACCOUNT}:role/${role}`,
              },
            },
          },
          requestParameters: params,
          responseElements: null,
        },
        ctx,
      );
      if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
      return r.record;
    };
    const pager = {
      subscriptionArn: `arn:aws:sns:us-east-1:${ACCOUNT}:wardensec-pager:0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b`,
    };
    const alarm = { alarmName: "wardensec-deadman" };
    // Genesis: the deploy role's alarm, the install service's pager subscription, the act session's policy attach.
    const genesis = [
      record("Wardensec-Deploy", "monitoring.amazonaws.com", "PutMetricAlarm", alarm, true),
      record("Wardensec-Gate", "sns.amazonaws.com", "Subscribe", {
        topicArn: `arn:aws:sns:us-east-1:${ACCOUNT}:wardensec-pager`,
        protocol: "email",
      }),
      record("Wardensec-Defend-Act", "iam.amazonaws.com", "AttachRolePolicy", { roleName: "target" }),
    ];
    expect(genesis.map((e) => e.principal.wd_own)).toEqual([true, undefined, undefined]);
    expect(runEvents(genesis)).toEqual([]);
    // the install service's notice to its own pager for one viewer invite is a publish, never a cut.
    const notice = record("Wardensec-Gate", "sns.amazonaws.com", "Publish", {
      topicArn: `arn:aws:sns:us-east-1:${ACCOUNT}:wardensec-pager`,
      subject: "Warden: a viewer is being added to your console",
    });
    expect(runEvents([...genesis, notice])).toEqual([]);
    // The deploy role by hand, and the install service's or anyone's cut of the pager, are judged.
    const cuts = [
      record("Wardensec-Deploy", "monitoring.amazonaws.com", "PutMetricAlarm", alarm),
      record("Wardensec-Gate", "sns.amazonaws.com", "Unsubscribe", pager),
      record("ops-admin", "sns.amazonaws.com", "SetSubscriptionAttributes", pager),
    ];
    const fs = byCheck(runEvents(cuts), "SELF_ALARM_PATH_CUT");
    expect(fs).toHaveLength(3);
    expect(fs.every((f) => f.severity.floor === "critical")).toBe(true);
  });

  it("is UNOBSERVED, never clean, when the run did not wire the install's alarm path", () => {
    const input = selfInput(selfCutDay());
    const { self_alarm_path_h: _, ...bare } = input.run;
    const ctx = buildRuleCtx(RuleCtxInput.parse({ ...input, run: bare }));
    const out = runEngine([V024], ctx, "detect");
    expect(byCheck(out.findings, "SELF_ALARM_PATH_CUT")).toEqual([]);
    expect(out.unobserved.some((u) => u.check === "SELF_ALARM_PATH_CUT")).toBe(true);
  });
});

describe("V-024 ALERT_CUT_FLOOD and DEPLOY_ROLE_DIRECT_USE", () => {
  it("a flooded tamper or alert-cut read is a HIGH finding on the flooding principal; another family's is not", () => {
    const flooder = stopRecorder(minutesAgo(5), { principal_h: FLOODER_H });
    const fs = run(selfInput([flooder], { self: { signals: [floodSignal("alert_cut")], learning_families: [] } }));
    const flood = byCheck(fs, "ALERT_CUT_FLOOD");
    expect(flood).toHaveLength(1);
    expect(flood[0]?.severity.floor).toBe("high");
    expect(flood[0]?.facts).toMatchObject({ principal_h: FLOODER_H, family: "alert_cut", calls_read: 1 });
    expect(flood[0]?.evidence.map((c) => c.ref)).toEqual([flooder.tid]);
    const other = run(selfInput([], { self: { signals: [floodSignal("identity")], learning_families: [] } }));
    expect(other).toEqual([]);
    const trail = call("cloudtrail.amazonaws.com", "UpdateTrail", minutesAgo(4), { principal_h: OPERATOR_H });
    const signals = [floodSignal("tamper"), floodSignal("alert_cut")];
    const two = byCheck(
      run(selfInput([flooder, trail], { self: { signals, learning_families: [] } })),
      "ALERT_CUT_FLOOD",
    );
    expect(new Set(two.map((f) => f.fingerprint)).size).toBe(2);
    // Not the flooder's row, but the flooded name's: cited, with no principal claimed for it.
    const tamper = two.find((f) => f.facts.family === "tamper");
    expect(tamper?.evidence.map((c) => c.ref)).toEqual([trail.tid]);
    expect(tamper?.facts.calls_read).toBe(0);
    // A flood with no row to cite is V-025's alone.
    expect(run(selfInput([], { self: { signals: [floodSignal()], learning_families: [] } }))).toEqual([]);
  });

  it("a direct deployer session is MEDIUM, counted per identity and scope; `iac` is not", () => {
    const fs = runEvents([
      deployerCall(minutesAgo(30), "direct"),
      deployerCall(minutesAgo(20), "direct", { error_code: "AccessDenied" }),
      deployerCall(minutesAgo(10), "iac"),
    ]);
    expect(fs).toHaveLength(1);
    expect(fs[0]?.severity.floor).toBe("medium");
    expect(fs[0]?.facts).toMatchObject({ check: "DEPLOY_ROLE_DIRECT_USE", calls: 2, failed: 1 });
  });

  it("judges every direct deployer session: a chosen user agent and no second factor do not escape it", () => {
    // The user agent is the caller's own text, so an SDK, curl or a made-up client is no exemption.
    for (const ua_class of ["terraform", "aws_sdk_python", "gitops"] as const) {
      const fs = runEvents([deployerCall(minutesAgo(10), "direct", { mfa: false, ua_class })]);
      expect(fs.map((f) => f.facts.check)).toEqual(["DEPLOY_ROLE_DIRECT_USE"]);
    }
    // Its alert-cut writes are judged as well: `direct` is exempt nowhere.
    const cut = runEvents([
      stopRecorder(minutesAgo(5), {
        principal_h: DEPLOYER_H,
        is_deployer: true,
        deployer_via: "direct",
        mfa: false,
        ua_class: "terraform",
      }),
    ]);
    expect(cut.map((f) => f.facts.check).sort()).toEqual(["ALERT_CUT_EVENT", "DEPLOY_ROLE_DIRECT_USE"]);
  });
});

describe("V-024 identity", () => {
  it("keys the fingerprint on check, identity and scope, and a person's call on that call", () => {
    const stop = stopRecorder(minutesAgo(30));
    const a = runEvents([stop]);
    const b = runEvents([stop, unsubscribe(minutesAgo(20), OWN.topic), stopRecorder(minutesAgo(10))]);
    const fa = byCheck(a, "ALERT_CUT_EVENT")[0];
    expect(byCheck(b, "ALERT_CUT_EVENT").map((f) => f.fingerprint)).toContain(fa?.fingerprint);
    expect(V024.fingerprint(fa as Finding)).toBe(fa?.fingerprint);
    const flooded = run(selfInput(selfCutDay(), { self: { signals: [floodSignal()], learning_families: [] } }));
    expect(byCheck(flooded, "ALERT_CUT_FLOOD")).toHaveLength(1);
    for (const f of [...b, ...flooded]) {
      expect(V024.fingerprint(f)).toBe(f.fingerprint);
    }
  });

  it("never carries a name: targets travel as keyed hashes and only counts reach the facts (I5)", () => {
    const f = runEvents(selfCutDay())[0];
    expect(JSON.stringify(f?.facts)).not.toContain(OWN.alarm);
  });
});

describe("V-024 contract", () => {
  it("is registered, introduced by this build, owns alert_cut and alarm_path whole and matches its catalog row", () => {
    expect(RULES.map((r) => r.id)).toContain("V-024");
    expect(RULES_INTRODUCED_HERE).toContain("V-024");
    expect(ruleContractViolations(V024)).toEqual([]);
    expect(catalogMismatches(V024, catalogEntry(loadCatalog(), "V-024"))).toEqual([]);
    const cat = loadCatalog();
    expect(cat.event_families?.alert_cut).toEqual(["V-024"]);
    expect(cat.event_families?.alarm_path).toEqual(["V-024"]);
    const watched = new Set(V024.eventWatch);
    for (const n of [...EVENT_FAMILIES.alert_cut, ...EVENT_FAMILIES.alarm_path]) expect(watched.has(n), n).toBe(true);
    const gaps = eventWatchGaps(RULES);
    expect(gaps.extra.filter((x) => x.startsWith("V-024"))).toEqual([]);
    expect(gaps.missing.filter((n) => EVENT_FAMILIES.alert_cut.includes(n))).toEqual([]);
  });

  it("claims no persistence watcher it does not implement", () => {
    const entry = catalogEntry(loadCatalog(), "V-024");
    expect(V024.sources).not.toContain("aws ID-13");
    expect(V024.sources).not.toContain("aws PS-02");
    expect(V024.sources).not.toContain("aws PS-04");
    expect(V024.sources).not.toContain("aws SP-03");
    expect(entry?.what ?? "").not.toContain("trust anchors");
    expect(entry?.what ?? "").not.toContain("layers");
  });

  it("ships fixtures that hold, and the scenario file lists exactly the paths the rule declares", () => {
    const declared = [...V024.fixtures.positive, ...V024.fixtures.negative, ...V024.fixtures.empty].sort();
    expect(V024_FIXTURES.map((f) => f.path).sort()).toEqual(declared);
    for (const { path, fixture } of V024_FIXTURES) {
      const loaded = loadRuleFixture(path);
      expect(loaded.name).toBe(fixture.name);
      expect(runFixture(V024, loaded).failures).toEqual([]);
    }
  });
});

// An alert-cut call is told by which way it went: a tool switched on or set to report more is said as that, at INFO,
// with no technique claimed; a cut keeps today's title and rating; a call whose fields do not say which way is told so,
// at today's rating.
describe("V-024 alert-cut rows by direction", () => {
  const W = { dir_fields: true };
  const at = minutesAgo(5);
  const alertCut = (fs: readonly Finding[]) => byCheck(fs, "ALERT_CUT_EVENT");

  it("tells a control switched on, GuardDuty enrolment on and a trusted list deleted as switched on, at INFO", () => {
    const fs = alertCut(
      runEvents([
        call("securityhub.amazonaws.com", "UpdateStandardsControl", at, { request: { controlStatus: "ENABLED" } }),
        call("guardduty.amazonaws.com", "UpdateOrganizationConfiguration", minutesAgo(4), {
          request: { ...W, autoEnableOrganizationMembers: "ALL" },
        }),
        call("guardduty.amazonaws.com", "UpdateMemberDetectors", minutesAgo(3), {
          request: { ...W, "features.count": 1, "features.status.count": 1, "features.on.count": 1 },
        }),
        call("guardduty.amazonaws.com", "DeleteIPSet", minutesAgo(2)),
      ]),
    );
    expect(fs).toHaveLength(4);
    for (const f of fs) {
      expect(f).toMatchObject({
        title: TITLES.ALERT_CUT_ON,
        severity: { floor: "info", assigned: "info", ceiling: "info" },
        facts: { direction: "not_cut" },
        attack: { attck: [] },
      });
    }
    expect(TITLES.ALERT_CUT_ON).not.toMatch(/off|look away/);
  });

  it("keeps a control switched off and GuardDuty enrolment stopped as the cut they are", () => {
    const fs = alertCut(
      runEvents([
        call("securityhub.amazonaws.com", "UpdateStandardsControl", at, { request: { controlStatus: "DISABLED" } }),
        call("guardduty.amazonaws.com", "UpdateOrganizationConfiguration", minutesAgo(4), {
          request: { ...W, autoEnable: true, autoEnableOrganizationMembers: "NONE" },
        }),
        call("guardduty.amazonaws.com", "UpdateMemberDetectors", minutesAgo(3), {
          request: { ...W, "ds.s3Logs": true, "features.count": 1, "features.status.count": 1, "features.on.count": 0 },
        }),
      ]),
    );
    expect(fs).toHaveLength(3);
    for (const f of fs) {
      expect(f).toMatchObject({
        title: TITLES.ALERT_CUT_EVENT,
        severity: { floor: "high" },
        facts: { direction: "cut" },
        attack: { attck: ["T1562.001"] },
      });
    }
  });

  it("says a filter, a finding or a setting changed with nothing read as cutting is not read in full", () => {
    const fs = alertCut(
      runEvents([
        call("inspector2.amazonaws.com", "UpdateFilter", at),
        call("access-analyzer.amazonaws.com", "UpdateFindings", minutesAgo(4)),
        automationRule(minutesAgo(3), {}),
        call("securityhub.amazonaws.com", "UpdateStandardsControl", minutesAgo(2)),
        call("guardduty.amazonaws.com", "UpdateOrganizationConfiguration", minutesAgo(1), {
          request: { autoEnableOrganizationMembers: "ALL" },
        }),
      ]),
    );
    expect(fs).toHaveLength(5);
    for (const f of fs) {
      expect(f).toMatchObject({
        title: TITLES.ALERT_CUT_OPEN,
        severity: { floor: "high" },
        facts: { direction: "unresolved" },
      });
    }
  });

  it("tells a person's call with the service calls it caused by the most cutting of them", () => {
    const cause = call("securityhub.amazonaws.com", "UpdateStandardsControl", minutesAgo(10), {
      request: { controlStatus: "ENABLED" },
    });
    const fs = alertCut(runEvents([cause, deleteConfigRuleBySlr(minutesAgo(9), cause.tid)]));
    expect(fs).toHaveLength(1);
    expect(fs[0]).toMatchObject({
      title: TITLES.ALERT_CUT_EVENT,
      severity: { floor: "high" },
      facts: { direction: "cut", calls: 2, attributed: 1 },
    });
  });

  it("never folds a deployer session's cut into its switch-on", () => {
    const direct = { principal_h: DEPLOYER_H, deployer_via: "direct" as const, is_deployer: true };
    const fs = alertCut(
      runEvents([
        call("securityhub.amazonaws.com", "UpdateStandardsControl", at, {
          request: { controlStatus: "ENABLED" },
          ...direct,
        }),
        call("securityhub.amazonaws.com", "UpdateStandardsControl", minutesAgo(4), {
          request: { controlStatus: "DISABLED" },
          ...direct,
        }),
      ]),
    );
    expect(fs.map((f) => [f.title, f.facts.calls]).sort()).toEqual([
      [TITLES.ALERT_CUT_EVENT, 1],
      [TITLES.ALERT_CUT_ON, 1],
    ]);
  });

  it("keeps the identity an earlier version gave a person's call: only the words move, it is never filed new again", () => {
    for (const request of [
      // Stored before the direction fields were carried: read as unresolved.
      { autoEnableOrganizationMembers: "ALL" },
      { ...W, autoEnableOrganizationMembers: "ALL" },
    ]) {
      const [f, ...rest] = alertCut(
        runEvents([call("guardduty.amazonaws.com", "UpdateOrganizationConfiguration", at, { request })]),
      );
      expect(rest).toEqual([]);
      expect(f?.facts.direction).not.toBe("cut");
      // As an earlier version filed it: no direction read, today's cut title.
      const { direction: _, ...facts } = f?.facts ?? {};
      const earlier = { ...(f as Finding), title: TITLES.ALERT_CUT_EVENT, facts };
      expect({ request, fp: V024.fingerprint?.(earlier) }).toEqual({ request, fp: f?.fingerprint });
    }
  });
});
