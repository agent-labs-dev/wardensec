import { describe, expect, it } from "vitest";
import {
  attachmentRecord,
  DEPLOY_POLICY_NAMES,
  fuseDocumentText,
  windowPolicySets,
} from "../../install/deploy-window-fuse.js";
import { BehavioralAggregates, type EvidenceRecord, type Finding } from "../../model/index.js";
import { installContextOf, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { roleKey } from "../../normalise/lineage.js";
import { keyedDeployRoles } from "../../run/self.js";
import { cfn, deployInput, keyed, roleRecord } from "../__fixtures__/deployment.js";
import {
  ACCOUNT,
  accessKeyRecord,
  ahashOf,
  event,
  NOW,
  OTHER_ACCOUNT,
  REGION,
  REGION2,
  regionalInput,
} from "../__fixtures__/estate.js";
import {
  ALICE_H,
  ALICE_KEY,
  destinationHistory,
  historyAggregates,
  learningEvents,
  routineEstate,
  stolenKeyEstate,
  stolenKeyEvents,
  V043_FIXTURES,
} from "../__fixtures__/V-043.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { isSpike, V043 } from "./V-043.js";

// V-043 compares each principal with its own learned history.

function run(input: RuleCtxInput): Finding[] {
  return runEngine(
    [V043],
    buildRuleCtx(
      RuleCtxInput.parse(
        regionalInput({
          ...input,
          scoped_history: input.aggregates
            ? { [`${ACCOUNT}|${REGION2}`]: destinationHistory(BehavioralAggregates.parse(input.aggregates)) }
            : {},
        }),
      ),
    ),
    "detect",
  ).findings;
}
const checks = (fs: readonly Finding[]) =>
  fs.map((f) => `${String(f.facts.check)}:${String(f.facts.value ?? "")}`).sort();

describe("V-043 principal behavior off its own baseline", () => {
  it("is registered in the core rule set", () => {
    expect(RULES).toContain(V043);
    expect(RULES_INTRODUCED_HERE).not.toContain("V-043");
  });

  it("passes its fixtures", () => {
    for (const { path, fixture } of V043_FIXTURES) {
      const result = runFixture(V043, RuleFixture.parse(fixture));
      expect(result.failures, path).toEqual([]);
    }
  });

  it("names each departure once, by a closed value, and folds them into one composite per two hours", () => {
    const out = run(stolenKeyEstate());
    expect(checks(out)).toEqual(
      [
        // Tuesday 04:00 UTC is hour 28 of the week, slot 14.
        "COMPOSITE:s14",
        "FIRST_PRIVILEGED_USE:privesc",
        "NEW_API_FAMILY:iam:mint",
        "NEW_HOUR:028",
        "NEW_REGION:us-west-2",
        "NEW_UA_CLASS:python_requests",
        "VOLUME_SPIKE:",
      ].sort(),
    );
    // Fingerprints are stable and distinct, and the rule's own fingerprint function reproduces them.
    expect(new Set(out.map((f) => f.fingerprint)).size).toBe(out.length);
    for (const f of out) expect(V043.fingerprint(f)).toBe(f.fingerprint);
  });

  it("decides nothing on a starved baseline, and nothing for a principal still learning by the calendar", () => {
    const starved = historyAggregates();
    for (const d of Object.values(starved.daily)) d.days_complete = {};
    expect(run({ ...stolenKeyEstate(), aggregates: starved })).toEqual([]);
    expect(run(routineEstate())).toEqual([]);
    // Carol first appeared three days ago: by the calendar she is still learning, so her new call raises nothing.
    expect(run({ ...routineEstate(), events: learningEvents() })).toEqual([]);
    // Alice's history moved to the last six days only: by the calendar she is still learning.
    const recent = historyAggregates();
    const days = Object.keys(recent.daily).sort();
    const kept: BehavioralAggregates = { ...recent, daily: {} };
    for (const d of days.slice(-6)) kept.daily[d] = recent.daily[d] as BehavioralAggregates["daily"][string];
    expect(run({ ...stolenKeyEstate(), aggregates: kept })).toEqual([]);
  });

  it("a principal younger than 30 days using admin, funds or privesc is named whatever its warm-up", () => {
    const key = accessKeyRecord("alice", ALICE_KEY, "Active");
    const material = { Arn_h: ALICE_H, CreateDate: new Date(Date.parse(NOW) - 5 * 86_400_000).toISOString() };
    const user: EvidenceRecord = {
      ...key,
      kind: "iam.user",
      resource: { ...key.resource, type: "AWS::IAM::User", stable_id_h: ALICE_H },
      material,
      ahash: ahashOf(material, {}),
    };
    // No history at all: every NEW_* check is silent, the young principal's privilege use is not.
    const out = run({ ...stolenKeyEstate(), aggregates: null, evidence: [user] });
    expect(checks(out)).toEqual(["FIRST_PRIVILEGED_USE:privesc"]);
    expect(out[0]?.facts.young).toBe(true);
  });

  it("folds a dimension whose novelty runs above 0.3 per active day into one info row", () => {
    const noisy = historyAggregates();
    let n = 0;
    for (const d of Object.values(noisy.daily)) {
      n += 1;
      d.principal_ua[
        `${ALICE_H}|${["aws_sdk_go", "aws_sdk_js", "aws_sdk_rust", "console", "terraform", "gitops"][n % 6]}`
      ] = 1;
      d.principal_regions[`${ALICE_H}|eu-west-${String((n % 3) + 1)}`] = 1;
    }
    const out = run({ ...stolenKeyEstate(), aggregates: noisy });
    const folded = out.filter((f) => f.facts.noisy === true);
    // Six clients in fourteen days is over the budget; three new regions is not, so us-west-2 is still its own row.
    expect(folded.map((f) => f.facts.check).sort()).toEqual(["NEW_UA_CLASS"]);
    expect(out.some((f) => f.facts.check === "NEW_REGION" && f.facts.value === "us-west-2")).toBe(true);
    // The folded row still feeds the composite.
    expect(out.find((f) => f.facts.check === "COMPOSITE")?.facts.checks).toBe(5);
    expect(folded[0]?.severity.assigned).toBe("info");
  });

  it("judges volume in integers: median + 6 MAD, 3 x median, at least 50", () => {
    expect(isSpike(80, Array(10).fill(10))).toBe(true);
    expect(isSpike(49, Array(10).fill(1))).toBe(false);
    expect(isSpike(60, Array(10).fill(25))).toBe(false);
    expect(isSpike(80, [10, 10, 10, 10, 10, 10])).toBe(false);
    // Spread history: median 20, MAD 10 -> needs > 80 and > 60.
    const spread = [10, 10, 10, 20, 20, 20, 30, 30, 30];
    expect(isSpike(80, spread)).toBe(false);
    expect(isSpike(81, spread)).toBe(true);
  });

  it("never reads a refused or keyless call", () => {
    const refused = stolenKeyEvents().map((e) => ({ ...e, error_code: "AccessDenied" }));
    expect(run({ ...stolenKeyEstate(), events: refused })).toEqual([]);
    const keyless = event({
      principal_h: ALICE_H,
      name: "CreateAccessKey",
      source: "iam.amazonaws.com",
      region: REGION,
    });
    expect(keyless.principal.access_key_h).toBeUndefined();
    expect(run({ ...stolenKeyEstate(), events: [keyless] })).toEqual([]);
    expect(ALICE_KEY).toHaveLength(32);
  });
});

it.each([
  ["Wardensec-Gate", "Wardensec-Deploy-1"],
  ["Wardensec-Applier", "Wardensec-Deploy-Defend-2"],
  ["Wardensec-BootstrapDeployment", "Wardensec-Deploy-Ecs-Defend-1"],
])("recognizes a proven deployment window opened by %s using %s", (role, policy) => {
  const roleArn = (name: string) => `arn:aws:iam::${ACCOUNT}:role/${name}`;
  const raw = (name: string, min: number, issuer: string, params: Record<string, unknown>) => {
    const r = normaliseCloudTrailRecord(
      {
        eventID: `0430000${min}-1234-4abc-8def-0123456789ab`,
        eventTime: new Date(Date.parse(NOW) - (40 - min) * 60_000).toISOString(),
        eventName: name,
        eventSource: "iam.amazonaws.com",
        awsRegion: REGION,
        readOnly: false,
        recipientAccountId: ACCOUNT,
        userIdentity: {
          type: "AssumedRole",
          accountId: ACCOUNT,
          arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${issuer}/session`,
          accessKeyId: "ASIAEXAMPLE000000001",
          sessionContext: { sessionIssuer: { type: "Role", arn: roleArn(issuer) } },
        },
        requestParameters: { roleName: "Wardensec-Deploy", ...params },
      },
      ctx,
    );
    if (!r.ok) throw new Error(r.detail);
    return r.record;
  };
  const ctx = {
    keyed,
    handles: new HandleTable(),
    ipClass: new IpClassifier([]),
    orgAccounts: new Set([ACCOUNT]),
    ...installContextOf("aws", ACCOUNT, [], "1", policy.includes("-Ecs-") ? "ecs" : "eks"),
  };
  const arn = `arn:aws:iam::${ACCOUNT}:policy/${policy}`;
  const windowKey = "wardensec:window:gate:0123456789abcdef";
  const events = [
    raw("TagRole", 1, role, { tags: [{ key: windowKey, value: String(Date.parse(NOW) / 1000 - 19 * 60) }] }),
    raw("AttachRolePolicy", 2, role, { policyArn: arn }),
    cfn({ name: "CreateRole", min: -37.5 }),
    raw("UntagRole", 3, role, { tagKeys: [windowKey] }),
    raw("DetachRolePolicy", 4, role, { policyArn: arn }),
  ];
  const evaluate = (calls: typeof events, issuer = role) => {
    const input = deployInput(calls, { read_end: NOW });
    return run({ ...input, evidence: [roleRecord(keyed(roleArn(issuer)), 1)] });
  };
  expect(evaluate(events)).toEqual([]);
  const foreign = raw("AttachRolePolicy", 5, role, { policyArn: arn.replace(ACCOUNT, OTHER_ACCOUNT) });
  const unapproved = raw("AttachRolePolicy", 6, role, { policyArn: `${arn}0` });
  const unapprovedTag = raw("TagRole", 7, role, { tags: [{ key: "wardensec:owner", value: "42" }] });
  for (const [call, issuer] of [
    [foreign, role],
    [unapproved, role],
    [unapprovedTag, role],
    [raw("AttachRolePolicy", 8, "Operator", { policyArn: arn }), "Operator"],
  ] as const) {
    const findings = evaluate([...events, call], issuer);
    expect(findings.some((f) => f.severity.assigned === "high" && f.evidence.some((c) => c.ref === call.tid))).toBe(
      true,
    );
  }
});

describe("privileged calls in a serial deployment", () => {
  const role = (name: string) => `arn:aws:iam::${ACCOUNT}:role/${name}`;
  const policy = (name: string) => `arn:aws:iam::${ACCOUNT}:policy/${name}`;
  const clock = "Wardensec-Applier-Fuse";
  const target = "Wardensec-DeployV2";
  const fuse = policy("Wardensec-Deploy-Fuse");
  const deploy = keyedDeployRoles({ partition: "aws", hub_account: ACCOUNT }, keyed, roleKey, "2");
  const ctx = {
    keyed,
    handles: new HandleTable(),
    ipClass: new IpClassifier([]),
    orgAccounts: new Set([ACCOUNT]),
    ...installContextOf("aws", ACCOUNT, [], "2"),
  };
  let id = 0;
  function call(name: string, actor: string, params: Record<string, unknown>, minute = 0, issuer = role(actor)) {
    const result = normaliseCloudTrailRecord(
      {
        eventID: `04301000-1234-4abc-8def-${String(++id).padStart(12, "0")}`,
        eventTime: new Date(Date.parse(NOW) - (90 - minute) * 60_000).toISOString(),
        eventSource: "iam.amazonaws.com",
        eventName: name,
        readOnly: false,
        awsRegion: REGION,
        recipientAccountId: ACCOUNT,
        userIdentity: {
          type: "AssumedRole",
          accountId: ACCOUNT,
          arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${actor}/session`,
          ...(actor === target ? { invokedBy: "cloudformation.amazonaws.com" } : {}),
          accessKeyId: "ASIAEXAMPLE000000001",
          sessionContext: { sessionIssuer: { type: "Role", arn: issuer } },
        },
        requestParameters: params,
      },
      ctx,
    );
    if (!result.ok) throw new Error(result.detail);
    return result.record;
  }
  type Call = ReturnType<typeof call>;
  function evaluate(events: Call[], aggregates: BehavioralAggregates | null = null) {
    const input = deployInput(events, { read_end: NOW });
    const roles = new Set(events.map((e) => String(e.principal.session_issuer_h)));
    return run({
      ...input,
      run: { ...input.run, self_deploy: deploy, self_principals_h: [...deploy.openers_h, keyed(role(clock))] },
      aggregates,
      evidence: [...roles].map((issuer) => roleRecord(issuer, aggregates ? 60 : 1)),
    });
  }
  function high(e: Call, surrounding: Call[] = []) {
    const found = evaluate([...surrounding, e]).find((f) => f.evidence.some((c) => c.ref === e.tid));
    expect(found, e.event_name).toMatchObject({
      facts: { check: "FIRST_PRIVILEGED_USE" },
      severity: { assigned: "high" },
    });
  }

  it.each([
    ["Wardensec-Gate", "AttachRolePolicy", "admin"],
    ["Wardensec-Applier", "TagRole", "admin"],
    [clock, "DeletePolicyVersion", "admin"],
    [clock, "CreatePolicyVersion", "privesc"],
  ] as const)("keeps %s's unproven %s High after routine use of the same tier", (actor, name, tier) => {
    const unproven = call(name, actor, { roleName: "Other", policyArn: policy("Other"), versionId: "v2" });
    const history = historyAggregates();
    const principal = unproven.principal.arn_h;
    for (const day of Object.values(history.daily)) {
      day.principal_event[`${principal}|${name}`] = 2;
      day.principal_tier_use[`${principal}|${tier}`] = 2;
    }
    const result = evaluate([unproven], history);
    expect(result.find((f) => f.facts.check === "FIRST_PRIVILEGED_USE")).toMatchObject({
      title: "A Warden deployment role used privileges without matching deployment evidence",
      facts: { value: tier, young: false, active_days: 14 },
      severity: { assigned: "high" },
    });
    const ordinary = call(name, "Operator", { roleName: "Other" });
    for (const day of Object.values(history.daily)) {
      day.principal_event[`${ordinary.principal.arn_h}|${name}`] = 2;
      day.principal_tier_use[`${ordinary.principal.arn_h}|${tier}`] = 2;
    }
    expect(evaluate([ordinary], history).some((f) => f.facts.check === "FIRST_PRIVILEGED_USE")).toBe(false);
  });

  it("accepts only the fuse clock's bounded default version and pruning on the exact fuse", () => {
    const document = fuseDocumentText(Date.parse(NOW) / 1000 - 90 * 60 + 6 * 3600);
    const create = { policyArn: fuse, policyDocument: document, setAsDefault: true };
    const prune = { policyArn: fuse, versionId: "v7" };
    expect(evaluate([call("CreatePolicyVersion", clock, create), call("DeletePolicyVersion", clock, prune)])).toEqual(
      [],
    );
    for (const arn of [
      policy("Wardensec-Boundary-Console"),
      policy("Wardensec-Deploy-Ecs-Fuse"),
      `${fuse}2`,
      fuse.replace(ACCOUNT, OTHER_ACCOUNT),
      fuse.replace("policy/", "policy/nested/"),
    ])
      high(call("DeletePolicyVersion", clock, { ...prune, policyArn: arn }));
    high(call("DeletePolicyVersion", `${clock}Copy`, prune));
    high(call("DeletePolicyVersion", clock, prune, 0, role(clock).replace(ACCOUNT, OTHER_ACCOUNT)));
    high(call("DeletePolicyVersion", "Operator", prune, 0, role(clock)));
    high(call("DeletePolicyVersion", clock, { policyArn: fuse }));
    high(call("DeletePolicy", clock, { policyArn: fuse }));
    high(call("CreatePolicyVersion", clock, { ...create, policyDocument: "{}" }));
    high(call("SetDefaultPolicyVersion", clock, prune));
  });

  it.each(["Wardensec-Gate", "Wardensec-Applier"])(
    "recognizes %s only after complete administrator recovery of its attested serial window",
    (actor) => {
      const roleName = target;
      const lease = "wardensec:window:gate:0123456789abcdef";
      const record = "wardensec:window:targets:gate:0123456789abcdef";
      const marker = "wardensec:window:stack:fedcba9876543210";
      const policies = windowPolicySets(DEPLOY_POLICY_NAMES.map(policy), true).eks;
      const grants = policies.filter((p) => p !== fuse);
      const expiry = (minute: number) => String(Date.parse(NOW) / 1000 - (90 - minute) * 60);
      const opening = [
        call("TagRole", actor, {
          roleName,
          tags: [
            { key: lease, value: expiry(20) },
            { key: record, value: attachmentRecord(policies) },
          ],
        }),
        ...grants.map((policyArn) => call("AttachRolePolicy", actor, { roleName, policyArn }, 1)),
        call(
          "TagRole",
          actor,
          {
            roleName,
            tags: [
              { key: lease, value: expiry(25) },
              { key: marker, value: "us-east-1 wardensec-defend operation" },
            ],
          },
          5,
        ),
      ];
      const work = call("CreateRole", target, { roleName: "Workload" }, 7);
      const recover = (name: string, params: Record<string, unknown>, minute: number) =>
        call(name, "Operator", { roleName, ...params }, minute, role("team/Operator"));
      const detaches = grants.map((policyArn) => recover("DetachRolePolicy", { policyArn }, 26));
      const untag = recover("UntagRole", { tagKeys: [marker, lease, record] }, 27);
      const closed = [...opening, work, ...detaches, untag];
      const sameOpener = (minute: number) => [
        ...opening,
        work,
        ...grants.map((policyArn) => call("DetachRolePolicy", actor, { roleName, policyArn }, minute)),
        call("UntagRole", actor, { roleName, tagKeys: [marker, lease, record] }, minute + 1),
      ];
      expect(evaluate(sameOpener(12))).toEqual([]);
      expect(evaluate(sameOpener(26))).toEqual([]);
      const findings = evaluate(closed);
      expect(findings).toHaveLength(1);
      expect(findings[0]?.severity.assigned).toBe("high");
      expect(findings[0]?.evidence.map((c) => c.ref).sort()).toEqual([...detaches, untag].map((e) => e.tid).sort());
      const detached = grants.map((policyArn) => call("DetachRolePolicy", actor, { roleName, policyArn }, 12));
      const markerOnly = [...opening, work, ...detached, untag];
      const cleanup = evaluate(markerOnly);
      expect(cleanup).toHaveLength(1);
      expect(cleanup[0]?.evidence.map((c) => c.ref)).toEqual([untag.tid]);
      expect(cleanup[0]?.severity.assigned).toBe("high");
      const direct = call("CreateUser", target, {}, 8);
      const unapproved = call("AttachRolePolicy", actor, { roleName, policyArn: policy("Other") }, 3);
      const opener = opening[0] as Call;
      for (const rows of [
        [...opening, ...detached, untag],
        [...markerOnly, unapproved],
        [...markerOnly, { ...direct, invoked_by: undefined, principal: { ...direct.principal, wd_own: undefined } }],
        [...opening, work, ...detached, recover("UntagRole", { tagKeys: [lease, record] }, 27)],
        [...opening, work, ...detached, recover("UntagRole", { tagKeys: [marker, lease, record] }, 22)],
        [...opening, work, ...detached.slice(1), untag],
        [...opening, ...detaches, untag],
        [...closed, { ...direct, invoked_by: undefined, principal: { ...direct.principal, wd_own: undefined } }],
        [...closed, unapproved],
        [...closed, recover("DetachRolePolicy", { policyArn: policy("Other") }, 26)],
        [...closed, recover("TagRole", { tags: [{ key: lease, value: expiry(30) }] }, 10)],
        [...opening, work],
        [...opening, work, ...detaches],
        [...opening, work, ...detaches.slice(1), untag],
        [...opening, work, ...detaches, recover("UntagRole", { tagKeys: [lease, record] }, 27)],
        [
          ...opening,
          work,
          ...detaches,
          recover("UntagRole", { tagKeys: [marker, record, lease.replace("0123", "ffff")] }, 27),
        ],
        [
          ...opening,
          work,
          ...detaches.map((e) => ({ ...e, time: new Date(Date.parse(NOW) - 67 * 60_000).toISOString() })),
          untag,
        ],
      ]) {
        expect(
          evaluate(rows).some((f) => f.severity.assigned === "high" && f.evidence.some((c) => c.ref === opener.tid)),
        ).toBe(true);
      }
    },
  );

  it("accepts the original or renewed deadline through the final detach journal and rejects extensions", () => {
    const actor = "Wardensec-Applier";
    const key = "wardensec:window:gate:0123456789abcdef";
    const grant = { roleName: target, policyArn: policy("Wardensec-Deploy-Defend-2") };
    const instant = (min: number) => Date.parse(NOW) - (90 - min) * 60_000;
    const stamp = (minute: number, deadline: number, phase: string) =>
      call(
        "TagRole",
        actor,
        { roleName: target, tags: [{ key, value: `${instant(deadline) / 1000}:${instant(minute)}:${phase}` }] },
        minute,
      );
    const start = [stamp(0, 20, "tag:confirmed"), call("AttachRolePolicy", actor, grant, 1)];
    const work = call("CreateRole", target, { roleName: "Workload" }, 3);
    const close = (min: number, expires: number) => [
      stamp(min, expires, "detach:intent"),
      call("DetachRolePolicy", actor, grant, min + 0.1),
      stamp(min + 0.2, expires, "detach:confirmed"),
      call("UntagRole", actor, { roleName: target, tagKeys: [key] }, min + 1),
    ];
    const sweep = [
      call("DetachRolePolicy", actor, grant, 10),
      call("UntagRole", actor, { roleName: target, tagKeys: [key] }, 11),
    ];
    const handoff = call(
      "TagRole",
      actor,
      { roleName: target, tags: [{ key, value: String(instant(7.5) / 1000) }] },
      6,
    );
    expect(evaluate([...start, work, handoff, ...sweep])).toEqual([]);
    expect(evaluate([...start, work, ...close(8, 20)])).toEqual([]);
    expect(evaluate([...start, work, stamp(6, 26, "tag:confirmed"), ...close(14, 26)])).toEqual([]);
    expect(evaluate([...start, ...close(8, 20)])).toMatchObject([
      { severity: { assigned: "info" }, facts: { unused_window: true } },
    ]);
    for (const bad of [
      [...start, work, stamp(6, 7.5, "tag:confirmed"), ...sweep],
      [...start, work, ...close(8, 28)],
      [...start, work, stamp(8, 34, "tag:confirmed"), ...close(9, 34)],
      [...start, work, stamp(6, 26, "tag:confirmed"), ...close(14, 20)],
      [...start, work, ...close(21, 20)],
    ])
      expect(evaluate(bad).some((f) => f.severity.assigned === "high")).toBe(true);
  });

  it.each(["Wardensec-Gate", "Wardensec-Applier"])("requires the exact deployment contract for %s", (actor) => {
    const roleName = target;
    const key = "wardensec:window:gate:0123456789abcdef";
    const targets = "wardensec:window:targets:gate:0123456789abcdef";
    const tags = [
      { key, value: String(Date.parse(NOW) / 1000 - 70 * 60) },
      { key: targets, value: attachmentRecord(windowPolicySets(DEPLOY_POLICY_NAMES.map(policy), true).eks) },
    ];
    const grant = { roleName, policyArn: policy("Wardensec-Deploy-Defend-2") };
    const pass = { roleArn: role(target), passedToService: "cloudformation.amazonaws.com" };
    const start = [
      call("TagRole", actor, { roleName, tags }),
      call("AttachRolePolicy", actor, { roleName, policyArn: fuse }, 1),
      call("AttachRolePolicy", actor, grant, 2),
    ];
    const end = [
      call("DetachRolePolicy", actor, grant, 6),
      call("UntagRole", actor, { roleName, tagKeys: [key, targets] }, 7),
    ];
    const work = call("CreateRole", target, { roleName: "Workload" }, 5);
    const passRole = call("PassRole", actor, pass, 3);
    high(passRole, [...start, ...end]);
    const window = [...start, passRole, work, ...end];
    expect(evaluate(window)).toEqual([]);
    expect(evaluate(start).some((f) => f.severity.assigned === "high")).toBe(true);
    for (const params of [
      { ...pass, roleArn: role("Wardensec-Deploy") },
      { ...pass, roleArn: role(target).replace(ACCOUNT, OTHER_ACCOUNT) },
      { ...pass, passedToService: "lambda.amazonaws.com" },
      { roleArn: role(target) },
    ])
      high(call("PassRole", actor, params, 4), window);
    high(call("PassRole", actor, pass, 4));
    high(call("UntagRole", actor, { roleName, tagKeys: [key] }, 7), [...start, work, end[0] as Call]);
    high(call("PassRole", "Operator", pass, 4), window);
    high(call("TagRole", actor, { roleName, tags: [...tags, { key: "wardensec:owner", value: "x" }] }, 4), window);
    high(call("UntagRole", actor, { roleName, tagKeys: [targets, `${key}0`] }, 4), window);
    high(call("TagRole", actor, { roleName, tags: [] }, 4), window);
    high(call("TagRole", actor, { roleName, tags: [{ key: targets, value: role("Other") }] }, 4), window);
    high(call("AttachRolePolicy", actor, { ...grant, roleName: "Other" }, 4), window);
    high(call("AttachRolePolicy", actor, { ...grant, policyArn: policy("Wardensec-Deploy-Ecs-1") }, 4), window);
    high(call("AttachRolePolicy", actor, { ...grant, policyArn: `${grant.policyArn}0` }, 4), window);
    high(call("DetachRolePolicy", actor, { roleName, policyArn: fuse }, 4), window);
    high(call("AttachRolePolicy", actor, grant, 4, role(actor).replace("role/", "role/path/")), window);
    high(call("PutRolePolicy", actor, grant, 4), window);
    const stranger = call("DetachRolePolicy", "Operator", grant, 23, role("team/Operator"));
    const unauthorized = evaluate([...start, work, stranger]);
    for (const e of [...start, stranger]) {
      expect(unauthorized.find((f) => f.evidence.some((c) => c.ref === e.tid))?.severity.assigned).toBe("high");
    }
    const cleanup = call("UntagRole", "Operator", { roleName, tagKeys: [targets, key] }, 24, role("team/Operator"));
    const recovered = evaluate([...start, work, stranger, cleanup]);
    expect(recovered).toHaveLength(1);
    expect(recovered[0]?.evidence.map((e) => e.ref)).toEqual([stranger.tid, cleanup.tid]);
    expect(recovered[0]?.severity.assigned).toBe("high");
  });
});
