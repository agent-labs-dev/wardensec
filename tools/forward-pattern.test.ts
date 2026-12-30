import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { LANE_UNCARRIED_NAMES, NOISE_NAMES } from "../src/lane/noise.js";
import { LANE_RULE_WHAT } from "../src/lane/rules/index.js";
import { EVENT_FAMILIES } from "../src/model/event.js";
import { MANAGEMENT_ONLY } from "../src/model/lane-forward.js";
import * as F from "../src/rules/clauses/__fixtures__/trail.js";
import { CLAUSE_DELIVERY, type ClauseDelivery, fastClauses } from "../src/rules/clauses/delivery.js";
import { type Inventory, trailViewOfRaw } from "../src/rules/clauses/trail-view.js";
import { mintedOnAnother } from "../src/rules/clauses/V-004.js";
import { offHostClause } from "../src/rules/clauses/V-017a.js";
import { expectedHubGlobalRecon, expectedReconDestination } from "../src/selfcheck/lane.js";
import { regionalAuditIntent } from "../src/setup/audit-regions.js";
import { REWITNESS_BINDERS } from "../src/verifier/standing/derive.js";
import { type CfnObject, type CfnValue, evaluateConditions, normalise, parseTemplate } from "./cfn.js";
import { envelope, forwarderPattern, matchesPattern, type Pattern } from "./forward-pattern.js";

//: one hub-bound forwarder, its pattern generated from the union of intelligence's event families and
// the order-eligible clauses' fast-path events, rendered into every template that places it.

const DIR = join(import.meta.dirname, "..", "infra", "cloudformation");
const TEMPLATES = readdirSync(DIR)
  .filter((f) => f.endsWith(".yaml"))
  .map((f) => [f, parseTemplate(readFileSync(join(DIR, f), "utf8"))] as const);
const template = (name: string): CfnObject => TEMPLATES.find(([f]) => f === name)?.[1] as CfnObject;

type Found = { readonly file: string; readonly id: string; readonly props: CfnObject };
/** Every AWS::Events::Rule in a template, including those inside a StackSet's inline template body. */
function rules(file: string, node: unknown, out: Found[] = []): Found[] {
  if (Array.isArray(node)) for (const v of node) rules(file, v, out);
  else if (typeof node === "object" && node !== null) {
    for (const [k, v] of Object.entries(node)) {
      if (k === "TemplateBody" && typeof v === "string") {
        rules(file, parseTemplate(v), out);
        continue;
      }
      const r = v as CfnObject | null;
      if (r !== null && typeof r === "object" && r.Type === "AWS::Events::Rule") {
        out.push({ file, id: k, props: r.Properties as CfnObject });
      }
      rules(file, v, out);
    }
  }
  return out;
}
const ALL_RULES = TEMPLATES.flatMap(([f, t]) => rules(f, t));
const forwarderIn = (file: string): Pattern => {
  const r = ALL_RULES.find((x) => x.file === file && x.id === "TrailForwarder");
  if (r === undefined) throw new Error(`no forwarder in ${file}`);
  return r.props.EventPattern as Pattern;
};

// Permissive: every lookup answers "outside the estate", every key belongs to someone else.
const OUTSIDE: Inventory = {
  ipClass: () => "unknown",
  keyOwner: () => ({ arn: "someone-else" }),
  tor_list_fresh: true,
};
const IDENTITY = { id: (v: string) => v, name: (v: string) => v };
const HOLDS: Record<string, (raw: unknown) => boolean> = {
  "V-004::Access key minted on another user": (raw) => {
    const v = trailViewOfRaw(raw, IDENTITY);
    return v !== null && mintedOnAnother(v, OUTSIDE).holds;
  },
  "V-017a::Instance-role credentials used away from their instance": (raw) => {
    const v = trailViewOfRaw(raw, IDENTITY);
    return v !== null && offHostClause(v, OUTSIDE).holds;
  },
};
const asWrite = (raw: F.Raw): F.Raw => ({
  ...raw,
  readOnly: false,
  eventName: raw.eventName === "ListBuckets" ? "PutBucketPolicy" : raw.eventName,
});

it("delivers named hub decoy reads directly to the Watch queue", () => {
  const rule = ALL_RULES.find((r) => r.id === "HubTrailDecoys");
  expect(rule?.file).toBe("wardensec-hub.yaml");
  expect(rule?.props.State).toBe("ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS");
  expect(rule?.props).not.toHaveProperty("EventBusName");
  expect(rule?.props.Targets).toEqual([{ Id: "lane", Arn: { "Fn::GetAtt": ["LaneQueue", "Arn"] } }]);
  const account = "111122223333";
  const pattern = normalise(rule?.props.EventPattern as CfnValue, {
    refs: {},
    getAtts: {},
    conditions: {},
    pseudo: { "AWS::AccountId": account },
  }) as Pattern;
  const sm = envelope(
    F.event({
      eventName: "GetSecretValue",
      eventSource: "secretsmanager.amazonaws.com",
      eventCategory: "Management",
      readOnly: true,
    }),
  );
  expect(matchesPattern(pattern, { ...sm, account })).toBe(true);
  expect(matchesPattern(pattern, { ...sm, account: "444455556666" })).toBe(false);
  const listed = envelope(
    F.event({
      eventName: "ListSecrets",
      eventSource: "secretsmanager.amazonaws.com",
      eventCategory: "Management",
      readOnly: true,
    }),
  );
  expect(matchesPattern(pattern, { ...listed, account })).toBe(false);
});

it("says of the decoy rule only what its events carry: any write, and the hub's named reads", () => {
  const rule = ALL_RULES.find((r) => r.id === "HubTrailDecoys");
  const arms =
    (rule?.props.EventPattern as unknown as { $or: { detail: { eventName: string[] } }[] } | undefined)?.$or ?? [];
  const said: Record<string, RegExp> = {
    GetSecretValue: /decoy secret or parameter read/,
    BatchGetSecretValue: /decoy secret or parameter read/,
    GetParameter: /decoy secret or parameter read/,
    GetParameters: /decoy secret or parameter read/,
    GetParametersByPath: /decoy secret or parameter read/,
    AssumeRole: /role assumption/,
    GetCallerIdentity: /key identity check/,
  };
  const carried = arms.flatMap((a) => a.detail.eventName);
  expect([...carried].sort()).toEqual(Object.keys(said).sort());
  const what = LANE_RULE_WHAT["LR-02"];
  for (const name of carried) expect(what, name).toMatch(said[name] as RegExp);
  expect(what).toMatch(/any write/);
  expect(what).toMatch(/home Region/);
  expect(what).not.toMatch(/any touch/i);
});

describe("the forwarder's pattern is generated", () => {
  it("is the pattern rendered into the member template and the organization's StackSet", () => {
    expect(forwarderIn("wardensec-member.yaml")).toEqual(forwarderPattern());
    expect(forwarderIn("wardensec-org.yaml")).toEqual(forwarderPattern());
  });

  it("carries every write name of intelligence's event families and drops every noise and read-only name", () => {
    const fwd = forwarderPattern();
    // The forwarder drops the reads itself. An S3 object write is a data event with readOnly false: it passes the
    // forwarder and is dropped at the hub bus (the describe below).
    const dataWrites = new Set<string>(EVENT_FAMILIES.object_data.filter((n) => n !== "GetObject"));
    const reads = new Set<string>(LANE_UNCARRIED_NAMES.filter((n) => !dataWrites.has(n)));
    for (const name of new Set(Object.values(EVENT_FAMILIES).flat())) {
      const e = envelope(F.event({ eventName: name, readOnly: reads.has(name) }));
      expect(matchesPattern(fwd, e), name).toBe(!reads.has(name) && !NOISE_NAMES.includes(name));
    }
    for (const name of NOISE_NAMES)
      expect(matchesPattern(fwd, envelope(F.event({ eventName: name, readOnly: false })))).toBe(false);
    // A read call never rides the forwarder (only the opt-in recon rule carries named reads).
    expect(matchesPattern(fwd, envelope(F.event({ eventName: "PutBucketPolicy", readOnly: true })))).toBe(false);
    // A console sign-in carries no readOnly field and is carried.
    const signIn = { ...F.event({ eventName: "ConsoleLogin", eventSource: "signin.amazonaws.com" }) };
    delete (signIn as Record<string, unknown>).readOnly;
    expect(matchesPattern(fwd, envelope(signIn, "AWS Console Sign In via CloudTrail"))).toBe(true);
  });

  it("carries every write on which a fast-path order clause holds", () => {
    const fwd = forwarderPattern();
    let held = 0;
    for (const c of fastClauses()) {
      const holds = HOLDS[c.rule];
      expect(holds, c.rule).toBeDefined();
      for (const raw of F.corpus().map(asWrite)) {
        if (!holds?.(raw)) continue;
        held += 1;
        expect(matchesPattern(fwd, envelope(raw)), `${c.rule} ${String(raw.eventID)}`).toBe(true);
      }
    }
    expect(held).toBeGreaterThan(5);
  });

  // Review finding: an any-write fast row adds no name to the forwarder, so every noise name stayed dropped although
  // the off-host clause holds on them, and nothing said so.
  it("drops on an any-write fast row exactly the write names the row declares uncarried, never one more", () => {
    const fwd = forwarderPattern();
    for (const c of fastClauses()) {
      const holds = HOLDS[c.rule];
      if (c.names !== null) {
        expect(c.uncarried, c.rule).toEqual([]);
        continue;
      }
      const dropped = NOISE_NAMES.filter((name) => {
        const raw = F.instanceCall(F.PUBLIC_IP, { readOnly: false, eventName: name });
        expect(holds?.(raw), `${c.rule} ${name}`).toBe(true);
        return !matchesPattern(fwd, envelope(raw));
      });
      expect(dropped.length, c.rule).toBeGreaterThan(0);
      expect([...c.uncarried].sort(), c.rule).toEqual([...dropped].sort());
    }
  });

  it("refuses an any-write fast row whose gap is not declared, and a named row that declares one", () => {
    const wide: ClauseDelivery = {
      rule: "V-999::wide",
      path: "fast",
      event_sources: null,
      names: null,
      present: ["userIdentity.sessionContext.ec2RoleDelivery"],
      absent: [],
      uncarried: [...NOISE_NAMES],
    };
    expect(() => forwarderPattern([wide])).not.toThrow();
    expect(() => forwarderPattern([{ ...wide, uncarried: NOISE_NAMES.slice(1) }])).toThrow(/uncarried/);
    expect(() => forwarderPattern([{ ...wide, uncarried: [...NOISE_NAMES, "PutBucketPolicy"] }])).toThrow(/uncarried/);
    const named: ClauseDelivery = { ...wide, names: ["CreateAccessKey"], uncarried: [] };
    expect(() => forwarderPattern([named])).not.toThrow();
    expect(() => forwarderPattern([{ ...named, uncarried: ["CreateLogStream"] }])).toThrow(/uncarried/);
  });

  it("takes a fast-path name off the noise list, and refuses one the forwarder can never carry", () => {
    const noisy: ClauseDelivery = {
      rule: "V-999::test",
      path: "fast",
      event_sources: null,
      names: [NOISE_NAMES[0] as string],
      present: [],
      absent: [],
      uncarried: [],
    };
    const fwd = forwarderPattern([noisy]);
    expect(matchesPattern(fwd, envelope(F.event({ eventName: NOISE_NAMES[0], readOnly: false })))).toBe(true);
    expect(matchesPattern(fwd, envelope(F.event({ eventName: NOISE_NAMES[1], readOnly: false })))).toBe(false);
    expect(() => forwarderPattern([{ ...noisy, names: ["GetSecretValue"] }])).toThrow(/read-only/);
    // A slow-path row changes nothing.
    expect(forwarderPattern([{ ...noisy, path: "slow" }])).toEqual(forwarderPattern([]));
  });

  it("covers exactly the REWITNESS rows", () => {
    expect(CLAUSE_DELIVERY.map((c) => c.rule).sort()).toEqual(Object.keys(REWITNESS_BINDERS).sort());
    expect(new Set(CLAUSE_DELIVERY.map((c) => c.rule)).size).toBe(CLAUSE_DELIVERY.length);
  });
});

it("matches the signed regional rule and target list to the member template", () => {
  const account = "111122223333";
  const home = "eu-west-1";
  const region = "us-west-2";
  const member = template("wardensec-member.yaml");
  const map = {
    pseudo: { "AWS::AccountId": account, "AWS::Region": region, "AWS::Partition": "aws" },
    refs: {
      HubAccountId: account,
      HubRegion: home,
      HubClusterName: "",
      GlobalRegion: "us-east-1",
      RegionalAuditOnly: "yes",
      ReconEnabled: "no",
      SbomExportAccount: "",
    },
    getAtts: {},
  };
  const conditions = evaluateConditions(member, map);
  const created = Object.entries(member.Resources as CfnObject).filter(([, node]) => {
    const condition = (node as CfnObject).Condition;
    return typeof condition !== "string" || conditions[condition];
  });
  const intent = regionalAuditIntent({ enabled: [home, region], optedOut: [], home, account, partition: "aws" })
    .regions[0];
  expect(created.map(([id]) => id)).toEqual(intent?.rules.map((row) => row.logical_id));
  for (const [id, node] of created) {
    const row = intent?.rules.find((rule) => rule.logical_id === id);
    const resource = node as CfnObject;
    expect(resource.Type).toBe(row?.type);
    const props = resource.Properties as CfnObject;
    expect(props.Name).toBe(row?.name);
    expect(normalise(props.Targets as CfnValue, { ...map, conditions })).toEqual([
      { Id: row?.target.id, Arn: row?.target.arn, RoleArn: row?.target.role_arn },
    ]);
  }
});

describe("the same-account global forwarder", () => {
  it("sends IAM audit writes from the global Region to this account's hub", () => {
    const global = template("wardensec-hub-global.yaml");
    const resource = (global.Resources as CfnObject).HubTrailGlobalAudit as CfnObject;
    const account = "111122223333";
    const globalRegion = "us-east-1";
    const home = "us-west-2";
    const render = (region: string, hub: string) => {
      const map = {
        pseudo: { "AWS::AccountId": account, "AWS::Region": region, "AWS::Partition": "aws" },
        refs: { GlobalRegion: globalRegion, HubRegion: hub, ReconHubRegion: "", EdgeZoneIds: [], PagerEndpoint: "" },
        getAtts: {},
      };
      const conditions = evaluateConditions(global, map);
      return conditions.ForwardGlobalAudit
        ? (normalise(resource.Properties as CfnValue, { ...map, conditions }) as CfnObject)
        : null;
    };
    expect(render(globalRegion, "")).toBeNull();
    expect(render(globalRegion, globalRegion)).toBeNull();
    expect(render(home, home)).toBeNull();
    const forwarder = render(globalRegion, home);
    expect(forwarder).toMatchObject({
      State: "ENABLED",
      Targets: [
        {
          Id: "hub",
          Arn: `arn:aws:events:${home}:${account}:event-bus/wardensec-trail`,
          RoleArn: `arn:aws:iam::${account}:role/Wardensec-Trail-Forward`,
        },
      ],
    });
    const pattern = forwarder?.EventPattern as Pattern;
    const write = {
      ...envelope(F.event({ eventName: "TagRole", eventSource: "iam.amazonaws.com", readOnly: false })),
      account,
      region: globalRegion,
    };
    expect(matchesPattern(pattern, write)).toBe(true);
    const credentialEvent = envelope(F.createAccessKey(F.user("alice"), "bob"));
    expect(matchesPattern(pattern, { ...credentialEvent, account, region: globalRegion })).toBe(true);
    expect(matchesPattern(pattern, { ...write, region: home })).toBe(false);
    expect(matchesPattern(pattern, { ...write, account: "999988887777" })).toBe(false);
    const read = envelope(F.event({ eventName: "ListRoles", eventSource: "iam.amazonaws.com", readOnly: true }));
    expect(matchesPattern(pattern, { ...read, account, region: globalRegion })).toBe(false);
  });

  it("renders only for an opted-in hub elsewhere and matches the emitting account and Region", () => {
    const global = template("wardensec-hub-global.yaml");
    const resource = (global.Resources as CfnObject).HubTrailGlobalRecon as CfnObject;
    const account = "111122223333";
    const globalRegion = "us-east-1";
    const home = "eu-west-1";
    const render = (sourceRegion: string, target: string) => {
      const map = {
        pseudo: { "AWS::AccountId": account, "AWS::Region": sourceRegion, "AWS::Partition": "aws" },
        refs: { GlobalRegion: globalRegion, HubRegion: "", ReconHubRegion: target, EdgeZoneIds: [], PagerEndpoint: "" },
        getAtts: {},
      };
      const conditions = evaluateConditions(global, map);
      return conditions.ForwardGlobalReads
        ? (normalise(resource.Properties as CfnValue, { ...map, conditions }) as CfnObject)
        : null;
    };
    expect(render(globalRegion, "")).toBeNull();
    expect(render(globalRegion, globalRegion)).toBeNull();
    expect(render(home, home)).toBeNull();
    const rule = render(globalRegion, home);
    const expected = expectedHubGlobalRecon({ partition: "aws", hubAccount: account, hubRegion: home }, globalRegion);
    expect(rule).toMatchObject({
      Name: expected.name,
      State: expected.state,
      Targets: [{ Id: "hub", Arn: expected.targets[0]?.arn, RoleArn: expected.targets[0]?.roleArn }],
      EventPattern: JSON.parse(expected.eventPattern),
    });
    const sts = envelope(
      F.event({
        eventName: "GetCallerIdentity",
        eventSource: "sts.amazonaws.com",
        readOnly: true,
        eventCategory: "Management",
      }),
    );
    expect(matchesPattern(rule?.EventPattern as Pattern, { ...sts, account, region: globalRegion })).toBe(true);
    expect(matchesPattern(rule?.EventPattern as Pattern, { ...sts, account, region: home })).toBe(false);
    expect(
      matchesPattern(rule?.EventPattern as Pattern, { ...sts, account: "222233334444", region: globalRegion }),
    ).toBe(false);
    const hub = ALL_RULES.find((r) => r.id === "HubTrailRecon");
    expect(matchesPattern(hub?.props.EventPattern as Pattern, { ...sts, account, region: home })).toBe(true);
  });
});

describe("selected management-read routing", () => {
  it("admits a read on each selected source and the Watch destination, leaving other routes narrow", () => {
    const read = envelope(
      F.event({
        eventName: "ListRoles",
        eventSource: "iam.amazonaws.com",
        readOnly: true,
        eventCategory: "Management",
      }),
    );
    const unselected = envelope(
      F.event({
        eventName: "GetAccountSummary",
        eventSource: "iam.amazonaws.com",
        readOnly: true,
        eventCategory: "Management",
      }),
    );
    const sources = ALL_RULES.filter((r) => r.id === "TrailRecon" || r.id === "HubTrailRecon");
    expect(sources.map((r) => r.file).sort()).toEqual([
      "wardensec-hub.yaml",
      "wardensec-member.yaml",
      "wardensec-org.yaml",
    ]);
    const destination = ALL_RULES.find((r) => r.id === "LaneReconInRule");
    expect(destination?.props.EventBusName).toBe("wardensec-trail");
    expect(destination?.props.Targets).toEqual([{ Id: "lane", Arn: { "Fn::GetAtt": ["LaneQueue", "Arn"] } }]);
    const expected = expectedReconDestination({ partition: "aws", hubRegion: "us-east-1", hubAccount: "111122223333" });
    expect(destination?.props.Name).toBe(expected.name);
    for (const rule of [...sources, destination]) {
      expect(rule?.props.State).toBe(expected.state);
      const { account: restriction, ...pattern } = (rule?.props.EventPattern ?? {}) as Pattern;
      if (rule === destination)
        expect(restriction).toEqual({
          "Fn::If": ["ReconOn", { Ref: "AWS::NoValue" }, [{ "anything-but": { Ref: "AWS::AccountId" } }]],
        });
      expect(pattern).toEqual(JSON.parse(expected.eventPattern));
      expect(matchesPattern(pattern, read)).toBe(true);
      expect(matchesPattern(pattern, unselected)).toBe(false);
      for (const invalid of [
        { eventName: "ListUsers", eventSource: "cognito-idp.amazonaws.com", eventCategory: "Management" },
        { eventName: "ListUsers", eventSource: "iam.amazonaws.com", eventCategory: "Data" },
      ])
        expect(matchesPattern(pattern, envelope(F.event({ ...invalid, readOnly: true })))).toBe(false);
    }
    const destinationPattern = destination?.props.EventPattern as CfnValue;
    const account = "111122223333";
    const optedOut = normalise(destinationPattern, {
      conditions: { ReconOn: false },
      refs: {},
      pseudo: { "AWS::AccountId": account },
      getAtts: {},
    }) as Pattern;
    expect(optedOut).toEqual(
      JSON.parse(
        expectedReconDestination({ partition: "aws", hubRegion: "us-east-1", hubAccount: account }, false).eventPattern,
      ),
    );
    expect(normalise(destinationPattern, { conditions: { ReconOn: true }, refs: {}, getAtts: {} })).toEqual(
      JSON.parse(expected.eventPattern),
    );
    expect(matchesPattern(optedOut, { ...read, account: "111122223333" })).toBe(false);
    expect(matchesPattern(optedOut, { ...read, account: "444455556666" })).toBe(true);
    expect(matchesPattern(forwarderPattern(), read)).toBe(false);
    expect(ALL_RULES.find((r) => r.id === "LaneInRule")?.props.State).toBe("ENABLED");
    const org = template("wardensec-org.yaml");
    expect((org.Parameters as CfnObject).ReconEnabled).toMatchObject({ Default: "no" });
    const stackSet = Object.values(org.Resources as CfnObject).find(
      (r) => (r as CfnObject).Type === "AWS::CloudFormation::StackSet",
    ) as CfnObject;
    expect((stackSet.Properties as CfnObject).Parameters).toContainEqual({
      ParameterKey: "ReconEnabled",
      ParameterValue: { Ref: "ReconEnabled" },
    });
    const hub = template("wardensec-hub.yaml");
    expect((hub.Parameters as CfnObject).ReconEnabled).toMatchObject({ Default: "no" });
    expect((hub.Resources as CfnObject).HubTrailRecon).toMatchObject({ Condition: "ReconOn" });
  });
});

describe("one hub-bound path (C25)", () => {
  it("only the approved home, enrolled member and hub-global forwarders target the hub bus by ARN", () => {
    const toBus = ALL_RULES.filter((r) =>
      ((r.props.Targets ?? []) as CfnObject[]).some((t) => JSON.stringify(t.Arn ?? "").includes(":event-bus/")),
    );
    expect(toBus.map((r) => `${r.file}:${String(r.props.Name)}`).sort()).toEqual(
      [
        "wardensec-hub.yaml:wardensec-trail",
        "wardensec-hub.yaml:wardensec-trail-ecr",
        "wardensec-hub.yaml:wardensec-trail-hub-recon",
        "wardensec-hub.yaml:wardensec-trail-integrity",
        "wardensec-hub.yaml:wardensec-trail-stackset-admin",
        "wardensec-hub-global.yaml:wardensec-trail-hub-global-audit",
        "wardensec-hub-global.yaml:wardensec-trail-hub-global-recon",
        "wardensec-member.yaml:wardensec-trail",
        "wardensec-member.yaml:wardensec-trail-ecr",
        "wardensec-member.yaml:wardensec-trail-integrity",
        "wardensec-member.yaml:wardensec-trail-recon",
        // the hub account's member stacks only: its StackSets administration role's assumptions.
        "wardensec-member.yaml:wardensec-trail-stackset-admin",
        "wardensec-org.yaml:wardensec-trail",
        "wardensec-org.yaml:wardensec-trail-ecr",
        "wardensec-org.yaml:wardensec-trail-integrity",
        "wardensec-org.yaml:wardensec-trail-recon",
      ].sort(),
    );
    for (const r of toBus) {
      for (const t of r.props.Targets as CfnObject[])
        expect(JSON.stringify(t.Arn)).toMatch(/:event-bus\/wardensec-trail"/);
    }
  });

  it("has no Defend forwarder, Defend forward role or Defend trail bus anywhere", () => {
    for (const [file, t] of TEMPLATES) {
      const text = JSON.stringify(t);
      expect(text, file).not.toContain("Wardensec-Defend-Forward");
      expect(text, file).not.toMatch(/event-bus\/wardensec-defend/);
      expect(text, file).not.toContain('"AWS::Events::EventBus","Properties":{"Name":"wardensec-defend');
    }
    for (const file of ["wardensec-spoke.yaml", "wardensec-member-defend.yaml", "wardensec-defend.yaml"]) {
      expect(
        ALL_RULES.filter((r) => r.file === file && r.id === "TrailForwarder"),
        file,
      ).toEqual([]);
    }
    expect(template("wardensec-spoke.yaml")).toBeDefined();
  });
});

describe("the pattern matcher (an EventBridge subset)", () => {
  const ev = envelope(F.createAccessKey(F.user("alice"), "bob"));
  it("matches literals, prefix, anything-but, exists and $or", () => {
    expect(matchesPattern({ source: ["aws.iam"] }, ev)).toBe(true);
    expect(matchesPattern({ source: [{ prefix: "aws." }] }, ev)).toBe(true);
    expect(matchesPattern({ source: [{ prefix: "x." }] }, ev)).toBe(false);
    expect(matchesPattern({ detail: { eventName: [{ "anything-but": ["CreateAccessKey"] }] } }, ev)).toBe(false);
    expect(matchesPattern({ detail: { errorCode: [{ exists: false }] } }, ev)).toBe(true);
    expect(matchesPattern({ detail: { eventName: [{ exists: true }] } }, ev)).toBe(true);
    expect(matchesPattern({ detail: { readOnly: [false] } }, ev)).toBe(true);
    expect(matchesPattern({ detail: { readOnly: ["false"] } }, ev)).toBe(false);
    expect(matchesPattern({ detail: { $or: [{ eventName: ["X"] }, { eventName: ["CreateAccessKey"] }] } }, ev)).toBe(
      true,
    );
    expect(matchesPattern({ detail: { $or: [{ eventName: ["X"] }, { eventName: ["Y"] }] } }, ev)).toBe(false);
    // An object pattern on a scalar, or a missing field under a value list, never matches.
    expect(matchesPattern({ detail: { eventName: { x: ["y"] } } }, ev)).toBe(false);
    expect(matchesPattern({ detail: { nope: ["y"] } }, ev)).toBe(false);
  });
  it("refuses an operator it does not know rather than guessing", () => {
    expect(() => matchesPattern({ source: [{ wildcard: "aws.*" }] }, ev)).toThrow(/operator/);
  });
});

// the member forwarder for ECR pushes and deletes, and the hub's lane rule that carries them.
describe("the ECR push forwarder", () => {
  const ecr = ALL_RULES.filter((r) => r.id === "TrailForwarderEcr");

  it("is one golden pattern, in the member template and its organization copy, to the hub bus under the forward role", () => {
    expect(ecr.map((r) => r.file).sort()).toEqual(["wardensec-member.yaml", "wardensec-org.yaml"]);
    for (const r of ecr) {
      expect(r.props.Name).toBe("wardensec-trail-ecr");
      expect(r.props.EventPattern).toEqual({
        source: ["aws.ecr"],
        "detail-type": ["ECR Image Action"],
        detail: { "action-type": ["PUSH", "DELETE"], result: ["SUCCESS"] },
      });
      expect(JSON.stringify(r.props.Targets)).toMatch(/:event-bus\/wardensec-trail"/);
      expect(JSON.stringify(r.props.Targets)).toMatch(/role\/Wardensec-Trail-Forward"/);
    }
    const pattern = ecr[0]?.props.EventPattern as Pattern;
    const push = {
      source: "aws.ecr",
      "detail-type": "ECR Image Action",
      detail: { "action-type": "PUSH", result: "SUCCESS", "repository-name": "orders", "image-digest": "sha256:ab" },
    };
    expect(matchesPattern(pattern, push)).toBe(true);
    expect(matchesPattern(pattern, { ...push, detail: { ...push.detail, result: "FAILURE" } })).toBe(false);
    expect(matchesPattern(pattern, { ...push, source: "aws.ecs" })).toBe(false);
  });

  it("reaches the lane queue through a rule of its own, so the lane rule Defend's intake copies is unchanged", () => {
    const ecrIn = ALL_RULES.find((r) => r.file === "wardensec-hub.yaml" && r.id === "LaneEcrInRule");
    expect(ecrIn?.props.EventPattern).toEqual({ source: ["aws.ecr"], "detail-type": ["ECR Image Action"] });
    expect(JSON.stringify(ecrIn?.props.Targets)).toContain("LaneQueue");
    const lane = ALL_RULES.find((r) => r.file === "wardensec-hub.yaml" && r.id === "LaneInRule");
    expect(lane?.props.EventPattern).toEqual({
      source: [{ prefix: "aws." }],
      "detail-type": ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"],
      detail: { eventCategory: MANAGEMENT_ONLY },
    });
  });
});

describe("data events stop at the hub bus", () => {
  const RULES = ["LaneInRule", "IntakeRule", "OrderWideRule"] as const;
  const pattern = (id: string) => ALL_RULES.find((r) => r.id === id)?.props.EventPattern as Pattern;
  // Every field the wide order rule asks for, so only the category can decide.
  const raw = (over: F.Raw) => F.instanceCall(F.PUBLIC_IP, { readOnly: false, ...over });
  const s3 = (eventName: string, eventCategory: string) =>
    envelope(raw({ eventName, eventSource: "s3.amazonaws.com", eventCategory }));

  it.each(RULES)("%s drops S3 object writes and network activity, and keeps management writes", (id) => {
    const put = s3("PutObject", "Data");
    // The forwarder lets it through: the call is a write.
    expect(matchesPattern(forwarderPattern(), put)).toBe(true);
    for (const name of ["PutObject", "DeleteObject", "CopyObject", "UploadPart"])
      expect(matchesPattern(pattern(id), s3(name, "Data")), name).toBe(false);
    expect(matchesPattern(pattern(id), s3("PutObject", "NetworkActivity"))).toBe(false);
    expect(matchesPattern(pattern(id), s3("PutBucketPolicy", "Management"))).toBe(true);
    // A record with no category is kept: dropping it would lose events silently.
    const bare = raw({ eventName: "PutBucketPolicy", eventSource: "s3.amazonaws.com" }) as Record<string, unknown>;
    delete bare.eventCategory;
    expect(matchesPattern(pattern(id), envelope(bare as F.Raw))).toBe(true);
  });

  it.each(["LaneInRule", "IntakeRule"])("%s keeps a console sign-in, with a category and without one", (id) => {
    const signIn = { ...F.event({ eventName: "ConsoleLogin", eventSource: "signin.amazonaws.com" }) } as Record<
      string,
      unknown
    >;
    delete signIn.readOnly;
    delete signIn.eventCategory;
    for (const e of [signIn, { ...signIn, eventCategory: "Management" }])
      expect(matchesPattern(pattern(id), envelope(e as F.Raw, "AWS Console Sign In via CloudTrail"))).toBe(true);
  });

  it("leaves every forwarder as installed, so an upgrade or a rollback reads as no tampering", () => {
    for (const r of ALL_RULES.filter((x) => /^(Hub)?TrailForwarder$/.test(x.id)))
      expect(JSON.stringify(r.props.EventPattern), r.file).not.toContain("eventCategory");
  });
});
