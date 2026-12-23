import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { capabilitiesSha256 } from "../src/model/capabilities.js";
import { pricingTemplate, quotedRows } from "./acts/pricing.js";
import { buildCapabilities, DEFEND_TEMPLATES } from "./capabilities.js";
import { type CfnObject, type CfnValue, parseTemplate } from "./cfn.js";
import {
  conditionStates,
  deleteBlockers,
  main,
  managedPolicyMayDelete,
  PLAN_TEMPLATES,
  PlanError,
  type PlanShape,
  PRICE_BASIS,
  planFor,
  planFromTemplate,
  planInWords,
  planKey,
  planSet,
  RESOURCE_ACTIONS,
  ROOT,
  residueInWords,
  strandingBlockers,
  type TemplatePlan,
  WILL_NOT_BANK,
  WILL_NOT_ORDER,
} from "./plan.js";
import { shippedTemplate } from "./release/shipped.js";

// The plan set is the act card's eight fields as an artefact rather than as prose beside the template (installer-v3 V7,
// V8, V9, V12, U2). Three properties are what make it worth shipping, and each is a failure here rather than a defect a
// reader finds: every resource type is covered, the arithmetic on every cost line holds, and the "it will not" list is
// generated from the plan's own complement so it cannot drift into fiction.

// The template as the release ships it (without comments): what planFor hashes.
const templateText = (file: string): string => shippedTemplate(readFileSync(join(ROOT, file))).toString("utf8");
const loaded = (name: string): { text: string; template: CfnObject; file: string } => {
  const spec = PLAN_TEMPLATES.find((t) => t.name === name);
  if (spec === undefined) throw new Error(`no template ${name}`);
  const text = templateText(spec.file);
  return { text, template: parseTemplate(text), file: spec.file };
};
const plans = planSet();
const byName = (name: string): TemplatePlan => {
  const plan = plans.find((p) => p.template === name);
  if (plan === undefined) throw new Error(`no plan ${name}`);
  return plan;
};
// A copy of a parsed template that a test can spoil, to prove a refusal is real rather than asserted.
const spoiled = (name: string, edit: (t: CfnObject) => void): TemplatePlan => {
  const { text, template, file } = loaded(name);
  const copy = JSON.parse(JSON.stringify(template)) as CfnObject;
  edit(copy);
  return planFromTemplate(name, file, copy, text);
};
const planBlock = (t: CfnObject): Record<string, CfnValue> =>
  ((t.Metadata as Record<string, CfnValue>).Wardensec as Record<string, CfnValue>).Plan as Record<string, CfnValue>;

describe("what a plan is built from", () => {
  it("covers every template on the install path", () => {
    // adds Defend's three templates: A17 submits the first, which launches the other two.
    expect(plans.map((p) => p.template)).toEqual([
      "address",
      "cluster",
      "edge",
      "hub",
      "hub-global",
      "member",
      "defend",
      "member-defend",
      "defend-cluster",
      // Warden on ECS: A05e and A11e submit it.
      "ecs",
    ]);
  });

  // R3 reports the plan set as a count and the manifest's hash moves with it, so a template dropped for want of a file
  // would be a smaller number and a different hash with nothing naming the act that lost its words. It refuses and
  // names the file instead. wardensec-member.yaml is the one that matters: buildRelease guards only the five release
  // templates, and member is not one of them.
  it("refuses a tree missing a template it plans, naming it, rather than planning fewer", () => {
    const empty = join(ROOT, "tools", "__fixtures__");
    expect(() => planSet(empty)).toThrow(PlanError);
    expect(() => planSet(empty)).toThrow(/wardensec-address\.yaml.*wardensec-member\.yaml/s);
    expect(PLAN_TEMPLATES.map((t) => t.file)).toContain("infra/cloudformation/wardensec-member.yaml");
  });

  it("counts resources the way a bill does, splitting the kinds that are priced differently", () => {
    const hub = byName("hub");
    const endpoints = hub.creates.filter((l) => l.type === "AWS::EC2::VPCEndpoint");
    expect(endpoints.map((l) => planKey(l.type, l.kind))).toEqual([
      "AWS::EC2::VPCEndpoint/Gateway",
      "AWS::EC2::VPCEndpoint/Interface",
    ]);
    expect(endpoints.find((l) => l.kind === "Gateway")?.count).toBe(1);
    // Sixteen estate endpoints and the two conditional model endpoint definitions.
    expect(endpoints.find((l) => l.kind === "Interface")?.count).toBe(18);
  });

  it("puts what changes something you already have under modifies, not under creates", () => {
    const edge = byName("edge");
    expect(edge.modifies.map((l) => l.type)).toEqual(["AWS::EC2::SecurityGroupIngress", "AWS::Route53::RecordSet"]);
    expect(edge.creates.map((l) => l.type)).not.toContain("AWS::Route53::RecordSet");
    // The hub adds nothing to the cluster since the administrator owns the Pod Identity associations.
    expect(byName("hub").modifies).toEqual([]);
  });

  it("reads what survives a delete out of DeletionPolicy", () => {
    expect(
      byName("hub")
        .retains.map((l) => l.type)
        .sort(),
    ).toEqual(["AWS::Logs::LogGroup", "AWS::S3::Bucket"]);
    const base = pricingTemplate(ROOT, "base").Resources as Record<string, CfnObject>;
    for (const name of ["LedgerKey", "LedgerKeyAlias"]) expect(base[name]?.DeletionPolicy).toBe("RetainExceptOnCreate");
    expect(byName("member").retains).toEqual([]);
  });

  it("hashes the template the same however the checkout spelled its newlines", () => {
    const { text, template, file } = loaded("member");
    const crlf = planFromTemplate("member", file, template, text.replace(/\n/g, "\r\n"));
    expect(crlf.templateSha256).toBe(byName("member").templateSha256);
  });
});

// ---- V7: plan coverage is total --------------------------------------------------------------------------------

describe("V7 - a resource type with no coverage fails CI", () => {
  it("has an action list for every type every shipped template declares", () => {
    for (const plan of plans) {
      for (const line of [...plan.creates, ...plan.modifies]) {
        expect(RESOURCE_ACTIONS[line.type], `${plan.template}: ${line.type}`).toBeDefined();
      }
    }
  });

  it("refuses a type with no entry in RESOURCE_ACTIONS", () => {
    expect(() =>
      spoiled("member", (t) => {
        // maps AWS::SQS::Queue (Defend's trail queue), so the unmapped type here is another.
        (t.Resources as Record<string, CfnValue>).Table = { Type: "AWS::DynamoDB::Table", Properties: {} };
      }),
    ).toThrow(/AWS::DynamoDB::Table has no entry in RESOURCE_ACTIONS/);
  });

  it("refuses a type with no note beside it in the template", () => {
    expect(() =>
      spoiled("member", (t) => {
        (t.Resources as Record<string, CfnValue>).Topic = { Type: "AWS::SNS::Topic", Properties: {} };
      }),
    ).toThrow(/AWS::SNS::Topic is created by this template and Metadata.Wardensec.Plan has no note/);
  });

  it("refuses a template with no plan at all", () => {
    expect(() =>
      spoiled("member", (t) => {
        t.Metadata = {};
      }),
    ).toThrow(/carries no Metadata.Wardensec.Plan block/);
  });

  it("refuses a modifies entry naming a resource the template does not declare", () => {
    expect(() =>
      spoiled("hub", (t) => {
        planBlock(t).modifies = [{ resource: "SomethingElse", what: "changes a thing" }];
      }),
    ).toThrow(/says it modifies SomethingElse, which this template does not declare/);
  });

  it("refuses a removes entry naming a resource the template does not declare, or one nothing gates", () => {
    // What an act takes away is bound the way what it changes is: the sentence may only name a resource the template
    // carries. The second half is the one that is particular to removal — a resource with no Condition is in the
    // stack for as long as the stack is, whatever anybody submits, so a sentence promising to remove one describes
    // something no parameter value could ever do and no change set would ever confirm.
    expect(() =>
      spoiled("edge", (t) => {
        planBlock(t).removes = [{ resource: "SomethingElse", what: "takes a thing away" }];
      }),
    ).toThrow(/says it removes SomethingElse, which this template does not declare/);
    expect(() =>
      spoiled("edge", (t) => {
        planBlock(t).removes = [{ resource: "SignerRole", what: "takes the signer's role away" }];
      }),
    ).toThrow(/says it removes SignerRole, which carries no Condition/);
  });

  it("evaluates the conditions of a template whose parameters include a list", () => {
    // The hub asks whether any endpoint was named for reuse with an Fn::Join over a CommaDelimitedList. Handed the
    // default as a string that threw "Fn::Join list did not resolve to an array" and took every condition of that
    // template with it, so nothing had ever been able to read the hub's conditions at all.
    const hub = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8"));
    const states = conditionStates(hub);
    expect(states.CreateEndpoints).toBe(true);
    expect(states.CreateConsole).toBe(false);
    expect(conditionStates(hub, { ConsoleEnabled: "true" }).CreateConsole).toBe(true);
  });

  it("every action it names is an IAM action", () => {
    for (const plan of plans) {
      for (const action of plan.actions) expect(action, `${plan.template}: ${action}`).toMatch(/^[a-z0-9-]+:[A-Z]\w+$/);
    }
    expect(byName("member").actions).toContain("iam:CreateRole");
  });
});

// ---- V12: cost arithmetic is arithmetic --------------------------------------------------------------------------

describe("V12 - a cost line whose arithmetic does not hold fails CI", () => {
  it("states the basis of every price it quotes", () => {
    expect(PRICE_BASIS).toContain("schedule for your Region");
    expect(planInWords(byName("hub"))).toContain(PRICE_BASIS);
    let json = "";
    expect(
      main(["--template", "hub", "--json"], (s) => {
        json = s;
      }),
    ).toBe(0);
    expect(JSON.parse(json)).toMatchObject([{ template: "hub", priceBasis: PRICE_BASIS }]);
  });

  it("keeps template quantities and the signed pricing rule free of currency figures", () => {
    const directory = resolve("infra/cloudformation");
    const currency =
      /(?:\$\s*\d|\bUSD\s*\d|\d(?:[.,]\d+)?\s*(?:USD|dollars?|cents?)\b|["']?(?:unitUsd|monthlyUsd|unit_usd|monthly_usd)["']?\s*:)/i;
    for (const name of readdirSync(directory).filter((name) => /\.ya?ml$/.test(name))) {
      expect(readFileSync(join(directory, name), "utf8"), name).not.toMatch(currency);
    }
    const fixtures = resolve("tools/__fixtures__");
    for (const name of readdirSync(fixtures).filter((name) => /^capabilities[.].*[.]json$/.test(name))) {
      expect(readFileSync(join(fixtures, name), "utf8"), name).not.toMatch(currency);
    }
    for (const defend of [false, true]) {
      const manifest = buildCapabilities({ release: "r1", defend });
      expect(JSON.stringify(manifest)).not.toMatch(currency);
      expect(manifest.plan?.every((p) => p.price_basis === PRICE_BASIS)).toBe(true);
    }
    expect(byName("hub").cost.find((c) => c.line.includes("private routes"))?.count).toBe(16);
    expect(
      quotedRows("base", pricingTemplate(ROOT, "base"))
        .filter((r) => r.kind === "AWS::KMS::Key")
        .map((r) => r.name)
        .sort(),
    ).toEqual(["LedgerKey", "SecretsKey"]);
  });

  it("refuses an authored monthly figure", () => {
    expect(() =>
      spoiled("edge", (t) => {
        const cost = planBlock(t).cost as Record<string, CfnValue>[];
        (cost[0] as Record<string, CfnValue>).monthlyUsd = 1;
      }),
    ).toThrow(/template carries a price/);
  });

  it("refuses a count that is not the template's own count", () => {
    expect(() =>
      spoiled("hub", (t) => {
        const endpoints = Object.entries(t.Resources as Record<string, CfnValue>).filter(
          ([, r]) => (r as Record<string, CfnValue>).Type === "AWS::EC2::VPCEndpoint",
        );
        delete (t.Resources as Record<string, CfnValue>)[endpoints[0]?.[0] as string];
      }),
    ).toThrow(/says 16 x .* declares 15/);
  });

  it("refuses a cost line counting a resource type the template does not declare", () => {
    expect(() =>
      spoiled("member", (t) => {
        planBlock(t).cost = [{ line: "a thing", unit: "thing", charge: "fixed", count: 1, countOf: "AWS::SQS::Queue" }];
      }),
    ).toThrow(/counts AWS::SQS::Queue, which this template does not declare/);
  });

  it("leaves out of a count only a resource of that type behind a Condition", () => {
    const routes = (t: CfnObject) =>
      (planBlock(t).cost as Record<string, CfnValue>[]).find(
        (c) => c.line === "private routes to the AWS APIs",
      ) as Record<string, CfnValue>;
    expect(() =>
      spoiled("hub", (t) => {
        routes(t).except = ["LedgerKey"];
      }),
    ).toThrow(/leaves out LedgerKey, which is not a AWS::EC2::VPCEndpoint\/Interface behind a Condition/);
    expect(() =>
      spoiled("hub", (t) => {
        delete (t.Resources as Record<string, Record<string, CfnValue>>).BedrockRuntimeEndpoint?.Condition;
      }),
    ).toThrow(/leaves out BedrockRuntimeEndpoint, which is not/);
    // Behind a Condition is not enough: it must be off in the default install, the global region's endpoints included.
    expect(() =>
      spoiled("hub", (t) => {
        routes(t).except = ["BedrockRuntimeEndpoint", "IamEndpoint"];
      }),
    ).toThrow(/leaves out IamEndpoint, whose Condition CreateGlobalEndpoints is on in the default install/);
    expect(() =>
      spoiled("hub", (t) => {
        routes(t).except = [];
      }),
    ).toThrow(/says 16 x .*declares 18/);
  });

  it("binds the firewall's bill to the rules actually in the template", () => {
    const template = pricingTemplate(ROOT, "base-sign-in");
    const cost = () => quotedRows("base-sign-in", template).find((r) => r.kind === "AWS::WAFv2::WebACL");
    const before = cost();
    expect(before?.priceFacts?.webAclRules).toBe(12);
    const resources = template.Resources as Record<string, CfnObject>;
    const properties = resources.WebAcl?.Properties as CfnObject;
    (properties.Rules as CfnValue[]).push({ Name: "Extra", Priority: 12 });
    expect(cost()?.priceFacts?.webAclRules).toBe(13);
    expect(cost()?.usd_month).toBeGreaterThan(before?.usd_month ?? 0);
  });

  it("renders a line whose count this release cannot know as usage and says why", () => {
    const measured = byName("hub").cost.find((c) => c.line.includes("unused-access"));
    expect(measured).toMatchObject({ count: 0, charge: "usage", derived: false });
    expect(measured?.note ?? "").toMatch(/measures from your own account/);
  });
});

// ---- V9: the negative list cannot drift from the act -------------------------------------------------------------

// The two halves of a plan that can disagree with the template beside it without any test noticing: a figure stated
// in words, and an outcome stated for a phase the template's own ordering rules out.
describe("the authored words against the template that performs them", () => {
  const retentionsOf = (template: CfnObject): Set<number> => {
    const out = new Set<number>();
    for (const r of Object.values((template.Resources ?? {}) as Record<string, CfnObject>)) {
      const days = (r?.Properties as Record<string, CfnValue> | undefined)?.RetentionInDays;
      if (typeof days === "number") out.add(days);
    }
    return out;
  };

  // A retention is a figure an operator budgets against and reads a log group's lifetime from, so it is stated in
  // days - the unit the template sets - and only ever a retention the template actually sets. wardensec-address said
  // "two weeks" and "14 days" for a group it keeps for 30.
  it("states no log-group retention its own template does not set", () => {
    const LOG_GROUP = "AWS::Logs::LogGroup";
    let checked = 0;
    for (const spec of PLAN_TEMPLATES) {
      const plan = byName(spec.name);
      const template = loaded(spec.name).template;
      const days = retentionsOf(template);
      // The authored cost lines, which is where countOf still says which type a line counts.
      const cost = (planBlock(template).cost ?? []) as Record<string, CfnValue>[];
      const sentences = [
        ...[...plan.creates, ...plan.modifies, ...plan.retains].filter((l) => l.type === LOG_GROUP).map((l) => l.note),
        ...cost.filter((c) => c.countOf === LOG_GROUP).map((c) => String(c.note ?? "")),
      ];
      for (const sentence of sentences) {
        checked++;
        const where = `${spec.name}: ${sentence}`;
        expect(sentence, where).not.toMatch(/\bweeks?\b/i);
        for (const m of sentence.matchAll(/(\d+)[\s-]days?\b/g)) {
          expect([...days], where).toContain(Number(m[1] as string));
        }
      }
    }
    expect(checked).toBeGreaterThan(2);
  });

  // the address checks run in `warden setup` before the card, so a refusal there happens before the stack exists at
  // all. The one failure the stack itself can have is the one that can strand the retained zone, and that is where the
  // recovery belongs.
  it("keeps the zone under the one failure that can strand it, and sends nobody after a check", () => {
    const resources = (loaded("address").template.Resources ?? {}) as Record<string, CfnObject>;
    expect(resources.Zone?.DependsOn).toBeUndefined();
    const failure = byName("address").failure;
    expect(failure.filter((f) => /checks refuse/.test(f.when))).toEqual([]);
    const later = failure.filter((f) => /zone/i.test(f.leaves.join(" ")));
    expect(later).toHaveLength(1);
    expect(later[0]?.recovery).toMatch(/reuse it/i);
    expect(later[0]?.recovery).toMatch(/will not delete it/i);
  });
});

describe("V9 - the will-not list is generated, never authored", () => {
  it("draws every sentence from the bank", () => {
    const bank = new Set(Object.values(WILL_NOT_BANK));
    for (const plan of plans) for (const sentence of plan.willNot) expect(bank.has(sentence), sentence).toBe(true);
  });

  it("keeps the bank exhaustive over the plan's shape", () => {
    for (const plan of plans) {
      expect(Object.keys(plan.shape).sort(), plan.template).toEqual(Object.keys(WILL_NOT_BANK).sort());
    }
    expect(WILL_NOT_ORDER).toEqual(Object.keys(WILL_NOT_BANK));
  });

  it("emits a sentence exactly when the plan does not contain the thing", () => {
    for (const plan of plans) {
      for (const key of Object.keys(WILL_NOT_BANK) as (keyof PlanShape)[]) {
        expect(plan.willNot.includes(WILL_NOT_BANK[key]), `${plan.template}: ${key}`).toBe(!plan.shape[key]);
      }
    }
  });

  it("refuses a template that tries to author it", () => {
    expect(() =>
      spoiled("member", (t) => {
        planBlock(t).willNot = ["anything at all, ever"];
      }),
    ).toThrow(/may never be authored/);
  });

  it("loses the cluster sentence the moment a template touches a cluster", () => {
    expect(byName("member").willNot).toContain(WILL_NOT_BANK.touchesCluster);
    const withCluster = spoiled("member", (t) => {
      (t.Resources as Record<string, CfnValue>).Association = {
        Type: "AWS::EKS::PodIdentityAssociation",
        Properties: {},
      };
      (planBlock(t).notes as Record<string, CfnValue>)["AWS::EKS::PodIdentityAssociation"] = "an association";
    });
    expect(withCluster.willNot).not.toContain(WILL_NOT_BANK.touchesCluster);
    // The hub touches no cluster: the administrator's sign-in stack makes the Pod Identity associations.
    expect(byName("hub").willNot).toContain(WILL_NOT_BANK.touchesCluster);
  });

  it("refuses to promise it deletes nothing when an identity it creates holds a delete verb", () => {
    // Since the edge may promise: its one identity (the signer's role) writes its own log group and nothing else. A
    // stack whose identity holds a delete verb may not, which the next case holds on the cluster template and a spoiled
    // copy of the edge. The hub does not promise, for two reasons: checks function runs in the hub VPC, so its role
    // holds Lambda's placement verbs (ec2:DeleteNetworkInterface among them), and scanner deletes each lane message it
    // has persisted (sqs:DeleteMessage on the two lane queues).
    expect(byName("hub").willNot).not.toContain(WILL_NOT_BANK.mayDelete);
    expect(byName("edge").willNot).toContain(WILL_NOT_BANK.mayDelete);
    const deleting = spoiled("edge", (t) => {
      const role = (t.Resources as Record<string, Record<string, CfnValue>>).SignerRole?.Properties as Record<
        string,
        CfnValue
      >;
      const policy = ((role.Policies as CfnValue[])[0] as Record<string, CfnValue>).PolicyDocument as {
        Statement: CfnValue[];
      };
      policy.Statement.push({ Effect: "Allow", Action: "cognito-idp:AdminDeleteUser", Resource: "*" });
    });
    expect(deleting.willNot).not.toContain(WILL_NOT_BANK.mayDelete);
  });

  // THE GAP THE CLUSTER TEMPLATE WOULD HAVE BEEN FIRST TO OPEN. allowedActionsOf reads only the documents a template
  // carries, so a role whose only delete-capable grant is an attached AWS-managed policy would have let the card say
  // "will not delete anything" while AmazonEKS_CNI_Policy permits ec2:DeleteNetworkInterface.
  it("counts an attached AWS-managed policy when it says whether a stack may delete anything", () => {
    expect(byName("cluster").willNot).not.toContain(WILL_NOT_BANK.mayDelete);
    expect(managedPolicyMayDelete("arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy", "t")).toBe(true);
    expect(managedPolicyMayDelete("arn:aws:iam::aws:policy/job-function/ViewOnlyAccess", "t")).toBe(false);
    expect(managedPolicyMayDelete("nothing managed here", "t")).toBe(false);
    // And a policy nobody has read is a build failure, the same rule RESOURCE_ACTIONS keeps: a card may not shrink
    // because a grant was invisible to this tool.
    expect(() => managedPolicyMayDelete("arn:aws:iam::aws:policy/AdministratorAccess", "t")).toThrow(PlanError);
    expect(() => managedPolicyMayDelete("arn:aws:iam::aws:policy/AdministratorAccess", "t")).toThrow(
      /MANAGED_POLICY_DELETES does not say/,
    );
  });

  it("says the true thing about the front door and about a stack that changes nothing", () => {
    expect(byName("edge").willNot).not.toContain(WILL_NOT_BANK.facesInternet);
    expect(byName("edge").willNot).not.toContain(WILL_NOT_BANK.modifiesExisting);
    expect(byName("member").willNot).toContain(WILL_NOT_BANK.modifiesExisting);
    expect(byName("hub-global").willNot).toEqual(Object.values(WILL_NOT_BANK));
  });
});

// ---- the deletion-protection trap ---------------------------------------------------------------------------------

describe("deletion protection during create and after installation", () => {
  it("keeps every workload free of a protection that would block first-create rollback", () => {
    for (const plan of plans) expect(strandingBlockers(plan), plan.template).toEqual([]);
  });

  it("protects the administrator pool and load balancer after successful creation", () => {
    expect(byName("edge").blockers).toMatchObject([
      { resource: "Alb", atCreate: false, onceFinished: true, retained: false },
    ]);
    expect(deleteBlockers(pricingTemplate(ROOT, "base"))).toMatchObject([
      { resource: "UserPool", atCreate: false, onceFinished: true, retained: true },
    ]);
  });

  it("detects a protected first-create load balancer and a pool whose rollback would now try to delete it", () => {
    const alb = spoiled("edge", (t) => {
      const properties = (t.Resources as Record<string, CfnObject>).Alb?.Properties as CfnObject;
      properties.LoadBalancerAttributes = [{ Key: "deletion_protection.enabled", Value: "true" }];
    });
    expect(strandingBlockers(alb).map((b) => b.resource)).toEqual(["Alb"]);
    const base = pricingTemplate(ROOT, "base");
    const pool = (base.Resources as Record<string, CfnObject>).UserPool as CfnObject;
    delete pool.DeletionPolicy;
    (pool.Properties as CfnObject).DeletionProtection = "ACTIVE";
    expect(deleteBlockers(base)).toMatchObject([{ resource: "UserPool", atCreate: true, retained: false }]);
    (pool.Properties as CfnObject).DeletionProtection = "INACTIVE";
    expect(deleteBlockers(base)).toMatchObject([{ resource: "UserPool", atCreate: false, onceFinished: true }]);
  });

  it("uses the verified uninstall path for the load balancer and preserves the full pool configuration", () => {
    const [alb] = byName("edge").blockers;
    const [pool] = deleteBlockers(pricingTemplate(ROOT, "base"));
    expect(alb?.fills).toBe("ALB_ARN");
    expect(alb?.find.join("\n")).toContain("--logical-resource-id Alb");
    expect(alb?.command).toEqual(["warden uninstall"]);
    expect(pool?.fills).toBe("USER_POOL_ID");
    expect(pool?.command.filter((c) => c.startsWith("aws cognito-idp"))).toHaveLength(2);
    expect(pool?.command.join("\n")).toContain("describe-user-pool");
    expect(pool?.command.join("\n")).toContain("update-user-pool");
    expect(pool?.note).toMatch(/replaces the whole pool/);
  });

  // Two buckets carry it since the authority bucket joined the state bucket (authority-and-license.md 3.4), and both
  // are kept by the stack rather than rolled back.
  it("says of the protections that are on at create that they are kept rather than rolled back", () => {
    const blockers = byName("hub").blockers;
    expect(blockers.map((b) => b.resource).sort()).toEqual(["AuthorityBucket", "StateBucket"]);
    for (const bucket of blockers) {
      expect(bucket, bucket.resource).toMatchObject({ atCreate: true, retained: true });
      expect(bucket.command.join("\n"), bucket.resource).toMatch(/nothing clears a COMPLIANCE retain-until date/);
    }
  });

  it("reads a retention mode it cannot resolve as the one nothing clears", () => {
    const unresolved = spoiled("hub", (t) => {
      const bucket = (t.Resources as Record<string, Record<string, CfnValue>>).StateBucket as Record<string, CfnValue>;
      const properties = bucket.Properties as Record<string, CfnValue>;
      const rule = (properties.ObjectLockConfiguration as Record<string, CfnValue>).Rule as Record<string, CfnValue>;
      (rule.DefaultRetention as Record<string, CfnValue>).Mode = { Ref: "SomeParameter" };
    });
    const stateBlocker = (plan: typeof unresolved) => plan.blockers.find((b) => b.resource === "StateBucket");
    expect(stateBlocker(unresolved)?.command.join("\n")).toMatch(/nothing clears a COMPLIANCE retain-until date/);
    const governance = spoiled("hub", (t) => {
      const bucket = (t.Resources as Record<string, Record<string, CfnValue>>).StateBucket as Record<string, CfnValue>;
      const properties = bucket.Properties as Record<string, CfnValue>;
      const rule = (properties.ObjectLockConfiguration as Record<string, CfnValue>).Rule as Record<string, CfnValue>;
      (rule.DefaultRetention as Record<string, CfnValue>).Mode = "GOVERNANCE";
    });
    expect(stateBlocker(governance)?.command.join("\n")).toContain("--bypass-governance-retention");
  });

  it("refuses a blocker with no command", () => {
    const { text, template, file } = loaded("edge");
    const copy = JSON.parse(JSON.stringify(template)) as CfnObject;
    expect(deleteBlockers(copy).every((b) => b.command.length > 0)).toBe(true);
    expect(planFromTemplate("edge", file, copy, text).blockers).toHaveLength(1);
  });

  it("prints the residue path with the region and the stack filled in and the id left honest", () => {
    const words = residueInWords(byName("edge"), { REGION: "eu-central-1", STACK_NAME: "wardensec-edge-dev" }).join(
      "\n",
    );
    expect(words).toContain("--region eu-central-1 --stack-name wardensec-edge-dev");
    expect(words).toContain("warden uninstall");
    expect(words).toContain("first-create rollback can delete it");
    expect(words).toContain("Run the removal command in your administrator session.");
    expect(residueInWords(byName("member"), {})).toEqual([]);
  });
});

// ---- V8: the words the operator reads are part of the release ----------------------------------------------------

describe("V8 - the plans are inside the hash the page already checks", () => {
  const manifest = buildCapabilities({ release: "r1" });

  it("carries one plan per template, with its words", () => {
    // Defend's plans are in the manifest built with Defend on, and only there.
    const defend = new Set<string>(DEFEND_TEMPLATES.map((t) => t.name));
    const notDefend = plans.map((p) => p.template).filter((t) => !defend.has(t));
    expect((manifest.plan ?? []).map((p) => p.template)).toEqual(notDefend);
    expect((buildCapabilities({ release: "r1", defend: true }).plan ?? []).map((p) => p.template)).toEqual(
      plans.map((p) => p.template),
    );
    const edge = (manifest.plan ?? []).find((p) => p.template === "edge");
    expect(edge?.will_not).toEqual(byName("edge").willNot);
    expect(edge?.blockers.map((b) => b.resource)).toEqual(["Alb"]);
    expect(edge?.cost.map((c) => c.charge)).toEqual(byName("edge").cost.map((c) => c.charge));
  });

  it("changes the hash when a cost line or a negative sentence changes", () => {
    const base = buildCapabilities({ release: "r1" });
    const widened = structuredClone(base);
    const first = widened.plan?.[0];
    if (first === undefined) throw new Error("no plans in the manifest");
    first.cost[0] = { ...(first.cost[0] as (typeof first.cost)[number]), count: 999 };
    expect(capabilitiesSha256(widened)).not.toBe(base.sha256);
  });
});

describe("the command line", () => {
  it("prints every plan in words, and the residue on its own", () => {
    let out = "";
    expect(main([], (s) => (out += s))).toBe(0);
    expect(out).toContain("it will not");
    expect(out).toContain("creates");
    let residue = "";
    expect(main(["--residue", "--template", "edge", "--region", "eu-west-1"], (s) => (residue += s))).toBe(0);
    expect(residue).toContain("--region eu-west-1");
    expect(residue).not.toContain("creates");
  });

  it("refuses a template it does not know", () => {
    const swallow = (): void => {
      // it throws before it writes a line
    };
    expect(() => main(["--template", "nope"], swallow)).toThrow(PlanError);
  });

  it("reads one template on its own", () => {
    expect(planFor("edge").template).toBe("edge");
  });
});
