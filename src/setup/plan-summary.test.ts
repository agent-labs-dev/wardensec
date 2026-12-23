import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { whySentence } from "../footprint/why.js";
import { ecsReleaseCatalogue } from "./__fixtures__/ecs-catalogue.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { Answers } from "./answers.js";
import { regionalAuditIntent } from "./audit-regions.js";
import { BOOTSTRAP_STACKS } from "./bootstrap/door.js";
import { renderCard } from "./card.js";
import { bindCatalogue, CatalogueFile } from "./catalogue.js";
import { buildWholePlan, GO_UNDONE_WORDS, goSummaryLines, wholePlanLines, wholePlanSha256 } from "./go.js";
import { A02_DERIVED } from "./go-commits.js";
import { catalogueFor, type HostingKind } from "./hosting-view.js";
import { readLogPolicyQuota } from "./log-policy.js";
import { renderApprovalScreen } from "./plan-summary.js";
import { templateParameterDefaults, templateResources } from "./template-intent.js";

const account = "123456789012";
const region = "us-east-1";
const regions = [
  region,
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "ca-central-1",
  "eu-central-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "eu-north-1",
  "ap-south-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "sa-east-1",
];

function fixture(hosting: HostingKind, foundationDefaultBusRules?: number) {
  const bound = bindCatalogue(CatalogueFile.parse(ecsReleaseCatalogue), { account, region });
  if (!bound.ok) throw new Error(bound.lines.join("\n"));
  const catalogue = catalogueFor(bound.catalogue, hosting);
  const draft = Answers.parse({
    v: 2,
    region,
    zone: "security.example.com",
    cluster: "workloads",
    whereDnsLives: "elsewhere",
    firstOperatorEmail: "owner@example.com",
    watchScope: "this-account",
    stateRetentionDays: "30",
  });
  const answers = hosting === "ecs" ? { ...draft, cluster: "" } : draft;
  const digest = "a".repeat(64);
  const base = buildWholePlan({
    account,
    region,
    hosting,
    catalogue,
    answers,
    organizationId: "",
    capabilitiesSha256: digest,
    releaseSha256: digest,
    commitment: digest,
    typed: {},
    performed: {},
    performedDerived: {},
    foundationDefaultBusRules,
    releaseBackedWindow: true,
    regionalAudit: regionalAuditIntent({
      enabled: regions,
      optedOut: [],
      home: region,
      account,
      partition: "aws",
      templateSha256: digest,
    }),
  });
  return {
    ...base,
    baselineSha256: digest,
    acts: base.acts.map((act) => {
      const template = catalogue.templates.get(act.id);
      if (template === undefined) return act;
      const bytes = readFileSync(`infra/cloudformation/${template.file}`);
      // Fill runtime-derived inputs the same way the preview does, from logical template parameters.
      const document = parseTemplate(bytes.toString("utf8"));
      const parameters = document.Parameters;
      const declarations = parameters && typeof parameters === "object" && !Array.isArray(parameters) ? parameters : {};
      const missing = Object.fromEntries(
        Object.entries(declarations)
          .filter(([, value]) => !(value !== null && typeof value === "object" && "Default" in value))
          .map(([name]) => [name, ""]),
      );
      return {
        ...act,
        creation: templateResources(bytes, { ...missing, ...act.committed }, { account, region, partition: "aws" }),
      };
    }),
  };
}

it.each(["ecs", "eks"] as const)("%s keeps the default plan and approval within the terminal budgets", (hosting) => {
  const plan = fixture(hosting);
  const hash = wholePlanSha256(plan);
  const approval = goSummaryLines(plan, { columns: 80, management: true });
  const preview = wholePlanLines(plan, { facts: { columns: 80, management: true } });
  const full = wholePlanLines(plan, { file: true });
  const question = approval.findIndex((line) => line.startsWith("Approve: type")) + 1;
  expect(approval).toContain("Baseline SHA256 " + plan.baselineSha256);
  expect(question).toBeGreaterThan(0);
  expect(question).toBeLessThanOrEqual(20);
  expect(approval.length, approval.join("\n")).toBeLessThanOrEqual(50);
  expect(preview.length, preview.join("\n")).toBeLessThanOrEqual(150);
  expect([...approval, ...preview].every((line) => line.length <= 80)).toBe(true);
  expect(approval.join("\n")).not.toMatch(/Also set|SilenceCountsFrom|AuthorityGeneration|\s=\s/);
  const parameters = full.filter((line) => /^ {2}A\d\d[a-z]?(?: close)? {2}.+\s= /.test(line));
  expect(parameters.length).toBe(plan.acts.reduce((total, act) => total + Object.keys(act.committed).length, 0));
  if (hosting === "ecs") expect(parameters.length).toBeGreaterThanOrEqual(55);
  const planHash = full.indexOf(`  plan sha256 ${hash}`);
  expect(planHash).toBeGreaterThan(0);
  expect(full[planHash + 1]).toBe(`  catalogue sha256 ${plan.acts_sha256}`);
  const duration = full.findIndex((line) => line.includes("Allow about"));
  expect(duration).toBeGreaterThan(planHash + 1);
  expect(full[duration - 1]).toContain("outside the plan hash");
  expect(wholePlanSha256(plan)).toBe(hash);
});

it.each(["ecs", "eks"] as const)("explains authority retention in the saved and detailed %s plans", (hosting) => {
  const plan = fixture(hosting);
  for (const view of [{ file: true }, { details: true }]) {
    const text = wholePlanLines(plan, view).join(" ").replace(/\s+/g, " ");
    expect(text).not.toMatch(/\bkeepers?\b|bill is small/i);
    expect(text).toContain("ten years in COMPLIANCE mode");
    expect(text).toContain("Storage charges depend on the bytes stored");
    expect(text).toContain("bucket cannot be deleted");
  }
});

it("names all retained and irreversible items", () => {
  const plan = fixture("ecs");
  const lines = goSummaryLines(plan, { columns: 80, management: true });
  const normal = lines.join(" ").replace(/\s+/g, " ");
  const durable = plan.acts.flatMap((act) =>
    (act.creation ?? []).filter((row) => row.retains).map((row) => row.logicalId),
  );
  expect(durable.join(", ").length).toBeGreaterThan(100);
  const full = wholePlanLines(plan, { file: true }).join(" ").replace(/\s+/g, " ");
  for (const name of durable) expect(full).toContain(name);
  expect(normal).toContain("Kept after warden uninstall:");
  expect(normal).toContain("StateBucket");
  expect(normal).not.toContain("LedgerLogGroup");
  expect(normal).toContain("removed by warden uninstall unless still in use");
  expect(full).toMatch(/removed by warden uninstall unless still in use: .*LedgerLogGroup/);
  expect(normal).toContain("AWSServiceRoleForECS");
  expect(normal).toContain("designate a reader");
  expect(normal).toContain("1 GiB for 10 years costs $2.76");
  expect(normal).toContain("1 GiB for 30 days costs about $0.02");
  expect(lines).not.toEqual(expect.arrayContaining([expect.stringMatching(/…|\.\.\./)]));
  const irreversible = new Set(
    plan.acts
      .flatMap((act) => act.irreversible)
      .map((text) =>
        Object.hasOwn(GO_UNDONE_WORDS, text) ? GO_UNDONE_WORDS[text]?.(plan, { management: true }) : text,
      )
      .filter(Boolean),
  );
  expect(irreversible.size).toBeGreaterThanOrEqual(6);
  for (const item of irreversible) expect(normal).toContain(item);
});

it("discloses the existing trail group, filters and measured shared quotas before approval", async () => {
  const original = fixture("ecs");
  const logGroup = "/aws/cloudtrail/example";
  const hub = readFileSync("infra/cloudformation/wardensec-hub.yaml");
  const inputs = Object.fromEntries(
    Object.keys(parseTemplate(hub.toString("utf8")).Parameters ?? {}).map((name) => [name, ""]),
  );
  const acts = original.acts.map((act) => {
    if (act.id !== "A06") return act;
    const committed = {
      ...act.committed,
      Hosting: "ecs",
      TrailLogGroupName: logGroup,
      TrailLogGroupInAccount: "true",
    };
    return {
      ...act,
      committed,
      creation: templateResources(
        hub,
        { ...inputs, ...templateParameterDefaults(hub), ...committed },
        {
          account,
          region,
          partition: "aws",
        },
      ),
    };
  });
  const aws = recordingAws({
    "logs:DescribeResourcePolicies": ({ nextToken }) =>
      nextToken === undefined
        ? { resourcePolicies: [{ policyName: "existing-a" }], nextToken: "page-2" }
        : { resourcePolicies: [{ policyName: "existing-b" }, { policyName: "existing-c" }] },
  });
  const quota = await readLogPolicyQuota(aws, region, false);
  expect(quota.problem).toBeNull();
  const approval = goSummaryLines({ ...original, acts }, { logPoliciesAfterInstall: quota.afterInstall })
    .join(" ")
    .replace(/\s+/g, " ");
  expect(approval).toContain(`log group ${logGroup}`);
  expect(approval).toContain("metric filters wardensec-error-burst and wardensec-unexpected-write");
  expect(approval).toContain("CloudWatch Logs resource policies: 4 of 10 used after setup");
  const defaultBusRules = new Set(
    acts.flatMap(({ id, stack, creation }) =>
      (creation ?? []).flatMap(({ logicalId, type, targets }) =>
        type === "AWS::Events::Rule" && (targets.EventBusName ?? "default") === "default"
          ? [`${stack ?? id}/${logicalId}`]
          : [],
      ),
    ),
  );
  expect(approval).toContain(`${defaultBusRules.size} EventBridge rules use the default event bus`);
  expect(approval).toContain("Tracking StackSet administration can add small EventBridge charges.");
  expect(approval).toContain("Warden pages you when anyone else changes a StackSet in this account.");
  expect(whySentence("hub/StackSetWatcherRule")).toContain("even for StackSets outside Warden");
  const preview = wholePlanLines({ ...original, acts })
    .join(" ")
    .replace(/\s+/g, " ");
  expect(preview).toContain(
    "HubTrailStackSetAdmin matches read-only sts:AssumeRole for the StackSet administration role.",
  );
  expect(preview).toContain("These events can incur EventBridge charges.");
  expect(preview).toContain("StackSet changes by anyone but Warden's install service page in this account.");
  expect(preview).toContain("watch-stacksets reports an administrator change. Health alarms are separate.");
});

it("counts default-bus rules from every A02 template in the ECS approval total", () => {
  const foundationRules = BOOTSTRAP_STACKS.flatMap((stack) => {
    const file = stack === "wardensec-base-deploy" ? `${stack}-ecs` : stack;
    const bytes = readFileSync(`infra/cloudformation/${file}.yaml`);
    const parameters = Object.fromEntries(
      Object.keys(parseTemplate(bytes.toString("utf8")).Parameters ?? {}).map((name) => [name, ""]),
    );
    return templateResources(
      bytes,
      { ...parameters, ...templateParameterDefaults(bytes), Hosting: "ecs" },
      { account, region, partition: "aws" },
    ).filter((row) => row.type === "AWS::Events::Rule" && (row.targets.EventBusName ?? "default") === "default");
  });
  expect(foundationRules.length).toBeGreaterThan(0);
  const plan = fixture("ecs", foundationRules.length);
  const actRules = new Set(
    plan.acts.flatMap(({ id, stack, creation }) =>
      (creation ?? []).flatMap(({ logicalId, type, targets }) =>
        type === "AWS::Events::Rule" && (targets.EventBusName ?? "default") === "default"
          ? [`${stack ?? id}/${logicalId}`]
          : [],
      ),
    ),
  );
  expect(goSummaryLines(plan).join(" ").replace(/\s+/g, " ")).toContain(
    `${actRules.size + foundationRules.length} EventBridge rules use the default event bus`,
  );
});

it.each([false, true])("shows only customer trail log groups as existing changes (trail %s)", (trail) => {
  const logGroup = "/aws/cloudtrail/example";
  const plan = fixture("ecs");
  const hub = readFileSync("infra/cloudformation/wardensec-hub.yaml");
  const inputs = Object.fromEntries(
    Object.keys(parseTemplate(hub.toString("utf8")).Parameters ?? {}).map((name) => [name, ""]),
  );
  const acts = plan.acts.map((act) =>
    act.id === "A06"
      ? {
          ...act,
          creation: templateResources(
            hub,
            {
              ...inputs,
              ...templateParameterDefaults(hub),
              ...act.committed,
              Hosting: "ecs",
              TrailLogGroupInAccount: String(trail),
              TrailLogGroupName: logGroup,
            },
            { account, region, partition: "aws" },
          ),
        }
      : act,
  );
  const hubAct = acts.find(({ id }) => id === "A06");
  const catalogue = bindCatalogue(CatalogueFile.parse(ecsReleaseCatalogue), { account, region });
  const cardAct = catalogue.ok && catalogue.catalogue.acts.find(({ id }) => id === "A06");
  if (!hubAct?.creation || !cardAct) throw new Error("The hub plan and card are required");
  expect(hubAct.creation).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        logicalId: "DnsNxdomainFilter",
        targets: expect.objectContaining({ LogGroupName: "/wardensec/dns-queries" }),
      }),
    ]),
  );
  const card = renderCard({
    act: cardAct,
    total: acts.length,
    actor: "administrator",
    sessionNote: "",
    release: plan.release,
    capabilitiesSha256: null,
    actsSha256: null,
    creation: hubAct.creation,
  });
  const modifications = card.split("MODIFIES existing resources")[1]?.split(/\n\s*\n/)[0] ?? "";
  const changes =
    wholePlanLines({ ...plan, acts })
      .join("\n")
      .split("Changes to existing resources")[1] ?? "";
  expect(modifications.includes(logGroup)).toBe(trail);
  expect(changes.includes(logGroup)).toBe(trail);
  expect(modifications).not.toContain("/wardensec/dns-queries");
  expect(changes).not.toContain("/wardensec/dns-queries");
});

it("keeps release-store write access, trail delivery and reader designation on the compact approval screen", () => {
  const plan = fixture("ecs");
  const acts = plan.acts.map((act) => {
    if (act.id === "A02") return { ...act, derived: A02_DERIVED };
    if (act.id === "A06") return { ...act, committed: { ...act.committed, TrailLogGroupInAccount: "false" } };
    return act;
  });
  const approval = goSummaryLines({ ...plan, acts })
    .join(" ")
    .replace(/\s+/g, " ");
  expect(approval).toContain("Your install session can write the release store until step 1 seals it.");
  expect(approval).toContain("send a CloudTrail trail to a CloudWatch Logs group in this account and Region");
  expect(approval).not.toContain("new approved");
  expect(approval).toContain("Before removal, designate a reader for findings through account IAM.");
});

it("names the IAM user's installer trust and MFA age before approval", () => {
  const original = fixture("ecs");
  const principal = `arn:aws:iam::${account}:user/operator`;
  const acts = original.acts.map((act) =>
    act.id === "A02"
      ? {
          ...act,
          committed: {
            ...act.committed,
            "wardensec-base InstallerTrust": "iam-user-mfa",
            "wardensec-base InstallerPrincipals": principal,
            "wardensec-base InstallerMfaWindow": "3600",
          },
        }
      : act,
  );
  expect(
    goSummaryLines({ ...original, acts })
      .join(" ")
      .replace(/\s+/g, " "),
  ).toContain(`only ${principal} can assume Wardensec-Installer within 60 minutes of MFA`);
});

it("describes the A10 hosted zone from the approved DNS answer", () => {
  const original = fixture("ecs");
  for (const [WhereDnsLives, ExistingZoneId, words] of [
    ["elsewhere", "", "Route 53 zone for security.example.com, created by the foundation stack"],
    ["route53-here", "ZEXAMPLE", "existing Route 53 zone ZEXAMPLE (security.example.com)"],
  ] as const) {
    const acts = original.acts.map((act) => {
      if (act.id === "A08") return { ...act, committed: { ...act.committed, WhereDnsLives, ExistingZoneId } };
      if (act.id !== "A10") return act;
      return {
        ...act,
        creation: [
          {
            logicalId: "ConsoleAlias",
            type: "AWS::Route53::RecordSet",
            retains: false,
            targets: { HostedZoneId: JSON.stringify({ Ref: "ZoneId" }) },
          },
        ],
      };
    });
    expect(
      wholePlanLines({ ...original, acts })
        .join(" ")
        .replace(/\s+/g, " "),
    ).toContain(words);
  }
});

it("explains what gets deployed in each forwarding Region and what the events cost", () => {
  const normal = goSummaryLines(fixture("ecs"), { columns: 80 }).join(" ").replace(/\s+/g, " ");
  expect(normal).toContain("16 Regions, 1 stack and 3 EventBridge rules per Region.");
  expect(normal).toContain("$1.00 per million events");
});

it("discloses the inactive flow log sensor without showing it as enabled", () => {
  const base = fixture("ecs");
  const plan = {
    ...base,
    acts: base.acts.map((step) =>
      step.id === "A06" ? { ...step, committed: { ...step.committed, FlowLogsSensor: "on", FlowLogBucket: "" } } : step,
    ),
  };
  const shown = wholePlanLines(plan, { file: true }).join(" ").replace(/\s+/g, " ");
  expect(shown).toContain("FlowLogsSensor = (inactive) on");
  expect(shown).not.toContain("FlowLogsSensor = on");
});

// A-ALERTS: the approval says, before it is given, each AWS mail the person must confirm and when.
it.each(["ecs", "eks"] as const)(
  "%s discloses every alert confirmation before approval: topic, Region and address",
  (hosting) => {
    const plan = fixture(hosting);
    const approval = goSummaryLines(plan, { columns: 80, management: true });
    const preview = wholePlanLines(plan, { facts: { columns: 80, management: true } });
    const full = wholePlanLines(plan, { file: true });
    for (const screen of [preview, full]) {
      const text = screen.join("\n");
      expect(text).toContain("Your part: confirm 3 AWS subscription mails before Warden starts:");
      expect(text).toContain(`  wardensec-pager (${region}): owner@example.com`);
      expect(text).toContain(`  wardensec-notice (${region}): owner@example.com`);
      expect(text).toContain("  wardensec-pager-global (us-east-1): owner@example.com");
      expect(text).toContain("  Choose Confirm subscription in each mail; the run waits up to 30 min.");
      expect(text).toContain("  For unsubscribe protection: warden alerts confirm --url-file <file>");
    }
    // The approval screen's budget: one line per address, every topic and Region named, before the prompt is answered.
    const shown = approval.join("\n");
    expect(shown).toContain("Your part: confirm 3 AWS mails before Warden starts (it waits up to 30 min):");
    expect(shown).toContain(`  pager, notice, pager-global (${region}): owner@example.com`);
  },
);

it.each(["ecs", "eks"] as const)("names both license states on %s approval", (hosting) => {
  const plan = fixture(hosting);
  const present = goSummaryLines({ ...plan, setup_license: { key: "setup/license", sha256: "b".repeat(64) } });
  expect(present.join(" ")).toContain("License: sealed");
  expect(goSummaryLines(plan).join(" ")).toContain("License: none (Watch needs none)");
});
it.each(["watch", "defend"] as const)("shows the exact nonuniform sealed digest prefix for %s", (product) => {
  const plan = fixture("ecs");
  const sha256 = "0123456789ab".concat("cdef0123456789".repeat(4)).slice(0, 64);
  expect(sha256).toHaveLength(64);
  const sealed = {
    ...plan,
    setup_license: { key: "setup/license", sha256 },
    acts: plan.acts.map((act) =>
      act.id === "A02" ? { ...act, committed: { ...act.committed, "wardensec-base DefendProduct": product } } : act,
    ),
  };
  for (const lines of [goSummaryLines(sealed), wholePlanLines(sealed)]) {
    expect(lines.join(" "), product).toContain("sha256 0123456789ab");
  }
  for (const lines of [goSummaryLines(plan), wholePlanLines(plan)]) {
    expect(lines.join(" "), product).not.toContain("sha256 0123456789ab");
    expect(lines.join(" "), product).toContain("License: none (Watch needs none)");
  }
});

it("shows the later license route without a Defend command for unlicensed Watch", () => {
  const text = goSummaryLines(fixture("ecs")).join(" ").replace(/\s+/g, " ");
  expect(text).toContain("Add one later in Settings › License.");
  expect(text).not.toMatch(/warden base-update|warden defend on/);
});

it.each(["watch", "defend"] as const)(
  "shows the later Defend route only when a sealed %s license needs it",
  (product) => {
    const plan = fixture("ecs");
    const sealed = {
      ...plan,
      setup_license: { key: "setup/license", sha256: "b".repeat(64) },
      acts: plan.acts.map((act) =>
        act.id === "A02" ? { ...act, committed: { ...act.committed, "wardensec-base DefendProduct": product } } : act,
      ),
    };
    const command = `warden base-update --to ${plan.release} --license warden.license`;
    for (const lines of [goSummaryLines(sealed), wholePlanLines(sealed)]) {
      const text = lines.join(" ").replace(/\s+/g, " ");
      expect(text).toContain("License: sealed");
      if (product === "watch") {
        expect(text).toContain(command);
        expect(text).toContain("Settings › License › Add license. For Defend, approver runs `warden defend on`.");
      } else {
        expect(text).not.toContain(command);
      }
    }
  },
);

it("discloses both preapproved users, the MFA requirement and ECS capacity before approval", () => {
  const original = fixture("ecs");
  const one = `arn:aws:iam::${account}:user/first`;
  const two = `arn:aws:iam::${account}:user/second`;
  const acts = original.acts.map((act) => ({
    ...act,
    committed: {
      ...act.committed,
      FootprintSize: "small",
      "wardensec-base InstallerTrust": "iam-user-mfa",
      "wardensec-base InstallerPrincipals": [one, two].join(","),
      "wardensec-base InstallerMfaWindow": "900",
      "wardensec-base OperatorRoles": "create",
    },
  }));
  const words = goSummaryLines({ ...original, acts })
    .join(" ")
    .replace(/\s+/g, " ");
  expect(words).toContain(`only ${one} and ${two} can assume Wardensec-Installer within 15 minutes of MFA`);
  expect(words).toContain("Both users need permission to assume the role.");
  expect(words).toContain("The new operator roles also trust both users with MFA.");
  expect(words).toContain("To take over, use your own fresh MFA session");
  expect(words).toContain("Setup cannot verify permission to assume the role");
  expect(words).toContain("ECS capacity: small");
});

it.each(["ecs", "eks"] as const)(
  "discloses both ACM validation CNAME records in the existing zone on %s",
  (hosting) => {
    const original = fixture(hosting);
    const plan = {
      ...original,
      acts: original.acts.map((act) =>
        act.id === "A09" ? { ...act, committed: { ...act.committed, whereDnsLives: "route53-here" } } : act,
      ),
    };
    for (const lines of [
      renderApprovalScreen(plan, hosting),
      wholePlanLines(plan),
      wholePlanLines(plan, { file: true }),
    ]) {
      expect(lines.join(" ").replace(/\s+/g, " ")).toContain(
        "ACM writes two validation CNAME records in your existing Route 53 zone for console.security.example.com and sign.security.example.com.",
      );
    }
    expect(wholePlanLines(original, { file: true }).join(" ")).not.toContain("ACM writes two");
  },
);
