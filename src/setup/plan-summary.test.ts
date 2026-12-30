import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { whySentence } from "../footprint/why.js";
import { ecsReleaseCatalogue } from "./__fixtures__/ecs-catalogue.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { shadowZoneAdvice } from "./address.js";
import { Answers } from "./answers.js";
import { regionalAuditIntent } from "./audit-regions.js";
import { BOOTSTRAP_STACKS } from "./bootstrap/door.js";
import { renderCard } from "./card.js";
import { bindCatalogue, CatalogueFile } from "./catalogue.js";
import { type EarlierRetainedRead, priceEarlierResource } from "./earlier-retained.js";
import { buildWholePlan, GO_UNDONE_WORDS, goSummaryLines, showGoPlan, wholePlanLines, wholePlanSha256 } from "./go.js";
import { A02_DERIVED } from "./go-commits.js";
import type { SummaryFacts } from "./go-summary.js";
import { catalogueFor, type HostingKind } from "./hosting-view.js";
import { readLogPolicyQuota } from "./log-policy.js";
import { approvalAdvice, approvalScreens, renderApprovalScreen } from "./plan-summary.js";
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

it.each(["ecs", "eks"] as const)("keeps the %s approval on one screen however much there is to check", (hosting) => {
  const plan = fixture(hosting);
  const zones = Array.from({ length: 40 }, (_, n) => `example.com (ZPRIVATE${n})`);
  const named = (n: number) => ({
    brief: `Private DNS may hide the console's names: ${zones.slice(0, n).join(", ")}.`,
    short: `Private DNS may hide the console's names (${n} zones).`,
    sentence: "how to check",
  });
  const said = (advice: readonly { brief: string; short?: string; sentence: string }[]) =>
    renderApprovalScreen(plan, hosting, {
      facts: { columns: 80, management: true },
      filePath: "plan.txt",
      window: "If you approve now, you can continue this plan until 2026-01-01T00:00:00.000Z.",
      advice,
    });
  const kept = said([]).filter((line) => /^(What cannot| {2}- |Approve: type|AWS account|Cost |Kept after)/.test(line));
  expect(kept.length).toBeGreaterThanOrEqual(6);
  for (const n of [3, 40]) {
    const screen = said([named(n), named(n)]);
    expect(screen.length, screen.join("\n")).toBeLessThanOrEqual(50);
    expect(screen.join(" ")).toContain("Check before you approve (see the full plan) · Private DNS");
    // Reference rows give way, never what cannot be undone, the cost or what stays.
    expect(screen).toEqual(expect.arrayContaining(kept));
  }
});

/** State buckets earlier installs kept, as the plan reads and prices them. */
const earlierBuckets = (n: number): EarlierRetainedRead => ({
  region,
  items: Array.from({ length: n }, (_, i) => {
    const installId = `old2345${"abcdefgh"[i]}`;
    const arn = `arn:aws:s3:::wardensec-state-${account}-${installId}`;
    const lock = "locked until 2036-01-01T00:00:00.000Z";
    return { arn, installId, matchedTags: ["wardensec:install"], ...priceEarlierResource(arn, region), lock };
  }),
});
const privateDns = () => {
  const zone = { id: "Z0PRIVATE000001", name: "security.example.com", privateZone: true, nameservers: [] };
  return approvalAdvice([
    { id: "PRIVATE_ZONE_SHADOW", status: "warn", ...shadowZoneAdvice("security.example.com", [zone]) },
  ]);
};

/** The rows an 80-column terminal draws, a word wider than the screen running on. */
const drawn = (lines: readonly string[]) => lines.reduce((n, line) => n + Math.max(1, Math.ceil(line.length / 80)), 0);

/** What go shows, and the plan it saves beside it. */
async function shownPlan(
  plan: ReturnType<typeof fixture>,
  facts: SummaryFacts,
  { advice = privateDns(), hostDir = "/plan" }: { advice?: ReturnType<typeof approvalAdvice>; hostDir?: string } = {},
) {
  const written: string[] = [];
  const files = {
    exists: () => false,
    mkdir: () => undefined,
    write: (_path: string, text: string) => void written.push(text),
    rename: () => undefined,
  };
  const out: string[] = [];
  await showGoPlan(
    { files, stdout: (text: string) => void out.push(text) } as unknown as Parameters<typeof showGoPlan>[0],
    { full: false, verbose: false } as Parameters<typeof showGoPlan>[1],
    plan,
    { facts },
    {
      dir: "/plan",
      hostDir,
      short: "0123abcd",
      terminal: true,
      approvalEnd: Date.parse("2026-01-01T00:00:00Z"),
      advice,
      diagnostics: [],
    },
  );
  return { saved: written.join("\n").replace(/\s+/g, " "), out: out.join("") };
}

describe.each(["ecs", "eks"] as const)("a %s reinstall beside what earlier installs kept", (hosting) => {
  const facts = (n: number) => ({ columns: 80, management: true, earlierRetained: earlierBuckets(n) });
  const window = "If you approve now, you can continue this plan until 2026-01-01T00:00:00.000Z.";
  const filePath = "/data/warden/setup/wardensec-us-east-1/plan-0123abcd.txt";

  it.each([1, 6])("approves on one 80-column screen with %s kept state bucket(s) and the DNS warning", (n) => {
    const view = { facts: facts(n), filePath, window, advice: privateDns() };
    const plan = fixture(hosting);
    const shown = renderApprovalScreen(plan, hosting, view);
    const text = shown.join(" ").replace(/\s+/g, " ");
    expect(shown.length, shown.join("\n")).toBeLessThanOrEqual(50);
    expect(Math.max(...shown.map((line) => line.length))).toBeLessThanOrEqual(80);
    expect(text).toContain("Check before you approve (see the full plan) · Private DNS may hide the console's names");
    expect(text).toContain(
      `Earlier installation resources: ${n} still ${n === 1 ? "stands" : "stand"}, no fixed monthly charge plus usage. Names, prices and locks are in the full plan.`,
    );
    expect(text).toContain(window);
    // The form a plan falls back to when nothing fuller fits keeps the same budget and still says what to check.
    const last = approvalScreens(plan, hosting, view).at(-1) ?? [];
    expect(last.length, last.join("\n")).toBeLessThanOrEqual(50);
    expect(last.join(" ").replace(/\s+/g, " ")).toContain(
      "Check before you approve (see the full plan) · private DNS.",
    );
    expect(last.join(" ")).not.toMatch(/\d+ warnings?\./);
  });

  const at = Date.parse("2026-01-01T00:00:00Z");
  const checkpoints = Array.from({ length: 12 }, () => 600_000);
  const partly = (): EarlierRetainedRead => {
    const read = earlierBuckets(6);
    const items = read.items.map((item, i) =>
      i < 2 ? item : { ...item, usd_month: null, priceLine: "cost not known", stateUnread: true as const },
    );
    return { ...read, items, unread: "tag:GetResources failed (us-east-2: AccessDenied)" };
  };
  const mfa = { mode: "iam_user_mfa", checkpoints, renewalMs: 900_000, expiry: at + 600_000, now: at } as const;
  const role = { ...mfa, mode: "role", renewalMs: 3_600_000 } as unknown as typeof mfa;
  const user = (name: string) => `arn:aws:iam::${account}:user/${name}`;
  /** The plan with every row it can add: two install users, a license, a trail or none, and a signing address range. */
  const crowded = (whereDnsLives: "elsewhere" | "route53-here", trailGroup?: string) => {
    const plan = fixture(hosting);
    const by: Record<string, object> = {
      A02: {
        "wardensec-base DefendProduct": "watch",
        "wardensec-base InstallerTrust": "iam-user-mfa",
        "wardensec-base InstallerPrincipals": [user("first"), user("second")].join(","),
        "wardensec-base InstallerMfaWindow": "900",
        "wardensec-base OperatorRoles": "create",
        "wardensec-gate S3PrefixListId": "pl-63a5400a",
        "wardensec-gate BootstrapObjectUIDs": "Namespace/wardensec=0f8fad5b",
      },
      A05e: { ZoneA: "us-east-1a", ZoneB: "us-east-1b" },
      A06: { TrailLogGroupName: trailGroup ?? "none", TrailLogGroupInAccount: trailGroup ? "true" : "false" },
      A09: { whereDnsLives },
      A10: { SignerIngressCidrs: "203.0.113.0/24", AlertEmail: "security-alerts@example.com" },
    };
    return {
      ...plan,
      setup_license: { sha256: "b".repeat(64) } as NonNullable<typeof plan.setup_license>,
      acts: plan.acts.map((act) => ({
        ...act,
        committed: { ...act.committed, ...by[act.id] },
        ...(act.id !== "A06" || trailGroup === undefined
          ? {}
          : {
              creation: [
                ...(act.creation ?? []),
                ...["wardensec-trail-changes", "wardensec-key-changes"].map((FilterName) => ({
                  logicalId: FilterName,
                  type: "AWS::Logs::MetricFilter",
                  targets: { LogGroupName: trailGroup, FilterName },
                })),
              ] as NonNullable<typeof act.creation>,
            }),
      })),
    };
  };

  it.each([
    ["an MFA user's codes", mfa, "12 MFA codes of 15 min each"],
    ["a role's sign-ins", role, "yours ends 00:10 UTC, then setup pauses"],
  ] as const)(
    "fits one 80-column screen with a partial search, the DNS warning and %s",
    async (_name, sessionWork, renewal) => {
      const trail = "aws-cloudtrail-logs-123456789012-organization-security-audit";
      const screens = [
        fixture(hosting),
        crowded("elsewhere"),
        crowded("route53-here"),
        crowded("elsewhere", trail),
      ].map((plan) => {
        const view = {
          facts: {
            ...facts(0),
            earlierRetained: partly(),
            mfaWindowMinutes: 15,
            analyzerPrincipals: { roles: 1200, users: 340 },
            sessionWork,
          },
          filePath,
          window,
          advice: privateDns(),
        };
        return {
          plan,
          facts: view.facts,
          forms: [renderApprovalScreen(plan, hosting, view), approvalScreens(plan, hosting, view).at(-1) ?? []],
        };
      });
      for (const { forms } of screens)
        for (const lines of forms) {
          expect(lines.length, lines.join("\n")).toBeLessThanOrEqual(50);
          expect(Math.max(...lines.map((line) => line.length))).toBeLessThanOrEqual(80);
        }
      for (const { plan, facts: known, forms } of screens) {
        // What a person must know before approving is on the screen in its shortest form too.
        for (const said of forms.map((lines) => lines.join(" ").replace(/\s+/g, " "))) {
          for (const fact of [
            "What cannot be undone · The release and installer stacks can only ever be updated or deleted through Warden's deploy role.",
            "Findings stay locked for 30 days. You pay. No one can shorten the lock.",
            "AuthorityBucket keeps signed records under Object Lock for ten years",
            "No organization policy can guard Warden here.",
            "After first signature, changing the signing address voids all decisions.",
            "Approve: type ",
            "Check before you approve (see the full plan) · private DNS.",
            "to the internet behind sign-in (0.0.0.0/0)",
            "Cost · about $",
            "2 still stand, no fixed monthly charge plus usage; 4 could not be checked",
            "did not finish",
            "Kept after warden uninstall: ",
            renewal,
            window,
            `Full plan: ${filePath}`,
          ])
            expect(said).toContain(fact);
        }
        if (!("setup_license" in plan)) continue;
        // The two people are named on the screen. What they do to hand over, and later prices, are in the saved plan.
        for (const lines of forms)
          expect(lines.join(" ").replace(/\s+/g, " ")).toContain(
            `Installer trusts only ${user("first")} and ${user("second")} within 15 minutes of MFA, as do the new operator roles.`,
          );
        const { saved } = await shownPlan(plan, known);
        for (const detail of [
          "To take over, use your own fresh MFA session",
          "1 GiB for 10 years costs",
          "warden defend on",
          "min needs a live AWS sign-in",
          ...(plan.acts.some((act) => act.committed.whereDnsLives === "route53-here")
            ? ["CNAME records in your existing Route 53 zone for console.security.example.com and sign."]
            : []),
        ])
          expect(saved).toContain(detail);
      }
    },
  );

  // The longest zone the console's certificate allows, and addresses the template takes.
  const longZone = "identity-security.platform-operation.eu.example-corp.com";
  const contacts = [
    "platform-security-operations-lead@identity-security.example-corp.com",
    "platform-security-incident-response-oncall@identity-security.example-corp.com",
    "platform-security-compliance-notices@identity-security.example-corp.com",
  ] as const;
  const longest = ["owner", "alert", "notice"].map(
    (who) => `${who.padEnd(64, "-security")}@${`${"a".repeat(60)}.`.repeat(2)}${"b".repeat(60)}.example`,
  );

  const trail = "aws-cloudtrail-logs-123456789012-organization-security-audit";
  const withNames = (plan: ReturnType<typeof fixture>, zone: string, mails: readonly string[]) => {
    const [owner = "", alert = "", notice = ""] = mails;
    return {
      ...plan,
      acts: plan.acts.map((act) => ({
        ...act,
        committed: {
          ...Object.fromEntries(
            Object.entries(act.committed).map(([key, value]) => [
              key,
              /PagerEmail|PagerEndpoint|AlertEmail/.test(key)
                ? alert
                : value.replaceAll("security.example.com", zone).replaceAll("owner@example.com", owner),
            ]),
          ),
          ...(act.id === "A06" ? { NoticeEmail: notice } : {}),
        },
      })),
    };
  };

  it.each([
    ["long names", longZone, contacts],
    ["the longest names", `${"a".repeat(48)}.example`, longest],
  ] as const)("fits one 80-column screen with %s, which the saved plan has whole", async (_name, zone, mails) => {
    expect(zone.length).toBe(56);
    const [owner = "", alert = "", notice = ""] = mails;
    for (const sessionWork of [mfa, role])
      for (const plan of [crowded("elsewhere"), crowded("route53-here"), crowded("elsewhere", trail)]) {
        const withNotice = withNames(plan, zone, mails);
        const known = {
          ...facts(0),
          earlierRetained: partly(),
          mfaWindowMinutes: 15,
          analyzerPrincipals: { roles: 1200, users: 340 },
          sessionWork,
        };
        const view = { facts: known, filePath, window, advice: privateDns() };
        // Without the cut the shortest form is too long: this is the plan the bound is for.
        const uncut = approvalScreens(withNotice, hosting, view).at(-1) ?? [];
        expect(drawn(uncut)).toBeGreaterThan(50);
        const shown = renderApprovalScreen(withNotice, hosting, view);
        expect(drawn(shown), shown.join("\n")).toBeLessThanOrEqual(50);
        const text = shown.join(" ").replace(/\s+/g, " ");
        for (const said of [
          `Full plan: ${filePath}`,
          "First approver: ",
          "Your part: confirm 4 AWS mails",
          "What cannot be undone · ",
          "Cost · about $",
          "$1.00 per million events",
          window,
        ])
          expect(text).toContain(said);
        // Names are cut only where they have to be, and the screen says so. The three addresses stay three on it,
        // however alike the cut leaves them.
        const people = [...text.matchAll(/\(us-east-1\): (\S+)/g)].map(([, address]) => address);
        expect(new Set(people).size).toBe(3);
        const [names, ...note] = text.split("Names cut with … are whole in the full plan.");
        expect(note).toHaveLength(names?.includes("…") ? 1 : 0);
        if (zone !== longZone) expect(note).toHaveLength(1);
        if (note.length === 0) for (const whole of [zone, ...mails]) expect(text).toContain(whole);
        const { saved, out } = await shownPlan(withNotice, known);
        expect(drawn(out.trimEnd().split("\n"))).toBeLessThanOrEqual(50);
        for (const whole of [`console.${zone}`, `sign.${zone}`, owner, alert, notice, user("first"), user("second")])
          expect(saved).toContain(whole);
        expect(saved).not.toContain("…");
      }
  });

  const threeWarnings = () => {
    const subnets = "2 of the 3 subnets for Warden's nodes have fewer than 16 free addresses.";
    const apis = "What the cluster serves for External Secrets v1 was not read.";
    return [
      ...privateDns(),
      ...approvalAdvice([
        { id: "SUBNET_ADDRESSES_LOW", status: "posture", sentence: subnets },
        { id: "CLUSTER_APIS", status: "unread", sentence: apis, brief: "Kubernetes APIs were not read." },
      ]),
    ];
  };
  const file = "plan-0123abcd.txt";
  const longDir = `/${"operations/".repeat(9)}`.slice(0, 99 - file.length);
  const organization = (plan: ReturnType<typeof fixture>) => ({
    ...plan,
    watch_scope: "organization" as const,
    regional_audit: {
      ...(plan.regional_audit as NonNullable<typeof plan.regional_audit>),
      opted_out: ["af-south-1", "ap-east-1"],
    },
  });

  it.each([
    ["three warnings", "/plan", threeWarnings, false],
    ["a 100-character plan path", longDir, privateDns, false],
    ["three warnings, that path and the longest names", longDir, threeWarnings, true],
  ] as const)("prints one 80-column screen in all with %s", async (_name, hostDir, advice, long) => {
    const path = `${hostDir}/${file}`;
    if (hostDir === longDir) expect(path).toHaveLength(100);
    const zone = `${"a".repeat(48)}.example`;
    const known = { ...facts(0), earlierRetained: partly(), mfaWindowMinutes: 15, sessionWork: mfa };
    const counts = { analyzerPrincipals: { roles: 1200, users: 340 }, logPoliciesAfterInstall: 9 };
    const plans = [fixture(hosting), crowded("elsewhere"), crowded("route53-here"), crowded("elsewhere", trail)];
    for (const given of [...plans, ...plans.map(organization)])
      for (const seen of [facts(0), known, { ...known, ...counts, sessionWork: role }]) {
        const plan = long ? withNames(given, zone, longest) : given;
        const { saved, out } = await shownPlan(plan, seen, { advice: advice(), hostDir });
        const lines = out.replace(/\n$/, "").split("\n");
        expect.soft(drawn(lines), out).toBeLessThanOrEqual(50);
        const text = lines.join(" ").replace(/\s+/g, " ");
        for (const said of ["What cannot be undone · ", "Approve: type 0123abcd", "Cost · ", "private DNS", window])
          expect.soft(text.toLowerCase()).toContain(said.toLowerCase());
        // Every check is named, and a path the screen cuts still says how to read the plan and which file it is.
        if (advice === threeWarnings)
          expect.soft(text).toMatch(/private DNS, free subnet addresses, cluster API access|APIs were not read/);
        const place = lines.find((line) => line.startsWith("Full plan:")) ?? "";
        if (place.includes("…"))
          expect.soft(place).toMatch(/^Full plan: \/operations\/.*…\/plan-0123abcd\.txt \(--full shows it here\)$/);
        else expect.soft(text).toContain(`Full plan: ${path}`);
        for (const { sentence } of advice()) expect(saved).toContain(sentence);
        if (long) for (const whole of [`console.${zone}`, `sign.${zone}`, ...longest]) expect(saved).toContain(whole);
        if (given.watch_scope === "organization") {
          expect(text).toContain("Watching the organization: ");
          expect(text).toContain("No live detection in ");
          expect(saved).toContain("No live detection in af-south-1, ap-east-1");
          expect(saved).toContain("this install cannot be upgraded in place");
        }
        // Rows the shortest screen leaves out are in the saved plan, which cuts nothing.
        for (const row of ["MiB", "shares six permissions policies", "Remove Warden later: `warden uninstall`."])
          expect.soft(saved).toContain(row);
        expect(saved).not.toContain("…");
      }
  });

  it("saves in full what any form of the screen shortens or leaves out", async () => {
    const known = { ...facts(0), earlierRetained: partly(), mfaWindowMinutes: 15, sessionWork: mfa };
    for (const plan of [fixture(hosting), crowded("elsewhere"), crowded("route53-here")]) {
      const { saved, out } = await shownPlan(plan, known);
      const shortest = approvalScreens(plan, hosting, { facts: known, filePath, window, advice: privateDns() }).at(-1);
      const screen = ("setup_license" in plan ? out : (shortest ?? []).join(" ")).replace(/\s+/g, " ");
      expect(screen).toContain("16 Regions, 1 stack each, $1.00 per million events plus usage.");
      expect(screen).not.toContain("Event delivery:");
      for (const detail of [
        "Regional forwarding: 16 Regions, 1 stack and 3 EventBridge rules per Region.",
        "Event delivery: $1.00 per million events, plus transfer, queue and storage usage.",
        "AWS list prices, us-east-1, schedule generated",
        "AWS MFA session: 15 minutes.",
        "HubTrailStackSetAdmin matches read-only sts:AssumeRole",
        "Warden's deploy role shares six permissions policies across stack steps for up to 60 minutes.",
        plan.acts.some((act) => act.committed.whereDnsLives === "route53-here")
          ? "ACM writes two validation CNAME records in your existing Route 53 zone"
          : "setup assigns four NS records for security.example.com (TTL 300s); add once at your external DNS.",
      ])
        expect(saved).toContain(detail);
    }
  });

  it("keeps each kept bucket, its price and its lock in the saved plan", async () => {
    const { saved, out } = await shownPlan(fixture(hosting), facts(6));
    for (const { arn, priceLine, lock } of earlierBuckets(6).items) {
      expect(saved).toContain(arn);
      expect(saved).toContain(priceLine.replace(/\s+/g, " "));
      expect(saved).toContain(`Object Lock: ${lock}`);
    }
    expect(saved).toContain("look up each covered name from such a network");
    expect(out.trimEnd().split("\n").length).toBeLessThanOrEqual(50);
  });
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
