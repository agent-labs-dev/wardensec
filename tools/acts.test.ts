import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { type FoldState, fold } from "../src/authority/kernel/fold.js";
import { a17ReadbackRecord, type HoldMode } from "../src/authority/kernel/genesiscarry.js";
import type { Json } from "../src/authority/kernel/strictjson.js";
import { parseArgv } from "../src/cli/args.js";
import { drillPath, installDrillLines } from "../src/defend/drill.js";
import type { WhoCanChange } from "../src/defend/who-can-change.js";
import { PRICES } from "../src/footprint/list-prices.js";
import { AwsCallError } from "../src/install/aws-call.js";
import type { ReadOnlyAws } from "../src/install/checks/types.js";
import { INSTALL_ROWS, RELEASE_FILES } from "../src/install/contract.js";
import {
  type A17Reads,
  a17Walk,
  accountPrincipals,
  BUILT_IN_ROOT_SHA256,
  launcherRoots,
  NO_DEFEND_LICENCE,
  READBACK_QUESTION,
  READBACK_SERVICE_UNREACHED,
  READBACK_SETTLE_MS,
  SUPERSEDED_BY_DISABLE,
  SUPERSEDED_BY_ENABLE,
  setupA17Writes,
} from "../src/setup/a17-walk.js";
import {
  type Act,
  BOOTSTRAP_ROW,
  EDGE_PROTECTION_ROW,
  GATE_HUB_ROW,
  PREFLIGHT_ROW,
  regionCost,
  SETUP_ROW,
  STOCK_ROW,
} from "../src/setup/act.js";
import { ACT, ACT_RECORD, catalogueId } from "../src/setup/act-record.js";
import { Answers } from "../src/setup/answers.js";
import type { SetupAws } from "../src/setup/aws.js";
import { bindCatalogue, CatalogueFile } from "../src/setup/catalogue.js";
import { type ChangeRow, gateChanges } from "../src/setup/changeset.js";
import { isPlannedSigned, isSignedKeyFor, plannedSignedKey, plannedSignedSha256 } from "../src/setup/code-signing.js";
import {
  type A17Enable,
  type A17Input,
  a17Decide,
  dollarLine,
  drillPlan,
  enableFromGenesis,
  genesisReadbackStep,
  keysetVerdict,
  ORGANISATION_HOLD_REFUSED,
} from "../src/setup/defend-act.js";
import { ORGANIZATION_NONE, resolveSources } from "../src/setup/resolve.js";
import type { SignedVerifierAt, SignerToSign } from "../src/setup/resolve-defend.js";
import { parameterProvenance, parametersFor, sourcesFor, unreadBlocking } from "../src/setup/walk.js";
import {
  DAY,
  HOUR,
  type Key,
  keeperId,
  ACCOUNT as LEDGER_ACCOUNT,
  Ledger,
  newKey,
} from "../src/testing/authority-ledger.js";
import { defendTestLicense } from "../src/testing/license-keys.js";
import { A06b } from "./acts/a06b.js";
import { A17 } from "./acts/a17.js";
import { EDGE_DEFAULTED } from "./acts/defaulted.js";
import { pricingTemplate, quotedRows } from "./acts/pricing.js";
import {
  ACT_SPECS,
  type ActSpec,
  actsSha256,
  buildCatalogue,
  type Catalogue,
  capabilitiesFor,
  catalogueIssues,
  conditionalResources,
  disclosureFor,
  releaseFileFor,
} from "./acts.js";
import { parseTemplate } from "./cfn.js";
import { PLAN_TEMPLATES, PlanError, planFor, planSet, ROOT } from "./plan.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../src/authority/kernel/data/license-keys.json", async () =>
  (await import("../src/testing/license-keys.js")).testLicenseKeyModule(),
);

// The gate src/setup/act.ts promised and did not have: a resource type that appears in a published template with no
// sentence on any act fails the build. Everything else here holds the authored half — ids, order, rows, ordering
// edges — to the shape the engine and the walk depend on.

const catalogue = buildCatalogue({ release: "v0.0.0-test" });

// A deep, mutable copy: every assertion below is "break one thing and see the gate name it", and the shipped type
// is readonly all the way down precisely so that nothing but a test can do this.
type Mutable = { v: number; release: string; sha256: string; acts: Record<string, unknown>[] };

function broken(mutate: (c: Mutable) => void): Catalogue {
  const copy = JSON.parse(JSON.stringify(catalogue)) as Mutable;
  mutate(copy);
  return copy as unknown as Catalogue;
}

// Every case here builds the whole act catalogue against the templates, a second or more each on a quiet machine.
// Beside the rest of the suite that crosses the default five seconds, and a different case times out on each run.
vi.setConfig({ testTimeout: 30_000 });

it("quotes no AI resources for an installed hub even with an earlier model grant", () => {
  const rows = quotedRows("hub", pricingTemplate(ROOT, "hub"), {
    AgentModelArns: "prior",
    AgentRoutedModelArns: "prior",
  });
  for (const id of ["BedrockRuntimeEndpoint", "AgentInvokeBoundary", "AgentInvokeRole"]) {
    expect(
      rows.some((r) => r.name === id),
      id,
    ).toBe(false);
  }
});

describe("the step catalog", () => {
  it("predicts an Add for a resource whose effect is to modify something the operator owns", () => {
    // A change row is the prediction the change-set gate holds CloudFormation to, so it speaks CloudFormation's
    // vocabulary: a resource the template declares is an Add when the stack is created, whatever that resource then
    // does to the estate. The human-facing "this changes what you already have" list is a different statement about
    // the same resource, and the two were one list — so every resource carrying a modifies note was predicted as a
    // Modify, and no stack that alters anything could be created at all. The hub's first launch stopped on "Add
    // PodIdentityAssociation: the card said Modify", against a change set that was exactly right. The console
    // endpoint's rule and records now carry the same rule.
    const hub = catalogue.acts.find((a) => a.title === "The console endpoint");
    expect(hub?.disclosure.modifies.length ?? 0).toBeGreaterThan(0);
    expect(hub?.disclosure.changes.every((c) => c.action === "Add")).toBe(true);
    // And every resource that has a modifies sentence is still predicted, by logical id, rather than dropped.
    for (const m of hub?.disclosure.modifies ?? []) {
      expect(hub?.disclosure.changes.map((c) => c.logicalId)).toContain(m.logicalId);
    }
  });

  // The act that removed the setup plane (A16b) is retired with it. The rule it proved stays: an act whose own fixed
  // value switches a condition off declares a Remove for each resource behind it, with a sentence, or fails the build.
  // Rebuilt on a synthetic act over the real edge template: fixing PagerTopicArn turns OwnTopic off.
  it("declares a Remove for every resource the step's own fixed value takes away", () => {
    const template = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-edge.yaml"), "utf8"));
    // A copy in which PagerTopicArn has a default, as a parameter an act may pin must: a condition over a parameter
    // with no default is one the catalogue cannot evaluate, and is left alone.
    (
      (template.Parameters as Record<string, Record<string, unknown>>).PagerTopicArn as Record<string, unknown>
    ).Default = "";
    const plan = planFor("edge");
    const stack = {
      nameKey: "edge" as const,
      template: "edge" as const,
      region: "session" as const,
      parameters: [],
      fixed: { PagerTopicArn: "arn:aws:sns:eu-central-1:111122223333:wardensec-pager" },
    };
    const { removed } = conditionalResources(template, stack);
    expect([...removed].sort()).toEqual(["EdgeTopic", "EdgeTopicPolicy"]);
    // Without a sentence for each, the card would name a logical id and say nothing about what goes.
    expect(() => disclosureFor(plan, template, stack)).toThrow(PlanError);
    const meta = ((template.Metadata as Record<string, unknown>).Wardensec as { Plan: Record<string, unknown> }).Plan;
    meta.removes = [
      { resource: "EdgeTopic", what: "the stack's own alert topic; alerts go to the hub's pager instead." },
      { resource: "EdgeTopicPolicy", what: "the statement that let EventBridge publish to that topic." },
    ];
    const disclosure = disclosureFor(plan, template, stack);
    const removes = disclosure.changes.filter((c) => c.action === "Remove").map((c) => c.logicalId);
    expect(removes.sort()).toEqual(["EdgeTopic", "EdgeTopicPolicy"]);
    for (const id of removes) {
      expect(
        disclosure.changes.some((c) => c.logicalId === id && c.action === "Add"),
        id,
      ).toBe(false);
      expect(
        disclosure.creates.some((c) => c.logicalId === id),
        id,
      ).toBe(false);
    }
    expect(disclosure.removes.map((r) => r.sentence.trim()).every((s) => s !== "")).toBe(true);

    // The act that creates the front door pins nothing, and with the setup plane gone it removes nothing either.
    const front = catalogue.acts.find((a) => a.id === "A10");
    expect(front?.stack?.fixed).toBeUndefined();
    expect(front?.disclosure.changes.some((c) => c.action !== "Add")).toBe(false);
    expect(front?.disclosure.removes).toEqual([]);
  });

  it("leaves a condition this step does not decide alone, and names no resource AWS would not report", () => {
    // The carve-out that makes the rule safe. A catalogue is built before anybody has answered a question, so a
    // condition reading a parameter the act sources from an answer has no value here: the edge template's
    // OwnTopicWithEmail is false under its own empty defaults and true for every operator who gives an alert email,
    // and a change list that believed the default would refuse a first install that was entirely right.
    const edge = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-edge.yaml"), "utf8"));
    // A synthetic pin on the front door act (EdgeEnabled is in no condition), so the act reads its conditions at all.
    const front = ACT_SPECS.find((a) => a.id === "A10")?.stack;
    const pinned = front === undefined ? undefined : { ...front, fixed: { EdgeEnabled: "no" } };
    const decided = conditionalResources(edge, pinned);
    expect(decided.removed.has("EdgeTopicSubscription")).toBe(false);
    expect(decided.neverMade.has("EdgeTopicSubscription")).toBe(false);
    const a10 = catalogue.acts.find((a) => a.id === "A10");
    expect(a10?.disclosure.changes.some((c) => c.logicalId === "EdgeTopicSubscription" && c.action === "Add")).toBe(
      true,
    );

    // The pseudo-parameter half of the carve-out, and what it costs to get wrong. Every one of the global watchers'
    // seven resources is gated on InGlobalRegion or on a condition that reads it, which compares AWS::Region with a
    // parameter this catalogue cannot know — and A07 runs in us-east-1, where it is TRUE, while a build-time
    // evaluation that believed its placeholder would read false. A rule that took that for an answer would have
    // dropped all seven from the card and the gate would then have refused the whole act as undeclared.
    const global = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-hub-global.yaml"), "utf8"));
    const watchers = catalogue.acts.find((a) => a.id === "A07");
    expect(watchers?.stack?.region).toBe("global");
    const untouched = conditionalResources(global, ACT_SPECS.find((a) => a.id === "A07")?.stack);
    expect([...untouched.removed, ...untouched.neverMade]).toEqual([]);
    expect(watchers?.disclosure.changes.every((c) => c.action === "Add")).toBe(true);

    // A condition that is off before this act and off after is a resource CloudFormation reports nothing for, so the
    // change list names it not at all: a row for it would print as a change the card predicted and AWS does not
    // report, on every run, for ever.
    const synthetic = parseTemplate(
      [
        "Parameters:",
        '  Switch: {Type: String, Default: "yes"}',
        '  Other: {Type: String, Default: "off"}',
        "Conditions:",
        '  On: !Equals [!Ref Switch, "yes"]',
        '  Both: !And [!Condition On, !Equals [!Ref Other, "on"]]',
        "Resources:",
        "  Gated: {Type: AWS::S3::Bucket, Condition: On}",
        "  NeverMade: {Type: AWS::S3::Bucket, Condition: Both}",
        "  Always: {Type: AWS::S3::Bucket}",
        "",
      ].join("\n"),
    );
    const closing = conditionalResources(synthetic, {
      nameKey: "edge",
      template: "edge",
      region: "session",
      parameters: [],
      fixed: { Switch: "no" },
    });
    expect([...closing.removed]).toEqual(["Gated"]);
    expect([...closing.neverMade]).toEqual(["NeverMade"]);
    // And an act that pins nothing reads no condition at all: what it declared before this existed is what it
    // declares now.
    const creating = conditionalResources(synthetic, {
      nameKey: "edge",
      template: "edge",
      region: "session",
      parameters: [],
    });
    expect([...creating.removed, ...creating.neverMade]).toEqual([]);
  });

  it("sources the parameter that decides whether the hub's trail self-watch alarms exist", () => {
    // The hub's renders TrailUnexpectedWriteFilter, TrailUnexpectedWriteAlarm, TrailErrorBurstFilter and
    // TrailErrorBurstAlarm behind TrailInAccount, which reads TrailLogGroupInAccount. That parameter has a Default of
    // "false", so the gate above cannot catch an act that names no source for it: AWS does not refuse the change set,
    // it applies the default. A live install finished with all four silently skipped — a read-only security sentinel
    // with no alarm on its own credentials being used against the estate, and runbooks/SELF-revoke.md referenced by an
    // alarm that was never created.
    const hub = ACT_SPECS.find((a) => a.id === "A06")?.stack;
    const sources = new Map((hub?.parameters ?? []).map((p) => [p.name, p.from]));
    expect(sources.get("TrailLogGroupInAccount")).toBe("trailLogGroupInAccount");
    // Its sibling was always sourced, which is what made the gap invisible: the card named the log group and said
    // nothing about whether anything would read it.
    expect(sources.get("TrailLogGroupName")).toBe("trailLogGroupName");

    // And the change list does not move. conditionalResources reads a condition only for an act that PINS one of the
    // parameters it reads, and A06 pins nothing; even if it did, a parameter the act supplies from the estate is
    // unknown at build time and falls under the carve-out. So the four trail resources keep their Add, which is the
    // over-prediction that prints a line and never stops an act — and the hub's disclosure keeps the only sentence
    // any act says about AWS::Logs::MetricFilter, which the type-coverage gate below demands.
    const template = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8"));
    const decided = conditionalResources(template, hub);
    expect([...decided.removed, ...decided.neverMade]).toEqual([]);
    const a09 = catalogue.acts.find((a) => a.id === "A06");
    for (const id of [
      "TrailUnexpectedWriteFilter",
      "TrailUnexpectedWriteAlarm",
      "TrailErrorBurstFilter",
      "TrailErrorBurstAlarm",
    ]) {
      expect(
        a09?.disclosure.changes.some((c) => c.logicalId === id && c.action === "Add"),
        id,
      ).toBe(true);
    }
    expect(catalogueIssues(catalogue)).toEqual([]);
  });

  it("fails when a step does not supply a parameter its template requires", () => {
    // The mirror of the check below, and the one that cost more. A parameter an act declares that the template does
    // not take is refused by AWS at the change set, before anything exists. A parameter the template REQUIRES and
    // the act cannot supply is refused after an operator has read a card and typed an act id — and for the front
    // door and the hub that was sixteen and fifteen values, which is why a real install stopped at three acts with
    // no sentence saying why.
    const missing = catalogueIssues(
      broken((c) => {
        const a02 = c.acts.find((a) => a.id === "A08");
        const stack = a02?.stack as { parameters: { name: string }[] } | undefined;
        if (stack !== undefined) stack.parameters = stack.parameters.filter((p) => p.name !== "ZoneName");
      }),
    );
    expect(missing).toEqual([
      "A08: wardensec-address.yaml requires ZoneName and this step supplies no source for it — setup would stop at AWS's own refusal, after a step id was typed",
    ]);
  });

  it("counts a parameter the operator types, and one the step decides, as supplied", { timeout: 30_000 }, () => {
    // A NoEcho value may not sit in answers.json, so an act names it as typed rather than leaving it sourceless; the
    // hub's ExternalId was the one such parameter until removed it, so the case is built here: the hub with one
    // required parameter moved from a source to typed. A value the act decides (fixed) is built the same way, on a
    // synthetic pin, since the act that pinned one (A16b, closing setup) is retired with the setup plane. Both must
    // satisfy the requirement check, or the only way to keep the build green would be to give them a question nobody
    // should be asked.
    expect(catalogueIssues(catalogue)).toEqual([]);
    const typedHub = broken((c) => {
      const hub = c.acts.find((a) => a.id === "A06");
      const stack = hub?.stack as { parameters: { name: string }[]; typed?: string[] } | undefined;
      if (stack === undefined) return;
      stack.parameters = stack.parameters.filter((p) => p.name !== "ClusterName");
      stack.typed = ["ClusterName"];
    });
    expect(typedHub.acts.find((a) => a.id === "A06")?.stack?.typed).toEqual(["ClusterName"]);
    expect(catalogueIssues(typedHub)).toEqual([]);
    const fixedHub = broken((c) => {
      const hub = c.acts.find((a) => a.id === "A06");
      const stack = hub?.stack as { parameters: { name: string }[]; fixed?: Record<string, string> } | undefined;
      if (stack === undefined) return;
      stack.parameters = stack.parameters.filter((p) => p.name !== "ClusterName");
      stack.fixed = { ClusterName: "demo-cluster" };
    });
    expect(catalogueIssues(fixedHub)).toEqual([]);
  });

  it("fails when a step declares a parameter its template does not take", { timeout: 30_000 }, () => {
    // AlertEmail sat on the hub act, which does not take it, so the hub could not be planned at all — and the front
    // door act, which does take it and requires it on a first install, did not declare it. The walk caught that at
    // a keyboard; this is where it belongs.
    const broken = {
      ...catalogue,
      acts: catalogue.acts.map((a) =>
        a.stack === undefined
          ? a
          : {
              ...a,
              stack: {
                ...a.stack,
                parameters: [...a.stack.parameters, { name: "NotAParameter", from: "cluster" as const }],
              },
            },
      ),
    };
    const issues = catalogueIssues(broken);
    expect(issues.length).toBeGreaterThan(0);
    expect(issues.join("\n")).toContain("NotAParameter is not a parameter of");
    expect(issues.join("\n")).toContain("the step and the template disagree");
  });

  it("builds, and has nothing wrong with it", () => {
    expect(catalogueIssues(catalogue)).toEqual([]);
    expect(catalogue.acts).toHaveLength(ACT_SPECS.length);
    expect(catalogue.v).toBe(1);
    expect(catalogue.measured_timing.setup).toContain("duration_ms");
    expect(catalogue.measured_timing.upgrade).toContain("apply and readback");
  });

  it("hashes itself the way the capability manifest does: over the body, without its own sha256", () => {
    const { sha256, ...body } = catalogue;
    expect(actsSha256(body)).toBe(sha256);
    // Order of construction cannot move the hash: it is RFC 8785 canonical JSON underneath.
    expect(
      actsSha256({
        release: body.release,
        acts: body.acts,
        v: body.v,
        hosting: body.hosting,
        measured_timing: body.measured_timing,
      }),
    ).toBe(sha256);
    expect(actsSha256({ ...body, release: "other" })).not.toBe(sha256);
  });

  it("has no step for the operator roles: wardensec-base makes them, so the hub's step needs A02 and not a hand-off", () => {
    expect(catalogue.acts.map((a) => a.id)).not.toContain("A04b");
    expect(ACT_RECORD.map((e) => e.id)).not.toContain("A04b");
    expect(catalogue.acts.find((a) => a.id === "A06")?.needs).toEqual(["A01", "A02", "A05"]);
    expect(catalogue.acts.find((a) => a.id === "A02")?.purpose).toMatch(/operator roles/);
    for (const file of [".claude/skills/warden-install/SKILL.md", "data/site/setup-acts.json"]) {
      if (existsSync(resolve(ROOT, file)))
        expect(readFileSync(resolve(ROOT, file), "utf8"), file).not.toContain("A04b");
    }
  });

  it("names a real checklist row for every step but the first, and every row for some step", () => {
    const rows = new Set<string>(INSTALL_ROWS.map((r) => r.id));
    // R0 is the one verifier that is not a checklist row, and exactly one act may name it: it reads the operator's
    // release bucket with an s3:GetObject the hosted /install page does not hold (src/setup/act.ts SETUP_ROW).
    expect(catalogue.acts.filter((a) => a.verifiedBy === SETUP_ROW).map((a) => a.id)).toEqual(["A01"]);
    expect(rows.has(SETUP_ROW)).toBe(false);
    // P0 is setup's second verifier, the preflight's own reads, and only A00 names it.
    expect(catalogue.acts.filter((a) => a.verifiedBy === PREFLIGHT_ROW).map((a) => a.id)).toEqual(["A00"]);
    expect(rows.has(PREFLIGHT_ROW)).toBe(false);
    // R0b is A02's, the two bootstrap stacks, read with setup's own door; only A02 names it.
    expect(catalogue.acts.filter((a) => a.verifiedBy === BOOTSTRAP_ROW).map((a) => a.id)).toEqual(["A02"]);
    expect(rows.has(BOOTSTRAP_ROW)).toBe(false);
    // R0c is A03's, the stock manifest in the base's release bucket; only A03 names it.
    expect(catalogue.acts.filter((a) => a.verifiedBy === STOCK_ROW).map((a) => a.id)).toEqual(["A03"]);
    expect(rows.has(STOCK_ROW)).toBe(false);
    // R0d is A06c's, the gate and base stacks against the hub's and the cluster's outputs; only A06c names it.
    expect(catalogue.acts.filter((a) => a.verifiedBy === GATE_HUB_ROW).map((a) => a.id)).toEqual(["A06c"]);
    expect(rows.has(GATE_HUB_ROW)).toBe(false);
    expect(catalogue.acts.filter((a) => a.verifiedBy === EDGE_PROTECTION_ROW).map((a) => a.id)).toEqual(["A10b"]);
    for (const act of catalogue.acts) {
      if (
        [SETUP_ROW, PREFLIGHT_ROW, BOOTSTRAP_ROW, STOCK_ROW, GATE_HUB_ROW, EDGE_PROTECTION_ROW].includes(
          act.verifiedBy as typeof SETUP_ROW,
        )
      )
        continue;
      expect(rows.has(act.verifiedBy), act.id).toBe(true);
    }
    const named = new Set<string>(catalogue.acts.map((a) => a.verifiedBy));
    expect([...rows].filter((r) => !named.has(r))).toEqual(["R4"]);
    expect(INSTALL_ROWS.find((r) => r.id === "R6")?.needs).toContain("R4");
    expect(named.has("R6")).toBe(true);
  });

  // The acts setup performs itself are approved two ways: the act id typed at the walk, or the plan hash on `setup do`,
  // which prints AWS's change list as each change set executes. Their purpose holds under both.
  it("describes A02 and A11 truly under setup and under setup do", () => {
    const a02 = catalogue.acts.find((a) => a.id === "A02")?.purpose ?? "";
    expect(a02).not.toMatch(/only after you have read AWS's change list/);
    expect(a02).toMatch(/setup do/);
    expect(a02).toMatch(/plan hash/);
    expect(a02).toMatch(/change list/);
    const a11 = catalogue.acts.find((a) => a.id === "A11")?.purpose ?? "";
    expect(a11).not.toMatch(/once you type A11;/);
    expect(a11).toMatch(/setup do/);
    expect(a11).toMatch(/GateBootstrap=no/);
  });

  // (wiring audit 2, E11): an install is made from the release the launcher verified, stocked by A03, never from a
  // clone of a repository. The card names the launcher path and no repository command.
  it("describes the release the launcher verified and names no repository command", () => {
    const a01 = catalogue.acts.find((a) => a.id === "A01");
    expect(a01?.purpose).toMatch(/launcher/);
    expect(a01?.purpose).toMatch(/A03/);
    const card = [a01?.purpose, a01?.title, ...(a01?.cardNotes ?? [])].join(" ");
    expect(card).not.toMatch(/npm run|clone|repository/i);
  });

  it("says A02's gate template is read from the release bucket and checked against the release", () => {
    const a02 = catalogue.acts.find((a) => a.id === "A02");
    expect(a02?.purpose).toContain("put the install service zip and gate template into the release bucket");
    expect(a02?.cardNotes).toContain(
      "CloudFormation reads the install service's template from the release bucket, and setup refuses to execute the install service's change set unless the template CloudFormation read is the release's.",
    );
  });

  // The whole point of A01. Every act that hands CloudFormation a template URL hands it one in the operator's own
  // release bucket, so an act list that offered any of them before the release is published offers an approval that
  // cannot be planned — which is what a real empty account produced, as a ValidationError for an S3 URL the operator
  // had never seen, after they typed an act id.
  // the preflight comes before it, and the release needs the preflight.
  it("puts the preflight, then the release, first and makes every stack step need the release", () => {
    expect(catalogue.acts[0]).toMatchObject({ id: "A00", kind: "local", needs: [] });
    expect(catalogue.acts[1]?.id).toBe("A01");
    expect(catalogue.acts[1]?.kind).toBe("local");
    expect(catalogue.acts[1]?.needs).toEqual(["A00"]);
    const stacks = catalogue.acts.filter((a) => a.kind === "stack");
    expect(stacks.length).toBeGreaterThan(0);
    for (const act of stacks) expect(act.needs, act.id).toContain("A01");
    // And a stack act that dropped the edge is a build failure, not a card that plans against nothing.
    expect(
      catalogueIssues(
        broken((c) => {
          const act = c.acts.find((a) => a.id === "A08") as { needs: string[]; because: string[] };
          act.needs = [];
        }),
      ),
    ).toContain("A08: 0 ordering edge(s) and 2 reason(s) for them");
  });

  // The install's id is drawn once, by A02, into wardensec-base; an act that carries it before A02 has nothing to read.
  it("makes every stack step that carries the install id need A02", () => {
    const carriers = catalogue.acts.filter((a) => (a.stack?.parameters ?? []).some((p) => p.from === "installId"));
    expect(carriers.map((a) => a.id)).toEqual([
      "A05",
      "A05e",
      "A06",
      "A06b",
      "A08",
      "A10",
      "A10b",
      "A11e",
      "A17",
      "A18",
    ]);
    for (const act of carriers) expect(act.needs, act.id).toContain("A02");
    expect(
      catalogueIssues(
        broken((c) => {
          const act = c.acts.find((a) => a.id === "A08") as { needs: string[]; because: string[] };
          act.needs = act.needs.filter((n) => n !== "A02");
          act.because = act.because.slice(0, act.needs.length);
        }),
      ),
    ).toEqual(["A08 reads the install id, which only A02 draws, and does not need A02"]);
  });

  it("gives every ordering edge a reason, and points every edge backwards", () => {
    const ids = catalogue.acts.map((a) => a.id);
    for (const act of catalogue.acts) {
      expect(act.because, act.id).toHaveLength(act.needs.length);
      for (const need of act.needs)
        expect(ids.indexOf(need), `${act.id} needs ${need}`).toBeLessThan(ids.indexOf(act.id));
    }
    expect(catalogueIssues(broken((c) => (c.acts[1] = { ...c.acts[1], because: [] })))).toContain(
      "A01: 1 ordering edge(s) and 0 reason(s) for them",
    );
  });

  it("FAILS THE BUILD when a resource type in a published template has no sentence on any step", () => {
    // The whole reason the words on a card can be trusted. Drop one create and the gate names the type that lost its
    // sentence rather than letting a card understate what the operator is about to grant.
    const issues = catalogueIssues(
      broken((c) => {
        const act = c.acts.find(
          (a) => (a.stack as { templateFile?: string } | undefined)?.templateFile === "wardensec-address.yaml",
        ) as { disclosure: { creates: { type: string }[] } };
        act.disclosure.creates = act.disclosure.creates.filter(
          (x) => x.type !== "AWS::CloudFormation::WaitConditionHandle",
        );
      }),
    );
    expect(issues).toContain(
      "wardensec-address.yaml declares AWS::CloudFormation::WaitConditionHandle and no step says a sentence about it",
    );
  });

  it("fails the build when a published template has no step at all", () => {
    const issues = catalogueIssues(
      broken((c) => {
        c.acts = c.acts.filter(
          (a) => (a.stack as { templateFile?: string } | undefined)?.templateFile !== "wardensec-hub-global.yaml",
        );
      }),
    );
    expect(issues).toContain("wardensec-hub-global.yaml is published by this release and no step submits it");
  });

  it("leaves the one install-path template no release publishes out of the install service, by name", () => {
    // wardensec-member.yaml is on an install path and is in no release, so no act can submit it: an act's template is a
    // URL in the release bucket. If it ever joins RELEASE_FILES this assertion flips and the gate above starts
    // demanding an act for it.
    const unpublished = planSet().filter((p) => releaseFileFor(p) === null);
    // Defend's member and cluster templates are planned and not yet published either (no launch act submits them).
    expect(unpublished.map((p) => p.file)).toEqual([
      "infra/cloudformation/wardensec-member.yaml",
      "infra/cloudformation/wardensec-member-defend.yaml",
      "infra/cloudformation/wardensec-defend-cluster.yaml",
    ]);
    expect((RELEASE_FILES as readonly string[]).includes("wardensec-member.yaml")).toBe(false);
    expect(PLAN_TEMPLATES.some((t) => t.name === "member")).toBe(true);
  });

  it("derives what each stack creates, retains and will not do from the template, never from prose here", () => {
    const address = catalogue.acts.find((a) => a.id === "A08");
    // the zone and its placeholder, and nothing that runs.
    expect(address?.disclosure.creates.map((c) => c.type).sort()).toEqual(["AWS::CloudFormation::WaitConditionHandle"]);
    expect(address?.disclosure.retains).toEqual([]);
    expect(
      catalogue.acts.find((act) => act.id === "A02")?.disclosure.retains.some((r) => r.logicalId === "LedgerKey"),
    ).toBe(true);
    expect(address?.disclosure.willNot).toContain("delete anything");
    // Every create is also a declared change, so src/setup/changeset.ts has something to hold AWS's own list to. A02
    // and A17b submit no stack act: their creates are their templates', and AWS's own change list is shown at each
    // of A02's steps (tools/acts/a02.test.ts) and applied by the install service for A17b.
    for (const act of catalogue.acts.filter((a) => a.id !== "A02" && a.id !== "A17b")) {
      for (const create of act.disclosure.creates) {
        expect(act.disclosure.changes.some((c) => c.logicalId === create.logicalId && c.action === "Add")).toBe(true);
      }
    }
  });

  it("gives a hand-off no change list, because no change set will ever be compared against one", () => {
    for (const act of catalogue.acts.filter((a) => a.kind !== "stack")) {
      expect(act.disclosure.changes, act.id).toEqual([]);
      expect(act.stack, act.id).toBeUndefined();
      // These local steps describe the resources created by their own stack operations.
      if (act.id === "A02" || act.id === "A17b") continue;
      expect(act.disclosure.creates, act.id).toEqual([]);
      const authored = ACT_SPECS.find((spec) => catalogueId(spec.id) === act.id)?.actions ?? [];
      expect(act.disclosure.actions, act.id).toEqual([
        ...new Map(authored.map((pair) => [pair.join(":"), pair])).values(),
      ]);
    }
  });

  it("reads the capability a template needs out of the template", () => {
    expect(capabilitiesFor({ Resources: {} })).toEqual([]);
    expect(capabilitiesFor({ Resources: { R: { Type: "AWS::IAM::Role", Properties: {} } } })).toEqual([
      "CAPABILITY_IAM",
    ]);
    expect(
      capabilitiesFor({ Resources: { R: { Type: "AWS::IAM::Role", Properties: { RoleName: "Wardensec-X" } } } }),
    ).toEqual(["CAPABILITY_NAMED_IAM"]);
  });

  it("says which calls a stack step makes, and they are the ones the engine makes", () => {
    const expected = [
      "cloudformation:GetTemplateSummary",
      "cloudformation:DescribeStacks",
      "cloudformation:CreateChangeSet",
      "cloudformation:DescribeChangeSet",
      "cloudformation:ExecuteChangeSet",
      "cloudformation:DescribeStackEvents",
      "cloudformation:DescribeEvents",
      "cloudformation:GetTemplate",
      "cloudformation:DeleteChangeSet",
      "cloudformation:GetStackPolicy",
      "cloudformation:SetStackPolicy",
      "cloudformation:UpdateTerminationProtection",
      "lambda:InvokeFunction",
      "s3:GetObject",
      "s3:HeadObject",
      "sts:AssumeRole",
    ];
    for (const stackAct of catalogue.acts.filter(({ kind }) => kind === "stack")) {
      const additional = ACT_SPECS.find((spec) => spec.id === stackAct.id)?.actions ?? [];
      expect(
        stackAct.disclosure.actions.map(([service, action]) => `${service}:${action}`),
        stackAct.id,
      ).toEqual([...new Set([...expected, ...additional.map(([service, action]) => `${service}:${action}`)])]);
    }
  });

  // the setup plane is gone, so no act submits a value that could bring it back, and the acts that served it (A10b, the
  // first sign-in; A16b, closing setup) are retired from the catalogue and the record together.
  it("creates the console endpoint and protects the resulting load balancer in the next step", () => {
    expect(ACT_SPECS.filter((a) => a.stack?.template === "edge").map((a) => a.id)).toEqual(["A10", "A10b"]);
    for (const id of ["A16b"]) {
      expect(
        catalogue.acts.some((a) => a.id === id),
        id,
      ).toBe(false);
      expect(
        ACT_RECORD.some((e) => e.id === id),
        id,
      ).toBe(false);
    }
    const front = ACT_SPECS.find((a) => a.id === "A10")?.stack;
    const names = (front?.parameters ?? []).map((p) => p.name);
    for (const gone of ["SetupOpen", "BootstrapNonce", "SetupOperators", "HelperCodeVersion", "ResponderCodeVersion"]) {
      expect(names, gone).not.toContain(gone);
      expect(Object.hasOwn(front?.defaulted ?? {}, gone), gone).toBe(false);
    }
    // The zone's name servers and the network come from setup's own reads (src/setup/address.ts), not a stack output.
    expect(front?.parameters).toContainEqual({ name: "ZoneNameServers", from: "addressZoneNameServers" });
    expect(ACT_SPECS.find((a) => a.id === "A08")?.stack?.parameters).toEqual([
      { name: "InstallId", from: "installId" },
      { name: "ZoneName", from: "zone" },
      { name: "WhereDnsLives", from: "whereDnsLives" },
      { name: "ExistingZoneId", from: "addressExistingZoneId" },
    ]);
    // R2 and R14 are retired with them: no act is verified by a row that does not exist.
    expect(INSTALL_ROWS.map((r) => r.id)).not.toContain("R2");
    expect(INSTALL_ROWS.map((r) => r.id)).not.toContain("R14");
  });

  // THE GATE THE TWO SILENT DEFECTS NEEDED. A parameter with no Default is one AWS refuses the stack over, and the
  // rule above it has caught those since the walk stopped at three acts. A parameter WITH a Default is the one AWS
  // says nothing about, so "the author forgot it" and "the author meant it" were the same thing on a card and in a
  // change set — and TrailLogGroupInAccount and SetupOpen each lived a whole install in that gap.
  it("refuses a step that leaves a defaulted parameter to its default and does not say why", () => {
    const withoutASentence = ACT_SPECS.map((spec) =>
      spec.id !== "A05" || spec.stack === undefined
        ? spec
        : { ...spec, stack: { ...spec.stack, defaulted: { ...spec.stack.defaulted, NodeCount: "" } } },
    );
    expect(catalogueIssues(catalogue, ROOT, withoutASentence).join("\n")).toContain(
      "A05: cluster declares NodeCount with a Default and this step neither supplies it nor says why it means to leave it",
    );
  });

  it("refuses a sentence that outlived the omission it described, and one about a parameter that is not there", () => {
    const stale = ACT_SPECS.map((spec) =>
      spec.id !== "A05" || spec.stack === undefined
        ? spec
        : {
            ...spec,
            stack: {
              ...spec.stack,
              defaulted: {
                ...spec.stack.defaulted,
                // Supplied by this act, so a sentence saying it is left to the default is simply false.
                ClusterName: "the template's default is right here",
                NotAParameter: "a sentence about nothing",
              },
            },
          },
    );
    const issues = catalogueIssues(catalogue, ROOT, stale).join("\n");
    expect(issues).toContain("A05: defaulted names NotAParameter, which is not a parameter of cluster");
    expect(issues).toContain("the sentence outlived the omission it described");
  });

  // A sentence cannot be used to drop a parameter AWS requires. Moving one out of `parameters` and into `defaulted`
  // reads like a decision and is not one: there is no default to fall back to, so CloudFormation refuses the stack
  // after an act id has been typed.
  it("refuses a sentence about a parameter the template declares with no default", () => {
    const dropped = ACT_SPECS.map((spec) =>
      spec.id !== "A05" || spec.stack === undefined
        ? spec
        : {
            ...spec,
            stack: {
              ...spec.stack,
              parameters: spec.stack.parameters.filter((p) => p.name !== "ClusterName"),
              defaulted: { ...spec.stack.defaulted, ClusterName: "we mean to leave this one out" },
            },
          },
    );
    expect(catalogueIssues(catalogue, ROOT, dropped).join("\n")).toContain(
      "A05: defaulted names ClusterName, which cluster declares with no Default",
    );
  });

  // Builds the catalogue twice, each a full render: past the default 5 s under a loaded worker.
  it("catches a step verified by a row that does not exist, and an id out of order", { timeout: 30_000 }, () => {
    expect(catalogueIssues(broken((c) => (c.acts[1] = { ...c.acts[1], verifiedBy: "R99" })))).toContain(
      "A01 is verified by R99, which is not a checklist row",
    );
    // the order is the catalogue of record, not a count. An id out of the record's order, an id it reserves, an id it
    // does not have and a title it does not give are each a build failure.
    expect(catalogueIssues(broken((c) => (c.acts[4] = { ...c.acts[4], id: "A06", title: "The hub" })))).toContain(
      "A04 What Warden may do is in the catalog of record and not built",
    );
    expect(catalogueIssues(broken((c) => c.acts.reverse()))).toContain("A16 is out of the record's order");
    // A02 and A03 are built; A12 is a reserved id.
    expect(
      catalogueIssues(broken((c) => (c.acts[12] = { ...c.acts[12], id: "A12", title: "Narrow the install service" }))),
    ).toEqual(expect.arrayContaining([expect.stringMatching(/^A12 is reserved: /)]));
    expect(catalogueIssues(broken((c) => (c.acts[2] = { ...c.acts[2], id: "A20" })))).toContain(
      "A20 is not an id of the catalog of record",
    );
    expect(catalogueIssues(broken((c) => (c.acts[4] = { ...c.acts[4], title: "Capabilities" })))).toContain(
      'A04 is titled "Capabilities"; the record calls it "What Warden may do"',
    );
    // a second act follows its first.
    expect(catalogueIssues(broken((c) => (c.acts[1] = { ...c.acts[1], id: "A07b" })))).toContain(
      "A07b is not straight after A07; a second step follows its first",
    );
    // A row no act verifies is still an issue unless a row an act verifies needs it (R4, through R6); R13 has no dependent.
    const orphan = broken((c) => {
      const a16 = c.acts.find((a) => a.id === "A16");
      if (a16 !== undefined) a16.verifiedBy = "R5";
    });
    expect(catalogueIssues(orphan)).toContain("R13 verifies no step: nothing in setup would ever make it green");
    expect(catalogueIssues(catalogue)).not.toContain("R4 verifies no step: nothing in setup would ever make it green");
  });
});

// "What an act actually submits for SetupOpen" is retired with the setup plane: the edge template has no SetupOpen, and
// the test above holds that no act submits one.

// the authority bucket's generation. It is the one parameter whose default is a different bucket, so a re-run must keep
// the live value. It is read back from the hub stack, as SetupOpen is from the edge stack, and carried forward. The
// gate stays behind it: a run that submits another generation, typed or because the read failed and the default
// applied, asks AWS to replace the bucket, AWS reports that replacement in the change set, no card ever declares it,
// and the act stops before anything is executed.
describe("what a step does with AuthorityGeneration (authority 3.4)", () => {
  const hub = ACT_SPECS.find((a) => a.id === "A06")?.stack;

  it("reads it back from the hub stack rather than leaving it to the template's default", () => {
    expect(hub?.parameters).toContainEqual({ name: "AuthorityGeneration", from: "authorityGeneration" });
    expect(hub?.defaulted?.AuthorityGeneration).toBeUndefined();
    expect(catalogueIssues(catalogue)).toEqual([]);
  });

  // The whole chain, from the act table to the parameter map: a hub past a regenesis gets its own generation back.
  it("submits the generation a hub stack already carries, and 01 to a first install", async () => {
    const answers = Answers.parse({
      v: 1,
      region: "eu-central-1",
      zone: "wardensec.example.com",
      cluster: "demo-cluster",
      whereDnsLives: "elsewhere",
      alertEmail: "you@example.com",
      releaseBucket: "wardensec-releases-123456789012",
      release: "v0.4.1",
      repositoryUrl: "https://github.com/example/warden",
      firstOperatorEmail: "you@example.com",
      trailLogGroupName: "/aws/cloudtrail/org",
      wardensecSourceAddressPrefix: "10.42.7.",
      stateRetentionDays: "30",
      watchScope: "this-account",
      consoleProvider: "alb-cognito",
      nodeGroupName: "wardensec",
    });
    const bound = bindCatalogue(CatalogueFile.parse(JSON.parse(JSON.stringify(catalogue))), {
      account: "444455556666",
      region: "eu-central-1",
    });
    expect(bound.ok).toBe(true);
    if (!bound.ok) return;
    const a09 = bound.catalogue.acts.find((a) => a.id === "A06");
    if (a09 === undefined) throw new Error("no A06");
    const estate = (generation: string | null) =>
      ({
        call: (service: string, action: string, input: Record<string, unknown>) => {
          if (generation !== null && input.StackName === "wardensec-hub") {
            return Promise.resolve({
              Stacks: [
                {
                  StackId:
                    "arn:aws:cloudformation:eu-central-1:444455556666:stack/wardensec-hub/0b1c2d3e-1111-4222-8333-444455556666",
                  StackName: "wardensec-hub",
                  StackStatus: "UPDATE_COMPLETE",
                  CreationTime: "2026-09-01T00:00:00Z",
                  Parameters: [
                    { ParameterKey: "AuthorityGeneration", ParameterValue: generation },
                    { ParameterKey: "InstallId", ParameterValue: "abcdefgh" },
                  ],
                  Outputs: [],
                },
              ],
            });
          }
          return Promise.reject(new AwsCallError(service, action, "ValidationError", 400));
        },
      }) as unknown as ReadOnlyAws;
    const submitted = async (generation: string | null, extra?: Record<string, string>) => {
      const resolution = await resolveSources(
        { aws: estate(generation), answers, account: "444455556666", region: "eu-central-1", partition: "aws" },
        sourcesFor(bound.catalogue, a09),
      );
      return parametersFor({
        catalogue: bound.catalogue,
        act: a09,
        answers,
        capabilitiesSha256: null,
        resolution,
        ...(extra === undefined ? {} : { extra }),
      });
    };
    // Before this was read, AuthorityGeneration was absent from this map and CloudFormation applied "01".
    expect((await submitted("02")).AuthorityGeneration).toBe("02");
    expect((await submitted(null)).AuthorityGeneration).toBe("01");
    // A deliberate move is typed, and the gate below refuses the replacement it is.
    expect((await submitted("02", { AuthorityGeneration: "03" })).AuthorityGeneration).toBe("03");
  });

  it("never declares the ledger bucket's replacement, so the install service stops a re-run that would move it", () => {
    const act = catalogue.acts.find((a) => a.id === "A06") as unknown as Act;
    const declared = act.disclosure.changes.find((c) => c.logicalId === "AuthorityBucket");
    expect(declared?.action).toBe("Add");
    expect(declared?.replacement).toBeUndefined();
    const existing = new Set(["AuthorityBucket", "AuthorityBucketPolicy"]);
    // What AWS reports when 01 is submitted to a stack at 02: the bucket is renamed, so it is replaced.
    const moved: ChangeRow[] = [
      { action: "Modify", logicalId: "AuthorityBucket", resourceType: "AWS::S3::Bucket", replacement: "True" },
      {
        action: "Modify",
        logicalId: "AuthorityBucketPolicy",
        resourceType: "AWS::S3::BucketPolicy",
        replacement: "False",
      },
    ];
    const refused = gateChanges(act, moved, { existingResources: existing });
    expect(refused.ok).toBe(false);
    expect(refused.findings.map((f) => [f.row.logicalId, f.why])).toEqual([
      ["AuthorityBucket", "replacement not declared"],
    ]);
    // And a re-run that keeps the generation reports no bucket change at all, which the gate passes.
    const kept: ChangeRow[] = [
      {
        action: "Modify",
        logicalId: "AuthorityBucketPolicy",
        resourceType: "AWS::S3::BucketPolicy",
        replacement: "False",
      },
    ];
    expect(gateChanges(act, kept, { existingResources: existing }).ok).toBe(true);
  });

  it("says on the step summary that the ledger bucket is kept by a delete and locked for ten years", () => {
    const a09 = catalogue.acts.find((a) => a.id === "A06");
    expect(a09?.disclosure.retains.map((r) => r.logicalId)).toContain("AuthorityBucket");
    expect(a09?.disclosure.irreversible.join("\n")).toMatch(/authority bucket[\s\S]*ten years[\s\S]*COMPLIANCE/i);
  });
});

// one file per act under tools/acts/, so the designs that each change one act never edit one table. The catalogue built
// from them is the one this file has always checked; these hold the split itself.
describe("one file per step", () => {
  it("lists the steps in the index in id order, each from its own file", async () => {
    // the ids are the catalogue of record's, in its order, reserved ids left empty; a second act follows its first and
    // takes no number of its own.
    expect(ACT_SPECS.map((a) => catalogueId(a.id))).toEqual(
      ACT_RECORD.filter((e) => e.status !== "reserved").map((e) => e.id),
    );
    for (const [i, a] of ACT_SPECS.entries())
      if (a.id.endsWith("b")) expect(ACT_SPECS[i - 1]?.id).toBe(a.id.slice(0, -1));
    for (const spec of ACT_SPECS) {
      const file = pathToFileURL(resolve(ROOT, "tools/acts", `${spec.id.toLowerCase()}.ts`)).href;
      const mod = (await import(/* @vite-ignore */ file)) as Record<string, unknown>;
      expect(Object.keys(mod), spec.id).toEqual([spec.id]);
      expect(mod[spec.id], spec.id).toBe(spec);
    }
  });

  it("shares the sentences two steps give for one template from one table, not two copies", () => {
    const byId = new Map(ACT_SPECS.map((a) => [a.id, a]));
    // A10 alone submits the edge template now, from the shared table; A06 and A07 describe one hub and its global
    // watchers.
    expect(byId.get("A10")?.stack?.defaulted).toBe(EDGE_DEFAULTED);
    const hub = byId.get("A06")?.stack?.defaulted ?? {};
    const global = byId.get("A07")?.stack?.defaulted ?? {};
    for (const name of ["GlobalRegion", "SpokeRoleName", "ManagedBy"]) {
      expect(hub[name], name).toBeDefined();
      expect(global[name], name).toBe(hub[name]);
    }
    expect(EDGE_DEFAULTED.PasskeySignIn).toContain('Default "on".');
    expect(EDGE_DEFAULTED.PasskeySignIn).toContain("Sign PasskeySignIn=off under Install, Parameters");
    expect(EDGE_DEFAULTED.PasskeySignIn).not.toContain("--parameter PasskeySignIn");
  });
});

// 12: a single account with no organization installs the hub with OrgId empty, and the hub's endpoint policies then pin
// the estate's accounts. The whole chain, from the act table to the parameter map.
describe("what the hub step submits for OrgId", () => {
  const hub = ACT_SPECS.find((a) => a.id === "A06")?.stack;
  const answers = Answers.parse({
    v: 1,
    region: "eu-central-1",
    zone: "wardensec.example.com",
    cluster: "demo-cluster",
    whereDnsLives: "elsewhere",
    alertEmail: "you@example.com",
    releaseBucket: "wardensec-releases-123456789012",
    release: "v0.4.1",
    repositoryUrl: "https://github.com/example/warden",
    firstOperatorEmail: "you@example.com",
    trailLogGroupName: "/aws/cloudtrail/org",
    wardensecSourceAddressPrefix: "10.42.7.",
    stateRetentionDays: "30",
    watchScope: "this-account",
    consoleProvider: "alb-cognito",
    nodeGroupName: "wardensec",
  });

  it("reads OrgId from the environment, never from the template's default", () => {
    expect(hub?.parameters).toContainEqual({ name: "OrgId", from: "organizationId" });
    expect(hub?.defaulted?.OrgId).toBeUndefined();
    const template = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8"));
    expect((template.Parameters as Record<string, Record<string, unknown>>).OrgId?.Default).toBe("");
    expect(catalogueIssues(catalogue)).toEqual([]);
  });

  it("submits empty in an account with no organization, the id in one, and leaves it out when the read is refused", async () => {
    const bound = bindCatalogue(CatalogueFile.parse(JSON.parse(JSON.stringify(catalogue))), {
      account: "444455556666",
      region: "eu-central-1",
    });
    expect(bound.ok).toBe(true);
    if (!bound.ok) return;
    const a09 = bound.catalogue.acts.find((a) => a.id === "A06");
    if (a09 === undefined) throw new Error("no A06");
    const estate = (organization: string | { code: string }) =>
      ({
        call: (service: string, action: string, input: Record<string, unknown>) => {
          if (service === "cloudformation" && action === "DescribeStacks" && input.StackName === "wardensec-base") {
            return Promise.resolve({ Stacks: [baseStack("abcdefgh")] });
          }
          if (service === "organizations" && action === "DescribeOrganization") {
            return typeof organization === "string"
              ? Promise.resolve({ Organization: { Id: organization, MasterAccountId: "111122223333" } })
              : Promise.reject(new AwsCallError(service, action, organization.code, 400));
          }
          return Promise.reject(new AwsCallError(service, action, "ValidationError", 400));
        },
      }) as unknown as ReadOnlyAws;
    // a first install also types the setup code's commitment; typed here so this test stays about OrgId. So are the
    // three optional roles, whose refused reads also refuse the act (an unread role is never defaulted to none).
    const typed = { GenesisCommitment: "c".repeat(64), AnalystRoleName: "", AuditorRoleName: "", OperatorRoleName: "" };
    const card = async (organization: string | { code: string }) => {
      const resolution = await resolveSources(
        {
          aws: estate(organization),
          answers,
          account: "444455556666",
          region: "eu-central-1",
          partition: "aws",
          typed,
        },
        sourcesFor(bound.catalogue, a09),
      );
      return {
        parameters: parametersFor({
          catalogue: bound.catalogue,
          act: a09,
          answers,
          capabilitiesSha256: null,
          resolution,
        }),
        provenance: parameterProvenance(bound.catalogue, a09, { resolution }).join("\n"),
        blocking: unreadBlocking(bound.catalogue, a09, typed, resolution).map((b) => b.name),
      };
    };
    const single = await card({ code: "AWSOrganizationsNotInUseException" });
    expect(single.parameters.OrgId).toBe("");
    expect(single.provenance).toContain(ORGANIZATION_NONE);
    const org = await card("o-abcdefghij");
    expect(org.parameters.OrgId).toBe("o-abcdefghij");
    const refused = await card({ code: "AccessDeniedException" });
    expect("OrgId" in refused.parameters).toBe(false);
    // A refused read never lets the default apply. The real A06 is refused until OrgId is typed, and the same refused
    // read leaves unknown whether this is the management account.
    expect(refused.provenance).toMatch(/OrgId +← not read: .*AccessDeniedException.*will not be submitted/);
    expect(refused.blocking).toEqual(["ManagementAccount", "OrgId"]);
    expect(single.blocking).toEqual([]);
    expect(org.blocking).toEqual([]);
  });
});

// (flow G steps 1 and 2): A06 commits the setup code, A06b reissues it before any genesis. Only the commitment reaches
// AWS; a re-run keeps the live value; A06b is refused once position 0 exists or is unread.
describe("the setup code's commitment at A06 and A06b", () => {
  const byId = new Map(ACT_SPECS.map((a) => [a.id, a]));
  const template = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8"));
  const LIVE = "a".repeat(64);
  const NEW = "b".repeat(64);
  const answers = Answers.parse({
    v: 1,
    region: "eu-central-1",
    zone: "wardensec.example.com",
    cluster: "demo-cluster",
    whereDnsLives: "elsewhere",
    alertEmail: "you@example.com",
    releaseBucket: "wardensec-releases-123456789012",
    release: "v0.4.1",
    repositoryUrl: "https://github.com/example/warden",
    firstOperatorEmail: "you@example.com",
    trailLogGroupName: "/aws/cloudtrail/org",
    wardensecSourceAddressPrefix: "10.42.7.",
    stateRetentionDays: "30",
    watchScope: "this-account",
    consoleProvider: "alb-cognito",
    nodeGroupName: "wardensec",
  });

  it("A06 takes the commitment from the environment; the template tags the hub role with it and makes the people key", () => {
    expect(byId.get("A06")?.stack?.parameters).toContainEqual({ name: "GenesisCommitment", from: "genesisCommitment" });
    const params = template.Parameters as Record<string, Record<string, unknown>>;
    expect(params.GenesisCommitment?.Default).toBe("");
    expect(params.GenesisCommitment?.AllowedPattern).toBe("^([0-9a-f]{64})?$");
    const resources = template.Resources as Record<string, { Type: string; Properties: Record<string, unknown> }>;
    const tags = JSON.stringify(resources.HubRole?.Properties.Tags);
    expect(tags).toContain("wardensec:genesis-commitment");
    expect(tags).toContain("HasGenesisCommitment");
    const people = resources.PeopleKeySecret;
    expect(people?.Type).toBe("AWS::SecretsManager::Secret");
    expect(JSON.stringify(people?.Properties.Name)).toContain("/people-key");
    // Generated by AWS, never carried by the template: 64 characters of 0-9a-f, 32 bytes.
    expect(people?.Properties.SecretString).toBeUndefined();
    expect(people?.Properties.GenerateSecretString).toMatchObject({
      PasswordLength: 64,
      ExcludeUppercase: true,
      ExcludePunctuation: true,
      ExcludeCharacters: "ghijklmnopqrstuvwxyz",
    });
  });

  it("A06b is the hub step again, optional, after A06, with only the commitment's source changed", () => {
    const a09 = byId.get("A06");
    const a09b = byId.get("A06b");
    expect(a09b?.optional).toBe(true);
    expect(a09b?.needs).toEqual(["A01", "A02", "A06"]);
    expect(a09b?.stack?.template).toBe(a09?.stack?.template);
    const diff = (a09b?.stack?.parameters ?? []).filter(
      (p) => !(a09?.stack?.parameters ?? []).some((q) => q.name === p.name && q.from === p.from),
    );
    expect(diff).toEqual([{ name: "GenesisCommitment", from: "genesisReissue" }]);
    expect(catalogueIssues(catalogue)).toEqual([]);
    // (A06c, the gate learns the hub) follows A06's second act.
    expect(catalogue.acts.map((a) => a.id).slice(7, 11)).toEqual(["A06", "A06b", "A06c", "A07"]);
  });

  const hubEstate = (carried: string | null | "absent" | "refused") =>
    ({
      call: (service: string, action: string) => {
        if (service === "cloudformation" && action === "DescribeStacks") {
          if (carried === "absent") return Promise.reject(new AwsCallError(service, action, "ValidationError", 400));
          if (carried === "refused") return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
          return Promise.resolve({
            Stacks: [
              {
                StackId: "arn:aws:cloudformation:eu-central-1:444455556666:stack/wardensec-hub/x",
                StackName: "wardensec-hub",
                StackStatus: "UPDATE_COMPLETE",
                CreationTime: new Date(0),
                Parameters: [
                  { ParameterKey: "InstallId", ParameterValue: "abcdefgh" },
                  { ParameterKey: "AuthorityGeneration", ParameterValue: "01" },
                  ...(carried === null ? [] : [{ ParameterKey: "GenesisCommitment", ParameterValue: carried }]),
                ],
              },
            ],
          });
        }
        return Promise.reject(new AwsCallError(service, action, "ValidationError", 400));
      },
    }) as unknown as ReadOnlyAws;

  async function card(
    id: "A06" | "A06b",
    carried: string | null | "absent" | "refused",
    typed: Record<string, string> = {},
    positionZero?: "present" | "absent" | { unread: string },
    drawn?: string,
  ) {
    const bound = bindCatalogue(CatalogueFile.parse(JSON.parse(JSON.stringify(catalogue))), {
      account: "444455556666",
      region: "eu-central-1",
    });
    if (!bound.ok) throw new Error("catalog did not bind");
    const act = bound.catalogue.acts.find((a) => a.id === id);
    if (act === undefined) throw new Error(`no ${id}`);
    const buckets: string[] = [];
    const resolution = await resolveSources(
      {
        aws: hubEstate(carried),
        answers,
        account: "444455556666",
        region: "eu-central-1",
        partition: "aws",
        typed,
        ...(drawn === undefined ? {} : { drawn }),
        ...(positionZero === undefined
          ? {}
          : {
              positionZero: (b: string) => {
                buckets.push(b);
                return Promise.resolve(positionZero);
              },
            }),
      },
      new Set(["genesisCommitment", "genesisReissue"] as const),
    );
    return {
      value: parametersFor({
        catalogue: bound.catalogue,
        act,
        answers,
        capabilitiesSha256: null,
        resolution,
        extra: typed,
      }).GenesisCommitment,
      blocking: unreadBlocking(bound.catalogue, act, typed, resolution)
        .filter((b) => b.name === "GenesisCommitment")
        .map((b) => b.unread.why),
      provenance: parameterProvenance(bound.catalogue, act, { extra: typed, resolution }).join("\n"),
      buckets,
    };
  }

  it("A06 on a first install refuses to run until words are drawn to the private file, then submits a typed commitment", async () => {
    const none = await card("A06", "absent");
    expect(none.blocking).toHaveLength(1);
    expect(none.blocking[0]).toMatch(/run `warden setup go`: it saves the setup words to a private file/);
    const typed = await card("A06", "absent", { GenesisCommitment: NEW });
    expect(typed.blocking).toEqual([]);
    expect(typed.value).toBe(NEW);
  });

  it("A06 takes the commitment of the words setup drew, on a first install only", async () => {
    const first = await card("A06", "absent", {}, undefined, NEW);
    expect(first.blocking).toEqual([]);
    expect(first.value).toBe(NEW);
    expect(first.provenance).toMatch(/drew and saved to its private words file/);
    expect((await card("A06", LIVE, {}, undefined, NEW)).value).toBe(LIVE);
    expect((await card("A06", "refused", {}, undefined, NEW)).blocking).toHaveLength(1);
  });

  it("A06 keeps the live commitment on a re-run, and refuses a different one even typed", async () => {
    const rerun = await card("A06", LIVE);
    expect(rerun.blocking).toEqual([]);
    expect(rerun.value).toBe(LIVE);
    expect(rerun.provenance).toMatch(/GenesisCommitment +← read from the hub stack/);
    expect((await card("A06", LIVE, { GenesisCommitment: LIVE })).blocking).toEqual([]);
    const other = await card("A06", LIVE, { GenesisCommitment: NEW });
    expect(other.blocking[0]).toMatch(/A06b/);
  });

  it("A06 never lets an unread hub stack submit the empty default, which would untag the role", async () => {
    const unread = await card("A06", "refused");
    expect(unread.value).toBeUndefined();
    expect(unread.blocking).toHaveLength(1);
    expect((await card("A06", "refused", { GenesisCommitment: NEW })).blocking).toHaveLength(1);
    expect((await card("A06", "absent", { GenesisCommitment: "NOT-HEX" })).blocking[0]).toMatch(/not a commitment/);
  });

  it("A06b's card says a new code after A11's close is a rebuild, not a stack update", () => {
    const purpose = A06b.purpose;
    expect(purpose).toContain("once A11 closes it");
    expect(purpose.length).toBeLessThanOrEqual(400);
    expect(purpose).toContain("warden uninstall");
    expect(purpose).toContain("starting again from A02");
  });

  it("A06b reissues before the first signature, reading position 0 of this generation's bucket", async () => {
    const ok = await card("A06b", LIVE, { GenesisCommitment: NEW }, "absent");
    expect(ok.blocking).toEqual([]);
    expect(ok.value).toBe(NEW);
    expect(ok.buckets).toEqual(["wardensec-authority-444455556666-abcdefgh-g01"]);
    expect((await card("A06b", LIVE, {}, "absent")).blocking[0]).toMatch(/warden setup code/);
    expect((await card("A06b", LIVE, { GenesisCommitment: LIVE }, "absent")).blocking[0]).toMatch(/already carries/);
  });

  it("A06b is refused once a first signature exists, when nobody could read whether one does, and before A06", async () => {
    expect((await card("A06b", LIVE, { GenesisCommitment: NEW }, "present")).blocking[0]).toMatch(
      /a first signature exists/,
    );
    expect((await card("A06b", LIVE, { GenesisCommitment: NEW }, { unread: "x" })).blocking[0]).toMatch(
      /nothing could read/,
    );
    expect((await card("A06b", LIVE, { GenesisCommitment: NEW })).blocking[0]).toMatch(/nothing could read/);
    expect((await card("A06b", null, { GenesisCommitment: NEW }, "absent")).blocking[0]).toMatch(/Run step A06 first/);
    expect((await card("A06b", "absent", { GenesisCommitment: NEW }, "absent")).blocking[0]).toMatch(
      /Run step A06 first/,
    );
  });
});

// At launch there is one recovery door, a new generation. A18 re-submits the hub one generation on, with new setup
// words, declares the bucket replacement it is, and keeps the old bucket and its guard.
describe("a new approver set at A18", () => {
  const byId = new Map(ACT_SPECS.map((a) => [a.id, a]));
  const template = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8"));
  const LIVE = "a".repeat(64);
  const NEW = "b".repeat(64);
  const answers = Answers.parse({
    v: 1,
    region: "eu-central-1",
    zone: "wardensec.example.com",
    cluster: "demo-cluster",
    whereDnsLives: "elsewhere",
    alertEmail: "you@example.com",
    releaseBucket: "wardensec-releases-123456789012",
    release: "v0.4.1",
    repositoryUrl: "https://github.com/example/warden",
    firstOperatorEmail: "you@example.com",
    trailLogGroupName: "/aws/cloudtrail/org",
    wardensecSourceAddressPrefix: "10.42.7.",
    stateRetentionDays: "30",
    watchScope: "this-account",
    consoleProvider: "alb-cognito",
    nodeGroupName: "wardensec",
  });

  it("is the hub step again, optional and last, changing only the generation's and the setup code's sources", () => {
    const a09 = byId.get("A06");
    const a18 = byId.get("A18");
    expect(ACT_SPECS.at(-1)?.id).toBe("A18");
    expect(a18?.optional).toBe(true);
    expect(a18?.needs).toEqual(["A01", "A02", "A06"]);
    expect(a18?.stack?.template).toBe(a09?.stack?.template);
    const diff = (a18?.stack?.parameters ?? []).filter(
      (p) => !(a09?.stack?.parameters ?? []).some((q) => q.name === p.name && q.from === p.from),
    );
    expect(diff).toEqual([
      { name: "AuthorityGeneration", from: "authorityGenerationNext" },
      { name: "GenesisCommitment", from: "genesisNewGeneration" },
    ]);
    expect(catalogueIssues(catalogue)).toEqual([]);
  });

  it("declares the bucket's replacement on its step summary, so the install service lets A18 and only A18 move it", () => {
    const a18 = catalogue.acts.find((a) => a.id === "A18") as unknown as Act;
    const a09 = catalogue.acts.find((a) => a.id === "A06") as unknown as Act;
    const replaced = a18.disclosure.changes.filter((c) => c.replacement === true).map((c) => c.logicalId);
    expect(replaced.sort()).toEqual(["AuthorityBucket", "AuthorityBucketPolicy"]);
    expect(a18.disclosure.irreversible.join("\n")).toMatch(/a new approver set[\s\S]*old one is kept/);
    const existing = new Set(["AuthorityBucket", "AuthorityBucketPolicy"]);
    const moved: ChangeRow[] = [
      { action: "Modify", logicalId: "AuthorityBucket", resourceType: "AWS::S3::Bucket", replacement: "True" },
      {
        action: "Modify",
        logicalId: "AuthorityBucketPolicy",
        resourceType: "AWS::S3::BucketPolicy",
        replacement: "True",
      },
    ];
    expect(gateChanges(a18, moved, { existingResources: existing }).ok).toBe(true);
    expect(gateChanges(a09, moved, { existingResources: existing }).ok).toBe(false);
    expect(
      catalogueIssues(
        catalogue,
        ROOT,
        ACT_SPECS.map((s) =>
          s.id === "A18" && s.stack !== undefined ? { ...s, stack: { ...s.stack, replaces: { NoSuchThing: "x" } } } : s,
        ),
      ),
    ).toContain("A18 replaces NoSuchThing, which its template does not make");
  });

  it("keeps the old bucket and its guard policy when the bucket is replaced", () => {
    const resources = template.Resources as Record<string, Record<string, unknown>>;
    expect(resources.AuthorityBucket?.UpdateReplacePolicy).toBe("Retain");
    expect(resources.AuthorityBucket?.DeletionPolicy).toBe("RetainExceptOnCreate");
    expect(resources.AuthorityBucketPolicy?.UpdateReplacePolicy).toBe("Retain");
  });

  const hubEstate = (generation: string, commitment: string | null) =>
    ({
      call: (service: string, action: string) => {
        if (service === "cloudformation" && action === "DescribeStacks") {
          return Promise.resolve({
            Stacks: [
              {
                StackId: "arn:aws:cloudformation:eu-central-1:444455556666:stack/wardensec-hub/x",
                StackName: "wardensec-hub",
                StackStatus: "UPDATE_COMPLETE",
                CreationTime: new Date(0),
                Parameters: [
                  { ParameterKey: "InstallId", ParameterValue: "abcdefgh" },
                  { ParameterKey: "AuthorityGeneration", ParameterValue: generation },
                  ...(commitment === null ? [] : [{ ParameterKey: "GenesisCommitment", ParameterValue: commitment }]),
                ],
              },
            ],
          });
        }
        return Promise.reject(new AwsCallError(service, action, "ValidationError", 400));
      },
    }) as unknown as ReadOnlyAws;

  async function card(
    generation: string,
    typed: Record<string, string>,
    positionZero: "present" | "absent" | { unread: string } | undefined,
  ) {
    const bound = bindCatalogue(CatalogueFile.parse(JSON.parse(JSON.stringify(catalogue))), {
      account: "444455556666",
      region: "eu-central-1",
    });
    if (!bound.ok) throw new Error("catalog did not bind");
    const act = bound.catalogue.acts.find((a) => a.id === "A18");
    if (act === undefined) throw new Error("no A18");
    const buckets: string[] = [];
    const resolution = await resolveSources(
      {
        aws: hubEstate(generation, LIVE),
        answers,
        account: "444455556666",
        region: "eu-central-1",
        partition: "aws",
        typed,
        ...(positionZero === undefined
          ? {}
          : {
              positionZero: (b: string) => {
                buckets.push(b);
                return Promise.resolve(positionZero);
              },
            }),
      },
      sourcesFor(bound.catalogue, act),
    );
    const parameters = parametersFor({
      catalogue: bound.catalogue,
      act,
      answers,
      capabilitiesSha256: null,
      resolution,
      extra: typed,
    });
    return {
      generation: parameters.AuthorityGeneration,
      commitment: parameters.GenesisCommitment,
      blocking: unreadBlocking(bound.catalogue, act, typed, resolution)
        .filter((b) => b.name === "AuthorityGeneration" || b.name === "GenesisCommitment")
        .map((b) => `${b.name}: ${b.unread.why}`),
      buckets,
    };
  }

  it("moves a founded generation exactly one on, with new setup words", async () => {
    const ok = await card("01", { GenesisCommitment: NEW }, "present");
    expect(ok.blocking).toEqual([]);
    expect(ok.generation).toBe("02");
    expect(ok.commitment).toBe(NEW);
    expect(ok.buckets).toEqual(["wardensec-authority-444455556666-abcdefgh-g01"]);
    expect((await card("09", { GenesisCommitment: NEW }, "present")).generation).toBe("10");
  });

  it("refuses an unfounded or unread generation, a second run, the last generation and a skipped one", async () => {
    const expectBlocked = async (p: Promise<{ blocking: string[] }>, why: RegExp) =>
      expect((await p).blocking.join("\n")).toMatch(why);
    await expectBlocked(
      card("02", { GenesisCommitment: NEW }, "absent"),
      /AuthorityGeneration: .*has no first signature yet/,
    );
    await expectBlocked(card("02", { GenesisCommitment: NEW }, { unread: "refused" }), /nothing could read/);
    await expectBlocked(card("02", { GenesisCommitment: NEW }, undefined), /nothing could read/);
    await expectBlocked(card("99", { GenesisCommitment: NEW }, "present"), /the last one/);
    await expectBlocked(
      card("01", { GenesisCommitment: NEW, AuthorityGeneration: "03" }, "present"),
      /exactly one generation, from 01 to 02/,
    );
    // Typing the value the refusal names does not get past it.
    await expectBlocked(
      card("02", { GenesisCommitment: NEW, AuthorityGeneration: "03" }, "absent"),
      /has no first signature yet/,
    );
  });

  it("needs new setup words, never the spent ones", async () => {
    await expect(card("01", {}, "present")).resolves.toMatchObject({
      blocking: [expect.stringMatching(/GenesisCommitment: .*new setup words.*warden setup code/)],
    });
    await expect(card("01", { GenesisCommitment: LIVE }, "present")).resolves.toMatchObject({
      blocking: [expect.stringMatching(/spent setup code/)],
    });
  });
});

// the catalogue of record, A00 and the card sentences.
describe("the catalog of record", () => {
  const built = catalogue;
  const at = (id: string) => built.acts.find((a) => a.id === id);

  it("builds every step and legacy entry of the record, in its order, under its titles, and nothing else", () => {
    expect(catalogueIssues(built)).toEqual([]);
    expect(built.acts.map((a) => [a.id, a.title])).toEqual(
      ACT_RECORD.filter((e) => e.status !== "reserved").map((e) => [e.id, e.title]),
    );
  });

  it("puts the hub at A06, the new code at A06b, first signature at A13, organization at A15, recovery at A18", () => {
    expect(at("A06")?.stack?.nameKey).toBe("hub");
    expect(at("A06b")?.stack?.nameKey).toBe("hub");
    expect(at("A13")?.title).toBe("First signature");
    expect(at("A15")?.title).toBe("Organization");
    expect(at("A18")?.stack?.nameKey).toBe("hub");
    // The ids setup's own sentences use are the catalogue's.
    for (const [, id] of Object.entries(ACT)) expect(at(id), id).toBeDefined();
  });

  it("leaves the ids v1.0 does not build empty, each with the reason, and never lends one", () => {
    const reserved = ACT_RECORD.filter((e) => e.status === "reserved").map((e) => e.id);
    // builds A17.
    expect(reserved).toEqual(["A12", "A13b", "A14", "A15b", "A19"]);
    for (const id of reserved) expect(at(id), id).toBeUndefined();
    for (const e of ACT_RECORD.filter((r) => r.status !== "act")) expect(e.why, e.id).toMatch(/\S{3}/);
  });

  it("runs first signature with no Watchdog step before it, and says so as posture (v1_note)", () => {
    const ids = built.acts.map((a) => a.id);
    expect(ids.slice(0, ids.indexOf("A13")).some((id) => /witness/i.test(at(id)?.title ?? ""))).toBe(false);
    expect(ACT_RECORD.find((e) => e.id === "A15b")?.why).toMatch(/posture, never as a refusal/);
    expect((at("A13")?.cardNotes ?? []).join(" ")).toMatch(/No Watchdog.*posture, not a refusal/);
  });

  it("keeps each legacy step straight after the step it belongs beside, with what retires it", () => {
    for (const e of ACT_RECORD.filter((r) => r.status === "legacy")) {
      expect(e.id, e.id).toMatch(/^A\d\db$/);
      const ids = built.acts.map((a) => a.id);
      expect(ids[ids.indexOf(e.id) - 1], e.id).toBe(e.id.slice(0, -1));
    }
  });

  it("starts with A00, a read-only local step verified by P0 that refuses nothing for assurance", () => {
    const a00 = at("A00");
    expect(a00).toMatchObject({ kind: "local", needs: [], verifiedBy: PREFLIGHT_ROW, optional: false });
    expect(a00?.stack).toBeUndefined();
    expect(a00?.disclosure.changes).toEqual([]);
    const notes = (a00?.cardNotes ?? []).join(" ");
    expect(notes).toContain("Assurance is offered and never required");
    expect(notes).toContain("private endpoint access");
    expect(notes).toContain("audit logging");
  });

  it("says on A11's step summary what a signature-requiring admission policy needs, and on A15's that the hub id is typed", () => {
    expect((at("A11")?.cardNotes ?? []).join(" ")).toMatch(/requires a signature on every image.*namespace exemption/);
    expect((at("A15")?.cardNotes ?? []).join(" ")).toMatch(/types this hub's account id themselves/);
  });

  it("verifies the first run by R13", () => {
    expect(at("A16")?.verifiedBy).toBe("R13");
  });

  it("fails the build on a step summary note that is not one short sentence, or too many of them", () => {
    const long = broken((c) => (c.acts[0] = { ...c.acts[0], cardNotes: ["x".repeat(401)] }));
    expect(catalogueIssues(long)).toContain("A00: a step summary note is not one sentence of at most 400 characters");
    const many = broken((c) => (c.acts[0] = { ...c.acts[0], cardNotes: ["a", "b", "c", "d", "e"] }));
    expect(catalogueIssues(many)).toContain("A00: more than four step summary notes");
  });
});

// (11): A00 states posture instead of refusing, and says which of its offers are changes to the customer's own cluster;
// A13 is browser genesis by default with the spare and the genesis choices, and one alarm channel is the minimum.
describe("the install steps after keeper authority changes", () => {
  const at = (id: string) => catalogue.acts.find((a) => a.id === id);
  const notes = (id: string) => (at(id)?.cardNotes ?? []).join(" ");

  it("says on A00's step summary which offers change your cluster, and which of those cannot be undone", () => {
    expect(notes("A00")).toMatch(/changes? to your cluster/);
    expect(notes("A00")).toMatch(/access entries.*cannot be undone/);
    expect(notes("A00")).toMatch(/network policy/);
  });

  it("says on A00's step summary what session cutoffs a single account gets instead of a service control policy", () => {
    expect(notes("A00")).toMatch(/no organization/i);
    expect(notes("A00")).toMatch(/permissions boundary/);
    expect(notes("A00")).toMatch(/termination protection/);
    expect(notes("A00")).toMatch(/Wardensec-Deploy/);
  });

  it("makes browser first signature the default, with one passkey and the spare offered, never required", () => {
    const a13 = at("A13");
    expect(a13?.purpose).toMatch(/in a browser/);
    expect(a13?.purpose).toMatch(/one passkey/);
    expect(notes("A13")).toMatch(/Make a passkey and sign.*receipt offers an optional spare/);
  });

  it("names the first signature choices, and says turning Defend on later takes effect at once with two or after 1 hour with one", () => {
    const n = notes("A13");
    for (const choice of ["channels", "assurance", "Defend", "egress", "model", "invite"])
      expect(n, choice).toContain(choice);
    expect(n).toMatch(/later takes effect at once with two approvers, or after 1 hour with one approver, with notice/);
  });

  it("asks for one alarm channel at the least, and recommends a second without requiring it", () => {
    expect(notes("A13")).toMatch(/one alarm channel/);
    expect(notes("A13")).toMatch(/second.*recommended, never required/);
  });

  it("keeps A13's step summary within four short sentences", () => {
    expect(catalogueIssues(catalogue)).toEqual([]);
    expect((at("A13")?.cardNotes ?? []).length).toBeLessThanOrEqual(4);
  });
});

// (13.2 M8): A16 starts the first run itself and says how long it may take.
describe("the first run starts itself", () => {
  const a16 = catalogue.acts.find((a) => a.id === "A16");
  it("says nobody starts it by hand, and what starts it", () => {
    expect(a16?.purpose).toMatch(/starts itself/);
    expect((a16?.cardNotes ?? []).join(" ")).toMatch(/Nothing to start by hand.*every two minutes/);
  });
  it("gives the bound it can stand behind and claims no measured duration", () => {
    expect((a16?.cardNotes ?? []).join(" ")).toMatch(/one-hour deadline.*not claimed before then/);
  });
});

// A17 deploys the Defend stack through setup's own CloudFormation executor (v1_note), and refuses before it plans:
// without an effective defend.enable, on a keyset the launcher's root chain does not hold, with acts still live when
// turning Defend off, and until the guard walk passes where an account is held in organisation mode.
describe("A17 Verifier and containment (DF-S35)", () => {
  const a17 = catalogue.acts.find((a) => a.id === "A17");
  const KEYSET = "c".repeat(64);
  const ROOTS = [
    { serial: 1, sha256: "a".repeat(64) },
    { serial: 2, sha256: KEYSET },
    { serial: 3, sha256: "e".repeat(64) },
  ];
  const ACCOUNT = "444455556666";
  const keepers = [
    { keeper_id: "K1", display: "Ada" },
    { keeper_id: "K2", display: "Grace" },
  ];
  const base: A17Input = {
    want: "on",
    enable: {
      effective: true,
      source: "record",
      release_keyset_sha256: KEYSET,
      hold: [{ account_id: ACCOUNT, mode: "account" }],
      scope: { accounts: [ACCOUNT], clusters: [] },
    },
    readbackConfirmed: false,
    installedRoots: ROOTS,
    liveActs: [],
    keepers,
    secondPath: "mail",
    monthlyUsd: 52.1,
    installMonthlyUsd: 200,
    whoCanChange: [],
  };

  it("is built, as the Defend stack through setup's own executor, after the first run and before recovery", () => {
    expect(ACT_RECORD.find((e) => e.id === "A17")?.status).toBe("act");
    const shipped = CatalogueFile.parse(JSON.parse(JSON.stringify(catalogue))).acts.find((act) => act.id === "A17");
    expect(shipped?.title).not.toMatch(/runtime/i);
    expect(a17?.title).toBe("Verifier and containment");
    expect(a17?.kind).toBe("stack");
    expect(a17?.stack?.nameKey).toBe("defend");
    expect(a17?.stack?.templateFile).toBe("wardensec-defend.yaml");
    expect(a17?.optional).toBe(true);
    const ids = catalogue.acts.map((a) => a.id);
    expect(ids.indexOf("A17")).toBe(ids.indexOf("A16") + 1);
    // This order's subject changed: the follow-on Defend acts A17b and A17c come between A17 and A18.
    expect(ids.indexOf("A17b")).toBe(ids.indexOf("A17") + 1);
    expect(ids.indexOf("A17c")).toBe(ids.indexOf("A17") + 2);
    expect(ids.indexOf("A18")).toBe(ids.indexOf("A17") + 3);
    for (const need of ["A06", "A10", "A13"]) expect(a17?.needs, need).toContain(need);
    expect((RELEASE_FILES as readonly string[]).includes("wardensec-defend.yaml")).toBe(true);
  });

  // member-defend is A17b's and the per-cluster pieces A17c's, each its own act with its own readback and resume point;
  // all three ring the gate's bell after genesis and apply nothing from this machine.
  it("builds A17b and A17c as follow-on Defend steps, each after the one before it", () => {
    for (const [id, title, need] of [
      ["A17b", "Defend's executor", "A17"],
      ["A17c", "Defend in each cluster", "A17b"],
    ] as const) {
      const act = catalogue.acts.find((a) => a.id === id);
      expect(ACT_RECORD.find((e) => e.id === id)?.status, id).toBe("act");
      expect(act?.title, id).toBe(title);
      expect(act?.kind, id).toBe("local");
      expect(act?.optional, id).toBe(true);
      expect(act?.needs, id).toEqual([need]);
      expect(act?.verifiedBy, id).toBe(a17?.verifiedBy);
    }
    const notes = (id: string) => (catalogue.acts.find((a) => a.id === id)?.cardNotes ?? []).join(" ");
    expect(notes("A17")).toMatch(/rings the install service's reconcile trigger/);
    expect(notes("A17")).toMatch(/deploy role and the roles that may use it/);
    expect(notes("A17b")).toContain("warden alerts confirm");
    const executor = catalogue.acts.find((a) => a.id === "A17b");
    expect(executor?.disclosure.creates.some((resource) => resource.name === "wardensec-member-defend")).toBe(true);
    expect(executor?.disclosure.cost).toContainEqual(
      expect.objectContaining({
        what: "Lambda functions",
        unit: "resource, billed per use",
      }),
    );
    expect(notes("A17c")).toMatch(/a later A05 keeps Defend's access entry/);
  });

  it("has a sentence for every Defend resource, a cost line for what is billed, and a failure line", () => {
    for (const name of ["defend", "member-defend", "defend-cluster"] as const) {
      const plan = planFor(name);
      expect(plan.creates.length, name).toBeGreaterThan(0);
      for (const line of plan.creates) expect(line.note.trim().length, `${name} ${line.type}`).toBeGreaterThan(20);
      expect(plan.failure.length, name).toBeGreaterThan(0);
    }
    const created = new Set(a17?.disclosure.creates.map((c) => c.type));
    expect(created.has("AWS::KMS::Key")).toBe(false);
    for (const type of ["AWS::EC2::NatGateway", "AWS::EC2::EIP", "AWS::Lambda::Function"])
      expect(created.has(type), type).toBe(true);
    const cost = new Map(
      (a17?.disclosure.cost ?? []).map((c) => [c.what, regionCost({ ...c, usdPerMonth: 0 }, "us-east-1").usdPerMonth]),
    );
    const rows = quotedRows("defend", pricingTemplate(ROOT, "defend"));
    for (const [label, kind] of [
      ["NAT gateway", "AWS::EC2::NatGateway"],
      ["Interface endpoints", "AWS::EC2::VPCEndpoint"],
      ["Public IPv4 address", "AWS::EC2::EIP"],
    ] as const) {
      const subtotal = rows
        .filter((row) => row.kind === kind)
        .reduce((sum, row) => sum + Math.round((row.usd_month ?? 0) * 100), 0);
      expect(cost.get(label) ?? 0, label).toBe(subtotal / 100);
    }
    expect(a17?.disclosure.onFailure.length).toBeGreaterThan(0);
  });

  it("makes the confirm key an HMAC key only the verifier may use to make the mailed words", () => {
    const template = parseTemplate(
      readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-boundaries.yaml"), "utf8"),
    ) as { Resources: Record<string, { Type: string; Properties: Record<string, unknown> }> };
    const key = template.Resources.ConfirmKey;
    expect(key?.Type).toBe("AWS::KMS::Key");
    expect(key?.Properties.KeySpec).toBe("HMAC_256");
    expect(key?.Properties.KeyUsage).toBe("GENERATE_VERIFY_MAC");
    const statements =
      (key?.Properties.KeyPolicy as { Statement: Record<string, unknown>[] } | undefined)?.Statement ?? [];
    // Only the verifier computes. Retirement is delegated through account IAM and denied to Warden roles.
    const sid = (id: string) => statements.find((s) => s.Sid === id);
    const deny = sid("OnlyTheVerifierComputesWords");
    expect(deny?.Effect).toBe("Deny");
    expect(deny?.Action).toBe("kms:GenerateMac");
    expect(JSON.stringify(deny?.Condition)).toContain("Wardensec-Defend-Verifier");
    expect(sid("NobodyVerifiesWords")).toMatchObject({ Effect: "Deny", Action: "kms:VerifyMac" });
    expect(sid("NoWardenKeyAdministration")?.Action).toEqual(
      expect.arrayContaining(["kms:CreateGrant", "kms:ScheduleKeyDeletion"]),
    );
    expect(JSON.stringify(sid("NoWardenKeyAdministration")?.Condition)).toContain("role/Wardensec-*");
  });

  it("says on its step summary it needs no Watchdog and no organization, names the hold mode, the confirm key and the dry runs", () => {
    const notes = (a17?.cardNotes ?? []).join(" ");
    expect(notes).toMatch(/no separate Watchdog and no organization/);
    expect(notes).toMatch(/hold mode.*each account/);
    expect(notes).toMatch(/confirm key/);
    expect(notes).toMatch(/one dry run per approver/);
    expect(notes).toMatch(/two approvers at once.*one approver after a confirmation and 30 minutes/);
  });

  it("proceeds on an effective enablement whose keyset this launcher's root chain holds", () => {
    const d = a17Decide(base);
    expect(d.kind).toBe("proceed");
    if (d.kind !== "proceed") return;
    expect(d.lines.join("\n")).toMatch(/account 444455556666: held in this account by re-assertion/);
    expect(d.lines.join("\n")).toContain("$200.00 a month, including $52.10 for Defend");
    expect(d.drills).toEqual([
      "Ada: test run with the four words from the Warden email. No hold or changes. Look for TEST RUN in email.",
      "Grace: test run with the four words from the Warden email. No hold or changes. Look for TEST RUN in email.",
    ]);
  });

  it("refuses a keyset mismatch, and accepts any root the chain carries forward (C40)", () => {
    const wrong = a17Decide({
      ...base,
      enable: { ...(base.enable as A17Enable), release_keyset_sha256: "f".repeat(64) },
    });
    expect(wrong.kind).toBe("refuse");
    if (wrong.kind === "refuse") expect(wrong.why).toMatch(/keyset .* is not a root this launcher's chain holds/);
    expect(keysetVerdict("a".repeat(64), ROOTS)).toEqual({ ok: true, serial: 1 });
    expect(keysetVerdict("not hex", ROOTS).ok).toBe(false);
  });

  it("refuses without an effective enablement, and a first signature choice until it was read back in the terminal", () => {
    expect(a17Decide({ ...base, enable: null }).kind).toBe("refuse");
    expect(a17Decide({ ...base, enable: { ...(base.enable as A17Enable), effective: false } }).kind).toBe("refuse");
    const genesis = { ...base, enable: { ...(base.enable as A17Enable), source: "genesis" as const } };
    const unread = a17Decide(genesis);
    expect(unread.kind).toBe("refuse");
    if (unread.kind === "refuse") expect(unread.why).toMatch(/read back in this terminal/);
    expect(a17Decide({ ...genesis, readbackConfirmed: true }).kind).toBe("proceed");
  });

  it("refuses off while steps are live, naming when they end and both ways to end them now", () => {
    const live = [
      { act_id: "x1", ends_at: "2026-10-20T04:10:00Z" },
      { act_id: "x2", ends_at: "2026-10-20T05:00:00Z" },
      { act_id: "x3", ends_at: "2026-10-20T09:14:00Z" },
    ];
    const d = a17Decide({ ...base, want: "off", liveActs: live });
    expect(d).toEqual({
      kind: "refuse",
      why: "3 actions are still in force; they end at 04:10, 05:00 and 09:14, or you can undo them now: with two approvers at once, with one approver after a confirmation and 30 minutes",
    });
    expect(a17Decide({ ...base, want: "off", liveActs: live.slice(0, 1) })).toEqual({
      kind: "refuse",
      why: "1 action is still in force; it ends at 04:10, or you can undo it now: with two approvers at once, with one approver after a confirmation and 30 minutes",
    });
    expect(a17Decide({ ...base, want: "off" }).kind).toBe("proceed");
  });

  // The launch release offers hold mode `account` only; an account signed into organisation mode is refused with words,
  // whatever a guard walk would say, and nothing is planned.
  it("refuses an account held in organization mode in v1.0, and walks nothing in account mode", () => {
    const org: A17Input = {
      ...base,
      enable: {
        ...(base.enable as A17Enable),
        hold: [
          { account_id: ACCOUNT, mode: "account" },
          { account_id: "111122223333", mode: "organisation", policy_ids: { hold: "p-1", hub: "p-2", sts: "p-3" } },
        ],
        scope: { accounts: [ACCOUNT, "111122223333"], clusters: [] },
      },
    };
    expect(a17Decide(org)).toEqual({ kind: "refuse", why: ORGANISATION_HOLD_REFUSED("111122223333") });
    expect(
      a17Decide({ ...org, enable: { ...(org.enable as A17Enable), hold: [org.enable?.hold[0] as HoldMode] } }),
    ).toMatchObject({ kind: "refuse", why: expect.stringMatching(/no hold mode signed/) });
    expect(
      a17Decide({
        ...org,
        enable: {
          ...(org.enable as A17Enable),
          scope: { accounts: [ACCOUNT], clusters: [] },
          hold: [org.enable?.hold[0] as HoldMode],
        },
      }).kind,
    ).toBe("proceed");
    const missing = a17Decide({ ...org, enable: { ...(org.enable as A17Enable), hold: [] } });
    expect(missing.kind).toBe("refuse");
  });

  it("dry runs each approver through the path the policy names, the terminal when the policy says so", () => {
    expect(drillPlan(keepers.slice(0, 1), "terminal")).toEqual([
      "Ada: test run with a signature from the terminal. No hold or changes. Look for TEST RUN in email.",
    ]);
    expect(dollarLine(51.1, 200)).toBe(
      `With Defend, the install costs about $200.00 a month, including $51.10 for Defend. ${PRICES.source}.`,
    );
  });

  // carry: A17's drill step is the install drill's own words (src/defend/drill.ts), not a second copy of them, and the
  // card names the undo command shipped.
  it("plans its dry runs with the install dry run's own lines, one per approver id, and names the real undo command", () => {
    for (const path of ["mail", "terminal"] as const)
      expect(drillPlan(keepers, path)).toEqual(installDrillLines(["Ada", "Grace"], drillPath(path)));
    // One line per keeper id, even where two keepers print the same way.
    const twins = [
      { keeper_id: "K1", display: "an approver" },
      { keeper_id: "K2", display: "an approver" },
      { keeper_id: "K1", display: "an approver" },
    ];
    expect(drillPlan(twins, "mail")).toHaveLength(2);
    expect(drillPlan([], "mail")).toEqual([]);
    const notes = (a17?.cardNotes ?? []).join(" ");
    expect(notes).toMatch(
      /warden defend undo --print <act12>, which prints the undo for you to run with the deploy role/,
    );
    // The command the card names is the one the launcher parses (src/cli/defend-undo.test.ts holds it landed).
    expect(parseArgv(["defend", "undo", "--print", "0123456789ab"])).toMatchObject({ name: "defend", action: "undo" });
  });

  it("plans the member-defend and cluster templates without publishing them, and says so on the step summary", () => {
    for (const file of ["wardensec-member-defend.yaml", "wardensec-defend-cluster.yaml"])
      expect((RELEASE_FILES as readonly string[]).includes(file), file).toBe(false);
    expect(
      planSet()
        .filter((p) => releaseFileFor(p) === null)
        .map((p) => p.template),
    ).toEqual(["member", "member-defend", "defend-cluster"]);
    // This note's subject changed: A17b deploys member-defend through the gate from the V2 release's files.
    expect((a17?.cardNotes ?? []).join(" ")).toMatch(
      /A17b adds the roles Defend steps through, wardensec-member-defend\.yaml/,
    );
  });

  it("turns the hub's Defend statements on at the next hub step once the Defend stack exists", async () => {
    const stack = (name: string, status: string, parameters: Record<string, string> = {}) => ({
      Stacks: [
        {
          StackId: `arn:aws:cloudformation:eu-central-1:444455556666:stack/${name}/x`,
          StackName: name,
          StackStatus: status,
          CreationTime: new Date(0),
          Parameters: Object.entries(parameters).map(([ParameterKey, ParameterValue]) => ({
            ParameterKey,
            ParameterValue,
          })),
        },
      ],
    });
    const estate = (defendStatus: string | null) =>
      ({
        call: (_s: string, _a: string, params: Record<string, unknown>) =>
          params.StackName === "wardensec-hub"
            ? Promise.resolve(stack("wardensec-hub", "UPDATE_COMPLETE", { DefendEnabled: "no" }))
            : defendStatus === null
              ? Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400))
              : Promise.resolve(stack("wardensec-defend", defendStatus)),
      }) as unknown as ReadOnlyAws;
    const answers = Answers.parse({
      v: 1,
      region: "eu-central-1",
      zone: "wardensec.example.com",
      cluster: "demo-cluster",
      whereDnsLives: "elsewhere",
      alertEmail: "you@example.com",
      releaseBucket: "wardensec-releases-123456789012",
      release: "v0.4.1",
      repositoryUrl: "https://github.com/example/warden",
      firstOperatorEmail: "you@example.com",
      trailLogGroupName: "/aws/cloudtrail/org",
      wardensecSourceAddressPrefix: "10.42.7.",
      stateRetentionDays: "30",
      watchScope: "this-account",
      consoleProvider: "alb-cognito",
      nodeGroupName: "wardensec",
    });
    const read = async (status: string | null) =>
      (
        await resolveSources(
          { aws: estate(status), answers, account: ACCOUNT, region: "eu-central-1", partition: "aws" },
          new Set(["defendEnabled"] as const),
        )
      ).values.get("defendEnabled");
    expect(await read("CREATE_COMPLETE")).toBe("yes");
    expect(await read("ROLLBACK_COMPLETE")).toBe("no");
    expect(await read(null)).toBe("no");
  });

  it("sources every Defend parameter from a read or a refusal, never the template's default", async () => {
    const bound = bindCatalogue(CatalogueFile.parse(JSON.parse(JSON.stringify(catalogue))), {
      account: ACCOUNT,
      region: "eu-central-1",
    });
    if (!bound.ok) throw new Error("catalog did not bind");
    const act = bound.catalogue.acts.find((a) => a.id === "A17");
    if (act === undefined) throw new Error("no A17");
    expect(act.stack?.name).toBe("wardensec-defend");
    const answers = Answers.parse({
      v: 1,
      region: "eu-central-1",
      zone: "wardensec.example.com",
      cluster: "demo-cluster",
      whereDnsLives: "elsewhere",
      alertEmail: "you@example.com",
      releaseBucket: "wardensec-releases-123456789012",
      release: "v0.4.1",
      repositoryUrl: "https://github.com/example/warden",
      firstOperatorEmail: "you@example.com",
      trailLogGroupName: "/aws/cloudtrail/org",
      wardensecSourceAddressPrefix: "10.42.7.",
      stateRetentionDays: "30",
      watchScope: "this-account",
      consoleProvider: "alb-cognito",
      nodeGroupName: "wardensec",
    });
    const resolution = await resolveSources(
      { aws: defendEstate(), answers, account: ACCOUNT, region: "eu-central-1", partition: "aws" },
      sourcesFor(bound.catalogue, act),
    );
    const p = parametersFor({ catalogue: bound.catalogue, act, answers, capabilitiesSha256: null, resolution });
    expect(p.StateBucket).toBe("wardensec-state-444455556666-abcdefgh");
    expect(p.AuthorityBucket).toBe("wardensec-authority-444455556666-abcdefgh-g01");
    expect([p.ClusterSubnetCidr1, p.ClusterSubnetCidr2, p.ClusterSubnetCidr3, p.ClusterSubnetCidr4]).toEqual([
      "10.0.1.0/24",
      "10.0.2.0/24",
      "",
      "",
    ]);
    expect([p.ClusterRouteTable1, p.ClusterRouteTable2, p.ClusterRouteTable3, p.ClusterRouteTable4]).toEqual([
      "rtb-0aaaaaaaa",
      "rtb-0bbbbbbbb",
      "",
      "",
    ]);
    expect(p.HubVpcId).toBe("vpc-0123456789");
    expect(p.OrgId).toBe("");
    expect(p.SigningHost).toBe("sign.wardensec.example.com");
    expect(Object.hasOwn(p, "TrailBus")).toBe(false);
    // the code signing config and the signed-code bucket are the hub's outputs.
    expect(p.CodeSigningConfigArn).toBe(CSC_ARN);
    expect(p.SignedCodeBucket).toBe("wardensec-signed-444455556666-abcdefgh");
    // With no read of the release manifest or the genesis record on this run (no setup session), the signed verifier
    // (its key and digest) and the genesis hash are refused, and so is a first install's runtime version.
    const blocking = unreadBlocking(bound.catalogue, act, {}, resolution).map((b) => b.name);
    expect(blocking.sort()).toEqual([
      "GenesisSha256",
      "VerifierCodeSha256",
      "VerifierRuntimeVersionArn",
      "VerifierSignedKey",
    ]);
    const typed = {
      GenesisSha256: "d".repeat(64),
      VerifierCodeSha256: `${"A".repeat(43)}=`,
      VerifierRuntimeVersionArn: `arn:aws:lambda:eu-central-1::runtime:${"0".repeat(64)}`,
      VerifierSignedKey: `signed/wardensec-verifier/${"e".repeat(64)}/job`,
    };
    expect(unreadBlocking(bound.catalogue, act, typed, resolution)).toEqual([]);
  });

  // The founder's rule: nothing a read can answer is typed. The release zip's digest comes from the release's own
  // release.json and the genesis hash from position 0 of the authority bucket, both through setup's session. The
  // verifier the stack runs is that zip as this account's own profile signed it, so the pinned digest is the signed
  // zip's, and the key is under signed/wardensec-verifier/<the release digest>/.
  const VERIFIER_HEX = "ab".repeat(32);
  const SIGNED_HEX = "5e".repeat(32);
  const GENESIS_HEX = "cd".repeat(32);
  const SIGNED_KEY = `signed/wardensec-verifier/${VERIFIER_HEX}/job-1`;
  const reads = (asked: string[] = [], signs: SignedVerifierAt[] = []) => ({
    verifierSha256: () => Promise.resolve({ sha256: VERIFIER_HEX }),
    genesisSha256: (bucket: string) => {
      asked.push(bucket);
      return Promise.resolve({ sha256: GENESIS_HEX });
    },
    signedVerifier: (at: SignedVerifierAt) => {
      signs.push(at);
      return Promise.resolve({ key: at.carriedKey ?? SIGNED_KEY, sha256: SIGNED_HEX });
    },
  });
  const a17Answers = () =>
    Answers.parse({
      v: 1,
      region: "eu-central-1",
      zone: "wardensec.example.com",
      cluster: "demo-cluster",
      whereDnsLives: "elsewhere",
      alertEmail: "you@example.com",
      releaseBucket: "wardensec-releases-123456789012",
      release: "v0.4.1",
      repositoryUrl: "https://github.com/example/warden",
      firstOperatorEmail: "you@example.com",
      trailLogGroupName: "/aws/cloudtrail/org",
      wardensecSourceAddressPrefix: "10.42.7.",
      stateRetentionDays: "30",
      watchScope: "this-account",
      consoleProvider: "alb-cognito",
      nodeGroupName: "wardensec",
    });
  const DERIVED = new Set(["verifierCodeSha256", "verifierSignedKey", "genesisSha256"] as const);

  // The signer zip is signed with the install's own profile, but the card plans
  // its key and digest from the release's zip digest, so reading signs nothing and the plan hash does not wait for a
  // job; the run is told what to sign and settles the planned values after the approval (dispatch.ts settleSigner).
  it("plans the signer zip's key and digest for A10 from its release digest, and hands the run what to sign", async () => {
    const SIGNER_HEX = "9a".repeat(32);
    const toSign: SignerToSign[] = [];
    const r = await resolveSources(
      {
        aws: defendEstate(),
        answers: a17Answers(),
        account: ACCOUNT,
        region: "eu-central-1",
        partition: "aws",
        defend: {
          ...reads(),
          signerSha256: () => Promise.resolve({ sha256: SIGNER_HEX }),
          signerPlanned: (planned: SignerToSign) => void toSign.push(planned),
        },
      },
      new Set(["codeSigningConfigArn", "signedCodeBucket", "signerSignedKey", "signerCodeSha256"] as const),
    );
    expect(r.unread).toEqual([]);
    expect(toSign).toEqual([
      {
        at: {
          profileName: "wardensec_profile_0",
          signedBucket: "wardensec-signed-444455556666-abcdefgh",
          releaseSha256: SIGNER_HEX,
          carriedKey: null,
        },
        carriedSha256: "",
      },
    ]);
    expect(r.values.get("signerSignedKey")).toBe(plannedSignedKey("wardensec-signer.zip", SIGNER_HEX));
    expect(r.values.get("signerCodeSha256")).toBe(plannedSignedSha256("wardensec-signer.zip", SIGNER_HEX));
    expect(r.values.get("codeSigningConfigArn")).toBe(CSC_ARN);
    // Nothing planned is a key or a digest a stack could be given.
    expect(isPlannedSigned(r.values.get("signerSignedKey") ?? "")).toBe(true);
    expect(isSignedKeyFor(r.values.get("signerSignedKey") ?? "", "wardensec-signer.zip", SIGNER_HEX)).toBe(false);
    // The release lists no usable digest: nothing is planned, and the sentence says why.
    const none = await resolveSources(
      {
        aws: defendEstate(),
        answers: a17Answers(),
        account: ACCOUNT,
        region: "eu-central-1",
        partition: "aws",
        defend: { ...reads(), signerSha256: () => Promise.resolve({ sha256: "not a digest" }) },
      },
      new Set(["signerSignedKey", "signerCodeSha256"] as const),
    );
    expect(none.unread.map((u) => u.source).sort()).toEqual(["signerCodeSha256", "signerSignedKey"]);
    const a10 = (await import("./acts/a10.js")).A10;
    const mapped = new Map((a10.stack?.parameters ?? []).map((p) => [p.name, p.from]));
    expect(mapped.get("CodeSigningConfigArn")).toBe("codeSigningConfigArn");
    expect(mapped.get("SignedCodeBucket")).toBe("signedCodeBucket");
    expect(mapped.get("SignerSignedKey")).toBe("signerSignedKey");
    expect(mapped.get("SignerCodeSha256")).toBe("signerCodeSha256");
  });

  it("pins the signed verifier zip's digest and key, signed from release.json's zip, and reads the first-signature hash from position 0 on a first install", async () => {
    const asked: string[] = [];
    const signs: SignedVerifierAt[] = [];
    const r = await resolveSources(
      {
        aws: defendEstate(),
        answers: a17Answers(),
        account: ACCOUNT,
        region: "eu-central-1",
        partition: "aws",
        defend: reads(asked, signs),
      },
      DERIVED,
    );
    expect(r.unread).toEqual([]);
    expect(signs).toEqual([
      {
        profileName: "wardensec_profile_0",
        signedBucket: "wardensec-signed-444455556666-abcdefgh",
        releaseSha256: VERIFIER_HEX,
        carriedKey: null,
      },
    ]);
    expect(r.values.get("verifierSignedKey")).toBe(SIGNED_KEY);
    expect(r.values.get("verifierCodeSha256")).toBe(Buffer.from(SIGNED_HEX, "hex").toString("base64"));
    expect(r.values.get("verifierCodeSha256")).toMatch(/^[A-Za-z0-9+/]{43}=$/);
    expect(r.values.get("genesisSha256")).toBe(GENESIS_HEX);
    expect(asked).toEqual(["wardensec-authority-444455556666-abcdefgh-g01"]);
    expect(r.provenance.get("genesisSha256")).toMatch(/r\/000000000000\.json/);
  });

  it("refuses a stack whose carried digest or first-signature hash differs from the release and the record", async () => {
    const same = {
      Release: "v0.4.1",
      VerifierSignedKey: SIGNED_KEY,
      VerifierCodeSha256: Buffer.from(SIGNED_HEX, "hex").toString("base64"),
      GenesisSha256: GENESIS_HEX,
    };
    const run = (params: Record<string, string>) =>
      resolveSources(
        {
          aws: defendEstate(params),
          answers: a17Answers(),
          account: ACCOUNT,
          region: "eu-central-1",
          partition: "aws",
          defend: reads(),
          // the release this run carries is a release fact, not an answer.
          release: { bucket: "wardensec-release-444455556666-abcdefgh", release: "v0.4.1" },
        },
        DERIVED,
      );
    expect((await run(same)).unread).toEqual([]);
    const swapped = await run({ ...same, VerifierCodeSha256: `${"Z".repeat(43)}=`, GenesisSha256: "e".repeat(64) });
    expect(swapped.unread.map((u) => u.source).sort()).toEqual(["genesisSha256", "verifierCodeSha256"]);
    for (const u of swapped.unread) expect(u.why).toMatch(/changed outside Warden/);
    // A new release moves the digest: the stack's old one is not a mismatch, and the newly signed zip's is taken.
    const upgrade = await run({
      ...same,
      Release: "v0.4.0",
      VerifierSignedKey: `signed/wardensec-verifier/${"0".repeat(64)}/job-0`,
      VerifierCodeSha256: `${"Z".repeat(43)}=`,
    });
    expect(upgrade.unread).toEqual([]);
    expect(upgrade.values.get("verifierCodeSha256")).toBe(same.VerifierCodeSha256);
  });

  it("says so when the first-signature record is not written yet, or the release manifest cannot be read", async () => {
    const r = await resolveSources(
      {
        aws: defendEstate(),
        answers: a17Answers(),
        account: ACCOUNT,
        region: "eu-central-1",
        partition: "aws",
        defend: {
          verifierSha256: () => Promise.resolve({ unread: "reading release.json was refused" }),
          genesisSha256: () => Promise.resolve("absent" as const),
        },
      },
      DERIVED,
    );
    const why = new Map(r.unread.map((u) => [u.source, u.why]));
    expect(why.get("verifierCodeSha256")).toMatch(/refused/);
    expect(why.get("genesisSha256")).toMatch(/not written yet/);
    expect(r.values.has("verifierCodeSha256")).toBe(false);
  });
});

// The estate A17 reads: the hub stack's outputs, the resident cluster's control-plane subnets and their route tables
// (the second subnet on the VPC's main table), and no Defend stack yet.
const CSC_ARN = "arn:aws:lambda:eu-central-1:444455556666:code-signing-config:csc-0123456789abcdef0";

// What A02 leaves in every estate an act runs in: the base, carrying the install's id.
function baseStack(installId: string): Record<string, unknown> {
  return {
    StackId: "arn:aws:cloudformation:eu-central-1:444455556666:stack/wardensec-base/x",
    StackName: "wardensec-base",
    StackStatus: "CREATE_COMPLETE",
    CreationTime: new Date(0),
    Parameters: [{ ParameterKey: "InstallId", ParameterValue: installId }],
    Outputs: [
      {
        OutputKey: "SecretsKeyArn",
        OutputValue: "arn:aws:kms:eu-central-1:444455556666:key/00000000-0000-4000-8000-000000000004",
      },
      {
        OutputKey: "LedgerKeyArn",
        OutputValue: "arn:aws:kms:eu-central-1:444455556666:key/00000000-0000-4000-8000-000000000001",
      },
    ],
  };
}

function defendEstate(defendParameters?: Record<string, string>): ReadOnlyAws {
  return {
    call: (service: string, action: string, params: Record<string, unknown>) => {
      const ok = (v: unknown) => Promise.resolve(v);
      if (service === "cloudformation" && action === "DescribeStacks" && params.StackName === "wardensec-defend") {
        if (defendParameters === undefined)
          return Promise.reject(new AwsCallError(service, action, "ValidationError", 400));
        return ok({
          Stacks: [
            {
              StackId: "arn:aws:cloudformation:eu-central-1:444455556666:stack/wardensec-defend/x",
              StackName: "wardensec-defend",
              StackStatus: "UPDATE_COMPLETE",
              CreationTime: new Date(0),
              Parameters: Object.entries({ InstallId: "abcdefgh", ...defendParameters }).map(
                ([ParameterKey, ParameterValue]) => ({
                  ParameterKey,
                  ParameterValue,
                }),
              ),
              Outputs: [],
            },
          ],
        });
      }
      if (service === "cloudformation" && action === "DescribeStacks" && params.StackName === "wardensec-boundaries")
        return ok({
          Stacks: [
            {
              ...baseStack("abcdefgh"),
              StackName: "wardensec-boundaries",
              Outputs: [
                {
                  OutputKey: "ConfirmKeyArn",
                  OutputValue: "arn:aws:kms:eu-central-1:444455556666:key/00000000-0000-4000-8000-000000000005",
                },
              ],
            },
          ],
        });
      if (service === "cloudformation" && action === "DescribeStacks" && params.StackName === "wardensec-base") {
        return ok({ Stacks: [baseStack("abcdefgh")] });
      }
      if (service === "cloudformation" && action === "DescribeStacks") {
        if (params.StackName !== "wardensec-hub")
          return Promise.reject(new AwsCallError(service, action, "ValidationError", 400));
        return ok({
          Stacks: [
            {
              StackId: "arn:aws:cloudformation:eu-central-1:444455556666:stack/wardensec-hub/x",
              StackName: "wardensec-hub",
              StackStatus: "UPDATE_COMPLETE",
              CreationTime: new Date(0),
              Parameters: [{ ParameterKey: "InstallId", ParameterValue: "abcdefgh" }],
              Outputs: [
                { OutputKey: "StateBucketName", OutputValue: "wardensec-state-444455556666-abcdefgh" },
                { OutputKey: "AuthorityBucketName", OutputValue: "wardensec-authority-444455556666-abcdefgh-g01" },
                { OutputKey: "CodeSigningConfigArn", OutputValue: CSC_ARN },
                { OutputKey: "SignedCodeBucketName", OutputValue: "wardensec-signed-444455556666-abcdefgh" },
                { OutputKey: "CodeSigningProfileName", OutputValue: "wardensec_profile_0" },
              ],
            },
          ],
        });
      }
      if (service === "eks" && action === "DescribeCluster")
        return ok({
          cluster: {
            resourcesVpcConfig: {
              vpcId: "vpc-0123456789",
              clusterSecurityGroupId: "sg-0cccccccc",
              subnetIds: ["subnet-0aaaaaaaa", "subnet-0bbbbbbbb"],
            },
          },
        });
      if (service === "ec2" && action === "DescribeSubnets")
        return ok({
          Subnets: [
            { SubnetId: "subnet-0bbbbbbbb", CidrBlock: "10.0.2.0/24" },
            { SubnetId: "subnet-0aaaaaaaa", CidrBlock: "10.0.1.0/24" },
          ],
        });
      if (service === "ec2" && action === "DescribeRouteTables")
        return ok({
          RouteTables: [
            { RouteTableId: "rtb-0aaaaaaaa", Associations: [{ SubnetId: "subnet-0aaaaaaaa" }] },
            { RouteTableId: "rtb-0bbbbbbbb", Associations: [{ Main: true }] },
          ],
        });
      if (service === "organizations")
        return Promise.reject(new AwsCallError(service, action, "AWSOrganizationsNotInUseException", 400));
      return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
    },
  } as unknown as ReadOnlyAws;
}

// A17 in one account. A genesis Defend choice is read back in the terminal, every field and the keyset as seal words,
// and nothing is deployed until the founder types yes against matching keysets; the verifier's reserved concurrency is
// the account's to allow; the card and the terminal name who can change the path.
describe("A17 in one account", () => {
  const ACCOUNT = "444455556666";
  const a17 = catalogue.acts.find((a) => a.id === "A17");
  const readback = (keyset_match: boolean) =>
    ({
      ok: true,
      list: ["Defend: on from the first signature; kinds of action: identity"],
      lines: [
        "Defend: on from the first signature; kinds of action: identity",
        "Type yes to deploy Defend with exactly these choices.",
      ],
      carried_keyset: "alpha beta gamma",
      verified_keyset: keyset_match ? "alpha beta gamma" : "delta echo foxtrot",
      keyset_match,
    }) as const;

  it("prints the readback and proceeds only on yes against matching keysets", () => {
    const yes = genesisReadbackStep(readback(true), "yes");
    expect(yes.confirmed).toBe(true);
    expect(yes.lines[0]).toMatch(/Defend: on from the first signature/);
    expect(genesisReadbackStep(readback(true), "y").confirmed).toBe(false);
    expect(genesisReadbackStep(readback(false), "yes").confirmed).toBe(false);
    const none = genesisReadbackStep(
      { ok: false, why: "There is no verified first signature Defend choice to read back." },
      "yes",
    );
    expect(none).toEqual({
      lines: ["There is no verified first signature Defend choice to read back."],
      confirmed: false,
    });
  });

  it("turns the carried first signature choice into the enablement A17 decides on, effective only once read back", () => {
    const carried = {
      classes: ["identity" as const],
      scope: { accounts: [ACCOUNT], clusters: [] },
      hold: [{ account_id: ACCOUNT, mode: "account" as const }],
      release_keyset_sha256: "c".repeat(64),
      settings: { breakglass: [], other: {} },
    };
    const enable = enableFromGenesis(carried, true);
    expect(enable).toMatchObject({ source: "genesis", effective: true, release_keyset_sha256: "c".repeat(64) });
    const base = {
      want: "on" as const,
      enable,
      installedRoots: [{ serial: 1, sha256: "c".repeat(64) }],
      liveActs: [],
      keepers: [{ keeper_id: "K1", display: "Ada" }],
      secondPath: "mail" as const,
      monthlyUsd: 52.1,
      installMonthlyUsd: 200,
      whoCanChange: [
        "The account's root user, always",
        "arn:aws:iam::444455556666:role/Wardensec-Deploy (the deploy role)",
      ],
    };
    expect(a17Decide({ ...base, readbackConfirmed: false }).kind).toBe("refuse");
    const ok = a17Decide({ ...base, readbackConfirmed: genesisReadbackStep(readback(true), "yes").confirmed });
    expect(ok.kind).toBe("proceed");
    if (ok.kind === "proceed")
      expect(ok.lines.join("\n")).toMatch(/Who can change Defend's code:\n {2}The account's root user/);
    expect(enableFromGenesis(carried, false).effective).toBe(false);
  });

  it("reserves the verifier's concurrency only where the account says so, and keeps what a re-run finds", async () => {
    const spec = ACT_SPECS.find((s) => s.id === "A17");
    expect(spec?.stack?.parameters).toContainEqual({ name: "ReserveConcurrency", from: "verifierReserveConcurrency" });
    // DefendAccounts is the gate's, from the signed scope, each time it deploys the stack.
    expect(Object.keys(spec?.stack?.defaulted ?? {})).toEqual([
      "DeploymentStage",
      "VerifierSignedVersion",
      "EnclaveCidr",
      "DefendAccounts",
    ]);
    const answers = Answers.parse({
      v: 1,
      region: "eu-central-1",
      zone: "wardensec.example.com",
      cluster: "demo-cluster",
      whereDnsLives: "elsewhere",
      alertEmail: "you@example.com",
      releaseBucket: "wardensec-releases-123456789012",
      release: "v0.4.1",
      repositoryUrl: "https://github.com/example/warden",
      firstOperatorEmail: "you@example.com",
      trailLogGroupName: "/aws/cloudtrail/org",
      wardensecSourceAddressPrefix: "10.42.7.",
      stateRetentionDays: "30",
      watchScope: "this-account",
      consoleProvider: "alb-cognito",
      nodeGroupName: "wardensec",
    });
    const estate = (carried: string | null) =>
      ({
        call: (_s: string, _a: string, params: Record<string, unknown>) =>
          carried === null || params.StackName !== "wardensec-defend"
            ? Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400))
            : Promise.resolve({
                Stacks: [
                  {
                    StackId: "arn:aws:cloudformation:eu-central-1:444455556666:stack/wardensec-defend/x",
                    StackName: "wardensec-defend",
                    StackStatus: "UPDATE_COMPLETE",
                    CreationTime: new Date(0),
                    Parameters: [{ ParameterKey: "ReserveConcurrency", ParameterValue: carried }],
                  },
                ],
              }),
      }) as unknown as ReadOnlyAws;
    const read = (carried: string | null) =>
      resolveSources(
        { aws: estate(carried), answers, account: ACCOUNT, region: "eu-central-1", partition: "aws" },
        new Set(["verifierReserveConcurrency"] as const),
      );
    const first = await read(null);
    expect(first.values.get("verifierReserveConcurrency")).toBe("no");
    expect(first.provenance.get("verifierReserveConcurrency")).toMatch(/100 or more unreserved/);
    expect((await read("yes")).values.get("verifierReserveConcurrency")).toBe("yes");
  });

  it("says on its step summary how to end a containment yourself, and that the isolated network costs money", () => {
    expect(a17?.purpose).toMatch(/small, reversible and ends on its own/);
    const priced = quotedRows("defend", pricingTemplate(ROOT, "defend"));
    const cents = priced.reduce((sum, row) => sum + Math.round((row.usd_month ?? 0) * 100), 0);
    expect(cents).toBeGreaterThan(0);
    expect(
      a17?.disclosure.cost.reduce(
        (sum, line) => sum + Math.round(regionCost({ ...line, usdPerMonth: 0 }, "us-east-1").usdPerMonth * 100),
        0,
      ),
    ).toBe(cents);
  });
});

// (7.3;-8): A17's decision in the walk. Before A17 plans anything, and so before the verifier zip is signed, the
// launcher folds the ledger itself, reads a genesis Defend choice back in this terminal with both keysets as seal
// words, takes only a typed yes, names who can change Defend's code, and decides.
describe("A17 in setup: the fold, the terminal readback and who can change Defend", () => {
  const K1 = keeperId(1);
  const ROLE = `arn:aws:iam::${LEDGER_ACCOUNT}:role/Admin`;
  // a ledger, folded as A17 folds it, with the hub role's readback tag as the walk's own write left it.
  type Founded = { readonly L: Ledger; readonly g: { readonly hash: string }; readonly a: Key };
  // genesis carries a Defend licence with its Defend choice unless `licensed` is false.
  const genesisWith = (defend: Json | null, witness = true, licensed = true): Founded => {
    const L = new Ledger();
    const a = newKey(K1);
    const g = L.genesis([a], undefined, {
      ...(licensed ? { license: defendTestLicense(LEDGER_ACCOUNT, L.t - 86_400_000) } : {}),
      ...(witness
        ? {
            witness: {
              account_id: LEDGER_ACCOUNT,
              region: "eu-west-1",
              checkpoint_spki: L.witnessSpki(),
              notice_policy_sha256: "d".repeat(64),
            },
          }
        : {}),
      ...(defend === null ? {} : { defend }),
    });
    return { L, g, a };
  };
  const defendChoice = (keyset: string): Json => ({
    classes: ["identity", "contain"],
    scope: { accounts: [LEDGER_ACCOUNT], clusters: [] },
    hold: [{ account_id: LEDGER_ACCOUNT, mode: "account" }],
    release_keyset_sha256: keyset,
    settings: { breakglass: [{ arn: ROLE, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
  });
  const who: WhoCanChange = {
    deployRoleArn: `arn:aws:iam::${LEDGER_ACCOUNT}:role/Wardensec-Deploy`,
    identities: [
      { arn: `arn:aws:iam::${LEDGER_ACCOUNT}:role/Wardensec-Deploy`, actions: ["lambda:UpdateFunctionCode"] },
      { arn: ROLE, actions: ["lambda:UpdateFunctionCode", "signer:StartSigningJob"] },
    ],
    unread: [`arn:aws:iam::${LEDGER_ACCOUNT}:user/odd`],
  };
  const walk = async (
    ledger: Founded | null,
    answer: string | null,
    o: {
      readonly tag?: string;
      readonly writeFails?: boolean;
      readonly writeIgnored?: boolean;
      readonly blocked?: string;
    } = {},
  ) => {
    const said: string[] = [];
    const questions: string[] = [];
    const asked: string[][] = [];
    const written: string[] = [];
    const answers: string[] = [];
    const slept: number[] = [];
    let tag: string | null = o.tag ?? null;
    const state = (): FoldState | null =>
      ledger === null
        ? null
        : fold(ledger.L.input({ commitments: { ...ledger.L.input().commitments, a17_readback: tag } }), ledger.L.now());
    const reads: A17Reads = {
      fold: () => {
        const s = state();
        return Promise.resolve(s === null ? { unread: "the bucket answered AccessDenied" } : { state: s });
      },
      principals: () => Promise.resolve([ROLE, `arn:aws:iam::${LEDGER_ACCOUNT}:user/odd`]),
      whoCanChange: (principals) => {
        asked.push([...principals]);
        return Promise.resolve(who);
      },
    };
    const result = await a17Walk({
      reads,
      write: {
        ready: () => Promise.resolve(o.blocked === undefined ? { ok: true as const } : { blocked: o.blocked }),
        // The install service tags what a17ReadbackRecord gives for the genesis it is handed (src/gate/readback.ts).
        recordReadback: ({ genesis_hash, answer }) => {
          const value = a17ReadbackRecord(genesis_hash) ?? "";
          written.push(value);
          answers.push(answer);
          if (o.writeFails === true) return Promise.resolve({ failed: "AccessDenied" });
          if (o.writeIgnored !== true) tag = value;
          return Promise.resolve({ ok: true as const });
        },
      },
      ask:
        answer === null
          ? null
          : (q) => {
              questions.push(q);
              return Promise.resolve(answer);
            },
      say: (lines) => void said.push(...lines),
      monthlyUsd: 52.1,
      installMonthlyUsd: 200,
      // The settle wait after the write sleeps nothing here; its bound counts the slept total.
      sleep: (ms) => {
        slept.push(ms);
        return Promise.resolve();
      },
    });
    return { result, said: said.join("\n"), questions, asked, written, answers, slept };
  };

  it("holds the root built into this launcher by its SHA-256", () => {
    const bytes = readFileSync(resolve(ROOT, "src/release/data/root-1.txt"));
    expect(BUILT_IN_ROOT_SHA256).toBe(createHash("sha256").update(bytes).digest("hex"));
    expect(launcherRoots()).toEqual([{ serial: 1, sha256: BUILT_IN_ROOT_SHA256 }]);
  });

  it("reads the first signature choice back, takes a typed yes, names who can change Defend's code, and goes on", async () => {
    const { result, said, questions, asked } = await walk(genesisWith(defendChoice(BUILT_IN_ROOT_SHA256)), "yes");
    expect(questions).toEqual([READBACK_QUESTION]);
    expect(said).toContain("AROAEXAMPLEEXAMPLE01");
    expect(said).toMatch(/The two keysets match\./);
    expect(result.decision.kind).toBe("proceed");
    if (result.decision.kind !== "proceed") return;
    const lines = result.decision.lines.join("\n");
    expect(lines).toContain("Release keyset: root 1 of this launcher's chain");
    expect(lines).toContain("held in this account by re-assertion");
    expect(lines).toContain("$200.00 a month, including $52.10 for Defend");
    expect(lines).toContain(`${ROLE}: lambda:UpdateFunctionCode, signer:StartSigningJob`);
    expect(lines).toContain("(the deploy role)");
    expect(lines).toContain(`Not read, so it may also: arn:aws:iam::${LEDGER_ACCOUNT}:user/odd`);
    expect(result.decision.drills).toEqual([expect.stringContaining(`approver ${K1}`)]);
    // Every role and user was simulated, and what A17 named is kept for DEFEND_PATH_CHANGED.
    expect(asked).toEqual([[ROLE, `arn:aws:iam::${LEDGER_ACCOUNT}:user/odd`]]);
    expect(result.named).toEqual(
      [ROLE, `arn:aws:iam::${LEDGER_ACCOUNT}:role/Wardensec-Deploy`, `arn:aws:iam::${LEDGER_ACCOUNT}:user/odd`].sort(),
    );
  });

  // The launch release has no Witness. The yes is recorded as the hub role's readback tag, bound to this genesis, and
  // A17 goes on only once its own fold shows the choice in effect.
  it("says on its step summary that the yes is recorded on the hub role and turns the first signature choice on", () => {
    const notes = (A17.cardNotes ?? []).join(" ");
    expect(notes).toMatch(
      /install service records the yes as the tag wardensec:a17-readback on Wardensec-Hub-ReadOnly/,
    );
    expect(notes).toMatch(
      /as Wardensec-Deploy, which Warden's organization policy exempts, so a member account works too/,
    );
    expect(notes).toMatch(
      /defend\.enable: at once with two approvers, or 1 hour with one, and the install service deploys it/,
    );
  });

  it("records the readback after a yes, bound to this first signature, and goes on once the fold shows Defend on", async () => {
    const ledger = genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false);
    const before = fold(ledger.L.input(), ledger.L.now());
    expect(before.genesis_defend?.effective).toBe(false);
    const { result, said, written } = await walk(ledger, "yes");
    expect(written).toEqual([a17ReadbackRecord(ledger.g.hash)]);
    expect(said).toContain("Readback recorded");
    expect(result.decision.kind).toBe("proceed");
  });

  it("records nothing on any answer but yes, on a keyset it does not hold, or while an account waits", async () => {
    for (const answer of ["no", "", "y"]) {
      const { written, result } = await walk(genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false), answer);
      expect(written, answer).toEqual([]);
      expect(result.decision.kind).toBe("refuse");
    }
    expect((await walk(genesisWith(defendChoice("9".repeat(64)), false), "yes")).written).toEqual([]);
    const org = {
      ...(defendChoice(BUILT_IN_ROOT_SHA256) as Record<string, Json>),
      hold: [
        {
          account_id: LEDGER_ACCOUNT,
          mode: "organisation",
          policy_ids: { hold: "p-aaaaaaaa", hub: "p-bbbbbbbb", sts: "p-cccccccc" },
        },
      ],
    };
    const refused = await walk(genesisWith(org, false), "yes");
    expect(refused.result.decision).toEqual({ kind: "refuse", why: ORGANISATION_HOLD_REFUSED(LEDGER_ACCOUNT) });
    expect(refused.written).toEqual([]);
  });

  it("is refused when the record cannot be written, or the fold does not show it in effect", async () => {
    const failed = await walk(genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false), "yes", { writeFails: true });
    expect(failed.result.decision).toMatchObject({ kind: "refuse", why: expect.stringMatching(/AccessDenied/) });
    expect(failed.asked).toEqual([]);
    const ignored = await walk(genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false), "yes", { writeIgnored: true });
    expect(ignored.result.decision).toMatchObject({
      kind: "refuse",
      why: expect.stringMatching(
        /^The readback was recorded, but after 120 s the signed records fold does not show the choice in effect/,
      ),
    });
    expect(ignored.slept.reduce((a, b) => a + b, 0)).toBe(READBACK_SETTLE_MS);
    expect(ignored.asked).toEqual([]);
  });

  it("writes nothing again on a re-run whose readback is already recorded", async () => {
    const ledger = genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false);
    const { result, written } = await walk(ledger, "yes", { tag: a17ReadbackRecord(ledger.g.hash) ?? "" });
    expect(written).toEqual([]);
    expect(result.decision.kind).toBe("proceed");
  });

  // v1-18kd review 3: A17 reads Defend through the fold's one predicate, never genesis_defend on its own.
  it("is refused, writing nothing, once an approver's defend.disable has taken effect", async () => {
    const ledger = genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false);
    ledger.L.put("defend.disable", K1, {}, { key: ledger.a });
    ledger.L.wait(DAY + HOUR);
    const { result, said, written, questions } = await walk(ledger, "yes");
    expect(result.decision).toEqual({ kind: "refuse", why: SUPERSEDED_BY_DISABLE });
    expect(written).toEqual([]);
    expect(questions).toEqual([]);
    expect(said).not.toContain("now in effect");
  });

  it("is refused once a later defend.enable replaced first signature's choice: the install service deploys that one", async () => {
    const ledger = genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false);
    const tag = a17ReadbackRecord(ledger.g.hash) ?? "";
    const wider = {
      ...(defendChoice(BUILT_IN_ROOT_SHA256) as Record<string, Json>),
      classes: ["identity"],
    };
    ledger.L.put("defend.enable", K1, wider, { key: ledger.a });
    ledger.L.wait(4 * DAY);
    const { result, written } = await walk(ledger, "yes", { tag });
    expect(result.decision).toEqual({ kind: "refuse", why: SUPERSEDED_BY_ENABLE });
    expect(written).toEqual([]);
  });

  // the genesis carry path. A Defend choice genesis carried without a Defend licence never takes effect: A17 says so in
  // plain words before any question, and writes nothing.
  it("is refused when first signature carried its Defend choice without a Defend licence", async () => {
    const ledger = genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false, false);
    const { result, written, questions } = await walk(ledger, "yes");
    expect(result.decision).toEqual({ kind: "refuse", why: NO_DEFEND_LICENCE });
    expect(questions).toEqual([]);
    expect(written).toEqual([]);
  });

  // the install service records the readback as Wardensec-Deploy, which the organization guard exempts, so a
  // member account reaches the question like any other; only an install service that cannot be reached stops it first.
  it("asks a member account the readback and records it through the install service", async () => {
    const ledger = genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false);
    const { result, written, answers, questions } = await walk(ledger, "yes");
    expect(questions).toEqual([READBACK_QUESTION]);
    expect(answers).toEqual(["yes"]);
    expect(written).toEqual([a17ReadbackRecord(ledger.g.hash)]);
    expect(result.decision.kind).toBe("proceed");
  });

  it("names the defend.enable path and its wait, before the question, when the install service cannot be reached", async () => {
    expect(READBACK_SERVICE_UNREACHED).toMatch(/install service did not answer.*defend\.enable.*wait of up to 1 hour/);
    expect(READBACK_SERVICE_UNREACHED).toMatch(/^[ -~]+$/);
    const { result, written, questions } = await walk(genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false), "yes", {
      blocked: READBACK_SERVICE_UNREACHED,
    });
    expect(result.decision).toEqual({ kind: "refuse", why: READBACK_SERVICE_UNREACHED });
    expect(questions).toEqual([]);
    expect(written).toEqual([]);
    // Nothing to record on a re-run whose readback is recorded: the install service is not asked.
    const ledger = genesisWith(defendChoice(BUILT_IN_ROOT_SHA256), false);
    const again = await walk(ledger, "yes", { tag: a17ReadbackRecord(ledger.g.hash) ?? "", blocked: "unused" });
    expect(again.result.decision.kind).toBe("proceed");
  });

  const HUB_PARAMS = { InstallId: "abcdefgh", A17Readback: "" };
  it("sends the install service this install, this first signature and the typed answer's hash, and nothing else", async () => {
    const sent: unknown[] = [];
    const gate = {
      reachable: () => Promise.resolve(true),
      record: (r: unknown) => {
        sent.push(r);
        return Promise.resolve({ ok: true as const });
      },
    };
    const writes = setupA17Writes({ gate, hubParams: () => Promise.resolve(HUB_PARAMS) });
    expect(await writes.ready()).toEqual({ ok: true });
    expect(await writes.recordReadback({ genesis_hash: "c".repeat(64), answer: " yes " })).toEqual({ ok: true });
    expect(sent).toEqual([
      {
        install_id: "abcdefgh",
        genesis_hash: "c".repeat(64),
        answer_sha256: createHash("sha256").update("yes").digest("hex"),
      },
    ]);
  });

  it("says what the install service answered when it refuses or does not answer", async () => {
    const answering = (out: { refused: string } | { unreached: true }) =>
      setupA17Writes({
        gate: { reachable: () => Promise.resolve(true), record: () => Promise.resolve(out) },
        hubParams: () => Promise.resolve(HUB_PARAMS),
      });
    const denied = "GATE_READBACK_DENIED: the service control policy arn:aws:organizations::999999999999:policy/x";
    expect(
      await answering({ refused: denied }).recordReadback({ genesis_hash: "c".repeat(64), answer: "yes" }),
    ).toEqual({ failed: `the install service refused it (${denied}), so nothing was recorded` });
    expect(
      await answering({ unreached: true }).recordReadback({ genesis_hash: "c".repeat(64), answer: "yes" }),
    ).toEqual({ failed: READBACK_SERVICE_UNREACHED });
    const absent = setupA17Writes({ gate: null, hubParams: () => Promise.resolve(HUB_PARAMS) });
    expect(await absent.ready()).toEqual({ blocked: READBACK_SERVICE_UNREACHED });
    const quiet = setupA17Writes({
      gate: { reachable: () => Promise.resolve(false), record: () => Promise.resolve({ unreached: true as const }) },
      hubParams: () => Promise.resolve(null),
    });
    expect(await quiet.ready()).toEqual({ blocked: READBACK_SERVICE_UNREACHED });
    const old = setupA17Writes({
      gate: { reachable: () => Promise.resolve(true), record: () => Promise.resolve({ ok: true as const }) },
      hubParams: () => Promise.resolve({ InstallId: "abcdefgh" }),
    });
    expect(await old.ready()).toEqual({ blocked: expect.stringMatching(/run warden refresh$/) });
  });

  it("is refused on any answer but yes, before anything is simulated or signed", async () => {
    for (const answer of ["no", "", "y", "yes please"]) {
      const { result, asked } = await walk(genesisWith(defendChoice(BUILT_IN_ROOT_SHA256)), answer);
      expect(result.decision.kind, answer).toBe("refuse");
      if (result.decision.kind === "refuse") expect(result.decision.why).toMatch(/Answer the readback first/);
      expect(asked).toEqual([]);
    }
  });

  it("is refused, even on yes, when first signature signed a keyset this launcher does not hold", async () => {
    const { result, said } = await walk(genesisWith(defendChoice("9".repeat(64))), "yes");
    expect(said).toMatch(/The two keysets differ\. Do not continue\./);
    expect(result.decision.kind).toBe("refuse");
  });

  it("asks nothing without a terminal: a first signature choice is answered in setup, never by `setup do`", async () => {
    const { result, questions } = await walk(genesisWith(defendChoice(BUILT_IN_ROOT_SHA256)), null);
    expect(questions).toEqual([]);
    expect(result.decision.kind).toBe("refuse");
    if (result.decision.kind === "refuse") expect(result.decision.why).toMatch(/at a terminal/);
  });

  it("has nothing to deploy when first signature carried no Defend choice: that is the install service's, after its lock (D3-8)", async () => {
    const { result, questions } = await walk(genesisWith(null), "yes");
    expect(result.absent).toBe(true);
    expect(questions).toEqual([]);
    if (result.decision.kind === "refuse") expect(result.decision.why).toMatch(/deployed by the install service/);
  });

  it("is refused when the ledger cannot be read: nothing says Defend may be on", async () => {
    const { result } = await walk(null, "yes");
    expect(result.decision.kind).toBe("refuse");
    if (result.decision.kind === "refuse") expect(result.decision.why).toMatch(/AccessDenied/);
  });

  // An organisation-mode account is refused at launch, not waited for.
  it("refuses an organization-mode account in v1.0", async () => {
    const choice = {
      ...(defendChoice(BUILT_IN_ROOT_SHA256) as Record<string, Json>),
      hold: [
        {
          account_id: LEDGER_ACCOUNT,
          mode: "organisation",
          policy_ids: { hold: "p-aaaaaaaa", hub: "p-bbbbbbbb", sts: "p-cccccccc" },
        },
      ],
    };
    const { result } = await walk(genesisWith(choice), "yes");
    expect(result.decision).toEqual({ kind: "refuse", why: ORGANISATION_HOLD_REFUSED(LEDGER_ACCOUNT) });
  });

  it("lists every role and user, and says so when IAM cuts a listing short", async () => {
    const calls: string[] = [];
    const aws = {
      call: (service: string, action: string, input: Record<string, unknown>) => {
        calls.push(`${service}:${action}:${String(input.Marker ?? "")}`);
        if (action === "ListRoles")
          return Promise.resolve(
            input.Marker === undefined
              ? { Roles: [{ Arn: "arn:aws:iam::1:role/a" }], IsTruncated: true, Marker: "m1" }
              : { Roles: [{ Arn: "arn:aws:iam::1:role/b" }], IsTruncated: false },
          );
        return Promise.resolve({ Users: [{ Arn: "arn:aws:iam::1:user/u" }], IsTruncated: false });
      },
    } as unknown as SetupAws;
    expect(await accountPrincipals(aws)).toEqual([
      "arn:aws:iam::1:role/a",
      "arn:aws:iam::1:role/b",
      "arn:aws:iam::1:user/u",
    ]);
    expect(calls).toEqual(["iam:ListRoles:", "iam:ListRoles:m1", "iam:ListUsers:"]);
    const cut = {
      call: () => Promise.resolve({ Roles: [], IsTruncated: true }),
    } as unknown as SetupAws;
    expect(await accountPrincipals(cut)).toEqual({ unread: "IAM cut the role listing short" });
  });
});

// every act has a caller in the setup walk, and an act with none is deleted, not shipped as a card nobody can act on.
// The walk shows every act of the catalogue; what then runs it is one of three things: a stack act's template goes
// through the walk's change-set path, a hand-off or a card-only local act is shown and its row is read again, and a
// local act that does work runs the step named here, which src/setup/dispatch.ts must call.
type Caller = { by: "change set" } | { by: "card" } | { by: "step"; step: string };
const CALLERS: Readonly<Record<string, readonly Caller[]>> = {
  A00: [{ by: "step", step: "readPreflight" }],
  A01: [{ by: "step", step: "publishInstructionLines" }],
  A02: [
    { by: "step", step: "a02Step" },
    { by: "step", step: "ecsA02Walk" },
  ],
  A03: [
    { by: "step", step: "a03Step" },
    { by: "step", step: "ecsA03Walk" },
  ],
  A04: [{ by: "card" }],
  A05: [{ by: "change set" }],
  // ECS: the one stack wardensec-ecs, network first and tasks second, through the same change-set path.
  A05e: [{ by: "change set" }],
  A06: [{ by: "change set" }],
  A06b: [{ by: "change set" }],
  A06c: [{ by: "step", step: "a06cStep" }],
  A07: [{ by: "change set" }],
  A07b: [{ by: "card" }],
  A08: [{ by: "change set" }],
  A09: [{ by: "card" }],
  A10: [{ by: "change set" }],
  A10b: [{ by: "change set" }],
  A11: [{ by: "step", step: "a11Step" }],
  A11b: [{ by: "card" }],
  A11e: [{ by: "change set" }],
  A11eClose: [{ by: "step", step: "doClose" }],
  A13: [{ by: "card" }],
  A15: [{ by: "card" }],
  A16: [{ by: "card" }],
  A17: [{ by: "change set" }, { by: "step", step: "defendBellStep" }],
  A17b: [{ by: "step", step: "defendBellStep" }],
  A17c: [{ by: "step", step: "defendBellStep" }],
  A18: [{ by: "change set" }],
};

// A11e sends nothing the install service renders, and prices only what it adds to the stack A05e made.
describe("the two ECS steps on one stack", () => {
  const a11e = ACT_SPECS.find((a) => a.id === "A11e") as ActSpec;
  const withStack = (stack: Partial<NonNullable<ActSpec["stack"]>>) =>
    ACT_SPECS.map((a) =>
      a.id === "A11e" ? { ...a, stack: { ...(a.stack as NonNullable<ActSpec["stack"]>), ...stack } } : a,
    );

  it("refuses a rendered parameter the step also supplies, defaults or names wrongly", () => {
    expect(catalogueIssues(catalogue)).toEqual([]);
    const supplied = withStack({
      parameters: [...(a11e.stack?.parameters ?? []), { name: "ImageDigest", from: "installId" }],
    });
    expect(catalogueIssues(catalogue, ROOT, supplied)).toContain(
      "A11e: ImageDigest is rendered by the install service and this step also supplies or defaults it",
    );
    const { FootprintSize: _chosen, ...defaulted } = a11e.stack?.defaulted ?? {};
    const keeper = withStack({ defaulted, rendered: { ...a11e.stack?.rendered, FootprintSize: "a keeper's choice" } });
    expect(catalogueIssues(catalogue, ROOT, keeper)).toContain(
      "A11e: rendered names FootprintSize, which the class model does not call derived",
    );
    const left = withStack({ rendered: {} });
    expect(catalogueIssues(catalogue, ROOT, left).some((i) => i.startsWith("A11e: ecs declares ImageDigest"))).toBe(
      true,
    );
  });

  it("is priced by an earlier step that submits the same stack, and by no other", () => {
    const wrong = buildCatalogue({ release: "v0.0.0" });
    const specs = ACT_SPECS.map((a) =>
      a.id === "A11e" ? { ...a, stack: { ...(a.stack as NonNullable<ActSpec["stack"]>), pricedBy: "A06" } } : a,
    );
    expect(catalogueIssues(wrong, ROOT, specs)).toContain(
      "A11e is priced by A06, which is not an earlier step submitting the same stack",
    );
  });
});

describe("every step has a caller", () => {
  const dispatch = readFileSync(resolve(ROOT, "src/setup/dispatch.ts"), "utf8");

  it("lists a caller for exactly the steps the catalog ships", () => {
    expect(Object.keys(CALLERS).sort()).toEqual(ACT_SPECS.map((a) => a.id).sort());
    for (const [id, callers] of Object.entries(CALLERS)) expect(callers.length, id).toBeGreaterThan(0);
  });

  it("submits a stack step's template, and shows a hand-off and nothing else", () => {
    for (const spec of ACT_SPECS) {
      const by = (CALLERS[spec.id] ?? []).map((c) => c.by);
      expect(by.includes("change set"), spec.id).toBe(spec.stack !== undefined);
      if (spec.kind === "handoff") expect(by, spec.id).toEqual(["card"]);
    }
  });

  it("calls every named step from setup", () => {
    const steps = new Set(
      Object.values(CALLERS)
        .flat()
        .flatMap((c) => (c.by === "step" ? [c.step] : [])),
    );
    for (const step of steps) expect(new RegExp(`\\b${step}\\(`).test(dispatch), step).toBe(true);
  });
});

// The signer's zip changes with a release, so the stack update that carries it publishes a new
// AWS::Lambda::Version, which CloudFormation always reports as a replacement. A10 is held to its declaration before
// genesis, so it has to declare that replacement; no other step's declaration may gain it.
describe("A10 declares the signer's new Lambda version as a replacement", () => {
  const a10 = catalogue.acts.find((a) => a.id === "A10") as unknown as Act;
  const a06 = catalogue.acts.find((a) => a.id === "A06") as unknown as Act;
  const moved: ChangeRow[] = [
    { action: "Modify", logicalId: "SignerVersion", resourceType: "AWS::Lambda::Version", replacement: "True" },
    { action: "Modify", logicalId: "SignerFunction", resourceType: "AWS::Lambda::Function", replacement: "False" },
  ];
  const existing = new Set(["SignerVersion", "SignerFunction"]);

  it("marks SignerVersion, and only SignerVersion, as replaced in the catalogue entry", () => {
    expect(
      a10.disclosure.changes
        .filter((c) => c.replacement === true)
        .map((c) => c.logicalId)
        .sort(),
    ).toEqual(["SignerVersion"]);
  });

  it("lets the gate accept the replacement when declared and still refuse it when not", () => {
    expect(gateChanges(a10, moved, { existingResources: existing }).ok).toBe(true);
    const undeclared: Act = {
      ...a10,
      disclosure: {
        ...a10.disclosure,
        changes: a10.disclosure.changes.map((c) =>
          c.logicalId === "SignerVersion" ? { ...c, replacement: undefined } : c,
        ),
      },
    } as Act;
    const refused = gateChanges(undeclared, moved, { existingResources: existing });
    expect(refused.ok).toBe(false);
    expect(refused.findings.map((f) => [f.row.logicalId, f.why])).toEqual([
      ["SignerVersion", "replacement not declared"],
    ]);
    expect(gateChanges(a06, moved, { existingResources: existing }).ok).toBe(false);
  });
});

describe("the hourly check's dead-man", () => {
  it("every hub step creates it, because the hourly check is always on the due list", () => {
    for (const id of ["A06", "A06b", "A18"]) {
      expect(ACT_SPECS.find((a) => a.id === id)?.stack?.fixed, id).toEqual({ LogProfile: "true" });
    }
    const values = parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8"));
    expect(Object.keys((values as { Parameters?: object }).Parameters ?? {})).toContain("LogProfile");
  });
});
