import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { pricingTemplate, quotedRows } from "../../tools/acts/pricing.js";
import { ROOT } from "../../tools/plan.js";
import { readChart } from "../chart/render.js";
import { footprintText } from "../cli/footprint-view.js";
import { homeCosts } from "../console/home/costs.js";
import { footprintCard } from "../console/pages/install.js";
import { liveOf } from "../footprint/__fixtures__/uninstall.js";
import { expectedFromListing, templateOfStack } from "../footprint/expected.js";
import { buildInventory } from "../footprint/inventory.js";
import { REGIONAL_RATE_DATE } from "../footprint/list-prices.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { healthy, RELEASE, RUNTIME, reader, runtimeAnswer } from "../install/__fixtures__/ecs-checklist.js";
import {
  REGION as ESTATE_REGION,
  estate,
  estateRoutes,
  NODE_ROUTE_TABLE,
  PUBLIC_ROUTE_TABLE,
  type Route,
} from "../install/__fixtures__/estate.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import { AwsCallError } from "../install/aws-call.js";
import { rowChecks, runCheck } from "../install/checks/index.js";
import {
  requireSetupStackBudget,
  WindowCleanupError,
  withSetupWindowSession,
} from "../install/deploy-window-caller.js";
import { forgetRoundTrips, networkRoundTripMs, recordRoundTrip } from "../install/network-profile.js";
import { WINDOW_CLOSE_GAP_MS } from "../install/window-close-wire.js";
import { recordedReleaseCommand } from "../release/command.js";
import { ECS_INTERFACE_ENDPOINTS } from "../runtime/ecs-workload-render.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { qualifiedVpcEndpoints } from "./__fixtures__/go-eks.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import type { ReleaseDirPort } from "./a03.js";
import { usd } from "./act.js";
import { goAlertCheckpoint, observeGoAfterActAlert } from "./alert-readback.js";
import { ALERT_CHECKPOINT_ACTS } from "./alert-routes.js";
import { Answers } from "./answers.js";
import { regionalAuditIntent } from "./audit-regions.js";
import type { SetupAws } from "./aws.js";
import { bindCatalogue, CatalogueFile } from "./catalogue.js";
import { plannedSignedKey, plannedSignedSha256 } from "./code-signing.js";
import { resolveSetupCredentials, SESSION_EXPIRES_ENV } from "./credentials.js";
import {
  awaitDelegation,
  buildWholePlan,
  CLOSE,
  CONTROLLER_DENY_POLICY,
  controllerDenyLines,
  deferredRowsFor,
  earlyFindingLines,
  earlySecurityCount,
  GO_ACTS,
  GO_STEP_WORDS,
  GO_TERMINAL_WORDS,
  GO_UNDONE_WORDS,
  type GoPort,
  goStart,
  installEstimateMinutes,
  outputOf,
  type PlanAct,
  type PlanInput,
  performedDrift,
  prefetchTarget,
  r9OpenLine,
  runGo,
  SUMMARY_FILE_ONLY,
  SUMMARY_SHOWN,
  setupTimes,
  showGoPlan,
  signerZipOf,
  stackDrift,
  typedFor,
  typedKeys,
  type WholePlan,
  wholePlanSha256,
} from "./go.js";
import { a02Commits, LIVE_COMMITS, performedCommits } from "./go-commits.js";
import { approvesSharedWindow } from "./go-plan.js";
import { goSummaryLines, setupCheckpointTimes, setupSessionWorkLine, wholePlanLines } from "./go-summary.js";
import { SetupHeldSession } from "./held-session.js";
import { catalogueFor } from "./hosting-view.js";
import { nodeJournalIo } from "./journal.js";
import { setupChartLines, setupChartObjects } from "./kube-apply.js";
import { renderApprovalScreen } from "./plan-summary.js";
import { reconcileApprovedRegionalAudit } from "./regional-audit-run.js";
import { actStepBudget, SETUP_PROPOSAL_ESTIMATE_MS, WINDOW_CLOSE_BUDGET_MS } from "./session-budget.js";
import { GO_RENEW_EXIT } from "./session-renew.js";
import { keptSource } from "./sources.js";
import type { SetupStop } from "./stop-screen.js";
import { templateResources } from "./template-intent.js";
import { estimateRunDuration } from "./time-estimate.js";
import { stateOf, type VerifyVerdict, verifySentence } from "./verify.js";
import { ORG_SCOPE_DISCLOSURE } from "./watch-scope.js";

const ACCOUNT = "123456789012";
const REGION = "eu-central-1";
const enc = (s: string) => new TextEncoder().encode(s);
const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const COMMITMENT = "ab".repeat(32);

const ANSWERS = Answers.parse({
  v: 2,
  region: REGION,
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
});

const FILES: Record<string, Uint8Array> = {
  "wardensec-base.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: base\nResources: {}\n"),
  "wardensec-base-sign-in.yaml": enc("Resources: {}\n"),
  "wardensec-boundaries.yaml": enc("Resources: {}\n"),
  "wardensec-base-deploy.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: deploy\nResources: {}\n"),
  "wardensec-base-deploy-ecs.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: deploy\nResources: {}\n"),
  "wardensec-release.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: store\nResources: {}\n"),
  "wardensec-gate.yaml": enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: gate\nResources: {}\n"),
  "wardensec-gate.zip": enc("PK gate zip"),
  "wardensec-signer.zip": enc("PK signer zip"),
};
const TEXT = enc("release text");

function releaseDir(files: Record<string, Uint8Array> = FILES): ReleaseDirPort {
  const verified = {
    ...verifiedWith(
      Object.fromEntries(
        Object.entries(files).map(([name, bytes]) => [
          name,
          { bytes, delivery: [name === "wardensec-gate.yaml" || name.endsWith(".zip") ? "bucket" : "inline"] as never },
        ]),
      ),
    ),
    release_sha256: sha(TEXT),
  };
  return {
    release: { verified, read: (n: string) => files[n] ?? null },
    bytes: {
      text: TEXT,
      json: enc('{"v":2}'),
      sigs: [{ file: "release.txt" as const, kid: "wdr-0000000000000000", bytes: enc("sig") }],
      indexes: [{ serial: 2, bytes: enc("index 2") }],
    },
  } as unknown as ReleaseDirPort;
}

const file = CatalogueFile.parse(JSON.parse(JSON.stringify(buildCatalogue({ release: "v0.0.0-test" }))));
const bound = bindCatalogue(file, { account: ACCOUNT, region: REGION });
if (!bound.ok) throw new Error(bound.lines.join("\n"));
const CATALOGUE = bound.catalogue;

function input(
  over: Partial<{
    answers: Answers;
    commitment: string | null;
    typed: Record<string, string>;
    dir: ReleaseDirPort;
    hosting: "eks" | "ecs";
  }> = {},
): PlanInput {
  const dir = over.dir ?? releaseDir();
  const answers = over.answers ?? ANSWERS;
  const hosting = over.hosting === undefined ? {} : { hosting: over.hosting };
  const performed = performedCommits({
    ...hosting,
    release: dir,
    answers,
    organizationId: "",
    releaseSha256: dir.release.verified.release_sha256,
    operatorRoles: { roles: over.answers?.operatorRoles ?? "create" },
  });
  return {
    ...hosting,
    catalogue: CATALOGUE,
    answers,
    organizationId: "",
    capabilitiesSha256: "c".repeat(64),
    account: ACCOUNT,
    region: REGION,
    releaseSha256: dir.release.verified.release_sha256,
    signerZipSha256: signerZipOf(dir.release.verified),
    commitment: over.commitment === undefined ? COMMITMENT : over.commitment,
    typed: over.typed ?? {},
    performed: performed.committed,
    performedDerived: performed.derived,
  };
}

const plan = (over: Parameters<typeof input>[0] = {}): WholePlan => buildWholePlan(input(over));
const act = (p: WholePlan, id: string): PlanAct => p.acts.find((a) => a.id === id) as PlanAct;

it.each([
  [1, 71.84],
  [2, 143.68],
  [3, 215.52],
] as const)("prices the approved %i-node group in the step and the whole plan", (nodes, usd) => {
  const region = "us-east-1";
  const local = bindCatalogue(file, { account: ACCOUNT, region });
  if (!local.ok) throw new Error(local.lines.join("\n"));
  const count = String(nodes);
  const catalogue = catalogueFor(local.catalogue, "eks", "elsewhere", true, region);
  const base = { ...input({ hosting: "eks" }), catalogue, region };
  const standard = buildWholePlan(base);
  const approved = buildWholePlan({ ...base, typed: { NodeCount: count } });
  const cluster = act(approved, "A05");
  expect(cluster.committed.NodeCount).toBe(count);
  expect(cluster.usd_per_month).toBeCloseTo(act(standard, "A05").usd_per_month - 143.68 + usd, 2);
  expect(approved.usd_per_month).toBeCloseTo(standard.usd_per_month - 143.68 + usd, 2);
  const walk = catalogueFor(local.catalogue, "eks", "elsewhere", true, region, "standard", count);
  const line = walk.acts
    .find((a) => a.id === "A05")
    ?.disclosure.cost.find(
      (c) => c.kind === "quoted" && c.priceGroups?.some((g) => g.resourceType === "AWS::EKS::Nodegroup"),
    );
  expect(line).toMatchObject({ usdPerMonth: usd, priceGroups: [{ facts: { nodes, diskGib: 22 } }] });
});

it.each(["ecs", "eks"] as const)("prices the complete %s reference topology in two Regions", (hosting) => {
  const totals = ["us-east-1", "eu-west-1"].map((region) => {
    const local = bindCatalogue(file, { account: ACCOUNT, region });
    if (!local.ok) throw new Error(local.lines.join("\n"));
    const setup = buildWholePlan({
      ...input(),
      catalogue: catalogueFor(local.catalogue, hosting, "elsewhere", hosting === "eks", region),
      hosting,
      region,
    });
    const stackRegions = new Map<string, string>(
      [
        "wardensec-base",
        "wardensec-base-sign-in",
        "wardensec-boundaries",
        "wardensec-base-deploy",
        "wardensec-release",
        "wardensec-gate",
      ].map((stack) => [stack, region]),
    );
    for (const step of setup.acts) if (step.stack !== undefined) stackRegions.set(step.stack, step.region ?? region);
    const expected = [...stackRegions].flatMap(([stack, stackRegion]) => {
      const template = templateOfStack(stack);
      if (template === null) throw new Error("Unknown planned stack");
      const params = {
        Hosting: hosting,
        ...(template === "base" ? { PublicZoneName: "wardensec.example.com" } : {}),
        ...(template === "hub"
          ? {
              ClusterAuditLogGroup: hosting === "ecs" ? "" : "/aws/eks/reference/cluster",
              ReuseEndpointIds: "reused-endpoints",
            }
          : {}),
        ...(template === "ecs" ? { Workload: "on" } : {}),
      };
      const rows = quotedRows(template, pricingTemplate(ROOT, template), params, stackRegion);
      return expectedFromListing({
        template,
        stack,
        place: { account: ACCOUNT, region: stackRegion },
        resources: rows.map(({ name, kind }) => ({ logical_id: name, type: kind })),
      });
    });
    const { inventory } = buildInventory({
      install_id: "q2r3s4t5",
      at: "2026-11-27T00:00:00.000Z",
      release: "v1.4.0",
      expected,
      live: liveOf(expected),
    });
    expect(setup.cost_incomplete, region).toBeUndefined();
    expect(inventory.totals.usd_month_fixed, region).toBe(setup.usd_per_month);
    expect(homeCosts({ inventory: inventory.totals, footprint: null }).fixed?.usd, region).toBe(setup.usd_per_month);
    const cli = footprintText(inventory).join("\n");
    const consoleHtml = footprintCard({ kind: "inventory", inventory });
    expect(cli).toContain(`$${setup.usd_per_month.toFixed(2)} a month`);
    for (const output of [cli, consoleHtml, goSummaryLines(setup).join(" ")]) {
      expect(output).toContain(region);
      expect(output).toContain(REGIONAL_RATE_DATE);
    }
    expect(consoleHtml).toContain(`$${setup.usd_per_month.toFixed(2)}`);
    return setup.usd_per_month;
  });
  expect(totals[0]).not.toBe(totals[1]);
});

it("marks the total and step incomplete when a regional rate is unavailable", () => {
  const region = "zz-test-1";
  const local = bindCatalogue(file, { account: ACCOUNT, region });
  if (!local.ok) throw new Error(local.lines.join("\n"));
  const setup = buildWholePlan({
    ...input(),
    catalogue: catalogueFor(local.catalogue, "ecs", "elsewhere", false, region),
    hosting: "ecs",
    region,
  });
  expect(setup.cost_incomplete).toBe(true);
  expect(goSummaryLines(setup).join(" ")).toContain("Incomplete Watch subtotal");
  expect(goSummaryLines(setup).join(" ")).toContain("zz-test-1");
});

describe("the whole plan", () => {
  it("covers A02 to A11 and the close in order, each stack at the template sha the release records", () => {
    const p = plan();
    expect(p.acts.map((a) => a.id)).toEqual([...GO_ACTS, CLOSE]);
    for (const id of ["A05", "A06", "A07", "A08", "A10"]) {
      expect(act(p, id).template_sha256, id).toBe(CATALOGUE.templates.get(id)?.sha256);
      expect(act(p, id).template_sha256).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(act(p, "A02").committed["wardensec-gate.zip sha256"]).toBe(sha(FILES["wardensec-gate.zip"] as Uint8Array));
    expect(act(p, "A02").committed["wardensec-base OperatorRoles"]).toBe("create");
    expect(act(p, "A06").committed.GenesisCommitment).toBe(COMMITMENT);
    expect(act(p, "A06").committed.StateRetentionDays).toBe("30");
    expect(act(p, "A10").committed.ConsoleHostname).toBe("console.wardensec.example.com");
  });

  it("states the rule for every parameter that comes from an earlier step, and no value for it", () => {
    const p = plan();
    for (const a of p.acts) {
      for (const d of a.derived) {
        expect(d.rule.length, `${a.id} ${d.name}`).toBeGreaterThan(8);
        expect(Object.keys(a.committed), `${a.id} ${d.name}`).not.toContain(d.name);
      }
    }
    expect(act(p, "A06").derived).toContainEqual(
      expect.objectContaining({ name: "InstallId", rule: expect.stringContaining("wardensec-base") }),
    );
    expect(act(p, "A10").derived).toContainEqual(
      expect.objectContaining({ name: "ZoneNameServers", rule: expect.stringContaining("name servers") }),
    );
  });

  it("names the cost total and every thing that cannot be undone, and prints once", () => {
    const p = plan();
    const text = wholePlanLines(p).join("\n");
    expect(p.usd_per_month).toBeGreaterThan(0);
    expect(text).toContain("COST");
    expect(text).toContain("CANNOT BE UNDONE");
    expect(p.acts.flatMap((a) => a.irreversible).length).toBeGreaterThan(0);
    for (const a of p.acts) expect(text, a.id).toContain(`  ${a.id}  `);
  });

  it("hashes every committed value: any changed byte in any step's values is another hash", () => {
    const p = plan();
    const sha0 = wholePlanSha256(p);
    expect(sha0).toBe(wholePlanSha256(plan()));
    expect(wholePlanSha256({ ...p, estimate_minutes: 60 })).not.toBe(wholePlanSha256({ ...p, estimate_minutes: 61 }));
    let flipped = 0;
    for (const [i, a] of p.acts.entries()) {
      for (const [name, value] of Object.entries(a.committed)) {
        const acts = p.acts.map((x, j) => (j === i ? { ...x, committed: { ...x.committed, [name]: `${value}x` } } : x));
        expect(wholePlanSha256({ ...p, acts }), `${a.id} ${name}`).not.toBe(sha0);
        flipped += 1;
      }
      if (a.template_sha256 !== undefined) {
        const acts = p.acts.map((x, j) =>
          j === i ? { ...x, template_sha256: `0${a.template_sha256}`.slice(0, 64) } : x,
        );
        expect(wholePlanSha256({ ...p, acts }), `${a.id} template`).not.toBe(sha0);
      }
    }
    expect(flipped).toBeGreaterThan(40);
  });

  it("moves with what the person and the release fix, and with nothing read from the account", () => {
    const sha0 = wholePlanSha256(plan());
    const changed = [
      plan({ answers: Answers.parse({ ...ANSWERS, zone: "other.example.com" }) }),
      plan({ answers: Answers.parse({ ...ANSWERS, firstOperatorEmail: "me@example.com" }) }),
      plan({ answers: Answers.parse({ ...ANSWERS, stateRetentionDays: "400" }) }),
      plan({ answers: Answers.parse({ ...ANSWERS, operatorRoles: "existing" }) }),
      plan({ answers: Answers.parse({ ...ANSWERS, policyCheckRepository: "example-org/warden" }) }),
      plan({ answers: Answers.parse({ ...ANSWERS, operatorPermissionSets: "Admins" }) }),
      plan({ commitment: "cd".repeat(32) }),
      plan({ dir: releaseDir({ ...FILES, "wardensec-gate.zip": enc("PK another") }) }),
    ].map(wholePlanSha256);
    for (const c of changed) expect(c).not.toBe(sha0);
    expect(new Set(changed).size).toBe(changed.length);
    expect(JSON.stringify(plan())).not.toMatch(/vpc-|subnet-|sg-0|Z[A-Z0-9]{12}/);
  });

  it("holds a value typed for one step to that step only", () => {
    const typed = { GenesisCommitment: COMMITMENT, Nothing: "x" };
    expect(typedFor(CATALOGUE, "A06", typed)).toEqual({ GenesisCommitment: COMMITMENT });
    expect(typedFor(CATALOGUE, "A07", typed)).toEqual({});
  });
});

// What a person reads first: what this does, how long, what it costs, what cannot be undone, and one approval. The
// step-by-step values, hashes and stack names come after, for whoever wants to check them.
it("shows costs and irreversible changes from the same plan the approval hashes", () => {
  const before = plan();
  const after = {
    ...before,
    usd_per_month: before.usd_per_month + 4,
    acts: before.acts.map((a) =>
      a.id === "A06"
        ? {
            ...a,
            committed: { ...a.committed, CreateUnusedAccessAnalyzer: "true" },
            usd_per_month: a.usd_per_month + 4,
            irreversible: a.irreversible.map((sentence, i) =>
              i === 0 ? "The findings bucket stays locked for 400 days and costs money for that whole time." : sentence,
            ),
          }
        : a,
    ),
  };
  const summary = goSummaryLines(after).join("\n");
  expect(summary.replace(/\s+/g, " ")).toContain(
    "The wardensec-unused-access analyzer adds $0.20 per IAM role or user analyzed each month.",
  );
  expect(summary).toContain(`Watch costs about ${usd(after.usd_per_month)} a month`);
  expect(summary).toContain(`Set up storage and alerts · ${usd(act(after, "A06").usd_per_month)} a month`);
  expect(summary).toContain("The findings bucket stays locked for 400 days and costs money for that whole time.");
  expect(summary).not.toBe(goSummaryLines(before).join("\n"));
  expect(wholePlanSha256(after)).not.toBe(wholePlanSha256(before));
});

it("shows the preflight principal count and its separate monthly charge", () => {
  const lines = goSummaryLines(plan({ typed: { CreateUnusedAccessAnalyzer: "true" } }), {
    analyzerPrincipals: { roles: 12, users: 3 },
  })
    .join(" ")
    .replace(/\s+/g, " ");
  expect(lines).toContain("Preflight counted 12 roles and 3 users, or $3.00 a month before new roles are created.");
});

// Every value the approval covers is on the one screen or on the reviewed file-only list, and a shown value that
// changes changes the screen. A new key, or one moved off the screen, fails here before it can ride an approval unseen.
describe("the one screen and the hash", () => {
  const variants: [string, WholePlan][] = [
    ["EKS, DNS elsewhere", plan()],
    ["EKS, DNS here", plan({ answers: Answers.parse({ ...ANSWERS, whereDnsLives: "route53-here" }) })],
    ["EKS, existing roles", plan({ answers: Answers.parse({ ...ANSWERS, operatorRoles: "existing" }) })],
    [
      "EKS, organization",
      ((p: WholePlan): WholePlan => ({
        ...p,
        watch_scope: "organization",
        organization_id: "o-abcdefghij",
        acts: p.acts.map((a) =>
          a.id === "A02" ? { ...a, committed: { ...a.committed, "wardensec-base OrgId": "o-abcdefghij" } } : a,
        ),
      }))(plan()),
    ],
  ];

  it.each(variants)("classifies every committed key (%s)", (_name, p) => {
    for (const a of p.acts) {
      for (const k of Object.keys(a.committed)) {
        const key = `${a.id} ${k}`;
        expect(SUMMARY_SHOWN.has(key) || Object.hasOwn(SUMMARY_FILE_ONLY, key), key).toBe(true);
        expect(SUMMARY_SHOWN.has(key) && Object.hasOwn(SUMMARY_FILE_ONLY, key), key).toBe(false);
      }
    }
    expect(goSummaryLines(p).join("\n")).not.toContain("Also set");
  });

  it("shows the applier template digest once in the existing administrator approval", () => {
    const reviewed = plan();
    const template = "a".repeat(64);
    const code = "b".repeat(64);
    const exact = {
      ...reviewed,
      acts: reviewed.acts.map((act) =>
        act.id === "A02"
          ? {
              ...act,
              committed: {
                ...act.committed,
                "wardensec-applier.yaml sha256": template,
                "wardensec-applier.zip sha256": code,
              },
            }
          : act,
      ),
    };
    const summary = goSummaryLines(exact);
    expect(summary.filter((line) => line.includes(template))).toEqual([`Applier: ${template}`]);
    expect(summary.join("\n")).not.toContain(code);
    expect(SUMMARY_FILE_ONLY["A02 wardensec-applier.zip sha256"]).toBeDefined();
  });

  it.each(variants)("changes the screen when any shown value changes (%s)", (_name, p) => {
    const before = goSummaryLines(p);
    for (const a of p.acts) {
      for (const [k, v] of Object.entries(a.committed)) {
        if (!SUMMARY_SHOWN.has(`${a.id} ${k}`) || v === "") continue;
        const changed = {
          ...p,
          acts: p.acts.map((x) => (x === a ? { ...x, committed: { ...x.committed, [k]: `${v}9` } } : x)),
        };
        expect(goSummaryLines(changed), `${a.id} ${k}`).not.toEqual(before);
        expect(wholePlanSha256(changed)).not.toBe(wholePlanSha256(p));
      }
    }
  });

  it("names the elected Inspector source and the hub destination only on an SBOM-enabled plan", () => {
    const p = plan();
    function summary(on: boolean, delegate: string) {
      return goSummaryLines({
        ...p,
        acts: p.acts.map((a) =>
          a.id === "A06"
            ? { ...a, committed: { ...a.committed, SbomExport: on ? "yes" : "no", SbomAdminAccount: delegate } }
            : a,
        ),
      })
        .join(" ")
        .replace(/\s+/g, " ");
    }
    for (const delegate of ["", "222233334444"]) {
      expect(summary(true, delegate)).toContain(
        `Inspector SBOM exports from ${delegate || p.account} in ${p.region} can write to any bucket in ${p.account}`,
      );
      expect(summary(false, delegate)).not.toContain("Inspector SBOM exports from");
    }
  });

  it("quotes the analyzer rate only for principals actually analyzed and only when enabled", () => {
    const enabled = plan({ typed: { CreateUnusedAccessAnalyzer: "true" } });
    const disabled = plan();
    const words = (p: typeof enabled) => goSummaryLines(p).join(" ").replace(/\s+/g, " ");
    expect(words(enabled)).toContain("$0.20 per IAM role or user analyzed each month");
    expect(words(disabled)).not.toContain("unused-access analyzer");
    for (const file of [false, true]) {
      const whole = (p: typeof enabled) => wholePlanLines(p, { file }).join(" ").replace(/\s+/g, " ");
      expect(whole(enabled)).toContain("$0.20 per IAM role or user analyzed each month");
      expect(whole(disabled)).not.toContain("unused-access analyzer");
    }
    expect(wholePlanSha256(enabled)).not.toBe(wholePlanSha256(disabled));
  });

  it("retain each applicable warning with its step", () => {
    const lines = wholePlanLines(plan());
    const start = lines.indexOf("CANNOT BE UNDONE");
    const stop = lines.indexOf("ONE APPROVAL");
    expect(start).toBeGreaterThan(-1);
    expect(stop).toBeGreaterThan(start);
    expect(lines.slice(start, stop).flatMap((line) => /^ {2}(A[0-9]+): /.exec(line)?.[1] ?? [])).toEqual([
      "A02",
      "A06",
      "A06",
      "A06",
      "A08",
      "A10",
    ]);
  });

  it("keep the estimate basis in the full plan", () => {
    const current = plan();
    expect(goSummaryLines(current).join("\n")).not.toContain("Reference sizing for one account");
    expect(wholePlanLines(current).join("\n")).not.toContain("Reference sizing for one account");
    expect(
      wholePlanLines(current, { file: true })
        .join("\n")
        .match(/Reference sizing for one account/g),
    ).toHaveLength(1);
  });

  it("shows an unlisted value on the screen rather than hiding it", () => {
    const p = plan({ typed: { CreateUnusedAccessAnalyzer: "false" } });
    const typed = p.acts.some((a) => a.committed.CreateUnusedAccessAnalyzer === "false");
    const extra = {
      ...p,
      acts: p.acts.map((a) => (a.id === "A06" ? { ...a, committed: { ...a.committed, NewThing: "on" } } : a)),
    };
    const screen = goSummaryLines(extra).join(" ").replace(/\s+/g, " ");
    expect(screen).toContain("A06 NewThing = on");
    if (typed) expect(screen).toContain("A06 CreateUnusedAccessAnalyzer = false");
  });

  it("binds the authority bucket generation separately from parameters sent to the boundaries stack", () => {
    const approved = a02Commits({ boundaries: { parameters: { AuthorityGeneration: "02", FlowLogsSensor: "off" } } });
    expect(approved["signed records bucket generation"]).toBe("02");
    expect(approved["wardensec-boundaries FlowLogsSensor"]).toBe("off");
    expect(approved).not.toHaveProperty("wardensec-boundaries AuthorityGeneration");
  });

  it("shows a value set by --parameter as set, even when it is on the file-only list", () => {
    const typed = { ConsoleEnabled: "false" };
    const p = plan({ typed });
    expect(act(p, "A06").committed.ConsoleEnabled).toBe("false");
    expect(Object.hasOwn(SUMMARY_FILE_ONLY, "A06 ConsoleEnabled")).toBe(true);
    const keys = typedKeys(CATALOGUE, p, typed);
    expect([...keys]).toEqual(["A06 ConsoleEnabled"]);
    const screen = goSummaryLines(p, { typed: keys }).join(" ").replace(/\s+/g, " ");
    expect(screen).toContain("Also set: A06 ConsoleEnabled = false");
    expect(goSummaryLines(plan()).join("\n")).not.toContain("Also set");
  });

  it("names the owner, hosting, cluster, installer reach, roles, organization and the missing trail alarms", () => {
    const [, org] = variants[3] as [string, WholePlan];
    const screen = goSummaryLines(org).join("\n");
    expect(screen).toContain("Runs in EKS cluster demo-cluster.");
    expect(screen).toContain("Watch scope: Accounts across the AWS organization (o-abcdefghij).");
    expect(screen).toContain("First approver and alerts: you@example.com.");
    expect(screen).toContain("Install access: your session, as an IAM user, permission set or role.");
    expect(screen).toContain("Creates deploy, analyst and operator roles");
    expect(screen).toMatch(/Console DNS: setup assigns four NS records for wardensec\.example\.com/);
    const noTrail = {
      ...org,
      acts: org.acts.map((a) =>
        a.id === "A06" ? { ...a, committed: { ...a.committed, TrailLogGroupName: "aws/wardensec-no-trail" } } : a,
      ),
    };
    const defaultScreen = goSummaryLines(noTrail).join(" ").replace(/\s+/g, " ");
    expect(defaultScreen).toContain("Warden installs without its two trail alarms.");
    expect(defaultScreen).toContain("signed parameter update");
    expect(defaultScreen).not.toContain("Defend concurrency reservations");
    const trailNote =
      "The organization trail is managed in another account. Warden installs without its two trail alarms here.";
    const concurrencyNote = "Four new Defend concurrency reservations would exceed available Lambda capacity.";
    const memberScreen = goSummaryLines(noTrail, { trailNote, concurrencyNote }).join(" ").replace(/\s+/g, " ");
    expect(memberScreen).toContain(trailNote);
    expect(memberScreen).toContain("signed parameter update");
    expect(memberScreen).toContain(concurrencyNote);
    const a02 = act(org, "A02");
    const changedRule = {
      ...org,
      acts: org.acts.map((a) =>
        a === a02
          ? {
              ...a,
              derived: a.derived.map((d) =>
                d.name === "wardensec-base InstallerPrincipals" ? { ...d, rule: "anyone" } : d,
              ),
            }
          : a,
      ),
    };
    expect(goSummaryLines(changedRule).join("\n")).toContain(
      "Install access, wardensec-base InstallerPrincipals: anyone",
    );
    expect(
      goSummaryLines(plan({ answers: Answers.parse({ ...ANSWERS, operatorRoles: "existing" }) })).join("\n"),
    ).not.toContain("Creates deploy");
  });
});

describe("the printed plan leads with the summary", () => {
  const APPROVE = `warden setup go --plan-sha ${"d".repeat(64)}`;
  const typicalMs = new Map(CATALOGUE.acts.map((a) => [a.id, a.disclosure.typicalMs]));
  const printed = (p = plan()) => wholePlanLines(p, { typicalMs, approve: APPROVE }).join("\n");
  const summaryOf = (text: string): string => text.slice(0, text.indexOf("THE WHOLE PLAN for"));

  it("puts the five answers first, in that order, and the step-by-step values after them", () => {
    const text = printed();
    const at = [
      "WHAT THIS DOES",
      "HOW LONG",
      "WHAT IT COSTS",
      "CANNOT BE UNDONE",
      "ONE APPROVAL",
      "THE WHOLE PLAN for",
    ].map((h) => text.indexOf(h));
    expect(
      at.every((n) => n >= 0),
      at.join(","),
    ).toBe(true);
    expect([...at].sort((x, y) => x - y)).toEqual(at);
    // The first approving line is inside the summary; no stack name's value and no template hash precedes it.
    expect(text.indexOf(APPROVE)).toBeLessThan(text.indexOf("THE WHOLE PLAN for"));
    expect(summaryOf(text)).not.toMatch(/sha256|ClusterName|template/);
    expect(text.split(APPROVE)).toHaveLength(2);
  });

  it("shows the EKS bootstrap grant before the plan approval", () => {
    const p = plan();
    const disclosure = /HandsAccessEntry maps the executor to wardensec-gate without an EKS access policy/;
    const words = (text: string) => text.replace(/\s+/g, " ");
    expect(words(printed(p).split(APPROVE)[0] ?? "")).toMatch(disclosure);
    expect(words(goSummaryLines(p).join("\n"))).toMatch(disclosure);
    expect(words(wholePlanLines(p, { file: true }).join("\n"))).toMatch(disclosure);
    const clusterArn = "arn:aws:eks:eu-central-1:111122223333:cluster/reviewed";
    const bound = {
      ...p,
      eks_access_sha256: "a".repeat(64),
      eks_controller: { namespace: "kube-system", name: "aws-load-balancer-controller", cluster_arn: clusterArn },
    };
    for (const lines of [goSummaryLines(bound), wholePlanLines(bound, { file: true })]) {
      const disclosed = words(lines.join("\n"));
      expect(disclosed).toContain("get ServiceAccount kube-system/aws-load-balancer-controller");
      expect(disclosed).toContain(`eks:ListPodIdentityAssociations on ${clusterArn}`);
      expect(disclosed).toContain(
        "eks:DescribePodIdentityAssociation on arn:aws:eks:eu-central-1:111122223333:podidentityassociation/reviewed/*",
      );
      expect(disclosed).toContain(
        "Outstanding on your side: the role of kube-system/aws-load-balancer-controller needs the Deny statement the console stack outputs (ControllerDenyStatement)",
      );
    }
    expect(wholePlanSha256(bound)).not.toBe(wholePlanSha256(p));
    expect(words(goSummaryLines(bound).join("\n"))).toContain(
      `Cluster administrator runs before approval: ${recordedReleaseCommand("setup", "eks-access", ["--plan-sha", "a".repeat(64)], bound.release)}`,
    );
    expect(goSummaryLines(bound)).toContain(
      "Warden runs up to 8 pods normally and up to 12 during a node drain or rollout.",
    );
    expect(wholePlanLines(bound, { file: true }).join("\n")).toContain(
      `Cluster administrator before approval: ${recordedReleaseCommand("setup", "eks-access", ["--plan-sha", "a".repeat(64)], bound.release)}`,
    );
  });

  it("says the same thing of a waived R9 in the plan and at the end of setup", () => {
    const clusterArn = "arn:aws:eks:eu-central-1:111122223333:cluster/reviewed";
    const bound = {
      ...plan(),
      eks_access_sha256: "a".repeat(64),
      eks_controller: { namespace: "kube-system", name: "aws-load-balancer-controller", cluster_arn: clusterArn },
    };
    const said =
      "ControllerDenyWaiver records that you accept the risk, but R9 still shows open and setup ends unfinished until IAM reads the Deny.";
    const words = (text: string) => text.replace(/\s+/g, " ");
    const planText = words(goSummaryLines(bound).join("\n"));
    expect(planText).toContain(said);
    expect(planText).not.toContain("or until ControllerDenyWaiver");
    const step = { id: "A05", verifiedBy: "R9" } as unknown as PlanAct & Parameters<typeof verifySentence>[0];
    const waived: VerifyVerdict = {
      verdict: "waived",
      result: { id: "R9", status: "waived", summary: "waived", evidence: [], observedAt: "" },
    } as VerifyVerdict;
    const state = stateOf(waived) === "verified" ? "done" : "later";
    const end = r9OpenLine({ lines: [{ act: step, state, why: verifySentence(step, waived), missing: [] }] }, "PLAN");
    expect(end).toContain("R9 is open.");
    expect(end).toContain(said);
    expect(end).toContain("Run PLAN to read the remaining checks.");
    expect(r9OpenLine({ lines: [{ act: step, state: "done", why: "", missing: [] }] }, "PLAN")).toBeNull();
  });

  it("counts the deploy step's cluster-wide objects on the approval screen and lists each in the full plan", () => {
    const p = plan();
    const chart = setupChartObjects(readChart("charts/wardensec"), "standard");
    const creation = templateResources(
      readFileSync("infra/cloudformation/wardensec-cluster.yaml"),
      { Workload: "off", ExistingOidcProviderArn: "", ExistingPodIdentityAddon: "", NodeRoleArn: "" },
      { account: p.account, region: p.region, partition: "aws" },
    );
    const withChart = {
      ...p,
      acts: p.acts.map((a) => (a.id === "A11" ? { ...a, chart } : a.id === "A05" ? { ...a, creation } : a)),
    };
    expect(withChart.acts.some((a) => a.chart === chart)).toBe(true);
    const shared = chart.filter((o) => o.namespace === null);
    expect(shared.map((o) => o.kind)).toEqual(
      expect.arrayContaining(["ClusterRoleBinding", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"]),
    );
    expect(goSummaryLines(withChart, { columns: 112 }).join("\n")).toMatch(
      new RegExp(`  Start Warden on EKS · ${chart.length}, ${shared.length} cluster-wide \\(each in --full\\)`),
    );
    const full = wholePlanLines(withChart, { file: true }).join("\n");
    for (const line of setupChartLines(chart)) expect(full).toContain(line);
  });

  it("states the account, the Region, the release, the number of steps, the time and the monthly cost", () => {
    const p = plan();
    const head = summaryOf(printed(p));
    expect(head).toContain(`AWS account ${ACCOUNT}`);
    expect(head).toContain(REGION);
    expect(head).toContain(p.release);
    expect(head).toContain(`${p.acts.length} steps`);
    expect(head).toMatch(/Allow about (?:\d+ h )?\d+ min/);
    expect(head).toContain(`about ${usd(p.usd_per_month)} a month`);
    expect(head).toContain("Nothing has been created by reading this.");
  });

  it("lists every step once, in plain words, with its time and what it costs", () => {
    const p = plan();
    const head = summaryOf(printed(p));
    for (const a of p.acts) {
      const row = head.split("\n").filter((l) => l.startsWith(`  ${a.id}  `));
      expect(row, a.id).toHaveLength(1);
      expect(GO_STEP_WORDS[a.id], a.id).toBeDefined();
      expect(row[0], a.id).toContain(GO_STEP_WORDS[a.id] as string);
    }
    // The catalogue's own titles and the stack names belong to the detail, not to the rows a person reads first.
    expect(head).not.toContain("Base and gate");
    expect(
      head
        .split("\n")
        .filter((line) => /^ {2}A[0-9]/.test(line))
        .join("\n"),
    ).not.toMatch(/wardensec-(base|gate|hub|edge)\b/);
  });

  it("prints each irreversible item in one block in the long view", () => {
    const p = plan();
    for (const a of p.acts) {
      for (const sentence of a.irreversible) expect(GO_UNDONE_WORDS[sentence], `${a.id}: ${sentence}`).toBeDefined();
    }
    const text = printed(p);
    const head = summaryOf(text);
    expect(text.match(/CANNOT BE UNDONE/g)).toHaveLength(1);
    expect(head).not.toMatch(/keeper|Wardensec-Deploy|COMPLIANCE|service control policy/);
    const file = wholePlanLines(p, { file: true }).join("\n");
    const disclosure =
      "The authority bucket locks each signed record for ten years in COMPLIANCE mode. Nobody can shorten that period. Storage charges depend on the bytes stored and how long they are kept. The bucket cannot be deleted or its name reused while it holds any record.";
    const detail = text.replace(/\s+/g, " ");
    for (const output of [file, detail]) {
      expect(output.split(disclosure)).toHaveLength(2);
      expect(output).not.toMatch(/\bkeeper\b|the bill is small/i);
      for (const a of p.acts) {
        for (const sentence of a.irreversible) {
          const expected =
            a.id === "A06" && sentence.startsWith("The authority bucket keeps every authority record")
              ? disclosure
              : sentence;
          expect(output).toContain(expected);
        }
      }
    }
  });

  it("says what cannot be undone, step by step, before the approval, and wraps it to a screen", () => {
    const p = plan();
    const head = summaryOf(printed(p));
    const undone = head.slice(head.indexOf("CANNOT BE UNDONE"), head.indexOf("ONE APPROVAL"));
    for (const a of p.acts) if (a.irreversible.length > 0) expect(undone, a.id).toContain(`${a.id}: `);
    for (const line of head.split("\n")) expect(line.length, line).toBeLessThanOrEqual(118);
  });

  it("counts the IAM user's MFA prompts under HOW LONG", () => {
    const head = summaryOf(wholePlanLines(plan(), { typicalMs, facts: { approvalMfa: true } }).join("\n"));
    expect(head).toContain("warden uninstall");
    expect(head).toMatch(/Allow about (?:\d+ h )?\d+ min/);
    expect(head.replace(/\s+/g, " ")).toContain("Enter an MFA code after approval and each time the AWS session ends.");
    expect(head).not.toContain("one MFA code");
  });

  it.each(["eks", "ecs"] as const)("binds the NS TTL in the %s plan", (hosting) => {
    const delegated = buildWholePlan({ ...input(), hosting });
    expect(act(delegated, "A09").committed.nsTtlSeconds).toBe("300");
    const answers = Answers.parse({ ...ANSWERS, whereDnsLives: "route53-here" });
    const existing = buildWholePlan({ ...input({ answers }), hosting });
    expect(act(existing, "A09").committed).not.toHaveProperty("nsTtlSeconds");
  });

  it("says the one wait when DNS lives elsewhere, and none when Route 53 here serves the name", () => {
    expect(summaryOf(printed())).toContain("name server records");
    const here = plan({ answers: Answers.parse({ ...ANSWERS, whereDnsLives: "route53-here" }) });
    expect(summaryOf(printed(here))).not.toContain("name server records");
  });

  it("discloses the shared network effects before approval", () => {
    const endpoints = qualifiedVpcEndpoints(REGION);
    const ids = endpoints.map((endpoint) => endpoint.VpcEndpointId).join(",");
    const text = wholePlanLines(plan({ typed: { ReuseEndpointIds: ids } })).join("\n");
    const scope = text.slice(text.indexOf("WHAT THIS DOES"), text.indexOf("HOW LONG")).replace(/\s+/g, " ");
    expect(scope).toContain("Shared VPC: reuses existing private DNS for");
    for (const endpoint of endpoints) expect(scope).toContain(endpoint.ServiceName.split(".").at(-1));
    expect(scope).toContain("keep their full-access policies");
    expect(scope).toContain("adds no Resolver query logging here");
    expect(text).toContain(ids);
  });

  it("distinguishes the AWS MFA session term from the installer's allowed MFA age", () => {
    const p = plan();
    const a02 = act(p, "A02");
    const setup = {
      ...p,
      acts: p.acts.map((entry) =>
        entry === a02
          ? {
              ...entry,
              committed: {
                ...entry.committed,
                "wardensec-base InstallerMfaWindow": "2880",
                "wardensec-gate S3PrefixListId": "pl-0123456789abcdef0",
              },
            }
          : entry,
      ),
    };
    const text = goSummaryLines(setup, { mfaWindowMinutes: 53 }).join("\n").replace(/\s+/g, " ");
    expect(text).toContain("53-minute MFA session");
    expect(text).toContain("Install sign-in window: 48 minutes.");
    const partial = {
      ...setup,
      acts: setup.acts.map((step) =>
        step.id === "A02"
          ? {
              ...step,
              committed: { ...step.committed, "wardensec-base InstallerMfaWindow": "1547" },
            }
          : step,
      ),
    };
    const summary = goSummaryLines(partial, { mfaWindowMinutes: 1547 / 60 })
      .join(" ")
      .replace(/\s+/g, " ");
    expect(summary).toContain("Install sign-in window: 25 min 47 s.");
    expect(summary).toContain("MFA session of 25 min 47 s");
    expect(summary).not.toContain("25.78");
  });

  it("says a group destination is every attached interface and the prefix list bounds only the network path", () => {
    const p = plan();
    const setup = {
      ...p,
      eks_access_sha256: "a".repeat(64),
      embedded_network: {
        rules_verified_at: "2026-01-01T00:00:00Z",
        rules: [{ caller: "hands", port: 443, source: "sg-0a", destination: "sg-0b", ruleId: "sgr-1", owner: ACCOUNT }],
      } as unknown as NonNullable<WholePlan["embedded_network"]>,
      acts: p.acts.map((entry) =>
        entry.id === "A02"
          ? { ...entry, committed: { ...entry.committed, "wardensec-gate S3PrefixListId": "pl-0123456789abcdef0" } }
          : entry,
      ),
    };
    const text = goSummaryLines(setup).join("\n").replace(/\s+/g, " ");
    expect(text).toContain("stands for every network interface attached to that group");
    expect(text).toContain(
      "Regional S3 prefix list: pl-0123456789abcdef0. Network path only; IAM and bucket policies decide.",
    );
  });

  it("documents both endpoint policy branches in the hub template", () => {
    const hubTemplate = readFileSync("infra/cloudformation/wardensec-hub.yaml", "utf8");
    const description = hubTemplate.slice(0, hubTemplate.indexOf("\nMetadata:"));
    for (const token of ["aws:PrincipalOrgID", "aws:ResourceOrgID", "aws:PrincipalAccount", "aws:ResourceAccount"]) {
      expect(description).toContain(token);
    }
  });

  it("names the hub and Fargate endpoint policies according to whether an organization was read", () => {
    for (const hosting of ["ecs", "eks"] as const) {
      const p = buildWholePlan({ ...input(), hosting });
      const single = goSummaryLines(p).join("\n").replace(/\s+/g, " ");
      const scoped = goSummaryLines({ ...p, organization_id: "o-proof123456" })
        .join("\n")
        .replace(/\s+/g, " ");
      expect(single, hosting).toContain(`aws:PrincipalAccount for ${ACCOUNT} and any configured Watchdog account`);
      expect(single, hosting).toContain(`aws:ResourceAccount for ${ACCOUNT} and any configured Watchdog account`);
      expect(single, hosting).not.toContain("aws:PrincipalOrgID");
      expect(single, hosting).not.toContain("aws:ResourceOrgID");
      expect(scoped, hosting).toContain("aws:PrincipalOrgID for o-proof123456");
      expect(scoped, hosting).toContain("aws:ResourceOrgID for o-proof123456");
      expect(scoped, hosting).not.toContain("aws:PrincipalAccount for");
      expect(scoped, hosting).not.toContain("aws:ResourceAccount for");
    }
  });

  it("discloses the Fargate console admission default and commits an explicit range", () => {
    const defaults = plan({ hosting: "ecs" });
    const baseline = renderApprovalScreen(defaults, "ecs").join(" ").replace(/\s+/g, " ");
    expect(baseline).toContain("Approval opens console and signing to the internet behind sign-in");
    expect(baseline).toContain("(0.0.0.0/0)");
    expect(wholePlanLines(defaults, { file: true }).join(" ").replace(/\s+/g, " ")).toContain(
      "--parameter ConsoleIngressCidrs=<CIDRs>",
    );
    const typed = { ConsoleIngressCidrs: "192.0.2.0/24" };
    const narrowed = plan({ hosting: "ecs", typed });
    expect(act(narrowed, "A10").committed.ConsoleIngressCidrs).toBe(typed.ConsoleIngressCidrs);
    expect(renderApprovalScreen(narrowed, "ecs").join(" ").replace(/\s+/g, " ")).toContain(
      "Console and signing admit 192.0.2.0/24 behind sign-in.",
    );
  });

  it.each([
    {
      console: undefined,
      signer: undefined,
      words: ["Approval opens console and signing", "to the internet behind sign-in"],
    },
    { console: "192.0.2.0/24", signer: undefined, words: ["Console and signing admit 192.0.2.0/24", "behind sign-in"] },
    {
      console: undefined,
      signer: "198.51.100.0/24",
      words: ["Approval opens console to the internet", "Signing also requires source addresses in 198.51.100.0/24"],
    },
    {
      console: "192.0.2.0/24",
      signer: "192.0.2.8/32",
      words: ["Console admits 192.0.2.0/24", "Signing also requires source addresses in 192.0.2.8/32"],
    },
  ])("commits and discloses the saved console and signing choices ($console, $signer)", (row) => {
    const answers = {
      ...ANSWERS,
      ...(row.console === undefined ? {} : { consoleIngressCidrs: row.console }),
      ...(row.signer === undefined ? {} : { signerIngressCidrs: row.signer }),
    };
    const whole = plan({ hosting: "ecs", answers });
    expect(act(whole, "A10").committed.ConsoleIngressCidrs).toBe(row.console);
    expect(act(whole, "A10").committed.SignerIngressCidrs).toBe(row.signer);
    const approval = renderApprovalScreen(whole, "ecs").join(" ").replace(/\s+/g, " ");
    for (const word of row.words) expect(approval).toContain(word);
    if (row.console !== undefined) expect(approval).not.toContain("open to the internet");
  });

  it("shows the restrictions carried from a live edge stack with no saved admission answer", () => {
    const whole = buildWholePlan({
      ...input({ hosting: "ecs" }),
      observed: new Map([
        [keptSource("edge", "ConsoleIngressCidrs"), "192.0.2.0/24"],
        [keptSource("edge", "SignerIngressCidrs"), "198.51.100.0/24"],
      ]),
    });
    for (const view of [renderApprovalScreen(whole, "ecs"), wholePlanLines(whole, { file: true })]) {
      const words = view.join(" ");
      expect(words).toContain("192.0.2.0/24");
      expect(words).toContain("198.51.100.0/24");
      expect(words).not.toContain("0.0.0.0/0");
    }
    expect(act(whole, "A10").committed).toMatchObject({
      ConsoleIngressCidrs: "192.0.2.0/24",
      SignerIngressCidrs: "198.51.100.0/24",
    });
  });

  it("still prints without a view (a plan read by a test or a tool)", () => {
    const text = wholePlanLines(plan()).join("\n");
    expect(text).toContain("WHAT THIS DOES");
    expect(text).toContain("THE WHOLE PLAN for");
  });
});

describe("A10's signer values in the whole plan", () => {
  const zip = sha(FILES["wardensec-signer.zip"] as Uint8Array);

  it("commits the planned key and digest, from the release's signer zip digest, and no longer leaves them to a rule", () => {
    const a10 = act(plan(), "A10");
    expect(a10.committed.SignerSignedKey).toBe(plannedSignedKey("wardensec-signer.zip", zip));
    expect(a10.committed.SignerCodeSha256).toBe(plannedSignedSha256("wardensec-signer.zip", zip));
    expect(a10.derived.map((d) => d.name)).not.toContain("SignerSignedKey");
    expect(a10.derived.map((d) => d.name)).not.toContain("SignerCodeSha256");
    expect(wholePlanLines(plan()).join("\n")).toContain(
      `SignerSignedKey                = signed/wardensec-signer/${zip}/`,
    );
  });

  it("moves the plan's hash with the release's signer zip, and holds a live A10 plan to the same planned values", () => {
    const other = plan({ dir: releaseDir({ ...FILES, "wardensec-signer.zip": enc("PK another signer") }) });
    expect(wholePlanSha256(other)).not.toBe(wholePlanSha256(plan()));
    const a10 = act(plan(), "A10");
    const live = { template_sha256: a10.template_sha256, parameters: { ...a10.committed } };
    expect(stackDrift(a10, live, new Map(), () => null)).toEqual([]);
    // A live plan that carries a signed key instead of the planned one is not what was approved.
    const signed = `signed/wardensec-signer/${zip}/0123abcd-job.zip`;
    expect(
      stackDrift(
        a10,
        { ...live, parameters: { ...live.parameters, SignerSignedKey: signed } },
        new Map(),
        () => null,
      ).join("\n"),
    ).toContain("SignerSignedKey: approved");
  });

  it("leaves them to a rule only when the release lists no signer zip", () => {
    expect(signerZipOf({ text: { files: [] } })).toBeNull();
    expect(signerZipOf({ text: { files: [{ name: "wardensec-signer.zip", sha256: "not a digest" }] } })).toBeNull();
    const a10 = act(buildWholePlan({ ...input(), signerZipSha256: null }), "A10");
    expect(Object.keys(a10.committed)).not.toContain("SignerSignedKey");
    expect(a10.derived.map((d) => d.name)).toEqual(expect.arrayContaining(["SignerSignedKey", "SignerCodeSha256"]));
  });
});

describe("what a live plan is held to", () => {
  const a05 = act(plan(), "A05");
  const live = (over: Record<string, string> = {}, template = a05.template_sha256) => ({
    template_sha256: template,
    parameters: { ...a05.committed, NodeSubnetIds: "subnet-0123456789abcdef0", InstallId: "abcd2345", ...over },
  });
  const outputs = new Map([["wardensec-base.InstallId", "abcd2345"]]);
  const rule = (source: string) => outputOf(source, ANSWERS);

  it("agrees with the plan when committed values match and derived ones come from the named output", () => {
    const withReads = { ...a05, derived: [...a05.derived] };
    expect(stackDrift(withReads, live(), outputs, rule)).toEqual([]);
  });

  it("names a changed template, a changed committed value and a value the plan does not name", () => {
    const drift = stackDrift(a05, live({ ClusterName: "other", Surprise: "1" }, "f".repeat(64)), outputs, rule);
    expect(drift.join("\n")).toContain("template: approved");
    expect(drift.join("\n")).toContain("ClusterName: approved demo-cluster, now other");
    expect(drift.join("\n")).toContain("Surprise: now 1, which the plan does not name");
  });

  it("holds an install id to the base's output, and a performed step to its committed values", () => {
    expect(stackDrift(a05, live({ InstallId: "zzzz2345" }), outputs, rule).join("\n")).toContain(
      "InstallId: the plan takes it from wardensec-base InstallId (abcd2345), now zzzz2345",
    );
    expect(stackDrift(a05, live(), new Map(), rule).join("\n")).toContain("(unread)");
    const a03 = act(plan(), "A03");
    expect(performedDrift(a03, { ...a03.committed })).toEqual([]);
    expect(performedDrift(a03, { "objects it puts": "3 objects, digest x" })).toHaveLength(1);
  });

  it("reads A02's, A03's and the close's live changes through the same extractors as the plan", () => {
    const dir = releaseDir();
    const p = plan({ dir });
    for (const id of ["A03", "A06c", "A11", CLOSE]) expect(LIVE_COMMITS[id], id).toBeDefined();
    const close = LIVE_COMMITS[CLOSE]?.({
      bootstrap_close: { stack: "wardensec-gate", changed: { GateBootstrap: sha("no") }, rows: [] },
    });
    expect(close).toEqual(act(p, CLOSE).committed);
    const a06c = LIVE_COMMITS.A06c?.({
      transport: "gate",
      stacks: [{ stack: "wardensec-gate", set: { AuthorityBucket: "b" } }],
    });
    expect(a06c).toEqual(act(p, "A06c").committed);
    const other = LIVE_COMMITS.A06c?.({ transport: "gate", stacks: [{ stack: "wardensec-hub", set: { X: "1" } }] });
    expect(performedDrift(act(p, "A06c"), other ?? {})).toHaveLength(2);
  });
});

type State = "done" | "executed" | "skipped" | "pending";

function world(
  over: {
    drift?: Record<string, string[]>;
    code?: Record<string, number>;
    left?: number | null;
    delegated?: boolean;
    settle?: Record<string, number>;
  } = {},
) {
  const p = plan();
  const states = new Map<string, State>([
    ["A00", "done"],
    ["A01", "done"],
  ]);
  const applied: string[] = [];
  const said: string[] = [];
  const failed: string[] = [];
  const left = { value: over.left ?? null };
  const slept: number[] = [];
  const settling = new Map<string, { after: number }>();
  const port: GoPort = {
    showStepIds: true,
    catalogue: CATALOGUE,
    states: async () => states,
    apply(a) {
      const drift = over.drift?.[a.id];
      if (drift !== undefined) return Promise.resolve({ code: 65, drift });
      const code = over.code?.[a.id] ?? 0;
      if (code === 0) {
        applied.push(a.id);
        const wait = over.settle?.[a.id];
        if (wait === undefined) states.set(a.id, "done");
        else {
          states.set(a.id, "pending");
          settling.set(a.id, { after: wait });
        }
      }
      return Promise.resolve({ code });
    },
    delegate() {
      applied.push("A09 delegation");
      return Promise.resolve(over.delegated ?? true);
    },
    freshLine: () => Promise.resolve("warden setup go --plan-sha fresh"),
    remainingMs: () => left.value,
    sleep: (ms) => {
      slept.push(ms);
      for (const [id, s] of settling) if (slept.length >= s.after) states.set(id, "done");
      return Promise.resolve();
    },
    say: (l) => void said.push(...l),
    fail: (l) => void failed.push(...l),
  };
  return { p, port, states, applied, said, failed, left, slept, settling };
}

describe("running the plan", () => {
  it("runs every step in order with no prompt, A09 between the address and the console endpoint, stopping once for the session after A02", async () => {
    const w = world();
    const first = await runGo(w.port, w.p, () => 0);
    expect(first).toEqual({ state: "resume", after: "A02" });
    expect(w.applied).toEqual(["A02"]);
    const second = await runGo(w.port, w.p, () => 0);
    expect(second).toEqual({ state: "finished", done: w.p.acts.length });
    expect(w.applied).toEqual([
      "A02",
      "A03",
      "A05",
      "A06",
      "A06c",
      "A07",
      "A08",
      "A09 delegation",
      "A10",
      "A10b",
      "A11",
      CLOSE,
    ]);
  });

  it("budgets the separate close in the ECS catalogue, approval and the last session checkpoint", async () => {
    const fixture = input({ hosting: "ecs" });
    const times = setupTimes(fixture.catalogue, "ecs");
    const close = "A11e close";
    const duration = times.get(close) ?? 0;
    const { ecsClose, ...legacy } = fixture.catalogue;
    expect(ecsClose?.disclosure.typicalMs).toBe(SETUP_PROPOSAL_ESTIMATE_MS + 2 * WINDOW_CLOSE_BUDGET_MS);
    expect(setupTimes(legacy, "ecs").get(close)).toBe(duration);
    expect(duration).toBe(60_000);
    const checkpoint = duration + SETUP_PROPOSAL_ESTIMATE_MS + 2 * WINDOW_CLOSE_BUDGET_MS;
    const withClose = installEstimateMinutes("ecs", times);
    const approval = estimateRunDuration(buildWholePlan(fixture), "ecs", "this-account", times);
    expect(approval.steps.at(-1)).toMatchObject({
      id: close,
      workMs: duration + SETUP_PROPOSAL_ESTIMATE_MS,
      settles: 2,
    });
    expect(installEstimateMinutes("ecs", new Map([[close, duration]]))).toBe(Math.ceil(checkpoint / 60_000));
    times.delete(close);
    expect(withClose).toBeGreaterThan(installEstimateMinutes("ecs", times));
    expect(setupCheckpointTimes(buildWholePlan(fixture), setupTimes(fixture.catalogue, "ecs")).at(-1)).toBe(checkpoint);
    const w = world({ left: duration });
    const plan = buildWholePlan(fixture);
    for (const act of plan.acts) if (act.id !== close) w.states.set(act.id, "done");
    const result = await runGo({ ...w.port, catalogue: fixture.catalogue }, plan, (act) =>
      act.id === close ? duration : 0,
    );
    expect(result.state).toBe("stopped");
    expect(w.applied).not.toContain(close);
    expect(w.failed.join(" ")).toContain(`${Math.ceil(duration / 60000)} min`);
    expect(w.failed.join(" ")).toContain("setup go --plan-sha");
  });

  it.each([true, false])("resumes an ECS close in one hour after a 17-minute proposal (shared %s)", async (shared) => {
    const fixture = input({ hosting: "ecs" });
    const plan = buildWholePlan({ ...fixture, releaseBackedWindow: shared });
    const workMs = setupTimes(fixture.catalogue, "ecs").get("A11e close");
    assert(workMs);
    const w = world({ left: 42 * 60_000 });
    for (const act of plan.acts) if (act.id !== "A11e close") w.states.set(act.id, "done");
    const close = plan.acts.at(-1);
    assert(close);
    const budget = actStepBudget(close, workMs);
    expect(budget).toEqual({ workMs: 120_000, closeMs: (shared ? 1 : 2) * WINDOW_CLOSE_BUDGET_MS });
    const result = await withSetupWindowSession(
      { deadline: 60 * 60_000, now: () => 17 * 60_000, stepMs: workMs, owed: () => undefined },
      () =>
        runGo(
          {
            ...w.port,
            apply(act) {
              requireSetupStackBudget(WINDOW_CLOSE_BUDGET_MS);
              return w.port.apply(act);
            },
          },
          shared ? plan : { ...plan, acts: [close] },
          (act) => actStepBudget(act, workMs),
        ),
    );
    expect(result.state, w.failed.join(" ")).toBe("finished");
    expect(w.applied).toEqual(["A11e close"]);
  });

  it("starts the approved address read during network creation while keeping the stack writes serial", async () => {
    const w = world();
    const p = buildWholePlan(input({ hosting: "ecs" }));
    w.states.set("A02", "done");
    const timeline: string[] = [];
    const port = {
      ...w.port,
      prepareAddress(act: PlanAct) {
        timeline.push(act.id + " read");
        return Promise.resolve();
      },
      async apply(act: PlanAct) {
        timeline.push(act.id + " start");
        const result = await w.port.apply(act);
        timeline.push(act.id + " end");
        return result;
      },
    };
    expect(await runGo(port, p, () => 0)).toMatchObject({ state: "finished" });
    expect(timeline.filter((event) => /^A05e|^A08/.test(event))).toEqual([
      "A05e start",
      "A08 read",
      "A05e end",
      "A08 start",
      "A08 end",
    ]);
  });

  it("starts the early finding read once when the hub reads done, before the deploy act, and prints its count", async () => {
    const w = world();
    w.states.set("A02", "done");
    const timeline: string[] = [];
    let earlyCalls = 0;
    const port = {
      ...w.port,
      async apply(act: PlanAct) {
        timeline.push(`${act.id} start`);
        const result = await w.port.apply(act);
        timeline.push(`${act.id} end`);
        return result;
      },
      earlyFinding() {
        earlyCalls += 1;
        timeline.push("early start");
        return Promise.resolve({ count: 3, checked: 9 });
      },
      earlyMail: () => Promise.resolve("sent" as const),
    };
    expect(await runGo(port, w.p, () => 0)).toMatchObject({ state: "finished" });
    expect(earlyCalls).toBe(1);
    expect(timeline.indexOf("early start")).toBeGreaterThan(timeline.indexOf("A06 end"));
    expect(timeline.indexOf("early start")).toBeLessThan(timeline.indexOf("A11 start"));
    expect(w.said.join("\n")).toContain("First read-only check: 3 of 9 security checks found a problem.");
    expect(w.said.join("\n")).toContain("One mail with this count was sent to the alert address.");
  });

  it("reaches the hub, where the early read triggers, inside the catalogue's 30-minute bound on ECS", () => {
    const p = buildWholePlan(input({ hosting: "ecs" }));
    const times = setupTimes(CATALOGUE, "ecs");
    const hubAt = p.acts.findIndex((act) => act.id === "A06");
    const toHubMs = p.acts.slice(0, hubAt + 1).reduce((ms, act) => ms + (times.get(act.id) ?? 0), 0);
    expect(hubAt).toBeGreaterThan(0);
    expect(toHubMs).toBeLessThan(30 * 60_000);
    expect(p.acts.findIndex((act) => act.id === "A11e")).toBeGreaterThan(hubAt);
  });

  it("keeps setup going and never calls an unread early count clean when the early read fails", async () => {
    const w = world();
    w.states.set("A02", "done");
    const port = {
      ...w.port,
      earlyFinding: () => Promise.reject(new Error("denied")),
    };
    expect(await runGo(port, w.p, () => 0)).toMatchObject({ state: "finished" });
    const said = w.said.join("\n");
    expect(said).toContain("not available this early in setup");
    expect(said).not.toContain("First read-only check: 0 of");
  });

  it.each([
    [{ count: 0, checked: 4 }, "pending", "0 of 4 security checks found a problem", "waiting for the alert address"],
    [{ count: 1, checked: 4 }, "not-ready", "1 of 4 security checks found a problem", "No mail was sent yet"],
    [{ count: 2, checked: 5 }, "failed", "2 of 5 security checks found a problem", "mail readiness is unknown"],
    [{ count: 3, checked: 9 }, "ready", "3 of 9 security checks found a problem", "confirmed and ready"],
    [
      { count: null, checked: 0, unstarted: true },
      "sent",
      "no security check has run yet, because the scanner has not started",
      null,
    ],
    [{ count: null, checked: 0 }, "sent", "not available this early in setup", null],
    [{ count: null }, "sent", "not available this early in setup", null],
    [{ count: -1, checked: 4 }, "sent", "not available this early in setup", null],
    [{ count: 1.5, checked: 4 }, "sent", "not available this early in setup", null],
    [{ count: 2 }, "sent", "not available this early in setup", null],
    [{ count: 5, checked: 2 }, "sent", "not available this early in setup", null],
    [{ count: 0, checked: 0 }, "sent", "not available this early in setup", null],
    [null, "sent", "not available this early in setup", null],
  ] as const)(
    "words every early-read outcome without claiming a mail it did not send",
    (read, mail, countWords, mailWords) => {
      const lines = earlyFindingLines(read, mail).join("\n");
      expect(lines).toContain(countWords);
      if (mailWords === null) expect(lines).not.toContain("was sent to the alert address");
      else expect(lines).toContain(mailWords);
    },
  );

  it.each([
    [
      [
        { id: "P0", status: "done" },
        { id: "R0", status: "done" },
        { id: "R0d", status: "needs_you" },
      ],
      null,
      0,
    ],
    [
      [
        { id: "R3", status: "problem" },
        { id: "R4", status: "done" },
        { id: "R6", status: "problem" },
        { id: "R6", status: "done" },
        { id: "R13", status: "waiting" },
        { id: "R0b", status: "problem" },
      ],
      2,
      3,
    ],
    [[{ id: "R13", status: "unavailable" }], null, 0],
    [[{ id: "R1", status: "done" }], 0, 1],
  ] as const)("counts only security rows' problems, never prerequisites or unread rows", (results, count, checked) => {
    const read = earlySecurityCount(results, new Set(["R1", "R3", "R4", "R6", "R13"]));
    expect(read.count).toBe(count);
    expect(read.checked).toBe(checked);
  });

  it("marks only the no-security-row case unstarted; an unavailable row stays could-not-read", () => {
    const ids = new Set(["R1", "R13"]);
    const unstarted = earlySecurityCount([{ id: "P0", status: "done" }], ids);
    expect(unstarted).toEqual({ count: null, checked: 0, unstarted: true });
    expect(earlyFindingLines(unstarted).join("\n")).toContain(
      "no security check has run yet, because the scanner has not started",
    );
    for (const status of ["unavailable", "waiting"] as const) {
      const attempted = earlySecurityCount([{ id: "R13", status }], ids);
      expect(attempted, status).toEqual({ count: null, checked: 0 });
      expect(earlyFindingLines(attempted).join("\n"), status).toContain("not available this early in setup");
      expect(earlyFindingLines(attempted).join("\n"), status).not.toContain("scanner has not started");
    }
  });

  it("warms the next act with a read-only prefetch during an apply while applies stay serial", async () => {
    const w = world();
    w.states.set("A02", "done");
    const timeline: string[] = [];
    let applying = 0;
    let maxApplying = 0;
    const port = {
      ...w.port,
      async apply(act: PlanAct) {
        applying += 1;
        maxApplying = Math.max(maxApplying, applying);
        timeline.push(`${act.id} start`);
        const result = await w.port.apply(act);
        timeline.push(`${act.id} end`);
        applying -= 1;
        return result;
      },
      prefetch(act: PlanAct) {
        timeline.push(`${act.id} warm`);
        return act.id === "A05" ? Promise.reject(new Error("throttled")) : Promise.resolve();
      },
    };
    expect(await runGo(port, w.p, () => 0)).toMatchObject({ state: "finished" });
    expect(maxApplying).toBe(1);
    // A05 warms while A03 applies, and its refused warm does not stop A05 applying for itself.
    expect(timeline.indexOf("A05 warm")).toBeGreaterThan(timeline.indexOf("A03 start"));
    expect(timeline.indexOf("A05 warm")).toBeLessThan(timeline.indexOf("A05 start"));
    expect(w.applied).toContain("A05");
    // The delegation and close acts are never warmed.
    expect(timeline).not.toContain("A09 warm");
    expect(timeline.some((e) => e.endsWith("close warm"))).toBe(false);
  });

  it.each([
    ["delegation next", { does: "delegation" as const }, "pending", undefined],
    ["close next", { does: "close" as const }, "pending", undefined],
    ["window next", { does: "stack" as const, deploy_window: "held" as never }, "pending", "N1"],
    ["done next", { does: "stack" as const }, "done", undefined],
    ["skipped next", { does: "stack" as const }, "skipped", undefined],
    ["pending stack next", { does: "stack" as const }, "pending", "N1"],
    ["executed stack next", { does: "stack" as const }, "executed", "N1"],
    ["unread stack next", { does: "performed" as const }, undefined, "N1"],
  ])("prefetchTarget: %s", (_name, nextOver, state, want) => {
    const base = {
      title: "t",
      committed: {},
      derived: [],
      irreversible: [],
      usd_per_month: 0,
    };
    const acts = [
      { ...base, id: "N0", does: "stack" as const },
      { ...base, id: "N1", ...nextOver },
    ] as PlanAct[];
    const states = new Map<string, string>(state === undefined ? [] : [["N1", state]]);
    expect(prefetchTarget({ acts }, 0, states)?.id).toBe(want);
    expect(prefetchTarget({ acts }, 1, states)).toBeUndefined();
  });

  it("never lets a synchronous throw or a pending warm escape or hold a failed step open", async () => {
    const w = world({ code: { A03: 1 } });
    w.states.set("A02", "done");
    const port = {
      ...w.port,
      prefetch: () =>
        new Promise<void>(() => {
          /* never settles */
        }),
      earlyFinding: (() => {
        throw new Error("sync early failure");
      }) as never,
    };
    expect(await runGo(port, w.p, () => 0)).toEqual({ state: "stopped", code: 1 });
  });

  it("keeps a synchronous prefetch throw inside the run and still applies the warmed act", async () => {
    const w = world();
    w.states.set("A02", "done");
    const port = {
      ...w.port,
      prefetch: (() => {
        throw new Error("sync warm failure");
      }) as never,
      earlyFinding: (() => {
        throw new Error("sync early failure");
      }) as never,
    };
    expect(await runGo(port, w.p, () => 0)).toMatchObject({ state: "finished" });
    expect(w.applied).toContain("A05");
    expect(w.said.join("\n")).toContain("not available this early in setup");
  });

  it("finishes within its bound when the early read never answers, and says the count is unread", async () => {
    const w = world();
    w.states.set("A02", "done");
    const port = {
      ...w.port,
      earlyFinding: () =>
        new Promise<never>(() => {
          /* never settles */
        }),
    };
    expect(await runGo(port, w.p, () => 0)).toMatchObject({ state: "finished" });
    expect(w.said.join("\n")).toContain("not available this early in setup");
  });

  it.each([
    ["a drift stop", { drift: { A07: ["  A07  changed"] } }, 65],
    ["an expired approval", {}, 65],
  ])("prints no early line after %s while the early read is pending", async (_name, over, code) => {
    const w = world(over);
    w.states.set("A02", "done");
    let release: (read: { count: number; checked: number }) => void = () => {
      /* set below */
    };
    const pending = new Promise<{ count: number; checked: number }>((r) => {
      release = r;
    });
    const expiredRun = _name.includes("expired");
    const port = {
      ...w.port,
      // The bound's own clock never fires in this test, so only the stop can silence the pending read.
      sleep: (ms: number) =>
        ms >= 30_000
          ? new Promise<void>(() => {
              /* never settles */
            })
          : w.port.sleep(ms),
      earlyFinding: () => pending,
      ...(expiredRun
        ? {
            approvalRefusal: () =>
              w.states.get("A06") === "done" && w.states.get("A07") === "done" ? "approval expired" : null,
            sessionEnded: () => 1,
          }
        : {}),
    };
    const end = await runGo(port, w.p, () => 0);
    expect(end.state).toBe("stopped");
    if (!expiredRun) expect(end).toMatchObject({ code });
    release({ count: 4, checked: 6 });
    await new Promise((r) => setTimeout(r, 0));
    expect(w.said.join("\n")).not.toContain("First read-only check:");
  });

  it.each([
    ["false", false as const, 1],
    ["a numeric code", 7 as const, 7],
  ])("prints no early line after an after() stop of %s while the early read is pending", async (_name, after, code) => {
    const w = world();
    w.states.set("A02", "done");
    let release: (read: { count: number; checked: number }) => void = () => {
      /* set below */
    };
    const pending = new Promise<{ count: number; checked: number }>((r) => {
      release = r;
    });
    const port = {
      ...w.port,
      sleep: (ms: number) =>
        ms >= 30_000
          ? new Promise<void>(() => {
              /* never settles */
            })
          : w.port.sleep(ms),
      earlyFinding: () => pending,
      after: async (act: PlanAct) => (act.id === "A07" ? after : ((await w.port.after?.(act)) ?? true)),
    };
    expect(await runGo(port, w.p, () => 0)).toEqual({ state: "stopped", code });
    release({ count: 2, checked: 6 });
    await new Promise((r) => setTimeout(r, 0));
    expect(w.said.join("\n")).not.toContain("First read-only check:");
  });

  it.each(["already done", "just applied"])(
    "ends a false checkpoint on one stop screen with one next (%s)",
    async (how) => {
      const w = world();
      w.states.set("A02", "done");
      if (how === "already done") w.states.set("A05", "done");
      const stops: SetupStop[] = [];
      const end = await runGo(
        {
          ...w.port,
          approvedLine: "warden setup go --plan-sha approved",
          after: (act) => Promise.resolve(act.id !== "A05"),
          stop: (issue) => {
            stops.push(issue);
            return Promise.resolve(1);
          },
        },
        w.p,
        () => 0,
      );
      expect(end).toEqual({ state: "stopped", code: 1 });
      expect(stops).toHaveLength(1);
      expect(stops[0]?.next).toBe("warden setup go --plan-sha approved");
      expect(stops[0]?.cause).toContain("follow-up check did not finish");
    },
  );

  it("takes a fresh session between steps only when no window is held and the step already fits", async () => {
    const asked: number[] = [];
    const early = (answer: (asks: number) => number | null, over: Partial<GoPort> = {}) => {
      const w = world({ left: 60 * 60_000 });
      w.states.set("A02", "done");
      asked.length = 0;
      const port: GoPort = {
        ...w.port,
        ...over,
        renewEarly: (neededMs) => {
          asked.push(neededMs);
          return answer(asked.length);
        },
      };
      return { w, end: runGo(port, w.p, () => 60_000) };
    };
    // The second step asks and gets one: the run hands over before that step, with the first applied.
    const second = early((asks) => (asks === 2 ? 75 : null));
    expect(await second.end).toEqual({ state: "stopped", code: 75 });
    expect(second.w.applied).toHaveLength(1);
    expect(asked).toEqual([60_000, 60_000]);
    // A refusal goes on with the session as it is.
    const refused = early(() => null);
    expect(await refused.end).toMatchObject({ state: "finished" });
    // A held window is never left behind for it.
    const held = { active: true, finish: () => Promise.resolve(), park: () => Promise.resolve() };
    const busy = early(() => 75, { heldSession: held as unknown as SetupHeldSession });
    expect(await busy.end).toMatchObject({ state: "finished" });
    expect(asked).toEqual([]);
  });

  it("ends a denied Region at the hub on one screen that names it and the plan without it", async () => {
    const w = world();
    w.states.set("A02", "done");
    const intent = regionalAuditIntent({
      enabled: [REGION, "us-west-2"],
      optedOut: [],
      home: REGION,
      account: ACCOUNT,
      partition: "aws",
      templateSha256: "b".repeat(64),
    });
    const stops: SetupStop[] = [];
    const end = await runGo(
      {
        ...w.port,
        freshLine: () => Promise.resolve("warden setup go"),
        approvedLine: "warden setup go --plan-sha approved",
        after: async (act) => {
          if (act.id !== "A06") return true;
          const denied = () =>
            Promise.reject(
              new AwsCallError(
                "cloudformation",
                "DescribeStacks",
                "AccessDenied",
                403,
                undefined,
                "service control policy",
              ),
            );
          const outcomes = await reconcileApprovedRegionalAudit({
            aws: { call: denied } as never,
            account: ACCOUNT,
            installId: "abcd2345",
            intent,
            parameters: {},
            expectedCanon: undefined,
            templateUrl: async () => null,
            issueOps: async () => null,
            sleep: async () => undefined,
            now: () => 0,
            deadline: 1,
          });
          return outcomes.every((o) => o.state === "completed");
        },
        stop: (issue) => {
          stops.push(issue);
          return Promise.resolve(1);
        },
      },
      { ...w.p, regional_audit: intent },
      () => 0,
    );
    expect(end.state).toBe("stopped");
    expect(stops).toHaveLength(1);
    expect(stops[0]).toMatchObject({
      code: "BOOTSTRAP_AUDIT_REFUSED",
      cause: "Regional forwarding failed in us-west-2.",
      next: "warden setup answers --expert --audit-region-opt-out us-west-2 && warden setup go",
    });
  });

  it("opens the approval screen with what the scope costs, and saves the same words in the full plan", async () => {
    const dir = makeTempDir("warden-go-scope-");
    const shown: string[] = [];
    const base = plan();
    const audit = { deployment: "planned" as const, regions: [], opted_out: ["us-west-2"], template_sha256: null };
    await showGoPlan(
      { files: nodeJournalIo(), prompt: undefined, stdout: (s: string) => void shown.push(s) } as never,
      {},
      { ...base, watch_scope: "organization", regional_audit: audit },
      {},
      { dir, hostDir: dir, short: "ab12cd34", terminal: true, approvalEnd: 0, advice: [], diagnostics: [] },
    );
    const flat = (text: string) => text.replace(/\s+/g, " ");
    const screen = flat(shown.join(""));
    const saved = flat(readFileSync(join(dir, "plan-ab12cd34.txt"), "utf8"));
    for (const text of [screen, saved]) {
      expect(text).toContain(ORG_SCOPE_DISCLOSURE);
      expect(text).toContain("No live detection in us-west-2");
    }
    expect(screen.indexOf(ORG_SCOPE_DISCLOSURE)).toBeLessThan(screen.indexOf("Approve: type"));
  });

  it("prints no early line when an after() callback throws while the early read is pending", async () => {
    const w = world();
    w.states.set("A02", "done");
    let release: (read: { count: number; checked: number }) => void = () => {
      /* set below */
    };
    const pending = new Promise<{ count: number; checked: number }>((r) => {
      release = r;
    });
    let armed = false;
    let blocked = false;
    const port = {
      ...w.port,
      sleep: (ms: number) => {
        if (armed && !blocked && ms >= 30_000) {
          blocked = true;
          return new Promise<void>(() => {
            /* the bound's clock never fires */
          });
        }
        return w.port.sleep(ms);
      },
      earlyFinding: () => {
        armed = true;
        return pending;
      },
      after: async (act: PlanAct) => {
        if (act.id === "A07") throw new Error("checkpoint blew up");
        return (await w.port.after?.(act)) ?? true;
      },
    };
    await expect(runGo(port, w.p, () => 0)).rejects.toThrow("checkpoint blew up");
    release({ count: 2, checked: 6 });
    await new Promise((r) => setTimeout(r, 0));
    expect(w.said.join("\n")).not.toContain("First read-only check:");
  });

  it("does not claim finished when the session ends during the final early wait", async () => {
    const w = world();
    w.states.set("A02", "done");
    let release: (read: { count: number; checked: number }) => void = () => {
      /* set below */
    };
    const pending = new Promise<{ count: number; checked: number }>((r) => {
      release = r;
    });
    const lastId = w.p.acts.at(-1)?.id;
    let armed = false;
    let blocked = false;
    let ended = false;
    const port = {
      ...w.port,
      sleep: (ms: number) => {
        // Only the early read's own bound (the first long sleep after it starts) never fires; the settle
        // polling later acts use at the same length must still answer.
        if (armed && !blocked && ms >= 30_000) {
          blocked = true;
          return new Promise<void>(() => {
            /* the bound's clock never fires */
          });
        }
        return w.port.sleep(ms);
      },
      earlyFinding: () => {
        armed = true;
        return pending;
      },
      after: async (act: PlanAct) => {
        // The read answers on the next event-loop turn after the last act, inside the finished run's final
        // wait, and the session has ended by then: printing the count or returning finished would be wrong.
        if (act.id === lastId)
          setTimeout(() => {
            ended = true;
            release({ count: 1, checked: 6 });
          }, 0);
        return (await w.port.after?.(act)) ?? true;
      },
      remainingMs: () => (ended ? 0 : 60_000),
      sessionEnded: () => 1,
    };
    const end = await runGo(port, w.p, () => 0);
    expect(end.state).toBe("stopped");
    await new Promise((r) => setTimeout(r, 0));
    expect(w.said.join("\n")).not.toContain("First read-only check:");
  });

  it("rechecks completed steps without replaying them after installer handoff", async () => {
    const w = world();
    expect(await runGo(w.port, w.p, () => 0)).toMatchObject({ state: "resume" });
    const continued = w.said.length;
    expect(await runGo({ ...w.port, boundSession: "installer" }, w.p, () => 0)).toMatchObject({ state: "finished" });
    expect(w.said.slice(continued).join("\n")).not.toContain("A02");
  });

  it("explains an installer restart once without replaying applied steps or terminal notices", async () => {
    const w = world();
    for (const step of w.p.acts) w.states.set(step.id, "done");
    w.states.set("A10b", "executed");
    const notice = vi.fn();
    const seen = new Set<string>();
    const result = await runGo(
      {
        ...w.port,
        boundSession: "installer",
        notice,
        states: (id) => {
          if (id === "A10b") w.states.set(id, "done");
          return Promise.resolve(w.states);
        },
        after: ({ id }) => {
          seen.add(id);
          return Promise.resolve(true);
        },
      },
      w.p,
      () => 0,
    );
    expect(result.state).toBe("finished");
    expect(seen.size).toBe(w.p.acts.length);
    expect(w.applied).toEqual([]);
    expect(w.said.filter(Boolean)).toEqual([`${w.p.acts.length} of ${w.p.acts.length} steps are already in place.`]);
    const notices = notice.mock.calls.map(([id, row, state]) => [id, row, state].join("/"));
    expect(new Set(notices).size).toBe(notices.length);
  });

  it("announces each step in plain words with its place in the plan, and says what is already done in the same words", async () => {
    const w = world();
    w.states.set("A02", "done");
    await runGo(w.port, w.p, () => 0);
    const said = w.said.join("\n");
    expect(said).toContain("A02  Roles and the install service the rest runs on: already done.");
    expect(said).toContain(`A03  Copy the release into your account  (step 2 of ${w.p.acts.length})`);
    expect(said).toContain(`A06  Create Warden's hub: ledger, state and alerts  (step 4 of ${w.p.acts.length})`);
    expect(said).not.toContain("Base and gate");
  });

  it("stops at a step whose live plan differs, applies nothing after it, and prints the difference and a fresh line", async () => {
    const w = world({ drift: { A06: ["  A06  StateRetentionDays: approved 30, now 400"] } });
    w.states.set("A02", "done");
    const end = await runGo(w.port, w.p, () => 0);
    expect(end).toEqual({ state: "stopped", code: 65 });
    expect(w.applied).toEqual(["A03", "A05"]);
    const text = w.failed.join("\n");
    expect(text.replace(/\s+/g, " ")).toContain(
      "GO_PLAN_DRIFT: A06 Create Warden's hub: ledger, state and alerts stopped: what it would do now is not what you approved.",
    );
    expect(text).toContain("StateRetentionDays: approved 30, now 400");
    expect(text).toContain("Next:\n  warden setup go --plan-sha fresh");
    expect(w.states.get("A07")).toBeUndefined();
  });

  it("stops on a step that fails or does not read as done, and never retries it", async () => {
    const failing = world({ code: { A05: 1 } });
    failing.states.set("A02", "done");
    expect(await runGo(failing.port, failing.p, () => 0)).toEqual({ state: "stopped", code: 1 });
    expect(failing.applied).toEqual(["A03"]);
  });

  it("stops when the delegation never comes", async () => {
    const w = world({ delegated: false });
    for (const id of ["A02", "A03", "A05", "A06", "A06c", "A07", "A08"]) w.states.set(id, "done");
    w.port.stopDeadlines = () => [
      "The install window is open until 2026-12-07T16:48:53.000Z unless you close it first.",
      "The setup approval is valid until 2026-12-06T18:30:00.000Z.",
    ];
    expect(await runGo(w.port, w.p, () => 0)).toEqual({ state: "stopped", code: 65 });
    expect(w.applied).toEqual(["A09 delegation"]);
    const stop = w.failed.join("\n");
    expect(stop).toContain("2026-12-07T16:48:53.000Z");
    expect(stop).toContain("2026-12-06T18:30:00.000Z");
    expect(stop).toContain("warden setup go --plan-sha");
  });

  it("waits for the console to answer after A11, with progress lines, and then closes the window", async () => {
    const w = world({ settle: { A11: 3 } });
    for (const id of ["A02", "A03", "A05", "A06", "A06c", "A07", "A08", "A09", "A10"]) w.states.set(id, "done");
    expect(await runGo(w.port, w.p, () => 0)).toEqual({ state: "finished", done: w.p.acts.length });
    expect(w.applied).toEqual(["A10b", "A11", CLOSE]);
    expect(w.slept.length).toBeGreaterThanOrEqual(3);
    expect(w.slept.slice(-3)).toEqual([5000, 5000, 5000]);
    expect(w.said.join("\n")).toContain(
      "Deploy the scanner to your cluster is applied; waiting for the console to answer",
    );
  });

  for (const hosting of ["ecs", "eks"] as const) {
    const base = input();
    const ordered = buildWholePlan({ ...base, hosting, catalogue: catalogueFor(base.catalogue, hosting) }).acts;
    const acts = ordered.flatMap((a) =>
      a.id === "A11e" ? [{ ...a, id: "A11r", does: "performed" as const }, a] : [a],
    );
    const deferredSetupRows = deferredRowsFor(catalogueFor(base.catalogue, hosting), acts);
    const own = ["A02", "A03", "A06c", "A09", "A10", "A10b", "A11", "A11e", "A11r", "A11 close", "A11e close"];
    for (const [at, a] of acts.entries()) {
      const row = deferredSetupRows.get(a.id);
      const next = acts[at + 1]?.id ?? "finish";
      const verdictLabel = row ? `${row} deferred to the console endpoint` : "its own verdict";
      it(`${hosting} ${a.id} to ${next} requires ${verdictLabel}`, async () => {
        expect(own.includes(a.id)).toBe(!row);
        for (const [onEntry, verdict] of [
          [undefined, undefined],
          ["pending", "pending"],
          ["pending", "executed"],
          ["executed", "executed"],
        ] as const) {
          const w = world();
          for (const earlier of acts.slice(0, at)) w.states.set(earlier.id, "done");
          if (onEntry) w.states.set(a.id, onEntry);
          w.port.apply = (step) => {
            w.applied.push(step.id);
            if (step.id !== a.id) w.states.set(step.id, "done");
            else if (verdict) w.states.set(a.id, verdict);
            return Promise.resolve({ code: 0 });
          };
          w.port.delegate = (step) => {
            w.applied.push(step.id);
            return Promise.resolve(a.does !== "delegation");
          };
          expect(await runGo(w.port, { ...w.p, acts }, () => 0)).toEqual({
            state: "stopped",
            code: a.does === "delegation" ? 65 : 1,
          });
          if (row && verdict === "executed") {
            expect(w.failed.join(" ")).toContain(`${a.id}: ${row} has not verified`);
            const endpoint = acts.findIndex((step) => step.id === "A10");
            for (const later of acts.slice(endpoint + 1)) expect(w.applied).not.toContain(later.id);
            w.states.set(a.id, "done");
            expect((await runGo(w.port, { ...w.p, acts }, () => 0)).state).toBe("finished");
          } else expect(w.applied).not.toContain(next);
        }
      });
    }

    it(`${hosting} stops before the next write if the endpoint stops verifying`, async () => {
      const w = world();
      for (const step of acts) w.states.set(step.id, "done");
      const later = acts.slice(acts.findIndex((a) => a.id === "A10") + 1);
      for (const step of later) w.states.set(step.id, "pending");
      const apply = w.port.apply;
      w.port.apply = (step) => {
        w.states.set("A10", "executed");
        return apply(step);
      };
      expect((await runGo(w.port, { ...w.p, acts }, () => 0)).state).toBe("stopped");
      expect(w.applied).toEqual([later[0]?.id]);
    });

    it(`${hosting} rechecks a previously applied A07 before accepting the deferred rows`, async () => {
      const w = world();
      for (const step of acts) w.states.set(step.id, "done");
      w.states.set("A07", "executed");
      w.port.watcherRepair = () =>
        Promise.reject(new Error("A07 could not verify the console endpoint inventory in us-west-2. Resume setup."));
      expect((await runGo(w.port, { ...w.p, acts }, () => 0)).state).toBe("stopped");
      expect(w.failed.join(" ")).toContain("console endpoint inventory in us-west-2");
      expect(w.applied).toEqual([]);
      w.port.watcherRepair = () => Promise.resolve(true);
      expect((await runGo(w.port, { ...w.p, acts }, () => 0)).state).toBe("finished");
      expect(w.applied).toEqual(["A07"]);
    });
    for (const rowAct of acts.filter((a) => deferredSetupRows.has(a.id))) {
      for (const next of acts.slice(acts.findIndex((a) => a.id === "A10") + 1)) {
        it(`${hosting} holds ${next.id} until ${rowAct.id} verifies`, async () => {
          const w = world();
          for (const step of acts) w.states.set(step.id, "done");
          w.states.set(next.id, "pending");
          w.states.set(rowAct.id, "executed");
          w.port.reason = () => "The checklist read is still waiting.";
          expect((await runGo(w.port, { ...w.p, acts }, () => 0)).state).toBe("stopped");
          expect(w.applied).toEqual([]);
          expect(w.failed.join(" ")).toContain("The checklist read is still waiting.");
          w.states.set(rowAct.id, "done");
          expect((await runGo(w.port, { ...w.p, acts }, () => 0)).state).toBe("finished");
        });
      }
    }

    if (hosting === "eks") {
      const deny = {
        roleArn: "arn:aws:iam::111122223333:role/eksctl-demo-addon-iamserviceaccount-Role1-ABC",
        statement:
          '{"Sid":"KeepOffWardensecEdge","Effect":"Deny","Action":["elasticloadbalancing:ModifyRule"],"Resource":["arn:aws:elasticloadbalancing:eu-central-1:111122223333:listener-rule/app/wardensec-*/*/*/*"]},{"Sid":"KeepOffWardensecEdgeSgAndPool","Effect":"Deny","Action":["ec2:AuthorizeSecurityGroupIngress"],"Resource":["arn:aws:ec2:eu-central-1:111122223333:security-group/sg-0814b6914b247b489","arn:aws:cognito-idp:eu-central-1:111122223333:userpool/eu-central-1_abc"]}',
        resume: "warden setup go --plan 0123abcd",
      };
      const endpoint = acts.findIndex((a) => a.id === "A10");
      const afterEndpoint = acts.slice(endpoint + 1);

      it("eks stops after A10 on the controller's missing Deny with the policy, the command and the resume line", async () => {
        const w = world();
        for (const step of acts) w.states.set(step.id, "done");
        for (const step of afterEndpoint) w.states.set(step.id, "pending");
        w.states.set("A05", "executed");
        let asked = 0;
        w.port.controllerDeny = () => {
          asked += 1;
          return Promise.resolve(deny);
        };
        expect(await runGo(w.port, { ...w.p, acts }, () => 0)).toEqual({
          state: "stopped",
          code: 65,
        });
        expect(asked).toBe(1);
        expect(w.applied).toEqual([]);
        const printed = w.failed.join("\n");
        expect(printed.split("\n")[0]).toMatch(
          /^GO_CONTROLLER_DENY_MISSING: The console endpoint is up, but the load balancer controller's role eksctl-demo-addon-iamserviceaccount-Role1-ABC may still edit/,
        );
        const policy = { Version: "2012-10-17", Statement: JSON.parse(`[${deny.statement}]`) };
        expect(printed).toContain(JSON.stringify(policy, null, 2));
        expect(printed).toContain("sg-0814b6914b247b489");
        expect(printed).toContain(
          `aws iam put-role-policy --role-name eksctl-demo-addon-iamserviceaccount-Role1-ABC --policy-name ${CONTROLLER_DENY_POLICY} --policy-document '${JSON.stringify(policy)}'`,
        );
        expect(printed).toContain(`Next:\n  ${deny.resume}`);
        expect(printed).not.toContain("has not verified this step");

        // The administrator attached it: R9 reads the Deny, A05 reads done and the resume carries on at A10b.
        w.states.set("A05", "done");
        expect((await runGo(w.port, { ...w.p, acts }, () => 0)).state).toBe("finished");
        expect(w.applied[0]).toBe("A10b");
        expect(w.applied).toEqual(expect.arrayContaining(afterEndpoint.map((a) => a.id).filter((id) => id !== "A09")));
        expect(asked).toBe(1);
      });

      it("eks keeps the generic R9 stop when R9 holds A05 on anything but the Deny", async () => {
        const w = world();
        for (const step of acts) w.states.set(step.id, "done");
        for (const step of afterEndpoint) w.states.set(step.id, "pending");
        w.states.set("A05", "executed");
        w.port.reason = () => "Node group demo runs in a public subnet.";
        w.port.controllerDeny = () => Promise.resolve(null);
        expect(await runGo(w.port, { ...w.p, acts }, () => 0)).toEqual({ state: "stopped", code: 1 });
        expect(w.failed.join(" ")).toContain(
          "A05: R9 has not verified this step. Node group demo runs in a public subnet.",
        );
        expect(w.applied).toEqual([]);
      });

      it("eks refuses to print a Deny it cannot parse", () => {
        expect(controllerDenyLines({ ...deny, statement: "{not json" })).toBeNull();
        expect(controllerDenyLines({ ...deny, roleArn: "" })).toBeNull();
      });
    }

    for (const step of acts.filter((a) => a.does !== "delegation")) {
      it(`${hosting} reads the same verifier for a fresh or already applied ${step.id}`, async () => {
        for (const state of ["pending", "executed"] as const) {
          const w = world();
          for (const a of acts) w.states.set(a.id, "done");
          if (deferredSetupRows.has(step.id)) w.states.set("A10", "pending");
          w.states.set(step.id, state);
          const reads: string[] = [];
          w.port.states = (verifying) => {
            if (verifying) {
              reads.push(verifying);
              w.states.set(verifying, "done");
            }
            return Promise.resolve(w.states);
          };
          await runGo(w.port, { ...w.p, acts }, () => 0);
          expect(reads).toContain(step.id);
          expect(w.applied.includes(step.id)).toBe(state === "pending");
        }
      });
    }

    if (hosting === "ecs")
      it("reports rows the hosting cannot check and still requires the applied step", async () => {
        const e = estate();
        const deps = { ...e.deps, hosting };
        for (const check of rowChecks(deps)) {
          if ((await runCheck(check, e.ctx, deps)).status !== "unavailable") continue;
          const w = world();
          w.port.catalogue = {
            ...base.catalogue,
            acts: base.catalogue.acts.map((act) => (act.id === "A06" ? { ...act, verifiedBy: check.id } : act)),
          };
          for (const a of acts) w.states.set(a.id, "done");
          w.states.set("A06", "pending");
          expect((await runGo(w.port, { ...w.p, acts }, () => 0)).state).toBe("stopped");
          w.states.set("A06", "executed");
          expect((await runGo(w.port, { ...w.p, acts }, () => 0)).state).toBe("finished");
          expect(w.said.join(" ")).toMatch(new RegExp(`${check.id} .+ is unavailable on ECS`));
        }
      });
    it.each([false, true])(`${hosting} finishes with the production checklist on resume %s`, async (resume) => {
      const w = world();
      w.port.catalogue = catalogueFor(base.catalogue, hosting);
      const interfaces = ECS_INTERFACE_ENDPOINTS.map((name, i) => ({
        ServiceName: `com.amazonaws.${ESTATE_REGION}.${name}`,
        VpcEndpointId: `vpce-0000000${i}`,
        State: "available",
        PrivateDnsEnabled: true,
        VpcEndpointType: "Interface",
      }));
      const gateway = {
        ServiceName: `com.amazonaws.${ESTATE_REGION}.s3`,
        VpcEndpointId: "vpce-00000005",
        State: "available",
        VpcEndpointType: "Gateway",
        RouteTableIds: [NODE_ROUTE_TABLE, PUBLIC_ROUTE_TABLE],
      };
      const hub = {
        parameters: {
          ReuseEndpointIds: interfaces.map((r) => r.VpcEndpointId).join(","),
          ReuseS3EndpointId: gateway.VpcEndpointId,
        },
      };
      const stacks = estateRoutes({ hub })["cloudformation:DescribeStacks"] as Route;
      const e = estate(
        hosting === "eks"
          ? {}
          : {
              hub,
              chartRelease: async () => RELEASE,
              routes: {
                "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: [...interfaces, gateway] }),
                "cloudformation:DescribeStacks": (input, region) =>
                  input.StackName === RUNTIME ? runtimeAnswer({}) : stacks(input, region),
              },
            },
      );
      const deps = { ...e.deps, ...(hosting === "ecs" ? { hosting, ecs: reader(healthy()) } : {}) };
      if (hosting === "ecs") {
        const r5 = rowChecks(deps).find((row) => row.id === "R5");
        if (!r5) throw new Error("missing endpoint check");
        for (const missing of [NODE_ROUTE_TABLE, PUBLIC_ROUTE_TABLE]) {
          gateway.RouteTableIds = [NODE_ROUTE_TABLE, PUBLIC_ROUTE_TABLE].filter((id) => id !== missing);
          expect(await runCheck(r5, e.ctx, deps)).toMatchObject({
            status: "problem",
            summary: expect.stringContaining("route table"),
          });
        }
        gateway.RouteTableIds = [NODE_ROUTE_TABLE, PUBLIC_ROUTE_TABLE];
        expect(await runCheck(r5, e.ctx, deps)).toMatchObject({
          status: "done",
          summary: expect.stringContaining("ECR image pulls, logs and secrets"),
        });
      }
      const checked = new Set<string>();
      const done = vi.fn();
      w.port.progress = { begin: vi.fn(), done };
      if (resume)
        for (const a of acts.slice(0, acts.findIndex((a) => a.id === "A10") + 1))
          w.states.set(a.id, deferredSetupRows.has(a.id) || a.id === "A10" ? "executed" : "done");
      w.port.states = async () => {
        const states = new Map(w.states);
        const endpoint = states.has("A10");
        for (const a of acts) {
          if (!states.has(a.id) || a.does === "delegation") continue;
          const row = w.port.catalogue.acts.find((entry) => entry.id === a.id)?.verifiedBy;
          const check = rowChecks(deps).find((check) => check.id === row);
          if (!check || a.id === "A11r") continue;
          if (!endpoint) {
            states.set(a.id, "executed");
            continue;
          }
          const result = await runCheck(check, e.ctx, deps);
          checked.add(result.id);
          expect(result.status, result.summary).toBe("done");
          states.set(a.id, result.status === "done" ? "done" : "executed");
        }
        return states;
      };
      if (!resume) expect(await runGo(w.port, { ...w.p, acts }, () => 0)).toEqual({ state: "resume", after: "A02" });
      expect(await runGo(w.port, { ...w.p, acts }, () => 0), w.failed.join(" ")).toEqual({
        state: "finished",
        done: acts.length,
      });
      expect(done.mock.calls.filter(([complete, word]) => complete && word === "applied")).toHaveLength(
        resume ? 0 : deferredSetupRows.size,
      );
      if (!resume)
        expect(
          w.said.filter((line) => line.includes("Setup checks it after the console endpoint is ready")),
        ).toHaveLength(deferredSetupRows.size);
      expect([...checked].sort()).toEqual(["R1", "R11", "R5", "R6", "R9"]);
    });
  }

  it.each(["A00", "A01"])("requires a verified %s before starting the first write", async (id) => {
    for (const verdict of [undefined, "pending", "executed"] as const) {
      const w = world();
      if (verdict) w.states.set(id, verdict);
      else w.states.delete(id);
      expect(await runGo(w.port, w.p, () => 0)).toEqual({ state: "stopped", code: 65 });
      expect(w.applied).toEqual([]);
      expect(w.failed.join(" ")).toContain(`${id} has not verified`);
    }
  });

  it("refuses a skipped step in an approved plan before subsequent writes", async () => {
    const w = world();
    w.states.set("A02", "skipped");
    expect(await runGo(w.port, w.p, () => 0)).toEqual({ state: "stopped", code: 65 });
    expect(w.applied).toEqual([]);
  });

  it("resumes the accepted protection update by readback before declaring setup finished", async () => {
    const w = world();
    for (const step of w.p.acts) w.states.set(step.id, "done");
    w.states.set("A10b", "executed");
    w.settling.set("A10b", { after: 2 });
    expect(await runGo(w.port, w.p, () => 0)).toEqual({ state: "finished", done: w.p.acts.length });
    expect(w.applied).toEqual([]);
    expect(w.slept).toHaveLength(2);
    expect(w.said.join(" ")).toContain("waiting for load balancer protection");
  });

  it("leaves a finished environment alone", async () => {
    const w = world();
    for (const a of w.p.acts) w.states.set(a.id, "done");
    expect(await runGo(w.port, w.p, () => 0)).toEqual({ state: "finished", done: w.p.acts.length });
    expect(w.applied).toEqual([]);
  });

  it("changes to the installer before any remaining write when A02 is already complete", async () => {
    const w = world();
    w.states.set("A02", "done");
    expect(await runGo({ ...w.port, boundSession: "bootstrap" }, w.p, () => 0)).toEqual({
      state: "resume",
      after: "A02",
    });
    expect(w.applied).toEqual([]);
  });

  it("stops an approved session before its next write without requesting new credentials", async () => {
    const w = world({ left: 60_000 });
    w.states.set("A02", "done");
    const end = await runGo({ ...w.port, boundSession: "installer" }, w.p, () => 10 * 60_000);
    expect(end).toEqual({ state: "stopped", code: 65 });
    expect(w.applied).toEqual([]);
    expect(w.failed.join(" ")).toContain("this step needs about 10 min.");
    expect(w.failed.at(-1)).toMatch(/^ {2}warden setup go --plan-sha [0-9a-f]{64}$/);
  });

  it("does not start A02 on a caller session too short for it, and names the code and the next command", async () => {
    const w = world({ left: 60_000 });
    w.states.set("A02", "pending");
    const end = await runGo(w.port, w.p, () => 13 * 60_000);
    expect(end).toEqual({ state: "stopped", code: 65 });
    expect(w.applied).toEqual([]);
    expect(w.failed[0]).toMatch(/^GO_SESSION_ENDED:/);
  });

  it.each(["Identity Center", "assumed role", "IAM MFA token", "static keys"] as const)(
    "checks the first pending step using credentials from %s",
    async (kind) => {
      const now = Date.parse("2026-10-23T10:00:00Z");
      const expiration = new Date(now + 60_000);
      const credentials = {
        accessKeyId: "fixture-key-identifier",
        secretAccessKey: "fixture-signing-material",
        ...(kind === "static keys" ? {} : { sessionToken: "fixture-token-marker" }),
        ...(kind === "Identity Center" || kind === "assumed role" ? { expiration } : {}),
      };
      const resolved = await resolveSetupCredentials({
        env: {
          AWS_REGION: "eu-central-1",
          ...(kind === "IAM MFA token" && { [SESSION_EXPIRES_ENV]: expiration.toISOString() }),
        },
        isTTY: false,
        loader: () => Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve(credentials) }),
      });
      if (!resolved.ok) throw new Error("fixture credentials did not resolve");
      const left = resolved.session.expiresAt === null ? null : resolved.session.expiresAt.getTime() - now;
      const w = world({ left });
      const end = await runGo(w.port, w.p, () => 17 * 60_000);
      if (kind === "static keys") {
        expect(end).toEqual({ state: "resume", after: "A02" });
        expect(w.applied).toContain("A02");
      } else {
        expect(end).toEqual({ state: "stopped", code: 65 });
        expect(w.applied).toEqual([]);
        expect(w.failed.join(" ")).toContain("Your sign-in ends in 1 min; this step needs about 17 min.");
      }
    },
  );

  it("stops on expiry during an AWS step before starting the next one", async () => {
    const w = world();
    w.states.set("A02", "done");
    let left = 60_000;
    const sessionEnded = vi.fn(() => 1);
    const port: GoPort = {
      ...w.port,
      boundSession: "installer",
      remainingMs: () => left,
      sessionEnded,
      async apply(act) {
        const step = await w.port.apply(act);
        left = 0;
        return step;
      },
    };
    expect(await runGo(port, w.p, () => 30_000)).toEqual({ state: "stopped", code: 1 });
    expect(w.applied).toEqual(["A03"]);
    expect(sessionEnded).toHaveBeenCalledOnce();
  });

  it("asks for a fresh session before the first remaining step", async () => {
    const w = world({ left: 60_000 });
    w.states.set("A02", "done");
    const end = await runGo(w.port, w.p, () => 10 * 60_000);
    expect(end).toEqual({ state: "stopped", code: 65 });
    expect(w.applied).toEqual([]);
  });
});

describe("the delegation wait", () => {
  type Read = { ok: true; parentNsTtl?: number } | { ok: false; why: string };
  const harness = (reads: Read[]) => {
    const said: string[] = [];
    let clock = 0;
    const slept: number[] = [];
    let polls = 0;
    return {
      said,
      slept,
      polls: () => polls,
      wait: (waitMs = 3_600_000) =>
        awaitDelegation({
          zone: "wardensec.example.com",
          read: () => {
            polls += 1;
            return Promise.resolve(reads[Math.min(polls - 1, reads.length - 1)] as Read);
          },
          nameServers: () =>
            Promise.resolve(["ns-1.awsdns-01.org", "ns-2.awsdns-02.com", "ns-3.awsdns-03.net", "ns-4.awsdns-04.co.uk"]),
          sleep: (ms) => {
            slept.push(ms);
            clock += ms;
            return Promise.resolve();
          },
          now: () => clock,
          say: (l) => void said.push(...l),
          pollMs: 30_000,
          waitMs,
        }),
    };
  };

  it("goes on with a note when the parent keeps a longer NS TTL", async () => {
    const h = harness([
      { ok: false, why: "no answer yet" },
      { ok: true, parentNsTtl: 3600 },
    ]);
    expect(await h.wait()).toBe(true);
    expect(h.said.at(-1)).toBe(
      "The parent DNS provider serves the NS records for wardensec.example.com with a 3600-second TTL: after they are removed at uninstall, resolvers can keep using this zone for that long.",
    );
  });

  it("prints the four records once and goes on when public DNS delegates", async () => {
    const h = harness([
      { ok: false, why: "no answer yet" },
      { ok: false, why: "no answer yet" },
      { ok: false, why: "still the old servers" },
      { ok: true },
    ]);
    expect(await h.wait()).toBe(true);
    const text = h.said.join("\n");
    expect(text.match(/Add these four NS records/g)).toHaveLength(1);
    expect(text).toContain("at the parent DNS provider with TTL 300 seconds.");
    expect(text).not.toContain("Route 53 zone");
    expect(text).toContain("300 seconds");
    expect(
      text.match(/carry their own CAA records, so the parent domain's CAA records need no change\./g),
    ).toHaveLength(1);
    for (const n of ["ns-1.awsdns-01.org", "ns-4.awsdns-04.co.uk"])
      expect(text).toContain(`wardensec.example.com.  NS  ${n}.`);
    expect(text).toContain("still waiting: still the old servers");
    expect(text).toContain("Going on.");
    expect(h.polls()).toBe(4);
    expect(h.slept).toEqual([30_000, 30_000, 30_000]);
  });

  it("asks nothing of anyone when the name is already delegated, and gives up after its wait", async () => {
    const ready = harness([{ ok: true }]);
    expect(await ready.wait()).toBe(true);
    expect(ready.said.join("\n")).not.toContain("Add these four NS records");
    const never = harness([{ ok: false, why: "no answer yet" }]);
    expect(await never.wait(120_000)).toBe(false);
    expect(never.polls()).toBe(5);
  });

  it("prints a non-plain block such as a Route 53 apex NS TTL refusal on the first poll without repeating it", async () => {
    const ttlWhy =
      "Route 53 zone Z0000000000002 has an apex NS TTL of 172800 seconds for wardensec.example.com. Lower the zone's apex NS TTL in Route 53 to 300 seconds or less.";
    const h = harness([{ ok: false, why: ttlWhy }, { ok: false, why: ttlWhy }, { ok: true }]);
    expect(await h.wait()).toBe(true);
    expect(h.said.filter((line) => line === `  still waiting: ${ttlWhy}`)).toEqual([`  still waiting: ${ttlWhy}`]);

    const plainNxdomain = harness([
      {
        ok: false,
        why: "console.wardensec.example.com cannot be validated yet: example.com's name servers answer NXDOMAIN for wardensec.example.com. Add the four NS records from wardensec-address → Outputs.",
      },
      { ok: true },
    ]);
    expect(await plainNxdomain.wait()).toBe(true);
    expect(plainNxdomain.said.some((line) => line.startsWith("  still waiting:"))).toBe(false);
  });
});

describe("review fixes: the first screen follows the answers", () => {
  const HERE = Answers.parse({ ...ANSWERS, whereDnsLives: "route53-here" });
  const printed = (p = plan()) => wholePlanLines(p, { approve: "warden setup go --plan-sha x" }).join("\n");
  const summaryOf = (text: string): string => text.slice(0, text.indexOf("THE WHOLE PLAN for"));

  it("says the name is already served here, and publishes nothing, for a route53-here plan", () => {
    const head = summaryOf(printed(plan({ answers: HERE })));
    expect(head).not.toContain("Create the DNS zone for the console");
    expect(head).not.toContain("Point your domain at that zone");
    expect(head).not.toMatch(/four name servers/);
    expect(head).toContain("Use the DNS zone in this account that already serves your name");
    expect(head).toContain("Nothing to publish");
    const text = printed(plan({ answers: HERE }));
    expect(text).not.toContain("Once you publish the four name servers");
  });

  it("keeps the registrar wording when the name is served elsewhere", () => {
    const p = plan();
    const head = summaryOf(printed(p));
    expect(head).toContain("Create the DNS zone for the console");
    expect(head).toContain("Point your domain at that zone");
    expect(head.replace(/\s+/g, " ")).toContain(
      "One DNS hand-off: A02 assigns four name server records with TTL 300 seconds for your external DNS provider once, and A09 verifies public DNS delegation before A10.",
    );
    expect(goSummaryLines(p).join("\n").replace(/\s+/g, " ")).toContain(
      "Console DNS: setup assigns four NS records for wardensec.example.com (TTL 300s); add once at your external DNS.",
    );
    expect(printed(p)).toContain(
      "Once you publish the four name servers, keep the zone. Deleting it lets someone take the name.",
    );
  });

  it("A08's ExistingZoneId rule promises adoption only when the answers say the name is served here", () => {
    const rule = (p: ReturnType<typeof plan>) =>
      p.acts.find((a) => a.id === "A08")?.derived.find((d) => d.source === "addressExistingZoneId")?.rule ?? "";
    expect(rule(plan())).toMatch(/^empty: A02 creates the zone for external DNS/);
    expect(rule(plan())).not.toContain("in this account");
    expect(rule(plan({ answers: HERE }))).toBe("the Route 53 zone in this account that already serves your name");
  });

  it("does not say removal stops every charge: the uninstall keeps locked buckets, their keys and the DNS zone", () => {
    const head = summaryOf(printed(plan())).replace(/\s+/g, " ");
    expect(head).not.toMatch(/stops the charges, apart from the locked buckets listed next/);
    expect(head).toContain("what removal keeps and costs, including locked buckets, keys and any DNS zone Warden made");
  });

  it("lists regional forwarding intent in the full approval for both hostings", () => {
    for (const hosting of ["eks", "ecs"] as const) {
      const fixture = input();
      const regionalAudit = regionalAuditIntent({
        enabled: [fixture.region, "us-east-1", "us-west-2"],
        optedOut: ["us-west-2"],
        home: fixture.region,
        account: fixture.account,
        partition: "aws",
      });
      const reviewed = buildWholePlan({ ...fixture, hosting, regionalAudit });
      expect(goSummaryLines(reviewed).filter((line) => line.startsWith("Regional forwarding:"))).toEqual([
        "Regional forwarding: us-east-1.",
      ]);
      const short = goSummaryLines(reviewed).join(" ").replace(/\s+/g, " ");
      expect(short).toContain(
        "To leave one out, run warden setup answers --expert --audit-region-opt-out '<regions>', then warden setup go.",
      );
      expect(short).toContain("Regions are fixed when setup finishes. This release cannot add or remove one later.");
      // Sixteen Regions are named too: leaving one out is decided on this screen.
      const many = regionalAuditIntent({
        enabled: [
          fixture.region,
          ...["ap", "ca", "sa", "me"].flatMap((p) => ["east", "west", "north", "south"].map((d) => `${p}-${d}-9`)),
        ],
        optedOut: [],
        home: fixture.region,
        account: fixture.account,
        partition: "aws",
      });
      expect(many.regions.length).toBe(16);
      const named = goSummaryLines(buildWholePlan({ ...fixture, hosting, regionalAudit: many }));
      expect(named.join(" ").replace(/\s+/g, " ")).toContain(
        `Regional forwarding: ${many.regions.map(({ region }) => region).join(", ")}.`,
      );
      expect(named.length - goSummaryLines(reviewed).length).toBeLessThanOrEqual(3);
      const full = wholePlanLines(reviewed, { file: true }).join("\n");
      expect(full).toContain("us-west-2 · opted out of forwarding");
      expect(full).toContain("TrailForwarder (wardensec-trail)");
      expect(wholePlanSha256(reviewed)).not.toBe(wholePlanSha256(buildWholePlan({ ...fixture, hosting })));
    }
  });

  it("hashes the same plan whatever the network, so a resume from another place is the same approval", () => {
    const near = wholePlanSha256(plan());
    for (let i = 0; i < 5; i++) recordRoundTrip(600);
    try {
      expect(networkRoundTripMs()).toBe(600);
      expect(wholePlanSha256(plan())).toBe(near);
    } finally {
      forgetRoundTrips();
    }
  });

  it("pins the plan hash of the fixture plan to a recorded value", () => {
    // Pins the fixture plan hash so any change to template digests, hub parameters or act hashes is caught explicitly.
    // 11-19 ECS U3: the hub, member, spoke and global templates gain their ECS branches and the hub its Hosting default.
    // 11-19 ECS U4: the hub steps name Hosting from the walk's own source, the edge step its cluster name from its own,
    // and the deploy role's policies cover wardensec-ecs; an EKS plan's values are unchanged.
    // 11-19 ECS U10: the hub's two ECS watcher rules (made only under Hosting=ecs) move the hub template's sha.
    // 11-19 ECS: the installer's four ECS reads in the base, the hub's schedule and override watchers (ECS
    // only), the ECS template's boot contract and Region-bound execution roles, and A05e's card.
    // The merged fixture takes the ECS hub and gate template changes and A10's setup-owned cluster source.
    // Standing orders change the hub template through the creator-history lifecycle, metric filter and dashboard
    // alarms. The extra custom metric adds $0.30 per month to A06 and the plan total.
    // 11-20: the hub keeps one run alarm, using metric math and the hub's recorded creation time.
    // The signed conditional price lines change the catalogue digest and each step's disclosed amount.
    // 11-20: the hub adds the verdict read alarm and its metric to the cost disclosure.
    // A17's standalone ECS enclave changes the Defend template, step notes, and the catalogue hash.
    // The hosting templates, ECS-only executor resources and A17's explicit Hosting source change the plan.
    // The catalogue includes the Slack handoff, the hub without model resources and A17b confirmation wording.
    // The ECS verifier also reads the install hosting from the Defend template.
    // The hub policy restricts the retire manifest to a conditional put per signed decommission.
    // 11-20: the base and gate templates remove unused installer permissions.
    // The close commits to the sole parameter change and the in-place resources for this hosting.
    // The whole plan names the stack parameters for each hosting and the rules for updates.
    // 11-22: the hub creates its trail bus after the forward role; only the hub template digest moved.
    // The executor card now counts the stack it creates and quotes its usage-based charges.
    // Both silence alarms treat an absent result as breaching.
    const reviewed = plan();
    const forwarding = act(reviewed, "A07").audit_forwarder;
    expect(forwarding).toEqual({
      logical_id: "HubTrailGlobalAudit",
      resource_type: "AWS::Events::Rule",
      rule_name: "wardensec-trail-hub-global-audit",
      region: "us-east-1",
      target: {
        id: "hub",
        arn: `arn:aws:events:${reviewed.region}:${reviewed.account}:event-bus/wardensec-trail`,
        role_arn: `arn:aws:iam::${reviewed.account}:role/Wardensec-Trail-Forward`,
      },
    });
    expect(wholePlanLines(reviewed, { file: true }).join("\n")).toContain(forwarding?.target.arn);
    expect(act(buildWholePlan({ ...input(), region: "us-east-1" }), "A07").audit_forwarder).toBeUndefined();
    // The edge orders the first invitation after its addresses and adds the sign-in restart firewall rule.
    // The approved templates bind the deployment policy and the node registration label.
    // A13's card names the one first-signature action; only the acts hash moved.
    // The approved plan includes the administrator applier stack, the pinned deployment store and the hub's single-account endpoint policy description.
    // FlowLogsSensor defaults off, pages point into the console, egress labels state 0.0.0.0/0, and the ECS console reads its scan schedule.
    // Dedicated log KMS key, auditor role, Cost Explorer billing read, install tags, and split Defend deploy policies.
    // Positional hub recipient slots, and the retire role's deploy window statements without Sids, as the boundary.
    expect(act(reviewed, "A07").derived).toContainEqual(
      expect.objectContaining({ name: "EdgeZoneIds", source: "globalWatcherZones" }),
    );
    // The catalogue offers EKS beside ECS (tools/acts/index.ts releaseHosting) and FootprintSize cards state lane capacity.
    // Sign-in templates add FirstOperatorDisplayName (defaulted, carried on update) and ManagedLoginBranding header/instructions/footer; the edge adds the public sign-in help rule and drops the custom sign-in domain parameter.
    // The applier template's grants moved out of its boundary into two identity policies, so its bytes and rows moved.
    // The read roles may list API Gateway custom domains and their mappings: the hub and member template digests moved.
    // A09 depends on A02 (where wardensec-base creates the public hosted zone), so acts_sha256 moved.
    // The alert budget: watchers exempt the approved install's own sessions, every paging alarm sends its all-clear and
    // alarm and page words changed in the hub, hub-global, edge, gate and Defend templates; only their digests moved.
    // The opt-in analyzer changes the hub digest. Public IPv4 and the ECS capacity quotes change the catalogue digest.
    // A02's card note says setup waits once for the regional Pager's confirmation, before Warden starts: acts_sha256 moved.
    // Hosting-true alarm descriptions moved the edge and hub template digests.
    // The deploy window's fuse: the base-deploy templates create the fuse policy, applier hosts the dedicated
    // deadline-only fuse clock, gate/boundaries/applier read the fuse and invoke the fuse clock (zero PolicyVersion
    // writes), base DeployBoundary denies applier* prefixes, and hub-global watches fuse edits; only digests moved.
    // The ALB listener headers and ledger watch pattern change the approved template digests.
    // The hub renders each signed lane role. The administrator base owns their shared boundary.
    // The catalogue now describes which dates and durations appear in measured step work.
    // The signing page source condition and admission disclosure change the edge and catalogue digests.
    // The deploy generation, operational log key and scoped auditor move the approved template digests.
    // Global IAM watchers select the installed deploy role, changing the watcher template digest.
    // The console's conditional install-check slots and the state bucket's lifecycle rules move the hub and boundaries
    // digests. The A02 resource list, stocking, hub link and ECS close duration change the acts digest.
    // A17 names the verifier and containment step, moving the acts digest.
    // The StackSet heading, alert-history lifecycle rule and fixed sign-in pages change the hub and edge digests.
    // A13 and A17 describe the shortened pair/solo Defend waits, moving the acts digest.
    // The fixed watcher headings change the hub, global and edge template digests.
    // The hybrid Ed25519 and post-quantum built-in release root changes the pinned root digest in the plan.
    // Switching the edge console certificate to ECDSA P-384 changes the edge template digest in the plan.
    // The invitation paragraphs and watcher fields change the base and hub template digests.
    // The hub read-only extras for ELB TLS, own-install metric filters and ECS stack reads change the hub template digest.
    // A17's peered network and scoped S3 endpoint change the signed catalogue digest carried by Watch.
    // The Defend deployment grants, Console write prefix, EKS Defend wiring and retire limits change the reviewed template digests.
    // Decoy delivery, finding exports and the ECS preview worker change the signed catalogue and template digests.
    // The notary evidence grants, signer routes, registration watcher and journal encryption change the template digests.
    // The ECS preview run-manifest read grant updates the ECS base-deploy and workload template digests.
    // The deployment grants, activation reads and install-scoped alarms change the reviewed templates.
    // The console's 640 MiB heap changes the ECS task definition in the approved catalogue.
    // The service-role and permission-boundary watchers change the A07 template and catalogue digests.
    // A02 quotes the Defend confirmation key in its Defend price lines: only acts_sha256 moved.
    // The hub bus rules leave out data and network activity events, moving the hub and Defend template digests.
    // The ECS health checks, rollout, preview size and console stop time, and the registration watcher and drain delay
    // in the edge template, change the reviewed template digests.
    // The admission filter covers every admission policy and the audit alarms name the log group; only the hub digest moved.
    // The namespace alarms describe requests, refused ones included; only the hub digest moved.
    // The mail watchers leave out refused calls and the notice subscriptions clear their filters; only the digests
    // of the templates that hold them moved.
    // The ledger watcher names the answers it pages on and the endpoint watchers cover both request shapes and
    // deletion; the Defend watchers follow.
    // The lease and lane window lifecycle rules and the failed-create words move the hub template digest.
    expect(wholePlanSha256(reviewed)).toBe("96429ee917be033656d42cc165454e1d6f22030ce077141ec69512f4c8e71e00");
  });
});

describe("where `warden setup go` draws the setup words", () => {
  it("prints the plan with no terminal once the words are drawn, and runs a hash with none", () => {
    expect(goStart({ drawn: true, atTerminal: false, planSha: false })).toEqual({ kind: "plan" });
    expect(goStart({ drawn: true, atTerminal: false, planSha: true })).toEqual({ kind: "plan" });
    expect(goStart({ drawn: true, atTerminal: true, planSha: false })).toEqual({ kind: "plan" });
  });

  it("draws with no hash when no words are drawn yet, at a terminal or without one (private file)", () => {
    expect(goStart({ drawn: false, atTerminal: true, planSha: false })).toEqual({ kind: "draw" });
    expect(goStart({ drawn: false, atTerminal: false, planSha: false })).toEqual({ kind: "draw" });
  });

  it("refuses a hash before any words are drawn, at a terminal or not, and names go with no hash", () => {
    for (const atTerminal of [true, false]) {
      const r = goStart({ drawn: false, atTerminal, planSha: true });
      expect(r).toEqual({ kind: "refuse", why: GO_TERMINAL_WORDS.drawBeforeHash });
    }
    expect(GO_TERMINAL_WORDS.drawBeforeHash).toContain("no setup words are drawn yet");
    expect(GO_TERMINAL_WORDS.drawBeforeHash).toContain("Next:\n  warden setup go");
    expect(GO_TERMINAL_WORDS.drawBeforeHash).not.toBe(GO_TERMINAL_WORDS.handOff);
  });
});

it("discloses missing trail alarms beside the committed group before approval", () => {
  const p = plan({ typed: { TrailLogGroupName: "aws/wardensec-no-trail", TrailLogGroupInAccount: "false" } });
  const lines = wholePlanLines(p, { approve: "warden setup go --plan-sha HASH" });
  const line = lines.findIndex(
    (l) => l.includes("TrailLogGroupName") && l.includes("Warden installs without its two trail alarms"),
  );
  expect(line).toBeGreaterThan(-1);
  expect(line).toBeLessThan(lines.findIndex((l) => l.includes("approve it:")));
  expect(lines[line]).toContain("signed parameter update");
  expect(wholePlanLines(p, { file: true }).join("\n")).toContain("signed parameter update");
});

it("hands off a safe checkpoint renewal without rendering a stop", async () => {
  const w = world();
  w.states.set("A02", "done");
  const renew = vi.fn(async () => GO_RENEW_EXIT);
  const stop = vi.fn(async () => 65);
  expect(await runGo({ ...w.port, renew, stop, remainingMs: () => 1000 }, w.p, () => 2000)).toEqual({
    state: "stopped",
    code: GO_RENEW_EXIT,
  });
  expect(renew).toHaveBeenCalledExactlyOnceWith(2000);
  expect(stop).not.toHaveBeenCalled();
  expect(w.applied).toEqual([]);
});

it("reports a failed apply through the approved stop port with the original process exit", async () => {
  const w = world({ code: { A06: 65 } });
  w.states.set("A02", "done");
  w.port.bootstrapState = () => ({ kind: "open", expiresMs: Date.parse("2026-12-07T16:48:53Z") });
  const stop = vi.fn(async () => 1);
  expect(await runGo({ ...w.port, stop }, w.p, () => 0)).toEqual({ state: "stopped", code: 65 });
  expect(stop).toHaveBeenCalledExactlyOnceWith(
    expect.objectContaining({
      cause: expect.stringContaining("A06"),
      detail: ["The install window is open until 2026-12-07T16:48:53.000Z unless you close it first."],
    }),
  );
});

it.each(["ecs", "eks"] as const)("%s detailed preview wraps its existing resources", (hosting) => {
  const regionalAudit = regionalAuditIntent({
    enabled: [REGION, "us-east-1", "us-west-1", "us-west-2"],
    optedOut: ["us-west-1"],
    home: REGION,
    account: ACCOUNT,
    partition: "aws",
    templateSha256: COMMITMENT,
  });
  const base = buildWholePlan({ ...input(), hosting, regionalAudit, releaseBackedWindow: true });
  const template = hosting === "ecs" ? "ecs" : "cluster";
  const creation = templateResources(
    readFileSync(`infra/cloudformation/wardensec-${template}.yaml`),
    { Workload: "off", ExistingOidcProviderArn: "", ExistingPodIdentityAddon: "", NodeRoleArn: "" },
    { account: base.account, region: base.region, partition: "aws" },
  );
  const fixture = {
    ...base,
    acts: base.acts.map((step) => {
      if (step.id === (hosting === "ecs" ? "A05e" : "A05")) return { ...step, creation };
      if (step.id === "A11") return { ...step, chart: setupChartObjects(readChart("charts/wardensec"), "standard") };
      if (step.id === "A02")
        return { ...step, committed: { ...step.committed, "wardensec-applier.yaml sha256": "b".repeat(64) } };
      return step;
    }),
  };
  for (const columns of [40, 80, 112]) {
    const lines = goSummaryLines(fixture, { columns });
    expect(lines.every((line) => line.length <= columns)).toBe(true);
    expect(lines[0]).toBe("Creates");
    expect(lines.filter((line) => line.startsWith("Applier: "))).toHaveLength(1);
    expect(lines.join("\n")).toMatch(
      /Changes to existing resources[\s\S]*Cost[\s\S]*after (?:warden uninstall|removal)[\s\S]*--full/,
    );
    // Every existing target in full, never clipped or left as an unresolved template reference.
    const changes = lines.slice(
      lines.indexOf("Changes to existing resources") + 1,
      lines.findIndex((l) => l.startsWith("Cost")),
    );
    expect(changes.join(" ")).not.toMatch(/…|\{"Ref"/);
    if (hosting === "eks") {
      expect(changes.join(" ").replace(/\s+/g, " ")).toContain(
        "Install permissions: Warden access entries in demo-cluster, with no access policy.",
      );
      expect(changes.join(" ").replace(/\s+/g, " ")).toContain("Prepare the cluster resolved when the step runs");
      expect(changes.join(" ")).not.toContain("role/wardensec-node");
    }
    const fileOnly = [...committedKeys(fixture)].filter((key) => Object.hasOwn(SUMMARY_FILE_ONLY, key)).length;
    expect(fileOnly).toBeGreaterThan(0);
    expect(lines.join(" ").replace(/\s+/g, " ")).toContain(`${fileOnly} file-only values: --full.`);
  }
});

function approvalSummaryFixture() {
  const endpoints = qualifiedVpcEndpoints(REGION);
  const ids = endpoints.map((endpoint) => endpoint.VpcEndpointId).join(",");
  const base = buildWholePlan({ ...input(), hosting: "eks", typed: { ReuseEndpointIds: ids } });
  const nodeRoleArn = `arn:aws:iam::${ACCOUNT}:role/wardensec-node`;
  const withExistingRole = templateResources(
    readFileSync("infra/cloudformation/wardensec-cluster.yaml"),
    {
      ClusterName: "demo-cluster",
      Workload: "off",
      ExistingOidcProviderArn: "",
      ExistingPodIdentityAddon: "",
      NodeRoleArn: nodeRoleArn,
    },
    { account: base.account, region: base.region, partition: "aws" },
  );
  const compactPlan = {
    ...base,
    acts: base.acts.map((step) => (step.id === "A05" ? { ...step, creation: withExistingRole } : step)),
  };
  return { base, compactPlan };
}

it("lists the supplied node role when it already exists", () => {
  const { compactPlan } = approvalSummaryFixture();
  const compact = goSummaryLines(compactPlan, { columns: 100 });
  const changes = compact
    .slice(
      compact.indexOf("Changes to existing resources") + 1,
      compact.findIndex((l) => l.startsWith("Cost")),
    )
    .join(" ")
    .replace(/\s+/g, " ");
  expect(changes).toContain("Prepare the cluster demo-cluster, role/wardensec-node");
  expect(changes).not.toContain("resolved when the step runs");
});

it("includes shared VPC endpoint reuse in the compact changes list", () => {
  const { compactPlan } = approvalSummaryFixture();
  const text = goSummaryLines(compactPlan, { columns: 100 }).join(" ").replace(/\s+/g, " ");
  expect(text).toContain("Shared VPC: reuses existing private DNS for");
});

it.each(["base", "compactPlan"] as const)("explains repeat MFA prompts on the %s approval screen", (view) => {
  const text = goSummaryLines(approvalSummaryFixture()[view], { approvalMfa: true, columns: 100 })
    .join(" ")
    .replace(/\s+/g, " ");
  expect(text).toContain("an MFA code after approval and again each time the session ends");
  expect(text).not.toContain("one MFA code");
});

it("uses the singular for one file-only committed value", () => {
  const { compactPlan } = approvalSummaryFixture();
  // Exactly one file-only committed value uses the singular noun.
  const oneFileOnlyKey = Object.keys(SUMMARY_FILE_ONLY).find((k) => k.startsWith("A06 ")) ?? "";
  const [actId, paramName] = oneFileOnlyKey.split(" ");
  if (!actId || !paramName) throw new Error("no A06 file-only key");
  const singleFileOnlyPlan = {
    ...compactPlan,
    acts: compactPlan.acts.map((step) => ({
      ...step,
      committed:
        step.id === actId
          ? { [paramName]: "v" }
          : Object.fromEntries(
              Object.entries(step.committed).filter(([k]) => !Object.hasOwn(SUMMARY_FILE_ONLY, `${step.id} ${k}`)),
            ),
    })),
  };
  const singularText = goSummaryLines(singleFileOnlyPlan, { columns: 100 }).join(" ").replace(/\s+/g, " ");
  expect(singularText).toContain("1 file-only value: --full.");
  expect(singularText).not.toContain("1 file-only values");
});

function committedKeys(p: {
  acts: readonly { id: string; committed: Readonly<Record<string, string>> }[];
}): Set<string> {
  return new Set(p.acts.flatMap((a) => Object.keys(a.committed).map((k) => `${a.id} ${k}`)));
}

it("binds the held grant to the release-backed plan and both approval views", () => {
  const base = input();
  const before = buildWholePlan(base);
  const held = buildWholePlan({ ...base, releaseBackedWindow: true });
  expect(wholePlanSha256(held)).not.toBe(wholePlanSha256(before));
  expect(approvesSharedWindow(held)).toBe(true);
  expect(approvesSharedWindow(before)).toBe(false);
  expect(
    approvesSharedWindow({
      ...held,
      acts: held.acts.map((act) => (act.id === "A06c" ? { ...act, deploy_window: undefined } : act)),
    }),
  ).toBe(false);
  for (const id of ["A02", "A05", "A06c", "A11 close"]) {
    const disclosure = held.acts.find((a) => a.id === id)?.deploy_window;
    expect(disclosure).toContain("60 minutes from first attachment");
    expect(disclosure).toContain("release copy");
    expect(disclosure).toContain("1-minute close");
    expect(disclosure).toContain("A running operation may overrun and closes before another dispatch.");
    expect(disclosure).toContain("before an external DNS delegation or pause");
  }
  const summary = goSummaryLines(held).join(" ").replace(/\s+/g, " ");
  expect(summary).toMatch(/six Deploy policies.*60 min/);
  expect(summary).toContain("A running operation may overrun and closes before another dispatch.");
  expect(summary).toContain("Setup closes for 1 min at the end or before an external DNS delegation or pause.");
  expect(wholePlanLines(held).join(" ").replace(/\s+/g, " ")).toContain("six hosting policies attached");
});

it("shows estimated pauses without changing the approved plan", () => {
  const approved = plan();
  const sha = wholePlanSha256(approved);
  const now = Date.parse("2026-12-07T02:00:00Z");
  const facts = { checkpoints: [30 * 60_000, 25 * 60_000], now, expiry: now + 40 * 60_000 };
  expect(setupSessionWorkLine(facts)).toContain("02:40 UTC, so expect setup to pause once");
  expect(setupSessionWorkLine({ ...facts, expiry: null })).toBe("About 55 minutes of signed-in work.");
  expect(goSummaryLines(approved, { sessionWork: facts }).join(" ").replace(/\s+/g, " ")).toContain(
    "pause once at a safe checkpoint",
  );
  expect(wholePlanSha256(approved)).toBe(sha);
  const bootstrap = approved.acts.find((act) => act.id === "A02");
  if (!bootstrap) throw new Error("missing bootstrap fixture");
  const checkpoints = setupCheckpointTimes({ ...approved, acts: [bootstrap] }, new Map([["A02", 8 * 60_000]]));
  expect(checkpoints.length).toBeGreaterThan(7);
  expect(Math.max(...checkpoints)).toBeLessThan(60 * 60_000);
  expect(checkpoints.reduce((sum, ms) => sum + ms, 0)).toBe(1_485_000 + 6 * WINDOW_CLOSE_BUDGET_MS);
});

// Alerts checkpoint: one bounded in-run checkpoint before the workload, the deploy window closed during it.
describe("one run waits for the alert mail before Warden starts", () => {
  function alertWorld(over: { leaveGrantAfter?: string; confirmAfterMs?: number } = {}) {
    const w = world();
    let now = Date.parse("2026-12-08T09:00:00Z");
    const policies = [1, 2, 3, 4, 5, 6].map((n) => `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${n}`);
    const attached = new Set<string>();
    const events: { at: number; what: string }[] = [];
    const window = { policyArns: policies, attachedPolicies: () => Promise.resolve([...attached]) };
    let confirmedAt = Number.POSITIVE_INFINITY;
    let attachedMsDuringWait = 0;
    let waiting = false;
    const aws = {
      call: (_s: string, _a: string, input: { TopicArn: string }) =>
        Promise.resolve({
          Subscriptions: [
            {
              Protocol: "email",
              Endpoint: "you@example.com",
              SubscriptionArn:
                now >= confirmedAt ? `${input.TopicArn}:11111111-1111-4111-8111-111111111111` : "PendingConfirmation",
            },
          ],
        }),
    } as unknown as SetupAws;
    let deadlineMs: number | undefined;
    let approvalEnd: number | undefined;
    let onApprovalEnd: (() => void) | undefined;
    const input = (step: string) => ({
      ...(deadlineMs === undefined ? {} : { deadlineMs }),
      step,
      answers: ANSWERS,
      at: { partition: "aws", region: REGION, account: ACCOUNT },
      aws,
      retryCommand: "warden setup go --plan-sha approved",
      now: () => now,
      sleep: (ms: number) => {
        if (waiting && attached.size > 0) attachedMsDuringWait += ms;
        now += ms;
        if (approvalEnd !== undefined && now >= approvalEnd) onApprovalEnd?.();
        return Promise.resolve();
      },
    });
    const apply = w.port.apply.bind(w.port);
    // Each act's own window: the grant is attached for its operation and detached before it returns.
    w.port.apply = async (a) => {
      attached.add(policies[0] as string);
      events.push({ at: now, what: `attach ${a.id}` });
      now += 60_000;
      const step = await apply(a);
      if (over.leaveGrantAfter !== a.id) {
        attached.clear();
        events.push({ at: now, what: `detach ${a.id}` });
      }
      return step;
    };
    const log: string[] = [];
    const screen: string[] = [];
    w.port.after = (a) =>
      observeGoAfterActAlert(
        a.id,
        input(a.id),
        (t) => log.push(t),
        (l) => screen.push(...l),
      );
    w.port.before = async (a) => {
      if (
        confirmedAt === Number.POSITIVE_INFINITY &&
        over.confirmAfterMs !== undefined &&
        ALERT_CHECKPOINT_ACTS.has(a.id)
      )
        confirmedAt = now + over.confirmAfterMs;
      waiting = ALERT_CHECKPOINT_ACTS.has(a.id);
      const held = await goAlertCheckpoint(
        a.id,
        input(a.id),
        window,
        (t) => log.push(t),
        (l) => screen.push(...l),
        approvalEnd,
      );
      waiting = false;
      return held;
    };
    return {
      w,
      events,
      screen,
      log,
      attachedMsDuringWait: () => attachedMsDuringWait,
      clock: () => now,
      setDeadline: (ms: number, approvalEnds?: () => void) => {
        deadlineMs = ms;
        approvalEnd = approvalEnds === undefined ? undefined : ms;
        onApprovalEnd = approvalEnds;
      },
    };
  }

  it("goes on past A02, A06 and A07 with the mail unconfirmed, waits once before A11 with no grant attached, then finishes", async () => {
    const t = alertWorld({ confirmAfterMs: 5 * 60_000 });
    expect(await runGo(t.w.port, t.w.p, () => 0)).toEqual({ state: "resume", after: "A02" });
    expect(await runGo(t.w.port, t.w.p, () => 0)).toEqual({ state: "finished", done: t.w.p.acts.length });
    expect(t.w.applied.slice(-3)).toEqual(["A10b", "A11", CLOSE]);
    const shown = t.screen.join("\n");
    expect(shown).toContain(
      'Check your inbox now. AWS Notifications sent "AWS Notification - Subscription Confirmation"',
    );
    expect(shown.indexOf("Choose Confirm subscription")).toBeLessThan(shown.indexOf("Waiting for"));
    expect(shown.match(/Waiting for/g)).toHaveLength(1);
    expect(shown).not.toContain("ALERTS_UNCONFIRMED");
    expect(shown).toContain("Alert delivery confirmed; continuing.");
    expect(t.attachedMsDuringWait()).toBe(0);
    // The wait sits between A10b's detach and A11's attach: nothing attaches while the run waits for a person.
    const lastDetach = t.events.find((e) => e.what === "detach A10b")?.at ?? 0;
    const nextAttach = t.events.find((e) => e.what === "attach A11")?.at ?? 0;
    expect(nextAttach - lastDetach).toBeGreaterThanOrEqual(5 * 60_000);
    expect(t.events.filter((e) => e.at > lastDetach && e.at < nextAttach)).toEqual([]);
  });

  it("does not wait for a person while a deploy grant is still attached: it stops before A11 with the resume command", async () => {
    const t = alertWorld({ leaveGrantAfter: "A10b", confirmAfterMs: 5 * 60_000 });
    await runGo(t.w.port, t.w.p, () => 0);
    const before = t.clock();
    const attachesBefore = t.events.filter((e) => e.what.startsWith("attach")).length;
    expect(await runGo(t.w.port, t.w.p, () => 0)).toEqual({ state: "stopped", code: 65 });
    // Only the acts' own operations took time: the checkpoint slept not at all.
    const attaches = t.events.filter((e) => e.what.startsWith("attach")).length - attachesBefore;
    expect(t.clock() - before).toBe(attaches * 60_000);
    expect(t.attachedMsDuringWait()).toBe(0);
    expect(t.w.applied).not.toContain("A11");
    // The stop is the run's own: one card, through the port's stop screen.
    const shown = t.w.failed.join("\n").replace(/\s+/g, " ");
    expect(shown.match(/ALERTS_UNCONFIRMED/g)).toHaveLength(1);
    expect(shown).toContain("could not be read back closed (1 Wardensec-Deploy policy is attached)");
    expect(shown).toContain("Next: warden setup go --plan-sha approved");
  });

  it("hands the run to a fresh session when the sign-in ends during the wait, without starting the workload", async () => {
    const t = alertWorld();
    await runGo(t.w.port, t.w.p, () => 0);
    let ended = 0;
    t.w.port.sessionEnded = () => {
      ended += 1;
      return 75;
    };
    // remainingMs is read by the run; the checkpoint reads its deadline from the alert input (ten minutes left).
    const original = t.w.port.before;
    t.w.port.before = (a) => original?.(a) ?? Promise.resolve(true);
    t.setDeadline(t.clock() + 10 * 60_000 + 8 * 60_000);
    expect(await runGo(t.w.port, t.w.p, () => 0)).toEqual({ state: "stopped", code: 75 });
    expect(ended).toBe(1);
    expect(t.w.applied).not.toContain("A11");
    expect(t.screen.join("\n")).toContain("setup needs a fresh session, which waits again");
    expect(t.screen.join("\n")).not.toContain("ALERTS_UNCONFIRMED");
  });

  it("renews a session that can be renewed and waits again in it; the approval's end stops with the approval's refusal", async () => {
    const t = alertWorld({ confirmAfterMs: 15 * 60_000 });
    await runGo(t.w.port, t.w.p, () => 0);
    let renewals = 0;
    t.w.port.renew = () => {
      renewals += 1;
      t.setDeadline(t.clock() + 60 * 60_000);
      return Promise.resolve("renewed");
    };
    t.setDeadline(t.clock() + 8 * 60_000 + 10 * 60_000);
    expect(await runGo(t.w.port, t.w.p, () => 0)).toEqual({ state: "finished", done: t.w.p.acts.length });
    expect(renewals).toBe(1);
    expect(t.w.applied).toContain("A11");

    const late = alertWorld();
    await runGo(late.w.port, late.w.p, () => 0);
    let approvalEnded = false;
    late.w.port.approvalRefusal = () => (approvalEnded ? "GO_APPROVAL_EXPIRED: the plan needs a new approval." : null);
    late.w.port.renew = () => Promise.resolve("renewed");
    late.setDeadline(late.clock() + 8 * 60_000 + 10 * 60_000, () => {
      approvalEnded = true;
    });
    expect(await runGo(late.w.port, late.w.p, () => 0)).toEqual({ state: "stopped", code: 65 });
    expect(late.w.failed).toContain("GO_APPROVAL_EXPIRED: the plan needs a new approval.");
    expect(late.screen.join("\n")).toContain("The approval ends before the mail is confirmed");
    expect(late.w.applied).not.toContain("A11");
  });

  it("ends the wait at its bound with a stop that names each topic's status, and never starts the workload", async () => {
    const t = alertWorld();
    await runGo(t.w.port, t.w.p, () => 0);
    expect(await runGo(t.w.port, t.w.p, () => 0)).toEqual({ state: "stopped", code: 65 });
    expect(t.w.applied).not.toContain("A11");
    const shown = t.w.failed.join("\n").replace(/\s+/g, " ");
    expect(shown.match(/ALERTS_UNCONFIRMED/g)).toHaveLength(1);
    expect(shown).toContain("Alert delivery was not confirmed within 30 min, so Warden has not started.");
    for (const topic of ["wardensec-pager:", "wardensec-notice:", "wardensec-pager-global:"])
      expect(shown).toContain(topic);
    expect(t.attachedMsDuringWait()).toBe(0);
  });
});

it.each(["eks", "ecs"] as const)("binds the release upload operations to the saved %s setup plan", (hosting) => {
  const reviewed = buildWholePlan({ ...input(), hosting });
  const load = reviewed.acts.find((step) => step.id === "A03");
  expect(load).toMatchObject({ actions: expect.arrayContaining(["s3:PutObject", "ecr:PutImage"]) });
  const displayed = wholePlanLines(reviewed, { file: true }).filter((line) => /^ +A03 +May use:/.test(line));
  const lines = wholePlanLines(reviewed, { file: true });
  const start = lines.indexOf(displayed[0] ?? "");
  expect(start).toBeGreaterThanOrEqual(0);
  expect(
    lines
      .slice(start)
      .join("\n")
      .split(/\n +A0[567]/)[0],
  ).toContain("s3:PutObject");
  const changed = { ...reviewed, acts: reviewed.acts.map((step) => (step === load ? { ...step, actions: [] } : step)) };
  expect(wholePlanSha256(changed)).not.toBe(wholePlanSha256(reviewed));
});

it("shows earlier retained costs separately from the signed Watch estimate", () => {
  const reviewed = plan();
  const facts = {
    columns: 100,
    earlierRetained: {
      region: reviewed.region,
      items: [
        {
          arn: "arn:aws:kms:eu-central-1:111122223333:key/retained",
          kind: "AWS::KMS::Key",
          usd_month: 1,
          priceLine: "about $1.00 a month",
        },
        {
          arn: "arn:aws:kms:eu-central-1:111122223333:key/unread",
          kind: "AWS::KMS::Key",
          usd_month: null,
          priceLine: "cost not known",
          stateUnread: true as const,
        },
      ],
    },
  };
  for (const lines of [
    renderApprovalScreen(reviewed, "eks", { facts }),
    wholePlanLines(reviewed, { facts, file: true }),
  ]) {
    const output = lines.join(" ");
    expect(output).toContain("Tagged resource subtotal");
    expect(output.replace(/\s+/g, " ")).toMatch(/left out 1 whose state could not be read/);
  }
});

it("includes first-signature operations only for a pairing-capable setup run", () => {
  const plain = plan();
  const paired = buildWholePlan({ ...input(), pairing: true });
  expect(plain.first_signature_actions).toBeUndefined();
  expect(paired.first_signature_actions).toEqual(
    expect.arrayContaining([
      "s3:PutObject",
      "s3:GetObject",
      "lambda:InvokeFunction",
      "signer:StartSigningJob",
      "signer:DescribeSigningJob",
    ]),
  );
  expect(wholePlanLines(paired, { file: true }).join(" ")).toContain("First signature after the install window closes");
  expect(wholePlanSha256(paired)).not.toBe(wholePlanSha256(plain));
});

it.each(["DNS delegation", "session end", "session renewal"] as const)(
  "finishes the full shared close before %s",
  async (boundary) => {
    const w = world();
    const clock = new WindowWorld(ACCOUNT);
    const serial = await regionalWindow(clock, "abcd2345", REGION);
    const held = new SetupHeldSession("a".repeat(64), "abcd2345", () => clock.nowMs, clock.nowMs + 3_600_000);
    const opened = await held.acquire(serial.window, 60_000);
    if (!opened.ok) throw new Error(opened.detail);
    const start = clock.nowMs;
    let checked = false;
    const check = async () => {
      expect(clock.nowMs - start).toBeGreaterThanOrEqual(WINDOW_CLOSE_GAP_MS);
      expect((await serial.journal.read())?.state.phase).toBe("released");
      expect(clock.leases()).toHaveLength(0);
      checked = true;
    };
    w.port.heldSession = held;
    w.port.sessionEnded = async () => {
      await check();
      return 65;
    };
    if (boundary === "session renewal")
      w.port.renew = async () => {
        await check();
        return 65;
      };
    w.port.delegate = async () => {
      await check();
      return false;
    };
    if (boundary !== "DNS delegation") w.left.value = 60_000;
    const act = w.p.acts.find((a) => a.id === (boundary === "DNS delegation" ? "A09" : "A06"));
    if (!act) throw new Error("missing checkpoint");
    const end = await runGo(w.port, { ...w.p, acts: [act] }, () => 2 * 60_000);
    expect(checked).toBe(true);
    expect(end.state).toBe("stopped");
    if (boundary !== "DNS delegation") expect(end).toEqual({ state: "stopped", code: 65 });
  },
);

it.each(["step", "session"])("reports the original %s stop before incomplete cleanup", async (kind) => {
  const w = world();
  const rendered: string[] = [];
  w.port.heldSession = {
    park: async () => undefined,
    finish: (cause) => Promise.reject(new WindowCleanupError("cleanup incomplete", "Wardensec-DeployV2", cause)),
  };
  w.port.apply = async () => ({
    code: 1,
    stop: { code: "CFN_OUTCOME_UNKNOWN", cause: "Original stack outcome unknown." },
  });
  w.port.stop = (issue) => {
    rendered.push(issue.code);
    return Promise.resolve(1);
  };
  w.port.sessionEnded = () => {
    rendered.push("session ended");
    return 65;
  };
  if (kind === "session") w.left.value = 0;
  const run = runGo(w.port, w.p, () => 0).catch((error) => {
    if (error instanceof WindowCleanupError) rendered.push(error.cleanup);
    throw error;
  });
  await expect(run).rejects.toMatchObject({ cause: expect.any(Object) });
  expect(rendered).toEqual([kind === "step" ? "CFN_OUTCOME_UNKNOWN" : "session ended", "cleanup incomplete"]);
});
