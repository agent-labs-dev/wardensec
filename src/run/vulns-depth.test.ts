import { gunzipSync } from "node:zlib";
import { ListFunctionsCommand } from "@aws-sdk/client-lambda";
import { describe, expect, it } from "vitest";
import { bucket } from "../advisories/__fixtures__/bucket.js";
import { advisory, feedTrust, memoryObjects } from "../advisories/__fixtures__/feed.js";
import { identityOf, type RecordLine } from "../advisories/format.js";
import { listedRuleRow } from "../console/__fixtures__/rule-list.js";
import { ALICE, consoleHarness } from "../console/__fixtures__/signing.js";
import { forgetRuleReads } from "../console/pages/rules.js";
import { vulnDetailReader, vulnReaders } from "../console/vulns-readers.js";
import { FieldPolicy } from "../fieldpolicy/policy.js";
import { createObsLogger } from "../log.js";
import type { Finding } from "../model/finding.js";
import { stateKeys } from "../model/manifest.js";
import type { RuleSummary } from "../model/rule-summary.js";
import { StateStore } from "../state/s3.js";
import { OpenState } from "../vulns/open.js";
import { VulnInventoryDoc, VulnViewDoc } from "../vulns/read.js";
import { HOME_REGION, HUB, T0 } from "./__fixtures__/estate.js";
import { lambda } from "./__fixtures__/estate-policies.js";
import {
  BASIC_CVE,
  BASIC_DESCRIPTION,
  type DepthEstate,
  POD_DIGEST,
  TASK_CREATED,
  TASK_DIGEST,
  TASK_ID,
  TASK_RUNTIME,
  VULN_FUNCTION,
} from "./__fixtures__/estate-vulns.js";
import { runDays } from "./__fixtures__/run-days.js";
import { tickCycleId } from "./tick-records.js";
import { TickVulnHits, tickVulnHitsKey } from "./tick-vuln-hits.js";
import { tickRematch } from "./tick-vulns.js";

// the scanner's sources in depth, on the production composition (the offline estate's SDK mocks, the real collect,
// vulns, rules and persist steps): Inspector's items become records, ECR's basic findings and every image that runs
// become inventory and sw.image records, the cluster's pod digests join ECR's running set, the data services have
// receipts of their own, Lambda is listed only where Inspector's coverage does not already answer, and a tick's new
// match is filed by the next run and dated from the tick. A source that is off says blind, never zero.

const silent = createObsLogger({ level: "silent" });
const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const rds = (id: string): RecordLine => ({
  identity: identityOf({ aws_engine: "rds/postgres" }),
  advisory: advisory({
    id,
    affects: [
      {
        target: { aws_engine: "rds/postgres" },
        ranges: [{ introduced: "0", fixed: "99.0" }],
        fixed_sources: ["aws_bulletin"],
      },
    ],
    source: "aws_bulletin",
  }),
});
const npm = (id: string): RecordLine => ({
  identity: identityOf({ purl: "pkg:npm/left-pad" }),
  advisory: advisory({
    id,
    affects: [
      { target: { purl: "pkg:npm/left-pad" }, ranges: [{ introduced: "0", fixed: "1.3.1" }], fixed_sources: ["osv"] },
    ],
  }),
});
const feed = (withNpm: boolean) => () =>
  bucket({
    shards: { "osv-aws": [rds("CVE-2026-1001")] },
    // A new advisory comes as the feed's next delta, as the vendor's feed publishes one.
    ...(withNpm ? { seq: 92, deltas: { 91: [npm("CVE-2026-2002")], 92: [] } } : {}),
    issued: at(withNpm ? T0 + 86_400_000 - 7_200_000 : T0 - 600_000),
  });
const NPM = { name: "left-pad", version: "1.3.0" };
const ALL: DepthEstate = { images: true, lambdaRuntime: true, filter: true };

type Bucket = Awaited<ReturnType<typeof runDays>>["bucket"];
type Record_ = { kind: string; material: Record<string, unknown> };
const recordsOf = (b: Bucket, instance: string, run: string): Record_[] =>
  (
    JSON.parse(gunzipSync(b.objects.get(stateKeys.snapshot(instance, run as never)) as Buffer).toString("utf8")) as {
      evidence: Record_[];
    }
  ).evidence;
const inventoryOf = (b: Bucket, instance: string, run: string) =>
  VulnInventoryDoc.parse(b.getJson(stateKeys.vulnsInventory(instance, run as never)));
const viewOf = (b: Bucket, instance: string, run: string) =>
  VulnViewDoc.parse(b.getJson(stateKeys.vulnsView(instance, run as never))).view;
const check = (rules: RuleSummary, rule: string, id: string) =>
  rules.rules.find((r) => r.rule === rule)?.checks.find((c) => c.id === id);
const home = (s: { scope: object }) => "region" in s.scope && s.scope.region === HOME_REGION;

describe("the scanner's sources in depth reach the run", () => {
  it("Inspector's items, ECR's images and basic findings, pod digests and the data services all reach the run", async () => {
    const {
      out,
      bucket: b,
      instance,
    } = await runDays(feed(false), undefined, 1, {
      scenario: { vulnNpm: NPM, vulnDepth: ALL },
    });
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    const records = recordsOf(b, instance, day.run_id);
    const kinds = new Set(records.map((r) => r.kind));
    // Inspector's own items are records the rules judge, not pages dropped.
    for (const k of ["insp.status", "insp.coverage", "insp.filter", "insp.finding"]) expect(kinds, k).toContain(k);
    // Every image something runs is an sw.image record: the cluster's pod image from this account's ECR, the ECS task's
    // from a public registry.
    const images = records.filter((r) => r.kind === "sw.image").map((r) => r.material);
    expect(images.map((m) => [m.digest, m.registry_class]).sort()).toEqual([
      [POD_DIGEST, "ecr_private"],
      [TASK_DIGEST, "public_other"],
    ]);
    // The pod's digest joined ECR's running set, so its basic-scan findings were read and joined the inventory as the
    // image's package list, with the distro build named by the package revision.
    const inv = inventoryOf(b, instance, day.run_id);
    const image = inv.inventory.find((r) => r.resource === POD_DIGEST);
    expect(image?.packages).toEqual([
      expect.objectContaining({
        kind: "package",
        source: "ecr_basic",
        purl: expect.objectContaining({ distro: "debian-12" }),
      }),
    ]);
    // The data services have receipts of their own beside the scanner's sources.
    const sources = new Set(inv.receipts?.receipts.filter(home).map((r) => r.source));
    for (const s of ["data", "cache", "search", "inspector", "ecr", "images", "lambda"])
      expect(sources, s).toContain(s);
    // Each view cell is one cell, whoever spoke for it.
    const cells = viewOf(b, instance, day.run_id).cells.map((c) => `${c.cell}/${c.account}/${c.region ?? ""}`);
    expect(new Set(cells).size).toBe(cells.length);
    // The checks that stand on those records ran.
    for (const [rule, id] of [
      ["V-050", "SCANNER_SUPPRESSED"],
      ["V-050", "ECR_SCANNING_OFF"],
      ["V-050", "INSPECTOR_NOT_SCANNING"],
      ["V-046", "IMAGE_DECLARED_VULNERABLE"],
      ["V-046", "CODE_WEAKNESS"],
    ] as const)
      expect(check(day.rules, rule, id)?.outcome, `${rule} ${id}`).toBe("ran");
    // What those reads show the scanner cannot see into is raised: the ECS task's public image no registry scans, and
    // the finding Inspector's filter suppresses.
    const blind = viewOf(b, instance, day.run_id).blind ?? [];
    expect(blind.filter((r) => r.row === "none" && r.reason === "registry_unscanned")).toHaveLength(1);
    expect(blind.filter((r) => r.row === "suppressed")).toHaveLength(1);
    expect(check(day.rules, "V-050", "IMAGE_UNSCANNED_REGISTRY")?.findings_open).toBe(1);
    expect(check(day.rules, "V-050", "SCANNER_SUPPRESSED")?.findings_open).toBe(1);
    // The image this account's ECR scans on push is not blind.
    expect(check(day.rules, "V-050", "ECR_SCANNING_OFF")?.findings_open).toBe(0);
  }, 240_000);

  it("Lambda is listed only where Inspector's coverage does not give the runtime; the covered rows are the coverage's", async () => {
    const covered = await runDays(feed(false), undefined, 1, { scenario: { vulnDepth: ALL } });
    const coveredLists = lambda.commandCalls(ListFunctionsCommand).length;
    await runDays(feed(false), undefined, 1, { scenario: { vulnDepth: { images: true } } });
    const listedLists = lambda.commandCalls(ListFunctionsCommand).length;
    expect(coveredLists).toBeLessThan(listedLists);
    const day = covered.out[0];
    if (day === undefined) throw new Error("one run");
    const fn = inventoryOf(covered.bucket, covered.instance, day.run_id).inventory.find(
      (r) => r.resource === VULN_FUNCTION({ hub: HUB, home: HOME_REGION }),
    );
    // Inspector's NODEJS_18_X is Lambda's nodejs18.x, the identity the listing and the advisories use.
    expect(fn?.platforms).toEqual(
      expect.arrayContaining([expect.objectContaining({ name: "lambda/runtime", version: "nodejs18.x" })]),
    );
    const receipt = inventoryOf(covered.bucket, covered.instance, day.run_id).receipts?.receipts.find(
      (r) => r.source === "lambda" && home(r),
    );
    expect(receipt).toMatchObject({ state: "read", resources_seen: 1 });
  }, 240_000);

  it("raises both observed EC2 and Lambda gaps when Inspector is off", async () => {
    const {
      out,
      bucket: b,
      instance,
    } = await runDays(feed(false), undefined, 1, {
      scenario: { vulnDepth: { inspectorOff: true } },
    });
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    const receipt = inventoryOf(b, instance, day.run_id).receipts?.receipts.find(
      (r) => r.source === "inspector" && home(r),
    );
    expect(receipt).toMatchObject({ state: "not_enabled" });
    const cell = viewOf(b, instance, day.run_id).cells.find(
      (c) => c.cell === "vuln.inspector" && c.region === HOME_REGION,
    );
    expect(cell?.status).not.toBe("OK");
    expect(check(day.rules, "V-050", "INSPECTOR_NOT_ENABLED")?.findings_open).toBe(2);
    const board = JSON.parse(
      gunzipSync(b.objects.get(stateKeys.findings(instance, day.run_id)) as Buffer).toString("utf8"),
    ) as { findings: Finding[] };
    const options = board.findings
      .filter((f) => f.rule_id === "V-050" && f.region === HOME_REGION && f.facts.check === "INSPECTOR_NOT_ENABLED")
      .map((f) => String(f.facts.option))
      .sort();
    expect(options).toEqual(["ec2", "lambda"]);
  }, 240_000);

  it.each([false, true])(
    "ranks Inspector-off hosts by verified internet reach (public host: %s)",
    async (edge) => {
      const {
        out,
        bucket: b,
        instance,
      } = await runDays(feed(false), undefined, 1, {
        scenario: { vulnDepth: { inspectorOff: true }, ...(edge ? { vulnExposure: {} } : {}) },
      });
      const day = out[0];
      if (day === undefined) throw new Error("one run");
      const board = JSON.parse(
        gunzipSync(b.objects.get(stateKeys.findings(instance, day.run_id)) as Buffer).toString(),
      ) as {
        findings: Finding[];
      };
      expect(
        board.findings.find((f) => f.rule_id === "V-050" && f.region === HOME_REGION && f.facts.option === "ec2"),
      ).toMatchObject({
        facts: { check: "INSPECTOR_NOT_ENABLED", reach: edge ? 1 : 0, resources: edge ? 2 : 1 },
        exposure: { internet: edge },
      });
    },
    240_000,
  );

  it.each([
    [undefined, 1],
    ["managed", 0],
    ["denied", 0],
  ] as const)(
    "reports only proved SSM-unmanaged instances (listing: %s)",
    async (ssm, count) => {
      const {
        out,
        bucket: b,
        instance,
      } = await runDays(feed(false), undefined, 1, {
        scenario: { vulnDepth: { inspectorOff: true, ...(ssm === undefined ? {} : { ssm }) } },
      });
      const day = out[0];
      if (day === undefined) throw new Error("one run");
      expect(
        viewOf(b, instance, day.run_id).blind?.filter((r) => r.row === "none" && r.reason === "ssm_unmanaged"),
      ).toHaveLength(count);
      expect(check(day.rules, "V-050", "INSTANCE_NOT_MANAGED")?.findings_open ?? 0).toBe(count);
    },
    240_000,
  );
});

const takeover = { impact: "takeover", cvss: { v3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } } as const;
const ecsFlaw: RecordLine = {
  identity: identityOf({ purl: "pkg:deb/debian/openssl?distro=debian-12" }),
  advisory: advisory({
    id: BASIC_CVE,
    ...takeover,
    source: "debian",
    licence: "per-publisher",
    affects: [
      {
        target: { purl: "pkg:deb/debian/openssl?distro=debian-12" },
        ranges: [{ introduced: "0", fixed: "3.0.11-1~deb12u2" }],
        fixed_sources: ["debian"],
      },
    ],
  }),
};
const lambdaFlaw = npm("CVE-2026-2002");
const workloadFeed = () =>
  bucket({
    shards: {
      "distro-debian": [ecsFlaw],
      "osv-npm": [{ ...lambdaFlaw, advisory: { ...lambdaFlaw.advisory, ...takeover } }],
    },
    issued: at(T0 - 600_000),
  });

it.each([
  ["ecs", "later"],
  ["lambda", "later"],
  ["ecs", "whole-second wire time"],
  ["lambda", "whole-second wire time"],
  ["ecs", "conflicting fractional time"],
  ["lambda", "conflicting fractional time"],
  ["ecs", "next whole second"],
  ["lambda", "next whole second"],
  ["ecs", "fractional GuardDuty time"],
  ["lambda", "fractional GuardDuty time"],
  ["ecs", "earlier"],
  ["lambda", "earlier"],
  ["ecs", "recreated"],
  ["lambda", "recreated"],
  ["ecs", "archived"],
  ["lambda", "another version"],
  ["ecs", "another container"],
  ["ecs", "another task"],
  ["lambda", "another Region"],
  ["ecs", "another account"],
] as const)(
  "joins an exact %s workload only to later open GuardDuty activity (%s)",
  async (kind, condition) => {
    const lambda = VULN_FUNCTION({ hub: HUB, home: HOME_REGION });
    const cluster = `arn:aws:ecs:${HOME_REGION}:${HUB}:cluster/web`;
    const task = `arn:aws:ecs:${HOME_REGION}:${HUB}:task/web/${TASK_ID}`;
    const later = at(T0 + 3_600_000);
    const first = condition === "earlier" ? at(T0 - 3_600_000) : later;
    const mixedPrecision =
      condition === "whole-second wire time" ||
      condition === "conflicting fractional time" ||
      condition === "next whole second";
    const observedCreation = mixedPrecision ? TASK_CREATED.replace("Z", ".829Z") : TASK_CREATED;
    const guardCreation =
      condition === "next whole second"
        ? at(Date.parse(TASK_CREATED) + 1000)
        : condition === "conflicting fractional time" || condition === "fractional GuardDuty time"
          ? TASK_CREATED.replace("Z", ".830Z")
          : TASK_CREATED;
    const {
      out,
      bucket: b,
      instance,
    } = await runDays(workloadFeed, undefined, 2, {
      scenario: (day) => ({
        vulnDepth: {
          images: kind === "ecs",
          ownedTaskImage: kind === "ecs",
          lambdaVersion: { version: "7", modified: condition === "recreated" && day === 1 ? later : observedCreation },
          ecsCreatedAt: condition === "recreated" && day === 1 ? later : observedCreation,
        },
        ...(kind === "lambda" ? { vulnNpm: NPM } : {}),
        ...(day === 0
          ? {}
          : {
              guardDutyWorkload: {
                Type: kind === "ecs" ? "Execution:Runtime/MaliciousFileExecuted" : "Backdoor:Lambda/C&CActivity.B",
                CreatedAt: later,
                UpdatedAt: later,
                ...(condition === "another account" ? { AccountId: "999999999999" } : {}),
                ...(condition === "another Region" ? { Region: "us-west-1" } : {}),
                Service: { Archived: condition === "archived", EventFirstSeen: first, EventLastSeen: later },
                Resource:
                  kind === "ecs"
                    ? {
                        ResourceType: "ECSCluster",
                        EcsClusterDetails: {
                          Arn: cluster,
                          TaskDetails: {
                            Arn: condition === "another task" ? `${task.slice(0, -32)}${"4".repeat(32)}` : task,
                            TaskCreatedAt: new Date(condition === "recreated" ? later : guardCreation),
                          },
                        },
                        ContainerDetails: { Id: condition === "another container" ? "c".repeat(64) : TASK_RUNTIME },
                      }
                    : {
                        ResourceType: "Lambda",
                        LambdaDetails: {
                          FunctionArn: lambda,
                          FunctionVersion: condition === "another version" ? "8" : "7",
                          LastModifiedAt: new Date(condition === "recreated" ? later : guardCreation),
                        },
                      },
              },
            }),
      }),
    });
    const [before, after] = out;
    if (before === undefined || after === undefined) throw new Error("two runs");
    const subject = kind === "ecs" ? TASK_DIGEST : `${lambda}:7`;
    const uncorrelated = kind === "ecs" ? "none" : "public";
    expect(viewOf(b, instance, before.run_id).items.find((i) => i.match.resource === subject)?.facts.exploited).toBe(
      uncorrelated,
    );
    const joined = condition === "later" || condition === "whole-second wire time";
    expect(viewOf(b, instance, after.run_id).items.find((i) => i.match.resource === subject)?.facts.exploited).toBe(
      joined ? "here" : uncorrelated,
    );
    expect(check(after.rules, "V-047", "EXPLOITATION_HERE")?.findings_open ?? 0).toBe(joined ? 1 : 0);
  },
  240_000,
);

it.each([
  ["direct", "internet"],
  ["blocked", "inside"],
  ["denied", "unknown"],
] as const)(
  "ranks a Fargate image with a %s subnet path and an observed task role",
  async (ecsReach, exposure) => {
    const {
      out,
      bucket: b,
      instance,
    } = await runDays(
      () =>
        bucket({
          shards: {
            "distro-debian": [
              {
                ...ecsFlaw,
                advisory: { ...ecsFlaw.advisory, epss: { score: 999, percentile: 999, date: "2026-09-07" } },
              },
            ],
          },
          issued: at(T0 - 600_000),
        }),
      undefined,
      1,
      {
        scenario: { vulnExposure: {}, vulnDepth: { images: true, ownedTaskImage: true, ecsReach } },
      },
    );
    const [day] = out;
    if (day === undefined) throw new Error("one run");
    const image = viewOf(b, instance, day.run_id).items.find((item) => item.match.resource === TASK_DIGEST);
    expect(image?.facts).toMatchObject({ exposure, power: "admin_or_jewel" });
    expect(check(day.rules, "V-047", "TAKEOVER_EXPOSED_POWERFUL")?.findings_open ?? 0).toBe(
      exposure === "internet" ? 1 : 0,
    );
  },
  240_000,
);

describe("ECR basic results with Inspector disabled", () => {
  it.each([
    ["accepted", "pod"],
    ["accepted", "task"],
    ["refused", "pod"],
    ["refused", "task"],
    ["later refused", "task"],
  ] as const)(
    "keeps the Inspector gap visible with a %s feed and an owned %s image",
    async (feedState, workload) => {
      const accepted = feedState === "accepted";
      const afterMatch = feedState === "later refused";
      let acceptThisRun = accepted;
      const purl = "pkg:deb/debian/openssl?distro=debian-12";
      const signed = bucket({
        shards: {
          "distro-debian": [
            {
              identity: identityOf({ purl }),
              advisory: advisory({
                id: BASIC_CVE,
                source: "debian",
                licence: "per-publisher",
                first_in_feed: at(T0 - 3 * 86_400_000),
                affects: [
                  {
                    target: { purl },
                    ranges: [{ introduced: "0", fixed: "3.0.11-1~deb12u2" }],
                    fixed_sources: ["debian"],
                  },
                ],
              }),
            },
          ],
        },
        issued: at(T0 - 600_000),
      });
      const trust = feedTrust();
      const {
        out,
        bucket: b,
        instance,
        config,
        estate,
      } = await runDays(
        () => signed,
        (index) => {
          acceptThisRun = accepted || (afterMatch && index === 0);
        },
        afterMatch ? 2 : 1,
        {
          scenario: { vulnDepth: { images: true, inspectorOff: true, ownedTaskImage: workload === "task" } },
          advisories: () => ({
            objects: memoryObjects(signed),
            root: acceptThisRun ? trust.state : { ...trust.state, distrusted: new Set([trust.feed.b.kid]) },
            baseline: null,
          }),
        },
      );
      const day = out.at(-1);
      if (day === undefined) throw new Error("missing run");
      if (afterMatch) expect(out[0]?.manifest.knowledge).toMatchObject({ source: "feed", matches: 1 });
      expect(day.manifest.knowledge).toMatchObject(
        accepted
          ? { source: "feed", matches: 1 }
          : { source: "none", none_reason: "rejected", fallback: { check: "delegation_key" } },
      );
      expect(day.ledger.knowledge).toEqual(day.manifest.knowledge);
      const receipts = inventoryOf(b, instance, day.run_id).receipts?.receipts.filter(home);
      expect(receipts).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ source: "ecr", state: "read", scope: { account: HUB, region: HOME_REGION } }),
          expect.objectContaining({
            source: "inspector",
            state: "not_enabled",
            scope: { account: HUB, region: HOME_REGION },
          }),
        ]),
      );
      const board = JSON.parse(
        gunzipSync(b.objects.get(stateKeys.findings(instance, day.run_id)) as Buffer).toString("utf8"),
      ) as { findings: Finding[] };
      const gaps = board.findings.filter((f) => f.rule_id === "V-050" && f.facts.option === "ecr");
      expect(gaps).toEqual([
        expect.objectContaining({
          account: HUB,
          region: HOME_REGION,
          facts: expect.objectContaining({ check: "INSPECTOR_NOT_ENABLED", resources: 1 }),
        }),
      ]);

      expect(check(day.rules, "V-050", "INSPECTOR_NOT_ENABLED")?.findings_open).toBeGreaterThan(0);
      const packageFindings = board.findings.filter(
        (f) => f.rule_id === "V-046" && f.facts.check === "PACKAGE_VULNERABLE",
      );
      expect(packageFindings.map((f) => [f.account, f.region, f.facts.advisory])).toEqual(
        accepted || afterMatch ? [[HUB, HOME_REGION, BASIC_CVE]] : [],
      );
      if (afterMatch) expect(packageFindings[0]?.state).toBe("UNOBSERVED");
      if (accepted) {
        const items = viewOf(b, instance, day.run_id).items;
        expect(items).toEqual([
          expect.objectContaining({
            match: expect.objectContaining({
              resource: workload === "task" ? TASK_DIGEST : POD_DIGEST,
              advisory: BASIC_CVE,
              source: "ecr_basic",
            }),
          }),
        ]);
        expect(check(day.rules, "V-046", "PACKAGE_VULNERABLE")).toMatchObject({ outcome: "ran", findings_open: 1 });
      } else {
        expect(b.objects.has(stateKeys.vulnsView(instance, day.run_id))).toBe(false);
        for (const id of ["V-046", "V-047"]) {
          const checks = day.rules.rules.find((r) => r.rule === id)?.checks ?? [];
          expect([...new Set(checks.map((c) => c.outcome))]).toEqual(["skipped"]);
        }
      }
      // Independent fixture installs start at the same clock and use the same deterministic run ID.
      forgetRuleReads();
      const h = await consoleHarness([], { bucket: b, empty: true, instance });
      h.clock.now = new Date(estate.clock.now() - 86_400_000 + 3_600_000);
      Object.assign(
        h.deps,
        vulnReaders(
          h.state,
          () => config.policy.intel.advisories.fetch,
          () => h.clock.now.getTime(),
        ),
      );
      h.deps.vulnDetail = vulnDetailReader(h.state, () => h.clock.now.getTime());
      const ruleRow = await listedRuleRow("V-046", (path) => h.get(ALICE, path));
      expect(ruleRow).toContain("Not known yet");
      expect(ruleRow).not.toContain("Read everywhere");
      if (!accepted) expect(ruleRow).toContain("Not evaluated");
      const vulnPaths = ["/vulnerabilities", "/vulnerabilities/where", `/vulnerabilities/a/${BASIC_CVE}`];
      if (!accepted) vulnPaths.push("/vulnerabilities/r/res-1");
      for (const path of [...vulnPaths, "/rules/V-046", "/rules/V-047", "/rules/V-050"]) {
        const res = await h.get(ALICE, path);
        expect(res.status, path).toBe(200);
        expect(res.body, path).not.toContain(BASIC_DESCRIPTION);
        if (!accepted && vulnPaths.includes(path)) {
          expect(res.body).toContain("Your software has not been matched against known flaws");
        } else if (accepted && path === "/vulnerabilities") {
          expect(res.body).toContain(BASIC_CVE);
        } else if (!accepted && path !== "/rules/V-050") {
          expect(res.body).toContain("Not evaluated");
          if (path === "/rules/V-046") {
            expect(res.body).toContain("Unavailable inputs: advisory knowledge");
            expect(res.body).not.toContain("required input unavailable");
          }
          const history = res.body.split("<h2>Run history</h2>")[1];
          const latest = history?.split("<tbody>")[1]?.split("</tr>")[0];
          expect(latest).toContain("<td>Skipped</td>");
          expect(latest).not.toContain("Nothing found on the first scan");
        }
      }
      expect(JSON.stringify([board, day, recordsOf(b, instance, day.run_id), receipts])).not.toContain(
        BASIC_DESCRIPTION,
      );
    },
    240_000,
  );
});

describe("a tick's new match is filed by the next run and dated from the tick", () => {
  it("the tick writes its new matches once, keyed; the next run files them with the tick's date", async () => {
    let withNpm = false;
    let tickAt = 0;
    let written: TickVulnHits | null = null;
    const files = () => feed(withNpm)();
    const {
      out,
      bucket: b,
      instance,
    } = await runDays(
      files,
      async (n, bk, inst, config) => {
        if (n !== 1) return;
        // Between the runs a new advisory arrives; the tick re-matches the stored inventory an hour before the next run.
        withNpm = true;
        const store = new StateStore({
          s3: bk.client,
          bucket: config.config.state.bucket,
          instance_id: inst,
          log: silent,
        });
        const trust = feedTrust();
        tickAt = T0 + 86_400_000 - 3_600_000;
        const cycle = tickCycleId(tickAt, "tick-run" as never);
        const keyring = FieldPolicy.fromLoaded(config).keyring;
        const r = await tickRematch(
          {
            store,
            advisories: () => Promise.resolve({ objects: memoryObjects(files()), root: trust.state, baseline: null }),
            hub: HUB as never,
            mode: config.policy.intel.advisories.fetch,
            now: () => new Date(tickAt),
            recorder: {
              prefix: store.prefix,
              putBytesOnce: (k, bytes, type) => store.putBytesOnce(k, bytes, type),
              keyed: (v) => keyring.hash(v),
            },
          },
          cycle,
        );
        expect(r).toMatchObject({ status: "matched", new_matches: 1, recorded: "written" });
        written = TickVulnHits.parse(bk.getJson(`${store.prefix}/${tickVulnHitsKey(cycle)}`));
      },
      2,
      { scenario: { vulnNpm: NPM } },
    );
    // The object names the match by its keyed identity only: nothing an attacker wrote is in it as text.
    expect(written).toMatchObject({ hits: [expect.stringMatching(/^[0-9a-f]{32}$/)], cut: 0 });
    expect(JSON.stringify(written)).not.toContain("left-pad");
    const open = OpenState.parse(b.getJson(stateKeys.vulnsOpen(instance))).open;
    const npmOpen = open.find((o) => o.advisory === "CVE-2026-2002");
    // Filed by the next run, raised when the tick first saw it, not when the run confirmed it.
    expect(npmOpen?.raised_at).toBe(new Date(tickAt).toISOString());
    // A match the earlier run already held keeps its own date.
    const rdsOpen = open.find((o) => o.advisory === "CVE-2026-1001");
    expect(Date.parse(rdsOpen?.raised_at ?? "")).toBeLessThan(tickAt);
    // And the next run's rules file it: the package finding is new on that run.
    const [first, second] = out;
    expect(check(first?.rules as RuleSummary, "V-046", "PACKAGE_VULNERABLE")?.findings_new).toBe(0);
    expect(check(second?.rules as RuleSummary, "V-046", "PACKAGE_VULNERABLE")?.findings_new).toBeGreaterThan(0);
  }, 240_000);
});
