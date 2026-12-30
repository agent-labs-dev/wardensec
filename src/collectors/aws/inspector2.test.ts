import {
  GetConfigurationCommand,
  GetDelegatedAdminAccountCommand,
  Inspector2Client,
  ListFindingsCommand,
} from "@aws-sdk/client-inspector2";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, describe, expect, it } from "vitest";
import { REGION as NORM_REGION, ACCOUNT as RUN_ACCOUNT, RUN_ID, T0 } from "../../model/__fixtures__/samples.js";
import { EvidenceSource } from "../../model/evidence.js";
import { sha256Hex } from "../../model/index.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { knowledgeStates, reasonLabel } from "../../vulns/knowledge.js";
import { accessDenied, makeCtx } from "./__fixtures__/context.js";
import {
  ACCOUNT_A,
  ACCOUNT_B,
  ACCOUNT_C,
  ADMIN,
  covered,
  DIGEST,
  FUNCTION_A,
  finding,
  IMAGE_A,
  INJECTION,
  INSTANCE_A,
  INSTANCE_B,
  installWorld,
  offlineInspectorClients,
  REGION,
  status,
  viewOf,
  world,
} from "./__fixtures__/inspector2.js";
import {
  CURSOR_OVERLAP_MS,
  collectInspector2,
  FINDING_TYPES,
  findingRaw,
  type Inspector2Result,
  inspectorRawItems,
  platformEcosystem,
  SWEEP_FROM,
  scannerRead,
  vulnIdOf,
} from "./inspector2.js";
import type { RawPage } from "./types.js";

// The Inspector collector over recorded responses.

const deps = { clients: offlineInspectorClients() };
const NOW = Date.parse("2026-09-08T06:00:00Z");
const at = (iso: string): Date => new Date(iso);

afterEach(() => {
  mockClient(Inspector2Client).restore();
});

async function run(
  w: ReturnType<typeof world>,
  opts: Parameters<typeof collectInspector2>[3] = {},
  env: { pageSize?: number; account?: typeof ACCOUNT_A; budget?: Parameters<typeof makeCtx>[0] } = {},
): Promise<{ result: Inspector2Result; pages: RawPage[]; calls: ReturnType<typeof installWorld>["calls"] }> {
  const installed = installWorld(w, env.pageSize === undefined ? {} : { pageSize: env.pageSize });
  const t = makeCtx({ account: env.account ?? ACCOUNT_A, region: REGION, ...(env.budget ?? {}) });
  const result = await collectInspector2(deps, t.ctx, t.sink, opts);
  return { result, pages: t.pages, calls: installed.calls };
}

const byKey = <T extends { key: string }>(xs: readonly T[]): string[] => xs.map((x) => x.key).sort();

describe("windows that finish", () => {
  const many = (n: number, day: (i: number) => string) =>
    Array.from({ length: n }, (_, i) => finding({ id: `f${String(i).padStart(2, "0")}`, updatedAt: at(day(i)) }));

  it("reads an uncrowded window in one go and moves the cursor to now", async () => {
    const w = world({ findings: many(3, (i) => `2026-09-0${i + 1}T00:00:00Z`), coverage: [covered()] });
    const { result, calls } = await run(w, { cursor: "2026-09-01T00:00:00.000Z" });
    expect(result.state).toBe("read");
    expect(result.read_complete).toBe(true);
    expect(result.findings).toHaveLength(3);
    expect(calls.findings).toHaveLength(1);
    expect(result.cursor).toBe(new Date(NOW).toISOString());
    // The window starts a little before the cursor, never after it.
    expect(calls.findings[0]?.from).toBe(Date.parse("2026-09-01T00:00:00Z") - CURSOR_OVERLAP_MS);
    expect(calls.findings[0]?.to).toBe(NOW);
  });

  it("bisects a window that spends its page budget and still reads every finding", async () => {
    const w = world({ findings: many(9, (i) => `2026-09-0${(i % 7) + 1}T0${i}:00:00Z`), coverage: [covered()] });
    const { result, calls } = await run(w, { cursor: "2026-08-01T00:00:00.000Z", window_pages: 1 }, { pageSize: 3 });
    expect(result.read_complete).toBe(true);
    expect(result.findings).toHaveLength(9);
    expect(new Set(result.findings.map((f) => f.key)).size).toBe(9);
    // More than the first window was asked for, and the windows got narrower.
    expect(calls.findings.length).toBeGreaterThan(2);
    const spans = calls.findings.map((c) => c.to - c.from);
    expect(Math.min(...spans)).toBeLessThan(spans[0] as number);
    expect(result.unfinished).toEqual([]);
    expect(result.cursor).toBe(new Date(NOW).toISOString());
  });

  it("never advances the cursor past a window that did not finish, and says which window", async () => {
    // Three findings far back finish; six in one millisecond of the last week cannot be split further.
    const early = many(2, (i) => `2025-01-0${i + 1}T00:00:00Z`);
    const crowded = Array.from({ length: 6 }, (_, i) =>
      finding({ id: `c${i}`, updatedAt: at("2026-09-07T12:00:00Z") }),
    );
    const w = world({ findings: [...early, ...crowded], coverage: [covered()] });
    const { result } = await run(
      w,
      // min_window_pages: 1 stands in for a burst larger than a whole run's budget (the default has no cap).
      { cursor: "2025-01-01T00:00:00.000Z", window_pages: 1, min_window_ms: 1000, min_window_pages: 1 },
      { pageSize: 2 },
    );
    expect(result.read_complete).toBe(false);
    expect(result.state).toBe("budget");
    expect(result.unfinished.length).toBeGreaterThan(0);
    const bad = result.unfinished[0];
    expect(bad?.stop).toBe("PageBudget");
    // The cursor is where the finished prefix ends: after the early findings, not past the crowded instant.
    expect(result.cursor).toBeDefined();
    expect((result.cursor as string) < "2026-09-07T12:00:00.000Z").toBe(true);
    expect((result.cursor as string) > "2025-01-02T00:00:00.000Z").toBe(true);
    expect(result.cursor).not.toBe(new Date(NOW).toISOString());
    // The crowded window's own findings were still recorded, but it is not read_complete.
    expect(result.findings.length).toBeGreaterThanOrEqual(2);
    const receipt = CollectorReceipt.parse(result.receipt);
    expect(receipt.status).toBe("PARTIAL");
    expect(receipt.reason).toBe("PaginationIncomplete");
  });

  it("moves the cursor only to where the finished prefix ends, and resumes from it", async () => {
    const crowded = Array.from({ length: 6 }, (_, i) =>
      finding({ id: `c${i}`, updatedAt: at("2026-09-07T12:00:00Z") }),
    );
    const w = world({ findings: crowded, coverage: [covered()] });
    const first = await run(
      w,
      { cursor: "2026-09-06T00:00:00.000Z", window_pages: 1, min_window_pages: 1 },
      { pageSize: 2 },
    );
    expect(first.result.read_complete).toBe(false);
    expect(first.result.cursor).toBeDefined();
    expect((first.result.cursor as string) < "2026-09-07T12:00:00.000Z").toBe(true);
    expect((first.result.cursor as string) >= "2026-09-06T00:00:00.000Z").toBe(true);
    const second = await run(w, { cursor: first.result.cursor, window_pages: 5 }, { pageSize: 2 });
    expect(second.result.read_complete).toBe(true);
    expect(second.result.findings).toHaveLength(6);
    expect(second.result.cursor).toBe(new Date(NOW).toISOString());
  });

  it("turns the scanner's answers into 'could not tell: budget' when the read is unfinished", async () => {
    const crowded = Array.from({ length: 6 }, (_, i) =>
      finding({ id: `c${i}`, updatedAt: at("2026-09-07T12:00:00Z") }),
    );
    const w = world({ findings: crowded, coverage: [covered()] });
    const { result } = await run(
      w,
      { cursor: "2026-09-06T00:00:00.000Z", window_pages: 1, min_window_pages: 1 },
      { pageSize: 2 },
    );
    const read = scannerRead(result, ACCOUNT_A, INSTANCE_A);
    expect(read).toEqual({ source: "inspector", read: "budget" });
    const [k] = knowledgeStates([{ resource: INSTANCE_A, kind: "instance", region_read: true, scanners: [read] }]);
    expect(k?.state).toBe("none");
    expect(k && reasonLabel(k)).toBe("budget");
  });

  it("reads a one-second burst of more than a window's page budget to its end, so the cursor is never stuck", async () => {
    // 50 findings updated in one second at 2 per page: 25 pages, past the default 20-page window budget.
    const burst = Array.from({ length: 50 }, (_, i) =>
      finding({ id: `b${String(i).padStart(2, "0")}`, updatedAt: at("2026-09-07T12:00:00Z") }),
    );
    const after = finding({ id: "after", updatedAt: at("2026-09-08T01:00:00Z") });
    const w = world({ findings: [...burst, after], coverage: [covered()] });
    const { result, calls } = await run(w, { cursor: "2026-09-06T00:00:00.000Z" }, { pageSize: 2 });
    expect(result.read_complete).toBe(true);
    expect(result.state).toBe("read");
    expect(result.unfinished).toEqual([]);
    expect(result.findings).toHaveLength(51);
    expect(result.cursor).toBe(new Date(NOW).toISOString());
    // The narrow window really did take more than 20 pages.
    const perWindow = new Map<string, number>();
    for (const c of calls.findings) perWindow.set(`${c.from}-${c.to}`, (perWindow.get(`${c.from}-${c.to}`) ?? 0) + 1);
    expect(Math.max(...perWindow.values())).toBeGreaterThan(20);
  });

  it("stops on an exhausted call budget without moving the cursor", async () => {
    const w = world({ findings: many(3, (i) => `2026-09-0${i + 1}T00:00:00Z`), coverage: [covered()] });
    const { result } = await run(
      w,
      { cursor: "2026-09-01T00:00:00.000Z" },
      { budget: { budget: { api_calls: new (await import("./types.js")).ApiCallBudget(7) } } },
    );
    expect(result.read_complete).toBe(false);
    expect(result.state).toBe("budget");
    expect(result.cursor).toBe("2026-09-01T00:00:00.000Z");
  });
});

describe("the sweep", () => {
  it("reconciles every finding type from the floor, all severities and statuses", async () => {
    const w = world({
      findings: [
        finding({ id: "p1", severity: "LOW" }),
        finding({ id: "p2", status: "CLOSED", severity: "INFORMATIONAL" }),
        finding({ id: "c1", type: "CODE_VULNERABILITY", packageVulnerabilityDetails: undefined, severity: "MEDIUM" }),
        finding({
          id: "n1",
          type: "NETWORK_REACHABILITY",
          packageVulnerabilityDetails: undefined,
          networkReachabilityDetails: {
            openPortRange: { begin: 22, end: 22 },
            protocol: "TCP",
            networkPath: { steps: [] },
          },
        }),
      ],
      coverage: [covered()],
    });
    const { result, calls } = await run(w, { sweep: true });
    expect(result.swept).toBe(true);
    expect(result.read_complete).toBe(true);
    expect(result.findings).toHaveLength(4);
    expect(new Set(calls.findings.map((c) => c.type))).toEqual(new Set(FINDING_TYPES));
    expect(calls.findings[0]?.from).toBe(Date.parse(SWEEP_FROM));
    const net = result.findings.find((f) => f.type === "NETWORK_REACHABILITY");
    expect(net).toMatchObject({ network_reachable: true, port_from: 22, port_to: 22, protocol: "TCP" });
    expect(result.cursor).toBe(new Date(NOW).toISOString());
  });

  it("is not swept when one type cannot finish", async () => {
    const crowded = Array.from({ length: 6 }, (_, i) =>
      finding({ id: `c${i}`, updatedAt: at("2026-09-07T12:00:00Z") }),
    );
    const { result } = await run(
      world({ findings: crowded, coverage: [covered()] }),
      { sweep: true, window_pages: 1, min_window_pages: 1 },
      { pageSize: 2 },
    );
    expect(result.swept).toBe(false);
    expect(result.read_complete).toBe(false);
    expect(result.unfinished.every((u) => u.finding_type !== undefined)).toBe(true);
    expect(result.cursor).toBeUndefined();
  });
});

describe("delegated administrator", () => {
  const w = world({
    status: [status(ACCOUNT_A), status(ACCOUNT_B), status(ADMIN)],
    findings: [
      finding({ id: "a1" }),
      finding({
        id: "b1",
        awsAccountId: ACCOUNT_B,
        findingArn: `arn:aws:inspector2:${REGION}:${ACCOUNT_B}:finding/b1`,
        resources: [
          {
            type: "AWS_ECR_CONTAINER_IMAGE",
            id: IMAGE_A,
            region: REGION,
            details: {
              awsEcrContainerImage: {
                repositoryName: "web",
                imageHash: DIGEST,
                registry: ACCOUNT_B,
                platform: "DEBIAN_12",
                inUseCount: 3,
                lastInUseAt: at("2026-09-07T00:00:00Z"),
              },
            },
          },
        ],
        packageVulnerabilityDetails: {
          vulnerabilityId: "CVE-2023-4863",
          source: "NVD",
          vulnerablePackages: [
            { name: "libwebp7", version: "1.2.4-0.2", packageManager: "OS", fixedInVersion: "1.2.4-0.2+deb12u1" },
            { name: "lodash", version: "4.17.20", packageManager: "NPM", fixedInVersion: "4.17.21" },
          ],
        },
      }),
    ],
    coverage: [
      covered(),
      covered({ accountId: ACCOUNT_B, resourceId: INSTANCE_B }),
      covered({
        accountId: ACCOUNT_B,
        resourceType: "AWS_LAMBDA_FUNCTION",
        resourceId: FUNCTION_A,
        resourceMetadata: {
          lambdaFunction: {
            runtime: "python3.12" as never,
            layers: ["arn:aws:lambda:eu-west-1:1:layer:x:1"],
            functionTags: { a: INJECTION },
          },
        },
      }),
      covered({ accountId: ACCOUNT_C, resourceId: "i-0aaaaaaaaaaaaaaaa" }),
    ],
    delegatedAdmin: { accountId: ADMIN, relationshipStatus: "ENABLED" },
  });

  it("reads what the per-account path reads, member by member", async () => {
    const delegated = await run(w, { members: [ACCOUNT_A, ACCOUNT_B] }, { account: ADMIN });
    const a = await run(viewOf(w, ACCOUNT_A), {}, { account: ACCOUNT_A });
    const b = await run(viewOf(w, ACCOUNT_B), {}, { account: ACCOUNT_B });
    const d = delegated.result;
    expect(byKey(d.findings)).toEqual(byKey([...a.result.findings, ...b.result.findings]));
    expect(byKey(d.coverage)).toEqual(byKey([...a.result.coverage, ...b.result.coverage]));
    expect(byKey(d.packages)).toEqual(byKey([...a.result.packages, ...b.result.packages]));
    expect(d.findings).toEqual([...a.result.findings, ...b.result.findings].sort((x, y) => (x.key < y.key ? -1 : 1)));
    expect(d.status.map((s) => s.account).sort()).toEqual([ACCOUNT_A, ACCOUNT_B]);
    expect(d.state).toBe("read");
    expect(d.read_complete).toBe(true);
  });

  it("records coverage per member and drops an account it was not asked about", async () => {
    const { result } = await run(w, { members: [ACCOUNT_A, ACCOUNT_B] }, { account: ADMIN });
    const accounts = new Set(result.coverage.map((c) => c.account));
    expect(accounts).toEqual(new Set([ACCOUNT_A, ACCOUNT_B]));
    expect(result.dropped.out_of_scope).toBe(1);
    expect(result.members).toEqual([ACCOUNT_A, ACCOUNT_B]);
    expect(result.status.every((s) => s.delegated_admin === ADMIN)).toBe(true);
    const fn = result.coverage.find((c) => c.resource_type === "AWS_LAMBDA_FUNCTION");
    expect(fn).toMatchObject({ account: ACCOUNT_B, lambda_runtime: "python3.12" });
    expect(fn?.lambda_layers).toEqual(["arn:aws:lambda:eu-west-1:1:layer:x:1"]);
  });

  it("carries the images-in-use fields and packages with their fixed versions", async () => {
    const { result } = await run(w, { members: [ACCOUNT_A, ACCOUNT_B] }, { account: ADMIN });
    const img = result.findings.find((f) => f.resource_type === "AWS_ECR_CONTAINER_IMAGE");
    expect(img).toMatchObject({
      in_use_count: 3,
      last_in_use_at: "2026-09-07T00:00:00.000Z",
      vuln_id: "CVE-2023-4863",
    });
    const pkgs = result.packages.filter((p) => p.resource === IMAGE_A);
    expect(
      pkgs.map((p) => `${p.purl.ecosystem}:${p.purl.distro ?? ""}:${p.purl.name}:${p.fixed_version}`).sort(),
    ).toEqual(["deb:debian-12:libwebp7:1.2.4-0.2+deb12u1", "npm::lodash:4.17.21"]);
    expect(img?.package_keys).toHaveLength(2);
  });
});

describe("suppressed findings and filters", () => {
  const w = world({
    findings: [finding({ id: "s1", status: "SUPPRESSED" }), finding({ id: "a1" })],
    coverage: [covered()],
    filters: [
      {
        arn: `arn:aws:inspector2:${REGION}:${ACCOUNT_A}:owner/${ACCOUNT_A}/filter/abc`,
        ownerId: ACCOUNT_A,
        name: INJECTION,
        description: INJECTION,
        reason: INJECTION,
        action: "SUPPRESS",
        criteria: {
          vulnerabilityId: [{ comparison: "EQUALS", value: "CVE-2024-6387" }],
          title: [{ comparison: "PREFIX", value: INJECTION }],
        },
        createdAt: at("2026-08-01T00:00:00Z"),
        updatedAt: at("2026-08-02T00:00:00Z"),
      },
    ],
  });

  it("keeps a suppressed finding visible and records the filter without following it", async () => {
    const { result, pages } = await run(w);
    expect(result.findings.map((f) => f.status).sort()).toEqual(["ACTIVE", "SUPPRESSED"]);
    expect(result.filters).toHaveLength(1);
    expect(result.filters[0]).toMatchObject({ action: "SUPPRESS", owner: ACCOUNT_A });
    // Names of the criteria that are set, never their values.
    expect(result.filters[0]?.criteria_keys).toEqual(["title", "vulnerabilityId"]);
    expect(JSON.stringify(result.filters[0]?.criteria_keys)).not.toContain("CVE-2024");
    const filterPage = pages.find((p) => p.source.api === "inspector2:ListFilters");
    expect(JSON.stringify(filterPage?.body)).not.toContain("DROP TABLE");
  });

  it("asks for suppressed findings: no status filter is ever sent", async () => {
    const { calls } = await run(w);
    expect(calls.findings.length).toBeGreaterThan(0);
    const sent = mockClient(Inspector2Client).commandCalls(ListFindingsCommand);
    for (const c of sent) expect(c.args[0].input.filterCriteria).not.toHaveProperty("findingStatus");
  });
});

describe("closed findings and lapsed coverage", () => {
  const closedAt = at("2026-09-05T00:00:00Z");
  const closed = (id: string, resource: string, extra: Partial<Parameters<typeof finding>[0]> = {}) =>
    finding({
      id,
      status: "CLOSED",
      updatedAt: closedAt,
      resources: [
        {
          type: "AWS_EC2_INSTANCE",
          id: resource,
          region: REGION,
          details: { awsEc2Instance: { platform: "AMAZON_LINUX_2023" } },
        },
      ],
      ...extra,
    });

  it("marks a close as a fix only with a later scan on active coverage", async () => {
    const w = world({
      findings: [
        closed("fixed", "i-fixed"),
        closed("lapsed", "i-lapsed"),
        closed("gone", "i-gone"),
        closed("stale", "i-stale"),
        closed("nocov", "i-nocov"),
      ],
      coverage: [
        covered({ resourceId: "i-fixed", lastScannedAt: at("2026-09-06T00:00:00Z") }),
        covered({
          resourceId: "i-lapsed",
          scanStatus: { statusCode: "INACTIVE", reason: "UNMANAGED_EC2_INSTANCE" },
          lastScannedAt: at("2026-08-01T00:00:00Z"),
        }),
        covered({ resourceId: "i-gone", scanStatus: { statusCode: "INACTIVE", reason: "RESOURCE_TERMINATED" } }),
        covered({ resourceId: "i-stale", lastScannedAt: at("2026-09-01T00:00:00Z") }),
      ],
    });
    const { result } = await run(w);
    const basis = Object.fromEntries(result.findings.map((f) => [f.resource, f.closure?.basis]));
    expect(basis).toEqual({
      "i-fixed": "rescanned",
      "i-lapsed": "lapsed",
      "i-gone": "gone",
      "i-stale": "unknown",
      "i-nocov": "unknown",
    });
    const lapsed = result.findings.find((f) => f.resource === "i-lapsed");
    expect(lapsed?.closure).toMatchObject({ scan_status: "INACTIVE", reason: "UNMANAGED_EC2_INSTANCE" });
    // An active finding carries no closure.
    const { result: r2 } = await run(world({ findings: [finding({ id: "x" })], coverage: [covered()] }));
    expect(r2.findings[0]?.closure).toBeUndefined();
  });

  it("calls a close lapsed when Inspector is off for the account", async () => {
    const w = world({
      status: [
        status(ACCOUNT_A, {
          ec2: "DISABLED",
          ecr: "DISABLED",
          lambda: "DISABLED",
          lambdaCode: "DISABLED",
          state: "ENABLED",
        }),
      ],
      findings: [closed("c", "i-x")],
      coverage: [],
    });
    // All off in scope: the read says so, and does not read findings at all.
    const { result, calls } = await run(w);
    expect(result.state).toBe("not_enabled");
    expect(calls.findings).toHaveLength(0);
    // With the account on but the resource absent from coverage, the close is unknown, not a fix.
    const { result: on } = await run(world({ findings: [closed("c", "i-x")], coverage: [] }));
    expect(on.findings[0]?.closure?.basis).toBe("unknown");
  });
});

describe("coverage and scan times", () => {
  it("records scanStatus reasons, lastScannedAt and Lambda runtime and layers; an unknown reason is OTHER", async () => {
    const w = world({
      coverage: [
        covered(),
        covered({
          resourceId: "i-nossm",
          scanStatus: { statusCode: "INACTIVE", reason: "UNMANAGED_EC2_INSTANCE" },
          lastScannedAt: undefined,
        }),
        covered({ resourceId: "i-new", scanStatus: { statusCode: "INACTIVE", reason: "SOMETHING_NEW" as never } }),
      ],
    });
    const { result, pages } = await run(w);
    const by = Object.fromEntries(result.coverage.map((c) => [c.resource, c]));
    expect(by[INSTANCE_A]).toMatchObject({
      scan_status: "ACTIVE",
      reason: "SUCCESSFUL",
      last_scanned_at: "2026-09-07T00:00:00.000Z",
    });
    expect(by["i-nossm"]).toMatchObject({ scan_status: "INACTIVE", reason: "UNMANAGED_EC2_INSTANCE" });
    expect(by["i-nossm"]?.last_scanned_at).toBeUndefined();
    expect(by["i-new"]?.reason).toBe("OTHER");
    expect(result.coverage_stats?.total).toBe(3);
    expect(result.coverage_stats?.by_reason).toMatchObject({ SUCCESSFUL: 1, UNMANAGED_EC2_INSTANCE: 1, OTHER: 1 });
    // Tags never reach a page.
    const text = JSON.stringify(pages.filter((p) => p.source.api === "inspector2:ListCoverage").map((p) => p.body));
    expect(text).not.toContain("DROP TABLE");
  });

  it("feeds the knowledge state: an unmanaged instance is 'scanner reports none', not clean", async () => {
    const w = world({
      coverage: [
        covered({ resourceId: "i-nossm", scanStatus: { statusCode: "INACTIVE", reason: "UNMANAGED_EC2_INSTANCE" } }),
        covered(),
      ],
    });
    const { result } = await run(w);
    expect(scannerRead(result, ACCOUNT_A, "i-nossm")).toMatchObject({
      source: "inspector",
      read: "complete",
      status: "UNMANAGED_EC2_INSTANCE",
    });
    expect(scannerRead(result, ACCOUNT_A, INSTANCE_A)).toEqual({
      source: "inspector",
      read: "complete",
      status: "ACTIVE",
      last_scanned_at: "2026-09-07T00:00:00.000Z",
    });
    const [k] = knowledgeStates([
      {
        resource: "i-nossm",
        kind: "instance",
        region_read: true,
        scanners: [scannerRead(result, ACCOUNT_A, "i-nossm")],
      },
    ]);
    expect(k?.state).toBe("none");
    expect(k && reasonLabel(k)).toBe("inspector_not_scanning:UNMANAGED_EC2_INSTANCE");
  });
});

describe("status, denial and an Inspector that is off", () => {
  it("records insp.status with the scan mode and the delegated administrator", async () => {
    const { result } = await run(world({ delegatedAdmin: { accountId: ADMIN, relationshipStatus: "ENABLED" } }));
    expect(result.status).toEqual([
      expect.objectContaining({
        account: ACCOUNT_A,
        state: "ENABLED",
        ec2: "ENABLED",
        lambda_code: "DISABLED",
        ec2_scan_mode: "EC2_SSM_AGENT_BASED",
        ecr_rescan: "DAYS_30",
        delegated_admin: ADMIN,
        delegated_status: "ENABLED",
      }),
    ]);
  });

  it.each([true, false])("accepts absent configuration only for a disabled account (disabled=%s)", async (disabled) => {
    const { stub } = installWorld(world({ status: [status(ACCOUNT_A, { state: disabled ? "DISABLED" : "ENABLED" })] }));
    stub.on(GetConfigurationCommand).rejects({ name: "ResourceNotFoundException" });
    const t = makeCtx({ account: ACCOUNT_A, region: REGION });
    const result = await collectInspector2(deps, t.ctx, t.sink);
    expect(result.state).toBe(disabled ? "not_enabled" : "partial");
    expect(result.read_complete).toBe(disabled);
    expect(result.receipt.status).toBe(disabled ? "OK" : "PARTIAL");
    if (disabled) expect(result.receipt.errors).toEqual([]);
  });

  it("accepts a standalone account without a delegated administrator", async () => {
    const { stub } = installWorld(world());
    stub
      .on(GetDelegatedAdminAccountCommand)
      .rejects({ name: "ValidationException", message: "The AWS account is not a member of an organization" });
    const t = makeCtx({ account: ACCOUNT_A, region: REGION });
    const result = await collectInspector2(deps, t.ctx, t.sink);
    expect(result).toMatchObject({ state: "read", read_complete: true, receipt: { status: "OK" } });
    expect(result.status[0]?.delegated_admin).toBeUndefined();
  });

  it.each([GetDelegatedAdminAccountCommand, GetConfigurationCommand])(
    "keeps denied Inspector settings incomplete (%s)",
    async (command) => {
      const { stub } = installWorld(world());
      stub.on(command).rejects(accessDenied());
      const t = makeCtx({ account: ACCOUNT_A, region: REGION });
      const result = await collectInspector2(deps, t.ctx, t.sink);
      expect(result).toMatchObject({ state: "denied", read_complete: false, receipt: { reason: "AccessDenied" } });
    },
  );

  it("reads off when every resource type is disabled, and the scanner answer is 'off'", async () => {
    const w = world({
      status: [status(ACCOUNT_A, { state: "DISABLED", ec2: "DISABLED", ecr: "DISABLED", lambda: "DISABLED" })],
    });
    const { result } = await run(w);
    expect(result.state).toBe("not_enabled");
    expect(result.read_complete).toBe(true);
    expect(scannerRead(result, ACCOUNT_A, INSTANCE_A)).toEqual({ source: "inspector", read: "off" });
    expect(result.status[0]?.state).toBe("DISABLED");
  });

  it("reads denied when ListFindings is refused, naming the action the role lacks", async () => {
    const installed = installWorld(world({ coverage: [covered()] }));
    installed.stub.on(ListFindingsCommand).rejects(accessDenied());
    const t = makeCtx({ account: ACCOUNT_A, region: REGION });
    const result = await collectInspector2(deps, t.ctx, t.sink, { cursor: "2026-09-01T00:00:00.000Z" });
    expect(result.state).toBe("denied");
    expect(result.read_complete).toBe(false);
    expect(result.cursor).toBe("2026-09-01T00:00:00.000Z");
    expect(scannerRead(result, ACCOUNT_A, INSTANCE_A)).toEqual({ source: "inspector", read: "denied" });
    const receipt = CollectorReceipt.parse(result.receipt);
    expect(receipt.reason).toBe("AccessDenied");
    expect(receipt.expected_actions_denied).toContain("inspector2:ListFindings");
  });

  it("refuses the global scope", async () => {
    installWorld(world());
    const t = makeCtx({ account: ACCOUNT_A, region: "global" });
    await expect(collectInspector2(deps, t.ctx, t.sink)).rejects.toThrow(TypeError);
  });
});

describe("what leaves the collector", () => {
  const w = world({
    findings: [finding({ id: "a1" })],
    coverage: [covered()],
    filters: [],
  });

  it("drops free text and tags from every streamed page and keeps the pages valid evidence sources", async () => {
    const { pages, result } = await run(w);
    expect(pages.length).toBeGreaterThan(3);
    const text = JSON.stringify(pages.map((p) => p.body));
    expect(text).not.toContain("DROP TABLE");
    expect(text).not.toContain("example.invalid");
    for (const p of pages) {
      expect(p.collector).toBe("inspector2");
      expect(EvidenceSource.safeParse(p.source).success).toBe(true);
    }
    expect(JSON.stringify(result)).not.toContain("DROP TABLE");
  });

  it("builds sw.package records with a fixed version from the platform's distro, rpm epoch and release", async () => {
    const { result } = await run(w);
    expect(result.packages).toHaveLength(1);
    const p = result.packages[0];
    expect(p).toMatchObject({
      resource: INSTANCE_A,
      purl: { ecosystem: "rpm", distro: "amzn-2023", name: "openssh", version: "9.3p1-1.amzn2023.0.2" },
      fixed_version: "0:9.3p1-1.amzn2023.0.5",
      source: "inspector",
      reported_by: "scanner",
    });
    const f = result.findings[0];
    expect(f).toMatchObject({
      vuln_id: "CVE-2024-6387",
      exploit_available: "YES",
      fix_available: "YES",
      epss: 0.31,
      network_reachable: false,
      resource: INSTANCE_A,
      resource_type: "AWS_EC2_INSTANCE",
    });
  });

  it("normalises every kind through KIND_SPECS with third-party text as hashes", async () => {
    const hostile = world({
      findings: [
        finding({
          id: "h1",
          packageVulnerabilityDetails: {
            vulnerabilityId: INJECTION,
            source: "NVD",
            vulnerablePackages: [{ name: INJECTION, version: "1.0", packageManager: "NPM", fixedInVersion: "2.0‮" }],
          },
        }),
      ],
      coverage: [covered()],
      filters: [
        {
          arn: `arn:aws:inspector2:${REGION}:${ACCOUNT_A}:owner/${ACCOUNT_A}/filter/abc`,
          ownerId: ACCOUNT_A,
          name: INJECTION,
          action: "NONE",
          criteria: {},
          createdAt: at("2026-08-01T00:00:00Z"),
          updatedAt: at("2026-08-02T00:00:00Z"),
        },
      ],
    });
    const { result } = await run(hostile);
    const keyed = keyedHasher();
    const ctx: NormaliseContext = {
      run_id: RUN_ID,
      account: RUN_ACCOUNT,
      region: NORM_REGION,
      observed_at: T0,
      source: { api: "inspector2:ListFindings", page: 1, response_sha256: sha256Hex("p") },
      keyed,
      handles: new HandleTable({ rng: seededRng(3) }),
    };
    const items = inspectorRawItems(result);
    expect(new Set(items.map((i) => i.kind))).toEqual(
      new Set(["insp.status", "insp.coverage", "insp.filter", "insp.finding", "sw.package"]),
    );
    for (const { kind, raw } of items) {
      const r = normaliseEvidence(kind, raw, ctx);
      expect(r.ok, `${kind}: ${r.ok ? "" : r.detail}`).toBe(true);
      if (!r.ok) continue;
      const text = JSON.stringify(r.record.material) + JSON.stringify(r.record.volatile);
      expect(text).not.toContain("DROP");
      expect(text).not.toContain("{{");
    }
    // The hostile vulnerability id failed the grammar, so the finding has none.
    expect(result.findings[0]?.vuln_id).toBeUndefined();
  });
});

describe("where a language package is installed", () => {
  const DIST = "/usr/lib/python3/dist-packages/urllib3";
  const VENV = "/srv/app/.venv/lib/python3.12/site-packages/urllib3";
  type Installed = {
    name?: string;
    version?: string;
    packageManager?: string;
    filePath?: string;
    fixedInVersion?: string;
  };
  const found = (id: string, ...packages: Installed[]) =>
    finding({
      id,
      packageVulnerabilityDetails: {
        vulnerabilityId: "CVE-2023-43804",
        source: "NVD",
        vulnerablePackages: packages.map((p) => ({
          name: "urllib3",
          version: "1.26.5",
          packageManager: "PYTHONPKG" as const,
          ...p,
        })) as never,
      },
    });
  const paths = async (
    findings: ReturnType<typeof finding>[],
    opts: Parameters<typeof run>[1] = {},
    env: Parameters<typeof run>[2] = {},
  ) => (await run(world({ findings, coverage: [covered()] }), opts, env)).result.packages.map((p) => p.path);

  it("is kept when a distro installs that directory, for Python, Ruby, npm and Maven", async () => {
    expect(await paths([found("a", { filePath: `${DIST}/../urllib3//__init__.py` })])).toEqual([`${DIST}/__init__.py`]);
    const others: [string, string][] = [
      ["GEMSPEC", "/usr/share/rubygems-integration/all/specifications/rack.gemspec"],
      ["NODEPKG", "/usr/share/nodejs/semver/package.json"],
      ["JAR", "/usr/share/java/commons-io.jar"],
    ];
    for (const [packageManager, filePath] of others) {
      const name = packageManager === "JAR" ? "commons-io:commons-io" : "semver";
      expect(await paths([found("a", { packageManager, filePath, name })]), packageManager).toEqual([filePath]);
    }
  });

  it("is left out for a Go program in /usr/bin, a virtualenv and a finding with no path", async () => {
    const go = found("a", { packageManager: "GOBINARY", name: "golang.org/x/net", filePath: "/usr/bin/app" });
    expect(await paths([go])).toEqual([undefined]);
    expect(await paths([found("a", { filePath: VENV })])).toEqual([undefined]);
    expect(await paths([found("a", {})])).toEqual([undefined]);
  });

  it("is left out when the same version is also installed anywhere else, whichever finding says so", async () => {
    const distro = found("a", { filePath: DIST });
    expect(await paths([found("a", { filePath: DIST }, { filePath: VENV })])).toEqual([undefined]);
    for (const elsewhere of [{ filePath: VENV }, {}]) {
      const two = [distro, found("b", { ...elsewhere, fixedInVersion: "1.26.17" })];
      expect(await paths(two)).toEqual([undefined, undefined]);
      expect(await paths([...two].reverse())).toEqual([undefined, undefined]);
    }
    // Another version elsewhere is another package.
    const other = await paths([distro, found("b", { filePath: VENV, version: "2.0.0" })]);
    expect(other.filter((p) => p !== undefined)).toEqual([DIST]);
  });

  it("is left out of a read that did not see every finding", async () => {
    const distro = found("a", { filePath: DIST });
    expect(await paths([distro], { sweep: true })).toEqual([DIST]);
    expect(await paths([distro], { cursor: "2026-09-01T00:00:00Z" })).toEqual([undefined]);
    const crowd = Array.from({ length: 6 }, (_, i) =>
      finding({
        id: `c${i}`,
        updatedAt: at("2026-09-07T12:00:00Z"),
        packageVulnerabilityDetails: distro.packageVulnerabilityDetails,
      }),
    );
    const { result } = await run(
      world({ findings: crowd, coverage: [covered()] }),
      { window_pages: 1, min_window_pages: 1 },
      { pageSize: 2 },
    );
    expect(result.read_complete).toBe(false);
    expect(result.packages.filter((p) => p.path !== undefined)).toEqual([]);
  });
});

describe("pure helpers", () => {
  it("accepts vulnerability ids by a code-unit grammar and nothing else", () => {
    for (const ok of ["CVE-2024-6387", "GHSA-7rjr-3q55-vv33", "ALAS2-2024-2551", "RHSA-2024-1234", "GO-2023-1234"])
      expect(vulnIdOf(ok)).toBe(ok);
    for (const bad of [
      "",
      "CVE",
      "2024-1",
      "CVE--2024",
      "CVE-2024-",
      "CVE 2024",
      "CVE-2024\n",
      "A".repeat(49),
      "CVE-‮1",
      INJECTION,
    ])
      expect(vulnIdOf(bad)).toBeUndefined();
  });

  it("maps Inspector platforms to an ecosystem and the distro token used by the vulnerability join", () => {
    expect(platformEcosystem("UBUNTU_20_04")).toEqual({ ecosystem: "deb", distro: "ubuntu-20.04" });
    expect(platformEcosystem("AMAZON_LINUX_2")).toEqual({ ecosystem: "rpm", distro: "amzn-2" });
    expect(platformEcosystem("ALPINE_3_16")).toEqual({ ecosystem: "apk", distro: "alpine-3.16" });
    expect(platformEcosystem("WINDOWS_SERVER_2019")).toEqual({ ecosystem: "windows" });
    expect(platformEcosystem("PLAN9_1")).toBeNull();
    expect(platformEcosystem(undefined)).toBeNull();
    expect(platformEcosystem("UBUNTU_20-04; rm")).toBeNull();
  });

  it("skips an OS package whose platform is unknown and counts it, never guessing an ecosystem", async () => {
    const f = finding({
      id: "u1",
      resources: [
        {
          type: "AWS_EC2_INSTANCE",
          id: INSTANCE_A,
          region: REGION,
          details: { awsEc2Instance: { platform: "PLAN9_1" } },
        },
      ],
    });
    const { result } = await run(world({ findings: [f], coverage: [covered()] }));
    expect(result.packages).toEqual([]);
    expect(result.dropped.skipped_package).toBe(1);
    expect(result.findings).toHaveLength(1);
  });
});

it("H2 carries published Lambda exploit evidence on the same version ARN as its package", () => {
  const root = FUNCTION_A;
  const version = "7";
  const built = findingRaw(
    finding({
      id: "qualified-function",
      awsAccountId: ACCOUNT_A,
      exploitAvailable: "YES",
      resources: [
        {
          type: "AWS_LAMBDA_FUNCTION",
          id: root,
          region: REGION,
          details: {
            awsLambdaFunction: {
              functionName: "billing",
              runtime: "NODEJS_18_X",
              codeSha256: "fixture",
              version,
              executionRoleArn: `arn:aws:iam::${ACCOUNT_A}:role/billing`,
              lastModifiedAt: new Date(NOW),
            },
          },
        },
      ],
      packageVulnerabilityDetails: {
        vulnerabilityId: "CVE-2026-3003",
        source: "NVD",
        vulnerablePackages: [{ name: "left-pad", version: "1.3.0", packageManager: "NPM" }],
      },
    }),
    { byResource: new Map(), status: new Map() },
    new Date(NOW).toISOString(),
  );
  expect(built?.finding).toMatchObject({ resource: `${root}:${version}`, exploit_available: "YES" });
  expect(built?.packages[0]).toMatchObject({ resource: `${root}:${version}` });
});
