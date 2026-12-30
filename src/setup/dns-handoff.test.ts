import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import type { HttpRequest, Transport } from "../awslite/http.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { STACK_NAMES } from "../install/contract.js";
import { DELEGATION_TTL_SECONDS } from "../install/dns-records.js";
import { jsonAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { sdkLoader } from "./__fixtures__/sdk.js";
import { verifiedWith, withEksHosting } from "./__fixtures__/verified.js";
import { addressReader } from "./address.js";
import { Answers, answersPath, setAnswer } from "./answers.js";
import { goAccount } from "./bootstrap/__fixtures__/go-account.js";
import { bindCatalogue, CatalogueFile } from "./catalogue.js";
import { setupDispatch } from "./dispatch.js";
import {
  assertDnsAnswersMutableAfterA02,
  extractProposedDnsAnswers,
  hasDnsAnswerChange,
  readA02DnsHandoff,
  readRegionalVpcQuota,
  renderDnsHandoff,
  runGoDelegation,
} from "./dns-handoff.js";
import { buildWholePlan, goSummaryLines, runGo, wholePlanLines } from "./go.js";
import { DEFAULT_VPC_QUOTA, type PreflightFacts, preflightScreen, readPreflight } from "./preflight.js";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const NS_RECORD_LINE = /^\s+\S+\.\s+NS\s+\S+\.$/;
const ZONE = "wardensec.example.com";
const ZONE_ID = "Z0123456789ABCDEF";
const SERVERS = ["ns-1.awsdns-01.org", "ns-2.awsdns-02.com", "ns-3.awsdns-03.net", "ns-4.awsdns-04.co.uk"] as const;

const BASE_ANSWERS = Answers.parse({
  v: 2,
  region: "eu-central-1",
  zone: ZONE,
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "owner@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
});

function preflightBase(over: Partial<PreflightFacts> = {}): PreflightFacts {
  return {
    region: "eu-central-1",
    hosting: "ecs",
    caller: {
      account: "123456789012",
      arn: "arn:aws:sts::123456789012:assumed-role/Admin/you",
      partition: "aws",
    },
    clockSkewMs: 0,
    installPresent: false,
    ecsNetworkPresent: false,
    foundation: { base: false, boundaries: false, vpc: null },
    organisation: { member: false },
    lambda: { concurrencyLimit: 1000, unreserved: 900 },
    imageStore: { engine: "docker", version: "27.0.0" },
    launcher: { version: "0.5.0", min: "0.5.0" },
    licence: "valid",
    cluster: null,
    parentZoneHere: false,
    network: {
      vpcs: [
        { id: "vpc-1", cidrs: ["10.0.0.0/16"] },
        { id: "vpc-2", cidrs: ["10.1.0.0/16"] },
      ],
      vpcQuota: 5,
      eipsUsed: 1,
      regionalAmazonEips: 1,
      eipQuota: 5,
      endpointServicesHere: [],
    },
    ...over,
  };
}

function setupSourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith("__")) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...setupSourceFiles(full));
    else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) out.push(full);
  }
  return out;
}

function testCatalogue() {
  const file = CatalogueFile.parse(JSON.parse(JSON.stringify(buildCatalogue({ release: "v0.5.0" }))));
  const bound = bindCatalogue(file, { account: "123456789012", region: "eu-central-1" });
  if (!bound.ok) throw new Error(bound.lines.join("\n"));
  return bound.catalogue;
}

describe("DH1: immediate A02 NS hand-off and pre-approval disclosure", () => {
  it("release catalogue A09 needs list holds 0 steps after A02", () => {
    const catalogue = buildCatalogue({ release: "v0.5.0" });
    const a09 = catalogue.acts.find((act) => act.id === "A09");
    expect(a09).toBeDefined();
    expect(a09?.needs).toEqual(["A02"]);
    expect(a09?.purpose).toContain("A02");
  });

  it("discloses before approval that A02 assigns four NS records once and A09 verifies delegation", () => {
    const catalogue = testCatalogue();
    const plan = buildWholePlan({
      catalogue,
      answers: BASE_ANSWERS,
      hosting: "ecs",
      organizationId: "",
      capabilitiesSha256: "a".repeat(64),
      account: "123456789012",
      region: "eu-central-1",
      releaseSha256: "b".repeat(64),
      commitment: "c".repeat(64),
      typed: {},
      performed: { A02: {}, A03: {} },
      performedDerived: {},
    });
    const compact = goSummaryLines(plan).join("\n").replace(/\s+/g, " ");
    expect(compact).toContain("setup assigns four NS records");
    expect(compact).toContain(`TTL ${DELEGATION_TTL_SECONDS}s`);
    expect(compact).toContain("external DNS");
    const full = wholePlanLines(plan, { approve: "warden setup go --plan-sha x", details: true })
      .join("\n")
      .replace(/\s+/g, " ");
    expect(full).toContain("A02 assigns four name server records");
    expect(full).toContain("A09 verifies public DNS delegation");
  });

  it("ECS setup go prints 4 NS records + TTL 300 at A02 completion with deploy window closed and continues without re-asking at A09", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "elsewhere",
      protected: true,
      wholeWalk: true,
    });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      expect(plan.text).toContain("A02 assigns four name server records");
      const shaMatch = /--plan-sha ([0-9a-f]{64})/.exec(plan.text);
      expect(shaMatch?.[1]).toBeTruthy();
      const sha = shaMatch?.[1] as string;

      const a02Run = await h.run({ sha });
      expect(a02Run.code, a02Run.errors).toBe(75);
      // Screen output immediately contains the four NS records and TTL 300 from renderDnsHandoff.
      expect(a02Run.text).toContain(`Add these four NS records for ${ZONE}`);
      expect(a02Run.text).toContain(`TTL ${DELEGATION_TTL_SECONDS} seconds`);
      expect(a02Run.text).toContain("Hosted zone ID:");
      const nsLines = a02Run.text.split("\n").filter((line) => NS_RECORD_LINE.test(line));
      expect(nsLines).toHaveLength(4);
      // Every deploy-window policy attached during A02 is detached before handoff.
      const allCalls = [...h.admin.calls, ...h.estate.aws.calls];
      const attached = allCalls.filter((c) => c.action === "AttachRolePolicy").length;
      const detached = allCalls.filter((c) => c.action === "DetachRolePolicy").length;
      expect(attached).toBe(detached);

      // Run log also holds the exact delegation block.
      const logFiles = readdirSync(h.root).filter((f) => f.startsWith("run-") && f.endsWith(".log"));
      expect(logFiles.length).toBeGreaterThan(0);
      const runLog = readFileSync(join(h.root, logFiles[0] as string), "utf8");
      expect(runLog).toContain(`Add these four NS records for ${ZONE}`);
      expect(runLog.split("\n").filter((line) => NS_RECORD_LINE.test(line))).toHaveLength(4);

      // Continuing in the installer session runs A03..A11e without re-asking for NS records at A09.
      const rest = await h.run({ sha, installer: true, approvedBootstrap: true });
      expect(rest.code, rest.errors).toBe(0);
      expect(rest.text).not.toContain(`Add these four NS records for ${ZONE}`);
    } finally {
      h.restore();
    }
  });
});

describe("DH2: one DNS hand-off renderer on every pending path", () => {
  it("renderDnsHandoff emits domain, zoneId, all 4 NS records, TTL 300, and resume command", () => {
    const lines = renderDnsHandoff({
      domain: `${ZONE}.`,
      zoneId: ZONE_ID,
      nameServers: SERVERS.map((s) => `${s}.`),
      ttlSeconds: DELEGATION_TTL_SECONDS,
      resumeCommand: "warden setup go --plan-sha abc",
      context: "pending",
    });
    const text = lines.join("\n");
    expect(text).toContain(`TTL ${DELEGATION_TTL_SECONDS} seconds`);
    expect(text).toContain(`Hosted zone ID: ${ZONE_ID}`);
    expect(lines.filter((l) => NS_RECORD_LINE.test(l))).toHaveLength(4);
    for (const s of SERVERS) expect(text).toContain(`  ${ZONE}.  NS  ${s}.`);
    expect(lines.at(-1)).toBe("warden setup go --plan-sha abc");
  });

  it("DNS_DELEGATION_PENDING stop contains 4 NS lines, TTL 300, and resume command", async () => {
    const stderr: string[] = [];
    const said: string[] = [];
    let clock = 0;
    const aws: AwsCaller = {
      call: (_svc, action) => {
        if (action === "GetHostedZone") {
          return Promise.resolve({
            HostedZone: { Id: `/hostedzone/${ZONE_ID}`, Name: `${ZONE}.` },
            DelegationSet: { NameServers: [...SERVERS] },
          } as never);
        }
        return Promise.reject(new Error(`unexpected call ${action}`));
      },
    };
    const readOnly: ReadOnlyAws = {
      call: (_svc, action) => {
        if (action === "DescribeStacks") {
          return Promise.resolve({
            Stacks: [
              {
                StackId: "arn:aws:cloudformation:eu-central-1:123456789012:stack/wardensec-address/1",
                StackName: STACK_NAMES.address,
                StackStatus: "CREATE_COMPLETE",
                CreationTime: new Date("2026-12-01T00:00:00Z"),
                Parameters: [],
                Outputs: [{ OutputKey: "ZoneId", OutputValue: ZONE_ID }],
              },
            ],
          } as never);
        }
        return Promise.reject(new Error(`unexpected read ${action}`));
      },
    };
    const resume = "warden setup go --plan-sha deadbeef";
    const ok = await runGoDelegation({
      aws,
      readOnly,
      zone: ZONE,
      whereDnsLives: "elsewhere",
      readDelegation: () => Promise.resolve({ ok: false, why: "no answer yet" }),
      say: (l) => void said.push(...l),
      stderr: (s) => void stderr.push(s),
      sleep: (ms) => {
        clock += ms;
        return Promise.resolve();
      },
      now: () => clock,
      pollMs: 30_000,
      defaultWaitMs: 60_000,
      deadlineMs: null,
      resume,
    });
    expect(ok).toBe(false);
    const stopText = stderr.join("");
    expect(stopText).toContain("DNS_DELEGATION_PENDING");
    expect(stopText).not.toContain("Check the DNS records");
    const stopLines = stopText.split("\n");
    expect(stopLines.filter((l) => NS_RECORD_LINE.test(l))).toHaveLength(4);
    expect(stopText).toContain("300");
    const lastNsIdx = Math.max(...stopLines.map((l, i) => (NS_RECORD_LINE.test(l) ? i : -1)));
    const resumeIdx = stopLines.findIndex((l) => l.includes(resume));
    expect(resumeIdx).toBeGreaterThan(lastNsIdx);
  });

  it("GO_DNS_DELEGATION_PENDING in runGo renders the 4 NS records and TTL 300 via renderDnsHandoff", async () => {
    const catalogue = testCatalogue();
    const plan = buildWholePlan({
      catalogue,
      answers: BASE_ANSWERS,
      hosting: "ecs",
      organizationId: "",
      capabilitiesSha256: "a".repeat(64),
      account: "123456789012",
      region: "eu-central-1",
      releaseSha256: "b".repeat(64),
      commitment: "c".repeat(64),
      typed: {},
      performed: { A02: {}, A03: {} },
      performedDerived: {},
    });
    const failed: string[] = [];
    const done = new Map<string, "done" | "executed" | "skipped" | "pending">(
      ["A00", "A01", "A02", "A03", "A05e", "A06", "A06c", "A07", "A08"].map((id) => [id, "done"] as const),
    );
    const end = await runGo(
      {
        catalogue,
        states: () => Promise.resolve(done),
        apply: () => Promise.resolve({ code: 0 }),
        delegate: () => Promise.resolve(false),
        dnsHandoff: () => ({
          domain: ZONE,
          zoneId: ZONE_ID,
          nameServers: SERVERS,
          ttlSeconds: DELEGATION_TTL_SECONDS,
        }),
        freshLine: () => Promise.resolve("warden setup go"),
        approvedLine: "warden setup go --plan-sha abc",
        remainingMs: () => 3_600_000,
        sleep: () => Promise.resolve(),
        say: () => undefined,
        fail: (lines) => void failed.push(...lines),
      },
      plan,
      () => 0,
    );
    expect(end.state).toBe("stopped");
    const text = failed.join("\n");
    expect(text).toContain("GO_DNS_DELEGATION_PENDING");
    expect(text).toContain("300");
    expect(failed.filter((l) => NS_RECORD_LINE.test(l))).toHaveLength(4);
    expect(text).toContain("warden setup go --plan-sha abc");
  });

  it("addressReader.delegation includes renderDnsHandoff NS records and TTL when not polling", async () => {
    const aws: AwsCaller = {
      call: (_svc, action) => {
        if (action === "GetHostedZone") {
          return Promise.resolve({
            HostedZone: { Id: `/hostedzone/${ZONE_ID}`, Name: `${ZONE}.` },
            DelegationSet: { NameServers: [...SERVERS] },
          } as never);
        }
        if (action === "ListResourceRecordSets") {
          return Promise.resolve({
            ResourceRecordSets: [{ Name: `${ZONE}.`, Type: "NS", TTL: 300 }],
            IsTruncated: false,
          } as never);
        }
        return Promise.reject(new Error(`unexpected ${action}`));
      },
    };
    const reader = addressReader({
      aws,
      region: "eu-central-1",
      account: "123456789012",
      dns: {
        resolvers: [{ host: "192.0.2.53", port: 53 }],
        client: {
          query: (name, type) => {
            if (name === "aws.amazon.com" && type === "A") {
              return Promise.resolve({
                rcode: "NOERROR",
                authoritative: false,
                answers: [{ name: "aws.amazon.com", type: "A", ttl: 60, data: "192.0.2.1" }],
                authority: [],
              });
            }
            return Promise.resolve({ rcode: "NXDOMAIN", authoritative: true, answers: [], authority: [] });
          },
        },
      },
    });
    const res = await reader.delegation({ zone: ZONE, whereDnsLives: "elsewhere", zoneId: ZONE_ID });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.why.split("\n").filter((l) => NS_RECORD_LINE.test(l))).toHaveLength(4);
      expect(res.why).toContain("TTL 300 seconds");
    }
  });

  it("source-walking guard: every DNS_DELEGATION_PENDING emitter across src/setup/ calls renderDnsHandoff and never emits bare Check the DNS records", () => {
    const files = setupSourceFiles(join(ROOT, "src/setup"));
    const emitters: string[] = [];
    const offenders: string[] = [];
    const bareChecks: string[] = [];
    for (const file of files) {
      const rel = relative(ROOT, file).replaceAll("\\", "/");
      const text = readFileSync(file, "utf8");
      if (/Check the (?:DNS|NS) records/.test(text)) bareChecks.push(rel);
      const matches = [
        ...text.matchAll(/(?:formatSetupRefusal|raiseSetupRefusal)\(\s*"((?:GO_)?DNS_DELEGATION_PENDING)"/g),
      ];
      for (const m of matches) {
        const idx = m.index ?? 0;
        const window = text.slice(Math.max(0, idx - 600), Math.min(text.length, idx + 600));
        emitters.push(`${rel}:${m[1]}`);
        if (!window.includes("renderDnsHandoff(")) {
          offenders.push(`${rel}: ${m[1]} emitted without renderDnsHandoff`);
        }
      }
    }
    expect(emitters.length).toBeGreaterThanOrEqual(2);
    expect(offenders).toEqual([]);
    expect(bareChecks).toEqual([]);
  });
});

describe("DH3: preflight checks real VPC quota and A02/Defend demand", () => {
  it("refuses before approval at 5 of 5 VPCs and names A02 (wardensec-base), not A05e or posture", () => {
    const vpcs = Array.from({ length: 5 }, (_, i) => ({ id: `vpc-${i + 1}`, cidrs: [`10.${i}.0.0/16`] }));
    const screen = preflightScreen(
      preflightBase({
        network: { vpcs, vpcQuota: 5, eipsUsed: 1, regionalAmazonEips: 1, eipQuota: 5, endpointServicesHere: [] },
      }),
    );
    const row = screen.rows.find((r) => r.id === "VPC_QUOTA");
    expect(row?.status).toBe("refuse");
    expect(screen.verdict).toBe("refused");
    expect(screen.refusal).toBe("VPC_QUOTA");
    expect(row?.sentence).toContain("A02 (wardensec-base)");
    expect(row?.sentence).not.toContain("A05e");
    expect(row?.sentence).toContain("5 of 5 VPCs");
  });

  it("supports custom regional VPC quota N of N (refuses at N, ok below N) and ok when base VPC already exists", () => {
    const tenVpcs = Array.from({ length: 10 }, (_, i) => ({ id: `vpc-${i + 1}`, cidrs: [`10.${i}.0.0/16`] }));
    const fiveVpcs = tenVpcs.slice(0, 5);
    const spare = preflightScreen(
      preflightBase({
        network: {
          vpcs: fiveVpcs,
          vpcQuota: 10,
          eipsUsed: 1,
          regionalAmazonEips: 1,
          eipQuota: 5,
          endpointServicesHere: [],
        },
      }),
    );
    expect(spare.rows.find((r) => r.id === "VPC_QUOTA")?.status).toBe("ok");
    expect(spare.verdict).toBe("go");

    const full = preflightScreen(
      preflightBase({
        network: {
          vpcs: tenVpcs,
          vpcQuota: 10,
          eipsUsed: 1,
          regionalAmazonEips: 1,
          eipQuota: 5,
          endpointServicesHere: [],
        },
      }),
    );
    expect(full.rows.find((r) => r.id === "VPC_QUOTA")?.status).toBe("refuse");
    expect(full.verdict).toBe("refused");

    const existing = preflightScreen(
      preflightBase({
        foundation: { base: true, boundaries: true, vpc: "vpc-5" },
        network: {
          vpcs: fiveVpcs,
          vpcQuota: 5,
          eipsUsed: 1,
          regionalAmazonEips: 1,
          eipQuota: 5,
          endpointServicesHere: [],
        },
      }),
    );
    expect(existing.rows.find((r) => r.id === "VPC_QUOTA")?.status).toBe("ok");
    expect(existing.verdict).toBe("go");
  });

  it("counts Defend EIP and VPC demand (2 for A05e and A17)", () => {
    const fourEips = preflightScreen(
      preflightBase({
        defendLicensed: true,
        network: {
          vpcs: [{ id: "vpc-1", cidrs: ["10.0.0.0/16"] }],
          vpcQuota: 5,
          eipsUsed: 4,
          regionalAmazonEips: 4,
          eipQuota: 5,
          endpointServicesHere: [],
        },
      }),
    );
    const eipRefused = fourEips.rows.find((r) => r.id === "ECS_EIP_EXHAUSTED");
    expect(eipRefused?.status).toBe("refuse");
    expect(eipRefused?.sentence).toContain("needs 2 (A05e and A17)");
    expect(fourEips.verdict).toBe("refused");

    const threeEips = preflightScreen(
      preflightBase({
        defendLicensed: true,
        network: {
          vpcs: [{ id: "vpc-1", cidrs: ["10.0.0.0/16"] }],
          vpcQuota: 5,
          eipsUsed: 3,
          regionalAmazonEips: 3,
          eipQuota: 5,
          endpointServicesHere: [],
        },
      }),
    );
    const eipOk = threeEips.rows.find((r) => r.id === "EIP_QUOTA");
    expect(eipOk?.status).toBe("ok");
    expect(eipOk?.sentence).toContain("needs 2 (A05e and A17)");
    expect(threeEips.verdict).toBe("go");
  });

  it("reads real VPC quota via Service Quotas GetServiceQuota and falls back cleanly on AccessDenied", async () => {
    const requests: HttpRequest[] = [];
    const okTransport: Transport = (req) => {
      requests.push(req);
      return Promise.resolve(jsonAnswer({ Quota: { Value: 12 } }));
    };
    const quota = await readRegionalVpcQuota({
      region: "eu-central-1",
      credentials: () => ({ accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "secret" }),
      transport: okTransport,
    });
    expect(quota).toBe(12);
    expect(requests[0]?.headers["x-amz-target"]).toBe("ServiceQuotasV20190624.GetServiceQuota");
    expect(JSON.parse(requests[0]?.body.toString("utf8") ?? "{}")).toEqual({
      ServiceCode: "vpc",
      QuotaCode: "L-F678F1CE",
    });

    const deniedTransport: Transport = () =>
      Promise.resolve({
        status: 400,
        headers: { "x-amzn-errortype": "AccessDeniedException" },
        body: Buffer.from(JSON.stringify({ message: "denied" })),
      });
    const fallback = await readRegionalVpcQuota({
      region: "eu-central-1",
      credentials: () => ({ accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "secret" }),
      transport: deniedTransport,
    });
    expect(fallback).toBeNull();

    const screen = preflightScreen(
      preflightBase({
        network: {
          vpcs: Array.from({ length: DEFAULT_VPC_QUOTA }, (_, i) => ({
            id: `vpc-${i + 1}`,
            cidrs: [`10.${i}.0.0/16`],
          })),
          vpcQuota: fallback,
          eipsUsed: 1,
          regionalAmazonEips: 1,
          eipQuota: 5,
          endpointServicesHere: [],
        },
      }),
    );
    const row = screen.rows.find((r) => r.id === "VPC_QUOTA");
    expect(row?.status).toBe("refuse");
    expect(row?.sentence).toContain("this account's own quota was not read");
    expect(row?.sentence).toContain("A02 (wardensec-base)");
  });

  it("readPreflight wires readVpcQuota into NetworkFacts and stops ECS go before approval when full", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "elsewhere",
      protected: true,
      wholeWalk: true,
    });
    try {
      h.useVpcs(5);
      const blocked = await h.run({ tty: true });
      expect(blocked.code).toBe(65);
      expect(blocked.errors).toContain("A02 (wardensec-base)");
      expect(h.estate.stacks.size).toBe(0);
    } finally {
      h.restore();
    }

    const fakeAws = {
      call: (_svc: string, action: string) => {
        if (action === "GetCallerIdentity")
          return Promise.resolve({ Account: "123456789012", Arn: "arn:aws:sts::123456789012:assumed-role/Admin/u" });
        if (action === "DescribeStacks")
          return Promise.reject(
            new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist"),
          );
        if (action === "DescribeOrganization")
          return Promise.reject(
            new AwsCallError("organizations", "DescribeOrganization", "AWSOrganizationsNotInUseException", 400),
          );
        if (action === "ListHostedZonesByName") return Promise.resolve({ HostedZones: [] });
        if (action === "DescribeVpcs")
          return Promise.resolve({ Vpcs: [{ VpcId: "vpc-1", CidrBlockAssociationSet: [] }] });
        if (action === "DescribeAddresses") return Promise.resolve({ Addresses: [] });
        if (action === "DescribeAccountAttributes")
          return Promise.resolve({
            AccountAttributes: [{ AttributeName: "vpc-max-elastic-ips", AttributeValues: [{ AttributeValue: "5" }] }],
          });
        if (action === "DescribeResourcePolicies") return Promise.resolve({ resourcePolicies: [] });
        if (action === "GetAccountSettings")
          return Promise.resolve({ AccountLimit: { ConcurrentExecutions: 1000, UnreservedConcurrentExecutions: 900 } });
        return Promise.reject(new Error(`unexpected ${action}`));
      },
    };
    const facts = await readPreflight(fakeAws as never, {
      region: "eu-central-1",
      cluster: "",
      zone: ZONE,
      hosting: "ecs",
      readVpcQuota: () => Promise.resolve(8),
    });
    expect(facts.network?.vpcQuota).toBe(8);
  });
});

describe("DH4: refuse DNS answer mutation after A02", () => {
  const baseStackAws = (state: "present" | "absent" | "denied"): ReadOnlyAws => ({
    call: (_svc, action) => {
      if (action !== "DescribeStacks") return Promise.reject(new Error(`unexpected ${action}`));
      if (state === "absent") {
        return Promise.reject(
          new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist"),
        );
      }
      if (state === "denied") {
        return Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403));
      }
      return Promise.resolve({
        Stacks: [
          {
            StackId: "arn:aws:cloudformation:eu-central-1:123456789012:stack/wardensec-base/1",
            StackName: STACK_NAMES.base,
            StackStatus: "CREATE_COMPLETE",
            CreationTime: new Date("2026-12-01T00:00:00Z"),
            Parameters: [
              { ParameterKey: "PublicZoneName", ParameterValue: ZONE },
              { ParameterKey: "ConsoleHostname", ParameterValue: `console.${ZONE}` },
            ],
            Outputs: [{ OutputKey: "CreatedPublicZoneId", OutputValue: ZONE_ID }],
          },
        ],
      } as never);
    },
  });

  it("refuses changing domain/zone, dnsLocation/whereDnsLives, or hostedZoneId after A02 exists, and fails closed on denied read", async () => {
    for (const proposed of [
      { zone: "other.example.com" },
      { whereDnsLives: "route53-here" },
      { domain: "other.example.com" },
      { dnsLocation: "route53-here" },
      { hostedZoneId: "Z999999999999" },
    ]) {
      const res = await assertDnsAnswersMutableAfterA02({
        aws: baseStackAws("present"),
        current: BASE_ANSWERS,
        proposed,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.code).toBe("DNS_ANSWERS_LOCKED");
        const msg = res.lines.join("\n");
        expect(msg).toContain("DNS_ANSWERS_LOCKED");
        expect(msg).toContain(STACK_NAMES.base);
        expect(msg).toContain("warden uninstall");
      }
    }

    const denied = await assertDnsAnswersMutableAfterA02({
      aws: baseStackAws("denied"),
      current: BASE_ANSWERS,
      proposed: { zone: "other.example.com" },
    });
    expect(denied.ok).toBe(false);
    if (!denied.ok) expect(denied.code).toBe("DNS_ANSWERS_LOCKED");

    const beforeA02 = await assertDnsAnswersMutableAfterA02({
      aws: baseStackAws("absent"),
      current: BASE_ANSWERS,
      proposed: { zone: "other.example.com", whereDnsLives: "route53-here" },
    });
    expect(beforeA02).toEqual({ ok: true });

    const nonDns = await assertDnsAnswersMutableAfterA02({
      aws: baseStackAws("present"),
      current: BASE_ANSWERS,
      proposed: {},
    });
    expect(nonDns).toEqual({ ok: true });
    expect(hasDnsAnswerChange(BASE_ANSWERS, { zone: ZONE, whereDnsLives: "elsewhere" })).toBe(false);

    const lockedEdit = setAnswer(BASE_ANSWERS, "zone", "other.example.com", {
      dnsLocked: { stackName: STACK_NAMES.base, domain: ZONE, hostedZoneId: ZONE_ID },
    });
    expect(lockedEdit.ok).toBe(false);
    if (!lockedEdit.ok) expect(lockedEdit.message).toContain("DNS_ANSWERS_LOCKED");
  });

  it("drops at most one trailing dot from a proposed zone and never matches it to the saved one twice over", () => {
    for (const [typed, zone, changed] of [
      [ZONE, ZONE, false],
      [`${ZONE}.`, ZONE, false],
      [ZONE.toUpperCase(), ZONE, false],
      [`${ZONE}..`, `${ZONE}.`, true],
    ] as const)
      for (const proposed of [
        extractProposedDnsAnswers({ zone: typed }, []),
        extractProposedDnsAnswers({}, [{ key: "zone", value: typed }]),
        extractProposedDnsAnswers({ zone: typed }, [
          { key: "zone", value: typed },
          { key: "zone", value: typed },
        ]),
      ]) {
        expect(proposed.zone, typed).toBe(zone);
        expect(hasDnsAnswerChange(BASE_ANSWERS, proposed), typed).toBe(changed);
      }
  });

  it("proposes a malformed zone over a valid one typed before or after it, and the last of two valid ones", () => {
    const sets = (...zones: string[]) => zones.map((value) => ({ key: "zone", value }));
    for (const typed of [sets(`${ZONE}..`, ZONE), sets(ZONE, `${ZONE}..`), sets(ZONE, `${ZONE}..`, ZONE)])
      expect(extractProposedDnsAnswers({}, typed).zone).toBe(`${ZONE}.`);
    expect(extractProposedDnsAnswers({ zone: `${ZONE}..` }, sets(ZONE)).zone).toBe(`${ZONE}.`);
    expect(extractProposedDnsAnswers({ zone: ZONE }, sets(`${ZONE}..`)).zone).toBe(`${ZONE}.`);
    expect(extractProposedDnsAnswers({}, sets(`${ZONE}.`, "other.example.com.")).zone).toBe("other.example.com");
  });

  it("setup answers refuses DNS mutation after A02 on both EKS and ECS, while allowing non-DNS edits and pre-A02 DNS edits", async () => {
    const makeLoader = (baseExists: boolean) =>
      sdkLoader({
        "sts:GetCallerIdentity": () => ({
          Account: "123456789012",
          Arn: "arn:aws:sts::123456789012:assumed-role/Admin/you",
        }),
        "cloudformation:DescribeStacks": () => {
          if (!baseExists) {
            throw Object.assign(new Error(`Stack with id ${STACK_NAMES.base} does not exist`), {
              name: "ValidationError",
              $metadata: { httpStatusCode: 400 },
            });
          }
          return {
            Stacks: [
              {
                StackId: "arn:aws:cloudformation:eu-central-1:123456789012:stack/wardensec-base/1",
                StackName: STACK_NAMES.base,
                StackStatus: "CREATE_COMPLETE",
                CreationTime: new Date("2026-12-01T00:00:00Z"),
                Parameters: [{ ParameterKey: "PublicZoneName", ParameterValue: ZONE }],
                Outputs: [{ OutputKey: "CreatedPublicZoneId", OutputValue: ZONE_ID }],
              },
            ],
          };
        },
      }).loader;

    const eksReleaseDir = () => ({
      release: withEksHosting({ verified: verifiedWith({}), read: () => null }),
      bytes: { text: new Uint8Array(), json: new Uint8Array(), sigs: [], roots: [], indexes: [] },
    });

    const runAnswers = async (dir: string, args: string[], baseExists: boolean) => {
      const out: string[] = [];
      const err: string[] = [];
      const code = await setupDispatch(["setup", "answers", "--journal", dir, ...args], {
        env: { AWS_REGION: "eu-central-1" },
        now: () => Date.parse("2026-10-23T12:00:00Z"),
        stdout: (s) => void out.push(s),
        stderr: (s) => void err.push(s),
        exists: () => false,
        isTTY: false,
        loader: makeLoader(baseExists),
        releaseDir: eksReleaseDir,
      });
      return { code, out: out.join(""), err: err.join("") };
    };

    // EKS: refuse zone/whereDnsLives mutation after A02, allow non-DNS mutation, allow zone change before A02.
    const eksDir = makeTempDir("warden-dns-lock-eks-");
    writeFileSync(answersPath(eksDir), JSON.stringify(BASE_ANSWERS, null, 2));
    const eksBlockedZone = await runAnswers(eksDir, ["--set", "zone=new.example.com"], true);
    expect(eksBlockedZone.code).toBe(65);
    expect(eksBlockedZone.err).toContain("DNS_ANSWERS_LOCKED");
    expect(eksBlockedZone.err).toContain("warden uninstall");
    expect(JSON.parse(readFileSync(answersPath(eksDir), "utf8")).zone).toBe(ZONE);

    const eksBlockedWhere = await runAnswers(eksDir, ["--expert", "--set", "whereDnsLives=route53-here"], true);
    expect(eksBlockedWhere.code).toBe(65);
    expect(eksBlockedWhere.err).toContain("DNS_ANSWERS_LOCKED");

    const eksNonDns = await runAnswers(eksDir, ["--set", "stateRetentionDays=400"], true);
    expect(eksNonDns.code).toBe(0);
    expect(JSON.parse(readFileSync(answersPath(eksDir), "utf8")).stateRetentionDays).toBe("400");

    const eksBeforeA02 = await runAnswers(eksDir, ["--set", "zone=new.example.com"], false);
    expect(eksBeforeA02.code).toBe(0);
    expect(JSON.parse(readFileSync(answersPath(eksDir), "utf8")).zone).toBe("new.example.com");

    // ECS: refuse zone/whereDnsLives mutation after A02, allow non-DNS mutation, allow zone change before A02.
    const ecsDir = makeTempDir("warden-dns-lock-ecs-");
    writeFileSync(
      answersPath(ecsDir),
      JSON.stringify({
        v: 3,
        hosting: "ecs",
        region: "eu-central-1",
        zone: ZONE,
        whereDnsLives: "elsewhere",
        firstOperatorEmail: "owner@example.com",
        stateRetentionDays: "30",
        watchScope: "this-account",
      }),
    );
    const ecsBlocked = await runAnswers(ecsDir, ["--hosting", "ecs", "--set", "zone=new.example.com"], true);
    expect(ecsBlocked.code).toBe(65);
    expect(ecsBlocked.err).toContain("DNS_ANSWERS_LOCKED");
    expect(JSON.parse(readFileSync(answersPath(ecsDir), "utf8")).zone).toBe(ZONE);

    const ecsNonDns = await runAnswers(ecsDir, ["--hosting", "ecs", "--set", "stateRetentionDays=400"], true);
    expect(ecsNonDns.code).toBe(0);
    expect(JSON.parse(readFileSync(answersPath(ecsDir), "utf8")).stateRetentionDays).toBe("400");

    const ecsBeforeA02 = await runAnswers(ecsDir, ["--hosting", "ecs", "--set", "zone=new.example.com"], false);
    expect(ecsBeforeA02.code).toBe(0);
    for (const dir of [eksDir, ecsDir]) {
      const file = answersPath(dir);
      const prior = JSON.parse(readFileSync(file, "utf8"));
      const oversized = JSON.stringify({ ...prior, zone: `${"x".repeat(46)}.example.com` });
      for (const args of [
        ["--set", "zone=new.example.com"],
        ["--zone", "new.example.com"],
      ]) {
        writeFileSync(file, oversized);
        expect((await runAnswers(dir, args, true)).err).toContain("DNS_ANSWERS_LOCKED");
        expect(readFileSync(file, "utf8")).toBe(oversized);
        const repaired = await runAnswers(dir, args, false);
        expect(repaired.code, repaired.err).toBe(0);
        expect(JSON.parse(readFileSync(file, "utf8"))).toEqual(prior);
      }
    }
    expect(JSON.parse(readFileSync(answersPath(ecsDir), "utf8")).zone).toBe("new.example.com");
  });
});

describe("One failure at every step: never fabricate NS records on GetHostedZone failure", () => {
  it.each([
    ["denied", new AwsCallError("route53", "GetHostedZone", "AccessDenied", 403)],
    ["throttled", new AwsCallError("route53", "GetHostedZone", "Throttling", 429)],
  ])("readA02DnsHandoff when GetHostedZone is %s never fabricates NS records", async (_label, err) => {
    const aws: AwsCaller = {
      call: vi.fn(() => Promise.reject(err)),
    };
    const res = await readA02DnsHandoff({ aws, domain: ZONE, zoneId: ZONE_ID });
    expect(res.ok).toBe(false);
    expect(res.nameServers).toBeNull();
    const text = res.lines.join("\n");
    expect(text).toContain("could not be read");
    expect(text).toContain(err.code);
    expect(res.lines.filter((l) => NS_RECORD_LINE.test(l))).toHaveLength(0);
  });

  it("readA02DnsHandoff refuses incomplete NS set without fabricating missing records", async () => {
    const aws: AwsCaller = {
      call: () =>
        Promise.resolve({
          HostedZone: { Id: `/hostedzone/${ZONE_ID}`, Name: `${ZONE}.` },
          DelegationSet: { NameServers: SERVERS.slice(0, 2) },
        } as never),
    };
    const res = await readA02DnsHandoff({ aws, domain: ZONE, zoneId: ZONE_ID });
    expect(res.ok).toBe(false);
    expect(res.nameServers).toBeNull();
    expect(res.lines.filter((l) => NS_RECORD_LINE.test(l))).toHaveLength(0);
  });
});
