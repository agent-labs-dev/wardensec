import { globSync, readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { answer, CONSOLE, EDGE_STACK_ID, estate, SIGNER } from "../install/__fixtures__/estate.js";
import { LIMITS } from "../install/checks/index.js";
import { r01Address } from "../install/checks/r01-address.js";
import * as endpoint from "../install/console-alias.js";
import { PUBLIC_RESOLVERS } from "../install/dns.js";
import { fakeAws } from "../launch/__fixtures__/aws.js";
import { recordedSetupResumeCommand } from "../release/command.js";
import { changedAliasFields } from "./__fixtures__/alias-changes.js";
import type { Act } from "./act.js";
import { rowsPublicDns } from "./doh.js";
import { MAX_DNS_WAIT_MS, verifyConsoleAlias } from "./edge-alias.js";
import { collectStepErrors } from "./go-output.js";
import { verifySentence } from "./verify.js";

const defaultTarget = "wardensec-abcd2345-e1-234.us-east-1.elb.amazonaws.com";
const targetZone = "ZALB";
function scenario(
  options: {
    after?: number;
    signerAfter?: number;
    signerTarget?: string;
    signerStatus?: string;
    minimum?: number;
    status?: string;
    stackStatus?: string;
    stale?: string[];
    targetName?: string;
    aliasZone?: string;
    wrongAddress?: boolean;
    aliasTarget?: string;
    change?: object;
    health?: boolean;
    targetTtl?: number;
    consoleTtl?: number;
    blocked?: boolean;
  } = {},
) {
  const e = estate({ edge: { parameters: { WhereDnsLives: "route53-here" } } });
  const target = options.targetName ?? defaultTarget;
  const arn = e.deps.settings.albArn;
  const zone = e.ctx.stack.parameters.ZoneId;
  const aws = fakeAws({
    "cloudformation:DescribeStacks": () => ({
      Stacks: [{ StackId: EDGE_STACK_ID, StackStatus: options.stackStatus ?? "CREATE_COMPLETE" }],
    }),
    "cloudformation:DescribeStackResources": (i) => {
      const signer = i.LogicalResourceId === "SignerAddress";
      expect(i).toEqual({ StackName: EDGE_STACK_ID, LogicalResourceId: signer ? "SignerAddress" : "ConsoleAddress" });
      return {
        StackResources: [
          {
            LogicalResourceId: i.LogicalResourceId,
            ResourceType: "AWS::Route53::RecordSet",
            PhysicalResourceId: signer ? SIGNER : CONSOLE,
            ResourceStatus: (signer ? options.signerStatus : options.status) ?? "CREATE_COMPLETE",
          },
        ],
      };
    },
    "elasticloadbalancing:DescribeLoadBalancers": (i) => {
      expect(i.LoadBalancerArns).toEqual([arn]);
      return { LoadBalancers: [{ LoadBalancerArn: arn, DNSName: target, CanonicalHostedZoneId: targetZone }] };
    },
    "route53:GetHostedZone": () => ({ HostedZone: { Name: "example.com." } }),
    "route53:ListResourceRecordSets": (i) => {
      expect(i.HostedZoneId).toBe(zone);
      if (i.StartRecordType === "SOA")
        return {
          ResourceRecordSets: [
            {
              Type: "SOA",
              Name: "example.com.",
              TTL: 3600,
              ResourceRecords: [{ Value: `ns.example.com. dns.example.com. 1 2 3 4 ${options.minimum ?? 20}` }],
            },
          ],
        };
      expect([CONSOLE, SIGNER]).toContain(i.StartRecordName);
      return {
        ResourceRecordSets: [
          {
            Name: `${i.StartRecordName}.`,
            Type: "A",
            AliasTarget: {
              DNSName: (i.StartRecordName === SIGNER ? options.signerTarget : options.aliasTarget) ?? target,
              HostedZoneId: options.aliasZone ?? targetZone,
              EvaluateTargetHealth: options.health ?? false,
            },
            ...options.change,
          },
        ],
      };
    },
  });
  let elapsed = 0;
  const sleeps: number[] = [];
  const checks: number[] = [];
  let reads = 0;
  let signerReads = 0;
  e.ctx.dns.query = (name, _type, server) => {
    if (options.stale) return Promise.resolve(answer(name === target ? ["192.0.2.1"] : options.stale));
    if (server === "1.1.1.1") return Promise.resolve(answer([], "TIMEOUT"));
    if (name === target) return Promise.resolve({ ...answer(["192.0.2.1"]), ttl: options.targetTtl ?? 60 });
    if (name === SIGNER)
      return Promise.resolve(answer(++signerReads >= (options.signerAfter ?? 1) ? ["192.0.2.1"] : []));
    expect(name).toBe(CONSOLE);
    ++reads;
    return Promise.resolve({
      ...(reads >= (options.after ?? 1) ? answer([options.wrongAddress ? "192.0.2.2" : "192.0.2.1"]) : answer([])),
      ttl: options.consoleTtl ?? 0,
    });
  };
  const queries: string[] = [];
  if (options.blocked) {
    e.ctx.dns = rowsPublicDns(
      {
        query: (_name, _type, server) => {
          queries.push(server);
          return Promise.resolve(answer([], "TIMEOUT"));
        },
      },
      (url) => {
        queries.push(url);
        return Promise.resolve({ status: 504, headers: {}, body: Buffer.alloc(0) });
      },
    );
  }
  e.deps.verifyConsoleAlias = (ctx) =>
    verifyConsoleAlias(
      aws.aws,
      ctx,
      arn,
      true,
      () => elapsed,
      (ms) => {
        expect(checks[sleeps.length]).toBe(ms);
        sleeps.push(ms);
        elapsed += ms;
        return Promise.resolve();
      },
      (ms) => {
        checks.push(ms);
        return Promise.resolve();
      },
    );
  return { run: () => r01Address(e.deps).run(e.ctx), queries, sleeps, reads: () => reads };
}

describe("setup verifies the console alias before it checks public propagation", () => {
  it.each([...changedAliasFields, { Name: "other.example.com." }])(
    "refuses every changed alias property %j",
    async (change) => {
      expect((await scenario({ change }).run()).status).toBe("problem");
    },
  );
  it("keeps polling when only the console alias is visible", async () => {
    const s = scenario({ signerAfter: 3 });
    const result = await s.run();
    expect(result.status).toBe("done");
    expect(s.sleeps).toEqual([1000, 2000]);
    expect(result.evidence.some((item) => item.value.includes("SignerAddress"))).toBe(true);
  });
  it.each([{ signerTarget: "other.example.com" }, { signerStatus: "CREATE_IN_PROGRESS" }])(
    "refuses an unproved signer before polling (%j)",
    async (options) => {
      const s = scenario(options);
      const result = await s.run();
      expect(result.status).toBe("problem");
      expect(result.summary).toContain("SignerAddress");
      expect(s.reads()).toBe(0);
    },
  );
  it("uses the endpoint alias comparison for verification", async () => {
    const match = vi.spyOn(endpoint, "matchesEndpointAlias").mockReturnValue(false);
    try {
      expect((await scenario().run()).status).toBe("problem");
    } finally {
      match.mockRestore();
    }
  });
  it.each([
    [1, 1, 90000],
    [1, 240, 270000],
    [300, 1, 330000],
    [1, 3600, MAX_DNS_WAIT_MS],
  ])("uses the ALB floor and both record TTLs (%i, %i)", async (targetTtl, consoleTtl, ms) => {
    const s = scenario({ minimum: 1, targetTtl, consoleTtl, wrongAddress: true });
    expect((await s.run()).status).toBe("waiting");
    expect(s.sleeps.reduce((sum, n) => sum + n, 0)).toBe(ms);
  });
  it("accepts the first resolver with the load balancer's addresses after negative answers expire", async () => {
    const s = scenario({ after: 4 });
    const r = await s.run();
    expect(r.status).toBe("done");
    expect(s.sleeps).toEqual([1000, 2000, 4000]);
    expect(r.evidence[0]?.value).toContain("ListResourceRecordSets");
    expect(r.evidence[0]?.value).toContain("8.8.8.8");
  });
  it("reports the empty cached answer and timeout when neither resolver returns the alias by the deadline", async () => {
    const s = scenario({ after: Infinity, minimum: 900 });
    const result = await s.run();
    expect(result.status).toBe("waiting");
    const screen = Array<string>(40).fill("earlier message");
    collectStepErrors(screen, `A10 is not finished yet — R1 is still waiting: ${result.summary}`);
    expect(screen.at(-1)).toContain(result.summary);
    expect(result.summary).toContain("1.1.1.1: TIMEOUT");
    expect(result.summary).toContain("20 minutes");
    expect(result.summary).toContain("setup container");
    expect(result.summary).toContain("UDP port 53");
    expect(result.summary).toContain("HTTPS");
    expect(result.summary).toContain("cloudflare-dns.com");
    expect(result.summary).toContain("dns.google");
    expect(result.summary).toContain(`\`${recordedSetupResumeCommand()}\``);
    expect(result.fix?.copy).toBe(recordedSetupResumeCommand());
    expect(result.summary).toContain("8.8.8.8: NOERROR (no address)");
    const displayed = verifySentence({ id: "A10", verifiedBy: "R1" } as Act, { verdict: "pending", result });
    expect(displayed).toContain("DescribeStackResources: ConsoleAddress CREATE_COMPLETE");
    expect(displayed).toContain('"EvaluateTargetHealth":false');
    expect(displayed).toContain(defaultTarget);
    expect(displayed).toContain(targetZone);
    expect(result.summary).not.toContain("INSYNC");
    expect(Math.max(...s.sleeps)).toBe(10_000);
    expect(s.sleeps.reduce((sum, ms) => sum + ms, 0)).toBe(930000);
  });
  it("prints a pinned continuation when both UDP and HTTPS are blocked", async () => {
    const s = scenario({ minimum: 86400, blocked: true });
    const result = await s.run();
    expect([...new Set(s.queries)].sort()).toEqual(
      ["1.1.1.1", "8.8.8.8", "https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"].sort(),
    );
    expect(result.status).toBe("waiting");
    expect(s.sleeps.reduce((sum, ms) => sum + ms, 0)).toBe(MAX_DNS_WAIT_MS);
    for (const phrase of ["20 minutes", "1.1.1.1: TIMEOUT", "8.8.8.8: TIMEOUT", recordedSetupResumeCommand()])
      expect(result.summary).toContain(phrase);
  });
  it("keeps each resolver and omitted address count in the displayed summary", async () => {
    const stale = Array.from({ length: 30 }, (_, i) => `192.0.2.${10 + i}`);
    const targetName = `${"a".repeat(60)}.${"b".repeat(60)}.${"c".repeat(60)}.elb.amazonaws.com`;
    const result = await scenario({ stale, targetName }).run();
    const summary = result.summary;
    const words = verifySentence({ id: "A10", verifiedBy: "R1" } as Act, { verdict: "pending", result });
    expect(words).toContain(targetName);
    expect(words).toContain('"EvaluateTargetHealth":false');
    expect(summary.length).toBeLessThanOrEqual(LIMITS.summary);
    for (const server of PUBLIC_RESOLVERS)
      expect(summary.slice(0, LIMITS.summary)).toMatch(new RegExp(`${server}: NOERROR \\(.*?\\+\\d+ more\\)`));
  });
  it.each([
    [20, 90000],
    [100, 130000],
    [86400, MAX_DNS_WAIT_MS],
  ])("bounds stale answers from the SOA and target TTL (%i)", async (minimum, limit) => {
    const s = scenario({ minimum, wrongAddress: true });
    const r = await s.run();
    expect(r.status).toBe("waiting");
    for (const words of [
      "DescribeStackResources",
      "CREATE_COMPLETE",
      "ListResourceRecordSets",
      "1.1.1.1: TIMEOUT",
      "8.8.8.8: NOERROR",
      "192.0.2.2",
    ])
      expect(verifySentence({ id: "A10", verifiedBy: "R1" } as Act, { verdict: "pending", result: r })).toContain(
        words,
      );
    expect(s.sleeps.reduce((sum, ms) => sum + ms, 0)).toBe(limit);
  });
  it.each([
    [{ health: true }, "ListResourceRecordSets"],
    [{ stackStatus: "UPDATE_ROLLBACK_COMPLETE" }, "UPDATE_ROLLBACK_COMPLETE"],
    [{ status: "UPDATE_FAILED" }, "UPDATE_FAILED"],
    [{ aliasZone: "ZOTHER" }, "ListResourceRecordSets"],
    [{ aliasTarget: "other.elb.amazonaws.com" }, "ListResourceRecordSets"],
  ] as const)("identifies the failed proof before public reads", async (opts, why) => {
    const s = scenario(opts);
    const r = await s.run();
    expect(r.status).toBe("problem");
    expect(r.summary).toContain(why);
    expect(s.reads()).toBe(0);
  });
});

it("uses the same act and bounded row runner on stack execution and guided readback", () => {
  const rows = readFileSync(new URL("./rows.ts", import.meta.url), "utf8");
  expect(rows).toMatch(/deps.waitForAlias === true\s+\? \{\s*probeSettle:/);
  expect(rows).toContain("beforeRetry: deps.beforeDnsPoll");
  expect(rows).toContain("const PROBE_SETTLE_MS = 120_000");
  const wiring = readFileSync(new URL("./dispatch.ts", import.meta.url), "utf8");
  expect(wiring).toContain("doorExecDeps(g, deps, prepared.act.id)");
  expect(wiring).toContain("verificationRows(g, deps, verifying === ACT.frontDoor)");
  expect(wiring).toContain("walkNow({ ...deps, heldSession: shared }, g, approvedPreflight, true)");
  expect(wiring).toContain("verificationRows(g, deps, waitForAlias, preflight, folded)");
  expect(wiring).toMatch(
    /async states\(\) \{\s+const \{ walk, survey \} = await walkNow\(\{ \.\.\.deps, heldSession: shared \}, g, approvedPreflight, true\)/,
  );
});

it("covers each stack resource reader that verifies endpoint DNS records", () => {
  const readers = globSync("src/**/*.ts").filter((file) => {
    if (file.endsWith(".test.ts") || file.includes("/__fixtures__/")) return false;
    const source = readFileSync(file, "utf8");
    return (
      /(?:describeEachResource|DescribeStackResources)\(/.test(source) && source.includes('"AWS::Route53::RecordSet"')
    );
  });
  expect(readers.sort()).toEqual(["src/setup/address.ts", "src/setup/edge-alias.ts"]);
});

it("exercises the DNS summaries that render variable-length resolver answers", () => {
  const formatters = globSync("src/**/*.ts").filter((file) => {
    if (file.endsWith(".test.ts") || file.includes("/__fixtures__/")) return false;
    const source = readFileSync(file, "utf8");
    return source.includes("PUBLIC_RESOLVERS") && /answers\.map\([\s\S]{0,150}?\.join\(/.test(source);
  });
  expect(formatters.sort()).toEqual(["src/install/checks/r01-address.ts", "src/setup/edge-alias.ts"]);
});
