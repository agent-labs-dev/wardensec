import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { parse as parseYaml } from "yaml";
import { accessDenied, makeCtx, notFound } from "../collectors/aws/__fixtures__/context.js";
import { BindingObserver } from "../collectors/k8s/targetgroupbindings.js";
import type { LifecycleOutput } from "../diff/lifecycle.js";
import { CHART_NAMESPACE, ConsoleConfig, type ConsoleEdgeConfig } from "../model/config.js";
import type { Finding } from "../model/index.js";
import { baseInput } from "../rules/__fixtures__/estate.js";
import { V025 } from "../rules/core/V-025.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import {
  type ConsoleEdgeInputs,
  edgeBindingPins,
  edgeSubnetPins,
  evaluateConsoleEdge,
  holdUnobservedEdge,
  type ReadConsoleEdgeArgs,
  readConsoleEdge,
  readSetupSecret,
  setupOpenSince,
} from "./console-edge.js";
import { checkDelegation } from "./delegation.js";

const ACCT = "123456789012";
const REGION = "eu-west-1";
const NOW = Date.parse("2026-09-08T06:00:00Z");
const DAY = 24 * 3600 * 1000;
const ALB_ARN = `arn:aws:elasticloadbalancing:${REGION}:${ACCT}:loadbalancer/app/wardensec-example-dev/0123456789abcdef`;
const TG_CON = `arn:aws:elasticloadbalancing:${REGION}:${ACCT}:targetgroup/wardensec-example-dev-con/0123456789abcdef`;
const TG_SIG = `arn:aws:elasticloadbalancing:${REGION}:${ACCT}:targetgroup/wardensec-example-dev-sig/fedcba9876543210`;
const NS = ["ns-1.awsdns-01.org", "ns-2.awsdns-02.com", "ns-3.awsdns-03.co.uk", "ns-4.awsdns-04.net"];
const SECRET = "wardensec/abcdefgh/bootstrap-operator";
const ZONE = "wardensec.example.com";
const HOST = `console.${ZONE}`;

function edgeConsole(edge: Partial<ConsoleEdgeConfig> = {}): ConsoleConfig {
  return ConsoleConfig.parse({
    hostname: HOST,
    edge: {
      alb_arn: ALB_ARN,
      zone: ZONE,
      zone_name_servers: NS,
      edge_subnet_cidrs: ["10.0.192.0/26", "10.0.192.64/26"],
      setup_secret_name: SECRET,
      tg_console_arn: TG_CON,
      tg_signer_arn: TG_SIG,
      ...edge,
    },
  });
}

// Cloudflare Access is deleted; a console with no edge keys at all stands in for it here.
const CLOUDFLARE = ConsoleConfig.parse({});
const ALB_NO_KEYS = ConsoleConfig.parse({ provider: "alb-cognito" });

function clean(over: Partial<ConsoleEdgeInputs> = {}): ConsoleEdgeInputs {
  return {
    console: edgeConsole(),
    hub_account: ACCT,
    home_region: REGION,
    cluster: { account: ACCT, name: "example-cluster" },
    bindings: { status: "complete", bound: 2, defects: [] },
    ec2_pins: { [`${ACCT}/${REGION}`]: { edge: { status: "complete", subnets: 2, enis: 2, foreign: [] } } },
    reads: { delegation: { status: "answered", servers: [...NS] }, setup: { status: "closed" }, receipts: [] },
    now: NOW,
    ...over,
  };
}

function spies() {
  const lookup = vi.fn(async (_zone: string) => ({ status: "answered" as const, servers: [...NS] }));
  const describeSecret = vi.fn(async (_input: { SecretId: string }) => ({ CreatedDate: new Date(NOW - 3 * DAY) }));
  const setupReads = vi.fn((_account: string, region: string) => ({
    ctx: makeCtx({ region }).ctx,
    reads: { describeSecret },
  }));
  return { lookup, describeSecret, setupReads };
}

const argsOf = (console: ConsoleConfig, s: ReturnType<typeof spies>): ReadConsoleEdgeArgs => ({
  console,
  hub_account: ACCT,
  home_region: REGION,
  lookupDelegation: s.lookup,
  setupReads: s.setupReads,
});

describe("console edge checks: active only for alb-cognito with the check's keys set", () => {
  it("no edge at all, or alb-cognito with null edge keys, reads nothing and claims nothing", async () => {
    for (const console of [CLOUDFLARE, ALB_NO_KEYS]) {
      const s = spies();
      expect(await readConsoleEdge(argsOf(console, s))).toEqual({ receipts: [] });
      expect(s.lookup).toHaveBeenCalledTimes(0);
      expect(s.setupReads).toHaveBeenCalledTimes(0);
      expect(s.describeSecret).toHaveBeenCalledTimes(0);
      expect(edgeBindingPins(console, CHART_NAMESPACE)).toBeUndefined();
      expect(edgeSubnetPins(console, ACCT, REGION)).toBeUndefined();
      const none = { ...clean({ console }), bindings: undefined, ec2_pins: {}, reads: null };
      expect(evaluateConsoleEdge(none)).toEqual({ signals: [], receipts: [], setup_open_since: null });
    }
  });

  it("asks the collectors for the pinned target groups everywhere and the edge subnets only where the load balancer is", () => {
    expect(edgeBindingPins(edgeConsole(), CHART_NAMESPACE)).toEqual({
      console_arn: TG_CON,
      signer_arn: TG_SIG,
      namespace: "wardensec",
    });
    expect(
      edgeBindingPins(edgeConsole({ tg_console_arn: null, tg_signer_arn: null }), CHART_NAMESPACE),
    ).toBeUndefined();
    expect(edgeSubnetPins(edgeConsole(), ACCT, REGION)).toEqual({
      subnet_cidrs: ["10.0.192.0/26", "10.0.192.64/26"],
      alb_eni_description: "ELB app/wardensec-example-dev/0123456789abcdef",
    });
    expect(edgeSubnetPins(edgeConsole(), ACCT, "us-west-2")).toBeUndefined();
    expect(edgeSubnetPins(edgeConsole(), "210987654321", REGION)).toBeUndefined();
  });

  it("a clean estate gives nothing but complete receipts", () => {
    const out = evaluateConsoleEdge(clean());
    expect(out.signals).toEqual([]);
    expect(out.setup_open_since).toBeNull();
    expect(out.receipts.map((r) => [r.code, r.status, r.sentence])).toEqual([
      ["CONSOLE_EDGE_BINDING", "complete", null],
      ["CONSOLE_EDGE_SUBNET", "complete", null],
      ["EDGE_DELEGATION_DRIFT", "complete", null],
      ["SETUP_PLANE_OPEN", "complete", null],
    ]);
  });
});

describe("CONSOLE_EDGE_BINDING", () => {
  const defect = { namespace_pinned: true, name_pinned: true, service_pinned: true, networking_block: false };
  it("files one critical signal per binding outside the two pinned ones, subject namespace/name", () => {
    const out = evaluateConsoleEdge(
      clean({
        bindings: {
          status: "complete",
          bound: 5,
          defects: [
            {
              ...defect,
              namespace: "default",
              name: "wardensec-signer",
              target: "signer",
              matched_by: "arn",
              namespace_pinned: false,
            },
            {
              ...defect,
              namespace: "wardensec",
              name: "wardensec-signer",
              target: "signer",
              matched_by: "arn",
              networking_block: true,
            },
            {
              ...defect,
              namespace: "wardensec",
              name: "third",
              target: "console",
              matched_by: "arn",
              name_pinned: false,
            },
          ],
        },
      }),
    );
    expect(out.signals).toEqual([
      {
        code: "CONSOLE_EDGE_BINDING",
        account: ACCT,
        cluster: "example-cluster",
        subject: "default/wardensec-signer",
        facts: { ...defect, target: "signer", matched_by: "arn", namespace_pinned: false },
      },
      {
        code: "CONSOLE_EDGE_BINDING",
        account: ACCT,
        cluster: "example-cluster",
        subject: "wardensec/wardensec-signer",
        facts: { ...defect, target: "signer", matched_by: "arn", networking_block: true },
      },
      {
        code: "CONSOLE_EDGE_BINDING",
        account: ACCT,
        cluster: "example-cluster",
        subject: "wardensec/third",
        facts: { ...defect, target: "console", matched_by: "arn", name_pinned: false },
      },
    ]);
  });

  it("an unlisted or refused list is unobserved with a sentence, never clean", () => {
    for (const over of [
      { bindings: { status: "unobserved" as const, reason: "AccessDenied", bound: 0, defects: [] } },
      { bindings: undefined },
      { cluster: null },
    ]) {
      const out = evaluateConsoleEdge(clean(over));
      expect(out.signals).toEqual([]);
      const receipt = out.receipts.find((r) => r.code === "CONSOLE_EDGE_BINDING");
      expect(receipt?.status).toBe("unobserved");
      expect(receipt?.sentence).toMatch(/^Warden could not /);
    }
  });
});

describe("CONSOLE_EDGE_SUBNET", () => {
  it("files one high signal per other interface where the load balancer lives; its own interfaces are not in the view", () => {
    const foreign = [
      { id: "eni-0b000000000000001", kind: "instance" as const, requester_managed: false },
      { id: "eni-0b000000000000002", kind: "k8s_node" as const, requester_managed: false },
      { id: "eni-0b000000000000003", kind: "lambda" as const, requester_managed: true },
      { id: "eni-0b000000000000004", kind: "vpc_endpoint" as const, requester_managed: true },
    ];
    const out = evaluateConsoleEdge(
      clean({ ec2_pins: { [`${ACCT}/${REGION}`]: { edge: { status: "complete", subnets: 2, enis: 6, foreign } } } }),
    );
    expect(out.signals.map((s) => [s.code, s.account, s.region, s.subject, s.facts?.eni_kind])).toEqual([
      ["CONSOLE_EDGE_SUBNET", ACCT, REGION, "eni-0b000000000000001", "instance"],
      ["CONSOLE_EDGE_SUBNET", ACCT, REGION, "eni-0b000000000000002", "k8s_node"],
      ["CONSOLE_EDGE_SUBNET", ACCT, REGION, "eni-0b000000000000003", "lambda"],
      ["CONSOLE_EDGE_SUBNET", ACCT, REGION, "eni-0b000000000000004", "vpc_endpoint"],
    ]);
  });

  it("carries the interface type and the instance AWS states as facts, and only those it states", () => {
    const foreign = [
      {
        id: "eni-0b000000000000001",
        kind: "instance" as const,
        requester_managed: false,
        type: "interface",
        instance: "i-0b000000000000001",
      },
      { id: "eni-0b000000000000002", kind: "other" as const, requester_managed: false },
    ];
    const out = evaluateConsoleEdge(
      clean({ ec2_pins: { [`${ACCT}/${REGION}`]: { edge: { status: "complete", subnets: 2, enis: 4, foreign } } } }),
    );
    expect(out.signals.map((s) => s.facts)).toEqual([
      { eni_kind: "instance", requester_managed: false, interface_type: "interface", instance: "i-0b000000000000001" },
      { eni_kind: "other", requester_managed: false },
    ]);
  });

  it("no ec2 read of the load balancer's scope is unobserved, and a partial read keeps what it saw", () => {
    const unread = evaluateConsoleEdge(clean({ ec2_pins: {} }));
    expect(unread.receipts.find((r) => r.code === "CONSOLE_EDGE_SUBNET")?.status).toBe("unobserved");
    const partial = evaluateConsoleEdge(
      clean({
        ec2_pins: {
          [`${ACCT}/${REGION}`]: {
            edge: {
              status: "partial",
              reason: "Throttled",
              subnets: 2,
              enis: 1,
              foreign: [{ id: "eni-0b000000000000001", kind: "instance", requester_managed: false }],
            },
          },
        },
      }),
    );
    expect(partial.signals).toHaveLength(1);
    expect(partial.receipts.find((r) => r.code === "CONSOLE_EDGE_SUBNET")).toMatchObject({
      status: "partial",
      sentence: expect.stringContaining("(Throttled)"),
    });
  });
});

describe("EDGE_DELEGATION_DRIFT", () => {
  it("a different NS set is drift; case and trailing-dot differences are not", () => {
    const answered = (servers: string[]) =>
      evaluateConsoleEdge(
        clean({ reads: { delegation: { status: "answered", servers }, setup: { status: "closed" }, receipts: [] } }),
      );
    expect(answered(NS.map((s) => `${s.toUpperCase()}.`).reverse()).signals).toEqual([]);
    const drift = answered([NS[0] as string, NS[1] as string, "ns1.attacker.example", "ns2.attacker.example"]);
    expect(drift.signals).toEqual([
      {
        code: "EDGE_DELEGATION_DRIFT",
        account: ACCT,
        subject: ZONE,
        facts: { answer: "different", expected_servers: 4, observed_servers: 4, shared_servers: 2 },
      },
    ]);
    const gone = evaluateConsoleEdge(clean({ reads: { delegation: { status: "nxdomain" }, receipts: [] } }));
    expect(gone.signals[0]?.facts).toEqual({
      answer: "nxdomain",
      expected_servers: 4,
      observed_servers: 0,
      shared_servers: 0,
    });
  });

  it("a parent that serves the console address is fine if its name servers match", () => {
    const nodata = (servers: string[]) =>
      evaluateConsoleEdge(clean({ reads: { delegation: { status: "nodata", served_by: servers }, receipts: [] } }));
    const byDesign = nodata(NS.map((n) => `${n}.`));
    expect(byDesign.signals).toEqual([]);
    expect(byDesign.receipts.find((r) => r.code === "EDGE_DELEGATION_DRIFT")).toEqual({
      code: "EDGE_DELEGATION_DRIFT",
      status: "complete",
      sentence: null,
    });
    expect(nodata(["ns1.registrar.example", "ns2.registrar.example"]).signals.map((s) => s.facts)).toEqual([
      { answer: "nodata", expected_servers: 4, observed_servers: 0, shared_servers: 0 },
    ]);
  });

  it("files drift from a positive recursive mismatch when the parent is unreachable", async () => {
    const delegation = await checkDelegation(
      {
        resolveNs: (name) => Promise.resolve(name === `${ZONE}.` ? ["ns1.other.example"] : NS),
        resolve4: () => Promise.resolve(["192.0.2.53"]),
        query: () => Promise.resolve({ rcode: "TIMEOUT", authoritative: false, answers: [], authority: [] }),
      },
      ZONE,
      NS,
      new AbortController().signal,
    );
    const out = evaluateConsoleEdge(clean({ reads: { delegation, receipts: [] } }));
    expect(out.signals).toContainEqual({
      code: "EDGE_DELEGATION_DRIFT",
      account: ACCT,
      subject: ZONE,
      facts: { answer: "different", expected_servers: 4, observed_servers: 1, shared_servers: 0 },
    });
  });

  it("a recursive match stays quiet without clearing an earlier public mismatch", () => {
    const out = evaluateConsoleEdge(clean({ reads: { delegation: { status: "recursive_match" }, receipts: [] } }));
    expect(out.signals).toEqual([]);
    expect(out.receipts.find((r) => r.code === "EDGE_DELEGATION_DRIFT")).toEqual({
      code: "EDGE_DELEGATION_DRIFT",
      status: "partial",
      sentence: null,
    });
  });

  it("a resolution failure is an unobserved receipt with a sentence: never a finding, never a pass", () => {
    const out = evaluateConsoleEdge(
      clean({
        reads: { delegation: { status: "unresolved" }, setup: { status: "closed" }, receipts: [] },
      }),
    );
    expect(out.signals).toEqual([]);
    expect(out.receipts.find((r) => r.code === "EDGE_DELEGATION_DRIFT")).toEqual({
      code: "EDGE_DELEGATION_DRIFT",
      status: "unobserved",
      sentence: `Warden could not check public DNS for ${HOST}.`,
    });
  });
});

describe("SETUP_PLANE_OPEN", () => {
  it("reads only the dates of the bootstrap secret: present, deleted, gone, refused", async () => {
    const open = spies();
    const opened = await readSetupSecret(
      makeCtx({ region: REGION }).ctx,
      { describeSecret: open.describeSecret },
      SECRET,
    );
    expect(open.describeSecret).toHaveBeenCalledWith({ SecretId: SECRET });
    expect(opened.setup).toEqual({ status: "open", created: new Date(NOW - 3 * DAY).toISOString() });
    expect(opened.receipt).toMatchObject({ collector: "secretsmanager", account: ACCT, region: REGION, status: "OK" });

    const deleted = await readSetupSecret(
      makeCtx({ region: REGION }).ctx,
      { describeSecret: async () => ({ CreatedDate: new Date(NOW - 9 * DAY), DeletedDate: new Date(NOW - DAY) }) },
      SECRET,
    );
    expect(deleted.setup).toEqual({ status: "closed" });

    const gone = await readSetupSecret(
      makeCtx({ region: REGION }).ctx,
      { describeSecret: () => Promise.reject(notFound("ResourceNotFoundException")) },
      SECRET,
    );
    expect(gone.setup).toEqual({ status: "closed" });
    expect(gone.receipt).toMatchObject({ status: "OK", errors: [] });

    const refused = await readSetupSecret(
      makeCtx({ region: REGION }).ctx,
      { describeSecret: () => Promise.reject(accessDenied()) },
      SECRET,
    );
    expect(refused.setup).toEqual({ status: "unobserved", reason: "AccessDenied" });
    expect(refused.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: ["secretsmanager:DescribeSecret"],
      errors: [{ api: "secretsmanager:DescribeSecret", code: "AccessDeniedException", count: 1 }],
    });
  });

  it("present on day 3 is info, on day 8 medium; deleted gives nothing; setup_open_since is the CreatedDate", () => {
    const at = (days: number) => {
      const created = new Date(NOW - days * DAY - 3600 * 1000).toISOString();
      const out = evaluateConsoleEdge(clean({ reads: { setup: { status: "open", created }, receipts: [] } }));
      const findings = runEngine(
        [V025],
        buildRuleCtx(RuleCtxInput.parse(baseInput({ self: { signals: out.signals } }))),
        "meta",
      ).findings.filter((f) => f.facts.code === "SETUP_PLANE_OPEN");
      return { out, created, findings };
    };
    const day3 = at(3);
    expect(day3.out.signals.find((s) => s.code === "SETUP_PLANE_OPEN")).toEqual({
      code: "SETUP_PLANE_OPEN",
      account: ACCT,
      region: REGION,
      subject: SECRET,
      facts: { days_open: 3 },
    });
    expect(day3.out.setup_open_since).toBe(day3.created);
    expect(day3.findings.map((f) => f.severity.assigned)).toEqual(["info"]);
    const day8 = at(8);
    expect(day8.findings.map((f) => f.severity.assigned)).toEqual(["medium"]);
    const closed = evaluateConsoleEdge(clean());
    expect(closed.signals).toEqual([]);
    expect(closed.setup_open_since).toBeNull();
  });

  it("AccessDenied is unobserved with its sentence and leaves setup_open_since null", async () => {
    const s = spies();
    s.describeSecret.mockRejectedValue(accessDenied());
    const reads = await readConsoleEdge(argsOf(edgeConsole(), s));
    expect(s.setupReads).toHaveBeenCalledWith(ACCT, REGION);
    expect(reads.receipts.map((r) => [r.collector, r.status, r.reason])).toEqual([
      ["secretsmanager", "FAILED", "AccessDenied"],
    ]);
    expect(setupOpenSince(reads)).toBeNull();
    const out = evaluateConsoleEdge(clean({ reads }));
    expect(out.setup_open_since).toBeNull();
    expect(out.signals.filter((x) => x.code === "SETUP_PLANE_OPEN")).toEqual([]);
    expect(out.receipts.find((r) => r.code === "SETUP_PLANE_OPEN")).toEqual({
      code: "SETUP_PLANE_OPEN",
      status: "unobserved",
      sentence: "Warden could not check whether setup is still open (AccessDenied on DescribeSecret)",
    });
  });

  it("no session for the edge's account is a failed receipt, never a closed setup", async () => {
    const s = spies();
    const reads = await readConsoleEdge({
      ...argsOf(edgeConsole({ zone: null }), s),
      setupReads: () => {
        throw new Error("no session");
      },
    });
    expect(s.lookup).toHaveBeenCalledTimes(0);
    expect(reads.setup).toEqual({ status: "unobserved", reason: "ReadFailed" });
    expect(reads.receipts[0]).toMatchObject({ collector: "secretsmanager", status: "FAILED", reason: "ReadFailed" });
  });
});

describe("holdUnobservedEdge", () => {
  const finding = (code: string, id: string): Finding =>
    ({
      finding_id: id,
      rule_id: "V-025",
      state: "RESOLVED",
      resolved_at: "2026-09-08T06:00:00Z",
      facts: { code },
    }) as unknown as Finding;
  const meta = (): LifecycleOutput => ({
    findings: [finding("EDGE_DELEGATION_DRIFT", "f/aaaaaaaaaaaa"), finding("COVERAGE_GAP", "f/bbbbbbbbbbbb")],
    closed_by_window: [],
    counts: {
      NEW: 0,
      PERSISTING: 0,
      CHANGED: 0,
      RESOLVED: 2,
      UNOBSERVED: 0,
      REOPENED: 0,
      BASELINE: 0,
      learning: 0,
      bootstrap: false,
    },
    resolved_scopes: { "f/aaaaaaaaaaaa": [], "f/bbbbbbbbbbbb": [] },
  });

  it("holds yesterday's finding of an unread check UNOBSERVED; a complete check resolves as any other", () => {
    const held = holdUnobservedEdge(meta(), [{ code: "EDGE_DELEGATION_DRIFT", status: "unobserved", sentence: "x" }]);
    expect(held.findings.map((f) => [f.facts.code, f.state, f.resolved_at])).toEqual([
      ["EDGE_DELEGATION_DRIFT", "UNOBSERVED", undefined],
      ["COVERAGE_GAP", "RESOLVED", "2026-09-08T06:00:00Z"],
    ]);
    expect(held.counts).toMatchObject({ RESOLVED: 1, UNOBSERVED: 1 });
    expect(held.resolved_scopes).toEqual({ "f/bbbbbbbbbbbb": [] });
    const kept = meta();
    expect(holdUnobservedEdge(kept, [{ code: "EDGE_DELEGATION_DRIFT", status: "complete", sentence: null }])).toBe(
      kept,
    );
  });
});

// The pins must use the chart namespace rather than the install id so the chart's own binding is
// raised on every fresh install. The pins come from the scanner's function and the binding from the chart's template,
// so either side moving off the other fails here.
describe("the chart's own binding against the scanner's pins", () => {
  it("is no defect, and the pinned namespace is the chart's, never the install id", () => {
    const tpl = readFileSync(
      new URL("../../charts/wardensec/templates/targetgroupbinding.yaml", import.meta.url),
      "utf8",
    );
    const doc = parseYaml(tpl.replace(/^\{\{-.*\}\}$/gm, "").replace(/\{\{[^}]*\}\}/g, '"x"')) as {
      metadata: { name: string; namespace: string };
      spec: Record<string, unknown>;
    };
    const pins = edgeBindingPins(edgeConsole(), CHART_NAMESPACE);
    expect(pins?.namespace).toBe(CHART_NAMESPACE);
    expect(doc.metadata.namespace).toBe(CHART_NAMESPACE);
    const seen = new BindingObserver(pins as NonNullable<typeof pins>);
    seen.observe({
      metadata: { name: doc.metadata.name, namespace: doc.metadata.namespace },
      spec: { ...doc.spec, targetGroupARN: TG_CON },
    } as Parameters<BindingObserver["observe"]>[0]);
    expect(seen.bound).toBe(1);
    expect(seen.defects).toEqual([]);
  });
});
