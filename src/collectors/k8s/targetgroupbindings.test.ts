import { describe, expect, it } from "vitest";
import { CollectorReceipt } from "../../model/index.js";
import { type FakeTransport, meta, policy, referenceCluster, SCOPE } from "./__fixtures__/cluster.js";
import { collectK8s, type K8sCollectorOptions, type K8sItem } from "./index.js";
import { edgeBindingSubject, TGB_API, TGB_PATH } from "./targetgroupbindings.js";

const tg = (name: string, id: string) =>
  `arn:aws:elasticloadbalancing:us-east-1:${SCOPE.account}:targetgroup/${name}/${id}`;
const CONSOLE_TG = tg("wardensec-example-dev-con", "0123456789abcdef");
const SIGNER_TG = tg("wardensec-example-dev-sig", "fedcba9876543210");
const OTHER_TG = tg("k8s-default-app-0a1b2c3d4e", "00112233aabbccdd");
const PINS = { console_arn: CONSOLE_TG, signer_arn: SIGNER_TG, namespace: "wardensec-console" };

function binding(name: string, namespace: string, spec: Record<string, unknown>): Record<string, unknown> {
  return {
    apiVersion: "elbv2.k8s.aws/v1beta1",
    kind: "TargetGroupBinding",
    metadata: meta(name, namespace),
    spec: { targetType: "ip", ...spec },
  };
}

// as rendered: one binding per target group, named for its Service, port 8080, no networking block.
const pinned = (target: "console" | "signer", extra: Record<string, unknown> = {}) =>
  binding(`wardensec-${target}`, "wardensec-console", {
    targetGroupARN: target === "console" ? CONSOLE_TG : SIGNER_TG,
    serviceRef: { name: `wardensec-${target}`, port: 8080 },
    ...extra,
  });

function servingElbv2(t: FakeTransport = referenceCluster()): FakeTransport {
  const served = (t.discovery as { groups: unknown[] }).groups;
  t.discovery = {
    groups: [
      ...served,
      { name: "elbv2.k8s.aws", versions: [{ version: "v1beta1" }], preferredVersion: { version: "v1beta1" } },
    ],
  };
  return t;
}

async function run(transport: FakeTransport, overrides: Partial<K8sCollectorOptions> = {}) {
  const items: K8sItem[] = [];
  const result = await collectK8s({
    transport,
    policy: policy(),
    scope: SCOPE,
    now: () => new Date("2026-09-08T06:00:00Z"),
    emit: (i) => items.push(i),
    ...overrides,
  });
  return { result, items };
}

describe("TargetGroupBindings for the console's edge (CONSOLE_EDGE_BINDING input)", () => {
  it("lists nothing without edge pins, and the self view carries no bindings", async () => {
    const t = servingElbv2();
    t.set(TGB_PATH, [pinned("console"), pinned("signer")]);
    const { result } = await run(t);
    expect(t.pathsCalled()).not.toContain(TGB_PATH);
    expect(result.self.target_group_bindings).toBeUndefined();
    expect(result.receipt.status).toBe("OK");
  });

  it("the two pinned bindings are clean; a binding elsewhere, a networking block, a third name and a bind by name are not", async () => {
    const t = servingElbv2();
    t.set(TGB_PATH, [
      pinned("console"),
      pinned("signer", { networking: { ingress: [] } }),
      binding("wardensec-signer", "default", {
        targetGroupARN: SIGNER_TG,
        serviceRef: { name: "wardensec-signer", port: 8080 },
      }),
      binding("wardensec-console-2", "wardensec-console", {
        targetGroupARN: CONSOLE_TG,
        serviceRef: { name: "wardensec-console", port: 8080 },
      }),
      binding("other-by-name", "wardensec-console", {
        targetGroupName: "wardensec-example-dev-con",
        serviceRef: { name: "other-app", port: 80 },
      }),
      // A binding for some other target group is none of this check's business.
      binding("app", "default", { targetGroupARN: OTHER_TG, serviceRef: { name: "app", port: 80 } }),
    ]);
    const { result, items } = await run(t, { edge_bindings: PINS });
    expect(CollectorReceipt.parse(result.receipt)).toEqual(result.receipt);
    expect(result.receipt.status).toBe("OK");
    const common = { namespace_pinned: true, name_pinned: true, service_pinned: true, networking_block: false };
    expect(result.self.target_group_bindings).toEqual({
      status: "complete",
      bound: 5,
      defects: [
        {
          ...common,
          namespace: "default",
          name: "wardensec-signer",
          target: "signer",
          matched_by: "arn",
          namespace_pinned: false,
        },
        {
          ...common,
          namespace: "wardensec-console",
          name: "other-by-name",
          target: "console",
          matched_by: "name",
          name_pinned: false,
          service_pinned: false,
        },
        {
          ...common,
          namespace: "wardensec-console",
          name: "wardensec-console-2",
          target: "console",
          matched_by: "arn",
          name_pinned: false,
        },
        {
          ...common,
          namespace: "wardensec-console",
          name: "wardensec-signer",
          target: "signer",
          matched_by: "arn",
          networking_block: true,
        },
      ],
    });
    // Read cluster-wide with the collector's paging, and never emitted as evidence.
    expect(t.queriesFor(TGB_PATH)).toEqual(["?limit=500"]);
    expect(items.some((i) => i.api === TGB_API)).toBe(false);
  });

  it("a cluster that does not serve elbv2.k8s.aws is complete with nothing listed; an unanswered discovery still lists", async () => {
    const plain = referenceCluster();
    const { result } = await run(plain, { edge_bindings: PINS });
    expect(plain.pathsCalled()).not.toContain(TGB_PATH);
    expect(result.self.target_group_bindings).toEqual({ status: "complete", bound: 0, defects: [] });

    const blind = referenceCluster();
    blind.fault("/apis", { status: 403 });
    blind.set(TGB_PATH, [binding("wardensec-signer", "default", { targetGroupARN: SIGNER_TG })]);
    const listed = await run(blind, { edge_bindings: PINS });
    expect(blind.pathsCalled()).toContain(TGB_PATH);
    expect(listed.result.self.target_group_bindings?.defects.map((d) => d.namespace)).toEqual(["default"]);
  });

  it("a refused list is FAILED on the receipt and an unobserved view, never a clean one", async () => {
    const t = servingElbv2();
    t.set(TGB_PATH, [pinned("console")]);
    t.fault(TGB_PATH, { status: 403 });
    const { result } = await run(t, { edge_bindings: PINS });
    expect(result.receipt).toMatchObject({ status: "FAILED", reason: "AccessDenied" });
    expect(result.self.target_group_bindings).toEqual({
      status: "unobserved",
      reason: "AccessDenied",
      bound: 0,
      defects: [],
    });
  });

  it("a served group whose version answers 404 is a failed read, not an absent group", async () => {
    const t = servingElbv2();
    const { result } = await run(t, { edge_bindings: PINS });
    // The receipt grades the unfinished list by its own precedence; the view names the list's failure.
    expect(result.receipt.status).toBe("PARTIAL");
    expect(result.receipt.errors).toContainEqual({ api: TGB_API, code: "NotFound", count: 1 });
    expect(result.self.target_group_bindings).toMatchObject({ status: "unobserved", reason: "ReadFailed" });
  });

  it("a list cut short keeps what its first page showed and proves nothing about the rest", async () => {
    const t = servingElbv2();
    t.set(TGB_PATH, [
      binding("wardensec-signer", "default", {
        targetGroupARN: SIGNER_TG,
        serviceRef: { name: "wardensec-signer", port: 8080 },
      }),
      pinned("console"),
      pinned("signer"),
    ]);
    t.fault(TGB_PATH, { expireContinue: true });
    const { result } = await run(t, { edge_bindings: PINS, budget: { page_limit: 2 } });
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete" });
    expect(result.self.target_group_bindings).toMatchObject({
      status: "partial",
      reason: "PaginationIncomplete",
      bound: 2,
      defects: [{ namespace: "default", name: "wardensec-signer" }],
    });
  });
});

describe("edgeBindingSubject", () => {
  it("is namespace/name, and a digest-named token when that does not fit", () => {
    expect(edgeBindingSubject({ namespace: "default", name: "wardensec-signer" })).toBe("default/wardensec-signer");
    const long = edgeBindingSubject({ namespace: "n".repeat(63), name: "x".repeat(200) });
    expect(long).toMatch(/^tgb-[0-9a-f]{16}$/);
    expect(edgeBindingSubject({ namespace: "n".repeat(63), name: "x".repeat(200) })).toBe(long);
  });
});
