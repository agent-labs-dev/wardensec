import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { StackResourceSummary } from "../awslite/svc/cloudformation.js";
import { observedRolesHtml } from "../console/pages/install-roles.js";
import { lineStdout } from "../obs/line.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { gateRowRefusal } from "../setup/bootstrap/gate-code.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { CONTEXT, ENV, HeadWorld, startingValues } from "./__fixtures__/head-world.js";
import { invokeGate } from "./handler.js";
import { type ReconcileJournal, readStackObservation, STACK_OBSERVATION_MAX_RESOURCES } from "./journal.js";
import { journalKey } from "./lease.js";
import { readObservedStackResources } from "./stack-observation.js";

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

beforeEach(() => {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});
afterEach(() => vi.restoreAllMocks());

function summary(index: number, over: Partial<StackResourceSummary> = {}): StackResourceSummary {
  const isRole = index === 10 || index === 140 || index === 178;
  return {
    logicalResourceId: isRole ? `HubRole${index}` : `HubResource${index}`,
    physicalResourceId: `phys-${index}`,
    resourceType: isRole ? "AWS::IAM::Role" : "AWS::Logs::LogGroup",
    resourceStatus: "CREATE_COMPLETE",
    ...over,
  };
}

function hubItems(total = 178): StackResourceSummary[] {
  return Array.from({ length: total }, (_, i) => summary(i + 1));
}

async function reconcileObservation(setup: (w: HeadWorld) => void) {
  const w = new HeadWorld();
  w.stack("hub", startingValues("hub"));
  w.stack("gate", startingValues("gate", { GateBootstrap: "no", AuthorityBucket: ENV.AUTHORITY_BUCKET }));
  w.genesis();
  setup(w);
  let seed = 0;
  const at = w.L.t + 60_000;
  const res = await invokeGate({ op: "reconcile" }, CONTEXT, ENV, {
    transport: w.transport,
    allowTestRoots: true,
    builtInRoot: FIXTURE_ROOT_1,
    now: () => at,
    random: (n) => {
      seed += 1;
      return new Uint8Array(n).fill(seed % 251);
    },
    sleep: () => Promise.resolve(),
  });
  expect(res).toMatchObject({ ok: true });
  const raw = w.release.latest(journalKey(1))?.body;
  const bytes = raw === undefined ? null : new Uint8Array(raw);
  const obs = await readStackObservation({ list: async () => [journalKey(1)], get: async () => bytes }, at);
  return { w, obs };
}

describe("gate paged stack observation", () => {
  it("pages a 178-resource hub across two ListStackResources calls through head-wiring and records the full count", async () => {
    const items = hubItems(178);
    const { w, obs } = await reconcileObservation((world) => {
      world.listedStackResources.set("wardensec-hub", [
        {
          items: items.slice(0, 100).map((r) => ({ logical: r.logicalResourceId, type: r.resourceType })),
          next: "page-2",
        },
        {
          items: items.slice(100).map((r) => ({ logical: r.logicalResourceId, type: r.resourceType })),
          next: null,
        },
      ]);
      world.listedStackResources.set("wardensec-gate", [
        { items: [{ logical: "GateRole", type: "AWS::IAM::Role" }], next: null },
      ]);
    });

    const hubListCalls = w.requests
      .filter((r) => r.host.startsWith("cloudformation."))
      .map((r) => new URLSearchParams(r.body.toString("utf8")))
      .filter((f) => f.get("Action") === "ListStackResources" && f.get("StackName") === "wardensec-hub")
      .map((f) => f.get("NextToken"));
    expect(hubListCalls).toEqual([null, "page-2"]);
    expect(obs?.resource_counts?.hub).toBe(178);
    expect(obs?.resources?.hub).toHaveLength(178);
    expect(obs?.resource_counts?.gate).toBe(1);

    const html = observedRolesHtml({ kind: "none" }, obs);
    expect(html).not.toContain("partial resource list");
    expect(html).toContain("<code>HubRole10</code>");
    expect(html).toContain("<code>HubRole140</code>");
    expect(html).toContain("<code>HubRole178</code>");
    expect(html).toContain("<code>GateRole</code>");
  });

  it("records count 0 for an empty stack and 100 for a single-page 100-resource stack, never null", async () => {
    const empty = await readObservedStackResources(
      {
        listStackResources: async () => ({ items: [], next: null }),
        describeStackResourceList: async () => [],
      },
      "wardensec-gate",
    );
    expect(empty).toEqual({ count: 0, resources: [] });

    const exact100 = await readObservedStackResources(
      {
        listStackResources: async () => ({
          items: [
            ...hubItems(100),
            summary(101, { resourceStatus: "DELETE_COMPLETE" }),
            summary(102, { physicalResourceId: null }),
          ],
          next: null,
        }),
        describeStackResourceList: async () => [],
      },
      "wardensec-hub",
    );
    expect(exact100.count).toBe(100);
    expect(exact100.resources).toHaveLength(100);
  });

  it("stops after six pages within reconcile's 15 s reserve and records an unbounded stack as partial", async () => {
    const calls: (string | null)[] = [];
    const endless = await readObservedStackResources(
      {
        listStackResources: (_name: string, token: string | null) => {
          calls.push(token);
          return Promise.resolve({ items: [summary(calls.length)], next: `page-${calls.length + 1}` });
        },
        describeStackResourceList: async () => [],
      },
      "wardensec-hub",
    );
    expect(calls).toHaveLength(6);
    expect(endless.count).toBeNull();
    expect(endless.resources).toHaveLength(6);
  });

  it("marks a mid-paging failure on the second page as partial while keeping the first page's roles", async () => {
    const items = hubItems(178);
    const { obs } = await reconcileObservation((world) => {
      world.listedStackResources.set("wardensec-hub", [
        {
          items: items.slice(0, 100).map((r) => ({ logical: r.logicalResourceId, type: r.resourceType })),
          next: "page-2",
        },
        {
          error: { status: 500, code: "InternalFailure" },
        },
      ]);
      world.listedStackResources.set("wardensec-gate", [
        { items: [{ logical: "GateRole", type: "AWS::IAM::Role" }], next: null },
      ]);
    });

    expect(obs?.resource_counts?.hub).toBeNull();
    expect(obs?.resources?.hub).toHaveLength(100);
    const html = observedRolesHtml({ kind: "none" }, obs);
    expect(html).toContain("Roles could not be read in full from wardensec-hub (partial resource list).");
    expect(html).toContain("<code>HubRole10</code>");
    expect(html).toContain("<code>GateRole</code>");
    expect(html).not.toContain("<code>HubRole140</code>");
    expect(html).not.toContain("<code>HubRole178</code>");
  });

  it.each([
    { total: 499, count: 499, pages: 5 },
    { total: 500, count: 500, pages: 5 },
    { total: 501, count: null, pages: 6 },
  ])("reads $total resources in $pages pages and records count $count", async ({ total, count, pages }) => {
    const items = hubItems(total);
    const listStackResources = vi.fn((_name: string, token: string | null) => {
      const start = token === null ? 0 : Number(token);
      const end = start + 100;
      return Promise.resolve({ items: items.slice(start, end), next: end < total ? String(end) : null });
    });
    const observed = await readObservedStackResources(
      { listStackResources, describeStackResourceList: async () => [] },
      "wardensec-hub",
    );
    expect(listStackResources.mock.calls.map(([, token]) => token)).toEqual(
      Array.from({ length: pages }, (_, page) => (page === 0 ? null : String(page * 100))),
    );
    expect(observed.count).toBe(count);
    expect(observed.resources.map((row) => row.logical)).toEqual(
      items.slice(0, STACK_OBSERVATION_MAX_RESOURCES).map((row) => row.logicalResourceId),
    );
  });

  it("reports a repeated page token as partial", async () => {
    const looping = await readObservedStackResources(
      {
        listStackResources: async () => ({ items: [summary(1)], next: "same" }),
        describeStackResourceList: async () => [],
      },
      "wardensec-hub",
    );
    expect(looping.count).toBeNull();
    expect(looping.resources).toHaveLength(2);
  });

  it("falls back to the 100-cap DescribeStackResources read as partial when the gate role is not yet updated, and gets the grant through a normal in-place gate stack update", async () => {
    const items = hubItems(178);
    const { obs: unupdated } = await reconcileObservation((world) => {
      world.refusedCalls.add("ListStackResources");
      world.listedStackResources.set("wardensec-hub", [
        {
          items: items.slice(0, 100).map((r) => ({ logical: r.logicalResourceId, type: r.resourceType })),
          next: "page-2",
        },
        {
          items: items.slice(100).map((r) => ({ logical: r.logicalResourceId, type: r.resourceType })),
          next: null,
        },
      ]);
      world.listedStackResources.set("wardensec-gate", [
        { items: [{ logical: "GateRole", type: "AWS::IAM::Role" }], next: null },
      ]);
    });

    expect(unupdated?.resource_counts?.hub).toBeNull();
    expect(unupdated?.resources?.hub).toHaveLength(100);
    expect(unupdated?.resource_counts?.gate).toBe(1);
    const partialHtml = observedRolesHtml({ kind: "none" }, unupdated);
    expect(partialHtml).toContain("Roles could not be read in full from wardensec-hub (partial resource list).");
    expect(partialHtml).toContain("<code>HubRole10</code>");
    expect(partialHtml).toContain("<code>GateRole</code>");

    // Normal gate stack update: in-place Modify of GateRole with no replacement or removed resource and no new parameter.
    expect(
      gateRowRefusal([
        { action: "Modify", logicalId: "GateRole", resourceType: "AWS::IAM::Role", replacement: "False" },
        { action: "Add", logicalId: "GateVersion", resourceType: "AWS::Lambda::Version", replacement: "False" },
        { action: "Modify", logicalId: "GateAlias", resourceType: "AWS::Lambda::Alias", replacement: "False" },
      ]),
    ).toBeNull();

    // Also verify a journal written directly by an older un-updated gate (100 rows, count null) still reads as partial.
    const legacyJournalBytes = new TextEncoder().encode(
      JSON.stringify({
        v: 1,
        seq: 1,
        at_ms: 1_000,
        outcome: "ran",
        records: [],
        plans: [],
        written: {},
        drift: [],
        refusals: [],
        stack_observation: {
          at_ms: 1_000,
          states: { hub: "CREATE_COMPLETE", gate: "CREATE_COMPLETE" },
          resources: {
            hub: items.slice(0, 100).map((r) => ({ logical: r.logicalResourceId, type: r.resourceType })),
            gate: [{ logical: "GateRole", type: "AWS::IAM::Role" }],
          },
          resource_counts: { hub: null, gate: 1 },
        },
      } satisfies ReconcileJournal),
    );
    const legacyObs = await readStackObservation(
      { list: async () => [journalKey(1)], get: async () => legacyJournalBytes },
      1_000,
    );
    expect(observedRolesHtml({ kind: "none" }, legacyObs)).toContain(
      "Roles could not be read in full from wardensec-hub (partial resource list).",
    );
  });
});
