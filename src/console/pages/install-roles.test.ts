import { describe, expect, it } from "vitest";
import type { InstallInventory } from "../../footprint/record.js";
import type { InstallStackObservation } from "../../gate/journal.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { dumpViolations, screenText } from "../words/plain.js";
import {
  DECLARED_IDENTITIES_HEADING,
  DECLARED_IDENTITIES_NOTE,
  OBSERVED_ROLES_HEADING,
  observedRolesHtml,
} from "./install-roles.js";

function sampleInventory(over: Partial<InstallInventory> = {}): InstallInventory {
  return {
    v: 1,
    install_id: "abcdefgh",
    at: "2026-10-22T10:17:00Z",
    release: "v0.1.0-alpha.4",
    rows: [
      {
        place: { account: "111122223333", region: "us-east-1" },
        kind: "AWS::IAM::Role",
        name: "HubRole",
        id: "Wardensec-Hub-ReadOnly",
        part: "hub",
        origin: "stack:wardensec-hub",
        why: null,
        usd_month: 0,
        usd_basis: "free",
        uninstall: "removed",
        state: "present",
        quarantined: false,
      },
      {
        place: { account: "111122223333", region: "us-east-1" },
        kind: "AWS::IAM::Role",
        name: "ConsoleRole",
        id: "",
        part: "hub",
        origin: "stack:wardensec-hub",
        why: null,
        usd_month: 0,
        usd_basis: "free",
        uninstall: "removed",
        state: "not_read",
        quarantined: false,
      },
      {
        place: { account: "111122223333", region: "us-east-1" },
        kind: "AWS::S3::Bucket",
        name: "StateBucket",
        id: "wardensec-state-111122223333-abcdefgh",
        part: "hub",
        origin: "stack:wardensec-hub",
        why: null,
        usd_month: 0,
        usd_basis: "free",
        uninstall: "retained_ledger",
        state: "present",
        quarantined: false,
      },
    ],
    totals: {
      pods: 0,
      stacks: 1,
      accounts: 1,
      regions: 1,
      usd_month_fixed: 0,
      usd_month_usage_note: "list price",
      usd_billed_last_30d: null,
    },
    drift: {
      unexpected: [
        {
          place: { account: "111122223333", region: "us-east-1" },
          kind: "AWS::IAM::Role",
          name: "Backdoor",
          id: "<b>stray-role</b>",
          part: "hub",
          origin: "install:tag",
          why: null,
          usd_month: null,
          usd_basis: "not priced",
          uninstall: "keeper_task",
          state: "present",
          quarantined: true,
        },
      ],
      missing: [
        {
          place: { account: "111122223333", region: "us-east-1" },
          kind: "AWS::IAM::Role",
          name: "DeployRole",
          part: "base",
          origin: "stack:wardensec-base",
          why: null,
          usd_month: 0,
          usd_basis: "free",
          uninstall: "removed",
        },
      ],
    },
    unread: [{ source: "stack", place: { account: "111122223333", region: "us-east-1" }, stack: "wardensec-gate" }],
    application: null,
    ...over,
  };
}

describe("live role readback beside the declared release catalogue", () => {
  it("renders live IAM roles observed by the install inventory and quarantines unexpected ones", () => {
    const html = observedRolesHtml({ kind: "inventory", inventory: sampleInventory() });
    expect(html).toContain('data-observed-roles="inventory"');
    expect(html).toContain(OBSERVED_ROLES_HEADING);
    expect(html).toContain("22 Oct 2026, 10:17 UTC");
    expect(html).toContain("<code>Wardensec-Hub-ReadOnly</code>");
    expect(html).toContain("<code>wardensec-hub</code>");
    expect(html).toContain("111122223333, us-east-1");
    expect(html).toContain("<td>Observed</td>");
    expect(html).toContain("<code>ConsoleRole</code>");
    expect(html).toContain("<td>Not read</td>");
    expect(html).toContain("Review the incomplete stacks in Pieces.");
    expect(html).toContain("<code>DeployRole</code>");
    expect(html).toContain("<td>Declared but not found</td>");
    expect(html).toContain("&lt;b&gt;stray-role&lt;/b&gt;");
    expect(html).not.toContain("<b>stray-role</b>");
    expect(html).toContain("<td>found by install tag</td>");
    expect(html).not.toContain("install:tag");
    expect(html).toContain("<td>Unexpected</td>");
    expect(html).toContain("1 stack read did not complete");
    // Non-IAM resources stay out of the role readback.
    expect(html).not.toContain("wardensec-state-111122223333-abcdefgh");
  });

  it("warns and names account and Region when an install tag read fails while stack reads succeed", () => {
    const html = observedRolesHtml({
      kind: "inventory",
      inventory: sampleInventory({
        unread: [{ source: "tag", place: { account: "111122223333", region: "eu-west-1" } }],
      }),
    });
    expect(html).toContain('data-observed-roles="inventory"');
    expect(html).toContain("data-observed-roles-partial");
    expect(html).toContain("1 install tag read did not complete (111122223333, eu-west-1)");
    expect(html).not.toContain("stack read did not complete");
    expect(dumpViolations(`<main><h1>Install</h1>${html}</main>`)).toEqual([]);
  });

  it("folds a large list and breaks long names only between words", () => {
    const html = observedRolesHtml(
      { kind: "none" },
      {
        at_ms: 1,
        states: { hub: "UPDATE_COMPLETE" },
        resources: {
          hub: Array.from({ length: 12 }, (_, i) => ({
            logical: `AwsCloudFormationStackSetAdministrationRole${i}`,
            type: "AWS::IAM::Role",
          })),
        },
        resource_counts: { hub: 12 },
      },
    );
    expect(html).toContain("<summary>Review 12 IAM roles</summary>");
    expect(html).toContain("Stack<wbr>Set<wbr>Administration<wbr>Role");
    expect(html).not.toContain("UPDATE_COMPLETE");
  });

  it("falls back to the install service's CloudFormation read with EKS hosting stack names", () => {
    const obs: InstallStackObservation = {
      at_ms: Date.parse("2026-10-22T10:17:00Z"),
      states: {
        base: "CREATE_COMPLETE",
        gate: "CREATE_COMPLETE",
        hub: "CREATE_COMPLETE",
        hubGlobal: "CREATE_COMPLETE",
        edge: "CREATE_COMPLETE",
        address: "CREATE_COMPLETE",
        cluster: "CREATE_COMPLETE",
      },
      resource_counts: { hub: 2, gate: 1 },
      resources: {
        hub: [
          { logical: "HubRole", type: "AWS::IAM::Role" },
          { logical: "StateBucket", type: "AWS::S3::Bucket" },
        ],
        gate: [{ logical: "GateRole", type: "AWS::IAM::Role" }],
      },
    };
    const html = observedRolesHtml({ kind: "none" }, obs);
    expect(html).toContain('data-observed-roles="gate"');
    expect(html).toContain("Only the stacks the install service reads (core and install service) appear");
    expect(html).not.toContain("runtime");
    expect(html).not.toContain("data-observed-roles-partial");
    expect(html).toContain("<code>HubRole</code>");
    expect(html).toContain("<code>wardensec-hub</code>");
    expect(html).toContain("<code>GateRole</code>");
    expect(html).toContain("<code>wardensec-gate</code>");
    expect(html).not.toContain("StateBucket");
  });

  it("names core, install service and runtime on ECS when runtime is observed", () => {
    const obs: InstallStackObservation = {
      at_ms: Date.parse("2026-10-22T10:17:00Z"),
      states: {
        base: "CREATE_COMPLETE",
        gate: "CREATE_COMPLETE",
        hub: "CREATE_COMPLETE",
        hubGlobal: "CREATE_COMPLETE",
        edge: "CREATE_COMPLETE",
        address: "CREATE_COMPLETE",
        runtime: "CREATE_COMPLETE",
      },
      resource_counts: { hub: 1, gate: 1, runtime: 1 },
      resources: {
        hub: [{ logical: "HubRole", type: "AWS::IAM::Role" }],
        gate: [{ logical: "GateRole", type: "AWS::IAM::Role" }],
        runtime: [{ logical: "ConsoleTaskRole", type: "AWS::IAM::Role" }],
      },
    };
    const html = observedRolesHtml({ kind: "none" }, obs);
    expect(html).toContain("Only the stacks the install service reads (core, install service and runtime) appear");
    expect(html).toContain("<code>ConsoleTaskRole</code>");
    expect(html).toContain("<code>wardensec-ecs</code>");
    expect(html).not.toContain("data-observed-roles-partial");
  });

  it("reports unread inventory honestly before showing fresh stack-read roles", async () => {
    const obs: InstallStackObservation = {
      at_ms: Date.parse("2026-10-22T10:17:00Z"),
      states: { hub: "CREATE_COMPLETE", gate: "CREATE_COMPLETE", cluster: "CREATE_COMPLETE" },
      resource_counts: { hub: 1, gate: 1 },
      resources: {
        hub: [{ logical: "HubRole", type: "AWS::IAM::Role" }],
        gate: [{ logical: "GateRole", type: "AWS::IAM::Role" }],
      },
    };
    const html = observedRolesHtml({ kind: "unread" }, obs);
    expect(html).toContain("The install inventory could not be read.");
    expect(html).toContain("core and install service");
    expect(html).not.toContain("before the first full scan writes an install inventory");
    expect(html).toContain("<code>HubRole</code>");
    expect(html).toContain("<code>GateRole</code>");

    const h = await consoleHarness();
    h.deps.footprint = () => Promise.reject(new Error("inventory read failed"));
    h.deps.installStackObservation = () => Promise.resolve(obs);
    const res = await h.get(VIEWER, "/install");
    expect(res.status).toBe(200);
    const where = res.body.slice(res.body.indexOf('id="where"'), res.body.indexOf('id="version"'));
    expect(where).toContain("The install inventory could not be read.");
    expect(where).not.toContain("before the first full scan writes an install inventory");
    expect(where).toContain("<code>HubRole</code>");
    expect(dumpViolations(res.body)).toEqual([]);
  });

  it("names hub as unread beside the table while showing gate roles that answered", () => {
    const obs: InstallStackObservation = {
      at_ms: Date.parse("2026-10-22T10:17:00Z"),
      states: { hub: "unread", gate: "CREATE_COMPLETE", cluster: "CREATE_COMPLETE" },
      resource_counts: { hub: null, gate: 1 },
      resources: {
        hub: [],
        gate: [{ logical: "GateRole", type: "AWS::IAM::Role" }],
      },
    };
    const html = observedRolesHtml({ kind: "none" }, obs);
    expect(html).toContain("Roles could not be read in full from wardensec-hub (stack unread).");
    expect(html).toContain("<code>GateRole</code>");
    expect(html).toContain("<code>wardensec-gate</code>");
    expect(html).not.toContain("No IAM role resources were listed");
  });

  it("names a truncated stack resource list as partial while keeping roles that were read", () => {
    const obs: InstallStackObservation = {
      at_ms: Date.parse("2026-10-22T10:17:00Z"),
      states: { hub: "CREATE_COMPLETE", gate: "CREATE_COMPLETE", cluster: "CREATE_COMPLETE" },
      resource_counts: { hub: null, gate: 1 },
      resources: {
        hub: [{ logical: "HubRole", type: "AWS::IAM::Role" }],
        gate: [{ logical: "GateRole", type: "AWS::IAM::Role" }],
      },
    };
    const html = observedRolesHtml({ kind: "none" }, obs);
    expect(html).toContain("Roles could not be read in full from wardensec-hub (partial resource list).");
    expect(html).toContain("<code>HubRole</code>");
    expect(html).toContain("<code>GateRole</code>");
  });

  it("shows every role without a partial warning for a 178-resource hub read across two pages, and names a second-page failure or un-updated 100-item read as partial", async () => {
    const hubResources = Array.from({ length: 178 }, (_, index) =>
      index === 12
        ? { logical: "HubRole", type: "AWS::IAM::Role" }
        : index === 145
          ? { logical: "SbomRole", type: "AWS::IAM::Role" }
          : index === 177
            ? { logical: "ChecksRole", type: "AWS::IAM::Role" }
            : { logical: `HubResource${index + 1}`, type: "AWS::Logs::LogGroup" },
    );
    const complete: InstallStackObservation = {
      at_ms: Date.parse("2026-10-22T10:17:00Z"),
      states: { hub: "CREATE_COMPLETE", gate: "CREATE_COMPLETE", cluster: "CREATE_COMPLETE" },
      resource_counts: { hub: 178, gate: 1 },
      resources: {
        hub: hubResources,
        gate: [{ logical: "GateRole", type: "AWS::IAM::Role" }],
      },
    };
    const fullHtml = observedRolesHtml({ kind: "none" }, complete);
    expect(fullHtml).not.toContain("partial resource list");
    expect(fullHtml).not.toContain("data-observed-roles-partial");
    for (const role of ["HubRole", "SbomRole", "ChecksRole", "GateRole"]) {
      expect(fullHtml).toContain(`<code>${role}</code>`);
    }

    const h = await consoleHarness([], { empty: true, edge: true });
    h.deps.installStackObservation = async () => complete;
    const res = await h.get(VIEWER, "/install");
    expect(res.status).toBe(200);
    expect(res.body).not.toContain("partial resource list");
    for (const role of ["HubRole", "SbomRole", "ChecksRole", "GateRole"]) {
      expect(res.body).toContain(`<code>${role}</code>`);
    }
    expect(dumpViolations(res.body)).toEqual([]);

    const secondPageFailed: InstallStackObservation = {
      ...complete,
      resource_counts: { hub: null, gate: 1 },
      resources: {
        hub: hubResources.slice(0, 100),
        gate: [{ logical: "GateRole", type: "AWS::IAM::Role" }],
      },
    };
    const partialHtml = observedRolesHtml({ kind: "none" }, secondPageFailed);
    expect(partialHtml).toContain("Roles could not be read in full from wardensec-hub (partial resource list).");
    expect(partialHtml).toContain("<code>HubRole</code>");
    expect(partialHtml).toContain("<code>GateRole</code>");
    expect(partialHtml).not.toContain("<code>SbomRole</code>");
    expect(partialHtml).not.toContain("<code>ChecksRole</code>");

    const mismatchedCount: InstallStackObservation = {
      ...complete,
      resource_counts: { hub: 100, gate: 1 },
    };
    expect(observedRolesHtml({ kind: "none" }, mismatchedCount)).toContain(
      "Roles could not be read in full from wardensec-hub (partial resource list).",
    );
  });

  it("names unsettled stacks and failed resource lists beside the table", () => {
    const obs: InstallStackObservation = {
      at_ms: Date.parse("2026-10-22T10:17:00Z"),
      states: { hub: "UPDATE_IN_PROGRESS", gate: "CREATE_COMPLETE", runtime: "CREATE_COMPLETE" },
      resource_counts: { hub: null, gate: null, runtime: 1 },
      resources: {
        hub: [],
        gate: [],
        runtime: [{ logical: "ConsoleTaskRole", type: "AWS::IAM::Role" }],
      },
    };
    const html = observedRolesHtml({ kind: "none" }, obs);
    expect(html).toContain(
      "Roles could not be read in full from wardensec-hub (stack not settled) and wardensec-gate (resource list failed).",
    );
    expect(html).toContain("<code>ConsoleTaskRole</code>");
  });

  it("says stack role reads failed when every inspected stack is unread, never that no roles were listed", () => {
    const obs: InstallStackObservation = {
      at_ms: Date.parse("2026-10-22T10:17:00Z"),
      states: { hub: "unread", gate: "unread", cluster: "unread" },
      resource_counts: { hub: null, gate: null },
      resources: { hub: [], gate: [] },
    };
    const html = observedRolesHtml({ kind: "none" }, obs);
    expect(html).toContain(
      "Stack role reads failed for wardensec-hub (stack unread) and wardensec-gate (stack unread)",
    );
    expect(html).not.toContain("No IAM role resources were listed");
    expect(html).not.toContain("Only the stacks the install service reads");
    expect(html).not.toContain("The inventory read failed");
    expect(html).toContain("Check CloudFormation access and reload Pieces.");
    const unreadHtml = observedRolesHtml({ kind: "unread" }, obs);
    expect(unreadHtml).toContain("The install inventory could not be read.");
    expect(unreadHtml).toContain("Stack role reads failed for wardensec-hub (stack unread)");
    expect(unreadHtml).not.toContain("Showing roles");
    expect(dumpViolations(`<main><h1>Install</h1>${html}${unreadHtml}</main>`)).toEqual([]);
  });

  it("renders the live readback beside the catalogue labelled as declared by this release on /install", async () => {
    const h = await consoleHarness();
    h.deps.footprint = async () => sampleInventory();
    for (const who of [ALICE, VIEWER]) {
      const res = await h.get(who, "/install");
      expect(res.status).toBe(200);
      const where = res.body.slice(res.body.indexOf('id="where"'), res.body.indexOf('id="version"'));
      expect(where).toContain('data-observed-roles="inventory"');
      expect(where).toContain("<code>Wardensec-Hub-ReadOnly</code>");
      expect(where).toContain(`<h3 data-declared-identities>${DECLARED_IDENTITIES_HEADING}</h3>`);
      expect(where).toContain(DECLARED_IDENTITIES_NOTE);
      // The live readback sits beside and before the static release catalogue.
      expect(where.indexOf('data-observed-roles="inventory"')).toBeLessThan(where.indexOf("data-declared-identities"));
      expect(dumpViolations(res.body)).toEqual([]);
      expect(screenText(where)).toContain("Declared by this release, not a live account inventory");
    }
  });

  it("says live roles cannot be shown yet when neither inventory nor stack observation was read", () => {
    const unread = observedRolesHtml({ kind: "unread" }, null);
    expect(unread).toContain('data-observed-roles="unread"');
    expect(unread).toContain("The install inventory could not be read, so live roles cannot be shown yet.");
    const none = observedRolesHtml({ kind: "none" }, null);
    expect(none).toContain('data-observed-roles="unread"');
    expect(none).toContain("No install inventory or stack observation has been read yet");
    expect(none).not.toContain("The inventory read failed");
    expect(unread).toContain("The inventory read failed");
  });
});
