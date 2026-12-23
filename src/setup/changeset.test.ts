import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { hubAct } from "./__fixtures__/acts.js";
import {
  type ChangeRow,
  ChangeSetOut,
  changeRows,
  gateChanges,
  isEmptyChangeSet,
  renderChanges,
  unrepresentedChange,
} from "./changeset.js";
import { resourceDifferences } from "./template-intent.js";

const act = hubAct();
const row = (over: Partial<ChangeRow> = {}): ChangeRow => ({
  action: "Add",
  logicalId: "StateBucket",
  resourceType: "AWS::S3::Bucket",
  replacement: "",
  ...over,
});

const declaredRows: ChangeRow[] = act.disclosure.changes.map((c) =>
  row({ action: c.action, logicalId: c.logicalId, resourceType: c.type }),
);

describe("a stack that already exists", () => {
  it("reads an Add the step summary declared as the Modify AWS reports, and still stops on anything else", () => {
    // Every disclosure is built from a template and therefore describes a first install: every resource is an Add.
    // On a stack that exists AWS reports Modify, so a gate that did not know the difference refused every update
    // there has ever been — an upgrade, a re-run, and the act whose whole job is to close setup. A real install
    // stopped here with "declared as another action" on two rows it had itself created minutes earlier.
    const first = {
      ...act,
      disclosure: {
        ...act.disclosure,
        changes: [
          { logicalId: "AddressCheck", type: "Custom::WardensecAddressCheck", action: "Add" as const },
          { logicalId: "AddressFunction", type: "AWS::Lambda::Function", action: "Add" as const },
        ],
      },
    };
    const rows = [
      row({
        logicalId: "AddressCheck",
        resourceType: "Custom::WardensecAddressCheck",
        action: "Modify",
        replacement: "False",
      }),
      row({
        logicalId: "AddressFunction",
        resourceType: "AWS::Lambda::Function",
        action: "Modify",
        replacement: "False",
      }),
    ];

    expect(gateChanges(first, rows).ok).toBe(false);
    const known = gateChanges(first, rows, {
      existingResources: new Set(["AddressCheck", "AddressFunction"]),
    });
    expect(known.ok).toBe(true);
    expect(known.matched).toHaveLength(2);

    // The two things an operator must never learn about afterwards do not become acceptable because the stack
    // exists. A Remove nobody declared still stops it...
    const removes = [row({ logicalId: "AddressFunction", resourceType: "AWS::Lambda::Function", action: "Remove" })];
    expect(gateChanges(first, removes, { existingResources: new Set(["AddressFunction"]) }).ok).toBe(false);

    // ...and so does a replacement AWS says it WILL do.
    const replaced = [
      row({
        logicalId: "AddressCheck",
        resourceType: "Custom::WardensecAddressCheck",
        action: "Modify",
        replacement: "True",
      }),
    ];
    const gate = gateChanges(first, replaced, { existingResources: new Set(["AddressCheck"]) });
    expect(gate.ok).toBe(false);
    expect(gate.findings.map((f) => f.why)).toContain("replacement not declared");

    // And a logical id the stack does not carry is still a surprise, however the card described it.
    const stranger = [row({ logicalId: "Bucket", resourceType: "AWS::S3::Bucket", action: "Modify" })];
    expect(gateChanges(first, stranger, { existingResources: new Set(["Bucket"]) }).ok).toBe(false);
  });
});

describe("a step whose purpose is removal", () => {
  it("passes the Removes its step summary declared, and still stops on one it did not", () => {
    // Closing setup is one stack update that only ever takes reach away: the setup page, its listener rule, its
    // target group, its role, its log group, its function, the bootstrap secret and the watcher on it. Its card
    // declares those as Removes, so the gate has something to hold AWS's own list to — and holding it is the whole
    // point, so a Remove the card did not name still stops the act. That is the property being protected here: the
    // gate was right to refuse the twelve undeclared Removes a live install met, and the fix belonged in the card.
    const closing = {
      ...act,
      disclosure: {
        ...act.disclosure,
        removes: [
          {
            logicalId: "BootstrapSecret",
            type: "AWS::SecretsManager::Secret",
            name: "",
            sentence: "the first operator's one-time code",
          },
          { logicalId: "InstallRole", type: "AWS::IAM::Role", name: "", sentence: "the setup page's read-only role" },
        ],
        changes: [
          { logicalId: "BootstrapSecret", type: "AWS::SecretsManager::Secret", action: "Remove" as const },
          { logicalId: "InstallRole", type: "AWS::IAM::Role", action: "Remove" as const },
        ],
      },
    };
    const existingResources = new Set(["BootstrapSecret", "InstallRole", "Responder"]);
    const declared = [
      row({ action: "Remove", logicalId: "BootstrapSecret", resourceType: "AWS::SecretsManager::Secret" }),
      row({ action: "Remove", logicalId: "InstallRole", resourceType: "AWS::IAM::Role" }),
    ];
    const passed = gateChanges(closing, declared, { existingResources });
    expect(passed.ok).toBe(true);
    expect(passed.matched).toHaveLength(2);
    expect(passed.unfulfilled).toEqual([]);

    // One more Remove than the card named — a function nobody said would go — and the act stops on that row alone.
    const surprise = gateChanges(
      closing,
      [...declared, row({ action: "Remove", logicalId: "Responder", resourceType: "AWS::Lambda::Function" })],
      { existingResources },
    );
    expect(surprise.ok).toBe(false);
    expect(surprise.findings.map((f) => [f.row.logicalId, f.why])).toEqual([["Responder", "not declared"]]);

    // And a resource the card said would go that AWS reports as a Modify instead is not the same act either: the
    // Add-is-really-a-Modify reading is for a declared Add on a stack that exists, and it does not run backwards.
    const kept = gateChanges(
      closing,
      [row({ action: "Modify", logicalId: "InstallRole", resourceType: "AWS::IAM::Role", replacement: "False" })],
      { existingResources },
    );
    expect(kept.ok).toBe(false);
    expect(kept.findings.map((f) => f.why)).toEqual(["declared as another action"]);
  });
});

describe("AWS's change list, read beside Warden's own words", () => {
  it("reads the rows out of a DescribeChangeSet answer", () => {
    const parsed = ChangeSetOut.parse({
      Status: "CREATE_COMPLETE",
      Changes: [
        {
          Type: "Resource",
          ResourceChange: {
            Action: "Modify",
            LogicalResourceId: "StateBucket",
            ResourceType: "AWS::S3::Bucket",
            Replacement: "True",
          },
        },
        { Type: "Resource" },
      ],
    });
    expect(changeRows(parsed)).toEqual([
      { action: "Modify", logicalId: "StateBucket", resourceType: "AWS::S3::Bucket", replacement: "True" },
    ]);
  });

  it("passes a change set that is exactly what the step summary predicted", () => {
    const gate = gateChanges(act, declaredRows);
    expect(gate.ok).toBe(true);
    expect(gate.matched).toHaveLength(4);
    expect(gate.unfulfilled).toEqual([]);
  });

  // The gate this whole module exists for.
  it("stops on a row AWS reports that the disclosure did not predict", () => {
    const gate = gateChanges(act, [...declaredRows, row({ logicalId: "PagerTopic", resourceType: "AWS::SNS::Topic" })]);
    expect(gate.ok).toBe(false);
    expect(gate.findings).toHaveLength(1);
    expect(gate.findings[0]?.why).toBe("not declared");
    const said = renderChanges(act, gate, declaredRows).join("\n");
    expect(said).toContain("NOT DECLARED — this step stops here. Nothing has been executed.");
    expect(said).toContain("Fix the release so the step summary matches, then run the step again.");
    expect(said).not.toMatch(/delete the change set yourself|Warden will not delete/);
  });

  it("stops on a replacement the step summary did not name, because a replacement is a destruction", () => {
    const gate = gateChanges(act, [
      row({ action: "Add" }),
      ...declaredRows.slice(1),
      row({ action: "Modify", logicalId: "LedgerGroup", resourceType: "AWS::Logs::LogGroup", replacement: "True" }),
    ]);
    expect(gate.ok).toBe(false);
    expect(gate.findings.map((f) => f.why)).toContain("declared as another action");
  });

  it("accepts a replacement the step summary did name", () => {
    const predicted = {
      ...act,
      disclosure: {
        ...act.disclosure,
        changes: [
          { logicalId: "StateBucket", type: "AWS::S3::Bucket", action: "Modify" as const, replacement: true as const },
        ],
        creates: [],
        retains: [],
        modifies: [
          {
            logicalId: "StateBucket",
            what: "the state bucket's name",
            from: "wardensec-state-old",
            to: "wardensec-state-new",
            sentence: "renaming it replaces it",
          },
        ],
      },
    };
    const gate = gateChanges(predicted, [row({ action: "Modify", replacement: "True" })]);
    expect(gate.ok).toBe(true);
  });

  it("treats AWS's Conditional replacement as a replacement, since AWS cannot promise it will not", () => {
    const gate = gateChanges(act, [row({ replacement: "Conditional" }), ...declaredRows.slice(1)]);
    expect(gate.ok).toBe(false);
    expect(gate.findings[0]?.why).toBe("replacement not declared");
    expect(renderChanges(act, gate, [row({ replacement: "Conditional" })]).join("\n")).toContain("MAY BE REPLACED");
  });

  it("stops on a row whose resource type is not the one described", () => {
    const gate = gateChanges(act, [row({ resourceType: "AWS::S3::AccessPoint" }), ...declaredRows.slice(1)]);
    expect(gate.findings[0]?.why).toBe("declared as another type");
  });

  // Fewer changes than predicted is less than the operator approved, never more. It is printed, not stopped on.
  it("counts overpredictions without repeating the AWS list", () => {
    const gate = gateChanges(act, declaredRows.slice(0, 2));
    expect(gate.ok).toBe(true);
    expect(gate.unfulfilled.map((c) => c.logicalId)).toEqual(["LedgerGroup", "HubReadOnlyRole"]);
    expect(renderChanges(act, gate)).toEqual([
      "wardensec-hub: 2 declared changes AWS does not report: LedgerGroup, HubReadOnlyRole.",
    ]);
    // With AWS's list printed above, the over-predictions stay one line.
    expect(
      renderChanges(act, gate, declaredRows.slice(0, 2)).filter((l) => l.includes("HubReadOnlyRole")),
    ).toHaveLength(1);
  });

  it("names a skipped subscription apart from other omissions, with its delivery consequence", () => {
    const withSubscription = {
      ...act,
      disclosure: {
        ...act.disclosure,
        changes: [
          ...act.disclosure.changes,
          { logicalId: "NoticeSubscription", type: "AWS::SNS::Subscription", action: "Add" as const },
        ],
      },
    };
    const gate = gateChanges(withSubscription, declaredRows.slice(0, 2));
    expect(renderChanges(withSubscription, gate)).toEqual([
      "wardensec-hub: 1 subscription skipped by your setup answers, so nothing is delivered through it: NoticeSubscription.",
      "wardensec-hub: 2 declared changes AWS does not report: LedgerGroup, HubReadOnlyRole.",
    ]);
  });

  it("explains that a skipped edge subscription routes alerts to the hub pager topic instead of dropping them", () => {
    const edgeAct = {
      ...act,
      id: "A10",
      stack: { ...(act.stack as NonNullable<typeof act.stack>), name: "wardensec-edge" },
      disclosure: {
        ...act.disclosure,
        changes: [
          ...act.disclosure.changes,
          { logicalId: "EdgeTopicSubscription", type: "AWS::SNS::Subscription", action: "Add" as const },
        ],
      },
    };
    const gate = gateChanges(edgeAct, declaredRows);
    expect(renderChanges(edgeAct, gate)).toEqual([
      "wardensec-edge: EdgeTopicSubscription skipped because alerts route to the hub's wardensec-pager topic instead of creating a separate topic.",
    ]);
  });

  it("shows the whole change set even when it stops on part of it", () => {
    const rows = [...declaredRows, row({ logicalId: "PagerTopic", resourceType: "AWS::SNS::Topic" })];
    const said = renderChanges(act, gateChanges(act, rows), rows).join("\n");
    for (const c of act.disclosure.changes) expect(said).toContain(c.logicalId);
    expect(said).toContain("PagerTopic");
  });
});

describe("an empty change set is success, not failure", () => {
  it("recognizes CloudFormation's two spellings of 'nothing to do'", () => {
    for (const reason of [
      "The submitted information didn't contain changes. Submit different information to create a change set.",
      "No updates are to be performed.",
    ]) {
      expect(isEmptyChangeSet(ChangeSetOut.parse({ Status: "FAILED", StatusReason: reason }))).toBe(true);
    }
  });

  it("does not mistake a change set that genuinely could not be made for an empty one", () => {
    expect(
      isEmptyChangeSet(ChangeSetOut.parse({ Status: "FAILED", StatusReason: "Parameters: [OrgId] must have values" })),
    ).toBe(false);
    expect(isEmptyChangeSet(ChangeSetOut.parse({ Status: "CREATE_COMPLETE" }))).toBe(false);
  });
});

it.each([
  ["modify-in-place", "PrimaryTopic", "Modify", "False"],
  ["modify-replacement", "PrimaryTopic", "Modify", "True"],
  ["remove", "RemoveTopic", "Remove", ""],
] as const)(
  "checks the live-captured %s against the approved action and replacement",
  (file, logicalId, action, replacement) => {
    const page = ChangeSetOut.parse(
      JSON.parse(
        readFileSync(new URL(`./__fixtures__/change-rows/${file}.live-captured.json.txt`, import.meta.url), "utf8"),
      ),
    );
    expect(unrepresentedChange(page)).toBeNull();
    const actual = changeRows(page).map(({ logicalId, resourceType, action, replacement }) => ({
      logicalId,
      resourceType,
      action,
      replacement,
    }));
    const approved = { logicalId, resourceType: "AWS::SNS::Topic", action, replacement };
    expect(resourceDifferences([approved], actual)).toEqual([]);
    if (replacement === "True")
      expect(resourceDifferences([{ ...approved, replacement: "False" }], actual)).toEqual([logicalId]);
  },
);

const addResource = { Action: "Add", LogicalResourceId: "ConsoleService", ResourceType: "AWS::ECS::Service" };
const modifyResource = { ...addResource, Action: "Modify", Replacement: "False", Scope: ["Properties"] };

it.each([
  { ...modifyResource, PolicyAction: "Delete" },
  { ...modifyResource, PolicyAction: "ReplaceAndDelete" },
  { ...modifyResource, Replacement: "True", PolicyAction: "FutureAction" },
  { ...modifyResource, Replacement: "True", PolicyAction: "ReplaceAndRetain" },
  { ...addResource, Action: "Remove", PolicyAction: "Retain", Scope: [] },
])("names a disposal that would exceed the approved row", (resource) => {
  expect(unrepresentedChange(ChangeSetOut.parse({ Changes: [{ Type: "Resource", ResourceChange: resource }] }))).toBe(
    "ConsoleService",
  );
});

it.each([
  { Scope: ["Properties"] },
  { ChangeSetId: "nested" },
  { ModuleInfo: { TypeHierarchy: "AWS::Example::Module" } },
  { PolicyAction: "Delete" },
  { PolicyAction: "ReplaceAndRetain" },
  { Action: "Import" },
  { Replacement: "Unknown" },
])("names an unrepresented addition", (extra) => {
  expect(
    unrepresentedChange(
      ChangeSetOut.parse({ Changes: [{ Type: "Resource", ResourceChange: { ...addResource, ...extra } }] }),
    ),
  ).toBe("ConsoleService");
});

it("names a non-Resource change and rejects an unknown attribute scope", () => {
  expect(unrepresentedChange(ChangeSetOut.parse({ Changes: [{ Type: "Future", ResourceChange: addResource }] }))).toBe(
    "ConsoleService",
  );
  expect(
    unrepresentedChange(
      ChangeSetOut.parse({
        Changes: [
          { Type: "Resource", ResourceChange: { ...modifyResource, Scope: ["Properties", "FutureAttribute"] } },
        ],
      }),
    ),
  ).toBe("ConsoleService");
});

it.each([
  { scope: [] },
  { scope: ["Tags"] },
  { scope: ["Properties", "Tags"] },
  { scope: ["CreationPolicy", "DeletionPolicy", "Metadata", "UpdatePolicy", "UpdateReplacePolicy"] },
])("accepts approved Modify rows with scope $scope", ({ scope }) => {
  const page = ChangeSetOut.parse({
    Changes: [{ Type: "Resource", ResourceChange: { ...modifyResource, Scope: scope } }],
  });
  expect(unrepresentedChange(page)).toBeNull();
  expect(
    resourceDifferences(
      [{ logicalId: "ConsoleService", resourceType: "AWS::ECS::Service", action: "Modify", replacement: "False" }],
      changeRows(page),
    ),
  ).toEqual([]);
});

it("accepts modelled informational fields and reports unknown field names only", () => {
  const names: string[] = [];
  const page = ChangeSetOut.parse({
    Changes: [
      {
        Type: "Resource",
        HookInvocationCount: 1,
        NewChangeField: { private: "value" },
        ResourceChange: {
          ...modifyResource,
          Details: [{ ChangeSource: "DirectModification" }],
          PhysicalResourceId: "service-123",
          BeforeContext: "{}",
          AfterContext: "{}",
          PreviousDeploymentContext: "{}",
          ResourceDriftStatus: "IN_SYNC",
          ResourceDriftIgnoredAttributes: [],
          NewResourceField: "private value",
        },
      },
    ],
  });
  expect(unrepresentedChange(page, (name) => names.push(name))).toBeNull();
  expect(names.map((name) => JSON.parse(name))).toEqual(
    ["NewChangeField", "NewResourceField"].map((key) => ({
      names: [],
      count: 1,
      digests: [createHash("sha256").update(key).digest("hex").slice(0, 16)],
    })),
  );
});

it("requires an explicit changes array and a resource on every row", () => {
  expect(unrepresentedChange(ChangeSetOut.parse({}))).toBe("unread change list");
  expect(unrepresentedChange(ChangeSetOut.parse({ Changes: [{}] }))).toBe("change without a resource");
});
