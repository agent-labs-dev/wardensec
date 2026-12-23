import { describe, expect, it } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import type { Act } from "./act.js";
import { type ChangeRow, gateChanges } from "./changeset.js";
import { planSha256 } from "./plan.js";
import { declaredOfRows, parameterMoves, undeclarable, updateActOf } from "./update-declaration.js";

const hub = (buildCatalogue({ release: "v0.0.0-test" }).acts as unknown as Act[]).find((a) => a.id === "A06") as Act;
const row = (
  action: string,
  logicalId: string,
  resourceType: string,
  replacement: ChangeRow["replacement"] = "False",
) => ({ action, logicalId, resourceType, replacement }) as ChangeRow;

const ROWS = [
  row("Modify", "StateBucket", "AWS::S3::Bucket"),
  row("Modify", "FetchVersion", "AWS::Lambda::Version", "True"),
  row("Modify", "MaybeRole", "AWS::IAM::Role", "Conditional"),
  row("Add", "NewTable", "AWS::DynamoDB::Table"),
  row("Remove", "FeedBucket", "AWS::S3::Bucket"),
];

describe("an update's declaration is the change list it was built from", () => {
  it("gateChanges accepts exactly those rows, with no existing-resource tolerance to lean on", () => {
    const act = updateActOf(hub, ROWS);
    const gate = gateChanges(act, ROWS, { existingResources: new Set() });
    expect(gate.ok, JSON.stringify(gate.findings)).toBe(true);
    expect(gate.unfulfilled).toEqual([]);
  });

  it("refuses a row the declaration does not hold, one that changes action, type or replacement", () => {
    const act = updateActOf(hub, ROWS);
    const hold = (rows: ChangeRow[]) => gateChanges(act, rows, { existingResources: new Set() });
    expect(hold([...ROWS, row("Modify", "Sneaked", "AWS::IAM::Role")]).findings[0]?.why).toBe("not declared");
    expect(hold([row("Add", "StateBucket", "AWS::S3::Bucket")]).findings[0]?.why).toBe("declared as another action");
    expect(hold([row("Modify", "StateBucket", "AWS::S3::Table")]).findings[0]?.why).toBe("declared as another type");
    expect(hold([row("Modify", "StateBucket", "AWS::S3::Bucket", "True")]).findings[0]?.why).toBe(
      "replacement not declared",
    );
  });

  it("a declared change AWS no longer reports is listed as unfulfilled, never a stop", () => {
    const act = updateActOf(hub, ROWS);
    const gate = gateChanges(act, ROWS.slice(0, 3), { existingResources: new Set() });
    expect(gate.ok).toBe(true);
    expect(gate.unfulfilled.map((c) => c.logicalId).sort()).toEqual(["FeedBucket", "NewTable"]);
  });

  it("states adds, in-place changes, replacements and removals in the words the card prints", () => {
    const d = updateActOf(hub, ROWS).disclosure;
    expect(d.creates.map((c) => c.logicalId)).toEqual(["NewTable"]);
    expect(d.removes?.map((c) => c.logicalId)).toEqual(["FeedBucket"]);
    expect(d.modifies.map((m) => [m.logicalId, m.sentence])).toEqual([
      ["FetchVersion", "Replaced: CloudFormation builds a new one and deletes the old."],
      ["MaybeRole", "May be replaced: CloudFormation cannot say until it runs."],
      ["StateBucket", "Changed in place."],
    ]);
    expect(d.cost).toEqual([]);
    expect(d.irreversible.join(" ")).toContain("FetchVersion");
    expect(d.irreversible.join(" ")).not.toContain("StateBucket");
  });

  it("does not change the catalogue's act", () => {
    const before = JSON.stringify(hub);
    updateActOf(hub, ROWS);
    expect(JSON.stringify(hub)).toBe(before);
  });

  it("the plan hash covers the declared list and not the order the rows came in", () => {
    const base = {
      act_id: "A06",
      account: "1",
      region: "r",
      stack_name: "s",
      template_url: "u",
      template_sha256: "a".repeat(64),
      parameters: {},
      capabilities: [],
    } as never;
    const sha = (rows: ChangeRow[]) => planSha256({ ...(base as object), declared: declaredOfRows(rows) } as never);
    expect(sha([...ROWS].reverse())).toBe(sha(ROWS));
    expect(sha(ROWS.slice(1))).not.toBe(sha(ROWS));
    expect(planSha256(base)).not.toBe(sha(ROWS));
  });

  it("a change AWS words outside Add, Modify and Remove cannot be declared", () => {
    expect(undeclarable(ROWS)).toBeNull();
    expect(undeclarable([row("Dynamic", "X", "AWS::S3::Bucket")])).toContain("Dynamic X");
  });
});

describe("parameterMoves", () => {
  it("names a value that changes, from and to, and a parameter the stack did not carry", () => {
    expect(
      parameterMoves(
        { ReviewedCapabilities: "1355aa", Same: "x" },
        { ReviewedCapabilities: "7351bb", Same: "x", Fresh: "y" },
        new Set(),
      ),
    ).toEqual([
      { name: "Fresh", from: null, to: "y", secret: false },
      { name: "ReviewedCapabilities", from: "1355aa", to: "7351bb", secret: false },
    ]);
  });

  it("never reads CloudFormation's mask as a value, and never shows a NoEcho value", () => {
    expect(parameterMoves({ Key: "****" }, { Key: "k" }, new Set(["Key"]))).toEqual([]);
    expect(parameterMoves({ Key: "old" }, { Key: "new" }, new Set(["Key"]))).toEqual([
      { name: "Key", from: "old", to: "new", secret: true },
    ]);
  });
});
