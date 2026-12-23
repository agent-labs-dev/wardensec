import { createHash } from "node:crypto";
import { globSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { dnsChangeJournal } from "./dns-change-journal.js";

it("matches the approved record multiset and returns the original request for replay", () => {
  const receipt = dnsChangeJournal(makeTempDir("dns-multiset-"))("records", "ZEXAMPLE");
  const base = {
    Name: "example.test.",
    Type: "TXT",
    TTL: 60,
    ResourceRecords: [{ Value: "X" }, { Value: "x" }, { Value: "X" }],
  };
  const create = { Action: "CREATE" as const, ResourceRecordSet: base };
  const reordered = {
    ...base,
    Name: "EXAMPLE.TEST",
    ResourceRecords: [{ Value: "x" }, { Value: "X" }, { Value: "X" }],
  };
  receipt.request([create]);
  expect(receipt.createdTarget(reordered)).toBe(true);
  expect(receipt.request([{ ...create, ResourceRecordSet: reordered }])).toEqual([create]);
  for (const record of [
    { ...base, Name: "other.test." },
    { ...base, Type: "txt" },
    { ...base, TTL: 61 },
    { ...base, ResourceRecords: [{ Value: "X" }, { Value: "x" }, { Value: "x" }] },
    { ...base, ResourceRecords: [...base.ResourceRecords, { Value: "X" }] },
    { ...base, SetIdentifier: "other" },
    { ...base, ResourceRecords: [{ Value: "X", extra: true }, ...base.ResourceRecords.slice(1)] },
  ]) {
    expect(receipt.createdTarget(record)).toBe(false);
    expect(() => receipt.request([{ ...create, ResourceRecordSet: record }])).toThrow(
      "differ from the approved change",
    );
  }
  expect(() => receipt.request([{ Action: "DELETE", ResourceRecordSet: reordered }])).toThrow(
    "differ from the approved change",
  );
});

it("refuses a receipt that is not the recorded request instead of matching it", () => {
  const dir = makeTempDir("dns-unreadable-target-");
  const receipt = dnsChangeJournal(dir)("apex-ns", ["ZEXAMPLE", "example.test"]);
  const names = ["a.example.", "b.example.", "c.example.", "d.example."];
  const ns = { Type: "NS", Name: "example.test.", TTL: 300, ResourceRecords: names.map((Value) => ({ Value })) };
  receipt.request([{ Action: "CREATE", ResourceRecordSet: ns }]);
  const [file] = globSync("dns-changes/*", { cwd: dir });
  if (!file) throw new Error("missing DNS receipt");
  writeFileSync(
    join(dir, file),
    createHash("sha256")
      .update(JSON.stringify([{ Type: "NS", Name: "example.test" }, names.map((v) => v.slice(0, -1)), 300]))
      .digest("hex"),
  );
  expect(() => receipt.createdTarget(ns)).toThrow("could not be read from the journal");
});
