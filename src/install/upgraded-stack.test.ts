import { expect, it } from "vitest";
import { sha256Hex } from "../model/primitives.js";
import { canonicalJson, type Json } from "../release/canon.js";
import { startingStateSha256 } from "./deployment-state.js";
import { holdsState, retainedRecord, upgradedParameters, upgradedState } from "./upgraded-stack.js";

const ID = "arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-edge/0001";
const RELEASE = { sha256: "d".repeat(64), name: "v1.0.1" };
const template = {
  Parameters: { Release: { Type: "String" }, Kept: { Type: "String" }, New: { Type: "String", Default: "off" } },
} as unknown as Json;
const live = { stack_id: ID, template_sha256: "a".repeat(64), parameters: { Release: "v1.0.0", Kept: "x", Gone: "y" } };
const signed = {
  stack_id: ID,
  template_sha256: sha256Hex(canonicalJson(template)),
  parameters: { Release: "v1.0.1", Kept: "x", New: "off" },
};
const reader =
  (...records: (ReturnType<typeof retainedRecord> | undefined)[]) =>
  (key: string) =>
    Promise.resolve(records.find((record) => record?.key === key)?.bytes ?? null);

it("reads the values that the upgrade signed from the template and the live stack", () => {
  expect(upgradedParameters(template, live.parameters, "v1.0.1")).toEqual(signed.parameters);
  expect(upgradedParameters(template, { Release: "v1.0.0" }, "v1.0.1")).toBeNull();
});

it("records only a stack that kept another state", () => {
  expect(retainedRecord(signed, RELEASE.sha256, signed)).toBeNull();
  expect(retainedRecord({ ...live, stack_id: `${ID}2` }, RELEASE.sha256, signed)).toBeNull();
  expect(retainedRecord(live, RELEASE.sha256, signed)?.key).toMatch(/^claims\/applied\/retained\//);
});

it("takes the live stack for the signed state only with the record of exactly these two states", async () => {
  const record = retainedRecord(live, RELEASE.sha256, signed);
  const hash = startingStateSha256(signed);
  expect(await holdsState(signed, RELEASE.sha256, hash, reader())).toBe(true);
  expect(await holdsState(live, RELEASE.sha256, hash, reader(record))).toBe(true);
  expect(await holdsState(live, RELEASE.sha256, hash, reader())).toBe(false);
  expect(await holdsState(live, "e".repeat(64), hash, reader(record))).toBe(false);
  const moved = { ...live, parameters: { ...live.parameters, Kept: "z" } };
  expect(await holdsState(moved, RELEASE.sha256, hash, reader(record))).toBe(false);
  const other = record && { ...record, bytes: Buffer.from("{}") };
  expect(await holdsState(live, RELEASE.sha256, hash, reader(other))).toBe(false);
});

it("starts a later change from the signed state with the record, and from the live state without it", async () => {
  const record = retainedRecord(live, RELEASE.sha256, signed);
  expect(await upgradedState(live, template, RELEASE, reader(record))).toEqual(signed);
  expect(await upgradedState(live, template, RELEASE, reader())).toEqual(live);
});
