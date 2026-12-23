import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { founderStockKey, MAX_ECS_SNAPSHOT_BYTES, readEcsSnapshot, snapshotPin } from "./ecs-snapshot.js";

const body = Buffer.from(
  JSON.stringify(
    Array.from({ length: 100 }, (_, n) => ({
      stack: "hub",
      name: `Parameter${n}`,
      value_sha256: "a".repeat(64),
      shown: "",
    })),
  ),
);
const sha256 = createHash("sha256").update(body).digest("hex");
const pin = { key: `gate/runtime/${sha256}`, version: "snapshot-v1", sha256 };
const raw = JSON.stringify(pin);
const bucket = "wardensec-release-111122223333-abcd2345";

describe("the ECS genesis snapshot reference", () => {
  it("reads a migrated founder from write-once stock and proves its returned object version", async () => {
    const founder = Buffer.from("owner@example.test");
    const digest = createHash("sha256").update(founder).digest("hex");
    const stock = { key: founderStockKey(digest), sha256: digest, version: "founder-v1" };
    const reference = JSON.stringify(stock);
    const getObject = vi.fn().mockResolvedValue({ body: founder, versionId: stock.version });
    expect(snapshotPin(reference)).toBeNull();
    expect(await readEcsSnapshot({ getObject }, bucket, reference, true)).toBe(founder.toString());
    expect(getObject).toHaveBeenCalledWith(bucket, stock.key, { maxBytes: 254 });
    getObject.mockResolvedValue({ body: founder, versionId: "other" });
    await expect(readEcsSnapshot({ getObject }, bucket, reference, true)).rejects.toThrow("does not match the object");
  });
  it("reads the complete snapshot by its exact version and verifies its digest", async () => {
    const getObject = vi.fn().mockResolvedValue({ body, versionId: pin.version });
    expect(body.length).toBeGreaterThan(4096);
    expect(await readEcsSnapshot({ getObject }, bucket, raw)).toBe(body.toString());
    expect(getObject).toHaveBeenCalledWith(bucket, pin.key, {
      versionId: pin.version,
      maxBytes: MAX_ECS_SNAPSHOT_BYTES,
    });
  });
  it.each([
    "[]",
    "null",
    "private-input",
    JSON.stringify({ ...pin, key: "other" }),
    JSON.stringify({ ...pin, version: "null" }),
    JSON.stringify({ ...pin, extra: true }),
  ])("rejects malformed references before any read (%s)", async (value) => {
    const getObject = vi.fn();
    expect(snapshotPin(value)).toBeNull();
    await expect(readEcsSnapshot({ getObject }, bucket, value)).rejects.toThrow("reference is malformed");
    expect(getObject).not.toHaveBeenCalled();
  });
  it.each([
    { body, versionId: "other" },
    { body: Buffer.from("private-input"), versionId: pin.version },
    { body: Buffer.alloc(MAX_ECS_SNAPSHOT_BYTES + 1), versionId: pin.version },
  ])("refuses another version, altered bytes or an oversized body without quoting it", async (reply) => {
    await expect(readEcsSnapshot({ getObject: vi.fn().mockResolvedValue(reply) }, bucket, raw)).rejects.toThrow(
      /^the ECS snapshot reference does not match the object$/,
    );
  });
});
