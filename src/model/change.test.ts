import { describe, expect, it } from "vitest";
import { changeRecord, SHA_A } from "./__fixtures__/samples.js";
import { ChangeRecord, citedFieldsChanged, Lifecycle } from "./change.js";

describe("ChangeRecord", () => {
  it("parses CHANGED, NEW and GONE records", () => {
    expect(ChangeRecord.parse(changeRecord())).toEqual(changeRecord());
    expect(ChangeRecord.safeParse({ ...changeRecord(), kind: "NEW", changed_paths: [] }).success).toBe(true);
    expect(ChangeRecord.safeParse({ ...changeRecord(), kind: "GONE", changed_paths: [] }).success).toBe(true);
    expect(Lifecycle.options).toEqual(["NEW", "PERSISTING", "CHANGED", "RESOLVED", "UNOBSERVED", "REOPENED"]);
  });

  it("rejects CHANGED without paths, NEW with paths and unchanged hashes", () => {
    expect(ChangeRecord.safeParse({ ...changeRecord(), changed_paths: [] }).success).toBe(false);
    expect(ChangeRecord.safeParse({ ...changeRecord(), kind: "NEW" }).success).toBe(false);
    const same = { ...changeRecord(), changed_paths: [{ path: "material.x", from_hash: SHA_A, to_hash: SHA_A }] };
    expect(ChangeRecord.safeParse(same).success).toBe(false);
    expect(ChangeRecord.safeParse({ ...changeRecord(), kind: "GONE", reason: "fingerprint_key_rotated" }).success).toBe(
      false,
    );
  });

  it("matches cited fields on equal or nested paths only", () => {
    const cited = ["material.MetadataOptions.HttpTokens", "material.Tags"];
    expect(citedFieldsChanged(["material.MetadataOptions.HttpTokens"], cited)).toBe(true);
    expect(citedFieldsChanged(["material.Tags[0].Value"], cited)).toBe(true);
    expect(citedFieldsChanged(["material.Tags.owner"], cited)).toBe(true);
    expect(citedFieldsChanged(["volatile.LastUsed"], cited)).toBe(false);
    expect(citedFieldsChanged(["material.MetadataOptions"], cited)).toBe(false);
  });
});
