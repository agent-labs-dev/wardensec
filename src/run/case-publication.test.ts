import { describe, expect, it, vi } from "vitest";
import { ledgerRecord } from "../model/__fixtures__/samples.js";
import { classifyHeads } from "../state/ledger.js";
import { hasHeldCasePublication, publishHeldCases } from "./case-publication.js";

describe("held case publication", () => {
  const record = ledgerRecord();
  const disagreements = [
    ["cwl_missing", classifyHeads(record, null)],
    ["rewritten", classifyHeads(record, record, { rewritten: true })],
    ["s3_not_repaired", classifyHeads(null, record)],
  ] as const;

  it.each(disagreements)("holds publication when the heads disagree: %s", async (reason, heads) => {
    const store = {
      scope: { instance_id: record.instance_id, profile: "full" as const },
      getBytes: vi.fn(),
      getObjectsList: vi.fn(),
      putCasesCurrent: vi.fn(),
    };
    const warn = vi.fn();
    expect(await publishHeldCases(store, heads, { warn })).toEqual({ kind: "none" });
    expect(store.getBytes).not.toHaveBeenCalled();
    expect(store.putCasesCurrent).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledWith("cases.publication_held", { code: "LEDGER_HEADS_DISAGREE", reason });
  });
  it("a failed full run cannot authorize the first snapshot", async () => {
    const failed = { ...record, state: "FAILED" as const };
    const store = {
      scope: { instance_id: record.instance_id, profile: "full" as const },
      getBytes: vi.fn(),
      getObjectsList: vi.fn(),
      putCasesCurrent: vi.fn(),
    };
    expect(await hasHeldCasePublication(store, classifyHeads(failed, failed), { warn: vi.fn() })).toBe(false);
    expect(store.getObjectsList).not.toHaveBeenCalled();
  });

  it("hands over the head's cases when it sealed no list of them, and points at nothing", async () => {
    const store = {
      scope: { instance_id: record.instance_id, profile: "full" as const },
      getBytes: vi.fn(() => Promise.resolve(null)),
      getObjectsList: vi.fn(() => Promise.resolve(null)),
      putCasesCurrent: vi.fn(),
    };
    const sealed = { ...record, rc: { objects_sha256: "a".repeat(64) } } as unknown as typeof record;
    const heads = classifyHeads(sealed, sealed);
    expect(await publishHeldCases(store, heads, { warn: vi.fn() })).toEqual({
      kind: "unpublished",
      run_id: record.run_id,
      cases: null,
    });
    expect(store.putCasesCurrent).not.toHaveBeenCalled();
    expect(await hasHeldCasePublication(store, heads, { warn: vi.fn() })).toBe(false);
  });
});
