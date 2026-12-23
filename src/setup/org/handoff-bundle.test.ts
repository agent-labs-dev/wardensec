import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { recordKey } from "../../authority/kernel/record.js";
import { readTar } from "../../release/tar.js";
import { HANDOFF_SECTIONS, type HandoffInput, handoffOffered, writeHandoff } from "./handoff.js";

// The hand-off bundle carries the release, its roots, the index chain and the
// authority records from genesis to the newest, and nothing else. No parameters file; offered only in an organisation.

const enc = (s: string) => new TextEncoder().encode(s);
function record(seq: number, kind: string): { key: string; bytes: Uint8Array } {
  const body = canon({ kind, seq, note: `record ${seq}` });
  return { key: recordKey(seq), bytes: enc(JSON.stringify({ v: 2, seq, body_c14n: body })) };
}

function input(over: Partial<HandoffInput> = {}): HandoffInput {
  return {
    organisationId: "o-abcdefghij",
    release: [
      { name: "release.txt", bytes: enc("wardensec-release 1\n") },
      { name: "release.txt.k1.sig", bytes: enc("sig one") },
    ],
    roots: [{ name: "root-1.txt", bytes: enc("root one") }],
    index: [
      { name: "index.txt", bytes: enc("index") },
      { name: "index.txt.w1.cosig", bytes: enc("cosig") },
    ],
    records: [record(2, "keeper.add"), record(0, "genesis"), record(1, "policy.set")],
    ...over,
  };
}

describe("the hand-off bundle", () => {
  it("holds the four sections and nothing else, records in order from genesis, in one fixed form", () => {
    const out = writeHandoff(input());
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    const entries = readTar(out.tar);
    expect(entries.map((e) => e.path)).toEqual([
      "authority/r/000000000000.json",
      "authority/r/000000000001.json",
      "authority/r/000000000002.json",
      "index/index.txt",
      "index/index.txt.w1.cosig",
      "release/release.txt",
      "release/release.txt.k1.sig",
      "roots/root-1.txt",
    ]);
    for (const e of entries) {
      expect(e.type).toBe("file");
      expect(HANDOFF_SECTIONS).toContain(e.path.split("/")[0]);
    }
    expect(entries.some((e) => /param/i.test(e.path))).toBe(false);
    expect(entries[0]?.data.toString("utf8")).toBe(new TextDecoder().decode(record(0, "genesis").bytes));
    expect(out.records).toBe(3);
    expect(out.sha256).toBe(createHash("sha256").update(out.tar).digest("hex"));
    // Same facts, same bytes: the input order does not matter.
    const again = writeHandoff(
      input({ records: [record(0, "genesis"), record(1, "policy.set"), record(2, "keeper.add")] }),
    );
    expect(again.ok && again.sha256).toBe(out.sha256);
    // Mode 0644, owner 0 and time 0 in every header.
    const h = out.tar.subarray(0, 512);
    expect(h.subarray(100, 107).toString("ascii")).toBe("0000644");
    expect(h.subarray(136, 147).toString("ascii")).toBe("00000000000");
  });

  it("is offered only when the account is in an organization", () => {
    expect(handoffOffered(null)).toBe(false);
    expect(handoffOffered("not-an-org")).toBe(false);
    expect(handoffOffered("o-abcdefghij")).toBe(true);
    expect(writeHandoff(input({ organisationId: null }))).toMatchObject({ ok: false, code: "HANDOFF_NO_ORGANISATION" });
  });

  it("refuses records that do not start with genesis at 0, have a gap, repeat, or are not records", () => {
    expect(writeHandoff(input({ records: [record(1, "policy.set")] }))).toMatchObject({ code: "HANDOFF_NO_GENESIS" });
    expect(writeHandoff(input({ records: [record(0, "policy.set")] }))).toMatchObject({ code: "HANDOFF_NO_GENESIS" });
    expect(writeHandoff(input({ records: [] }))).toMatchObject({ code: "HANDOFF_NO_GENESIS" });
    expect(writeHandoff(input({ records: [record(0, "genesis"), record(2, "x")] }))).toMatchObject({
      code: "HANDOFF_RECORDS_GAP",
    });
    expect(writeHandoff(input({ records: [record(0, "genesis"), record(0, "genesis")] }))).toMatchObject({
      code: "HANDOFF_DUPLICATE",
    });
    const wrongKey = { key: recordKey(1), bytes: record(0, "genesis").bytes };
    expect(writeHandoff(input({ records: [wrongKey] }))).toMatchObject({ code: "HANDOFF_RECORD_INVALID" });
    expect(writeHandoff(input({ records: [{ key: "params.json", bytes: enc("{}") }] }))).toMatchObject({
      code: "HANDOFF_RECORD_INVALID",
    });
  });

  it("refuses a missing release, signature, root or index, and any name that is not a plain file name", () => {
    expect(writeHandoff(input({ release: [{ name: "release.txt.k1.sig", bytes: enc("s") }] }))).toMatchObject({
      code: "HANDOFF_NO_RELEASE",
    });
    expect(writeHandoff(input({ release: [{ name: "release.txt", bytes: enc("r") }] }))).toMatchObject({
      code: "HANDOFF_NO_RELEASE",
    });
    expect(writeHandoff(input({ roots: [] }))).toMatchObject({ code: "HANDOFF_NO_ROOTS" });
    expect(writeHandoff(input({ index: [] }))).toMatchObject({ code: "HANDOFF_NO_INDEX" });
    for (const name of ["../x", "a/b", "Params.json", ".hidden", "", "x".repeat(101)]) {
      expect(writeHandoff(input({ roots: [{ name, bytes: enc("r") }] })), name).toMatchObject({
        code: "HANDOFF_BAD_NAME",
      });
    }
    // A parameters file cannot ride in the release section either.
    expect(
      writeHandoff(input({ release: [...input().release, { name: "parameters.json", bytes: enc("{}") }] })),
    ).toMatchObject({ code: "HANDOFF_BAD_NAME" });
    expect(
      writeHandoff(
        input({
          roots: [
            { name: "root-1.txt", bytes: enc("a") },
            { name: "root-1.txt", bytes: enc("b") },
          ],
        }),
      ),
    ).toMatchObject({ code: "HANDOFF_DUPLICATE" });
  });
});
