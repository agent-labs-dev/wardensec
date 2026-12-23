import { describe, expect, it } from "vitest";
import { foldWith } from "./__fixtures__/fold.js";
import { MemoryGateStore } from "./__fixtures__/gate-store.js";
import type { AdoptionProof } from "./adoption-proof.js";
import type { AdoptionOutcome } from "./health-rollback.js";
import { readJournalAdoption } from "./journal.js";
import { lastJournal, reconcile } from "./reconcile.js";
import { recordDecision } from "./record-refusal.js";

const signed = "a".repeat(64);
function fixture() {
  const now = () => 1000;
  const store = new MemoryGateStore(now);
  const ring = async (record: AdoptionOutcome["record"]) => {
    await reconcile({
      store,
      now,
      fold: async () => foldWith([]),
      homeRegion: "eu-west-1",
      stacks: [],
      derivers: [],
      live: async () => null,
      plan: () => Promise.reject(new Error("unexpected plan")),
      apply: () => Promise.reject(new Error("unexpected apply")),
      adopt: async () => ({
        adoption: {
          record_sha256: signed,
          release_sha256: "b".repeat(64),
          previous_sha256: null,
          rolled_back_from: null,
          kube_plan_sha256: null,
          phase: "applying",
          since_ms: now(),
          code: null,
        },
        plans: [],
        record,
      }),
    });
    return lastJournal(store);
  };
  const readView = () =>
    readJournalAdoption({
      list: async (prefix, max) => (await store.list(prefix, max)).map((object) => object.key),
      get: (key) => store.get(key),
    });
  return { store, readView, prove: (proof: AdoptionProof) => ring({ record_sha256: signed, proof }), ring };
}

describe("the bell decides a signed release from adoption evidence", () => {
  it("applies a proven adoption", async () => {
    const h = fixture();
    expect((await h.prove({ kind: "proven" }))?.adoption?.phase).toBe("settled");
    expect(await recordDecision(h.store, signed)).toEqual({ record_sha256: signed, outcome: "applied" });
  });
  it.each(["function alias", "workload listing"] as const)(
    "waits for the unread %s and applies after proof",
    async (read) => {
      const h = fixture();
      const journal = await h.prove({ kind: "unread", read });
      expect(await recordDecision(h.store, signed)).toBeNull();
      expect(journal?.refusals).toContainEqual({
        code: "GATE_ADOPT_HEALTH_UNPROVEN",
        detail: expect.stringContaining(read),
      });
      expect((await h.readView())?.proofDetail).toContain(read);
      await h.prove({ kind: "proven" });
      expect((await recordDecision(h.store, signed))?.outcome).toBe("applied");
    },
  );
  it("says a refused read is AWS's refusal and reports the automatic retry on the console", async () => {
    const h = fixture();
    const journal = await h.prove({ kind: "unread", read: "function alias", refused: true });
    const line = `AWS refused the function alias read. The installation service will retry signed record ${signed}.`;
    expect(await recordDecision(h.store, signed)).toBeNull();
    expect(journal?.refusals).toContainEqual({ code: "GATE_ADOPT_HEALTH_UNPROVEN", detail: line });
    expect((await h.readView())?.proofDetail).toBe(line);
  });
  it("keeps an unread active Gate package pending for the Gate automatic retry", async () => {
    const h = fixture();
    const journal = await h.prove({ kind: "unread", read: "gate package", refused: true });
    expect(await recordDecision(h.store, signed)).toBeNull();
    expect(journal?.refusals).toContainEqual({
      code: "GATE_ADOPT_HEALTH_UNPROVEN",
      detail: `AWS refused the install service package read. The installation service will retry signed record ${signed}.`,
    });
    expect((await h.readView())?.proofDetail).toContain("The installation service will retry signed record");
  });
  it("retains the expected and observed function alias after a verified mismatch clears", async () => {
    const h = fixture();
    const evidence = { read: "function alias", expected: "12", observed: "11" } as const;
    const refused = {
      record_sha256: signed,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_CODE_MISMATCH",
      evidence,
    };
    const journal = await h.prove({ kind: "mismatch", ...evidence });
    expect(journal?.records).toContainEqual(refused);
    expect(await recordDecision(h.store, signed)).toEqual(refused);
    const next = await h.prove({ kind: "proven" });
    expect(next?.records).toContainEqual(refused);
    expect(next?.adoption?.phase).toBe("held");
    expect((await h.readView())?.proofDetail).toContain("expected 12 and observed 11");
  });
  it("treats an undifferentiated gate mismatch as waiting", async () => {
    const h = fixture();
    await h.ring({ record_sha256: signed, refusal: "GATE_CODE_MISMATCH" });
    expect(await recordDecision(h.store, signed)).toBeNull();
  });
});
