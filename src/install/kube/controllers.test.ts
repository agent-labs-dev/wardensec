import { describe, expect, it } from "vitest";
import type { KubeObject, KubeRef } from "./address.js";
import {
  type ApplyChange,
  controllerRefusals,
  isControllersRecord,
  judgeController,
  measureControllers,
  readingOf,
  summaryOf,
} from "./controllers.js";

// A controller's status answers an apply only when that apply gave it something to answer: an object the apply
// created, or a generation the apply moved that the status names. Any other Ready condition or observed generation was
// written for an earlier apply, and a write to the main resource never clears it, so it is not measured.

const ready = (status: "True" | "False", reason: string, extra: Record<string, unknown> = {}) => ({
  conditions: [{ type: "Ready", status, reason }],
  ...extra,
});
const obj = (generation: number, status?: Record<string, unknown>): KubeObject => ({
  metadata: { name: "x", generation },
  ...(status === undefined ? {} : { status }),
});
const at = (kind: string, change: ApplyChange) => ({ kind: kind as KubeRef["kind"], name: "wardensec-x", change });

describe("readingOf", () => {
  it("takes any status on an object the apply created as its answer", () => {
    expect(readingOf(at("SecretStore", "created"), obj(1, ready("True", "Valid"))).state).toBe("settled");
    expect(
      readingOf(
        at("ExternalSecret", "created"),
        obj(1, ready("True", "SecretSynced", { syncedResourceVersion: "1-a" })),
      ).state,
    ).toBe("settled");
    expect(readingOf(at("TargetGroupBinding", "created"), obj(1, { observedGeneration: 1 })).state).toBe("settled");
  });

  it("reads a Ready condition or observed generation left from an earlier apply as not measured", () => {
    for (const change of ["none", "metadata"] as const) {
      expect(readingOf(at("SecretStore", change), obj(3, ready("True", "Valid"))).state, change).toBe("unmeasured");
      const es = obj(3, ready("True", "SecretSynced", { syncedResourceVersion: "3-a" }));
      expect(readingOf(at("ExternalSecret", change), es).state, change).toBe("unmeasured");
      const tgb = obj(3, { observedGeneration: 3 });
      expect(readingOf(at("TargetGroupBinding", change), tgb).state, change).toBe("unmeasured");
    }
    // A SecretStore's status names no generation, so a changed one has no fresh answer either.
    expect(readingOf(at("SecretStore", "generation"), obj(4, ready("True", "Valid"))).state).toBe("unmeasured");
  });

  it("waits for ESO to sync an ExternalSecret's new generation, and the load balancer controller to observe it", () => {
    const es = (synced?: string) =>
      readingOf(
        at("ExternalSecret", "generation"),
        obj(4, ready("True", "SecretSynced", synced === undefined ? {} : { syncedResourceVersion: synced })),
      ).state;
    expect([es("3-a"), es(undefined), es("x-a"), es("4-a")]).toEqual(["pending", "pending", "pending", "settled"]);
    const tgb = (observed: number) =>
      readingOf(at("TargetGroupBinding", "generation"), obj(4, { observedGeneration: observed })).state;
    expect([tgb(3), tgb(4)]).toEqual(["pending", "settled"]);
  });

  it("keeps what a status refuses, whatever the apply changed", () => {
    expect(readingOf(at("ExternalSecret", "none"), obj(2, ready("False", "SecretSyncedError")))).toEqual({
      object: "ExternalSecret wardensec-x",
      state: "not_ready",
      reason: "SecretSyncedError",
    });
    expect(readingOf(at("TargetGroupBinding", "none"), obj(3, { observedGeneration: 2 })).state).toBe("pending");
    expect(readingOf(at("SecretStore", "none"), obj(3)).state).toBe("pending");
    expect(readingOf(at("SecretStore", "none"), null).state).toBe("absent");
  });
});

describe("a controller's answer from its objects' readings", () => {
  const r = (state: "settled" | "unmeasured", object = "ExternalSecret wardensec-x") => ({
    object,
    state,
    reason: null,
  });

  it("is settled when one object answered this apply, and not measured when none did", () => {
    expect(judgeController([r("unmeasured"), r("settled")])).toEqual({ state: "settled", object: null, reason: null });
    expect(judgeController([r("unmeasured"), r("unmeasured")])).toEqual({
      state: "unmeasured",
      object: null,
      reason: null,
    });
  });

  it("refuses nothing it did not measure, and says so in its summary and its record", () => {
    const settled = { state: "settled", object: null, reason: null } as const;
    const unmeasured = { state: "unmeasured", object: null, reason: null } as const;
    const m = { waited_s: 0, eso: settled, lbc: unmeasured };
    expect(controllerRefusals(m)).toEqual([]);
    expect(summaryOf(m)).toBe("unmeasured");
    expect(summaryOf({ ...m, lbc: settled })).toBe("settled");
    expect(summaryOf({ ...m, eso: { state: "absent", object: null, reason: null } })).toBe("absent");
    const record = { kube_plan_sha256: "a".repeat(64), measured_at: "2026-10-30T10:00:00Z", ...m };
    expect(isControllersRecord(record)).toBe(true);
  });
});

describe("measureControllers", () => {
  it("reads each object the apply left as it was once, and spends none of its wait on it", async () => {
    const refs = [
      { apiVersion: "external-secrets.io/v1", kind: "SecretStore", namespace: "wardensec", name: "wardensec-sm" },
      {
        apiVersion: "elbv2.k8s.aws/v1beta1",
        kind: "TargetGroupBinding",
        namespace: "wardensec",
        name: "wardensec-console",
      },
    ].map((ref) => ({ ...(ref as KubeRef), change: "none" as const }));
    const reads: string[] = [];
    let now = 0;
    const m = await measureControllers(
      {
        get: (ref) => {
          reads.push(ref.kind);
          return Promise.resolve(
            ref.kind === "SecretStore" ? obj(1, ready("True", "Valid")) : obj(1, { observedGeneration: 1 }),
          );
        },
        now: () => now,
        sleep: (ms) => {
          now += ms;
          return Promise.resolve();
        },
      },
      refs,
    );
    expect(reads).toEqual(["SecretStore", "TargetGroupBinding"]);
    expect(m).toEqual({
      waited_s: 0,
      eso: { state: "unmeasured", object: null, reason: null },
      lbc: { state: "unmeasured", object: null, reason: null },
    });
  });
});
