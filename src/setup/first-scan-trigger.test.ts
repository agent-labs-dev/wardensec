import { expect, it, vi } from "vitest";
import { stateKeys } from "../model/manifest.js";
import { ulid } from "../model/ulid.js";
import { RunClock } from "../run/__fixtures__/estate.js";
import { evaluateGate, type GateDeps } from "../run/gate.js";
import type { GateContext } from "../run/lifecycle.js";
import { defaultSchedule } from "../run/schedule.js";
import { runGate } from "../run/stages.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { Ledger } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";

const now = new Date("2026-12-07T07:05:00Z");

function readyScanner() {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const clock = new RunClock(now.getTime());
  return { bucket, store, clock };
}

it("starts the first due full scan at the ready scanner's tick while setup still has later steps", async () => {
  const { bucket, store, clock } = readyScanner();
  const account = "123456789012";
  const ledger = new Ledger(account, INSTANCE);
  const runId = ulid(now.getTime(), new Uint8Array(10));
  const trace: string[] = [];
  const ctx = {
    run: {
      config: {
        config: {
          instance_id: INSTANCE,
          state: { bucket: BUCKET },
          scan: { profile: "full" },
          authority: { generation: 1 },
        },
      },
      clock,
      run_id: runId,
      started: now.toISOString(),
      env: {},
    },
    broker: {
      hub: () => {
        trace.push("read roles ready");
        return Promise.resolve({ account });
      },
    },
    log: silentLog,
  } as unknown as GateContext;
  const draw = vi.fn(() => 600);
  const gate = runGate({
    gateState: () => bucket.client,
    gateAuthority: () => ledgerSources(ledger),
    startDelaySeconds: draw,
  });
  const tailClose = vi.fn();
  const signIn = vi.fn();
  expect(await gate(ctx)).toMatchObject({ run: true, trigger: "scheduled", firstScanTriggeredAt: now.getTime() });
  expect(trace).toContain("read roles ready");
  expect(tailClose).not.toHaveBeenCalled();
  expect(signIn).not.toHaveBeenCalled();
  expect(draw).not.toHaveBeenCalled();
  expect(clock.now()).toBe(now.getTime());
  expect(await store.getRunStart(runId)).toMatchObject({ started: now.toISOString(), profile: "full" });
});

it.each(["founded", "earlier run", "unread past runs"] as const)(
  "keeps ordinary scan timing with %s",
  async (state) => {
    const { bucket, store } = readyScanner();
    const gate: GateDeps = {
      beforeFirstSignature: state !== "founded",
      config: { config: { instance_id: INSTANCE, scan: { profile: "full" }, console: {} } } as GateDeps["config"],
      schedule: defaultSchedule("defaults"),
      store,
      now,
      log: silentLog,
      hostname: undefined,
      run_id: ulid(now.getTime(), new Uint8Array(10)),
    };
    if (state === "earlier run")
      bucket.putJson(stateKeys.runStart(store.scope, ulid(now.getTime() - 86_400_000)), { v: 1 });
    if (state === "unread past runs") {
      const list = store.listRunsSince.bind(store);
      vi.spyOn(store, "listRunsSince").mockImplementation((since, count, signal) =>
        since === 0 ? Promise.reject(new Error("past runs unread")) : list(since, count, signal),
      );
    }
    expect(await evaluateGate(gate)).toMatchObject({ run: true, trigger: "scheduled" });
    expect(await evaluateGate(gate)).not.toHaveProperty("initial");
  },
);
