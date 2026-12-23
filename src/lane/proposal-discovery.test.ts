import { expect, it, vi } from "vitest";
import { INSTALL_ID, VerifierWorld } from "../testing/verifier-world.js";
import { verifierWake } from "../verifier/main.js";
import { Clock, FakeLeaseApi, PRIORITY, Store, world } from "./__fixtures__/worker.js";
import { messageBody, USER, uuid } from "./rules/__fixtures__/lane.js";
import { runLane } from "./run.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

it("the verifier reads a lane proposal first published after a three-hour outage", async () => {
  const verifier = new VerifierWorld({ held: "account" });
  const w = world({ maxCycles: 1 }, { clock: new Clock(verifier.at), api: new FakeLeaseApi(), store: new Store() });
  const prefix = `wardensec/${INSTALL_ID}`;
  const run = (worker: typeof w) =>
    runLane({
      ...worker.d,
      handOff: { ...worker.d.handOff, prefix, instance_id: INSTALL_ID },
    });
  w.queues.send(
    PRIORITY,
    messageBody({
      name: "CreateAccessKey",
      who: USER("alice", "AKIAALICE00000000001"),
      rp: { userName: "victim" },
      at: w.clock.now,
      id: uuid(901),
      re: { accessKey: { accessKeyId: "AKIAVICTIM000000000", userName: "victim", status: "Active" } },
    }),
  );
  const put = w.store.putBytesOnce.bind(w.store);
  w.store.putBytesOnce = () => Promise.reject(new Error("write refused"));
  await run(w);
  expect(w.queues.inflight.size).toBe(1);
  w.store.putBytesOnce = put;
  w.clock.advance(3 * 3_600_000);
  w.queues.redeliver();
  await run(world({ maxCycles: 1 }, w));
  expect(w.queues.inflight.size).toBe(0);
  const keys = w.store.order.filter((key) => key.startsWith(`${prefix}/proposals/defend/`));
  expect(keys).toHaveLength(1);
  const key = keys[0] as string;
  verifier.at = w.clock.now;
  verifier.state.clock = () => verifier.at;
  verifier.state.put(key, Buffer.from(w.store.objects.get(key) as Uint8Array).toString("utf8"));
  await verifierWake(verifier.wiring({ standing_orders: async () => "ok" }));
  const name = key.split("/").at(-1);
  const response = verifier.state.objects.find((o) => o.key === `${prefix}/defend/plans/refused/${name}`);
  // Only the lane's proposal was supplied; the verifier saw it and looked for its case.
  expect(JSON.parse(response?.body.toString() ?? "null")).toMatchObject({ why: "no_case" });
});
