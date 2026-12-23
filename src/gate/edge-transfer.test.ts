import { describe, expect, it } from "vitest";
import { edgeLifecycleRefusal } from "./apply/edge-lifecycle.js";
import {
  advanceEdgeTransfer,
  beginEdgeTransfer,
  confirmEdgeTransfer,
  type EdgeTransfer,
  type EdgeTransferRead,
  pendingEdgeTransfer,
} from "./edge-transfer.js";

const elb = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:";
const old = elb + "loadbalancer/app/wardensec-abcd2345-e1/0123456789abcdef";
const next = elb + "loadbalancer/app/wardensec-abcd2345-e2/fedcba9876543210";
const intent: EdgeTransfer = {
  v: 1,
  install: "abcd2345",
  stack: "arn:aws:cloudformation:eu-west-1:111122223333:stack/wardensec-edge/aabbccdd-0000-4000-a000-aabbccddeeff",
  release: "a".repeat(64),
  predecessor: "c".repeat(64),
  template: "e".repeat(64),
  from: 1,
  to: 2,
  previousAlb: old,
  groups: [
    elb + "targetgroup/wardensec-edge-con/0123456789abcdef",
    elb + "targetgroup/wardensec-edge-sgn/1123456789abcdef",
  ],
};
function fixture() {
  const objects = new Map<string, Uint8Array>();
  const connect = () => ({
    list: (p: string, n: number) =>
      Promise.resolve(
        [...objects.keys()]
          .filter((k) => k.startsWith(p))
          .sort()
          .slice(0, n)
          .map((key) => ({ key, modified_ms: 1 })),
      ),
    get: (key: string) => Promise.resolve(objects.get(key) ?? null),
    putIfAbsent: (key: string, v: Uint8Array) => {
      if (objects.has(key)) return Promise.resolve("exists" as const);
      objects.set(key, v);
      return Promise.resolve("put" as const);
    },
  });
  const live: EdgeTransferRead = {
    stack: intent.stack,
    release: intent.release,
    template: intent.template,
    generation: 1,
    alb: old,
    protected: true,
    routing: "active",
    settled: true,
    groups: intent.groups.map((arn) => ({ arn, balancers: [old] })),
  };
  return { objects, connect, live };
}
describe("the durable edge transfer", () => {
  it.each([0, 1, 2, 3, 4, 5])(
    "resumes after interruption at transition %i using the same exact groups",
    async (cut) => {
      const { connect, live } = fixture();
      let cycles = 0;
      let interrupted = false;
      const phases: string[] = [];
      await beginEdgeTransfer(connect(), intent);
      do {
        const journal = connect();
        const pending = await pendingEdgeTransfer(journal, intent.install);
        if (!pending) break;
        const moved = await advanceEdgeTransfer(
          journal,
          pending,
          async () => structuredClone(live),
          async (phase) => {
            phases.push(phase);
            if (phase === "unprotect") live.protected = false;
            if (phase === "release") {
              expect(await pendingEdgeTransfer(connect(), intent.install)).toEqual(intent);
              live.routing = "pending";
              live.groups = intent.groups.map((arn) => ({ arn, balancers: [] }));
            }
            if (phase === "replace") {
              live.generation = 2;
              live.alb = next;
            }
            if (phase === "reattach") {
              live.routing = "active";
              live.groups = intent.groups.map((arn) => ({ arn, balancers: [next] }));
            }
            if (phase === "protect") live.protected = true;
            if (phases.length === cut) throw new Error("LostChangeSetReply");
          },
        ).catch((err: unknown) => {
          if (!(err instanceof Error) || err.message !== "LostChangeSetReply") throw err;
          interrupted = true;
          return "pending" as const;
        });
        if (++cycles === cut && moved === "pending")
          expect(await pendingEdgeTransfer(connect(), intent.install)).toEqual(intent);
        expect(cycles).toBeLessThan(8);
      } while (cycles < 8);
      expect(interrupted).toBe(cut > 0);
      expect(phases).toEqual(["unprotect", "release", "replace", "reattach", "protect"]);
      expect(live.groups).toEqual(intent.groups.map((arn) => ({ arn, balancers: [next] })));
      expect(live.protected).toBe(true);
      expect(await pendingEdgeTransfer(connect(), intent.install)).toBeNull();
    },
  );
  it("resumes a committed intent whose write acknowledgement was lost", async () => {
    const { connect } = fixture();
    const session = connect();
    await expect(
      beginEdgeTransfer(
        {
          ...session,
          async putIfAbsent(key, bytes) {
            await session.putIfAbsent(key, bytes);
            throw new Error("ConnectionLost");
          },
        },
        intent,
      ),
    ).rejects.toThrow("ConnectionLost");
    expect(await pendingEdgeTransfer(connect(), intent.install)).toEqual(intent);
    await beginEdgeTransfer(connect(), intent);
  });
  it("requires active routing and the exact new physical ALB before completing", async () => {
    const { connect, live } = fixture();
    await beginEdgeTransfer(connect(), intent);
    Object.assign(live, {
      generation: 2,
      alb: next,
      routing: "pending",
      groups: intent.groups.map((arn) => ({ arn, balancers: [next] })),
    });
    expect(await confirmEdgeTransfer(connect(), intent, live)).toBe(false);
    live.alb = next.replace("abcd2345", "zzzz2345");
    live.groups = intent.groups.map((arn) => ({ arn, balancers: [] }));
    await expect(
      advanceEdgeTransfer(
        connect(),
        intent,
        async () => live,
        () => Promise.reject(new Error("Unexpected mutation")),
      ),
    ).rejects.toThrow("ForeignGeneration");
    expect(await pendingEdgeTransfer(connect(), intent.install)).toEqual(intent);
  });
  it("does not clear a pending record on one group, a foreign attachment, unread AWS or a conflicting plan", async () => {
    const { connect, live } = fixture();
    await beginEdgeTransfer(connect(), intent);
    live.generation = 2;
    live.alb = next;
    live.groups = [
      { arn: intent.groups[0], balancers: [next] },
      { arn: intent.groups[1], balancers: [] },
    ];
    expect(await confirmEdgeTransfer(connect(), intent, live)).toBe(false);
    live.groups = [
      { arn: intent.groups[0], balancers: [next] },
      { arn: intent.groups[1], balancers: [next.replace("abcd2345", "zzzz2345")] },
    ];
    await expect(confirmEdgeTransfer(connect(), intent, live)).rejects.toThrow("ForeignAttachment");
    await expect(
      advanceEdgeTransfer(
        connect(),
        intent,
        () => Promise.reject(new Error("AccessDenied")),
        () => Promise.reject(),
      ),
    ).rejects.toThrow("AccessDenied");
    await expect(beginEdgeTransfer(connect(), { ...intent, release: "b".repeat(64) })).rejects.toThrow("Conflict");
    expect(await pendingEdgeTransfer(connect(), intent.install)).toEqual(intent);
  });
});

it.each([false, true])("requires a complete in-place forwarding cutover with third range %s", (thirdRange) => {
  const live = { generation: "1", protection: "off", traffic: "active" };
  const pending = { ...live, traffic: "pending" };
  const ids = ["ConsoleRule", "SignInHelpRule", "SignerRule", "SignerSignOutRule"];
  if (thirdRange) ids.push("SignerSignOutThirdRangeRule");
  const changes = ids.map((logical_id) => ({
    action: "Modify",
    logical_id,
    resource_type: "AWS::ElasticLoadBalancingV2::ListenerRule",
    replacement: "False",
  }));
  const check = (rows: typeof changes) => edgeLifecycleRefusal(live, pending, rows, () => false, thirdRange);
  expect(check(changes)).toBeNull();
  expect(edgeLifecycleRefusal(pending, live, changes, () => false, thirdRange)).toBeNull();
  for (const change of changes) {
    expect(check(changes.filter((c) => c !== change))).toMatchObject({ code: "GATE_DRIFT" });
    for (const patch of [
      { replacement: "True" },
      { action: "Add" },
      { logical_id: "OtherRule" },
      { resource_type: "AWS::S3::Bucket" },
    ])
      expect(check(changes.map((c) => (c === change ? { ...change, ...patch } : c)))).toMatchObject({
        code: "GATE_DRIFT",
      });
  }
});
